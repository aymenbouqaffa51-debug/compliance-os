"""Plan seat limits must be enforced at every door into a tenant.

THE DEFECT THIS PREVENTS
`seats` was advertised on every plan (Starter 3, Growth 8, Scale 20) and checked nowhere.
`clients` WAS enforced, so the product looked like it had entitlements -- but a tenant on a
3-seat plan could invite a fourth member, and an identity provider could bulk-provision
past the limit entirely. The invoice then disagreed with the user list, which is both a
revenue leak and a support problem the customer discovers during an audit.

WHY BOTH DOORS MATTER
There are two ways into a tenant: an administrator inviting someone, and SCIM provisioning
from an IdP. Enforcing one is worse than enforcing neither, because the limit appears to
work until the day a customer connects Okta.

HOW THE LIMIT IS COUNTED
Active users only. A deactivated member does not consume a seat, otherwise offboarding
would permanently burn capacity and a customer would have to buy seats to replace people
who left.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from fastapi.testclient import TestClient  # noqa: E402

from app import models  # noqa: E402
from app.main import app  # noqa: E402


def _register(c: TestClient, email: str, tenant: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123",
    })
    assert r.status_code == 201, r.text
    # The conftest harness verifies the address so login works; get a session by logging in.
    login = c.post("/api/auth/login", json={
        "email": email, "password": "averylongpassword123",
    })
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["access_token"]}


def _plan_for(db, tenant_id: str) -> str:
    from app import billing_service

    plan_id, _src = billing_service.plan_for_tenant(db, tenant_id)
    return plan_id


def _seat_counts() -> dict[str, int]:
    from app.routers import billing  # the price list lives with the billing router

    return {pid: plan["seats"] for pid, plan in billing.PLANS_BY_ID.items()}


# ───────────────────────────────────────────────── the helper itself

def test_seat_gate_allows_below_the_limit():
    from app import db as _db
    from app import entitlements

    with TestClient(app) as c:
        _register(c, "seats-a@acme.ma", "Seats Co A")
        session = _db.SessionLocal()
        try:
            tenant = session.query(models.Tenant).order_by(
                models.Tenant.created_at.desc()).first()
            allowed, _reason = entitlements.seat_gate(session, tenant.id)
            # A brand-new tenant has 1 user, and every plan allows at least 3.
            assert allowed is True
        finally:
            session.close()


def test_seat_gate_refuses_at_the_limit():
    """
    Fill the tenant to its plan's seat count, then ask for one more. The gate must refuse.

    The tenant is filled directly rather than through the API so the test does not depend
    on invitation tokens or mail delivery.
    """
    from app import db as _db
    from app import entitlements

    with TestClient(app) as c:
        _register(c, "seats-b@acme.ma", "Seats Co B")
        session = _db.SessionLocal()
        try:
            tenant = session.query(models.Tenant).order_by(
                models.Tenant.created_at.desc()).first()
            plan_id = _plan_for(session, tenant.id)
            cap = _seat_counts()[plan_id]

            existing = session.query(models.User).filter_by(tenant_id=tenant.id).count()
            for i in range(cap - existing):
                session.add(models.User(
                    tenant_id=tenant.id,
                    email=f"filler{i}@seats-b.ma",
                    password_hash="x",
                    role=models.ROLE_CLIENT_MEMBER,
                    is_active=True,
                ))
            session.commit()

            used = session.query(models.User).filter_by(
                tenant_id=tenant.id, is_active=True).count()
            assert used == cap, f"fixture did not reach the cap ({used} vs {cap})"

            allowed, reason = entitlements.seat_gate(session, tenant.id)
            assert allowed is False, (
                "the seat gate allowed a member past the paid limit"
            )
            assert reason, "a refusal must carry a reason the admin can act on"
        finally:
            session.close()


def test_inactive_users_do_not_consume_seats():
    """
    Offboarding must free capacity, or a customer has to buy seats to replace leavers.
    """
    from app import db as _db
    from app import entitlements

    with TestClient(app) as c:
        _register(c, "seats-c@acme.ma", "Seats Co C")
        session = _db.SessionLocal()
        try:
            tenant = session.query(models.Tenant).order_by(
                models.Tenant.created_at.desc()).first()
            plan_id = _plan_for(session, tenant.id)
            cap = _seat_counts()[plan_id]

            existing = session.query(models.User).filter_by(tenant_id=tenant.id).count()
            for i in range(cap - existing):
                session.add(models.User(
                    tenant_id=tenant.id,
                    email=f"gone{i}@seats-c.ma",
                    password_hash="x",
                    role=models.ROLE_CLIENT_MEMBER,
                    is_active=False,   # deactivated
                ))
            session.commit()

            allowed, _reason = entitlements.seat_gate(session, tenant.id)
            assert allowed is True, (
                "deactivated members were counted as consuming seats"
            )
        finally:
            session.close()


# ────────────────────────────────────────────── door 1: the invite endpoint

def test_invite_is_refused_at_the_seat_limit():
    from app import db as _db

    with TestClient(app) as c:
        h = _register(c, "seats-d@acme.ma", "Seats Co D")
        session = _db.SessionLocal()
        try:
            tenant = session.query(models.Tenant).order_by(
                models.Tenant.created_at.desc()).first()
            plan_id = _plan_for(session, tenant.id)
            cap = _seat_counts()[plan_id]
            existing = session.query(models.User).filter_by(tenant_id=tenant.id).count()
            for i in range(cap - existing):
                session.add(models.User(
                    tenant_id=tenant.id,
                    email=f"full{i}@seats-d.ma",
                    password_hash="x",
                    role=models.ROLE_CLIENT_MEMBER,
                    is_active=True,
                ))
            session.commit()
            tenant_id = tenant.id
        finally:
            session.close()

        r = c.post("/api/security-center/members/invite", headers=h,
                   json={"email": "one-too-many@seats-d.ma", "role": "employee"})
        assert r.status_code == 402, (
            f"invite past the seat limit returned {r.status_code}, expected 402; "
            "the plan limit is advertised but not applied"
        )
        # And no user was created.
        session = _db.SessionLocal()
        try:
            created = session.query(models.User).filter_by(
                tenant_id=tenant_id, email="one-too-many@seats-d.ma").first()
            assert created is None, "the refused invite still created a user"
        finally:
            session.close()


# ─────────────────────────────────────────────── door 2: SCIM provisioning

def test_scim_create_is_refused_at_the_seat_limit():
    """
    The door a customer does not think about. An IdP pushing users must hit the same limit,
    or connecting Okta silently voids the plan.
    """
    from app import db as _db

    with TestClient(app) as c:
        h = _register(c, "seats-e@acme.ma", "Seats Co E")

        session = _db.SessionLocal()
        try:
            tenant = session.query(models.Tenant).order_by(
                models.Tenant.created_at.desc()).first()
            tenant_id = tenant.id
            plan_id = _plan_for(session, tenant_id)
            cap = _seat_counts()[plan_id]
        finally:
            session.close()

        # Mint a SCIM token through the product's own endpoint.
        tok = c.post("/api/identity/scim/tokens", headers=h, json={"label": "test"})
        assert tok.status_code in (200, 201), tok.text
        raw = tok.json().get("token") or tok.json().get("value")
        assert raw, f"no token in response: {tok.json()}"

        # Fill the tenant to the cap.
        session = _db.SessionLocal()
        try:
            existing = session.query(models.User).filter_by(tenant_id=tenant_id).count()
            for i in range(cap - existing):
                session.add(models.User(
                    tenant_id=tenant_id,
                    email=f"scimfill{i}@seats-e.ma",
                    password_hash="x",
                    role=models.ROLE_CLIENT_MEMBER,
                    is_active=True,
                ))
            session.commit()
        finally:
            session.close()

        r = c.post(
            "/scim/v2/Users",
            headers={"Authorization": "Bearer " + raw,
                     "Content-Type": "application/scim+json"},
            json={
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "over-limit@seats-e.ma",
                "emails": [{"value": "over-limit@seats-e.ma", "primary": True}],
                "active": True,
            },
        )
        assert r.status_code == 403, (
            f"SCIM provisioning past the seat limit returned {r.status_code}, expected 403"
        )
        body = r.json()
        assert body.get("scimType") == "tooMany", (
            "the refusal must use SCIM's own error envelope so an IdP can interpret it "
            f"instead of retrying; got {body}"
        )
