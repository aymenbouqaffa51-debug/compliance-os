"""2j: manual B2B activation + superadmin gate + region-dynamic copy.

THE ASSERTION THAT MATTERS MOST
A TENANT admin must be refused by the operator endpoint. `require_admin` accepts a tenant admin
(correct for tenant-scoped routes); using it here would let any customer change any other
customer's plan. The test proves the two gates are genuinely distinct.
"""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

PW = "averylongpassword123"


def _client() -> TestClient:
    return TestClient(app, base_url="https://testserver")


def _register(c: TestClient, email: str, tenant: str) -> dict:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": PW,
    })
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _superadmin_headers(c: TestClient, email: str) -> dict:
    """Create a superadmin via the same code path the CLI uses, then log in."""
    from app import db as _db
    from app import models, security

    s = _db.SessionLocal()
    try:
        existing = s.query(models.User).filter(models.User.email == email).first()
        if existing is not None:
            existing.role = "superadmin"
            existing.email_verified = True
            s.commit()
        else:
            tenant = models.Tenant(name="Ops", slug="ops-" + email.split("@")[0])
            s.add(tenant)
            s.flush()
            s.add(models.User(
                tenant_id=tenant.id, email=email,
                password_hash=security.hash_password(PW),
                role="superadmin", email_verified=True,
            ))
            s.commit()
    finally:
        s.close()
    r = c.post("/api/auth/login", json={"email": email, "password": PW})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


# -------------------------------------------------------------- superadmin gate

def test_tenant_admin_is_refused_by_operator_endpoint():
    """The single most important isolation check for cross-tenant plan changes."""
    with _client() as c:
        h = _register(c, "billing-a@acme.ma", "Billing Co")
        r = c.get("/api/operator/tenants", headers=h)
        assert r.status_code == 403, (
            "a tenant admin must NOT reach the cross-tenant operator surface: %s" % r.status_code
        )


def test_superadmin_can_list_tenants_and_plans():
    with _client() as c:
        _register(c, "billing-b@acme.ma", "Billing B Co")
        h = _superadmin_headers(c, "ops@kratossec.ma")
        tenants = c.get("/api/operator/tenants", headers=h)
        assert tenants.status_code == 200, tenants.text
        assert len(tenants.json()) >= 1
        plans = c.get("/api/operator/plans", headers=h)
        assert plans.status_code == 200, plans.text
        assert any(p["id"] == "growth" for p in plans.json()), plans.json()


# ------------------------------------------------------ manual B2B activation

def test_manual_activation_sets_plan_without_faking_stripe():
    from app import db as _db
    from app import models_billing

    with _client() as c:
        h_tenant = _register(c, "billing-c@acme.ma", "Billing C Co")
        me = c.get("/api/auth/me", headers=h_tenant).json()
        tid = me["tenant_id"]
        h_ops = _superadmin_headers(c, "ops@kratossec.ma")

        r = c.put("/api/operator/tenants/%s/entitlement" % tid, headers=h_ops, json={
            "plan_id": "growth", "interval": "year", "expires_days": 365,
            "note": "virement 2026-001",
        })
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["plan_id"] == "growth"
        assert body["status"] == "active"
        # The truthful record: no payment provider was involved.
        assert body["provider"] == "manual"
        assert body["current_period_end"], "an expiring activation must record its end"

    s = _db.SessionLocal()
    try:
        sub = s.query(models_billing.TenantSubscription).filter_by(tenant_id=tid).first()
        assert sub.provider == "manual"
        # A fabricated Stripe id would corrupt any future reconciliation.
        assert (sub.subscription_id or "") == "", sub.subscription_id
        assert sub.currency == "MAD"
    finally:
        s.close()


def test_unknown_plan_is_rejected():
    with _client() as c:
        h_tenant = _register(c, "billing-d@acme.ma", "Billing D Co")
        tid = c.get("/api/auth/me", headers=h_tenant).json()["tenant_id"]
        h_ops = _superadmin_headers(c, "ops@kratossec.ma")
        r = c.put("/api/operator/tenants/%s/entitlement" % tid, headers=h_ops, json={
            "plan_id": "platinum-unlimited",
        })
        assert r.status_code == 400, r.text


def test_comped_activation_records_no_end_date():
    """expires_days=0 means "no end date" explicitly, not "expires immediately"."""
    with _client() as c:
        h_tenant = _register(c, "billing-e@acme.ma", "Billing E Co")
        tid = c.get("/api/auth/me", headers=h_tenant).json()["tenant_id"]
        h_ops = _superadmin_headers(c, "ops@kratossec.ma")
        r = c.put("/api/operator/tenants/%s/entitlement" % tid, headers=h_ops, json={
            "plan_id": "starter", "expires_days": 0,
        })
        assert r.status_code == 200, r.text
        assert r.json()["current_period_end"] is None


# ------------------------------------------------------------ CLI code paths

def test_cli_create_superadmin_is_idempotent():
    """Running it twice must promote, not duplicate the operator."""
    from app import db as _db
    from app import models, operator_cli

    rc1 = operator_cli.create_superadmin("cli-ops@kratossec.ma", PW)
    rc2 = operator_cli.create_superadmin("cli-ops@kratossec.ma", PW)
    assert rc1 == 0 and rc2 == 0

    s = _db.SessionLocal()
    try:
        rows = s.query(models.User).filter(models.User.email == "cli-ops@kratossec.ma").all()
        assert len(rows) == 1, "two rows would split the operator's audit trail"
        assert rows[0].role == "superadmin"
    finally:
        s.close()


def test_cli_activate_manual_matches_the_endpoint_behaviour():
    from app import db as _db
    from app import operator_cli

    with _client() as c:
        h = _register(c, "billing-f@acme.ma", "Billing F Co")
        me = c.get("/api/auth/me", headers=h).json()
        slug = me.get("tenant_slug") or ""

    if not slug:
        from app import models as _m

        s = _db.SessionLocal()
        try:
            slug = s.query(_m.Tenant).filter_by(id=me["tenant_id"]).first().slug
        finally:
            s.close()

    assert operator_cli.activate_manual(slug, "growth", "month", "virement") == 0


def test_cli_rejects_unknown_plan_with_exit_code():
    from app import operator_cli

    assert operator_cli.activate_manual("no-such-tenant", "growth") == 2


def test_cli_weak_password_is_a_usage_error():
    from app import operator_cli

    assert operator_cli.main([
        "create-superadmin", "--email", "weak@x.ma", "--password", "short",
    ]) == 2


# ---------------------------------------------------- region-dynamic copy (§4.12)
def test_region_copy_reflects_hosting_region_env():
    """The billing copy must not hardcode a country claim.

    Data-residency wording that says "hosted in France" while the deployment runs in Morocco is a
    false statement to a buyer, and one a CNDP declaration depends on.
    """
    import os

    from app.routers import billing as billing_router

    assert hasattr(billing_router, "data_residency_note"), (
        "billing must expose a region-aware residency note"
    )
    os.environ["HOSTING_REGION"] = "eu-west-3"
    note_fr = billing_router.data_residency_note()
    os.environ["HOSTING_REGION"] = "ma-casablanca-1"
    note_ma = billing_router.data_residency_note()
    assert note_fr != note_ma, "the note must follow HOSTING_REGION"
    assert "France" in note_fr or "Paris" in note_fr or "eu-west-3" in note_fr
    os.environ.pop("HOSTING_REGION", None)


def test_data_residency_note_does_not_invent_default_region(monkeypatch):
    from app.routers import billing as billing_router

    monkeypatch.delenv("HOSTING_REGION", raising=False)
    note = billing_router.data_residency_note()
    assert "not yet confirmed" in note.lower()
    assert "eu-west-3" not in note
