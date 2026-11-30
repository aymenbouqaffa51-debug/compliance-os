"""Tenant MFA enforcement must be a control, not a message.

THE DEFECT THIS PREVENTS
`Tenant.enforce_mfa` was written by the admin screen and read back only to render a
notice telling administrators that members "will be asked to enrol". Login never
consulted the flag. So a workspace could be configured to require a second factor, show
that policy as active, and issue ordinary single-factor sessions anyway.

WHY THIS IS A P0 IN A COMPLIANCE PRODUCT
The customer's own auditor will read that setting as an operative control. A control that
is displayed but not enforced is a false assurance -- worse than not offering it, because
the policy statement in the customer's ISMS would rest on it.

THE DESIGN UNDER TEST
An enforcing tenant issues login either:
  1. a normal session, for a user who HAS enrolled and supplies a valid code; or
  2. an `MfaEnrolmentRequiredOut` carrying a ten-minute token scoped to `mfa_enrol`,
     for a user who has NOT enrolled.
The scoped token is rejected by `get_principal`, so it cannot reach any other route. That
is what makes hiding the rest of the UI unnecessary.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from fastapi.testclient import TestClient  # noqa: E402

from app import models, security  # noqa: E402
from app.main import app  # noqa: E402

PASSWORD = "averylongpassword123"


def _register(c: TestClient, email: str, tenant: str) -> tuple[dict[str, str], str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": PASSWORD,
    })
    assert r.status_code == 201, r.text
    body = r.json()
    return {"Authorization": "Bearer " + body["access_token"]}, body["tenant_id"]


def _set_enforce(db, tenant_id: str, value: bool) -> None:
    tenant = db.get(models.Tenant, tenant_id)
    assert tenant is not None
    tenant.enforce_mfa = value
    db.commit()


# ─────────────────────────────────────────────── enforcing tenant, not enrolled

def test_enforcing_tenant_denies_a_session_to_unenrolled_user():
    """
    The core assertion. A user in an enforcing workspace must NOT receive an
    access_token before enrolling.
    """
    with TestClient(app) as c:
        _, tid = _register(c, "mfa-a@acme.ma", "MFA Co A")
        from app import db as _db
        session = _db.SessionLocal()
        try:
            _set_enforce(session, tid, True)
        finally:
            session.close()

        r = c.post("/api/auth/login", json={"email": "mfa-a@acme.ma", "password": PASSWORD})
        assert r.status_code == 200, r.text
        body = r.json()

        assert "access_token" not in body, (
            "an unenrolled user in an enforcing tenant received a working session; "
            "the MFA policy is not enforced"
        )
        assert body.get("mfa_enrolment_required") is True
        assert body.get("enrol_token"), "the user must receive a way to enrol"
        assert body.get("token_type") == "mfa_enrol"


def test_enrolment_token_cannot_reach_ordinary_routes():
    """
    The scoped token exists so the user can enrol. If it also worked on /api/clients,
    the enforcement would be a UI prompt rather than a control.
    """
    with TestClient(app) as c:
        _, tid = _register(c, "mfa-b@acme.ma", "MFA Co B")
        from app import db as _db
        session = _db.SessionLocal()
        try:
            _set_enforce(session, tid, True)
        finally:
            session.close()

        login = c.post("/api/auth/login",
                       json={"email": "mfa-b@acme.ma", "password": PASSWORD}).json()
        enrol = {"Authorization": "Bearer " + login["enrol_token"]}

        for path in ("/api/clients", "/api/auth/me", "/api/audit-log"):
            r = c.get(path, headers=enrol)
            assert r.status_code in (401, 403), (
                f"enrolment token reached {path} with {r.status_code}; "
                "a scoped token must not open ordinary routes"
            )


def test_enrolment_token_can_reach_totp_setup():
    """The one thing it must be able to do, or the user is locked out entirely."""
    with TestClient(app) as c:
        _, tid = _register(c, "mfa-c@acme.ma", "MFA Co C")
        from app import db as _db
        session = _db.SessionLocal()
        try:
            _set_enforce(session, tid, True)
        finally:
            session.close()

        login = c.post("/api/auth/login",
                       json={"email": "mfa-c@acme.ma", "password": PASSWORD}).json()
        enrol = {"Authorization": "Bearer " + login["enrol_token"]}

        r = c.post("/api/auth/totp/setup", headers=enrol)
        assert r.status_code == 200, (
            f"enrolment token could not set up TOTP ({r.status_code} {r.text}); "
            "the user would be permanently locked out of an enforcing tenant"
        )
        assert r.json().get("secret")


def test_enrolment_token_cannot_disable_totp():
    """
    A downgrade path would be worse than the original defect: an attacker holding only
    the enrolment credential must not be able to turn the factor OFF.
    """
    with TestClient(app) as c:
        _, tid = _register(c, "mfa-d@acme.ma", "MFA Co D")
        from app import db as _db
        session = _db.SessionLocal()
        try:
            _set_enforce(session, tid, True)
        finally:
            session.close()

        login = c.post("/api/auth/login",
                       json={"email": "mfa-d@acme.ma", "password": PASSWORD}).json()
        enrol = {"Authorization": "Bearer " + login["enrol_token"]}

        r = c.post("/api/auth/totp/disable", headers=enrol, json={})
        assert r.status_code in (401, 403, 422)


# ──────────────────────────────────────────── enforcing tenant, already enrolled

def test_enforcing_tenant_requires_a_valid_code_when_enrolled():
    with TestClient(app) as c:
        h, tid = _register(c, "mfa-e@acme.ma", "MFA Co E")

        # Enrol properly while the policy is still off.
        setup = c.post("/api/auth/totp/setup", headers=h).json()
        secret = setup["secret"]
        _verify_and_activate(c, h, secret)

        from app import db as _db
        session = _db.SessionLocal()
        try:
            _set_enforce(session, tid, True)
        finally:
            session.close()

        # No code -> refused.
        r = c.post("/api/auth/login", json={"email": "mfa-e@acme.ma", "password": PASSWORD})
        assert r.status_code in (401, 403)
        assert "access_token" not in r.json()

        # Valid code -> session.
        code = _totp_now(secret)
        ok = c.post("/api/auth/login", json={
            "email": "mfa-e@acme.ma", "password": PASSWORD, "totp_code": code,
        })
        assert ok.status_code == 200, ok.text
        assert ok.json().get("access_token")


# ─────────────────────────────────────────────── non-enforcing tenant unchanged

def test_non_enforcing_tenant_is_unchanged():
    """The change must not break the default path, which every existing customer uses."""
    with TestClient(app) as c:
        _register(c, "mfa-f@acme.ma", "MFA Co F")
        r = c.post("/api/auth/login", json={"email": "mfa-f@acme.ma", "password": PASSWORD})
        assert r.status_code == 200
        assert r.json().get("access_token"), "permissive tenant must still issue a session"
        assert "mfa_enrolment_required" not in r.json()


# ─────────────────────────────────────────────────────────────────── helpers

def _totp_now(secret: str) -> str:
    """Current TOTP code, using the product's own implementation."""
    import importlib

    try:
        mod = importlib.import_module("pyotp")
        return mod.TOTP(secret).now()
    except Exception:  # noqa: BLE001
        pass
    # Fall back to the app's own verifier-adjacent helper if present.
    for name in ("totp_now", "generate_totp", "current_totp"):
        fn = getattr(security, name, None)
        if callable(fn):
            return fn(secret)
    pytest.skip("no TOTP generator available to compute a live code")


def _verify_and_activate(c: TestClient, h: dict[str, str], secret: str) -> None:
    r = c.post("/api/auth/totp/verify", headers=h, json={"code": _totp_now(secret)})
    assert r.status_code in (200, 204), f"enrolment verify failed: {r.text}"
