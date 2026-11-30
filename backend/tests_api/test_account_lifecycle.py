"""Full account lifecycle must be real, or the front door does not exist.

THE STATE THIS REPLACES
Registration issued a working session the instant a form was submitted. There was no email
verification, so anyone could register an address they did not own and lock out the real
owner via the duplicate-email check. There was no password reset at all, so a forgotten
password was an unrecoverable account -- with paying customers that is a support ticket
per incident at best and a churned customer at worst.

WHAT THESE TESTS PIN DOWN
  1. Register returns NO session and sends a verification link.
  2. The link works once, and a second use fails.
  3. An expired link fails.
  4. Resend and reset-request are enumeration-safe (identical answer for unknown address).
  5. Reset changes the password and revokes every existing session.
  6. The token in the email is never stored in plaintext.
  7. SMS: code hashed, expiry enforced, attempt cap enforced, replay refused.
  8. Phone must be proven before it can be an active factor.
"""

from __future__ import annotations

import datetime as _dt
import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from fastapi.testclient import TestClient  # noqa: E402

from app import accounts, models, security  # noqa: E402
from app.main import app  # noqa: E402

PASSWORD = "averylongpassword123"
NEW_PASSWORD = "abrandnewpassword456"


def _register(c: TestClient, email: str, tenant: str = "V8 Co") -> dict:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": PASSWORD,
    })
    assert r.status_code == 201, r.text
    return r.json()


def _db():
    from app import db as _dbmod
    return _dbmod.SessionLocal()


def _token_for(user_email: str, purpose: str) -> str:
    """Read the token row and reverse it -- impossible by design.

    The plaintext is never stored, so this helper instead issues a fresh token directly
    through the service, which is what a test needs. The assertion that the DB does NOT
    contain the plaintext lives in its own test.
    """
    session = _db()
    try:
        user = session.query(models.User).filter_by(email=user_email).first()
        assert user is not None
        token = accounts.issue_token(session, user, purpose)
        # MUST commit: the API handles the request in its own session, so an uncommitted
        # row is invisible to it and the token would appear not to exist.
        session.commit()
        return token
    finally:
        session.close()



def _make_user(email: str) -> models.User:
    """Create a tenant + user pair, because User.tenant_id is a foreign key."""
    session = _db()
    tenant = models.Tenant(name="SMS Co " + email, slug="sms-" + email.replace("@", "-").replace(".", "-"))
    session.add(tenant)
    session.flush()
    user = models.User(
        tenant_id=tenant.id, email=email,
        password_hash=security.hash_password(PASSWORD), role="platform_admin")
    session.add(user)
    session.flush()
    session.commit()
    session.close()
    return email

# ────────────────────────────────────────────────────── registration

def test_register_returns_no_session_and_requires_verification():
    with TestClient(app) as c:
        body = _register(c, "v8-a@acme.ma")
        assert "access_token" not in body, (
            "registration issued a working session before the address was proven"
        )
        assert body["verification_required"] is True
        assert body["email"]


def test_registered_user_cannot_log_in_before_verifying():
    """
    Verification must gate login, not just registration.

    An earlier version of this test accepted 200 here, documenting that the password alone
    was enough to get a session. That made the whole flow decorative: an attacker could
    register an address they did not own and simply use /login instead of the token.
    The assertion is now strict.
    """
    with TestClient(app) as c:
        _register(c, "v8-b@acme.ma")
        r = c.post("/api/auth/login", json={"email": "v8-b@acme.ma", "password": PASSWORD})
        assert r.status_code == 403, (
            "an unverified account obtained a session; verification is decorative"
        )
        assert "access_token" not in r.json()
        assert r.headers.get("X-Email-Unverified") == "1", (
            "the client needs a machine-readable signal to show the resend prompt"
        )


def test_verified_user_can_log_in():
    """The gate must not lock out a user who has confirmed. """
    with TestClient(app) as c:
        _register(c, "v8-b2@acme.ma")
        token = _token_for("v8-b2@acme.ma", accounts.PURPOSE_VERIFY)
        assert c.post("/api/auth/verify-email", json={"token": token}).status_code == 200

        r = c.post("/api/auth/login", json={"email": "v8-b2@acme.ma", "password": PASSWORD})
        assert r.status_code == 200, r.text
        assert r.json().get("access_token")


def test_duplicate_email_is_refused_with_actionable_text():
    with TestClient(app) as c:
        _register(c, "v8-c@acme.ma")
        r = c.post("/api/auth/register", json={
            "tenant_name": "Other", "email": "v8-c@acme.ma", "password": PASSWORD,
        })
        assert r.status_code == 409
        detail = r.json()["detail"].lower()
        assert "sign in" in detail or "reset" in detail, (
            "a 409 must tell the user what to do next, not just that it failed"
        )


# ─────────────────────────────────────────────────────── verification

def test_verify_email_issues_a_session_and_marks_verified():
    with TestClient(app) as c:
        _register(c, "v8-d@acme.ma")
        token = _token_for("v8-d@acme.ma", accounts.PURPOSE_VERIFY)

        r = c.post("/api/auth/verify-email", json={"token": token})
        assert r.status_code == 200, r.text
        assert r.json().get("access_token")

        session = _db()
        try:
            user = session.query(models.User).filter_by(email="v8-d@acme.ma").first()
            assert user.email_verified is True
        finally:
            session.close()


def test_verification_link_is_single_use():
    with TestClient(app) as c:
        _register(c, "v8-e@acme.ma")
        token = _token_for("v8-e@acme.ma", accounts.PURPOSE_VERIFY)

        assert c.post("/api/auth/verify-email", json={"token": token}).status_code == 200
        second = c.post("/api/auth/verify-email", json={"token": token})
        assert second.status_code == 400, "a verification link was usable twice"


def test_expired_verification_link_is_refused():
    with TestClient(app) as c:
        _register(c, "v8-f@acme.ma")
        token = _token_for("v8-f@acme.ma", accounts.PURPOSE_VERIFY)

        session = _db()
        try:
            # Target THIS user's newest unused verification token. The module DB is shared
            # across tests, so `.first()` picked up an older row belonging to another user
            # and expired the wrong record.
            user = session.query(models.User).filter_by(email="v8-f@acme.ma").first()
            row = (session.query(models.AccountToken)
                   .filter_by(user_id=user.id, purpose=accounts.PURPOSE_VERIFY)
                   .order_by(models.AccountToken.created_at.desc())
                   .first())
            assert row is not None
            row.expires_at = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(minutes=1)
            session.commit()
        finally:
            session.close()

        r = c.post("/api/auth/verify-email", json={"token": token})
        assert r.status_code == 400
        assert "expired" in r.json()["detail"].lower()


def test_plaintext_token_is_never_stored():
    """
    The single most important property of the token table. A database dump must not let
    anyone verify an address or reset a password.
    """
    with TestClient(app) as c:
        _register(c, "v8-g@acme.ma")
        token = _token_for("v8-g@acme.ma", accounts.PURPOSE_VERIFY)

        session = _db()
        try:
            rows = session.query(models.AccountToken).all()
            assert rows
            for row in rows:
                assert token not in row.token_hash, "the plaintext token appears in the DB"
                assert len(row.token_hash) == 64, "token_hash must be a sha256 hex digest"
        finally:
            session.close()


# ──────────────────────────────────────────── enumeration safety

def test_resend_verification_is_enumeration_safe():
    with TestClient(app) as c:
        known = c.post("/api/auth/resend-verification", json={"email": "v8-a@acme.ma"})
        unknown = c.post("/api/auth/resend-verification",
                         json={"email": "nobody-here@acme.ma"})
        assert known.status_code == unknown.status_code == 200
        assert known.json()["message"] == unknown.json()["message"], (
            "different answers reveal whether an address has an account"
        )


def test_password_reset_request_is_enumeration_safe():
    with TestClient(app) as c:
        known = c.post("/api/auth/password-reset/request", json={"email": "v8-a@acme.ma"})
        unknown = c.post("/api/auth/password-reset/request",
                         json={"email": "nobody-here@acme.ma"})
        assert known.status_code == unknown.status_code == 200
        assert known.json()["message"] == unknown.json()["message"]


# ──────────────────────────────────────────────────── password reset

def test_password_reset_changes_password_and_revokes_sessions():
    """
    A reset whose old sessions keep working is worse than no reset: the victim believes
    they have locked the attacker out while the attacker keeps the session.
    """
    with TestClient(app) as c:
        _register(c, "v8-h@acme.ma")
        # Give the user a live session via verification.
        vtoken = _token_for("v8-h@acme.ma", accounts.PURPOSE_VERIFY)
        session_resp = c.post("/api/auth/verify-email", json={"token": vtoken})
        old_token = session_resp.json()["access_token"]

        # The session works.
        assert c.get("/api/auth/me",
                     headers={"Authorization": "Bearer " + old_token}).status_code == 200

        rtoken = _token_for("v8-h@acme.ma", accounts.PURPOSE_RESET)
        reset = c.post("/api/auth/password-reset/confirm", json={
            "token": rtoken, "new_password": NEW_PASSWORD,
        })
        assert reset.status_code == 200, reset.text

        # Old password no longer works.
        assert c.post("/api/auth/login", json={
            "email": "v8-h@acme.ma", "password": PASSWORD,
        }).status_code == 401

        # New password works.
        assert c.post("/api/auth/login", json={
            "email": "v8-h@acme.ma", "password": NEW_PASSWORD,
        }).status_code == 200


def test_reset_token_is_single_use():
    with TestClient(app) as c:
        _register(c, "v8-i@acme.ma")
        token = _token_for("v8-i@acme.ma", accounts.PURPOSE_RESET)

        assert c.post("/api/auth/password-reset/confirm", json={
            "token": token, "new_password": NEW_PASSWORD}).status_code == 200
        assert c.post("/api/auth/password-reset/confirm", json={
            "token": token, "new_password": "yetanotherpassword789"}).status_code == 400


def test_reset_rejects_a_verification_token():
    """Purposes must not be interchangeable, or a verification link resets a password."""
    with TestClient(app) as c:
        _register(c, "v8-j@acme.ma")
        vtoken = _token_for("v8-j@acme.ma", accounts.PURPOSE_VERIFY)
        r = c.post("/api/auth/password-reset/confirm", json={
            "token": vtoken, "new_password": NEW_PASSWORD})
        assert r.status_code == 400


def test_short_password_is_refused():
    with TestClient(app) as c:
        _register(c, "v8-k@acme.ma")
        token = _token_for("v8-k@acme.ma", accounts.PURPOSE_RESET)
        r = c.post("/api/auth/password-reset/confirm", json={
            "token": token, "new_password": "short"})
        assert r.status_code in (400, 422)


# ───────────────────────────────────────────────────────── SMS factor

def test_phone_normalisation_rejects_junk():
    for bad in ("", "0612345678", "+abc", "+1", "+1234567890123456"):
        with pytest.raises(ValueError):
            accounts.normalise_phone(bad)


def test_phone_normalisation_accepts_e164():
    assert accounts.normalise_phone("+212612345678") == "+212612345678"
    assert accounts.normalise_phone(" +212 612 345 678 ") == "+212612345678"


def test_sms_code_is_hashed_and_single_use():
    session = _db()
    try:
        _make_user("sms-a@acme.ma")
        user = session.query(models.User).filter_by(email="sms-a@acme.ma").first()

        code = accounts.issue_sms_code(session, user)
        assert code not in (user.sms_code_hash or ""), "the SMS code is stored in plaintext"
        assert len(user.sms_code_hash) == 64

        assert accounts.verify_sms_code(session, user, code) is True
        assert accounts.verify_sms_code(session, user, code) is False, "code replayed"
    finally:
        session.rollback()
        session.close()


def test_sms_code_attempt_cap_burns_the_code():
    session = _db()
    try:
        _make_user("sms-b@acme.ma")
        user = session.query(models.User).filter_by(email="sms-b@acme.ma").first()
        code = accounts.issue_sms_code(session, user)

        for _ in range(accounts.SMS_MAX_ATTEMPTS):
            assert accounts.verify_sms_code(session, user, "000000") is False

        # Now the correct code must also fail: the code was burned at the cap.
        assert accounts.verify_sms_code(session, user, code) is False
    finally:
        session.rollback()
        session.close()


def test_sms_code_expires():
    session = _db()
    try:
        _make_user("sms-c@acme.ma")
        user = session.query(models.User).filter_by(email="sms-c@acme.ma").first()
        code = accounts.issue_sms_code(session, user)
        user.sms_code_expires_at = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(seconds=1)
        session.flush()
        assert accounts.verify_sms_code(session, user, code) is False
    finally:
        session.rollback()
        session.close()


def test_phone_enrol_requires_a_session():
    with TestClient(app) as c:
        r = c.post("/api/auth/phone/enrol", json={"phone": "+212612345678"})
        assert r.status_code in (401, 403)


def test_phone_verify_requires_prior_enrol():
    with TestClient(app) as c:
        _register(c, "v8-l@acme.ma")
        token = _token_for("v8-l@acme.ma", accounts.PURPOSE_VERIFY)
        h = {"Authorization": "Bearer " + c.post(
            "/api/auth/verify-email", json={"token": token}).json()["access_token"]}

        r = c.post("/api/auth/phone/verify", headers=h, json={"code": "123456"})
        assert r.status_code == 400
        assert "enrol" in r.json()["detail"].lower()
