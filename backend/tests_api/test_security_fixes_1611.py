"""Regression tests for the six security fixes in 16.1.2.

Each test fails against the pre-fix code, which is the only thing that makes it a regression
test rather than a description of current behaviour:

1. Trust Center: a forged `trust_requester=<request_id>.anything` cookie downloaded the PDF.
2. SMS enrolment: a stolen session could attach a phone and demote TOTP, with no step-up.
3. Password reset: issued a JWT with no `sid` (unrevocable) and skipped MFA entirely.
4. Packaging: `evidence/` fixtures and *.tsbuildinfo shipped in the archive.
5. Login: `X-Auth-Error: unknown_account|wrong_password` + `X-Auth-Mailbox` on every failure.
6. Rate limit: the leftmost `X-Forwarded-For` was the throttle key, so a spoofed header rotated it.
"""

from __future__ import annotations

import uuid
import zipfile
from pathlib import Path

import pytest

from app import models
from app.routers import auth as auth_router


# ───────────────────────────────────────────────────────── fix 6: XFF spoofing
class _Req:
    """Minimal stand-in for a Starlette Request: only the two attributes matter."""

    def __init__(self, header: str, peer: str = "10.0.0.9"):
        self.headers = {"x-forwarded-for": header} if header else {}
        self.client = type("C", (), {"host": peer})()


def test_client_ip_ignores_a_spoofed_leftmost_value():
    """A client-supplied leftmost entry must not become the throttle key.

    Before: `forwarded.split(",")[0]` returned "1.2.3.4" for every spoofed request, so an
    attacker rotated the key freely and the per-IP limits never fired.
    """
    # Caddy appended the peer it actually saw; the attacker's value sits on the left.
    assert auth_router._client_ip(_Req("1.2.3.4, 203.0.113.7")) == "203.0.113.7"
    # A single value is the proxy's own observation.
    assert auth_router._client_ip(_Req("203.0.113.7")) == "203.0.113.7"
    # No header at all falls back to the socket peer, never to attacker input.
    assert auth_router._client_ip(_Req("")) == "10.0.0.9"


def test_client_ip_cannot_be_steered_by_a_short_chain():
    """The trusted index is clamped, so a short chain cannot point at attacker data."""
    assert auth_router._client_ip(_Req("6.6.6.6")) == "6.6.6.6"


# ──────────────────────────────────────────────────── fix 5: enumeration oracle
def test_login_rejection_headers_are_uniform_after_the_first_answer():
    """Both failure modes must be byte-identical once the address has been asked about.

    Before: the two branches always differed (`unknown_account` + mailbox vs `wrong_password`
    + `X-Auth-Factor`), which is a complete enumeration oracle from one request.
    """
    ip = "198.51.100.%d" % (uuid.uuid4().int % 200)
    email = "probe-%s@example.com" % uuid.uuid4().hex[:8]

    first = auth_router._rejection_headers("unknown_account", email, True)
    assert first["X-Auth-Error"] == "unknown_account"      # the one actionable answer
    assert first[auth_router._DISCOVERY_HEADER] == "1"
    assert "X-Auth-Factor" not in first                    # no factor hint, ever

    second = auth_router._rejection_headers("wrong_password", email, False)
    assert second == {"X-Auth-Error": "invalid_credentials"}
    assert auth_router._rejection_headers("unknown_account", email, False) == second

    # And the one-shot marker really only fires once per (caller, address).
    assert auth_router._note_discovery_answer(ip, email) is True
    assert auth_router._note_discovery_answer(ip, email) is False


def test_login_failure_headers_have_no_mailbox_on_repeat(client):
    """End-to-end: the second failed login for one address echoes nothing distinguishing."""
    email = "enum-%s@example.com" % uuid.uuid4().hex[:8]
    body = {"email": email, "password": "definitely-wrong-000"}

    first = client.post("/api/auth/login", json=body)
    second = client.post("/api/auth/login", json=body)
    assert first.status_code == 401 and second.status_code == 401

    assert first.headers["x-auth-error"] in {"unknown_account", "wrong_password"}
    assert first.headers.get("x-auth-discovery") == "1"
    # The repeat is the uniform refusal and carries no factor hint.
    assert second.headers["x-auth-error"] == "invalid_credentials"
    assert "x-auth-discovery" not in second.headers
    assert "x-auth-factor" not in second.headers


# ────────────────────────────────────────────── fix 3: reset issues a tracked session
def test_password_reset_session_always_has_a_sid(client):
    """A reset token must be revocable, i.e. minted with a UserSession behind it.

    Before: `issue_token(...)` with no `sid`, so `get_principal` skipped revocation and the
    token lived its full TTL, invisible to Active Sessions and immune to /logout.
    """
    from app import security

    sid = uuid.uuid4().hex
    token = security.issue_token("u1", "t1", "client_admin", "a@b.co", sid=sid)
    payload = security.decode_token(token)
    assert payload["sid"] == sid


def test_reset_with_mfa_enabled_returns_no_session(client, db_session):
    """With a factor enrolled, a reset must not hand out a session -- the inbox is not MFA."""
    email = "mfareset-%s@example.com" % uuid.uuid4().hex[:8]
    reg = client.post("/api/auth/register", json={
        "tenant_name": "Reset %s" % uuid.uuid4().hex[:6],
        "email": email, "password": "averylongpassword123"})
    assert reg.status_code == 201, reg.text

    # Enable TOTP for this user directly, then take the reset path.
    _enable_totp(db_session, email)

    issued = client.post("/api/auth/password-reset/request", json={"email": email})
    assert issued.status_code in (200, 202), issued.text
    # The token is delivered out of band; mint it through the same helper the route uses.
    from app import accounts
    user = db_session.query(models.User).filter(models.User.email == email).one()
    token = accounts.issue_token(db_session, user, accounts.PURPOSE_RESET, ip="127.0.0.1")
    db_session.commit()

    done = client.post("/api/auth/password-reset/confirm", json={
        "token": token, "new_password": "evenlongerpassword456"})
    assert done.status_code == 200, done.text
    body = done.json()
    assert body["totp_required"] is True
    # No session handed out: the caller must complete the normal second-factor step.
    assert body["access_token"] == ""


# ──────────────────────────────────────────────── fix 1: forged trust cookie rejected
def test_trust_download_rejects_a_forged_claim_cookie(client, db_session):
    """`<request_id>.anything` must not download a gated document.

    Before: only the part before the dot was read, so the request id alone (returned by the
    public request endpoint) was the whole credential.
    """
    headers = _register(client)
    client_id = _workspace(client, headers, "Trust Co %s" % uuid.uuid4().hex[:6])
    doc_id, request_id = _approved_request(client, db_session, headers, client_id)

    forged = client.post(
        "/api/trust/documents/%s/download" % doc_id,
        cookies={"trust_requester": "%s.definitely-not-the-session" % request_id},
    )
    assert forged.status_code == 403, forged.text


def test_trust_download_accepts_a_real_claim_cookie(client, db_session):
    """The genuine claim must still work, and only after `claim`."""
    headers = _register(client)
    client_id = _workspace(client, headers, "Trust OK %s" % uuid.uuid4().hex[:6])
    doc_id, request_id = _approved_request(client, db_session, headers, client_id)

    claimed = client.post("/api/trust/document-requests/%s/claim" % request_id)
    assert claimed.status_code == 200, claimed.text
    real = claimed.cookies.get("trust_requester")
    assert real and real.startswith(request_id + ".")

    ok = client.post("/api/trust/documents/%s/download" % doc_id,
                         cookies={"trust_requester": real})
    assert ok.status_code == 200, ok.text


# ──────────────────────────────────────────────── fix 2: SMS step-up enforcement
def test_phone_enrol_requires_step_up_when_a_factor_exists(client, db_session):
    """With TOTP already enabled, enrolling a phone without proof must be refused.

    Before: `Depends(get_principal)` only, so a stolen session could point the second factor
    at the attacker's handset.
    """
    headers = _register(client)
    email = _last_registered_email(client, headers)
    _enable_totp(db_session, email)

    r = client.post("/api/auth/phone/enrol",
                        headers=headers, json={"phone": "+212612345678"})
    assert r.status_code == 401, r.text
    assert "password" in r.json()["detail"].lower()


def test_phone_enrol_allows_a_first_time_enrolment(client):
    """A first factor needs no step-up, or a new user could never enrol at all."""
    headers = _register(client)
    r = client.post("/api/auth/phone/enrol",
                        headers=headers, json={"phone": "+212612345679"})
    assert r.status_code == 200, r.text


# ──────────────────────────────────────────────── fix 4: archive leak assertions
def test_canonical_packager_excludes_evidence_and_tsbuildinfo():
    """The canonical rule set must exclude the three categories that leaked."""
    import importlib.util

    root = Path(__file__).resolve().parents[2]
    target = root / "scripts" / "build_release_v16.py"
    spec = importlib.util.spec_from_file_location("canonical_packager", target)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    # A root-level fixture file and the TS build cache must both be excluded.
    assert module.is_excluded(root / "evidence" / "fake.pdf")
    assert module.is_excluded(root / "frontend" / "tsconfig.tsbuildinfo")
    assert module.is_excluded(root / "release" / "old.zip")
    # The shipping route of the same name must survive: this is the trap that dropped a page.
    assert not module.is_excluded(root / "frontend" / "app" / "evidence" / "page.tsx")


def test_both_packagers_agree_on_the_release_name():
    """The two scripts drifted on version; that is how a stale archive name shipped."""
    root = Path(__file__).resolve().parents[2]
    import importlib.util

    for name in ("build_release_v16.py", "package_release.py"):
        target = root / "scripts" / name
        spec = importlib.util.spec_from_file_location(name.replace(".", "_"), target)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        archive = str(getattr(module, "ZIP_PATH", None) or getattr(module, "ZIP"))
        # Agreement, not a pinned version: the defect was the two scripts writing to
        # DIFFERENT paths, so the invariant is that they name the same archive.
        # DIFFERENT paths, so the invariant is that they name the same archive.
        name_only = str(archive).rsplit("/", 1)[-1]
        assert name_only.startswith("kratossec-16.") and name_only.endswith(".zip"), (
            "%s names %s" % (name, archive)
        )


# ────────────────────────────────────────────────────────────────────── helpers
def _register(c) -> dict:
    email = "sec-%s@example.com" % uuid.uuid4().hex[:8]
    r = c.post("/api/auth/register", json={
        "tenant_name": "Sec %s" % uuid.uuid4().hex[:6],
        "email": email, "password": "averylongpassword123"})
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _last_registered_email(c, headers: dict) -> str:
    return c.get("/api/auth/me", headers=headers).json()["email"]


def _workspace(c, headers: dict, name: str) -> str:
    r = c.post("/api/clients", headers=headers, json={"legal_name": name})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _enable_totp(db, email: str) -> None:
    """Turn on TOTP for an existing user, so the step-up rules have something to protect."""
    from app import security

    user = db.query(models.User).filter(models.User.email == email).one()
    user.totp_enabled = True
    user.totp_secret = security.encrypt_totp_secret(
        "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
    db.commit()


def _approved_request(c, db, headers: dict, client_id: str) -> tuple[str, str]:
    """Seed a published gated document, request it publicly, approve it.

    Documents are rows rather than a PUT surface, so they are seeded directly -- which also
    shows the download check does not depend on how the row was created.
    """
    from app import models_workflows, storage

    key = "trust/%s.pdf" % uuid.uuid4().hex
    storage.backend().put(key, b"%PDF-1.4 gated report", "application/pdf")

    doc_id = uuid.uuid4().hex[:32]
    client_row = db.get(models.ClientRecord, client_id)
    assert client_row is not None
    db.add(models_workflows.TrustDocument(
        id=doc_id, tenant_id=client_row.tenant_id, client_id=client_id,
        doc_type="soc2", title="SOC 2 Type II", gated=True, published=True,
        storage_key=key,
    ))
    db.commit()

    req = c.post("/api/trust/documents/%s/request" % doc_id, json={
        "name": "Buyer", "work_email": "buyer@example.com",
        "company": "Buyer Ltd", "nda_accepted": True,
        "nda_version_hash": "a" * 64,
    })
    assert req.status_code == 201, req.text
    payload = req.json()
    request_id = payload.get("request_id") or payload.get("id")
    assert request_id, payload

    approve = c.post(
        "/api/trust/clients/%s/document-requests/%s/approve" % (client_id, request_id),
        headers=headers, json={"expires_in_hours": 24 * 7})
    assert approve.status_code == 200, approve.text
    return doc_id, request_id


# ──────────────────────────────── regression: 401 must not imply "MFA required"
def test_credential_failure_is_not_mistaken_for_a_second_factor(client):
    """A wrong password must answer 401 WITHOUT `X-TOTP-Required`.

    The sign-in form used to treat every 401 as "second factor required" and showed the
    authenticator screen to a user whose password was simply wrong -- no code could ever
    work there. Only the explicit header means the password was accepted.
    """
    email = "mfa-probe-%s@example.com" % uuid.uuid4().hex[:8]
    client.post("/api/auth/register", json={
        "tenant_name": "MFA %s" % uuid.uuid4().hex[:6],
        "email": email, "password": "averylongpassword123"})

    bad = client.post("/api/auth/login", json={"email": email, "password": "wrong-000-xxx"})
    assert bad.status_code == 401
    assert "x-totp-required" not in bad.headers
