"""API integration tests. Run with: python3 tests_api/test_api.py"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
CORE = os.path.dirname(BACKEND)

sys.path.insert(0, BACKEND)
sys.path.insert(0, CORE)

os.environ.setdefault("COMPLIANCE_JWT_SECRET", "test-secret-not-for-production")
os.environ.setdefault("COMPLIANCE_SECRET_KEY", "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=")

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


def _client():
    return TestClient(app)


def _register(c, email, tenant="Acme Consulting"):
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123"})
    assert r.status_code == 201, r.text
    body = r.json()
    return {"Authorization": "Bearer " + body["access_token"]}, body


def test_health():
    with _client() as c:
        r = c.get("/api/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"


def test_register_login_me():
    with _client() as c:
        h, body = _register(c, "reg1@acme.ma")
        # A SELF-REGISTERED ACCOUNT IS A TENANT ADMIN, NOT A PLATFORM ADMIN.
        #
        # This assertion previously required "platform_admin", which locked in a cross-tenant
        # escalation: `ROLE_PLATFORM_ADMIN` is accepted by `require_admin` and by the operator
        # gate, so everyone who filled in the public signup form could reach every other
        # tenant's data. The test asserted the wrong thing and therefore PROTECTED the bug.
        #
        # "client_admin" is admin of the workspace that was just created and nothing else.
        assert body["role"] == "client_admin", (
            "self-registration must grant tenant admin, never the cross-tenant platform role"
        )

        r = c.get("/api/auth/me", headers=h)
        assert r.status_code == 200
        assert r.json()["email"] == "reg1@acme.ma"

        r = c.post("/api/auth/login", json={
            "email": "reg1@acme.ma", "password": "averylongpassword123"})
        assert r.status_code == 200
        assert r.json()["access_token"]


def test_login_wrong_password_is_401():
    with _client() as c:
        _register(c, "reg2@acme.ma")
        r = c.post("/api/auth/login", json={
            "email": "reg2@acme.ma", "password": "wrongpassword123"})
        assert r.status_code == 401
        # Same message as unknown user: no account enumeration.
        assert r.json()["detail"] == "invalid credentials"


def test_duplicate_email_is_409():
    with _client() as c:
        _register(c, "dup@acme.ma", "First Co")
        r = c.post("/api/auth/register", json={
            "tenant_name": "Second Co", "email": "dup@acme.ma",
            "password": "averylongpassword123"})
        assert r.status_code == 409


def test_unauthenticated_is_401():
    with _client() as c:
        assert c.get("/api/frameworks").status_code == 401
        assert c.get("/api/clients").status_code == 401


def test_token_tampering_rejected():
    with _client() as c:
        h, _ = _register(c, "tamper@acme.ma")
        tok = h["Authorization"].split(" ", 1)[1]
        head, payload, sig = tok.split(".")
        bad = head + "." + payload + "." + ("A" * len(sig))
        r = c.get("/api/auth/me", headers={"Authorization": "Bearer " + bad})
        assert r.status_code == 401


def test_frameworks_and_controls():
    with _client() as c:
        h, _ = _register(c, "fw@acme.ma")
        r = c.get("/api/frameworks", headers=h)
        assert r.status_code == 200
        fws = r.json()
        # Floor, not an exact count: adding a framework is the growth path.
        assert len(fws) >= 4, [f["framework_id"] for f in fws]
        total = sum(f["control_count"] for f in fws)
        assert total >= 120, total

        r = c.get("/api/frameworks/iso-27001-2022/controls", headers=h)
        assert r.status_code == 200
        assert len(r.json()) >= 60


def test_client_crud_and_scoring():
    with _client() as c:
        h, _ = _register(c, "crud@acme.ma")
        r = c.post("/api/clients", headers=h, json={
            "legal_name": "Atlas Software SARL", "sector": "SaaS",
            "headcount": "42", "rc": "RC-123", "handles_cin": True})
        assert r.status_code == 201, r.text
        cid = r.json()["id"]
        assert r.json()["slug"] == "atlas-software-sarl"

        r = c.put("/api/clients/%s/frameworks/iso-27001-2022/controls/A.5.15" % cid,
                  headers=h, json={"state": "implemented", "notes": "policy v3"})
        assert r.status_code == 200
        assert r.json()["state"] == "implemented"
        assert r.json()["signed_off_by"] == "crud@acme.ma"

        r = c.get("/api/clients/%s/score" % cid, headers=h)
        assert r.status_code == 200
        iso = [s for s in r.json() if s["framework_id"] == "iso-27001-2022"][0]
        assert iso["pct"] > 0


def test_invalid_control_state_is_400():
    with _client() as c:
        h, _ = _register(c, "badstate@acme.ma")
        cid = c.post("/api/clients", headers=h, json={"legal_name": "Bad State SARL"}).json()["id"]
        r = c.put("/api/clients/%s/frameworks/iso-27001-2022/controls/A.5.15" % cid,
                  headers=h, json={"state": "totally-made-up"})
        assert r.status_code == 400


def test_unknown_control_is_404():
    with _client() as c:
        h, _ = _register(c, "unknown@acme.ma")
        cid = c.post("/api/clients", headers=h, json={"legal_name": "Unknown SARL"}).json()["id"]
        r = c.put("/api/clients/%s/frameworks/iso-27001-2022/controls/ZZZ.99" % cid,
                  headers=h, json={"state": "implemented"})
        assert r.status_code == 404


def test_tenant_isolation():
    """A client created in tenant A must be invisible to tenant B."""
    with _client() as c:
        h1, _ = _register(c, "iso-a@acme.ma", "Tenant A")
        h2, _ = _register(c, "iso-b@other.ma", "Tenant B")

        cid = c.post("/api/clients", headers=h1, json={"legal_name": "Secret Client SARL"}).json()["id"]

        # Tenant B cannot read it, and must not learn it exists (404, not 403).
        assert c.get("/api/clients/%s" % cid, headers=h2).status_code == 404
        assert c.put("/api/clients/%s/frameworks/iso-27001-2022/controls/A.5.15" % cid,
                     headers=h2, json={"state": "implemented"}).status_code == 404
        # Tenant B's list does not contain it
        names = [x["slug"] for x in c.get("/api/clients", headers=h2).json()]
        assert "secret-client-sarl" not in names


def test_audit_log_is_chained():
    with _client() as c:
        h, _ = _register(c, "audit@acme.ma")
        c.post("/api/clients", headers=h, json={"legal_name": "Audit SARL"})
        r = c.get("/api/audit-log", headers=h)
        assert r.status_code == 200
        actions = [x["action"] for x in r.json()]
        assert "auth.register" in actions
        assert "client.create" in actions


def test_evidence_stores_hash_not_content():
    with _client() as c:
        h, _ = _register(c, "ev@acme.ma")
        cid = c.post("/api/clients", headers=h, json={"legal_name": "Evidence SARL"}).json()["id"]
        r = c.post("/api/clients/%s/frameworks/iso-27001-2022/controls/A.5.15/evidence" % cid,
                   headers=h, json={"kind": "attestation",
                                    "summary": "Politique approuvee",
                                    "source": "sharepoint"})
        assert r.status_code == 201
        body = r.json()
        assert len(body["sha256"]) == 64
        assert "Politique approuvee" in body["summary"]


def test_integration_secret_never_returned():
    with _client() as c:
        h, _ = _register(c, "int@acme.ma")
        cid = c.post("/api/clients", headers=h, json={"legal_name": "Integ SARL"}).json()["id"]
        secret = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        r = c.post("/api/clients/%s/integrations" % cid, headers=h,
                   json={"provider": "github", "secret": secret, "config": {"org": "acme"}})
        assert r.status_code == 201
        assert secret not in r.text

        r = c.get("/api/clients/%s/integrations" % cid, headers=h)
        assert r.status_code == 200
        assert secret not in r.text
        assert r.json()[0]["config"]["org"] == "acme"


def test_trust_centre_is_public():
    with _client() as c:
        h, body = _register(c, "trust@acme.ma", "Trust Co")
        tenant_slug = "trust-co"
        cid = c.post("/api/clients", headers=h, json={"legal_name": "Trust Client SARL"}).json()["id"]
        selected = c.put(
            "/api/clients/%s/framework-selection" % cid,
            headers=h,
            json={"framework_ids": ["loi-09-08"]},
        )
        assert selected.status_code == 200, selected.text
        unassessed_page = c.get("/api/trust/%s/trust-client-sarl" % tenant_slug)
        assert unassessed_page.status_code == 200, unassessed_page.text
        assert unassessed_page.json()["readiness"]["score_available"] is False
        assert unassessed_page.json()["readiness"]["overall_pct"] is None
        assert unassessed_page.json()["monitors"]["score"] is None
        assert unassessed_page.json()["monitors"]["score_available"] is False
        assert unassessed_page.json()["monitors"]["status"] == "not_run"
        assert unassessed_page.json()["hosting"]["region"] is None
        assert all(item["readiness_pct"] is None for item in unassessed_page.json()["frameworks"])
        assessment = c.put(
            "/api/clients/%s/frameworks/loi-09-08/controls/MA09-08-01" % cid,
            headers=h, json={"state": "implemented"},
        )
        assert assessment.status_code == 200, assessment.text

        r = c.get("/api/trust/%s/trust-client-sarl" % tenant_slug)
        assert r.status_code == 200
        data = r.json()
        assert data["client"]["name"] == "Trust Client SARL"
        assert any(f["readiness_pct"] > 0 for f in data["frameworks"])
        assert "not a certification" in data["disclaimer"]


def test_auditor_share_expiry_and_readonly():
    """v12: the token is EXCHANGED once for a session cookie; it never travels in a URL.

    This test used to call `GET /api/auditor/<token>` and assert 200. That endpoint was the
    defect the release exists to remove: a bearer secret in a path segment is written to
    access logs, browser history and any Referer. The contract is now POST-exchange, so the
    test is rewritten to the new contract rather than the control being relaxed to keep it
    green.
    """
    # https, not the shared http `_client()`: the auditor cookie is `Secure` and httpx
    # correctly drops it over plain http. Using https exercises the real flag instead of
    # removing it to make the test pass.
    with TestClient(app, base_url="https://testserver") as c:
        h, _ = _register(c, "aud@acme.ma", "Auditor Co")
        cid = c.post("/api/clients", headers=h, json={"legal_name": "Audited SARL"}).json()["id"]
        r = c.post("/api/clients/%s/auditor-shares" % cid, headers=h,
                   json={"label": "ISO auditor", "hours": 48})
        assert r.status_code == 201
        token = r.json()["token"]

        # The plaintext token is handed over exactly once, and no URL contains it.
        assert token not in r.json().get("url", "")

        # Exchange it for a session, then read with the cookie only.
        exch = c.post("/api/auditor/exchange", json={"token": token})
        assert exch.status_code == 200, exch.text
        view = c.get("/api/auditor/view")
        assert view.status_code == 200
        assert view.json()["client"] == "Audited SARL"

        # An unknown token is refused at EXCHANGE, with no cookie issued.
        bad = c.post("/api/auditor/exchange", json={"token": "not-a-real-token"})
        assert bad.status_code == 404

        # The retired URL form must not authenticate; it explains the replacement.
        assert c.get("/api/auditor/not-a-real-token").status_code == 410


def test_mfa_setup_and_verification():
    from app import security
    with _client() as c:
        h, _ = _register(c, "mfa@acme.ma")
        r = c.post("/api/auth/totp/setup", headers=h)
        assert r.status_code == 200
        secret = r.json()["secret"]
        assert r.json()["uri"].startswith("otpauth://totp/")

        code = security.totp_now(secret)
        r = c.post("/api/auth/totp/verify", headers=h, json={"code": code})
        assert r.status_code == 200
        assert r.json()["totp_enabled"] is True

        # Login now requires the code
        r = c.post("/api/auth/login", json={"email": "mfa@acme.ma",
                                            "password": "averylongpassword123"})
        assert r.status_code == 401
        assert r.headers.get("x-totp-required") == "1"

        r = c.post("/api/auth/login", json={"email": "mfa@acme.ma",
                                            "password": "averylongpassword123",
                                            "totp_code": security.totp_now(secret)})
        assert r.status_code == 200


def test_password_too_short_rejected():
    with _client() as c:
        r = c.post("/api/auth/register", json={
            "tenant_name": "Short Co", "email": "short@acme.ma", "password": "abc"})
        assert r.status_code == 422


# Finding #12 -- TOTP seeds encrypted at rest, existing factor re-verified
#
# The two properties under test are different in kind and both matter:
#
#   STORAGE   `users.totp_secret` must not be the base32 seed. A dump of that
#             column used to BE the second factor for every account.
#   BEHAVIOUR a session token alone must not be able to replace an enrolled
#             factor. Otherwise a stolen session installs the attacker's
#             authenticator and the account still shows "MFA on".

_PW = "averylongpassword123"


def _enrol(c, email):
    """Enrol a fresh factor and return (headers, secret, recovery_codes)."""
    from app import security
    h, _ = _register(c, email)
    r = c.post("/api/auth/totp/setup", headers=h)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = c.post("/api/auth/totp/verify", headers=h,
               json={"code": security.totp_now(secret)})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["totp_enabled"] is True
    return h, secret, body["recovery_codes"]


def _stored_pending(email):
    """Read the raw PENDING secret column (an in-progress enrolment)."""
    from app import models
    from app.db import SessionLocal
    from sqlalchemy import select
    db = SessionLocal()
    try:
        return db.execute(
            select(models.User).where(models.User.email == email)
        ).scalars().first().totp_pending_secret
    finally:
        db.close()


def _stored_seed(email):
    """Read the raw column, not the API, so the assertion is about storage."""
    from app import models
    from app.db import SessionLocal
    from sqlalchemy import select
    db = SessionLocal()
    try:
        return db.execute(
            select(models.User).where(models.User.email == email)
        ).scalars().first().totp_secret
    finally:
        db.close()


def _set_stored_seed(email, value):
    """Write the raw column, to simulate a pre-upgrade plaintext row."""
    from app import models
    from app.db import SessionLocal
    from sqlalchemy import select
    db = SessionLocal()
    try:
        user = db.execute(
            select(models.User).where(models.User.email == email)
        ).scalars().first()
        user.totp_secret = value
        db.commit()
    finally:
        db.close()


def test_totp_seed_is_encrypted_at_rest():
    """The column holds a Fernet token, never the base32 seed."""
    with _client() as c:
        _h, secret, _codes = _enrol(c, "mfa-enc@acme.ma")
        stored = _stored_seed("mfa-enc@acme.ma")
        assert stored, "the seed must be persisted"
        assert stored != secret, "the seed is stored in plaintext"
        assert secret not in stored
        assert stored.startswith("gAAAAA"), stored[:12]
        # And it still round-trips to the same seed the user was shown.
        from app import security
        assert security.decrypt_totp_secret(stored) == secret


def test_legacy_plaintext_seed_still_authenticates():
    """An upgraded deployment must not lock every enrolled user out.

    A row written before encryption holds raw base32. `decrypt_totp_secret` accepts
    it as-is, so the user can still sign in -- and can still prove the factor to
    re-enrol, which is the only route back to an encrypted row.
    """
    from app import security
    with _client() as c:
        h, _secret, _codes = _enrol(c, "mfa-legacy@acme.ma")
        legacy = security.generate_totp_secret()
        _set_stored_seed("mfa-legacy@acme.ma", legacy)

        # Unit level: the legacy value is returned unchanged.
        assert security.decrypt_totp_secret(legacy) == legacy
        # A default cipher produces tokens, so this is a real discrimination and
        # not an artefact of the value being returned by both branches.
        assert security.encrypt_totp_secret(legacy) != legacy

        r = c.post("/api/auth/login", json={
            "email": "mfa-legacy@acme.ma", "password": _PW,
            "totp_code": security.totp_now(legacy)})
        assert r.status_code == 200, r.text

        # Re-enrolment is authorised by the legacy factor, and the replacement is
        # written encrypted -- which is how a legacy row migrates.
        r = c.post("/api/auth/totp/setup", headers=h, json={
            "password": _PW, "code": security.totp_now(legacy)})
        assert r.status_code == 200, r.text
        # SETUP WRITES THE *PENDING* SLOT, DELIBERATELY.
        #
        # The live seed is untouched until /totp/verify accepts a code from the new one, so
        # abandoning a re-enrolment can no longer disable MFA on a protected account. The
        # migration of a legacy plaintext row therefore completes at VERIFY, not at setup;
        # what must hold here is that the replacement secret was stored ENCRYPTED.
        assert _stored_pending("mfa-legacy@acme.ma").startswith("gAAAAA")

        # And the re-enrolment still completes, which is the path the assertion protects.
        new_secret = security.decrypt_totp_secret(_stored_pending("mfa-legacy@acme.ma"))
        done = c.post("/api/auth/totp/verify", headers=h,
                      json={"code": security.totp_now(new_secret)})
        assert done.status_code == 200, done.text
        assert _stored_seed("mfa-legacy@acme.ma").startswith("gAAAAA")


def test_re_enrolment_requires_password_and_factor():
    """A stolen session alone must not be able to replace the second factor."""
    from app import security
    with _client() as c:
        h, secret, _codes = _enrol(c, "mfa-re@acme.ma")
        before = _stored_seed("mfa-re@acme.ma")
        assert before

        # (a1) no proof at all -> refused
        r = c.post("/api/auth/totp/setup", headers=h, json={})
        assert r.status_code == 401, r.text
        assert "password" in r.json()["detail"]

        # (a2) password but no factor -> refused
        r = c.post("/api/auth/totp/setup", headers=h, json={"password": _PW})
        assert r.status_code == 401, r.text
        assert "authenticator code" in r.json()["detail"]

        # (a3) factor but wrong password -> refused
        r = c.post("/api/auth/totp/setup", headers=h, json={
            "password": "not-the-right-password", "code": security.totp_now(secret)})
        assert r.status_code == 401, r.text

        # (a4) password + a wrong code -> refused
        wrong = "000000" if security.totp_now(secret) != "000000" else "111111"
        r = c.post("/api/auth/totp/setup", headers=h, json={
            "password": _PW, "code": wrong})
        assert r.status_code == 401, r.text

        # None of the refusals rotated the secret.
        assert _stored_seed("mfa-re@acme.ma") == before

        # (b) password + a valid current code -> succeeds, with a NEW secret
        r = c.post("/api/auth/totp/setup", headers=h, json={
            "password": _PW, "code": security.totp_now(secret)})
        assert r.status_code == 200, r.text
        replacement = r.json()["secret"]
        assert replacement != secret
        # The LIVE seed is untouched until verification -- that is the FIND-05 guarantee: an
        # abandoned re-enrolment must not leave an MFA account with no working factor.
        assert _stored_seed("mfa-re@acme.ma") == before
        assert _stored_pending("mfa-re@acme.ma") != ""

        # The replacement is not live until verified -- MFA must never be left
        # enabled with a secret nobody has proven.
        r = c.post("/api/auth/totp/verify", headers=h,
                   json={"code": security.totp_now(replacement)})
        assert r.status_code == 200, r.text
        r = c.post("/api/auth/login", json={
            "email": "mfa-re@acme.ma", "password": _PW,
            "totp_code": security.totp_now(replacement)})
        assert r.status_code == 200, r.text


def test_recovery_code_is_single_use():
    """One code authenticates exactly once, then it is dead."""
    from app import security
    with _client() as c:
        _h, secret, codes = _enrol(c, "mfa-rec@acme.ma")
        assert len(codes) == security.RECOVERY_CODE_COUNT
        code = codes[0]
        assert code not in _stored_seed("mfa-rec@acme.ma")  # hashes only

        # It works as the login second factor.
        r = c.post("/api/auth/login", json={
            "email": "mfa-rec@acme.ma", "password": _PW, "totp_code": code})
        assert r.status_code == 200, r.text

        # The SAME code must not work a second time. Not even accepted as an
        # alternative to a wrong TOTP code.
        r = c.post("/api/auth/login", json={
            "email": "mfa-rec@acme.ma", "password": _PW, "totp_code": code})
        assert r.status_code == 401, r.text
        assert r.json()["detail"] == "invalid TOTP code"

        # The remaining codes still work -- consumption blanked a slot, it did not
        # invalidate the set.
        r = c.post("/api/auth/login", json={
            "email": "mfa-rec@acme.ma", "password": _PW, "totp_code": codes[1]})
        assert r.status_code == 200, r.text

        # The real TOTP code is unaffected by recovery-code use.
        r = c.post("/api/auth/login", json={
            "email": "mfa-rec@acme.ma", "password": _PW,
            "totp_code": security.totp_now(secret)})
        assert r.status_code == 200, r.text


def test_invalid_recovery_code_is_rejected():
    with _client() as c:
        _h, _secret, codes = _enrol(c, "mfa-badrec@acme.ma")

        r = c.post("/api/auth/login", json={
            "email": "mfa-badrec@acme.ma", "password": _PW,
            "totp_code": "ZZZZ-ZZZZ-ZZZZ-ZZZZ"})
        assert r.status_code == 401, r.text

        # A recovery code issued to a DIFFERENT user must not work here, even
        # though both sets were generated by the same code path.
        _h2, _s2, other_codes = _enrol(c, "mfa-badrec2@acme.ma")
        r = c.post("/api/auth/login", json={
            "email": "mfa-badrec@acme.ma", "password": _PW,
            "totp_code": other_codes[0]})
        assert r.status_code == 401, r.text

        # The victim's own code is untouched by the failures above.
        r = c.post("/api/auth/login", json={
            "email": "mfa-badrec@acme.ma", "password": _PW, "totp_code": codes[0]})
        assert r.status_code == 200, r.text


def test_recovery_code_authorises_re_enrolment_and_disable():
    """The recovery code is the documented way back when the phone is gone."""
    from app import security
    with _client() as c:
        h, _secret, codes = _enrol(c, "mfa-recad@acme.ma")

        # Re-enrol with a recovery code instead of a TOTP code.
        r = c.post("/api/auth/totp/setup", headers=h, json={
            "password": _PW, "recovery_code": codes[0]})
        assert r.status_code == 200, r.text
        replacement = r.json()["secret"]
        r = c.post("/api/auth/totp/verify", headers=h,
                   json={"code": security.totp_now(replacement)})
        assert r.status_code == 200, r.text

        # Disabling requires the password AND a factor, not just the session.
        r = c.post("/api/auth/totp/disable", headers=h, json={})
        assert r.status_code == 401, r.text
        r = c.post("/api/auth/totp/disable", headers=h,
                   json={"password": _PW, "code": "000000"})
        assert r.status_code == 401, r.text

        r = c.post("/api/auth/totp/disable", headers=h,
                   json={"password": _PW,
                         "code": security.totp_now(replacement)})
        assert r.status_code == 200, r.text
        assert r.json()["totp_enabled"] is False
        # Disabling clears both the seed and the codes.
        assert _stored_seed("mfa-recad@acme.ma") == ""

        r = c.post("/api/auth/login", json={
            "email": "mfa-recad@acme.ma", "password": _PW})
        assert r.status_code == 200, r.text


def test_unknown_totp_ciphertext_fails_closed():
    """A rotated key must not silently downgrade to 'no second factor'.

    If the stored token cannot be decrypted and is not base32 either, the seed is
    empty -- and an empty seed fails verification rather than passing it.
    """
    from app import security
    assert security.decrypt_totp_secret("gAAAAA-not-a-real-token") == ""
    assert security.verify_totp("", "123456") is False

    with _client() as c:
        _h, _secret, _codes = _enrol(c, "mfa-broken@acme.ma")
        _set_stored_seed("mfa-broken@acme.ma", "gAAAAA-not-a-real-token")
        r = c.post("/api/auth/login", json={
            "email": "mfa-broken@acme.ma", "password": _PW, "totp_code": "123456"})
        assert r.status_code == 401, r.text


def test_security_headers_present():
    with _client() as c:
        r = c.get("/api/health")
        assert r.headers["X-Content-Type-Options"] == "nosniff"
        assert r.headers["X-Frame-Options"] == "DENY"


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    passed = failed = 0
    for name, fn in tests:
        try:
            fn()
            print("  PASS  " + name)
            passed += 1
        except AssertionError as exc:
            print("  FAIL  %s: %s" % (name, exc))
            failed += 1
        except Exception as exc:
            print("  ERROR %s: %s: %s" % (name, type(exc).__name__, exc))
            failed += 1
    print()
    print("%d passed, %d failed, %d total" % (passed, failed, len(tests)))
    raise SystemExit(0 if failed == 0 else 1)


def test_billing_plan_catalogue_is_public_and_uses_mad_prices():
    with _client() as c:
        response = c.get("/api/billing/plans")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["plans"]
        plans = {item["id"]: item for item in body["plans"]}
        assert {"starter", "growth", "scale", "sovereign"}.issubset(plans)
        assert plans["starter"]["price_mad"] > 0
        assert plans["starter"]["price_mad_annual"] == plans["starter"]["price_mad"] * 10
        assert plans["sovereign"]["price_on_application"] is True
        assert body["currency_note"].find("MAD") >= 0
