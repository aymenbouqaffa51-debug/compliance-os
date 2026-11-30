"""P0 §1.1 - an auditor token must never be recoverable from the database or a URL.

WHY EACH ASSERTION IS HERE
A token that reads a client's whole control and evidence register is a credential. The three
ways such a credential leaks in practice are: (1) it is stored in plaintext so a dump is
directly usable, (2) it travels in a URL so it lands in logs/history/Referer, and (3) it keeps
working after the operator revokes the link. Each is asserted separately because fixing one
does not fix the others.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

import datetime as _dt  # noqa: E402

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

GOOD_PW = "averylongpassword123"



def _client() -> TestClient:
    """An HTTPS TestClient.

    `Secure` cookies are dropped over plain http -- correctly. Using https here means the
    auditor session cookie is exercised for real instead of having its flag removed to make a
    test pass.
    """
    return TestClient(app, base_url="https://testserver")


def _register(c: TestClient, email: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": "Auditor Co SARL", "email": email, "password": GOOD_PW,
    })
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _workspace(email: str) -> str:
    from app import db as _db
    from app import models

    s = _db.SessionLocal()
    try:
        tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
        rec = models.ClientRecord(
            tenant_id=tenant.id,
            slug="aud-" + email.split("@")[0].replace(".", "-")[:18],
            legal_name="Auditor Co SARL",
        )
        s.add(rec)
        s.commit()
        return rec.id
    finally:
        s.close()


def _share(c: TestClient, h: dict, ws: str, hours: int = 24) -> str:
    r = c.post("/api/clients/%s/auditor-shares" % ws, headers=h,
               json={"label": "external audit", "hours": hours})
    assert r.status_code == 201, r.text
    return r.json()["token"]


# ─────────────────────────────────────────────────── 1. plaintext never in the DB


def test_plaintext_token_is_never_stored():
    """The DB must hold a digest, not the token itself."""
    from app import db as _db
    from app import models

    with _client() as c:
        h = _register(c, "aud-a@acme.ma")
        ws = _workspace("aud-a@acme.ma")
        token = _share(c, h, ws)

    s = _db.SessionLocal()
    try:
        row = s.query(models.AuditorShare).order_by(
            models.AuditorShare.created_at.desc()
        ).first()
        assert row is not None
        # The digest must match, and the raw token must appear NOWHERE in the row.
        assert row.token_hash == hashlib.sha256(token.encode()).hexdigest()
        dumped = {c.name: getattr(row, c.name) for c in row.__table__.columns}
        assert token not in str(dumped), "the raw token is recoverable from the row"
        # The legacy column exists only for the two-step migration and must stay empty.
        assert getattr(row, "token", None) in (None, ""), (
            "the plaintext legacy column must not be written by new code"
        )
    finally:
        s.close()


def test_create_share_does_not_return_a_token_bearing_url():
    """The response must not hand back a link that contains the secret."""
    with _client() as c:
        h = _register(c, "aud-b@acme.ma")
        ws = _workspace("aud-b@acme.ma")
        r = c.post("/api/clients/%s/auditor-shares" % ws, headers=h,
                   json={"label": "x", "hours": 24})
        assert r.status_code == 201
        body = r.json()
        assert token_not_in_url(body["token"], body.get("url", "")), (
            "the returned url must not contain the token: %r" % body
        )


def token_not_in_url(token: str, url: str) -> bool:
    return token not in (url or "")


# ──────────────────────────────────────────────── 2. token in a URL is REFUSED


def test_token_in_query_string_is_refused():
    """A caller still putting the secret in the URL must be told, not silently migrated."""
    with _client() as c:
        h = _register(c, "aud-c@acme.ma")
        ws = _workspace("aud-c@acme.ma")
        token = _share(c, h, ws)

        r = c.post("/api/auditor/exchange?token=%s" % token, json={})
        assert r.status_code == 400, r.text
        assert "Do not pass an auditor token in the URL" in r.text


def test_url_path_token_endpoint_is_gone_and_says_so():
    """`GET /api/auditor/{token}` must not authenticate; it explains the replacement."""
    with _client() as c:
        h = _register(c, "aud-d@acme.ma")
        ws = _workspace("aud-d@acme.ma")
        token = _share(c, h, ws)

        r = c.get("/api/auditor/%s" % token)
        assert r.status_code == 410, (
            "expected an explicit 410 telling the caller to exchange, got %s" % r.status_code
        )
        assert "no longer accepted in the URL" in r.text
        # And it must not leak whether the token was real.
        assert token not in r.text


# ───────────────────────────────────────────────── 3. exchange issues a session


def test_exchange_sets_a_strict_httponly_cookie_and_grants_read_access():
    with _client() as c:
        h = _register(c, "aud-e@acme.ma")
        ws = _workspace("aud-e@acme.ma")
        token = _share(c, h, ws)

        r = c.post("/api/auditor/exchange", json={"token": token})
        assert r.status_code == 200, r.text
        raw_cookie = r.headers.get("set-cookie", "").lower()
        assert "auditor_session=" in raw_cookie
        assert "httponly" in raw_cookie, raw_cookie
        assert "secure" in raw_cookie, raw_cookie
        assert "samesite=strict" in raw_cookie, raw_cookie

        # The cookie alone is now sufficient: no token in the follow-up request.
        view = c.get("/api/auditor/view")
        assert view.status_code == 200, view.text
        assert view.json()["client"] == "Auditor Co SARL"


def test_header_alternative_works_for_api_clients():
    """Programmatic clients may send X-Auditor-Token instead of a body field."""
    with _client() as c:
        h = _register(c, "aud-f@acme.ma")
        ws = _workspace("aud-f@acme.ma")
        token = _share(c, h, ws)

        r = c.post("/api/auditor/exchange", headers={"X-Auditor-Token": token}, json={})
        assert r.status_code == 200, r.text


def test_view_without_a_session_is_401():
    with _client() as c:
        _register(c, "aud-g@acme.ma")
        r = c.get("/api/auditor/view")
        assert r.status_code == 401, r.text


# ───────────────────────────────────────── 4. expiry and revocation are enforced


def test_expired_share_cannot_be_exchanged():
    from app import db as _db
    from app import models

    with _client() as c:
        h = _register(c, "aud-h@acme.ma")
        ws = _workspace("aud-h@acme.ma")
        token = _share(c, h, ws, hours=1)

    # Move expiry into the past directly: hours=1 cannot be expressed via the API on purpose.
    s = _db.SessionLocal()
    try:
        row = s.query(models.AuditorShare).order_by(
            models.AuditorShare.created_at.desc()
        ).first()
        row.expires_at = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(hours=1)
        s.commit()
    finally:
        s.close()

    with _client() as c:
        r = c.post("/api/auditor/exchange", json={"token": token})
        assert r.status_code == 410, r.text


def test_revoked_share_cannot_be_exchanged_and_kills_live_sessions():
    """Revocation must stop NEW exchanges AND invalidate sessions already issued."""
    from app import db as _db
    from app import models

    with _client() as c:
        h = _register(c, "aud-i@acme.ma")
        ws = _workspace("aud-i@acme.ma")
        token = _share(c, h, ws)

        assert c.post("/api/auditor/exchange", json={"token": token}).status_code == 200
        assert c.get("/api/auditor/view").status_code == 200, "session should be live"

        # Operator revokes the share.
        s = _db.SessionLocal()
        try:
            share = s.query(models.AuditorShare).order_by(
                models.AuditorShare.created_at.desc()
            ).first()
            share.revoked = True
            sid = share.id
            s.commit()
        finally:
            s.close()

        # A live session must die with its share, not linger.
        assert c.get("/api/auditor/view").status_code == 401, (
            "revoking the share must invalidate sessions already issued"
        )
        # And a fresh exchange must be refused.
        r = c.post("/api/auditor/exchange", json={"token": token})
        assert r.status_code in (403, 404), r.text
        assert sid


def test_logout_revokes_the_session_server_side():
    with _client() as c:
        h = _register(c, "aud-j@acme.ma")
        ws = _workspace("aud-j@acme.ma")
        token = _share(c, h, ws)
        assert c.post("/api/auditor/exchange", json={"token": token}).status_code == 200
        assert c.get("/api/auditor/view").status_code == 200

        assert c.post("/api/auditor/logout").status_code == 200
        assert c.get("/api/auditor/view").status_code == 401, (
            "after logout the server-side session must be dead, not just the cookie cleared"
        )


def test_bad_hours_are_rejected():
    with _client() as c:
        h = _register(c, "aud-k@acme.ma")
        ws = _workspace("aud-k@acme.ma")
        for bad in (0, -1, 721):
            r = c.post("/api/clients/%s/auditor-shares" % ws, headers=h,
                       json={"label": "x", "hours": bad})
            assert r.status_code == 400, (bad, r.status_code)
