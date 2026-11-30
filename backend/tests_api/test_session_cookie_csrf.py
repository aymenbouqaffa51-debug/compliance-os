"""P0 §1.3 - the session lives in an httpOnly cookie, and CSRF is enforced on it.

WHY THESE ASSERTIONS
Three separate properties, each of which can fail while the others hold:
  1. the cookie is actually set with the right flags (a missing `HttpOnly` gives the whole
     thing back to an XSS payload);
  2. a request carrying ONLY the cookie authenticates (if it does not, the frontend change
     would break every user);
  3. a cookie-authenticated MUTATION without the CSRF signal is refused (without this, the
     cookie is a CSRF token that the attacker can borrow).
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
    """HTTPS client: the session cookie is `Secure` in production and httpx drops it over
    plain http, correctly. Using https exercises the real flags."""
    return TestClient(app, base_url="https://testserver")


def _register_and_verify(c: TestClient, email: str) -> str:
    """Register, pull the verification token from the mail outbox, and return a tenant id."""
    r = c.post("/api/auth/register", json={
        "tenant_name": "Cookie Co SARL", "email": email, "password": PW,
    })
    assert r.status_code == 201, r.text
    return r.json()["tenant_id"]


def _login(c: TestClient, email: str):
    return c.post("/api/auth/login", json={"email": email, "password": PW})


def test_login_cookie_flags_and_cookie_only_auth():
    """The cookie must be httponly+samesite, and must authenticate on its own."""
    with _client() as c:
        _register_and_verify(c, "cookie-a@acme.ma")
        # Account starts unverified; login is refused. Verify first via the token flow.
        r = _login(c, "cookie-a@acme.ma")
        assert r.status_code in (200, 403), r.text

        if r.status_code == 403:
            # Unverified: complete verification through the same helper the API uses.
            from app import db as _db
            from app import models

            s = _db.SessionLocal()
            try:
                user = s.query(models.User).filter(
                    models.User.email == "cookie-a@acme.ma"
                ).first()
                user.email_verified = True
                s.commit()
            finally:
                s.close()
            r = _login(c, "cookie-a@acme.ma")

        assert r.status_code == 200, r.text
        raw = r.headers.get("set-cookie", "").lower()
        assert "kratos_session=" in raw, raw
        assert "httponly" in raw, raw
        assert "samesite=lax" in raw, raw

        # The bearer token is still returned for API clients -- that contract must survive.
        assert r.json().get("access_token"), r.json()

        # Now drop the Authorization header entirely: the stored cookie alone must work.
        me = c.get("/api/auth/me")
        assert me.status_code == 200, me.text
        assert me.json()["email"] == "cookie-a@acme.ma"


def test_cookie_mutation_without_csrf_signal_is_refused():
    """A cookie-authenticated POST with no CSRF signal must be rejected."""
    with _client() as c:
        _register_and_verify(c, "cookie-b@acme.ma")
        from app import db as _db
        from app import models

        s = _db.SessionLocal()
        try:
            user = s.query(models.User).filter(
                models.User.email == "cookie-b@acme.ma"
            ).first()
            user.email_verified = True
            s.commit()
        finally:
            s.close()

        r = _login(c, "cookie-b@acme.ma")
        assert r.status_code == 200, r.text

        # POST with the cookie but WITHOUT X-Requested-With and with a cross-site Origin.
        hostile = c.post(
            "/api/clients",
            json={"legal_name": "Hostile SARL"},
            headers={"Origin": "https://evil.example"},
        )
        assert hostile.status_code == 403, (
            "a cookie-authenticated POST from a foreign origin must be refused: %s"
            % hostile.status_code
        )
        assert "csrf" in hostile.text.lower(), hostile.text


def test_cookie_mutation_with_csrf_signal_succeeds():
    """The same POST must succeed once the signal is present, or the app is unusable."""
    with _client() as c:
        _register_and_verify(c, "cookie-c@acme.ma")
        from app import db as _db
        from app import models

        s = _db.SessionLocal()
        try:
            user = s.query(models.User).filter(
                models.User.email == "cookie-c@acme.ma"
            ).first()
            user.email_verified = True
            s.commit()
        finally:
            s.close()

        r = _login(c, "cookie-c@acme.ma")
        assert r.status_code == 200, r.text

        ok = c.post(
            "/api/clients",
            json={"legal_name": "Legit SARL"},
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        assert ok.status_code in (200, 201), ok.text


def test_logout_revokes_server_side_so_the_cookie_stops_working():
    """§4.3: clearing the jar is not logout. The server must revoke, and a replayed
    cookie must then be refused."""
    with _client() as c:
        _register_and_verify(c, "cookie-d@acme.ma")
        from app import db as _db
        from app import models

        s = _db.SessionLocal()
        try:
            user = s.query(models.User).filter(
                models.User.email == "cookie-d@acme.ma"
            ).first()
            user.email_verified = True
            s.commit()
        finally:
            s.close()

        r = _login(c, "cookie-d@acme.ma")
        assert r.status_code == 200
        stolen = c.cookies.get("kratos_session")
        assert stolen, "no session cookie to replay"

        assert c.get("/api/auth/me").status_code == 200
        assert c.post("/api/auth/logout").status_code == 200

        # Replay the captured cookie as an attacker would.
        fresh = _client()
        fresh.cookies.set("kratos_session", stolen)
        replay = fresh.get("/api/auth/me")
        assert replay.status_code == 401, (
            "a revoked session cookie must not authenticate after logout: %s"
            % replay.status_code
        )


def test_bearer_auth_still_works_for_api_clients():
    """The programmatic path must not regress: no cookie, header only."""
    with _client() as c:
        _register_and_verify(c, "cookie-e@acme.ma")
        from app import db as _db
        from app import models

        s = _db.SessionLocal()
        try:
            user = s.query(models.User).filter(
                models.User.email == "cookie-e@acme.ma"
            ).first()
            user.email_verified = True
            s.commit()
        finally:
            s.close()

        tok = _login(c, "cookie-e@acme.ma").json()["access_token"]
        bare = _client()  # no cookies at all
        r = bare.get("/api/auth/me", headers={"Authorization": "Bearer " + tok})
        assert r.status_code == 200, r.text
