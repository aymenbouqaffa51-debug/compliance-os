"""httpOnly cookie sessions and real evidence artifact storage.

TWO INDEPENDENT SECURITY PROPERTIES, IN ONE FILE BECAUSE THEY SHIPPED TOGETHER.

1. THE SESSION COOKIE (P0-07)
   The token lived in `localStorage`, where ANY script on the page can read it. No CSP
   directive prevents reading storage, so an XSS payload could always exfiltrate a session.
   An httpOnly cookie cannot be read by JavaScript, which removes the payoff.

   The cost is CSRF: the browser attaches a cookie automatically. That is why every
   state-changing method additionally requires either `X-Requested-With: XMLHttpRequest`
   or a same-origin `Origin`. Both directions are asserted here -- the cookie must WORK,
   and a cookie request without the CSRF signal must be REFUSED.

2. EVIDENCE ARTIFACTS (P1-1)
   The product recorded evidence metadata and had nowhere to put the document. These tests
   exercise the bytes: the stored SHA-256 is computed from what was received, a tampered
   object is refused rather than served, and one tenant cannot download another's file.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from fastapi.testclient import TestClient  # noqa: E402

from app import models, storage  # noqa: E402
from app.main import app  # noqa: E402

COOKIE = "kratos_session"


def _register_and_login(c: TestClient, email: str, tenant: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123",
    })
    assert r.status_code == 201, r.text
    login = c.post("/api/auth/login", json={
        "email": email, "password": "averylongpassword123",
    })
    assert login.status_code == 200, login.text
    return {"Authorization": "Bearer " + login.json()["access_token"]}


def _make_client_row(email: str) -> str:
    """Create a workspace directly and return its id."""
    from app import db as _db

    s = _db.SessionLocal()
    try:
        tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
        client = models.ClientRecord(
            tenant_id=tenant.id,
            slug="ws-" + email.split("@")[0].replace(".", "-")[:40],
            legal_name="Evidence Test Co",
        )
        s.add(client)
        s.commit()
        return client.id
    finally:
        s.close()


# ══════════════════════════════════════════════════ cookie session (P0-07)

def test_login_sets_an_httponly_session_cookie():
    """
    THE core assertion. If the cookie is not httpOnly, JavaScript can read it and the whole
    migration is pointless.
    """
    with TestClient(app) as c:
        _register_and_login(c, "cookie-a@acme.ma", "Cookie Co A")
        raw = c.cookies.get(COOKIE)
        assert raw, "login did not set the session cookie"

        # Inspect the Set-Cookie header the server actually emitted: `c.cookies` normalises
        # and would hide the flags.
        login = c.post("/api/auth/login", json={
            "email": "cookie-a@acme.ma", "password": "averylongpassword123",
        })
        header = login.headers.get("set-cookie", "")
        assert COOKIE in header
        low = header.lower()
        assert "httponly" in low, "the session cookie is readable by JavaScript"
        assert "samesite=lax" in low.replace(" ", ""), "SameSite must be Lax"
        # Secure is production-only: on a plain-HTTP dev origin the browser would refuse to
        # store it, so asserting it here would be asserting a broken local setup.
        assert "secure" not in low, "Secure must not be set outside production"


def test_cookie_authenticates_a_request_with_csrf_header():
    """The cookie must actually work, or the app is logged out after every navigation."""
    with TestClient(app) as c:
        _register_and_login(c, "cookie-b@acme.ma", "Cookie Co B")
        # No Authorization header at all -- only the cookie.
        r = c.get("/api/security-center/sessions",
                  headers={"X-Requested-With": "XMLHttpRequest"})
        assert r.status_code == 200, r.text


def test_bearer_still_works_without_a_cookie():
    """100% compatibility: programmatic clients must not be forced onto cookies."""
    with TestClient(app) as c:
        h = _register_and_login(c, "cookie-c@acme.ma", "Cookie Co C")
        c.cookies.clear()   # prove it is the header doing the work
        r = c.get("/api/security-center/sessions", headers=h)
        assert r.status_code == 200, r.text


def test_cookie_post_without_csrf_signal_is_refused():
    """
    CSRF. A cookie is attached automatically, so a hostile page could trigger a write.
    Without the CSRF header the request must be 403, not 200.
    """
    with TestClient(app) as c:
        _register_and_login(c, "cookie-d@acme.ma", "Cookie Co D")
        cid = _make_client_row("cookie-d@acme.ma")

        # Cookie only, no X-Requested-With, no Origin.
        r = c.post(f"/api/clients/{cid}/evidence/upload",
                   files={"file": ("a.pdf", b"%PDF-1.4 test", "application/pdf")})
        assert r.status_code == 403, (
            f"a cookie-authenticated POST without a CSRF signal returned {r.status_code}; "
            "that is a cross-site request forgery hole"
        )


def test_cookie_post_with_csrf_header_is_accepted():
    """The counterpart: with the signal, the same request must go through."""
    with TestClient(app) as c:
        _register_and_login(c, "cookie-e@acme.ma", "Cookie Co E")
        cid = _make_client_row("cookie-e@acme.ma")
        r = c.post(f"/api/clients/{cid}/evidence/upload",
                   headers={"X-Requested-With": "XMLHttpRequest"},
                   files={"file": ("a.pdf", b"%PDF-1.4 ok", "application/pdf")})
        assert r.status_code == 201, r.text


def test_logout_clears_the_cookie_and_revokes_the_session():
    """
    Both halves. Clearing the cookie alone leaves a captured token valid; revoking alone
    leaves the browser holding a stale cookie that keeps 401ing.
    """
    with TestClient(app) as c:
        h = _register_and_login(c, "cookie-f@acme.ma", "Cookie Co F")

        # Confirm the session works first.
        assert c.get("/api/security-center/sessions",
                     headers={**h, "X-Requested-With": "XMLHttpRequest"}).status_code == 200

        out = c.post("/api/auth/logout", headers={"X-Requested-With": "XMLHttpRequest"})
        assert out.status_code == 200, out.text

        # The cookie is gone from the jar.
        assert not c.cookies.get(COOKIE), "logout did not clear the session cookie"

        # And the token no longer works, because the session row was revoked.
        after = c.get("/api/security-center/sessions", headers=h)
        assert after.status_code == 401, (
            "the bearer token still works after logout; the session was not revoked "
            "server-side, so a captured token stays valid"
        )


# ═══════════════════════════════════════ evidence artifact storage (P1-1)

def test_upload_computes_sha256_from_received_bytes():
    """
    The digest must describe the bytes that arrived, not a client-supplied claim. Hashing a
    caller's value would let someone upload one document and assert another's hash.
    """
    with TestClient(app) as c:
        h = _register_and_login(c, "art-a@acme.ma", "Art Co A")
        cid = _make_client_row("art-a@acme.ma")
        payload = b"%PDF-1.4 a real pdf-ish body for hashing"

        r = c.post(f"/api/clients/{cid}/evidence/upload",
                   headers={**h, "X-Requested-With": "XMLHttpRequest"},
                   files={"file": ("policy.pdf", payload, "application/pdf")})
        assert r.status_code == 201, r.text
        body = r.json()

        assert body["bytes"] == len(payload)
        assert body["sha256"] == hashlib.sha256(payload).hexdigest(), (
            "the recorded hash does not match the uploaded bytes"
        )
        assert body["version"] == 1


def test_download_returns_the_exact_bytes_and_verifies_integrity():
    with TestClient(app) as c:
        h = _register_and_login(c, "art-b@acme.ma", "Art Co B")
        cid = _make_client_row("art-b@acme.ma")
        payload = b"exact-bytes-must-round-trip-unchanged"

        up = c.post(f"/api/clients/{cid}/evidence/upload",
                    headers={**h, "X-Requested-With": "XMLHttpRequest"},
                    files={"file": ("note.txt", payload, "text/plain")})
        assert up.status_code == 201, up.text
        eid = up.json()["id"]

        dl = c.get(f"/api/clients/{cid}/evidence/{eid}/download", headers=h)
        assert dl.status_code == 200, dl.text
        assert dl.content == payload, "the downloaded bytes differ from what was uploaded"
        assert dl.headers.get("x-content-sha256") == hashlib.sha256(payload).hexdigest()
        # A stored document must never be able to render on our own origin.
        assert "attachment" in dl.headers.get("content-disposition", "")
        assert dl.headers.get("x-content-type-options") == "nosniff"


def test_tampered_artifact_is_refused_not_served():
    """
    THE integrity assertion. If the stored object is modified, the download must fail
    loudly. Serving it would hand an auditor a document that differs from the record while
    the product shows a green tick.
    """
    with TestClient(app) as c:
        h = _register_and_login(c, "art-c@acme.ma", "Art Co C")
        cid = _make_client_row("art-c@acme.ma")
        payload = b"original-content-that-will-be-replaced"

        up = c.post(f"/api/clients/{cid}/evidence/upload",
                    headers={**h, "X-Requested-With": "XMLHttpRequest"},
                    files={"file": ("v.txt", payload, "text/plain")})
        assert up.status_code == 201
        eid = up.json()["id"]

        # Overwrite the object behind the API's back, exactly as tampering would.
        from app import db as _db

        s = _db.SessionLocal()
        try:
            rec = s.get(models.EvidenceRecord, eid)
            key = rec.artifact_key
        finally:
            s.close()
        storage.backend().put(key, b"REPLACED BY AN ATTACKER", "text/plain")

        dl = c.get(f"/api/clients/{cid}/evidence/{eid}/download", headers=h)
        assert dl.status_code == 409, (
            f"a tampered artifact was served with status {dl.status_code}"
        )
        assert b"ATTACKER" not in dl.content


def test_cross_tenant_download_is_a_404():
    """
    Isolation. Tenant B must not be able to read tenant A's evidence even with the exact
    id and a valid session -- and 404 rather than 403, because 403 confirms the id exists.
    """
    with TestClient(app) as c:
        h_a = _register_and_login(c, "art-x@acme.ma", "Tenant A Co")
        cid_a = _make_client_row("art-x@acme.ma")
        up = c.post(f"/api/clients/{cid_a}/evidence/upload",
                    headers={**h_a, "X-Requested-With": "XMLHttpRequest"},
                    files={"file": ("secret.txt", b"tenant A only", "text/plain")})
        assert up.status_code == 201
        eid = up.json()["id"]

        # A completely separate tenant.
        h_b = _register_and_login(c, "art-y@other.ma", "Tenant B Co")
        dl = c.get(f"/api/clients/{cid_a}/evidence/{eid}/download", headers=h_b)
        assert dl.status_code == 404, (
            f"cross-tenant download returned {dl.status_code}; tenant B reached tenant A's "
            "evidence"
        )


@pytest.mark.parametrize("name,payload,expected", [
    ("evil.exe", b"MZ\x90\x00", 415),                 # disallowed type
    ("archive.zip", b"PK\x03\x04", 415),              # archives deliberately excluded
    ("empty.pdf", b"", 400),                          # empty body
])
def test_upload_policy_rejects_bad_files(name, payload, expected):
    with TestClient(app) as c:
        h = _register_and_login(c, f"pol-{name.replace('.', '-')}@acme.ma", "Policy Co")
        cid = _make_client_row(f"pol-{name.replace('.', '-')}@acme.ma")
        r = c.post(f"/api/clients/{cid}/evidence/upload",
                   headers={**h, "X-Requested-With": "XMLHttpRequest"},
                   files={"file": (name, payload, "application/octet-stream")})
        assert r.status_code == expected, f"{name} -> {r.status_code}: {r.text}"


def test_oversized_file_is_rejected():
    """A limit that trusts Content-Length is not a limit; this exercises the stream cap."""
    with TestClient(app) as c:
        h = _register_and_login(c, "big@acme.ma", "Big Co")
        cid = _make_client_row("big@acme.ma")
        huge = b"A" * (storage.MAX_BYTES + 1024)
        r = c.post(f"/api/clients/{cid}/evidence/upload",
                   headers={**h, "X-Requested-With": "XMLHttpRequest"},
                   files={"file": ("big.pdf", huge, "application/pdf")})
        assert r.status_code in (413, 415), f"oversized upload returned {r.status_code}"


def test_storage_status_reports_backend_without_leaking_paths():
    with TestClient(app) as c:
        h = _register_and_login(c, "status@acme.ma", "Status Co")
        r = c.get("/api/storage/status", headers=h)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["backend"] in ("local", "s3")
        # No filesystem path or bucket name may appear.
        blob = str(body).lower()
        assert "/" not in body["backend"]
        assert "bucket" not in blob
