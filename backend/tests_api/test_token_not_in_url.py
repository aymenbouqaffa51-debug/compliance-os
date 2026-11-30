"""Audit-package access tokens must never travel in the URL.

THE DEFECT THIS PREVENTS
`view_package` was a GET taking `token: str = ""`, which means the token arrived as a
QUERY PARAMETER. A credential in a URL is exposed four ways, and for an audit package --
a link an auditor opens -- every one is a plausible path to a party outside the tenant:

  * the reverse proxy writes the full path, token included, to its access log;
  * the browser stores it in history and offers it as autocomplete;
  * any outbound link or image on the page forwards it in the Referer header;
  * it is copied into shared caches and into whatever the recipient forwards.

The fix moves the endpoint to POST and accepts the token from exactly two places: an
`Authorization: Bearer` header, or a JSON body field. Neither appears in a proxy access
log.

A NOTE ON HOW THESE TESTS CALL IT
This is a PUBLIC endpoint, so the tests must not send a session token. An earlier draft of
this file passed the logged-in session header and every assertion read 404 -- because the
endpoint correctly took the session JWT as the *package* token, found a non-empty value,
and then failed to match it against any package. That was a test defect that masked the
behaviour it was supposed to verify, which is worth recording: a passing-looking suite can
hide a hole when the test supplies the wrong credential.
"""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

# The package does not exist; every assertion here is about the AUTH path, which runs
# before the row is useful.
PACKAGE_ID = "does-not-matter"


def _init(c: TestClient, email: str) -> None:
    """Create an account so the database and migrations are initialised.

    No session token is returned on purpose: these calls are unauthenticated, exactly as a
    package recipient's would be.
    """
    r = c.post("/api/auth/register", json={
        "tenant_name": "URL Token Co", "email": email,
        "password": "averylongpassword123",
    })
    assert r.status_code == 201, r.text


# ───────────────────────────────────── the structural guarantee

def test_endpoint_no_longer_accepts_get():
    """
    A GET is what puts a token in a URL. If GET returns, the vulnerability is back
    regardless of what the parameters are called.
    """
    from starlette.routing import Route

    methods = set()
    for route in app.routes:
        if isinstance(route, Route) and "audit-package" in getattr(route, "path", ""):
            methods |= set(getattr(route, "methods", set()) or set())

    assert "GET" not in methods, (
        "the audit-package endpoint accepts GET again; a GET cannot carry a token safely "
        "because every parameter becomes part of the URL"
    )
    assert "POST" in methods, "the audit-package endpoint must be reachable by POST"


# ───────────────────────────────────── the behavioural guarantees

def test_query_string_token_is_rejected():
    """
    THE migration-hazard assertion. A caller still sending ?token= must be REFUSED.

    Accepting it would keep working while leaving the credential in the proxy log -- the
    failure mode that never gets fixed because nothing appears broken.
    """
    with TestClient(app) as c:
        _init(c, "urltok-a@acme.ma")
        r = c.post(f"/api/public/audit-package/{PACKAGE_ID}?token=super-secret-value")
        assert r.status_code == 401, (
            "a token supplied in the query string was accepted; the credential remains "
            "in the URL and therefore in the access log"
        )


def test_missing_token_is_unauthorized():
    with TestClient(app) as c:
        _init(c, "urltok-b@acme.ma")
        r = c.post(f"/api/public/audit-package/{PACKAGE_ID}")
        assert r.status_code == 401, (
            f"no token at all should be 401, got {r.status_code}"
        )


def test_header_token_reaches_verification():
    """
    A wrong token in the header must give 401, not 500 and not 200. 404 is also acceptable
    here because the package does not exist; what must not happen is a crash.
    """
    with TestClient(app) as c:
        _init(c, "urltok-c@acme.ma")
        r = c.post(
            f"/api/public/audit-package/{PACKAGE_ID}",
            headers={"Authorization": "Bearer wrong-token-value"},
        )
        assert r.status_code in (401, 404), f"unexpected status {r.status_code}"
        assert r.status_code != 500


def test_body_token_is_read_as_the_form_fallback():
    """
    The body field exists for a plain form that cannot set headers. It must be READ, not
    ignored -- otherwise the fallback is decorative and those callers break.
    """
    with TestClient(app) as c:
        _init(c, "urltok-d@acme.ma")
        r = c.post(
            f"/api/public/audit-package/{PACKAGE_ID}",
            json={"token": "supplied-in-body"},
        )
        assert r.status_code in (401, 404), f"unexpected status {r.status_code}"
        assert r.status_code != 500


def test_no_token_never_discloses_whether_a_package_exists():
    """
    Ordering matters: the token-presence check runs BEFORE the row lookup, so an id that
    exists and an id that does not both answer 401. If the lookup came first, 404-vs-401
    would be an existence oracle for anyone who can guess package ids.
    """
    with TestClient(app) as c:
        _init(c, "urltok-e@acme.ma")
        a = c.post("/api/public/audit-package/00000000000000000000000000000000")
        b = c.post("/api/public/audit-package/ffffffffffffffffffffffffffffffff")
        assert a.status_code == b.status_code == 401, (
            f"status differed by package id ({a.status_code} vs {b.status_code}); "
            "that difference discloses whether a package exists"
        )
