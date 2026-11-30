"""The dashboard must not crash on a shape the client assumed wrong.

THE BUG THIS GUARDS
`/api/clients/{id}/evidence/alerts` returns an ENVELOPE:

    {"count": 0, "alerts": []}

The frontend typed it as `EvidenceAlert[]` and iterated the slot with
`for (const a of alerts.data ?? [])`. Iterating an object throws
`TypeError: object is not iterable`, which aborted the dashboard's render -- the page
painted an empty shell. It was live in 9.1.0 and nothing caught it:

  * `tsc` was clean, because a generic cast is trusted;
  * the backend tests asserted the shape from the SERVER side, correctly;
  * no test crossed the boundary to check that what the server SENDS is what the client
    DECLARES.

A screenshot caught it. These tests close that class of gap for the endpoints the dashboard
reads, in the cheapest possible way: run the real API and assert the JSON container type
against what `lib/use-overview.ts` declares.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from fastapi.testclient import TestClient  # noqa: E402

from app import models  # noqa: E402
from app.main import app  # noqa: E402

_FRONTEND = _BACKEND.parent / "frontend" / "lib" / "use-overview.ts"


def _login(c: TestClient, email: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": "Shape Co", "email": email, "password": "averylongpassword123",
        "first_name": "Shape", "last_name": "Check",
    })
    assert r.status_code == 201, r.text
    lg = c.post("/api/auth/login", json={
        "email": email, "password": "averylongpassword123",
    })
    assert lg.status_code == 200, lg.text
    return {"Authorization": "Bearer " + lg.json()["access_token"],
            "X-Requested-With": "XMLHttpRequest"}


def _client_id(email: str) -> str:
    from app import db as _db

    s = _db.SessionLocal()
    try:
        tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
        c = models.ClientRecord(
            tenant_id=tenant.id,
            slug="shape-" + email.split("@")[0].replace(".", "-")[:24],
            legal_name="Shape Co SARL",
        )
        s.add(c)
        s.commit()
        return c.id
    finally:
        s.close()


# ══════════════════════════════════════ the specific shape that crashed

def test_evidence_alerts_is_an_envelope_not_a_list():
    """
    Asserts the SERVER contract that the client must unwrap.

    If someone "simplifies" this endpoint to return a bare list, the client's
    `api<{count, alerts}>` unwrap would yield `undefined` and the dashboard would silently
    show zero alerts -- a quieter failure than the crash, and worse.
    """
    with TestClient(app) as c:
        h = _login(c, "shape-a@acme.ma")
        cid = _client_id("shape-a@acme.ma")
        r = c.get(f"/api/clients/{cid}/evidence/alerts", headers=h)
        assert r.status_code == 200, r.text
        body = r.json()
        assert isinstance(body, dict), (
            "the alerts endpoint returned a bare list; the client unwraps `.alerts` and "
            "would silently show zero"
        )
        assert "alerts" in body, f"envelope has no `alerts` key: {list(body)}"
        assert isinstance(body["alerts"], list)
        assert isinstance(body.get("count"), int)


def test_dashboard_reads_do_not_return_a_surprise_container():
    """
    Every endpoint `use-overview.ts` iterates must return a list, and every endpoint it
    reads a field from must return an object. This is the boundary check the bug needed.
    """
    with TestClient(app) as c:
        h = _login(c, "shape-b@acme.ma")
        cid = _client_id("shape-b@acme.ma")

        expect_list = [
            f"/api/clients/{cid}/evidence",
            "/api/audit-log?limit=8",
            "/api/risks?status=open",
            f"/api/clients/{cid}/integrations",
        ]
        for path in expect_list:
            r = c.get(path, headers=h)
            assert r.status_code == 200, f"{path}: {r.status_code}"
            assert isinstance(r.json(), list), f"{path} is iterated as a list but returned an object"

        expect_object = [
            "/api/risks/summary",
            f"/api/clients/{cid}/readiness",
            f"/api/auditor/evidence-freshness?client_id={cid}",
        ]
        for path in expect_object:
            r = c.get(path, headers=h)
            assert r.status_code == 200, f"{path}: {r.status_code}"
            assert isinstance(r.json(), dict), f"{path} is read as an object but returned a list"


def test_the_client_unwraps_the_alerts_envelope():
    """
    SOURCE GUARD. The regression is only truly closed if the client still unwraps.

    A future edit that reverts to `api<EvidenceAlert[]>` would compile cleanly and crash at
    runtime again; this asserts the `.alerts` unwrap is present in the hook.
    """
    assert _FRONTEND.exists(), f"hook not found at {_FRONTEND}"
    src = _FRONTEND.read_text(encoding="utf-8")

    assert "evidence/alerts" in src, "the alerts call disappeared from the hook"
    # The unwrap, in any reasonable formatting.
    window = src[src.find("evidence/alerts") - 400: src.find("evidence/alerts") + 200]
    assert re.search(r"\.then\(\s*\(?\s*r\s*\)?\s*=>\s*r\.alerts", window) or ".alerts" in window, (
        "the client no longer unwraps the alerts envelope; iterating it will throw again"
    )
    # And it must NOT be typed as a bare array at the call site.
    assert "api<EvidenceAlert[]>(`/api/clients/${id}/evidence/alerts`)" not in src, (
        "the alerts call is typed as a bare array again"
    )
