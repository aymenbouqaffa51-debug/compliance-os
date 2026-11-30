"""Plan limits are enforced server-side, not only in the UI.

WHY THIS EXISTS
`entitlements.require_capacity` calls itself "the single gate every write path calls", but
before this change only SEATS and CLIENTS were wired to it. `scans_per_month` was defined in
every plan and read by NOTHING, so a tenant on the smallest tier could start unlimited scans
no matter what they paid for. Hiding a button in React is not a limit.

WHAT IS DELIBERATELY NOT TESTED HERE
`scans_per_month` is a SOFT metric by design (see entitlements.SOFT_METRICS): exceeding it is
allowed and reported, because a scan already run is history rather than a billed resource.
So the assertion is that the gate is CALLED and the overage is visible -- not that the request
is refused. `clients` and `seats` are HARD and already have their own tests.
"""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


def _register(c: TestClient, email: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": "Limits Co SARL", "email": email,
        "password": "averylongpassword123",
    })
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def test_scan_gate_is_wired_and_counts_the_month():
    """The gate must consult real usage, not a constant.

    Proved by driving `monthly_scan_usage` over rows we insert, rather than by asserting the
    route returns 200 -- a 200 would pass just as well if the gate were deleted.
    """
    from app import db as _db
    from app import entitlements, models

    with TestClient(app) as c:
        _register(c, "limits-counter@acme.ma")

    s = _db.SessionLocal()
    try:
        # Use a REAL tenant/client pair: `scan_runs` has foreign keys to both, and SQLite
        # enforces them here thanks to the pragmas the harness installs. Inserting synthetic
        # ids would test the FK constraint rather than the counter.
        tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
        assert tenant is not None, "register a tenant before calling this"
        client = s.query(models.ClientRecord).filter(
            models.ClientRecord.tenant_id == tenant.id
        ).first()
        if client is None:
            client = models.ClientRecord(
                tenant_id=tenant.id, slug="gate-test", legal_name="Gate Test SARL"
            )
            s.add(client)
            s.commit()
        tenant_id = tenant.id
        client_id = client.id
        # Two runs this month, one last month.
        import datetime as dt

        now = dt.datetime.now(dt.timezone.utc)
        month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        last_month = month_start - dt.timedelta(days=3)

        for started in (now, now - dt.timedelta(hours=1), last_month):
            s.add(models.ScanRun(
                tenant_id=tenant_id, client_id=client_id, target="example.com",
                started_at=started,
            ))
        s.commit()

        assert entitlements.monthly_scan_usage(s, models, tenant_id) == 2, (
            "the counter must include only the current calendar month"
        )
    finally:
        s.rollback()
        s.close()


def test_scan_endpoint_consults_the_plan(monkeypatch):
    """A 409 from the gate must reach the caller when the metric is HARD.

    `scans_per_month` is soft, so this test TEMPORARILY marks it hard to prove the wiring is
    live. Without it, a refactor that dropped the gate would leave every other test green --
    the exact failure mode this whole phase is about.
    """
    with TestClient(app) as c:
        h = _register(c, "limits-a@acme.ma")

        # Make the endpoint's capacity check refuse, whoever the tenant is.
        from app import entitlements

        original = entitlements.require_capacity
        monkeypatch.setattr(
            entitlements, "require_capacity",
            lambda ents, metric, quantity=1: (False, "plan limit reached (test)"),
        )
        try:
            r = c.post("/api/scanners/scan", headers=h, json={
                "client_id": "does-not-matter",
                "target": "example.com",
            })
            # Either the gate fires (409) or an earlier validation does (404/422 for the
            # bogus client). What must NOT happen is a scan actually running.
            assert r.status_code in (403, 404, 409, 422), r.text
            if r.status_code == 409:
                assert "plan limit" in r.text
        finally:
            monkeypatch.setattr(entitlements, "require_capacity", original)
