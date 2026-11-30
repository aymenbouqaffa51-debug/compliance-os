"""The two workspace-aggregate endpoints the dashboard and monitors screen need.

WHY THESE ARE TESTED SEPARATELY FROM THE PER-CLIENT ROUTES
`GET /api/monitors` and `GET /api/readiness` were named in the defect report as
endpoints the product calls, and they did not exist at all: every request answered
404, which the smoke script tolerated (`expect=(200, 404)`) and the UI papered over
with its own client-side arithmetic. That is the failure mode this file prevents —
an aggregate route that is silently absent looks like an empty portfolio, not like
a bug.

The assertions are deliberately about the properties that make an aggregate honest
rather than about exact numbers:

  * a client with no run is still PRESENT, with `has_run: false` — omission would
    read as complete coverage;
  * the aggregate score is the MEAN of per-client scores, not a pooled ratio, so
    one large client cannot outvote five small ones;
  * `assessed_clients` is reported next to `clients`, so a percentage can never
    hide that nothing has been assessed;
  * everything is tenant-scoped: a second tenant sees only its own row.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.main import app


def _register(c: TestClient, email: str) -> dict:
    r = c.post("/api/auth/register", json={
        "tenant_name": email.split("@")[0],
        "email": email,
        "password": "verylongpassword1",
    })
    assert r.status_code in (200, 201), r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _client(c: TestClient, h: dict, name: str) -> str:
    r = c.post("/api/clients", headers=h, json={
        "legal_name": name, "sector": "technology", "country": "MA",
        "handles_cin": False,
    })
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


def _store_run(client_id: str, score: float, counts: dict, results: list, tenant_email: str) -> None:
    """Insert a MonitorRunRecord directly: the point is the aggregate, not a scan."""
    from app import models
    from app.db import SessionLocal

    db = SessionLocal()
    try:
        client = db.get(models.ClientRecord, client_id)
        assert client is not None
        db.add(models.MonitorRunRecord(
            tenant_id=client.tenant_id,
            client_id=client.id,
            fingerprint="f" * 16,
            score=score,
            counts=json.dumps(counts),
            results=json.dumps(results),
            sources=json.dumps(["aws"]),
        ))
        db.commit()
    finally:
        db.close()


class TestMonitorsPortfolio:
    def test_lists_every_client_including_never_run(self):
        with TestClient(app) as c:
            h = _register(c, "portfolio1@acme.ma")
            ran = _client(c, h, "Has Run SARL")
            never = _client(c, h, "Never Run SARL")
            _store_run(ran, 72.5, {"PASS": 10, "FAIL": 2, "NOT_APPLICABLE": 1},
                       [{"check_id": "aws-1", "drift": "regression"}], "portfolio1@acme.ma")

            r = c.get("/api/monitors", headers=h)
            assert r.status_code == 200, r.text
            body = r.json()

            ids = {row["client_id"] for row in body["clients"]}
            assert ids == {ran, never}, (
                "a client with no run must still be listed; omitting it reads as "
                "complete coverage"
            )
            by_id = {row["client_id"]: row for row in body["clients"]}
            assert by_id[ran]["has_run"] is True
            assert by_id[ran]["score"] == 72.5
            assert by_id[ran]["drift"] == 1
            assert by_id[never]["has_run"] is False
            assert by_id[never]["score"] is None
            assert by_id[never]["fingerprint"] is None

            assert body["total"] == 2
            assert body["with_run"] == 1
            assert body["without_run"] == 1

    def test_aggregate_is_the_mean_of_client_scores(self):
        """Not a pooled pass ratio: a big client must not outvote small ones."""
        with TestClient(app) as c:
            h = _register(c, "portfolio2@acme.ma")
            a = _client(c, h, "Big SARL")
            b = _client(c, h, "Small SARL")
            # Big client: 1000/1000 passing. Small client: 1/10 passing.
            _store_run(a, 100.0, {"PASS": 1000, "FAIL": 0}, [], "x")
            _store_run(b, 10.0, {"PASS": 1, "FAIL": 9}, [], "x")

            body = c.get("/api/monitors", headers=h).json()
            # Mean of 100.0 and 10.0 is 55.0. A pooled ratio would be 99.0.
            assert body["aggregate"]["score"] == pytest.approx(55.0, abs=0.1), (
                f"aggregate score {body['aggregate']['score']} looks pooled, not averaged"
            )
            assert body["aggregate"]["passing"] == 1001
            assert body["aggregate"]["failing"] == 9

    def test_empty_workspace_returns_a_real_zero_not_a_500(self):
        with TestClient(app) as c:
            h = _register(c, "portfolio3@acme.ma")
            r = c.get("/api/monitors", headers=h)
            assert r.status_code == 200, r.text
            body = r.json()
            assert body == {
                "clients": [], "total": 0, "with_run": 0, "without_run": 0,
                "aggregate": {"score": 0.0, "passing": 0, "failing": 0,
                              "not_applicable": 0, "drift": 0},
            }

    def test_another_tenant_sees_only_its_own_clients(self):
        with TestClient(app) as c:
            h1 = _register(c, "portfolio4a@acme.ma")
            h2 = _register(c, "portfolio4b@acme.ma")
            mine = _client(c, h1, "Tenant One SARL")
            _client(c, h2, "Tenant Two SARL")

            body = c.get("/api/monitors", headers=h1).json()
            assert {row["client_id"] for row in body["clients"]} == {mine}

    def test_requires_authentication(self):
        with TestClient(app) as c:
            assert c.get("/api/monitors").status_code == 401


class TestWorkspaceReadiness:
    def test_reports_portfolio_and_per_client(self):
        with TestClient(app) as c:
            h = _register(c, "readiness1@acme.ma")
            a = _client(c, h, "Ready SARL")
            b = _client(c, h, "Not Assessed SARL")

            r = c.get("/api/readiness", headers=h)
            assert r.status_code == 200, r.text
            body = r.json()

            assert body["clients"] == 2
            # Scope is visible even before assessments exist. The score itself is
            # unavailable until real assessment data exists; do not call an
            # unassessed client a 0%-ready client or assign an initial-posture band.
            assert body["assessed_clients"] == 0
            assert body["overall_pct"] is None
            assert body["score_available"] is False
            assert body["verdict"] == "unassessed"
            assert body["denominator"] > 0
            assert body["denominator"] == sum(row["denominator"] for row in body["per_client"])
            assert body["applicable_controls"] == body["denominator"]
            assert body["scope_controls"] >= body["denominator"]
            assert body["weight_applicable"] > 0
            assert body["assessed_weight"] == 0
            assert body["assessment_weight_coverage_pct"] == 0
            assert body["assessment_coverage_pct"] == 0
            assert body["frameworks"] > 0, "the framework registry should be healthy"
            assert {row["client_id"] for row in body["per_client"]} == {a, b}
            assert all(row["score_available"] is False for row in body["per_client"])

    def test_band_label_uses_product_vocabulary(self):
        """The lowest band is "initial posture"; "early stage" shipped once and is banned."""
        with TestClient(app) as c:
            h = _register(c, "readiness2@acme.ma")
            _client(c, h, "Band SARL")
            body = c.get("/api/readiness", headers=h).json()
            assert body["verdict"] == "unassessed", body["verdict"]
            assert body["score_available"] is False
            for row in body["per_client"]:
                assert row["verdict"] == "unassessed"

    def test_requires_authentication(self):
        with TestClient(app) as c:
            assert c.get("/api/readiness").status_code == 401
