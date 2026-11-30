"""Tests for the paid human-assessment layer.

The gate is the point: an engagement must not be startable without a recorded
signed authorisation. These tests exist to make that impossible to regress.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
CORE = os.path.dirname(BACKEND)
sys.path.insert(0, BACKEND)
sys.path.insert(0, CORE)

os.environ.setdefault("COMPLIANCE_JWT_SECRET", "test-secret-not-for-production")
os.environ.setdefault("COMPLIANCE_SECRET_KEY", "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=")

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from compliance_os import engagement as E  # noqa: E402


AUTHED = {
    "type_id": "web-app-essential",
    "scope_hosts": ["app.atlas.ma", "*.api.atlas.ma"],
    "scope_signed": True,
    "authorisation_ref": "AUTH-2026-014",
    "window_start": "2026-12-01",
    "window_end": "2026-12-06",
}


def _reg(c, email="eng@acme.ma", tenant="Eng Co"):
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123"})
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _client(c, h, name="Eng Client SARL"):
    r = c.post("/api/clients", headers=h, json={"legal_name": name, "domain": "atlas.ma"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


# The gate
def test_unsigned_engagement_cannot_start():
    """Core rule: no signed scope, no testing. This is the legal cover."""
    e = E.Engagement(client_id="c", type_id="web-app-essential",
                     scope_hosts=["app.x.ma"])
    gate = E.can_start(e)
    assert gate["allowed"] is False
    joined = " ".join(gate["blocking"])
    assert "scope_signed" in joined
    assert "authorisation_ref" in joined


def test_fully_authorised_engagement_can_start():
    e = E.engagement_from_dict(AUTHED)
    e.client_id = "c"
    gate = E.can_start(e)
    assert gate["allowed"] is True, gate["blocking"]


def test_window_end_before_start_is_blocked():
    d = dict(AUTHED, window_start="2026-12-10", window_end="2026-12-01")
    e = E.engagement_from_dict(d)
    e.client_id = "c"
    gate = E.can_start(e)
    assert gate["allowed"] is False
    assert any("ends before" in b for b in gate["blocking"])


def test_api_blocks_status_transition_without_authorisation():
    with TestClient(app) as c:
        h = _reg(c, "e1@acme.ma", "Gate Co")
        cid = _client(c, h, "Unsigned SARL")
        r = c.post(f"/api/clients/{cid}/engagements", headers=h, json={
            "type_id": "web-app-essential", "scope_hosts": ["app.x.ma"]})
        assert r.status_code == 201, r.text
        eid = r.json()["id"]
        assert r.json()["can_start"]["allowed"] is False

        # try to authorise it anyway
        bad = c.patch(f"/api/clients/{cid}/engagements/{eid}", headers=h,
                      json={"status": "authorised"})
        assert bad.status_code == 400, bad.text
        detail = bad.json()["detail"]
        assert "blocking" in detail
        assert any("scope_signed" in b for b in detail["blocking"])


def test_api_allows_transition_once_paperwork_complete():
    with TestClient(app) as c:
        h = _reg(c, "e2@acme.ma", "Signed Co")
        cid = _client(c, h, "Signed SARL")
        r = c.post(f"/api/clients/{cid}/engagements", headers=h, json=AUTHED)
        assert r.status_code == 201, r.text
        body = r.json()
        eid = body["id"]
        assert body["can_start"]["allowed"] is True
        assert body["price_mad"] == 28000

        ok = c.patch(f"/api/clients/{cid}/engagements/{eid}", headers=h,
                     json={"status": "authorised"})
        assert ok.status_code == 200, ok.text
        assert ok.json()["status"] == "authorised"


# Scope
def test_scope_wildcard_covers_subdomains_not_parent():
    hosts = ["app.x.ma", "*.api.x.ma"]
    assert E.in_scope("app.x.ma", hosts) is True
    assert E.in_scope("v2.api.x.ma", hosts) is True
    assert E.in_scope("api.x.ma", hosts) is False      # parent not covered
    assert E.in_scope("other.x.ma", hosts) is False


def test_scope_rejects_suffix_trick():
    """`app.x.ma.attacker.net` must never be considered in scope."""
    assert E.in_scope("app.x.ma.attacker.net", ["app.x.ma"]) is False
    assert E.in_scope("evil-api.x.ma", ["*.api.x.ma"]) is False


def test_scope_rejects_cidr():
    res = E.validate_scope(["10.0.0.0/24"])
    assert res["valid"] is False
    assert any("CIDR" in p for p in res["problems"])


def test_scope_check_endpoint():
    with TestClient(app) as c:
        h = _reg(c, "e3@acme.ma", "Scope Co")
        cid = _client(c, h, "Scope SARL")
        eid = c.post(f"/api/clients/{cid}/engagements", headers=h,
                     json=AUTHED).json()["id"]

        inside = c.post(f"/api/clients/{cid}/engagements/{eid}/scope-check",
                        headers=h, json={"host": "app.atlas.ma"})
        assert inside.status_code == 200
        assert inside.json()["in_scope"] is True

        outside = c.post(f"/api/clients/{cid}/engagements/{eid}/scope-check",
                         headers=h, json={"host": "mail.atlas.ma"})
        assert outside.status_code == 200
        assert outside.json()["in_scope"] is False
        assert "unauthorised" in outside.json()["reason"].lower()


# Catalogue and economics
def test_catalogue_has_productised_offers():
    with TestClient(app) as c:
        h = _reg(c, "e4@acme.ma", "Cat Co")
        r = c.get("/api/engagements/catalogue", headers=h)
        assert r.status_code == 200
        body = r.json()
        assert len(body["types"]) >= 3
        for t in body["types"]:
            assert t["price_mad"] > 0
            assert t["days"] > 0
            assert t["deliverables"]
            assert t["scope_summary"]
        assert "readiness" in body["pricing_ladder"]


def test_summary_computes_pipeline_and_margin():
    with TestClient(app) as c:
        h = _reg(c, "e5@acme.ma", "Rev Co")
        cid = _client(c, h, "Revenue SARL")

        eid = c.post(f"/api/clients/{cid}/engagements", headers=h,
                     json=AUTHED).json()["id"]
        c.patch(f"/api/clients/{cid}/engagements/{eid}", headers=h,
                json={"status": "in_progress"})

        c.post("/api/testers", headers=h, json={
            "name": "Yassine B", "contact_email": "y@team.ma",
            "specialisms": ["web", "api"], "years_experience": 6,
            "day_rate_mad": 4000, "day_rate_eur": 366,
            "nda_signed": True, "terms_ref": "TERMS-1"})

        r = c.get("/api/engagements/summary", headers=h)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["revenue_pipeline_mad"] == 28000
        assert body["testers"]["deployable"] == 1
        assert body["testers"]["average_day_rate_mad"] == 4000


# Testers
def test_tester_not_deployable_without_nda():
    with TestClient(app) as c:
        h = _reg(c, "e6@acme.ma", "Nda Co")
        r = c.post("/api/testers", headers=h, json={
            "name": "No NDA", "contact_email": "nonda@team.ma",
            "day_rate_mad": 3000})
        assert r.status_code == 201, r.text
        assert r.json()["deployable"] is False

        up = c.patch(f"/api/testers/{r.json()['id']}", headers=h,
                     json={"nda_signed": True, "terms_ref": "T-9"})
        assert up.status_code == 200
        assert up.json()["deployable"] is True


def test_tester_duplicate_email_refused():
    with TestClient(app) as c:
        h = _reg(c, "e7@acme.ma", "Dup Co")
        payload = {"name": "A Tester", "contact_email": "dup@team.ma"}
        assert c.post("/api/testers", headers=h, json=payload).status_code == 201
        assert c.post("/api/testers", headers=h, json=payload).status_code == 409


# Checklist
def test_checklist_tracks_missing_deliverables():
    e = E.engagement_from_dict(AUTHED)
    e.client_id = "c"
    items = E.deliverable_checklist(e)
    by = {i["item"]: i["done"] for i in items}
    assert by["Signed scope and authorisation on file"] is True
    assert by["At least one verified finding recorded"] is False
    assert by["Retest scheduled"] is False


# Isolation
def test_engagement_tenant_isolation():
    with TestClient(app) as c:
        h1 = _reg(c, "e8a@acme.ma", "Iso A")
        h2 = _reg(c, "e8b@other.ma", "Iso B")
        cid = _client(c, h1, "Private Eng SARL")
        eid = c.post(f"/api/clients/{cid}/engagements", headers=h1,
                     json=AUTHED).json()["id"]
        assert c.get(f"/api/clients/{cid}/engagements", headers=h2).status_code == 404
        assert c.patch(f"/api/clients/{cid}/engagements/{eid}", headers=h2,
                       json={"status": "closed"}).status_code == 404


def test_engagement_duplicate_refused():
    with TestClient(app) as c:
        h = _reg(c, "e9@acme.ma", "DupEng Co")
        cid = _client(c, h, "Dup Eng SARL")
        assert c.post(f"/api/clients/{cid}/engagements", headers=h,
                      json=AUTHED).status_code == 201
        assert c.post(f"/api/clients/{cid}/engagements", headers=h,
                      json=AUTHED).status_code == 409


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
            import traceback
            print("  ERROR %s: %s" % (name, exc))
            traceback.print_exc()
            failed += 1
    print()
    print("%d passed, %d failed, %d total" % (passed, failed, len(tests)))
    raise SystemExit(0 if failed == 0 else 1)
