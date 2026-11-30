"""Tests for the five product registers behind ``routers/product.py``.

Each surface is tested for the three things that are easy to get wrong and
expensive to get wrong in production:

1. **The invariant the product claims.** A vendor risk score that can be typed
   in, a residual score that follows inherent, an accepted risk with no reason,
   a prohibited AI system in production with no review -- each of those is a
   product lie, so each gets a test that fails if the lie comes back.
2. **Tenant isolation.** A second tenant must not be able to read, patch or
   delete the first tenant's rows, and must get a 404 rather than a 403 (no
   existence leak).
3. **The summary arithmetic.** A summary that silently counts the wrong set is
   worse than no summary, because it is trusted.

The DB is per-test-module via ``COMPLIANCE_DB`` in a temp directory, so these
tests never touch a developer's real SQLite file.
"""

import os
import sys
import tempfile
import uuid

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
CORE = os.path.dirname(BACKEND)
sys.path.insert(0, BACKEND)
sys.path.insert(0, CORE)

os.environ.setdefault("COMPLIANCE_JWT_SECRET", "test-secret-not-for-production")
os.environ.setdefault("COMPLIANCE_SECRET_KEY", "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=")

# One throwaway database for this module, set before app.db is imported so the
# engine binds to it. unique suffix keeps parallel runs from colliding.
_DB_DIR = tempfile.mkdtemp(prefix="product-registers-")
os.environ["COMPLIANCE_DB"] = os.path.join(_DB_DIR, "test.db")

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402


def _reg(c, email=None, tenant=None):
    """Register a fresh tenant and return its bearer header."""
    tag = uuid.uuid4().hex[:8]
    body = {
        "tenant_name": tenant or "Tenant %s" % tag,
        "email": email or "owner-%s@acme.ma" % tag,
        "password": "averylongpassword123",
    }
    r = c.post("/api/auth/register", json=body)
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


@pytest.fixture(scope="module")
def client():
    """A TestClient used as a context manager, so the lifespan runs.

    ``TestClient(app)`` without ``with`` never triggers ``lifespan``, so
    ``_apply_schema`` never runs and every request dies with "no such table:
    users". The ``with`` block is what executes startup.
    """
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def c(client):
    return client


# ==================================================================== vendors
def test_vendor_risk_is_computed_not_typed_in(c):
    """The worst possible vendor must land on 100, and every component must show.

    criticality=critical (40) + sensitive data (30) + no DPA (20) + unscheduled
    review (6) = 96, and a lapsed review instead of an unscheduled one is 100.
    """
    h = _reg(c)

    r = c.post("/api/vendors", headers=h, json={
        "name": "Cloud Provider SARL",
        "category": "cloud",
        "criticality": "critical",
        "data_access": "sensitive",
        "dpa_signed": False,
        "review_due": "2020-01-01",  # long past
    })
    assert r.status_code == 201, r.text
    v = r.json()
    assert v["risk_score"] == 100, v
    assert v["risk_band"] == "critical"
    keys = {comp["key"] for comp in v["risk"]["components"]}
    assert keys == {"criticality", "data_access", "missing_dpa", "review_overdue"}, keys
    assert v["risk"]["review_overdue"] is True
    assert v["risk"]["dpa_required"] is True


def test_vendor_with_no_data_access_needs_no_dpa(c):
    """A legal adviser with no data access must not be penalised for a missing DPA."""
    h = _reg(c)
    r = c.post("/api/vendors", headers=h, json={
        "name": "Avocat Conseil",
        "category": "legal",
        "criticality": "low",
        "data_access": "none",
        "dpa_signed": False,
        "review_due": "2099-01-01",
    })
    assert r.status_code == 201, r.text
    v = r.json()
    assert v["risk"]["dpa_required"] is False
    keys = {comp["key"] for comp in v["risk"]["components"]}
    assert "missing_dpa" not in keys, keys
    assert v["risk_score"] == 8, v["risk_score"]  # low only


def test_vendor_duplicate_name_rejected(c):
    h = _reg(c)
    body = {"name": "Stripe", "category": "payments", "data_access": "financial"}
    assert c.post("/api/vendors", headers=h, json=body).status_code == 201
    dup = c.post("/api/vendors", headers=h, json=body)
    assert dup.status_code == 409, dup.text


def test_vendor_summary_counts_only_vendors_that_touch_data(c):
    """DPA coverage must be measured over data-touching active vendors only."""
    h = _reg(c)
    c.post("/api/vendors", headers=h, json={
        "name": "Processor A", "data_access": "personal", "dpa_signed": True,
        "review_due": "2099-01-01"})
    c.post("/api/vendors", headers=h, json={
        "name": "Processor B", "data_access": "sensitive", "dpa_signed": False,
        "review_due": "2099-01-01"})
    c.post("/api/vendors", headers=h, json={
        "name": "No Data Co", "data_access": "none", "dpa_signed": False,
        "review_due": "2099-01-01"})

    s = c.get("/api/vendors/summary", headers=h).json()
    assert s["total"] == 3
    assert s["dpa_required"] == 2, s
    assert s["dpa_signed"] == 1
    assert s["dpa_missing"] == 1
    assert s["dpa_coverage_pct"] == 50
    assert s["reviews_never_scheduled"] == 0


def test_vendor_update_recomputes_score(c):
    h = _reg(c)
    v = c.post("/api/vendors", headers=h, json={
        "name": "Updatable", "criticality": "low", "data_access": "none",
        "review_due": "2099-01-01"}).json()
    assert v["risk_score"] == 8

    r = c.patch("/api/vendors/%s" % v["id"], headers=h, json={
        "criticality": "critical", "data_access": "sensitive"})
    assert r.status_code == 200, r.text
    # 40 (critical) + 30 (sensitive) + 20 (data access now requires a DPA, none on file)
    assert r.json()["risk_score"] == 90, r.json()
    assert r.json()["risk"]["dpa_required"] is True


def test_vendor_delete(c):
    h = _reg(c)
    v = c.post("/api/vendors", headers=h, json={"name": "Temp Vendor"}).json()
    assert c.delete("/api/vendors/%s" % v["id"], headers=h).status_code == 204
    assert c.get("/api/vendors/%s" % v["id"], headers=h).status_code == 404


def test_vendor_tenant_isolation(c):
    h1 = _reg(c, tenant="First Co")
    h2 = _reg(c, tenant="Second Co")
    v = c.post("/api/vendors", headers=h1, json={"name": "Private Vendor"}).json()

    # Wrong tenant: invisible in list, 404 on read (not 403, which leaks existence)
    assert c.get("/api/vendors", headers=h2).json() == []
    assert c.get("/api/vendors/%s" % v["id"], headers=h2).status_code == 404
    assert c.patch("/api/vendors/%s" % v["id"], headers=h2,
                   json={"name": "Hijacked"}).status_code == 404
    assert c.delete("/api/vendors/%s" % v["id"], headers=h2).status_code == 404
    # And the original is untouched
    assert c.get("/api/vendors/%s" % v["id"], headers=h1).json()["name"] == "Private Vendor"


# ====================================================================== risks
def test_risk_scores_are_products_of_likelihood_and_impact(c):
    h = _reg(c)
    r = c.post("/api/risks", headers=h, json={
        "title": "Phishing takes a mailbox",
        "likelihood": 4, "impact": 5,
        "residual_likelihood": 2, "residual_impact": 5,
        "framework_refs": ["ISO27001-A.5.15"],
    })
    assert r.status_code == 201, r.text
    risk = r.json()
    assert risk["inherent_score"] == 20, risk
    assert risk["residual_score"] == 10, risk
    assert risk["inherent_band"] == "critical"
    assert risk["residual_band"] == "medium"
    assert risk["reduction"] == 10
    assert risk["reduction_pct"] == 50
    assert risk["mapped"] is True


def test_risk_likelihood_out_of_range_rejected(c):
    h = _reg(c)
    assert c.post("/api/risks", headers=h, json={
        "title": "Bad range", "likelihood": 6}).status_code == 422
    assert c.post("/api/risks", headers=h, json={
        "title": "Bad range", "impact": 0}).status_code == 422


def test_accepted_risk_requires_a_reason(c):
    """An 'accepted' risk with no reason is an undocumented decision."""
    h = _reg(c)
    r = c.post("/api/risks", headers=h, json={
        "title": "Accept without reason", "status": "accepted"})
    assert r.status_code == 422, r.text
    assert "acceptance_reason" in r.json()["detail"]

    ok = c.post("/api/risks", headers=h, json={
        "title": "Accept with reason", "status": "accepted",
        "acceptance_reason": "Cost of control exceeds loss expectancy; reviewed by CTO 2026-11.",
    })
    assert ok.status_code == 201, ok.text


def test_clearing_acceptance_reason_on_accepted_risk_rejected(c):
    """The guard must fire on PATCH against merged state, not the patch alone."""
    h = _reg(c)
    risk = c.post("/api/risks", headers=h, json={
        "title": "Accepted risk", "status": "accepted",
        "acceptance_reason": "Reviewed and accepted.",
    }).json()

    r = c.patch("/api/risks/%s" % risk["id"], headers=h, json={"acceptance_reason": "  "})
    assert r.status_code == 422, r.text
    # Unrelated patch on the same row must still succeed
    assert c.patch("/api/risks/%s" % risk["id"], headers=h,
                   json={"owner": "CISO"}).status_code == 200


def test_risk_patch_recomputes_both_scores(c):
    h = _reg(c)
    risk = c.post("/api/risks", headers=h, json={
        "title": "Recompute me", "likelihood": 2, "impact": 2}).json()
    assert risk["inherent_score"] == 4

    r = c.patch("/api/risks/%s" % risk["id"], headers=h, json={
        "likelihood": 5, "impact": 5,
        "residual_likelihood": 1, "residual_impact": 1})
    assert r.status_code == 200, r.text
    assert r.json()["inherent_score"] == 25
    assert r.json()["residual_score"] == 1
    assert r.json()["reduction_pct"] == 96


def test_risk_summary_counts_unmapped_and_bands(c):
    h = _reg(c)
    c.post("/api/risks", headers=h, json={
        "title": "Mapped high", "likelihood": 4, "impact": 4,
        "residual_likelihood": 4, "residual_impact": 4,
        "framework_refs": ["SOC2-CC6.1"]})
    c.post("/api/risks", headers=h, json={
        "title": "Unmapped low", "likelihood": 1, "impact": 1,
        "residual_likelihood": 1, "residual_impact": 1})
    c.post("/api/risks", headers=h, json={
        "title": "Closed one", "status": "closed", "likelihood": 3, "impact": 3})

    s = c.get("/api/risks/summary", headers=h).json()
    assert s["total"] == 3
    assert s["open"] == 2, s  # closed excluded from "open"
    assert s["unmapped"] == 2
    assert s["by_status"]["closed"] == 1
    assert s["by_band"]["high"] == 1, s["by_band"]  # residual 4x4 = 16
    assert s["by_band"]["low"] == 1                 # residual 1x1 = 1


def test_risk_tenant_isolation(c):
    h1 = _reg(c, tenant="Risk Co One")
    h2 = _reg(c, tenant="Risk Co Two")
    risk = c.post("/api/risks", headers=h1, json={"title": "Private risk"}).json()
    assert c.get("/api/risks", headers=h2).json() == []
    assert c.get("/api/risks/%s" % risk["id"], headers=h2).status_code == 404
    assert c.patch("/api/risks/%s" % risk["id"], headers=h2,
                   json={"owner": "x"}).status_code == 404


# ================================================================== personnel
def test_personnel_flags_are_derived_from_dates(c):
    """Training lapse and access-review staleness must decay without a job."""
    h = _reg(c)
    r = c.post("/api/personnel", headers=h, json={
        "full_name": "Nadia Bennani",
        "email": "nadia@acme.ma",
        "role": "SRE",
        "employment": "employee",
        "security_training_at": "2020-01-15",   # > 12 months ago
        "mfa_enabled": False,
        "privileged": True,
        "access_review_at": "2022-01-01",       # > 365 days ago
    })
    assert r.status_code == 201, r.text
    p = r.json()
    assert p["training_lapsed"] is True
    assert p["training_age_months"] > 12
    assert p["access_review_stale"] is True
    assert p["needs_attention"] is True


def test_personnel_compliant_person_needs_no_attention(c):
    h = _reg(c)
    import datetime as dt
    today = dt.date.today().isoformat()
    p = c.post("/api/personnel", headers=h, json={
        "full_name": "Youssef Alami",
        "email": "youssef@acme.ma",
        "security_training_at": today,
        "mfa_enabled": True,
        "access_review_at": today,
        "background_check": True,
        "privileged": False,
    }).json()
    assert p["training_lapsed"] is False
    assert p["needs_attention"] is False


def test_personnel_duplicate_email_rejected(c):
    h = _reg(c)
    body = {"full_name": "A Person", "email": "dup@acme.ma"}
    assert c.post("/api/personnel", headers=h, json=body).status_code == 201
    assert c.post("/api/personnel", headers=h, json=body).status_code == 409


def test_offboard_returns_computed_checklist_not_stored_text(c):
    """A privileged engineer and an unprivileged intern get different checklists."""
    h = _reg(c)
    eng = c.post("/api/personnel", headers=h, json={
        "full_name": "Privileged Eng", "email": "eng@acme.ma",
        "privileged": True, "mfa_enabled": True}).json()
    intern = c.post("/api/personnel", headers=h, json={
        "full_name": "Intern", "email": "intern@acme.ma",
        "privileged": False, "employment": "intern"}).json()

    eng_off = c.post("/api/personnel/%s/offboard" % eng["id"], headers=h)
    intern_off = c.post("/api/personnel/%s/offboard" % intern["id"], headers=h)
    assert eng_off.status_code == 200, eng_off.text
    assert intern_off.status_code == 200, intern_off.text

    eng_keys = {i["key"] for i in eng_off.json()["checklist"]}
    intern_keys = {i["key"] for i in intern_off.json()["checklist"]}
    assert "privileged_access" in eng_keys, eng_keys
    assert "privileged_access" not in intern_keys, intern_keys
    # A contractor gets the third-party notification item; an intern does not.
    contractor = c.post("/api/personnel", headers=h, json={
        "full_name": "Contractor", "email": "contractor@acme.ma",
        "employment": "contractor"}).json()
    contract_off = c.post("/api/personnel/%s/offboard" % contractor["id"], headers=h).json()
    assert "client_notification" in {i["key"] for i in contract_off["checklist"]}

    # Offboarding sets status and a stamped end date, and does not revoke anything.
    body = eng_off.json()
    assert body["person"]["status"] == "offboarding"
    assert body["person"]["end_date"] != ""
    assert "revoked yet" in body["note"]


def test_offboard_ended_person_conflicts(c):
    h = _reg(c)
    p = c.post("/api/personnel", headers=h, json={
        "full_name": "Leaver", "email": "leaver@acme.ma"}).json()
    assert c.post("/api/personnel/%s/offboard" % p["id"], headers=h).status_code == 200
    c.patch("/api/personnel/%s" % p["id"], headers=h, json={"status": "ended"})
    assert c.post("/api/personnel/%s/offboard" % p["id"], headers=h).status_code == 409


def test_personnel_summary_gap_counts(c):
    h = _reg(c)
    import datetime as dt
    today = dt.date.today().isoformat()
    c.post("/api/personnel", headers=h, json={
        "full_name": "Gap Person", "email": "gap@acme.ma",
        "mfa_enabled": False, "security_training_at": "2019-01-01",
        "privileged": True, "access_review_at": "2019-01-01"})
    c.post("/api/personnel", headers=h, json={
        "full_name": "Fine Person", "email": "fine@acme.ma",
        "mfa_enabled": True, "security_training_at": today,
        "access_review_at": today, "background_check": True})
    c.post("/api/personnel", headers=h, json={
        "full_name": "Gone Person", "email": "gone@acme.ma", "status": "ended"})

    s = c.get("/api/personnel/summary", headers=h).json()
    assert s["total"] == 3
    assert s["active_headcount"] == 2
    assert s["mfa_gaps"] == 1, s   # ended person excluded
    assert s["training_lapses"] == 1
    assert s["privileged_stale_review"] == 1
    assert len(s["attention_list"]) == 1


def test_personnel_tenant_isolation(c):
    h1 = _reg(c, tenant="HR Co One")
    h2 = _reg(c, tenant="HR Co Two")
    p = c.post("/api/personnel", headers=h1, json={
        "full_name": "Private Person", "email": "p@one.ma"}).json()
    assert c.get("/api/personnel", headers=h2).json() == []
    assert c.get("/api/personnel/%s" % p["id"], headers=h2).status_code == 404
    assert c.post("/api/personnel/%s/offboard" % p["id"], headers=h2).status_code == 404


# ============================================================== commitments
def test_commitment_unmapped_counted_in_summary(c):
    """The commercial point: a promise with no control is a promise nobody works on."""
    h = _reg(c)
    c.post("/api/commitments", headers=h, json={
        "customer_name": "Attijariwafa",
        "commitment": "Provide SOC 2 Type II report within 30 days of request.",
        "source": "contract",
        "framework_refs": ["SOC2-CC9.2"],
        "status": "met",
    })
    c.post("/api/commitments", headers=h, json={
        "customer_name": "Attijariwafa",
        "commitment": "Not less than 99.9% monthly availability.",
        "source": "sla",
        "status": "at_risk",
    })
    c.post("/api/commitments", headers=h, json={
        "customer_name": "OCP",
        "commitment": "Independent security testing of the platform every 12 months.",
        "source": "dpa",
        "framework_refs": ["ISO27001-A.8.8"],
        "status": "met",
    })

    s = c.get("/api/commitments/summary", headers=h).json()
    assert s["total"] == 3
    assert s["customers"] == 2
    assert s["unmapped"] == 1, s
    assert s["mapping_pct"] == 67
    assert s["by_status"]["met"] == 2
    assert s["by_status"]["at_risk"] == 1


def test_commitment_near_due_surfaces_upcoming_and_overdue(c):
    h = _reg(c)
    import datetime as dt
    today = dt.date.today()
    soon = (today + dt.timedelta(days=10)).isoformat()
    past = (today - dt.timedelta(days=5)).isoformat()
    far = (today + dt.timedelta(days=400)).isoformat()

    c.post("/api/commitments", headers=h, json={
        "customer_name": "C1", "commitment": "Due soon item", "due_date": soon})
    c.post("/api/commitments", headers=h, json={
        "customer_name": "C1", "commitment": "Overdue item", "due_date": past})
    c.post("/api/commitments", headers=h, json={
        "customer_name": "C2", "commitment": "Far out item", "due_date": far})

    s = c.get("/api/commitments/summary", headers=h).json()
    assert s["overdue"] == 1
    listed = [c_["commitment"] for c_ in s["near_due"]]
    assert "Due soon item" in listed
    assert "Overdue item" in listed
    assert "Far out item" not in listed
    # Overdue sorts first
    assert listed[0] == "Overdue item"


def test_commitment_mapped_filter(c):
    h = _reg(c)
    c.post("/api/commitments", headers=h, json={
        "customer_name": "Customer A", "commitment": "Mapped one",
        "framework_refs": ["SOC2-CC6.1"]})
    c.post("/api/commitments", headers=h, json={
        "customer_name": "Customer B", "commitment": "Unmapped one"})

    unmapped = c.get("/api/commitments?unmapped=true", headers=h).json()
    assert [x["commitment"] for x in unmapped] == ["Unmapped one"]


def test_commitment_tenant_isolation(c):
    h1 = _reg(c, tenant="Commit Co One")
    h2 = _reg(c, tenant="Commit Co Two")
    x = c.post("/api/commitments", headers=h1, json={
        "customer_name": "Secret Customer", "commitment": "Private promise"}).json()
    assert c.get("/api/commitments", headers=h2).json() == []
    assert c.get("/api/commitments/%s" % x["id"], headers=h2).status_code == 404


# =================================================================  ai_systems
def test_prohibited_deployed_system_requires_review(c):
    """EU AI Act art. 5: a prohibited practice cannot be put into service unflagged."""
    h = _reg(c)
    r = c.post("/api/ai-systems", headers=h, json={
        "name": "Social Scoring Engine",
        "risk_class": "prohibited",
        "deployed": True,
    })
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert "art. 5" in detail, detail
    assert "prohibition_review" in detail

    ok = c.post("/api/ai-systems", headers=h, json={
        "name": "Social Scoring Engine",
        "risk_class": "prohibited",
        "deployed": True,
        "prohibition_review": "Scoring is of internal staff performance, not of citizens "
                              "by a public authority -- outside art. 5(1)(c). Reviewed by DPO.",
    })
    assert ok.status_code == 201, ok.text


def test_prohibited_undeployed_system_needs_no_review(c):
    """The guard is about *deployment*, not classification -- you may register a plan."""
    h = _reg(c)
    r = c.post("/api/ai-systems", headers=h, json={
        "name": "Planned Scoring", "risk_class": "prohibited", "deployed": False})
    assert r.status_code == 201, r.text


def test_flipping_deployed_on_prohibited_system_trips_the_guard(c):
    """The guard must fire on PATCH against merged state, not just on create."""
    h = _reg(c)
    a = c.post("/api/ai-systems", headers=h, json={
        "name": "Prohibited Plan", "risk_class": "prohibited", "deployed": False}).json()
    r = c.patch("/api/ai-systems/%s" % a["id"], headers=h, json={"deployed": True})
    assert r.status_code == 422, r.text

    # Reclassifying an already-deployed minimal system to prohibited trips it too.
    b = c.post("/api/ai-systems", headers=h, json={
        "name": "Minimal Live", "risk_class": "minimal", "deployed": True}).json()
    r2 = c.patch("/api/ai-systems/%s" % b["id"], headers=h, json={"risk_class": "prohibited"})
    assert r2.status_code == 422, r2.text


def test_ai_high_risk_without_oversight_flagged(c):
    h = _reg(c)
    a = c.post("/api/ai-systems", headers=h, json={
        "name": "CV Screener", "risk_class": "high",
        "annex_iii": True, "human_oversight": False,
        "deployed": True}).json()
    assert a["oversight_required"] is True
    assert a["oversight_gap"] is True

    fixed = c.patch("/api/ai-systems/%s" % a["id"], headers=h,
                    json={"human_oversight": True}).json()
    assert fixed["oversight_gap"] is False


def test_ai_stale_assessment_flagged_only_when_deployed(c):
    h = _reg(c)
    a = c.post("/api/ai-systems", headers=h, json={
        "name": "Old Assessment", "risk_class": "limited",
        "deployed": True, "assessment_at": "2020-01-01"}).json()
    assert a["assessment_stale"] is True
    b = c.post("/api/ai-systems", headers=h, json={
        "name": "Old But Not Live", "risk_class": "limited",
        "deployed": False, "assessment_at": "2020-01-01"}).json()
    assert b["assessment_stale"] is False


def test_ai_summary_counts(c):
    h = _reg(c)
    c.post("/api/ai-systems", headers=h, json={
        "name": "High One", "risk_class": "high", "annex_iii": True,
        "human_oversight": False, "deployed": True, "assessment_at": "2026-01-01"})
    c.post("/api/ai-systems", headers=h, json={
        "name": "Minimal One", "risk_class": "minimal", "deployed": True,
        "assessment_at": "2026-11-01"})
    c.post("/api/ai-systems", headers=h, json={
        "name": "Prohibited Plan", "risk_class": "prohibited", "deployed": False})

    s = c.get("/api/ai-systems/summary", headers=h).json()
    assert s["total"] == 3
    assert s["deployed"] == 2
    assert s["by_risk_class"]["high"] == 1
    assert s["by_risk_class"]["prohibited"] == 1
    assert s["annex_iii"] == 1
    assert s["oversight_gaps"] == 1
    assert s["prohibited_deployed"] == 0
    assert s["unassessed"] == 1


def test_ai_tenant_isolation(c):
    h1 = _reg(c, tenant="AI Co One")
    h2 = _reg(c, tenant="AI Co Two")
    a = c.post("/api/ai-systems", headers=h1, json={"name": "Private Model"}).json()
    assert c.get("/api/ai-systems", headers=h2).json() == []
    assert c.get("/api/ai-systems/%s" % a["id"], headers=h2).status_code == 404
    assert c.patch("/api/ai-systems/%s" % a["id"], headers=h2,
                   json={"name": "Hijack"}).status_code == 404


# ================================================================ cross-cutting
def test_every_register_requires_authentication(c):
    """An unauthenticated read must 401/403 on every surface, not return []."""
    for path in ("/api/vendors", "/api/vendors/summary", "/api/risks",
                 "/api/risks/summary", "/api/personnel", "/api/personnel/summary",
                 "/api/commitments", "/api/commitments/summary",
                 "/api/ai-systems", "/api/ai-systems/summary"):
        r = c.get(path)
        assert r.status_code in (401, 403), (path, r.status_code)


def test_auditor_role_cannot_write(c):
    """An external auditor may read every register and write none.

    RBAC is proved end to end rather than by inspecting the constant: register an
    owner, demote the user to external_auditor in the database, log in again and
    attempt a write. If require_write ever stopped consulting WRITE_ROLES, this
    fails on the 201.
    """
    tag = uuid.uuid4().hex[:8]
    email = "auditor-%s@audit.ma" % tag
    reg = c.post("/api/auth/register", json={
        "tenant_name": "Audit Co %s" % tag,
        "email": email,
        "password": "averylongpassword123",
    })
    assert reg.status_code == 201, reg.text
    owner_h = {"Authorization": "Bearer " + reg.json()["access_token"]}

    # The owner can write, so the tenant and its register are real.
    assert c.post("/api/vendors", headers=owner_h,
                  json={"name": "Writable Vendor"}).status_code == 201

    # Demote to auditor directly in the DB, then log in again to pick up the role.
    from sqlalchemy import select
    from app import models
    from app.db import SessionLocal

    db = SessionLocal()
    try:
        user = db.execute(
            select(models.User).where(models.User.email == email)
        ).scalars().first()
        assert user is not None
        user.role = models.ROLE_EXTERNAL_AUDITOR
        db.commit()
    finally:
        db.close()

    login = c.post("/api/auth/login", json={"email": email, "password": "averylongpassword123"})
    assert login.status_code == 200, login.text
    assert login.json()["role"] == models.ROLE_EXTERNAL_AUDITOR
    auditor_h = {"Authorization": "Bearer " + login.json()["access_token"]}

    # Reads succeed on every surface.
    for path in ("/api/vendors", "/api/risks", "/api/personnel",
                 "/api/commitments", "/api/ai-systems"):
        assert c.get(path, headers=auditor_h).status_code == 200, path

    # Writes are refused with 403, not silently accepted.
    assert c.post("/api/vendors", headers=auditor_h,
                  json={"name": "Auditor Vendor"}).status_code == 403
    assert c.post("/api/risks", headers=auditor_h,
                  json={"title": "Auditor risk"}).status_code == 403
    assert c.post("/api/commitments", headers=auditor_h,
                  json={"customer_name": "Cust", "commitment": "auditor promise"}).status_code == 403
