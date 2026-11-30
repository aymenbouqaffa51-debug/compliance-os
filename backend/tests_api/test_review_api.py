"""Security review engagements: scope enforcement, authorization gating, retest evidence.

WHAT THESE PROVE (and why each is a real risk, not a formality)
---------------------------------------------------------------
1. An engagement CANNOT become `active` without `authorized_by` + `rules_of_engagement_ref`.
   Testing a customer's systems with no recorded mandate is the most serious mistake an
   offensive team can make.
2. A finding naming an asset OUTSIDE scope is refused 400 -- server-side, not hidden in the UI.
3. An explicitly EXCLUDED host is refused even when it is inside the in-scope list.
4. `verified_fixed` is refused without a passed retest. `inconclusive` does not close.
5. Every read is tenant-scoped: another tenant's engagement is 404, not 403.
6. The report lists closures that have no retest instead of quietly dropping them.
"""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

GOOD_REPRO = (
    "1. Sign in as tenant A. 2. GET /api/invoices/INV-9001 with tenant B's token. "
    "3. The body returns tenant B's line items. Repeated 3x."
)


def _reg(c: TestClient, email: str, tenant: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123",
    })
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _workspace(email: str) -> str:
    """Create a workspace for the newest tenant; return its id."""
    from app import db as _db
    from app import models

    s = _db.SessionLocal()
    try:
        tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
        rec = models.ClientRecord(
            tenant_id=tenant.id,
            slug="pt-" + email.split("@")[0].replace(".", "-")[:24],
            legal_name="PT Co SARL",
        )
        s.add(rec)
        s.commit()
        return rec.id
    finally:
        s.close()


def _engagement(c: TestClient, h: dict, ws: str, **over) -> dict:
    body = {
        "name": "Q4 external web assessment",
        "methodology": "web",
        "scope_assets": ["app.example.com", "api.example.com"],
        "scope_exclusions": ["billing.example.com"],
        "authorized_by": "Nadia Fassi, CISO",
        "rules_of_engagement_ref": "RoE-2026-Q4-v2",
        "starts_on": "2026-11-01",
        "ends_on": "2026-11-15",
        "lead_tester": "tester@kratossec.example",
    }
    body.update(over)
    r = c.post("/api/security-review/engagements?workspace_id=" + ws, headers=h, json=body)
    assert r.status_code == 201, r.text
    return r.json()


# ─────────────────────────────────────────────────────────────── capability


def test_capability_states_what_automation_cannot_reach():
    """A clean scan must not be presentable as a security review. The boundary is data, not prose."""
    with TestClient(app) as c:
        h = _reg(c, "pt-a@acme.ma", "PT A")
        r = c.get("/api/security-review/capability", headers=h)
        assert r.status_code == 200, r.text
        body = r.json()
        limits = body["specialist"]["limits"]
        assert len(limits) == 6
        ids = {x["id"] for x in limits}
        # The six classes no scanner reaches. If one disappears, the product has started
        # implying automation covers it.
        for expected in ("business-logic", "idor", "auth-bypass",
                         "chained-exploits", "manual-proxy-testing", "cloud-identity-paths"):
            assert expected in ids, "coverage limit %r vanished" % expected
        assert "web" in body["specialist"]["methodologies"]
        assert body["specialist"]["sla_days"]["critical"] == 7


# ──────────────────────────────────────────────────────────── authorization


def test_engagement_cannot_activate_without_authorization():
    with TestClient(app) as c:
        h = _reg(c, "pt-b@acme.ma", "PT B")
        ws = _workspace("pt-b@acme.ma")
        eng = _engagement(c, h, ws, authorized_by="", rules_of_engagement_ref="")

        r = c.patch("/api/security-review/engagements/%s" % eng["id"], headers=h,
                    json={"status": "active"})
        assert r.status_code == 409, r.text
        assert "authorized_by" in r.text

        # Recording only one of the two is still refused.
        r2 = c.patch("/api/security-review/engagements/%s" % eng["id"], headers=h,
                     json={"status": "active", "authorized_by": "Nadia Fassi, CISO"})
        assert r2.status_code == 409, r2.text

        # With both, it activates.
        r3 = c.patch("/api/security-review/engagements/%s" % eng["id"], headers=h,
                     json={"status": "active", "authorized_by": "Nadia Fassi, CISO",
                           "rules_of_engagement_ref": "RoE-2026-Q4-v2"})
        assert r3.status_code == 200, r3.text
        assert r3.json()["status"] == "active"
        assert r3.json()["is_authorized"] is True


def test_engagement_cannot_activate_with_empty_scope():
    with TestClient(app) as c:
        h = _reg(c, "pt-c@acme.ma", "PT C")
        ws = _workspace("pt-c@acme.ma")
        eng = _engagement(c, h, ws, scope_assets=[])
        r = c.patch("/api/security-review/engagements/%s" % eng["id"], headers=h,
                    json={"status": "active"})
        assert r.status_code == 409, r.text
        assert "scope" in r.text.lower()


# ──────────────────────────────────────────────────────────────── scope


def test_finding_outside_scope_is_refused():
    """THE control. A finding must name an asset the engagement was authorized to test."""
    with TestClient(app) as c:
        h = _reg(c, "pt-d@acme.ma", "PT D")
        ws = _workspace("pt-d@acme.ma")
        eng = _engagement(c, h, ws)

        r = c.post("/api/security-review/engagements/%s/findings" % eng["id"], headers=h, json={
            "title": "IDOR in invoice endpoint",
            "severity": "high",
            "asset": "someone-elses.example.org",
            "reproduction": GOOD_REPRO,
        })
        assert r.status_code == 400, r.text
        assert "not in this engagement's scope" in r.text

        # And nothing was written.
        detail = c.get("/api/security-review/engagements/%s" % eng["id"], headers=h).json()
        assert detail["findings"] == 0


def test_excluded_host_is_refused_even_inside_scope():
    """A subdomain of an in-scope host is normally allowed -- unless explicitly excluded."""
    with TestClient(app) as c:
        h = _reg(c, "pt-e@acme.ma", "PT E")
        ws = _workspace("pt-e@acme.ma")
        eng = _engagement(c, h, ws)

        r = c.post("/api/security-review/engagements/%s/findings" % eng["id"], headers=h, json={
            "title": "Weak TLS on billing host",
            "severity": "medium",
            "asset": "billing.example.com",
            "reproduction": GOOD_REPRO,
        })
        assert r.status_code == 400, r.text
        assert "exclusion" in r.text


def test_subdomain_of_an_in_scope_host_is_accepted():
    with TestClient(app) as c:
        h = _reg(c, "pt-f@acme.ma", "PT F")
        ws = _workspace("pt-f@acme.ma")
        eng = _engagement(c, h, ws)
        r = c.post("/api/security-review/engagements/%s/findings" % eng["id"], headers=h, json={
            "title": "Reflected XSS in search parameter",
            "severity": "high",
            "asset": "https://eu.app.example.com/search?q=1",
            "reproduction": GOOD_REPRO,
            "impact": "Session theft via a crafted link.",
        })
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["asset"] == "eu.app.example.com", body["asset"]
        assert body["sla_state"] in ("ok", "due_soon")
        assert body["due_at"], "an SLA due date must be set from severity"


# ────────────────────────────────────────────────────────────── retest gate


def test_verified_fixed_without_retest_is_refused():
    """The status used to be settable with no evidence. Now it is not."""
    with TestClient(app) as c:
        h = _reg(c, "pt-g@acme.ma", "PT G")
        ws = _workspace("pt-g@acme.ma")
        eng = _engagement(c, h, ws)
        f = c.post("/api/security-review/engagements/%s/findings" % eng["id"], headers=h, json={
            "title": "Missing authorization on admin route",
            "severity": "critical",
            "asset": "api.example.com",
            "reproduction": GOOD_REPRO,
        }).json()

        r = c.patch("/api/security-review/findings/%s" % f["id"], headers=h,
                    json={"status": "verified_fixed"})
        assert r.status_code == 409, r.text
        assert "retest" in r.text.lower()


def test_inconclusive_retest_does_not_close_a_finding():
    with TestClient(app) as c:
        h = _reg(c, "pt-h@acme.ma", "PT H")
        ws = _workspace("pt-h@acme.ma")
        eng = _engagement(c, h, ws)
        f = c.post("/api/security-review/engagements/%s/findings" % eng["id"], headers=h, json={
            "title": "Verbose error leaks stack trace",
            "severity": "low",
            "asset": "app.example.com",
            "reproduction": GOOD_REPRO,
        }).json()

        r = c.post("/api/security-review/findings/%s/retest" % f["id"], headers=h, json={
            "outcome": "inconclusive",
            "observed": "Could not reproduce with the original payload; endpoint returned 404.",
        })
        assert r.status_code == 201, r.text
        assert r.json()["finding"]["status"] == "open", (
            "'could not reproduce' must not be recorded as fixed"
        )


def test_passed_retest_closes_the_finding():
    with TestClient(app) as c:
        h = _reg(c, "pt-i@acme.ma", "PT I")
        ws = _workspace("pt-i@acme.ma")
        eng = _engagement(c, h, ws)
        f = c.post("/api/security-review/engagements/%s/findings" % eng["id"], headers=h, json={
            "title": "Directory listing enabled on static host",
            "severity": "medium",
            "asset": "app.example.com",
            "reproduction": GOOD_REPRO,
        }).json()

        r = c.post("/api/security-review/findings/%s/retest" % f["id"], headers=h, json={
            "outcome": "passed",
            "observed": "GET /static/ now returns 403 with autoindex off.",
            "artifact_key": "evidence/2026/pt-i/retest-1.txt",
        })
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["finding"]["status"] == "verified_fixed"
        assert body["finding"]["closing_retest_id"] == body["retest_id"]
        assert body["finding"]["verified"] is True


def test_finding_requires_reproduction_steps():
    with TestClient(app) as c:
        h = _reg(c, "pt-j@acme.ma", "PT J")
        ws = _workspace("pt-j@acme.ma")
        eng = _engagement(c, h, ws)
        r = c.post("/api/security-review/engagements/%s/findings" % eng["id"], headers=h, json={
            "title": "Something looks wrong here",
            "severity": "high",
            "asset": "app.example.com",
            "reproduction": "short",
        })
        assert r.status_code in (400, 422), r.text


# ────────────────────────────────────────────────────────────────── tenancy


def test_another_tenant_cannot_read_my_engagement():
    with TestClient(app) as c:
        h_a = _reg(c, "pt-k@acme.ma", "PT K")
        ws = _workspace("pt-k@acme.ma")
        eng = _engagement(c, h_a, ws)

        h_b = _reg(c, "pt-l@acme.ma", "PT L")
        r = c.get("/api/security-review/engagements/%s" % eng["id"], headers=h_b)
        assert r.status_code == 404, "cross-tenant read returned %s" % r.status_code

        assert c.get("/api/security-review/engagements/%s" % eng["id"], headers=h_a).status_code == 200


def test_engagements_are_listed_per_tenant():
    with TestClient(app) as c:
        h = _reg(c, "pt-m@acme.ma", "PT M")
        body = c.get("/api/security-review/engagements", headers=h).json()
        assert body["count"] == 0, "a new tenant must see no engagements"


# ────────────────────────────────────────────────────────────────── report


def test_report_separates_unverified_closures():
    """A report that drops unverified items reads as a clean engagement. It must not."""
    with TestClient(app) as c:
        h = _reg(c, "pt-n@acme.ma", "PT N")
        ws = _workspace("pt-n@acme.ma")
        eng = _engagement(c, h, ws)
        f = c.post("/api/security-review/engagements/%s/findings" % eng["id"], headers=h, json={
            "title": "Session cookie missing SameSite attribute",
            "severity": "medium",
            "asset": "app.example.com",
            "reproduction": GOOD_REPRO,
        }).json()
        # Marked fixed by the client, but nobody re-tested.
        c.patch("/api/security-review/findings/%s" % f["id"], headers=h, json={"status": "fixed"})

        rep = c.get("/api/security-review/engagements/%s/report" % eng["id"], headers=h)
        assert rep.status_code == 200, rep.text
        body = rep.json()
        assert body["authorization"]["recorded"] is True
        assert body["summary"]["total"] == 1
        assert len(body["closures_without_retest"]) == 1, (
            "a closure with no retest must be listed, not omitted"
        )
        assert body["methodology_limits"], "the report must state what the method did not cover"


def test_report_states_when_authorization_is_not_recorded():
    with TestClient(app) as c:
        h = _reg(c, "pt-o@acme.ma", "PT O")
        ws = _workspace("pt-o@acme.ma")
        eng = _engagement(c, h, ws, authorized_by="", rules_of_engagement_ref="")
        body = c.get("/api/security-review/engagements/%s/report" % eng["id"], headers=h).json()
        assert body["authorization"]["recorded"] is False
