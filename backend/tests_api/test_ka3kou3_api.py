"""Ka3kou3 API: the scanner surface, its tenancy, and its refusals.

WHAT THESE PROVE
  * the engine is first-party and reports itself as such (no binary, no install step);
  * the corpus is exposed with counts that come from the real files;
  * a template that cannot run is refused at CREATION time, not silently accepted;
  * SSE/HTTP-level refusals: an internal target is a 400, never an empty "clean" run;
  * an unknown template id is refused rather than scanning nothing;
  * every read is tenant-scoped: another tenant's run and finding are 404, not 403.

These are the guarantees a customer's auditor would ask about, so they are asserted through
the HTTP surface rather than by calling the engine directly.
"""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app import models  # noqa: E402
from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

GOOD_TEMPLATE = """id: ka3kou3-test-hsts
info:
  name: Missing HSTS
  severity: medium
  tags: [headers]
http:
- method: GET
  path: /
  match:
  - kind: header_absent
    name: Strict-Transport-Security
"""


def _register(c: TestClient, email: str, tenant: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123",
        "first_name": "Nadia", "last_name": "Fassi",
    })
    assert r.status_code == 201, r.text
    lg = c.post("/api/auth/login", json={
        "email": email, "password": "averylongpassword123",
    })
    assert lg.status_code == 200, lg.text
    return {"Authorization": "Bearer " + lg.json()["access_token"],
            "X-Requested-With": "XMLHttpRequest"}


def _workspace(email: str) -> tuple[str, str]:
    """Create a workspace row for the newest tenant. Returns (tenant_id, client_id)."""
    from app import db as _db

    s = _db.SessionLocal()
    try:
        tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
        rec = models.ClientRecord(
            tenant_id=tenant.id,
            slug="k3-" + email.split("@")[0].replace(".", "-")[:24],
            legal_name="K3 Co SARL",
        )
        s.add(rec)
        s.commit()
        return tenant.id, rec.id
    finally:
        s.close()


# ────────────────────────────────────────────────────────────── engine status


def test_status_reports_a_first_party_engine():
    """No install step exists, and reporting one would send an operator hunting."""
    with TestClient(app) as c:
        h = _register(c, "k3-a@acme.ma", "K3 A")
        r = c.get("/api/ka3kou3/status", headers=h)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["engine"] == "ka3kou3"
        assert body["kind"] == "first-party"
        assert body["available"] is True
        assert "binary" not in r.text.lower(), "the payload must not mention an external binary"
        assert body["corpus"]["count"] >= 100, body["corpus"]
        assert body["corpus"]["integrity"], "the corpus digest must be reported"


def test_templates_lists_the_corpus_with_counts():
    with TestClient(app) as c:
        h = _register(c, "k3-b@acme.ma", "K3 B")
        r = c.get("/api/ka3kou3/templates", headers=h)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["total_count"] >= 100
        assert body["builtin_count"] >= 100
        assert body["custom_count"] == 0
        row = body["templates"][0]
        for key in ("id", "name", "severity"):
            assert key in row


def test_templates_filter_by_severity_and_search():
    with TestClient(app) as c:
        h = _register(c, "k3-c@acme.ma", "K3 C")
        crit = c.get("/api/ka3kou3/templates?severity=critical", headers=h).json()
        assert crit["total_count"] > 0
        assert all(t["severity"] == "critical" for t in crit["templates"])

        found = c.get("/api/ka3kou3/templates?q=actuator", headers=h).json()
        assert found["total_count"] > 0
        assert all("actuator" in t["id"].lower() for t in found["templates"])


# ────────────────────────────────────────────────────────────── custom templates


def test_a_valid_custom_template_is_accepted():
    with TestClient(app) as c:
        h = _register(c, "k3-d@acme.ma", "K3 D")
        r = c.post("/api/ka3kou3/templates", headers=h, json={"body": GOOD_TEMPLATE})
        assert r.status_code == 201, r.text
        assert r.json()["id"] == "ka3kou3-test-hsts"
        assert r.json()["source"] == "custom"

        listed = c.get("/api/ka3kou3/templates", headers=h).json()
        assert listed["custom_count"] == 1


def test_an_invalid_custom_template_is_refused_with_a_reason():
    """A template that cannot run must never reach the corpus: it would be listed, selected
    for a scan, and silently match nothing -- which reads as a clean target."""
    with TestClient(app) as c:
        h = _register(c, "k3-e@acme.ma", "K3 E")
        r = c.post("/api/ka3kou3/templates", headers=h, json={"body": "id: x\ninfo: [broken"})
        assert r.status_code == 400, r.text
        assert "problems" in r.text.lower() or "not valid" in r.text.lower()

        # And it did not get stored.
        assert c.get("/api/ka3kou3/templates", headers=h).json()["custom_count"] == 0


def test_a_template_without_severity_is_refused():
    """An unclassified detection would file as informational -- the quietest place for a
    real finding to hide."""
    with TestClient(app) as c:
        h = _register(c, "k3-f@acme.ma", "K3 F")
        body = """id: ka3kou3-no-sev
info:
  name: No severity
http:
- method: GET
  path: /
  match:
  - kind: status
    status: 200
"""
        r = c.post("/api/ka3kou3/templates", headers=h, json={"body": body})
        assert r.status_code == 400, r.text
        assert "severity" in r.text.lower()


# ────────────────────────────────────────────────────────────── scan refusals


def test_scanning_an_internal_target_is_refused():
    """THE security property. Loopback, link-local metadata and RFC1918 must be 400 before
    any request, and the response must say why."""
    with TestClient(app) as c:
        h = _register(c, "k3-g@acme.ma", "K3 G")
        _, cid = _workspace("k3-g@acme.ma")
        for target in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "localhost"):
            r = c.post("/api/ka3kou3/scan", headers=h, json={
                "workspace_id": cid, "target": target,
            })
            assert r.status_code == 400, f"{target}: {r.status_code} {r.text[:120]}"
            assert "refused" in r.text.lower()


def test_scan_with_an_unknown_template_id_is_refused():
    """Scanning nothing and reporting clean is the worst failure a scanner can have."""
    with TestClient(app) as c:
        h = _register(c, "k3-h@acme.ma", "K3 H")
        _, cid = _workspace("k3-h@acme.ma")
        r = c.post("/api/ka3kou3/scan", headers=h, json={
            "workspace_id": cid, "target": "example.com",
            "template_ids": ["does-not-exist"],
        })
        assert r.status_code == 400, r.text
        assert "unknown template" in r.text.lower()


def test_scan_against_an_unknown_workspace_is_404():
    with TestClient(app) as c:
        h = _register(c, "k3-i@acme.ma", "K3 I")
        r = c.post("/api/ka3kou3/scan", headers=h, json={
            "workspace_id": "ffffffffffffffffffffffffffffffff",
            "target": "example.com",
        })
        assert r.status_code == 404, r.text


# ───────────────────────────────────────────────────────────────────── tenancy


def test_another_tenant_cannot_read_my_run():
    """404, not 403: a 403 would confirm the id exists."""
    with TestClient(app) as c:
        h_a = _register(c, "k3-j@acme.ma", "K3 J")
        _, cid = _workspace("k3-j@acme.ma")

        from app import db as _db

        s = _db.SessionLocal()
        try:
            tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
            run = models.ScanRun(
                tenant_id=tenant.id, client_id=cid, target="example.com",
                engine_version="ka3kou3 1.0.0", available=True,
            )
            s.add(run)
            s.commit()
            run_id = run.id
        finally:
            s.close()

        h_b = _register(c, "k3-k@acme.ma", "K3 K")
        r = c.get(f"/api/ka3kou3/runs/{run_id}", headers=h_b)
        assert r.status_code == 404, f"cross-tenant read returned {r.status_code}"

        # The owner can read it.
        assert c.get(f"/api/ka3kou3/runs/{run_id}", headers=h_a).status_code == 200


def test_runs_are_listed_per_tenant():
    with TestClient(app) as c:
        h = _register(c, "k3-l@acme.ma", "K3 L")
        r = c.get("/api/ka3kou3/runs", headers=h)
        assert r.status_code == 200
        assert r.json()["count"] == 0, "a new tenant must see no runs"


# ───────────────────────────────────────────────────────────────── promotion


def test_promoting_a_finding_creates_one_risk_and_is_idempotent():
    """Promotion is one click, so it WILL be clicked twice. A duplicate on the second click
    fills the register with copies of one issue and destroys its value."""
    with TestClient(app) as c:
        h = _register(c, "k3-m@acme.ma", "K3 M")
        tenant_id, cid = _workspace("k3-m@acme.ma")

        from app import db as _db

        s = _db.SessionLocal()
        try:
            f = models.ScanFinding(
                tenant_id=tenant_id, client_id=cid, fingerprint="fp-promote-1",
                template_id="ka3kou3-test-hsts", name="Missing HSTS",
                severity="medium", matched_at="https://example.com/",
                host="example.com", description="HSTS absent",
            )
            s.add(f)
            s.commit()
            fid = f.id
        finally:
            s.close()

        first = c.post(f"/api/ka3kou3/findings/{fid}/promote-risk", headers=h,
                       json={"title": "Missing HSTS on production"})
        assert first.status_code == 201, first.text
        assert first.json()["created"] is True
        risk_id = first.json()["risk_id"]
        assert risk_id

        second = c.post(f"/api/ka3kou3/findings/{fid}/promote-risk", headers=h, json={})
        assert second.status_code == 201, second.text
        assert second.json()["created"] is False, "the second click created a duplicate"
        assert second.json()["risk_id"] == risk_id


def test_promoting_another_tenants_finding_is_404():
    with TestClient(app) as c:
        _register(c, "k3-n@acme.ma", "K3 N")
        tenant_id, cid = _workspace("k3-n@acme.ma")

        from app import db as _db

        s = _db.SessionLocal()
        try:
            f = models.ScanFinding(
                tenant_id=tenant_id, client_id=cid, fingerprint="fp-promote-2",
                template_id="t", name="n", severity="low",
            )
            s.add(f)
            s.commit()
            fid = f.id
        finally:
            s.close()

        h_b = _register(c, "k3-o@acme.ma", "K3 O")
        r = c.post(f"/api/ka3kou3/findings/{fid}/promote-risk", headers=h_b, json={})
        assert r.status_code == 404, r.text


def test_upsert_finding_persists_structured_evidence_and_remediation():
    """Scanner evidence and operator remediation must round-trip through SQL."""
    from types import SimpleNamespace
    from app import db as _db
    from app.deps import Principal
    from app.routers import ka3kou3 as scanner_router

    email = "k3-evidence-persist@acme.ma"
    with TestClient(app) as c:
        _register(c, email, "K3 Evidence Persistence")
        tenant_id, client_id = _workspace(email)

    session = _db.SessionLocal()
    try:
        user = session.query(models.User).filter_by(email=email).one()
        tenant = session.get(models.Tenant, tenant_id)
        principal = Principal(user, tenant)
        finding = SimpleNamespace(
            fingerprint="fp-evidence-persist-001",
            tags=["headers", "regression"],
            evidence={"matched": "Strict-Transport-Security missing", "request_id": "req-1"},
            remediation="Configure Strict-Transport-Security with an approved max-age.",
            template_id="ka3kou3-test-hsts",
            name="Missing HSTS",
            severity="medium",
            matched_at="https://example.com/",
            host="example.com",
            description="HSTS response header is absent.",
            cve_ids=[],
            cwe_ids=["CWE-693"],
            cvss=None,
        )
        assert scanner_router._upsert_finding(
            session, principal, client_id, "run-evidence-1", finding, "ka3kou3"
        ) is True
        session.commit()

        row = session.query(models.ScanFinding).filter_by(
            client_id=client_id, fingerprint=finding.fingerprint
        ).one()
        payload = scanner_router._finding_payload(row)
        assert payload["evidence"] == finding.evidence
        assert payload["remediation"] == finding.remediation

        finding.evidence = {"matched": "reproduced", "request_id": "req-2"}
        finding.remediation = "Apply the corrected response-header policy."
        assert scanner_router._upsert_finding(
            session, principal, client_id, "run-evidence-2", finding, "ka3kou3"
        ) is False
        session.commit()

        rows = session.query(models.ScanFinding).filter_by(
            client_id=client_id, fingerprint=finding.fingerprint
        ).all()
        assert len(rows) == 1
        updated = scanner_router._finding_payload(rows[0])
        assert updated["evidence"] == finding.evidence
        assert updated["remediation"] == finding.remediation
        assert rows[0].scan_run_id == "run-evidence-2"
    finally:
        session.close()
