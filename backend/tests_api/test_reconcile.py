"""Tests for control-state reconciliation.

These exist because the bug being fixed was invisible: gaps stayed at 0 and the
suite was green. Every test here asserts that recorded evidence MOVES a control
state, so a future refactor that disconnects the two worlds fails loudly.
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
from compliance_os import reconcile as R  # noqa: E402


def _reg(c, email, tenant):
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123"})
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _client(c, h, name, domain="ovh.com"):
    """Create a client whose domain is AUTHORISED for perimeter probing.

    FOUND BY INDEPENDENT VERIFICATION: these tests used to POST /monitor/run
    straight after creating a client, which meant the perimeter collector probed a
    domain the tenant had never proved it owned. That was the vulnerability (see
    RC finding #5), not a test convenience -- a tenant could point the weekly
    monitor at any public host and generate plausible compliance evidence about a
    company that never hired them.

    The gate now refuses, so the fixture has to supply the proof. It is written
    directly through the ORM rather than via POST /assets + the DNS/HTTP verify
    step because these tests are about reconciliation arithmetic, not ownership
    proof (that flow has its own tests in test_asset_ownership.py and
    test_scanners.py). The row is the same shape the verify endpoint produces:
    verified, with a 90-day horizon.
    """
    r = c.post("/api/clients", headers=h, json={"legal_name": name, "domain": domain})
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    if domain:
        import datetime as _dt
        import uuid

        from app import models
        from app.db import SessionLocal

        now = _dt.datetime.now(_dt.timezone.utc)
        me = c.get("/api/auth/me", headers=h).json()
        db = SessionLocal()
        try:
            asset = models.VerifiedAsset(
                tenant_id=me["tenant_id"], client_id=cid, hostname=domain,
                method="dns_txt", token="kratossec-verify-" + uuid.uuid4().hex,
                verified=True, verified_at=now,
                verified_until=now + _dt.timedelta(days=90))
            db.add(asset)
            db.commit()
            asset_id = asset.id
        finally:
            db.close()
        connected = c.post(
            f"/api/clients/{cid}/integrations/perimeter/connect",
            headers=h, json={"asset_id": asset_id},
        )
        assert connected.status_code == 200, connected.text
    return cid


# ============================================================== resolver
C = R.EvidenceClaim


def test_failing_check_creates_gap():
    state, dec, _ = R.resolve_state([
        C("iso-27001-2022", "A.8.24", "monitor", "open", "medium", "gap", "hsts", "PER-03")])
    assert state == "gap"
    assert dec.source == "monitor"


def test_passing_check_is_implemented():
    state, _, _ = R.resolve_state([
        C("iso-27001-2022", "A.8.24", "monitor", "clear", "low", "implemented", "ok", "PER-01")])
    assert state == "implemented"


def test_verified_exploit_beats_passing_check():
    """A config check passing must never mask a verified exploitable flaw."""
    state, dec, _ = R.resolve_state([
        C("iso-27001-2022", "A.5.15", "monitor", "clear", "low", "implemented", "ok", "P"),
        C("iso-27001-2022", "A.5.15", "offensive", "open", "critical", "gap", "idor", "f")])
    assert state == "gap"
    assert dec.source == "offensive"


def test_human_verdict_survives_medium_signal():
    """Automation must not silently overwrite a person's documented judgement."""
    state, _, notes = R.resolve_state(
        [C("iso-27001-2022", "A.8.24", "monitor", "open", "medium", "gap", "h", "P")],
        manual_state="implemented", manual_is_human=True)
    assert state == "implemented"
    assert notes, "the conflict must be recorded, not hidden"


def test_human_verdict_is_never_overwritten_by_critical():
    """Even a critical technical finding cannot mutate a signed human assessment."""
    state, _, notes = R.resolve_state(
        [C("iso-27001-2022", "A.5.15", "offensive", "open", "critical", "gap", "i", "f")],
        manual_state="implemented", manual_is_human=True)
    assert state == "implemented"
    assert any("preserved" in n and "review conflict" in n for n in notes)


def test_human_gap_is_not_overwritten_by_automated_pass():
    state, _, notes = R.resolve_state([
        C("iso-27001-2022", "A.8.8", "monitor", "clear", "low", "implemented",
          "check passed", "GH-04")],
        manual_state="gap", manual_is_human=True)
    assert state == "gap"
    assert notes and "preserved" in notes[0]


def test_kev_cve_remains_visible_but_does_not_overwrite_human():
    state, _, notes = R.resolve_state([
        C("iso-27001-2022", "A.8.8", "cve", "open", "medium", "gap",
          "CVE-2021-44228 (CISA KEV) on apache:log4j", "CVE-2021-44228")],
        manual_state="implemented", manual_is_human=True)
    assert state == "implemented"
    assert notes and "CVE-2021-44228" in notes[0]


def test_pass_plus_collector_error_does_not_award_implementation_credit():
    claims = [
        C("iso-27001-2022", "A.8.24", "monitor", "clear", "low", "implemented", "TLS pass", "CF-01"),
        C("iso-27001-2022", "A.8.24", "monitor", "unknown", "unknown", "not_assessed", "collector unavailable", "CF-02"),
    ]
    state, deciding, notes = R.resolve_state(claims, "not_assessed", False)
    assert state == "not_assessed"
    assert deciding is not None and deciding.direction == "unknown"
    assert notes and "could not be evaluated" in notes[0]


def test_fail_plus_collector_error_remains_a_gap():
    claims = [
        C("iso-27001-2022", "A.8.24", "monitor", "open", "high", "gap", "TLS 1.0", "CF-01"),
        C("iso-27001-2022", "A.8.24", "monitor", "unknown", "unknown", "not_assessed", "collector unavailable", "CF-02"),
    ]
    assert R.resolve_state(claims, "not_assessed", False)[0] == "gap"


def test_collector_error_never_rewrites_human_signoff():
    claims = [C("iso-27001-2022", "A.8.24", "monitor", "unknown", "unknown", "not_assessed", "collector unavailable", "CF-02")]
    assert R.resolve_state(claims, "implemented", True)[0] == "implemented"


def test_no_evidence_is_not_assessed():
    assert R.resolve_state([])[0] == "not_assessed"


def test_medium_finding_is_partial():
    state, _, _ = R.resolve_state([
        C("iso-27001-2022", "A.8.12", "nuclei", "open", "medium", "partial", "e", "t")])
    assert state == "partial"


def test_cwe_maps_to_control():
    assert R.controls_for_cwe(["cwe-639"]) == {"A.5.15", "A.5.18"}
    assert R.controls_for_cwe(["CWE-89"]) == {"A.8.28"}


def test_tags_map_to_controls():
    assert "A.8.24" in R.controls_for_tags(["tls"])
    assert "A.8.8" in R.controls_for_tags(["cve"])


def test_monitor_mapping_is_direct_and_framework_scoped():
    from app.reconcile_service import _targets_for_monitor_result

    cloudflare_spf = _targets_for_monitor_result({
        "check_id": "CF-18",
        "controls": ["A.5.14", "A.8.20", "CC6.7"],
        "maps_to": ["MA05-20-12"],
        "frameworks": ["iso-27001-2022", "soc2-tsc", "loi-05-20"],
    })
    assert ("iso-27001-2022", "A.5.14") in cloudflare_spf
    assert ("soc2-tsc", "CC6.7") in cloudflare_spf
    assert ("loi-05-20", "MA05-20-12") in cloudflare_spf
    assert not any(fid in {"swiss-nfadp", "uk-gdpr"} for fid, _ in cloudflare_spf)

    github_2fa = _targets_for_monitor_result({
        "check_id": "GH-01", "controls": ["A.5.17", "A.8.5"],
        "maps_to": ["MA05-20-11"],
        "frameworks": ["iso-27001-2022", "soc2-tsc"],
    })
    assert github_2fa
    assert not any(fid == "owasp-asvs-5.0" for fid, _ in github_2fa)
    assert not any(fid == "iso-42005" for fid, _ in github_2fa)


def test_real_bug_reported_checks_do_not_leak_into_unrelated_frameworks():
    """Lock the actual catalogue rows from the client report against false positives."""
    from compliance_os.checks import load_checks
    from app.reconcile_service import _targets_for_monitor_result

    checks = {item.id: item for item in load_checks()}
    for check_id in ("CF-18", "GH-01", "CF-01", "GH-05"):
        check = checks[check_id]
        targets = _targets_for_monitor_result({
            "check_id": check.id,
            "controls": check.controls,
            "maps_to": check.maps_to,
            "frameworks": check.frameworks,
        })
        assert targets, check_id
        assert all(fid in check.frameworks for fid, _ in targets), check_id

    cf18 = _targets_for_monitor_result({
        "check_id": "CF-18", "controls": checks["CF-18"].controls,
        "maps_to": checks["CF-18"].maps_to, "frameworks": checks["CF-18"].frameworks,
    })
    assert not any(fid in {"swiss-nfadp", "uk-gdpr"} for fid, _ in cf18)

    for check_id in ("GH-01", "CF-01"):
        check = checks[check_id]
        targets = _targets_for_monitor_result({
            "check_id": check.id, "controls": check.controls,
            "maps_to": check.maps_to, "frameworks": check.frameworks,
        })
        assert not any(fid == "owasp-asvs-5.0" for fid, _ in targets), check_id

    gh05 = checks["GH-05"]
    gh05_targets = _targets_for_monitor_result({
        "check_id": gh05.id, "controls": gh05.controls,
        "maps_to": gh05.maps_to, "frameworks": gh05.frameworks,
    })
    assert not any(fid == "iso-42005" for fid, _ in gh05_targets)
    assert checks["GH-06"].operator == "lte" and checks["GH-06"].value == 5


def test_monitor_mapping_does_not_expand_transitively_from_iso_controls():
    from app.reconcile_service import _exact_targets

    targets = _exact_targets({"A.8.24"}, ["iso-27001-2022", "owasp-asvs-5.0", "uk-gdpr"])
    assert all(fid == "iso-27001-2022" for fid, _ in targets)




def _install_decisive_perimeter_fixture(monkeypatch):
    """Use deterministic read-only observations instead of live public DNS/TLS."""
    from app import monitor_dispatch
    from compliance_os.checks import Observation

    values = {
        "tls": {"min_version": "1.0", "days_to_expiry": 1},
        "headers": {
            "hsts_present": False, "hsts_max_age": 0, "csp_present": False,
            "x_content_type_options": "", "frame_protection": False,
            "server_banner_discloses_version": True,
        },
        "dns": {
            "spf_present": False, "dmarc_present": False,
            "dmarc_policy": "none", "dkim_present": False,
            "zone_transfer_open": True,
        },
    }
    monkeypatch.setitem(
        monitor_dispatch.PROVIDER_BUILDERS,
        "perimeter",
        lambda cfg, secret: (lambda: Observation(source="perimeter", values=values,
                                                   meta={"fixture": "deterministic-test"})),
    )

# ============================================================== API e2e
def test_api_reconcile_moves_gaps_from_zero(monkeypatch):
    """The headline regression: a real scan must produce real gaps."""
    _install_decisive_perimeter_fixture(monkeypatch)
    with TestClient(app) as c:
        h = _reg(c, "rc1@acme.ma", "Recon A")
        cid = _client(c, h, "Recon A SARL")

        before = c.post(f"/api/clients/{cid}/reconcile", headers=h).json()
        assert before["gaps"] == 0
        assert before["not_assessed"] > 0

        run = c.post(f"/api/clients/{cid}/monitor/run", headers=h).json()
        assert run["counts"]["FAIL"] > 0, run["counts"]

        after = c.post(f"/api/clients/{cid}/reconcile", headers=h).json()
        assert after["gaps"] > 0, "a failing scan must create gaps"
        assert after["not_assessed"] < before["not_assessed"]
        assert after["by_source"].get("monitor", 0) > 0


def test_monitor_evidence_snapshot_is_visible_and_hash_checked(monkeypatch):
    """Customers can inspect real collector facts, but only after the digest verifies."""
    import json
    from app import models
    from app.db import SessionLocal
    from sqlalchemy import select

    _install_decisive_perimeter_fixture(monkeypatch)
    with TestClient(app) as c:
        h = _reg(c, "snapshot@acme.ma", "Snapshot customer")
        cid = _client(c, h, "Snapshot customer SARL")
        run = c.post(f"/api/clients/{cid}/monitor/run", headers=h)
        assert run.status_code == 200, run.text

        listed = c.get(f"/api/clients/{cid}/evidence", headers=h)
        assert listed.status_code == 200, listed.text
        monitor_rows = [row for row in listed.json() if str(row.get("source", "")).startswith("monitor:")]
        assert monitor_rows, "the monitor run must create customer-visible evidence"
        row = monitor_rows[0]
        assert row["snapshot_verified"] is True
        assert row["snapshot_sha256"] == row["sha256"]
        assert row["monitor_snapshot"]["check_id"]
        assert row["monitor_snapshot"]["outcome"] in {"PASS", "FAIL", "ERROR"}
        assert "tenant_id" not in row["monitor_snapshot"]
        assert "client_id" not in row["monitor_snapshot"]

        # Manual evidence must not expose arbitrary metadata through this projection.
        fw = row["framework_id"]
        ctrl = row["control_id"]
        manual = c.post(
            f"/api/clients/{cid}/frameworks/{fw}/controls/{ctrl}/evidence",
            headers=h,
            json={"kind": "attestation", "summary": "Manual note", "source": "manual"},
        )
        assert manual.status_code == 201, manual.text
        manual_id = manual.json()["id"]

        db = SessionLocal()
        try:
            record = db.execute(select(models.EvidenceRecord).where(
                models.EvidenceRecord.id == row["id"]
            )).scalars().first()
            assert record is not None
            meta = json.loads(record.meta)
            meta["snapshot"]["outcome"] = "PASS" if meta["snapshot"]["outcome"] != "PASS" else "FAIL"
            record.meta = json.dumps(meta, sort_keys=True, ensure_ascii=False)
            db.commit()
        finally:
            db.close()

        refreshed = c.get(f"/api/clients/{cid}/evidence", headers=h)
        assert refreshed.status_code == 200
        tampered = next(item for item in refreshed.json() if item["id"] == row["id"])
        assert tampered["snapshot_verified"] is False
        assert tampered.get("monitor_snapshot") is None
        manual_row = next(item for item in refreshed.json() if item["id"] == manual_id)
        assert manual_row.get("monitor_snapshot") is None


def test_api_monitor_run_auto_reconciles(monkeypatch):
    """No explicit reconcile call: the write path must do it."""
    _install_decisive_perimeter_fixture(monkeypatch)
    with TestClient(app) as c:
        h = _reg(c, "rc2@acme.ma", "Recon B")
        cid = _client(c, h, "Recon B SARL")
        c.post(f"/api/clients/{cid}/monitor/run", headers=h)

        rd = c.get(f"/api/clients/{cid}/readiness", headers=h).json()
        # Decisive exact-mapped automated checks contribute to the weighted
        # posture, while human sign-off stays independently empty and unchanged.
        assert rd["score_available"] is True, rd
        assert rd["overall_pct"] is not None, rd
        assert rd["open_gaps"] > 0, rd
        assert rd["assessed"] > 0, rd
        assert rd["automated_observations"] > 0, rd
        assert rd["human_signed_off"] == 0, rd
        assert rd["human_assessment_coverage_pct"] == 0.0, rd
        assert rd["evidence_count"] > 0, rd
        assert rd["totals"]["gap"] > 0, rd


def test_api_offensive_finding_flags_control():
    with TestClient(app) as c:
        h = _reg(c, "rc3@acme.ma", "Recon C")
        cid = _client(c, h, "Recon C SARL")

        c.post(f"/api/clients/{cid}/offensive-findings", headers=h, json={
            "title": "IDOR exposes tenant invoices",
            "severity": "critical", "asset": "app.x.ma",
            "reproduction": "Auth as A, GET B's invoice id, full record returned.",
            "cwe_ids": ["CWE-639"], "controls": ["A.5.15"], "verified": True})

        ctrls = c.get(f"/api/clients/{cid}/controls?observed_state=gap", headers=h).json()
        ids = {x["control_id"] for x in ctrls}
        flagged = next((x for x in ctrls if x["control_id"] == "A.5.15"), None)
        assert "A.5.15" in ids, "the verified finding must flag its mapped control"
        assert flagged["state"] == "gap" and flagged["observed_state"] == "gap"
        assert flagged["state_source"] == "automated"

        hit = next(x for x in ctrls if x["control_id"] == "A.5.15")
        assert hit["source"] == "offensive"
        assert "specialist" in hit["why"].lower()


def test_api_readiness_reflects_states(monkeypatch):
    _install_decisive_perimeter_fixture(monkeypatch)
    with TestClient(app) as c:
        h = _reg(c, "rc4@acme.ma", "Recon D")
        cid = _client(c, h, "Recon D SARL")
        c.post(f"/api/clients/{cid}/monitor/run", headers=h)

        rd = c.get(f"/api/clients/{cid}/readiness", headers=h).json()
        assert rd["denominator"] > 0
        # Automated decisive results may score posture but do not count as a
        # named human sign-off.
        assert rd["overall_pct"] is not None
        assert rd["score_available"] is True
        assert rd["human_signed_off"] == 0
        assert rd["human_assessment_coverage_pct"] == 0.0
        assert rd["awaiting_human_review"] > 0
        assert rd["observed_totals"]
        assert rd["frameworks"]
        tot = sum(f["gap"] for f in rd["frameworks"])
        assert tot == rd["totals"]["gap"]


def test_api_human_verdict_persists():
    with TestClient(app) as c:
        h = _reg(c, "rc5@acme.ma", "Recon E")
        cid = _client(c, h, "Recon E SARL")
        c.post(f"/api/clients/{cid}/monitor/run", headers=h)

        r = c.patch(
            f"/api/clients/{cid}/frameworks/iso-27001-2022/controls/A.8.24",
            headers=h, json={"state": "implemented",
                             "notes": "Compensating control in policy SEC-04"})
        assert r.status_code == 200, r.text
        assert r.json()["state"] == "implemented"
        assert r.json()["signed_off_by"]

        # a re-reconcile must not silently wipe a human decision
        c.post(f"/api/clients/{cid}/reconcile", headers=h)
        got = c.get(
            f"/api/clients/{cid}/controls?framework_id=iso-27001-2022",
            headers=h).json()
        row = next(x for x in got if x["control_id"] == "A.8.24")
        assert row["state"] == "implemented", row


def test_signed_human_conflict_is_persisted_and_idempotent(monkeypatch):
    """A disagreement is visible on the control without changing the signed assessment."""
    _install_decisive_perimeter_fixture(monkeypatch)
    with TestClient(app) as c:
        h = _reg(c, "conflict-persist@acme.ma", "Conflict persist")
        cid = _client(c, h, "Conflict persist SARL")
        run = c.post(f"/api/clients/{cid}/monitor/run", headers=h)
        assert run.status_code == 200, run.text

        before = c.get(f"/api/clients/{cid}/controls?framework_id=iso-27001-2022", headers=h)
        assert before.status_code == 200, before.text
        failing = next((row for row in before.json() if row.get("observed_state") == "gap"), None)
        assert failing is not None, "fixture must produce a failing control-linked monitor result"
        fid, control_id = failing["framework_id"], failing["control_id"]

        signed = c.patch(
            f"/api/clients/{cid}/frameworks/{fid}/controls/{control_id}",
            headers=h, json={"state": "implemented", "notes": "Reviewed compensating control"},
        )
        assert signed.status_code == 200, signed.text
        reconcile = c.post(f"/api/clients/{cid}/reconcile", headers=h)
        assert reconcile.status_code == 200, reconcile.text
        assert reconcile.json()["conflicts"] >= 1

        def read_control():
            rows = c.get(
                f"/api/clients/{cid}/controls?framework_id={fid}", headers=h
            ).json()
            return next(x for x in rows if x["control_id"] == control_id)

        row = read_control()
        assert row["state"] == "implemented"
        assert "review conflict" in (row.get("reconciliation_notes") or "").lower()
        assert row.get("notes") == "Reviewed compensating control"

        second = c.post(f"/api/clients/{cid}/reconcile", headers=h)
        assert second.status_code == 200, second.text
        assert second.json()["conflicts"] >= 1
        again = read_control()
        assert again["state"] == "implemented"
        assert again.get("notes") == "Reviewed compensating control"
        assert again.get("reconciliation_notes") == row.get("reconciliation_notes")


def test_api_invalid_control_state_rejected():
    with TestClient(app) as c:
        h = _reg(c, "rc6@acme.ma", "Recon F")
        cid = _client(c, h, "Recon F SARL")
        r = c.patch(
            f"/api/clients/{cid}/frameworks/iso-27001-2022/controls/A.8.24",
            headers=h, json={"state": "definitely_not_a_state"})
        assert r.status_code == 400, r.text


def test_api_unknown_control_rejected():
    with TestClient(app) as c:
        h = _reg(c, "rc7@acme.ma", "Recon G")
        cid = _client(c, h, "Recon G SARL")
        r = c.patch(
            f"/api/clients/{cid}/frameworks/iso-27001-2022/controls/ZZZ-999",
            headers=h, json={"state": "gap"})
        assert r.status_code == 404, r.text


def test_api_offensive_capability_boundary():
    with TestClient(app) as c:
        h = _reg(c, "rc8@acme.ma", "Recon H")
        r = c.get("/api/offensive/capability", headers=h)
        assert r.status_code == 200
        b = r.json()
        assert b["automated"]["covers"]
        assert len(b["specialist"]["limits"]) >= 5
        assert "business-logic" == b["specialist"]["limits"][0]["id"]


def test_api_specialist_request_creates_engagement():
    with TestClient(app) as c:
        h = _reg(c, "rc9@acme.ma", "Recon I")
        cid = _client(c, h, "Recon I SARL")

        r = c.post(f"/api/clients/{cid}/specialist-request", headers=h, json={
            "methodology": "api", "compliance_driver": "pci-dss",
            "targets": ["api.x.ma"], "notes": "authz matrix", "urgency": "high"})
        assert r.status_code == 201, r.text
        b = r.json()
        assert b["engagement_id"]
        assert "PCI" in b["request"]["compliance_driver_label"]

        # it lands in the assessments queue as a draft requiring authorisation
        engs = c.get(f"/api/clients/{cid}/engagements", headers=h).json()
        assert engs and engs[0]["status"] == "draft"
        assert engs[0]["can_start"]["allowed"] is False


def test_api_specialist_request_needs_targets():
    with TestClient(app) as c:
        h = _reg(c, "rc10@acme.ma", "Recon J")
        cid = _client(c, h, "Recon J SARL")
        r = c.post(f"/api/clients/{cid}/specialist-request", headers=h,
                   json={"methodology": "web", "targets": []})
        assert r.status_code == 400
        assert "target" in r.text.lower()


def test_api_readiness_tenant_isolation():
    with TestClient(app) as c:
        h1 = _reg(c, "rc11a@acme.ma", "Iso R A")
        h2 = _reg(c, "rc11b@other.ma", "Iso R B")
        cid = _client(c, h1, "Private Recon SARL")
        assert c.get(f"/api/clients/{cid}/readiness", headers=h2).status_code == 404
        assert c.get(f"/api/clients/{cid}/controls", headers=h2).status_code == 404
        assert c.post(f"/api/clients/{cid}/reconcile", headers=h2).status_code == 404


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
            print("  ERROR %s: %s: %s" % (name, type(exc).__name__, exc))
            traceback.print_exc()
            failed += 1
    print()
    print("%d passed, %d failed, %d total" % (passed, failed, len(tests)))
    raise SystemExit(0 if failed == 0 else 1)


def test_acknowledged_policy_document_supplies_mapped_control_evidence():
    import hashlib

    from app import models
    from app.db import SessionLocal
    from app.reconcile_service import gather_claims

    with TestClient(app) as c:
        h = _reg(c, "policy-reconcile@acme.ma", "Policy Reconcile")
        cid = _client(c, h, "Policy Reconcile SARL")
        tenant_id = c.get("/api/auth/me", headers=h).json()["tenant_id"]
        db = SessionLocal()
        try:
            document = models.PolicyDocument(
                tenant_id=tenant_id,
                client_id=cid,
                policy_id="access-control",
                title="Access Control Policy",
                language="en",
                body="Access control requirements",
                controls='["A.8.24"]',
                content_sha256=hashlib.sha256(b"policy").hexdigest(),
                published_by="policy-reconcile@acme.ma",
            )
            db.add(document)
            db.flush()
            db.add(models.PolicyAcknowledgement(
                tenant_id=tenant_id,
                client_id=cid,
                policy_document_id=document.id,
                person_email="employee@acme.ma",
                person_name="Policy Employee",
            ))
            db.flush()
            client_record = db.get(models.ClientRecord, cid)
            claims = gather_claims(client_record, db, tenant_id)
            assert any(
                claim.source == "policy" and claim.control_id == "A.8.24"
                for group in claims.values()
                for claim in group
            )
        finally:
            db.rollback()
            db.close()
