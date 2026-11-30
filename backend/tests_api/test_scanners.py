"""Tests for the scanning, CVE and offensive-findings layers.

These exercise the logic that decides whether a client is told they have a
problem. A false positive here wastes their time; a false negative is a breach
they were told not to worry about.
"""

import json
import os
import sys
import tempfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
CORE = os.path.dirname(BACKEND)

sys.path.insert(0, BACKEND)
sys.path.insert(0, CORE)

os.environ.setdefault("COMPLIANCE_JWT_SECRET", "test-secret-not-for-production")
os.environ.setdefault("COMPLIANCE_SECRET_KEY", "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=")
STORE = os.path.join(tempfile.gettempdir(), "test-cve-store.json")
os.environ.setdefault("COMPLIANCE_CVE_STORE", STORE)

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from compliance_os import ka3kou3 as K  # noqa: E402
from compliance_os import offensive as O  # noqa: E402


def _reg(c, email="scan@acme.ma", tenant="Scan Co"):
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123"})
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _client(c, h, name="Scan Client SARL", domain="ovh.com"):
    r = c.post("/api/clients", headers=h, json={"legal_name": name, "domain": domain})
    assert r.status_code == 201, r.text
    return r.json()["id"]


# =========================================================== nuclei parsing
def test_a_real_engine_detection_carries_provenance():
    """A detection must carry template id, severity and a stable fingerprint.

    REPLACES the adapter normaliser test. That one lifted these fields out of a third-party
    scanner's JSONL. The native engine computes them directly, so the guarantee worth
    keeping is that the SAME facts are present on a real finding.
    """

    def fetcher(url, method, headers):
        # The injected-transport contract: (url, method, headers) -> (status, headers, body)
        return 200, {"Content-Type": "application/json"}, '{"propertySources": []}'


    templates = K.select_templates(["actuator-env-exposed"])
    assert templates, "the actuator template must exist in the corpus"

    run = K.scan("example.com", templates, fetcher=fetcher)
    assert run.findings, "the stubbed target returns the marker; a finding is expected"
    f = run.findings[0]
    assert f.template_id == "actuator-env-exposed"
    assert f.severity == "high"
    assert f.fingerprint, "a finding must have a stable fingerprint to dedupe on"


def test_template_integrity_is_stable_across_loads():
    """Identical corpus bytes must compile to identical identity, or dedupe breaks."""
    a = K.select_templates(["actuator-env-exposed"])[0]
    b = K.select_templates(["actuator-env-exposed"])[0]
    assert a.integrity == b.integrity
    assert a.id == b.id


def test_scan_blocks_internal_target():
    """The security property of this engine.

    Loopback, link-local metadata and RFC1918 targets must fail validation BEFORE any
    request, and the refusal must be reported -- never an empty ("clean") finding list.
    """
    templates = K.select_templates(["actuator-env-exposed"])
    for target in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "localhost"):
        try:
            run = K.scan(target, templates)
        except K.Ka3kou3TargetError as exc:
            assert str(exc), "a refusal must explain itself"
            continue
        # If the engine did not raise, it must have REACHED NO NETWORK and recorded why.
        assert not run.findings, "an internal target produced findings: %r" % target
        assert run.requests_made == 0, (
            "an internal target was contacted (%d requests): %r" % (run.requests_made, target)
        )
        assert run.errors or run.scope_denied, (
            "an internal target must record a refusal, not a silent clean result: %r" % target
        )


def test_engine_is_always_available():
    """REPLACES test_scan_reports_missing_engine_honestly.

    That test pointed an env var at a nonexistent binary, because a missing external engine
    was a real state. Ka3kou3 is first-party: present whenever the package imports. The
    honest contract is now the opposite -- there is no code path that reports it missing.
    """
    status = K.engine_status()
    assert status["available"] is True
    assert status["kind"] == "first-party"
    assert status["engine"] == "ka3kou3"


def test_validate_template_rejects_broken_yaml():
    """A malformed template is the AUTHOR's error and must say so."""
    try:
        K.validate_template("this: is: not: valid: yaml: [")
    except K.Ka3kou3TemplateError as exc:
        assert "yaml" in str(exc).lower()
    else:
        raise AssertionError("broken YAML must be refused")


GOOD_TEMPLATE = """id: custom-missing-hsts
info:
  name: Missing HSTS
  severity: medium
  tags: [hsts, headers]
http:
- method: GET
  path: /
  match:
  - kind: header_absent
    name: Strict-Transport-Security
"""


def test_validate_template_accepts_a_first_party_template():
    """The engine's own DSL validates, and the compiled severity is readable."""
    t = K.validate_template(GOOD_TEMPLATE)
    assert t.id == "custom-missing-hsts"
    assert t.severity == "medium"


def test_validate_template_requires_severity_and_request_block():
    """Both omissions refused, and each refusal names what is missing."""
    no_sev = """id: custom-no-sev
info:
  name: y
http:
- method: GET
  path: /
  match:
  - kind: status
    status: 200
"""
    try:
        K.validate_template(no_sev)
    except K.Ka3kou3TemplateError as exc:
        assert "severity" in str(exc).lower(), str(exc)
    else:
        raise AssertionError("a template without severity must be refused")

    no_req = """id: custom-no-req
info:
  name: y
  severity: low
"""
    try:
        K.validate_template(no_req)
    except K.Ka3kou3TemplateError as exc:
        assert "http" in str(exc).lower() or "request" in str(exc).lower(), str(exc)
    else:
        raise AssertionError("a template without an http block must be refused")


def test_unknown_template_id_is_refused_not_silently_skipped():
    """A scan that silently matches nothing reports a clean target -- the worst possible
    failure mode for a scanner. An unknown id must be an error."""
    try:
        K.select_templates(["this-template-does-not-exist"])
    except K.Ka3kou3TemplateError as exc:
        assert "unknown template" in str(exc).lower()
    else:
        raise AssertionError("an unknown template id must be refused")


def _online() -> bool:
    """Is DNS reachable? Used to skip tests that legitimately need resolution.

    FOUND BY INDEPENDENT VERIFICATION: this test failed offline (1 failed, 254 passed)
    with no skip guard. The behaviour it checks -- "report a missing engine rather than
    a clean scan" -- happens AFTER target resolution, so with no DNS it never reaches
    the branch under test and fails for an unrelated reason.

    Guarded rather than deleted: the assertion is valuable and must still run in CI,
    but a test that fails for an environment reason teaches people to ignore red.
    """
    import socket

    try:
        socket.getaddrinfo("example.com", 443)
        return True
    except OSError:
        return False


requires_dns = pytest.mark.skipif(
    not _online(), reason="needs DNS resolution to reach the engine-availability branch"
)
















# ========================================================= offensive engine
def test_offensive_requires_reproduction():
    """A finding with no repro steps is a rumour, not evidence."""
    res = O.validate_finding({
        "title": "IDOR on invoices", "severity": "high",
        "asset": "api.x.ma", "reproduction": "short", "verified": True,
    })
    assert not res["valid"]
    assert any("reproduction" in p for p in res["problems"])


def test_offensive_requires_verification():
    res = O.validate_finding({
        "title": "IDOR on invoices endpoint", "severity": "high",
        "asset": "api.x.ma",
        "reproduction": "Auth as user A, request user B invoice id, receive full record.",
        "verified": False,
    })
    assert not res["valid"]
    assert any("verified" in p for p in res["problems"])


def test_offensive_sla_escalates_by_severity():
    crit = O.OffensiveFinding(title="Critical RCE found", severity="critical",
                              asset="a", reproduction="steps here", verified=True)
    low = O.OffensiveFinding(title="Banner leak", severity="low",
                             asset="a", reproduction="steps here", verified=True)
    assert crit.due_at < low.due_at, (crit.due_at, low.due_at)


def test_offensive_sla_state_overdue():
    state = O.sla_state("critical", "2020-01-01", "open")
    assert state["state"] == "overdue"
    assert state["days_left"] < 0

    closed = O.sla_state("critical", "2020-01-01", "fixed")
    assert closed["state"] == "closed"


def test_offensive_summary_counts_blocking():
    findings = [
        O.OffensiveFinding(title="Crit issue here", severity="critical", asset="a",
                           reproduction="s", verified=True, status="open"),
        O.OffensiveFinding(title="Low issue here", severity="low", asset="a",
                           reproduction="s", verified=True, status="open"),
        O.OffensiveFinding(title="Fixed issue here", severity="high", asset="a",
                           reproduction="s", verified=True, status="verified_fixed"),
    ]
    s = O.summarise(findings)
    assert s["blocking"] == 1, s
    assert s["total"] == 3


# ==================================================================== API
def test_api_scanner_status_endpoint():
    with TestClient(app) as c:
        h = _reg(c, "st1@acme.ma", "Status Co")
        r = c.get("/api/scanners/status", headers=h)
        assert r.status_code == 200
        body = r.json()
        # `check_engine` is the current key; `nuclei` is kept as the legacy
        # alias for wire compatibility and must stay the same object.
        # `check_engine` is the current key. `cve_store` is deliberately GONE: the dedicated
        # CVE catalogue was removed from the product, so a status payload that still
        # advertised a CVE store would describe a feature that no longer exists.
        assert "check_engine" in body
        assert "cve_store" not in body
        assert body["nuclei"] == body["check_engine"]
        assert isinstance(body["check_engine"]["available"], bool)
        # No brand name reaches an operator through the install hint either.
        hint = body["check_engine"]["install_hint"].lower()
        assert "nuclei" not in hint
        assert "nuclei" not in (body["check_engine"].get("version") or "").lower()


def test_api_scan_requires_a_target():
    with TestClient(app) as c:
        h = _reg(c, "st2@acme.ma", "NoTarget Co")
        cid = _client(c, h, "No Target SARL", domain="")
        r = c.post(f"/api/clients/{cid}/scan", headers=h, json={})
        assert r.status_code == 400, r.text
        assert "target" in r.text.lower()


def test_api_scan_rejects_internal_target():
    """An internal/metadata address is refused at the edge, not failed mid-run.

    CONTRACT CHANGE, deliberate. The previous behaviour was to accept the request,
    run the engine, and return 200 with ``available: false`` plus an error string.
    That recorded a ScanRun row for a target the platform was never going to scan.

    Two reasons the new behaviour is better:

    1. It is semantically correct. The request itself was invalid -- the address is
       in a denied range -- so 400 is the honest status. A 200 saying "the scan did
       not run" conflates a bad request with a failed scan.
    2. It keeps the audit trail meaningful. A ScanRun row should mean "a scan was
       attempted against an authorised target", not "someone typed a metadata IP".

    The security outcome is identical (nothing is fetched either way); what changes
    is that a rejected request leaves no misleading evidence behind.
    """
    with TestClient(app) as c:
        h = _reg(c, "st3@acme.ma", "SSRF Co")
        cid = _client(c, h, "SSRF SARL", domain="ovh.com")
        r = c.post(f"/api/clients/{cid}/scan", headers=h, json={"target": "169.254.169.254"})
        assert r.status_code == 400, r.text
        # The reason must name the actual problem, not the ownership gate.
        assert "denied range" in r.text.lower() or "169.254" in r.text

        # And no scan run was persisted for a request that was never authorised.
        runs = c.get(f"/api/clients/{cid}/scans", headers=h)
        if runs.status_code == 200:
            body = runs.json()
            items = body if isinstance(body, list) else body.get("runs", [])
            assert not any((it.get("target") or "") == "169.254.169.254" for it in items), (
                "a rejected request must not leave a ScanRun row behind"
            )


def test_api_custom_template_upload_and_validation():
    with TestClient(app) as c:
        h = _reg(c, "st4@acme.ma", "Tpl Co")
        # Long enough to pass the schema's min_length, but broken YAML -- so the
        # template VALIDATOR is what rejects it, not Pydantic's length check.
        broken = "id: broken-template-here\ninfo: [unclosed\n  name: x"
        bad = c.post("/api/scanners/templates", headers=h, json={"body": broken})
        assert bad.status_code == 400, bad.text
        assert "not valid" in bad.text.lower() or "problems" in bad.text.lower()

        good_body = '''
id: custom-check-hsts
info:
  name: Custom HSTS check
  severity: medium
  description: x
http:
- method: GET
  path: /
  match:
  - kind: header_absent
    name: Strict-Transport-Security
'''
        ok = c.post("/api/scanners/templates", headers=h, json={"body": good_body})
        assert ok.status_code == 201, ok.text
        assert ok.json()["template_id"] == "custom-check-hsts"


def test_api_offensive_finding_lifecycle():
    with TestClient(app) as c:
        h = _reg(c, "st5@acme.ma", "Off Co")
        cid = _client(c, h, "Offensive SARL", domain="api.off.ma")

        payload = {
            "title": "IDOR exposes other tenants invoices",
            "severity": "critical",
            "asset": "api.off.ma",
            "endpoint": "/api/v2/invoices/{id}",
            "reproduction": "Auth as tenant A, GET /api/v2/invoices/1 belonging to B, full JSON returned.",
            "impact": "Cross-tenant data disclosure of billing records.",
            "remediation": "Enforce tenant scoping in the query.",
            "controls": ["A.8.3", "A.5.15"],
            "tester": "red@team.ma",
            "verified": True,
        }
        r = c.post(f"/api/clients/{cid}/offensive-findings", headers=h, json=payload)
        assert r.status_code == 201, r.text
        body = r.json()
        fid = body["id"]
        assert body["severity"] == "critical"
        assert body["sla"]["state"] in ("ok", "due_soon", "overdue")
        assert body["due_at"]

        # duplicate is refused
        dup = c.post(f"/api/clients/{cid}/offensive-findings", headers=h, json=payload)
        assert dup.status_code == 409, dup.text

        # triage to fixed
        upd = c.patch(f"/api/clients/{cid}/offensive-findings/{fid}",
                      headers=h, json={"status": "verified_fixed"})
        assert upd.status_code == 200, upd.text
        assert upd.json()["status"] == "verified_fixed"
        assert upd.json()["sla"]["state"] == "closed"

        # listing works
        listed = c.get(f"/api/clients/{cid}/offensive-findings", headers=h)
        assert listed.status_code == 200
        assert len(listed.json()) == 1



def test_api_offensive_rejects_unverified():
    with TestClient(app) as c:
        h = _reg(c, "st6@acme.ma", "Unver Co")
        cid = _client(c, h, "Unverified SARL", domain="x.ma")
        r = c.post(f"/api/clients/{cid}/offensive-findings", headers=h, json={
            "title": "Maybe an issue here", "severity": "high", "asset": "x.ma",
            "reproduction": "I think I saw something odd in the response.",
            "verified": False,
        })
        assert r.status_code == 400, r.text
        detail = r.json().get("detail", {})
        assert "verified" in json.dumps(detail).lower()






def test_api_security_summary_combines_layers():
    with TestClient(app) as c:
        h = _reg(c, "st9@acme.ma", "Summary Co")
        cid = _client(c, h, "Summary SARL", domain="x.ma")

        c.post(f"/api/clients/{cid}/offensive-findings", headers=h, json={
            "title": "SQL injection in search", "severity": "critical",
            "asset": "x.ma", "reproduction": "Payload ' OR 1=1-- returned all rows from the search endpoint.",
            "verified": True,
        })

        r = c.get(f"/api/clients/{cid}/security-summary", headers=h)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["offensive_findings"]["blocking"] == 1
        assert body["blocking_total"] >= 1


def test_api_tenant_isolation_scan_routes():
    with TestClient(app) as c:
        h1 = _reg(c, "st10a@acme.ma", "Iso A")
        h2 = _reg(c, "st10b@other.ma", "Iso B")
        cid = _client(c, h1, "Secret Scan SARL", domain="x.ma")
        assert c.get(f"/api/clients/{cid}/scan/findings", headers=h2).status_code == 404
        assert c.get(f"/api/clients/{cid}/offensive-findings", headers=h2).status_code == 404
        assert c.get(f"/api/clients/{cid}/security-summary", headers=h2).status_code == 404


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


# FINDING #9 -- ownership verification is wired for BOTH methods
#
# `POST /clients/{id}/assets` hands the customer a DNS TXT record or a
# `/.well-known/...` file path. Only the DNS half was ever wired to the verify
# endpoint, so an `http_file` asset could not verify no matter what the customer
# published: `verify_hostname(fetch_http=None)` answered "HTTP fetching is not
# available in this deployment" every single time.
#
# These tests drive the real endpoints and replace only `default_resolvers()`,
# which is the seam the router uses to obtain both halves. Nothing here touches
# the network, so a failure means the wiring is wrong rather than DNS being slow.


import datetime as _dt  # noqa: E402
import uuid as _uuid  # noqa: E402

from app import asset_ownership as ao  # noqa: E402


def _add_asset(c, h, cid, hostname, method="dns_txt"):
    """Register a host and return (asset_id, token, body).

    The token is read out of `instructions` -- the same field the operator is
    shown, and therefore the same string they would actually publish. Reading it
    from wherever the UI reads it means the test cannot pass on a token that no
    human was ever told to use.
    """
    r = c.post("/api/clients/%s/assets" % cid, headers=h,
               json={"hostname": hostname, "method": method})
    assert r.status_code == 201, r.text
    body = r.json()
    instr = body.get("instructions") or {}
    # DNS publishes the token as the TXT `value`; HTTP publishes it as the file
    # `content`. Read whichever this method documents, so the test cannot pass on
    # a token the operator was never told to publish.
    token = instr.get("value") or instr.get("content") or ""
    assert token.startswith("kratossec-verify-"), body
    return body["id"], token, body


def _patch_resolvers(monkeypatch, *, txt=None, http=None):
    """Replace the factory the router calls, keeping both halves explicit."""
    def _factory():
        return (txt or (lambda name: [])), http

    monkeypatch.setattr(ao, "default_resolvers", _factory)


def test_api_asset_dns_txt_proof_success(client, monkeypatch):
    """The published TXT record verifies the asset and sets a real expiry."""
    h = _reg(client, "dns-ok-%s@acme.ma" % _uuid.uuid4().hex[:8])
    cid = _client(client, h)
    asset_id, token, _body = _add_asset(client, h, cid, "dns-ok.example")

    _patch_resolvers(monkeypatch, txt=lambda name: [token])

    r = client.post("/api/clients/%s/assets/%s/verify" % (cid, asset_id), headers=h)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["verified"] is True, out
    assert out["verified_until"], "a verified asset must carry an expiry"

    # And the listing agrees, so the UI cannot show "pending" after a success.
    listing = client.get("/api/clients/%s/assets" % cid, headers=h).json()
    row = [a for a in listing if a["id"] == asset_id][0]
    assert row["verified"] is True
    assert row["current"] is True


def test_api_asset_http_well_known_proof_success(client, monkeypatch):
    """The half that could never work: an `http_file` asset must verify.

    This is the regression test for the finding. Before the fix the router passed
    no `fetch_http` at all, so `outcome["reason"]` said HTTP fetching was
    unavailable regardless of what the fetcher would have returned.
    """
    h = _reg(client, "http-ok-%s@acme.ma" % _uuid.uuid4().hex[:8])
    cid = _client(client, h)
    asset_id, token, added = _add_asset(client, h, cid, "http-ok.example", method="http_file")
    assert ao.HTTP_PATH in added["instructions"]["url"], added["instructions"]

    seen = {}

    def fetch_http(url):
        seen["url"] = url
        return token + "\n"

    _patch_resolvers(monkeypatch, http=fetch_http)

    r = client.post("/api/clients/%s/assets/%s/verify" % (cid, asset_id), headers=h)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["verified"] is True, out
    # The fetcher was handed the documented path on the asset's own host.
    assert seen.get("url") == "https://http-ok.example" + ao.HTTP_PATH, seen


def test_api_asset_wrong_token_does_not_verify(client, monkeypatch):
    """A proof that is present but wrong must not verify -- both methods."""
    h = _reg(client, "wrong-%s@acme.ma" % _uuid.uuid4().hex[:8])
    cid = _client(client, h)

    dns_id, dns_token, _ = _add_asset(client, h, cid, "wrong-dns.example")
    http_id, http_token, _ = _add_asset(
        client, h, cid, "wrong-http.example", method="http_file")

    _patch_resolvers(
        monkeypatch,
        txt=lambda name: ["kratossec-verify-not-the-token"],
        http=lambda url: "kratossec-verify-also-wrong",
    )

    for asset_id in (dns_id, http_id):
        r = client.post("/api/clients/%s/assets/%s/verify" % (cid, asset_id), headers=h)
        assert r.status_code == 200, r.text
        out = r.json()
        assert out["verified"] is False, out
        assert out["reason"], "a failed proof must say why"
        assert out["verified_until"] == ""


def test_api_asset_missing_proof_does_not_verify(client, monkeypatch):
    """Nothing published at all is a failure with a reason, never a 500."""
    h = _reg(client, "missing-%s@acme.ma" % _uuid.uuid4().hex[:8])
    cid = _client(client, h)
    asset_id, _token, _ = _add_asset(client, h, cid, "missing.example")

    _patch_resolvers(monkeypatch, txt=lambda name: [])

    r = client.post("/api/clients/%s/assets/%s/verify" % (cid, asset_id), headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["verified"] is False
    assert r.json()["reason"]


def test_api_asset_expired_proof_is_reported_not_current(client, monkeypatch):
    """A proof that was true 100 days ago is not current today.

    Domain control changes hands. The row keeps its history (`verified` stays
    true) but `current` must go false so the perimeter gate stops trusting it.
    """
    h = _reg(client, "expired-%s@acme.ma" % _uuid.uuid4().hex[:8])
    cid = _client(client, h)
    asset_id, token, _ = _add_asset(client, h, cid, "expired.example")

    _patch_resolvers(monkeypatch, txt=lambda name: [token])
    ok = client.post("/api/clients/%s/assets/%s/verify" % (cid, asset_id), headers=h)
    assert ok.json()["verified"] is True, ok.text

    # Age the proof past its TTL by writing the row the way time would.
    from app import models
    from app.db import SessionLocal

    db = SessionLocal()
    try:
        row = db.get(models.VerifiedAsset, asset_id)
        assert row is not None
        row.verified_until = (
            _dt.datetime.now(_dt.timezone.utc)
            - _dt.timedelta(days=ao.VERIFICATION_TTL_DAYS + 1)
        )
        db.commit()
    finally:
        db.close()

    listing = client.get("/api/clients/%s/assets" % cid, headers=h).json()
    row = [a for a in listing if a["id"] == asset_id][0]
    assert row["verified"] is True, "the historical fact should survive"
    assert row["current"] is False, "an expired proof must not read as current"


def test_api_asset_private_ip_host_is_refused_before_any_fetch(client, monkeypatch):
    """A loopback/metadata host cannot become an asset at all.

    The SSRF guard runs on the hostname before a challenge is issued, so a
    customer cannot aim the verifier (or the later perimeter probe) at internal
    infrastructure by registering it.
    """
    h = _reg(client, "private-%s@acme.ma" % _uuid.uuid4().hex[:8])
    cid = _client(client, h)

    called = {"n": 0}

    def fetch_http(url):
        called["n"] += 1
        return "should never happen"

    _patch_resolvers(monkeypatch, http=fetch_http)

    for host in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "[::1]"):
        r = client.post("/api/clients/%s/assets" % cid, headers=h,
                        json={"hostname": host, "method": "http_file"})
        assert r.status_code == 400, "%s was accepted: %s" % (host, r.text)

    assert called["n"] == 0, "the fetcher was invoked for a private host"


def test_api_asset_verify_is_tenant_scoped(client, monkeypatch):
    """Tenant B cannot verify tenant A's asset by guessing its id."""
    h_a = _reg(client, "own-a-%s@acme.ma" % _uuid.uuid4().hex[:8], "Asset Owner A")
    h_b = _reg(client, "own-b-%s@acme.ma" % _uuid.uuid4().hex[:8], "Asset Owner B")
    cid_a = _client(client, h_a, name="Owner A Client")
    asset_id, token, _ = _add_asset(client, h_a, cid_a, "owned-by-a.example")

    _patch_resolvers(monkeypatch, txt=lambda name: [token])

    # B knows the asset id and even the correct token, but not the client.
    r = client.post("/api/clients/%s/assets/%s/verify" % (cid_a, asset_id), headers=h_b)
    assert r.status_code == 404, r.text

    # A's asset is still unverified, so B's attempt changed nothing.
    listing = client.get("/api/clients/%s/assets" % cid_a, headers=h_a).json()
    row = [a for a in listing if a["id"] == asset_id][0]
    assert row["verified"] is False


def test_api_asset_resolvers_are_both_obtained_from_one_factory(client, monkeypatch):
    """The router must call the factory, not build half the wiring itself.

    If it went back to constructing a bare DNS resolver inline, the http_file
    path would silently break again -- and no test that only exercises DNS would
    notice, which is exactly how the original defect survived.
    """
    h = _reg(client, "factory-%s@acme.ma" % _uuid.uuid4().hex[:8])
    cid = _client(client, h)
    asset_id, token, _ = _add_asset(client, h, cid, "factory.example", method="http_file")

    calls = {"n": 0}

    def factory():
        calls["n"] += 1
        return (lambda name: []), (lambda url: token)

    monkeypatch.setattr(ao, "default_resolvers", factory)

    r = client.post("/api/clients/%s/assets/%s/verify" % (cid, asset_id), headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["verified"] is True, r.text
    assert calls["n"] == 1, "the factory must be the single source of both halves"


def test_workspace_scan_route_uses_owned_asset_gate():
    with TestClient(app) as c:
        h = _reg(c, "workspace-scan@acme.ma", "Workspace Scan Co")
        cid = _client(c, h, "Workspace Scan SARL", domain="example.com")
        response = c.post("/api/scanners/scan", headers=h, json={"client_id": cid, "target": "example.com"})
        assert response.status_code == 403, response.text
        assert "verified asset" in response.text.lower()


# ================================================================== CVE feed
#
# The feed is what a triage view renders. The properties that matter are the ones that make
# it usable at 9am on the day a critical CVE lands: "today" must mean today, the counts must
# describe the STORE rather than the page, and the ordering must put the exploited item first
# even when it is not the highest CVSS.


def _seed_cve(tmp_path, monkeypatch, records):
    """Point the CVE store at a throwaway file seeded with `records`.

    Uses the documented `COMPLIANCE_CVE_STORE` override rather than patching the
    constructor: that is the same extension point a deployment uses, so the test exercises
    the real configuration path.
    """
    import json as _json

    path = tmp_path / "cves.json"
    path.write_text(_json.dumps({
        "meta": {"synced_at": "2026-11-26T06:00:00Z"},
        "cves": {r["id"]: r for r in records},
    }), encoding="utf-8")
    monkeypatch.setenv("COMPLIANCE_CVE_STORE", str(path))
    return str(path)














