"""End-to-end: the real engine, over real HTTP, against a deliberately bad server.

WHY THIS TEST EXISTS
--------------------
Every other template test injects a ``fetcher``. That proves the matchers and the
finding builder, but it does not prove that a scan *works*: URL construction, the
port, the timeout, the read cap, the header parsing and the redaction step are all
bypassed when the fetcher is injected. The honest limit recorded in
``docs/implementation/IMPLEMENTATION_STATUS.md`` was exactly this -- "template
execution was proven with an injected fetcher, not against a live target".

This closes it. A real ``ThreadingHTTPServer`` on an ephemeral loopback port serves
a small page that is bad in five specific ways, and ``vuln_engine.run`` is pointed at
it with its normal code path. No mocks below the engine boundary.

THE LOOPBACK PROBLEM, AND THE NARROWEST FIX
-------------------------------------------
SSRF blocks 127.0.0.1 **by design** (``compliance_os/ssrf.py``): a tenant-supplied
domain that resolves to loopback would let a scan reach the API's own process. The
allowance added for this test is:

  * an opt-in parameter on ``run()``, ``lab_loopback=``;
  * which must be the module-level sentinel object ``vuln_engine.LAB_LOOPBACK``,
    compared by identity, so no request payload, environment variable, config value
    or JSON-decoded string can satisfy it;
  * which unblocks **loopback only** -- private ranges, link-local and cloud metadata
    stay denied (asserted below, because "unblocks loopback" is exactly the kind of
    fix that quietly unblocks everything).

``test_default_path_still_blocks_loopback`` asserts that a caller who does not pass
the sentinel -- which is every production caller -- still gets the refusal. That
assertion is the point of the whole mechanism: if it ever fails, the product has
started scanning its own loopback.
"""

from __future__ import annotations

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Tuple

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from compliance_os import ssrf  # noqa: E402
from compliance_os import vuln_engine as ve  # noqa: E402

# ---------------------------------------------------------------- lab secrets
# Distinctive values, so an assertion that they are absent from the finding evidence
# cannot pass by accident. Deliberately not shaped like real providers' keys: this is a
# fixture, and a realistic-looking AWS key in a repository trips secret scanners.
GIT_SECRET = "LabGitRemoteSecret123"
ENV_SECRET = "LabActuatorSecret456"
COOKIE_SECRET = "LabCookieSecret789"
LAB_ORIGIN = "https://kratossec-lab.example"

GIT_CONFIG_BODY = (
    "[core]\n"
    "\trepositoryformatversion = 0\n"
    "\tfilemode = true\n"
    "[remote \"origin\"]\n"
    "\turl = https://github.com/acme/private-repo.git\n"
    "\tpassword = %s\n"
) % GIT_SECRET

ACTUATOR_ENV_BODY = (
    '{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment",'
    '"properties":{"SPRING_DATASOURCE_URL":{"value":"jdbc:postgresql://db:5432/app"},'
    '"SPRING_DATASOURCE_PASSWORD":{"value":"%s"}}}]}'
) % ENV_SECRET

# A page that is bad in every baseline way: no security headers at all, an insecure
# session cookie, and a form that posts over cleartext.
BAD_PAGE = (
    "<!doctype html><html><head><title>Lab</title></head><body>"
    "<h1>Internal portal</h1>"
    '<form method="post" action="http://lab.example/login">'
    '<input name="user"></form>'
    "</body></html>"
)


class LabHandler(BaseHTTPRequestHandler):
    """Serves the vulnerable fixture. Records every request for the assertions."""

    protocol_version = "HTTP/1.1"
    seen: List[Tuple[str, str]] = []

    def log_message(self, *_args) -> None:      # keep pytest output clean
        return

    def _send(self, status: int, headers: Dict[str, str], body: str) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_GET(self) -> None:                    # noqa: N802 - stdlib naming
        self._handle()

    def do_HEAD(self) -> None:                   # noqa: N802 - stdlib naming
        self._handle()

    def _handle(self) -> None:
        type(self).seen.append((self.command, self.path))
        path = self.path.split("?", 1)[0]

        if path == "/.git/config":
            self._send(200, {"Content-Type": "text/plain"}, GIT_CONFIG_BODY)
            return

        if path == "/actuator/env":
            self._send(200, {"Content-Type": "application/json"}, ACTUATOR_ENV_BODY)
            return

        if path == "/":
            headers = {
                "Content-Type": "text/html; charset=utf-8",
                # No CSP, no X-Frame-Options, no nosniff, no Referrer-Policy,
                # no Permissions-Policy, no HSTS: the baseline-header check fires.
                # The cookie has none of Secure / HttpOnly / SameSite.
                "Set-Cookie": "lab_session=%s; Path=/" % COOKIE_SECRET,
            }
            # Reflect whatever Origin arrives -- the classic permissive CORS bug.
            origin = self.headers.get("Origin")
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            self._send(200, headers, BAD_PAGE)
            return

        self._send(404, {"Content-Type": "text/plain"}, "Not Found")


@pytest.fixture()
def lab():
    """A real HTTP server on an ephemeral loopback port, shut down in the finalizer."""
    LabHandler.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05},
                              daemon=True)
    thread.start()
    try:
        yield {"host": "127.0.0.1", "port": port}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def lab_templates() -> List[ve.Template]:
    """The shipped templates under test, loaded from the packaged corpus.

    Loaded by id from the real directory rather than defined inline, so the test also
    proves the shipped YAML parses and validates.
    """
    import glob

    import yaml

    root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "compliance_os", "data", "vuln_templates")
    wanted = {
        "exposed-git-config",
        "actuator-env-exposed",
        "cors-origin-reflection",
        "cookie-missing-secure",
        "cookie-missing-httponly",
        "cookie-missing-samesite",
        "security-headers-missing",
        "form-action-cleartext-http",
    }
    out: List[ve.Template] = []
    for path in sorted(glob.glob(os.path.join(root, "*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
        if raw.get("id") in wanted:
            out.append(ve.validate_template(raw))
    missing = wanted - {t.id for t in out}
    assert not missing, "corpus is missing %s" % sorted(missing)
    return out


# ------------------------------------------------------------- the happy path
def test_real_http_scan_produces_findings_with_severity_remediation_evidence(lab):
    """The whole point: real sockets, real findings, every field populated."""
    templates = lab_templates()
    result = ve.run(
        lab["host"], templates,
        scheme="http", port=lab["port"], lab_loopback=ve.LAB_LOOPBACK,
    )

    assert not result.errors, "engine reported errors: %s" % result.errors
    assert result.requests_made >= 4, "expected several real requests, got %d" % result.requests_made
    assert result.bytes_read > 0

    found = {f.template_id for f in result.findings}
    expected = {
        "exposed-git-config",
        "actuator-env-exposed",
        "cors-origin-reflection",
        "cookie-missing-secure",
        "cookie-missing-httponly",
        "cookie-missing-samesite",
        "security-headers-missing",
        "form-action-cleartext-http",
    }
    assert expected <= found, "missing findings: %s" % sorted(expected - found)

    for finding in result.findings:
        assert finding.severity in {"info", "low", "medium", "high", "critical"}
        assert finding.remediation.strip(), "%s: no remediation" % finding.template_id
        assert finding.evidence.strip(), "%s: no evidence" % finding.template_id
        assert finding.evidence.startswith("HTTP "), finding.evidence
        assert finding.asset == lab["host"]
        assert finding.controls, "%s: cites no control" % finding.template_id
        assert finding.matched_on, "%s: no matched_on" % finding.template_id

    # The severity spread is real: a critical-looking exposure and an info/low
    # hardening observation are different things and must not be flattened.
    by_id = {f.template_id: f for f in result.findings}
    assert by_id["exposed-git-config"].severity == "high"
    assert by_id["cookie-missing-samesite"].severity == "low"


def test_scan_actually_hit_the_server(lab):
    """Prove the traffic was real: the server recorded the requests it served."""
    ve.run(lab["host"], lab_templates(), scheme="http", port=lab["port"],
           lab_loopback=ve.LAB_LOOPBACK)
    paths = {path for _method, path in LabHandler.seen}
    assert "/.git/config" in paths, "the engine never requested the git config"
    assert "/actuator/env" in paths, "the engine never requested the actuator endpoint"
    # HEAD is used where the template asks for it, and GET where it matters.
    methods = {method for method, _path in LabHandler.seen}
    assert "GET" in methods and "HEAD" in methods, methods


def test_findings_are_counted_by_severity(lab):
    result = ve.run(lab["host"], lab_templates(), scheme="http", port=lab["port"],
                    lab_loopback=ve.LAB_LOOPBACK)
    counts = result.counts()
    assert sum(counts.values()) == len(result.findings)
    assert counts["high"] >= 2, counts          # git config + actuator env
    assert counts["low"] >= 1, counts           # samesite / headers


def test_clean_endpoint_produces_nothing_over_the_wire(lab):
    """Negative control against the live server, not merely against a fixture.

    The lab answers 404 for unclaimed paths, so a template looking for a git-config
    marker must stay quiet. Without this the positive tests would only prove the
    engine can fire, not that it discriminates on real traffic.
    """
    template = ve.validate_template({
        "id": "lab-negative-control",
        "info": {"name": "lab negative control", "severity": "info",
                 "category": "test",
                 "description": "looks for a marker the lab never returns"},
        "http": [{"method": "GET", "path": "/definitely-not-a-git-config",
                  "match": [{"kind": "body_contains", "value": "[core]"}]}],
    })
    result = ve.run(lab["host"], [template], scheme="http", port=lab["port"],
                    lab_loopback=ve.LAB_LOOPBACK)
    assert not result.findings, "a benign 404 page produced a finding"
    assert result.requests_made == 1, "the request must have been made to prove the negative"


# --------------------------------------------------------- evidence redaction
def test_evidence_is_redacted_over_real_http(lab):
    """No raw secret from the lab response may appear verbatim in any finding.

    This is the property that matters operationally: a detector for an exposed secret
    must not become a second copy of that secret in the findings table, the UI and every
    export. The values are read from the wire, so nothing here is a mock.
    """
    result = ve.run(lab["host"], lab_templates(), scheme="http", port=lab["port"],
                    lab_loopback=ve.LAB_LOOPBACK)
    assert result.findings

    blob = " ".join(
        [f.evidence for f in result.findings]
        + [" ".join(f.extracted.values()) for f in result.findings]
    )
    for secret in (GIT_SECRET, ENV_SECRET, COOKIE_SECRET):
        assert secret not in blob, (
            "raw secret %r survived into finding evidence: %r" % (secret, blob))

    assert sum(f.redactions for f in result.findings) >= 2, (
        "expected several redactions; a detector that stores the secret has not redacted: %s"
        % [(f.template_id, f.redactions) for f in result.findings])

    git = next(f for f in result.findings if f.template_id == "exposed-git-config")
    assert "REDACTED" in git.evidence.upper(), git.evidence
    # The non-secret part of the evidence is still useful: the endpoint and status.
    assert "HTTP 200" in git.evidence and ".git/config" in git.evidence


def test_evidence_keeps_the_endpoint_even_when_fully_redacted(lab):
    """Redaction must not destroy the evidence's diagnostic value."""
    result = ve.run(lab["host"], lab_templates(), scheme="http", port=lab["port"],
                    lab_loopback=ve.LAB_LOOPBACK)
    for finding in result.findings:
        assert finding.template_id in finding.evidence or \
            finding.matched_on.split()[-1] in finding.evidence, (
                "%s: evidence does not name the endpoint: %r"
                % (finding.template_id, finding.evidence))


def test_redaction_is_reflected_in_the_serialised_payload(lab):
    """The dict form (what the API returns) must carry the redacted evidence too."""
    result = ve.run(lab["host"], lab_templates(), scheme="http", port=lab["port"],
                    lab_loopback=ve.LAB_LOOPBACK)
    payload = result.to_dict()
    text = repr(payload)
    for secret in (GIT_SECRET, ENV_SECRET, COOKIE_SECRET):
        assert secret not in text, "raw secret %r leaked into the API payload" % secret
    assert all("evidence_redactions" in f for f in payload["findings"])


# ------------------------------------------------------- loopback safety model
def test_default_path_still_blocks_loopback(lab):
    """THE GUARD. Production callers pass no sentinel, and must still be refused.

    A fetcher is injected here so this test fails if loopback is refused for the wrong
    reason (e.g. a connection error) rather than by the SSRF gate.
    """
    calls: List[str] = []

    def _fetcher(url, method, headers):
        calls.append(url)
        return 200, {}, ""

    result = ve.run("127.0.0.1", lab_templates(), fetcher=_fetcher)
    assert result.errors, "loopback target was NOT refused on the default path"
    assert result.requests_made == 0 and not calls, "a request escaped to loopback"
    assert "refused" in result.errors[0].lower(), result.errors

    # And without any injection at all, the same refusal happens against the live port.
    live = ve.run(lab["host"], lab_templates(), scheme="http", port=lab["port"])
    assert live.errors and live.requests_made == 0


def test_loopback_allowance_requires_the_identity_sentinel(lab):
    """A truthy look-alike must not open loopback -- only the object will do."""
    templates = lab_templates()
    for impostor in (True, "LAB_LOOPBACK", "/.git/config", 1, ["loopback"]):
        result = ve.run(lab["host"], templates, scheme="http", port=lab["port"],
                        lab_loopback=impostor)
        assert result.errors and result.requests_made == 0, (
            "lab_loopback=%r opened loopback but must not" % (impostor,))


def test_allowance_unblocks_loopback_only(lab):
    """Private / link-local / metadata addresses stay denied even with the sentinel."""
    for address in ("10.0.0.5", "169.254.169.254", "192.168.1.10", "172.16.0.1"):
        result = ve.run(address, lab_templates(), fetcher=lambda *a, **k: (200, {}, ""),
                        lab_loopback=ve.LAB_LOOPBACK)
        assert result.errors and result.requests_made == 0, (
            "%s was allowed with the loopback allowance -- the allowance is too wide"
            % address)


def test_ssrf_default_is_unchanged():
    """The gate itself still refuses loopback with no argument."""
    ok, _reason = ssrf.is_public_ip("127.0.0.1")
    assert ok is False
    with pytest.raises(ssrf.SSRFBlocked):
        ssrf.validate_hostname("127.0.0.1")
    with pytest.raises(ssrf.SSRFBlocked):
        ssrf.resolve_and_validate("localhost", 80)

    # And the allowance is exactly as narrow as claimed.
    assert ssrf.is_public_ip("127.0.0.1", allow_loopback=True)[0] is True
    assert ssrf.is_public_ip("169.254.169.254", allow_loopback=True)[0] is False
    assert ssrf.is_public_ip("10.0.0.5", allow_loopback=True)[0] is False


# --------------------------------------------------------------- lab safety
def test_lab_scan_is_read_only(lab):
    """Every request the lab server saw was a GET or a HEAD. No state-changing method."""
    ve.run(lab["host"], lab_templates(), scheme="http", port=lab["port"],
           lab_loopback=ve.LAB_LOOPBACK)
    methods = {method for method, _path in LabHandler.seen}
    assert methods <= {"GET", "HEAD"}, methods


def test_fixture_finalizer_releases_the_port():
    """The fixture closes its listener, so a port leak cannot hang the suite.

    Stands up its own server via the same fixture pattern and proves the port is
    bindable again after shutdown. This is the mechanism the ``lab`` fixture relies on.
    """
    import socket

    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05},
                              daemon=True)
    thread.start()
    try:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive(), "the server thread outlived its shutdown"
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", port))
        finally:
            probe.close()
    finally:
        try:
            server.server_close()
        except OSError:
            pass
