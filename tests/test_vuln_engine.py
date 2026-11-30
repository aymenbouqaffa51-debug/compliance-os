"""First-party detection engine: validation, scope, budgets, scoring.

The security-relevant assertions are the rejection tests. A template format that
only *documents* what it forbids is not a constraint; these tests fail if the engine
starts accepting shell keys, absolute URLs, Host headers, or unbounded work.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compliance_os import vuln_engine as ve  # noqa: E402


def _offline_public_dns(monkeypatch):
    from compliance_os import ssrf

    monkeypatch.setattr(ssrf, "resolve_and_validate", lambda host, port=443, **kwargs: ["93.184.216.34"])


def _socketpair_response(target, timeout=10):
    import socket
    import threading

    client, server = socket.socketpair()

    def respond():
        try:
            server.recv(8192)
            server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        finally:
            server.close()

    threading.Thread(target=respond, daemon=True).start()
    return client, client.close


def good_template(**overrides):
    raw = {
        "id": "test-template",
        "info": {"name": "Test check", "severity": "medium"},
        "http": [{
            "method": "GET",
            "path": "/",
            "match": [{"kind": "status", "status": 200}],
        }],
    }
    raw.update(overrides)
    return raw


class TestValidationAccepts:
    def test_minimal_template_validates(self):
        t = ve.validate_template(good_template())
        assert t.id == "test-template"
        assert t.integrity and len(t.integrity) == 64

    def test_integrity_is_stable_for_identical_content(self):
        a = ve.validate_template(good_template())
        b = ve.validate_template(good_template())
        assert a.integrity == b.integrity

    def test_integrity_changes_when_content_changes(self):
        a = ve.validate_template(good_template())
        b = ve.validate_template(good_template(info={"name": "Different", "severity": "medium"}))
        assert a.integrity != b.integrity

    def test_head_method_allowed(self):
        raw = good_template()
        raw["http"][0]["method"] = "HEAD"
        assert ve.validate_template(raw).requests[0].method == "HEAD"


class TestValidationRejects:
    """Each of these is a primitive the engine must never grow."""

    @pytest.mark.parametrize("key", ["exec", "shell", "command", "script",
                                      "file", "read_file", "include", "import",
                                      "payload", "proxy", "loop", "interactsh"])
    def test_forbidden_keys_are_rejected(self, key):
        raw = good_template()
        raw[key] = "anything"
        with pytest.raises(ve.TemplateError) as exc:
            ve.validate_template(raw)
        assert key in str(exc.value)

    def test_unknown_key_is_rejected_not_ignored(self):
        """Silently ignoring an unknown key runs a template that does not do what
        its author thinks."""
        raw = good_template()
        raw["mystery"] = True
        with pytest.raises(ve.TemplateError, match="unknown key"):
            ve.validate_template(raw)

    @pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
    def test_write_methods_are_rejected(self, method):
        raw = good_template()
        raw["http"][0]["method"] = method
        with pytest.raises(ve.TemplateError, match="not permitted"):
            ve.validate_template(raw)

    def test_absolute_url_in_path_is_rejected(self):
        """A template must never choose its own destination.

        Asserting the security property, not the message: an absolute URL is caught by
        the "must start with /" guard before the "://" guard ever runs, so pinning the
        latter's wording made the test fail on a correct rejection. Both messages are
        acceptable; silently accepting the path is not.
        """
        raw = good_template()
        raw["http"][0]["path"] = "https://evil.example/x"
        with pytest.raises(ve.TemplateError) as exc:
            ve.validate_template(raw)
        msg = str(exc.value).lower()
        assert "path" in msg and ("must start with" in msg or "relative to the authorised" in msg)

    def test_protocol_relative_path_is_rejected(self):
        raw = good_template()
        raw["http"][0]["path"] = "//evil.example/x"
        with pytest.raises(ve.TemplateError):
            ve.validate_template(raw)

    @pytest.mark.parametrize("header", ["Host", "Authorization", "Cookie",
                                        "X-Forwarded-For", "X-Real-IP"])
    def test_scope_and_credential_headers_are_rejected(self, header):
        raw = good_template()
        raw["http"][0]["headers"] = {header: "x"}
        with pytest.raises(ve.TemplateError, match="not permitted"):
            ve.validate_template(raw)

    def test_request_body_key_is_rejected(self):
        raw = good_template()
        raw["http"][0]["body"] = "payload"
        with pytest.raises(ve.TemplateError):
            ve.validate_template(raw)

    def test_template_syntax_in_value_is_rejected(self):
        raw = good_template()
        raw["info"]["description"] = "{{ system('id') }}"
        with pytest.raises(ve.TemplateError, match="expression syntax"):
            ve.validate_template(raw)

    def test_redos_nested_quantifier_rejected(self):
        raw = good_template()
        raw["http"][0]["match"] = [{"kind": "regex", "value": "(a+)+$"}]
        with pytest.raises(ve.TemplateError, match="ReDoS"):
            ve.validate_template(raw)

    def test_invalid_regex_rejected(self):
        raw = good_template()
        raw["http"][0]["match"] = [{"kind": "regex", "value": "[unclosed"}]
        with pytest.raises(ve.TemplateError, match="invalid regex"):
            ve.validate_template(raw)

    def test_empty_matchers_rejected(self):
        raw = good_template()
        raw["http"][0]["match"] = []
        with pytest.raises(ve.TemplateError, match="at least one matcher"):
            ve.validate_template(raw)

    def test_too_many_requests_rejected(self):
        raw = good_template()
        raw["http"] = [{"method": "GET", "path": "/",
                        "match": [{"kind": "status", "status": 200}]}] * (ve.MAX_REQUESTS_PER_RUN + 1)
        with pytest.raises(ve.TemplateError, match="cap is"):
            ve.validate_template(raw)

    def test_uppercase_id_rejected(self):
        raw = good_template(id="BadID")
        with pytest.raises(ve.TemplateError, match="lowercase"):
            ve.validate_template(raw)

    def test_invalid_severity_rejected(self):
        raw = good_template(info={"name": "x", "severity": "catastrophic"})
        with pytest.raises(ve.TemplateError, match="severity"):
            ve.validate_template(raw)

    def test_cvss_out_of_range_rejected(self):
        raw = good_template(info={"name": "x", "severity": "high", "cvss": 12})
        with pytest.raises(ve.TemplateError, match="between 0 and 10"):
            ve.validate_template(raw)


class TestScopeEnforcement:
    def test_private_target_is_refused_before_any_request(self):
        """SSRF must reject the target, not merely log it."""
        t = ve.validate_template(good_template())
        result = ve.run("169.254.169.254", [t], fetcher=lambda *a, **k: (_ for _ in ()).throw(AssertionError("fetched!")))
        assert result.errors
        assert result.requests_made == 0
        assert "refused" in result.errors[0].lower()

    def test_loopback_refused(self):
        t = ve.validate_template(good_template())
        result = ve.run("127.0.0.1", [t], fetcher=lambda *a, **k: (200, {}, ""))
        assert result.requests_made == 0

    def test_host_outside_allowlist_refused(self):
        t = ve.validate_template(good_template())
        calls = []

        def _f(*a, **k):
            calls.append(a)
            return 200, {}, ""

        result = ve.run("example.com", [t], allowed_hosts=["other.com"], fetcher=_f)
        assert result.errors
        assert not calls


class TestExecution:
    def test_matching_template_produces_finding(self):
        raw = good_template()
        t = ve.validate_template(raw)
        # Use a public IP literal that ssrf allows; fetcher is injected so no traffic.
        result = ve.run("93.184.216.34", [t], fetcher=lambda *a, **k: (200, {}, "hello"))
        assert len(result.findings) == 1
        assert result.findings[0].template_id == "test-template"

    def test_non_matching_template_produces_nothing(self):
        t = ve.validate_template(good_template())
        result = ve.run("93.184.216.34", [t], fetcher=lambda *a, **k: (404, {}, "nope"))
        assert result.findings == []

    def test_header_absent_matcher(self):
        raw = good_template()
        raw["http"][0]["match"] = [{"kind": "header_absent", "name": "content-security-policy"}]
        t = ve.validate_template(raw)
        hit = ve.run("93.184.216.34", [t], fetcher=lambda *a, **k: (200, {"Server": "x"}, ""))
        assert len(hit.findings) == 1
        miss = ve.run("93.184.216.34", [t], fetcher=lambda *a, **k: (200, {"Content-Security-Policy": "x"}, ""))
        assert miss.findings == []

    def test_extractor_captures_bounded_text(self):
        raw = good_template()
        raw["http"][0]["match"] = [{"kind": "status", "status": 200}]
        raw["http"][0]["extract"] = [{"name": "remote", "regex": "url\\s*=\\s*(\\S+)"}]
        t = ve.validate_template(raw)
        body = "[core]\n\turl = https://github.com/acme/repo.git\n"
        result = ve.run("93.184.216.34", [t], fetcher=lambda *a, **k: (200, {}, body))
        assert result.findings[0].extracted["remote"] == "https://github.com/acme/repo.git"

    def test_request_failure_is_reported_not_silent(self):
        t = ve.validate_template(good_template())

        def _boom(*a, **k):
            raise OSError("connection reset")

        result = ve.run("93.184.216.34", [t], fetcher=_boom)
        assert result.errors
        assert result.findings == []

    def test_request_budget_is_enforced(self):
        """A template cannot create unbounded work, even if a caller passes many."""
        raws = []
        for i in range(30):
            raw = good_template(id="tpl-%02d" % i)
            raw["http"] = [{"method": "GET", "path": "/%d" % j,
                            "match": [{"kind": "status", "status": 200}]}
                           for j in range(4)]
            raws.append(ve.validate_template(raw))

        calls = []

        def _f(*a, **k):
            calls.append(a)
            return 200, {}, ""

        result = ve.run("93.184.216.34", raws, fetcher=_f)
        assert result.requests_made <= ve.MAX_REQUESTS_PER_RUN
        assert len(calls) <= ve.MAX_REQUESTS_PER_RUN

    def test_counts_severities(self):
        raw = good_template(info={"name": "x", "severity": "high"})
        t = ve.validate_template(raw)
        result = ve.run("93.184.216.34", [t], fetcher=lambda *a, **k: (200, {}, ""))
        assert result.counts()["high"] == 1


class TestPriorityScore:
    def test_kev_dominates_exploitation(self):
        """KEV is observation, so it wins over a high EPSS estimate."""
        r = ve.priority_score(severity="high", cvss=8.0, kev=True, epss=0.5)
        assert r["factors"]["exploitation"]["basis"] == "kev"

    def test_epss_used_when_no_kev(self):
        r = ve.priority_score(severity="high", cvss=8.0, epss=0.9)
        assert r["factors"]["exploitation"]["basis"] == "epss"
        assert r["factors"]["exploitation"]["value"] == pytest.approx(0.9)

    def test_kev_and_exploit_are_not_double_counted(self):
        """The whole reason exploitation is a MAX: KEV entries usually have exploits."""
        both = ve.priority_score(severity="critical", cvss=9.8, kev=True, has_public_exploit=True)
        kev_only = ve.priority_score(severity="critical", cvss=9.8, kev=True)
        assert both["score"] == kev_only["score"], (
            "adding a correlated signal changed the score, so it is being counted twice"
        )

    def test_no_signals_gives_zero_exploitation(self):
        r = ve.priority_score(severity="low")
        assert r["factors"]["exploitation"]["value"] == 0.0
        assert r["factors"]["exploitation"]["basis"] == "none"

    def test_score_is_bounded(self):
        r = ve.priority_score(severity="critical", cvss=10, kev=True, epss=1.0,
                              has_public_exploit=True, internet_facing=True,
                              reachable=True, confidence="confirmed")
        assert 0 <= r["score"] <= 100

    def test_upstream_inputs_are_preserved_verbatim(self):
        """A customer must be able to disagree with the weighting using the raw data."""
        r = ve.priority_score(severity="high", cvss=7.5, kev=True, epss=0.42,
                              internet_facing=True, reachable=False,
                              confidence="probable")
        assert r["inputs"]["cvss"] == 7.5
        assert r["inputs"]["epss"] == 0.42
        assert r["inputs"]["kev"] is True

    def test_contributions_sum_to_score(self):
        r = ve.priority_score(severity="medium", cvss=5.0, epss=0.3,
                              internet_facing=True, reachable=True)
        total = sum(f["contribution"] for f in r["factors"].values())
        assert abs(total - r["score"]) < 0.15

    def test_model_version_is_reported(self):
        assert ve.priority_score()["model_version"].startswith("kratos-priority/")

    def test_disclaimer_states_it_is_not_a_probability(self):
        d = ve.priority_score()["disclaimer"].lower()
        assert "not a probability" in d

    def test_custom_weights_are_honoured_and_reported(self):
        r = ve.priority_score(severity="high", cvss=8.0,
                              weights={"severity": 100, "exploitation": 0,
                                       "exposure": 0, "confidence": 0})
        assert r["weights"]["severity"] == 100
        assert r["score"] == pytest.approx(80.0, abs=0.2)

    def test_band_thresholds(self):
        assert ve.priority_score(severity="critical", cvss=10, kev=True,
                                 internet_facing=True, reachable=True,
                                 confidence="confirmed")["band"] == "immediate"
        assert ve.priority_score(severity="info")["band"] in ("monitor", "scheduled")


def test_template_validator_rejects_non_read_only_safety():
    """Safety metadata is an execution gate, not a display-only label."""
    from compliance_os import vuln_engine as engine

    raw = {
        "id": "unsafe-custom-template",
        "info": {"name": "Unsafe custom template", "severity": "low"},
        "safety": "intrusive",
        "http": [{"method": "GET", "path": "/", "match": [{"kind": "status", "status": 200}]}],
    }
    with pytest.raises(engine.TemplateError, match="only safety: read_only"):
        engine.validate_template(raw)


def test_template_validator_normalises_and_accepts_read_only_safety():
    from compliance_os import vuln_engine as engine

    raw = {
        "id": "safe-custom-template",
        "info": {"name": "Safe custom template", "severity": "low"},
        "safety": " READ_ONLY ",
        "http": [{"method": "HEAD", "path": "/", "match": [{"kind": "status", "status": 200}]}],
    }
    assert engine.validate_template(raw).safety == "read_only"


class TestShippedTemplates:
    def test_all_shipped_templates_validate(self):
        import glob

        import yaml

        paths = glob.glob(str(Path(__file__).resolve().parent.parent
                               / "compliance_os" / "data" / "vuln_templates" / "*.yaml"))
        assert paths, "no templates shipped"
        for path in paths:
            raw = yaml.safe_load(open(path))
            t = ve.validate_template(raw)
            assert t.safety == "read_only", "%s is not marked read_only" % t.id

    def test_every_shipped_template_has_remediation(self):
        import glob

        import yaml

        for path in glob.glob(str(Path(__file__).resolve().parent.parent
                                   / "compliance_os" / "data" / "vuln_templates" / "*.yaml")):
            t = ve.validate_template(yaml.safe_load(open(path)))
            assert t.remediation.strip(), "%s has no remediation guidance" % t.id


# ===================================================== DNS pinning (finding #7)
class TestPinnedSocketHasNoSecondResolution:
    """The pin is the whole point: validate once, then connect to the literal IP.

    A test that only asserted "a request happened" would pass just as happily with a
    second DNS lookup -- which is exactly the rebinding window this closes. So these
    tests observe the SOCKET, not the outcome: the address handed to
    ``socket.socket.connect`` must be the pinned literal, and the resolver must have
    been asked exactly once.
    """

    def test_connects_to_pinned_ip_with_a_single_resolution(self, monkeypatch):

        from compliance_os import ssrf
        from compliance_os import vuln_engine as engine

        resolved, connected = [], []

        def counting_resolve(host, port=443, **kwargs):
            resolved.append((host, port))
            return ["93.184.216.34"]

        def pinned_socket(target, timeout=10):
            connected.append((target.ip, target.port))
            return _socketpair_response(target, timeout)

        monkeypatch.setattr(ssrf, "resolve_and_validate", counting_resolve)
        monkeypatch.setattr(engine, "_pinned_socket", pinned_socket)
        monkeypatch.setattr(engine, "_tls_wrap", lambda sock, target, context=None: sock)

        target = ve.pin_target("example.com", scheme="https")
        ve._http_once("https://example.com/", "HEAD", {}, target=target)

        assert resolved == [("example.com", 443)]
        assert connected == [(target.ip, 443)]

    def test_pinned_ip_is_a_literal_not_the_hostname(self, monkeypatch):
        _offline_public_dns(monkeypatch)
        target = ve.pin_target("example.com", scheme="https")
        assert target.ip != "example.com"
        assert target.ip in target.addresses
        # A literal address must be parseable as an IP, which the hostname is not.
        import ipaddress

        ipaddress.ip_address(target.ip)

    def test_tls_keeps_sni_on_the_real_hostname(self, monkeypatch):
        """Pinning the socket must not pin the certificate check.

        Connecting to an IP while validating TLS against that IP would break every
        virtual-hosted site and silently disable SNI, so the hostname has to survive
        into the TLS layer even though the socket went to a literal address.
        """
        seen = {}
        _offline_public_dns(monkeypatch)

        from compliance_os import vuln_engine as engine

        monkeypatch.setattr(engine, "_pinned_socket", _socketpair_response)
        def observing_tls(sock, target, context=None):
            seen["sni"] = target.host
            seen["connected_ip"] = target.ip
            return sock

        monkeypatch.setattr(engine, "_tls_wrap", observing_tls)

        target = ve.pin_target("example.com", scheme="https")
        ve._http_once("https://example.com/", "HEAD", {}, target=target)

        assert seen["sni"] == "example.com", "SNI lost the hostname"
        assert seen["connected_ip"] == target.ip, "TLS did not run on the pinned socket"

    def test_host_header_carries_the_real_hostname(self, monkeypatch):
        """The Host header must name the authorised host, never the pinned IP.

        A template is forbidden from setting Host (that is a scope bypass), so the
        engine supplies it -- and it must supply the hostname, or every virtual-hosted
        site answers for the wrong vhost.
        """
        from compliance_os import vuln_engine as engine
        _offline_public_dns(monkeypatch)

        seen = {}

        def observing_single(target, method, path, headers, max_bytes, timeout=10):
            seen["host"] = {k.lower(): v for k, v in headers.items()}.get("host")
            seen["path"] = path
            return 200, {}, ""

        monkeypatch.setattr(engine, "_single_request", observing_single)

        target = ve.pin_target("example.com", scheme="https")
        ve._http_once("https://example.com/", "HEAD", {}, target=target)

        assert seen["host"] == "example.com", "Host header lost the hostname"
        assert seen["path"] == "/"


def test_run_enforces_whole_scan_wall_clock_budget(monkeypatch):
    """A slow transport cannot continue into subsequent template requests."""
    clock = [0.0]
    monkeypatch.setattr(ve.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(ve.ssrf, "validate_hostname", lambda *a, **k: None)

    raw = good_template()
    raw["id"] = "time-budget-template"
    raw["http"][0]["match"] = [{"kind": "status", "status": 204}]
    raw["http"].append({
        "method": "GET", "path": "/second",
        "match": [{"kind": "status", "status": 200}],
    })
    template = ve.validate_template(raw)
    calls = []

    def slow_fetcher(url, method, headers):
        calls.append(url)
        clock[0] += 1.1
        return 200, {}, ""

    result = ve.run(
        "example.com", [template], fetcher=slow_fetcher,
        wall_clock_budget_s=1.0,
    )
    assert len(calls) == 1
    assert any("wall-clock budget exhausted" in e for e in result.errors)
    assert result.finished_at


def test_http_once_passes_caller_timeout_to_socket_layer(monkeypatch):
    """The scan budget must shorten the transport timeout when little time remains."""
    seen = {}
    target = ve.PinnedTarget(host="example.com", ip="93.184.216.34", port=443, scheme="https")

    def fake_single(_target, _method, _path, _headers, _max_bytes, timeout=10):
        seen["timeout"] = timeout
        return 200, {}, ""

    monkeypatch.setattr(ve, "_single_request", fake_single)
    ve._http_once("https://example.com/", "HEAD", {}, target=target, timeout=0.25)
    assert seen["timeout"] == pytest.approx(0.25)


class TestRedirectsAreNotFollowedByDefault:
    """Default-deny on redirects: a 30x is reported, never chased.

    Following a redirect is how an authorised host becomes a request to an
    unauthorised one, so the default must be to stop and report.
    """

    def test_thirty_x_is_returned_not_followed(self, monkeypatch):
        from compliance_os import vuln_engine as engine
        _offline_public_dns(monkeypatch)

        calls = []

        def fake_single(target, method, path, headers, max_bytes, timeout=10):
            calls.append(path)
            if len(calls) == 1:
                return 302, {"Location": "https://elsewhere.example/next"}, ""
            return 200, {}, "followed"

        monkeypatch.setattr(engine, "_single_request", fake_single)

        target = ve.pin_target("example.com", scheme="https")
        status, headers, body = ve._http_once("https://example.com/", "GET", {},
                                              target=target)
        assert status == 302
        assert body == ""
        assert len(calls) == 1, "a redirect was followed by default"

    def test_opt_in_following_revalidates_each_hop(self, monkeypatch):
        from compliance_os import vuln_engine as engine
        _offline_public_dns(monkeypatch)

        hops = []
        real_pin = engine.pin_target

        def tracking_pin(host, **kwargs):
            hops.append(host)
            return real_pin(host, **kwargs)

        def fake_single(target, method, path, headers, max_bytes, timeout=10):
            if path == "/":
                return 302, {"Location": "https://www.example.com/next"}, ""
            return 200, {}, "arrived"

        monkeypatch.setattr(engine, "pin_target", tracking_pin)
        monkeypatch.setattr(engine, "_single_request", fake_single)

        target = ve.pin_target("example.com", scheme="https")
        charges = [0]
        status, _headers, body = ve._http_once(
            "https://example.com/", "GET", {}, target=target,
            follow_redirects=True, allowed_hosts=["example.com", "www.example.com"],
            charges=charges)

        assert status == 200 and body == "arrived"
        assert "www.example.com" in hops, "the redirect target was not re-pinned"
        assert charges[0] == 1, "the extra request was not charged to the budget"

    def test_redirect_leaving_the_allowed_set_is_not_followed(self, monkeypatch):
        from compliance_os import vuln_engine as engine
        _offline_public_dns(monkeypatch)

        calls = []

        def fake_single(target, method, path, headers, max_bytes, timeout=10):
            calls.append(path)
            return 302, {"Location": "https://attacker.example/steal"}, ""

        monkeypatch.setattr(engine, "_single_request", fake_single)

        target = ve.pin_target("example.com", scheme="https")
        status, _headers, _body = ve._http_once(
            "https://example.com/", "GET", {}, target=target,
            follow_redirects=True, allowed_hosts=["example.com"])
        assert status == 302
        assert len(calls) == 1


class TestChunkedBodiesAreRead:
    """Regression: chunked responses must yield their body, bounded.

    On the Python 3.12 build this ships on, ``HTTPResponse.read`` raises
    ``IncompleteRead`` for chunked bodies even when the body arrived, which made every
    GET fail while HEAD succeeded -- a scan that looked like it ran and found nothing.
    """

    def test_chunked_body_is_decoded(self):
        import io

        class _Response:
            length = None
            fp = io.BytesIO(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")

            def getheaders(self):
                return [("Transfer-Encoding", "chunked")]

        assert ve._read_body(_Response(), 1024) == b"hello world"

    def test_chunked_body_respects_the_byte_budget(self):
        import io

        class _Response:
            length = None
            fp = io.BytesIO(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")

            def getheaders(self):
                return [("Transfer-Encoding", "chunked")]

        assert ve._read_body(_Response(), 4) == b"hell"

    def test_content_length_body_is_read(self):
        import io

        class _Response:
            length = 5
            fp = io.BytesIO(b"hello")

            def getheaders(self):
                return [("Content-Length", "5")]

        assert ve._read_body(_Response(), 1024) == b"hello"

    def test_endless_body_stops_at_the_budget(self):
        """A server that never ends must not be able to exhaust memory."""

        class _Endless:
            def __init__(self):
                self.served = 0

            def read(self, n=-1):
                n = 4096 if n is None or n < 0 else n
                self.served += n
                return b"x" * n

        class _Response:
            length = None
            fp = _Endless()

            def getheaders(self):
                return []

        body = ve._read_body(_Response(), ve.MAX_BODY_BYTES)
        assert len(body) == ve.MAX_BODY_BYTES


class TestNativeEngineCorpus:
    """The shipped corpus is the default scanner, so its integrity is a contract."""

    def test_corpus_loads_the_expected_number_of_templates(self):
        templates, problems = ve.load_corpus()
        assert problems == [], "the shipped corpus has invalid templates: %s" % problems
        assert len(templates) == 102, (
            "expected the 102 shipped templates, loaded %d" % len(templates)
        )
        assert len({t.id for t in templates}) == len(templates), "duplicate template ids"

    def test_corpus_stats_report_a_stable_integrity_digest(self):
        stats = ve.corpus_stats()
        assert stats["count"] == 102
        assert stats["problems"] == []
        assert len(stats["corpus_integrity"]) == 32, "integrity digest is not stable"

    def test_every_template_is_get_or_head_only(self):
        """The engine promises GET/HEAD only; a shipped POST template would break it."""
        templates, _ = ve.load_corpus()
        for template in templates:
            for request in template.requests:
                assert request.method in ("GET", "HEAD"), (
                    "%s uses %s" % (template.id, request.method)
                )

    def test_every_template_targets_a_relative_path(self):
        """A template may never name its own destination -- that is a scope bypass."""
        templates, _ = ve.load_corpus()
        for template in templates:
            for request in template.requests:
                assert request.path.startswith("/"), (
                    "%s targets %r, which is not a relative path"
                    % (template.id, request.path)
                )
                assert "://" not in request.path, (
                    "%s embeds an absolute URL" % template.id
                )


# ============================================ persistence contract (finding #6)
class TestFindingCarriesWhatPersistenceNeeds:
    """The DB row is built from the engine's Finding, so the fields must exist.

    The first version of the native path read ``f.matched_at`` -- a name only the
    nuclei adapter's dataclass has -- and crashed the scan endpoint on every run.
    These tests pin the attributes the persistence layer actually reads.
    """

    def _finding(self):
        return ve.Finding(
            template_id="hsts-missing", name="HSTS absent", severity="medium",
            asset="example.com", matched_on="GET /", evidence="...",
            description="No Strict-Transport-Security header.",
            remediation="Send HSTS.", controls=["ISO-A.8.9"], cvss=5.3,
            cve=[], cwe=[], tags=["headers"],
        )

    @pytest.mark.parametrize("attr", [
        "template_id", "name", "severity", "matched_on", "description",
        "remediation", "controls", "cve", "cwe", "tags", "cvss", "cvss_score",
        "engine", "redactions", "fingerprint",
    ])
    def test_attribute_exists(self, attr):
        f = self._finding()
        assert hasattr(f, attr), "persistence reads f.%s" % attr

    def test_cvss_score_aliases_cvss(self):
        f = self._finding()
        assert f.cvss_score == f.cvss == 5.3

    def test_engine_defaults_to_native(self):
        assert self._finding().engine == "native"

    def test_fingerprint_is_stable_and_distinct(self):
        a, b = self._finding(), self._finding()
        assert a.fingerprint == b.fingerprint
        b.matched_on = "HEAD /other"
        assert a.fingerprint != b.fingerprint

    def test_to_dict_is_json_serialisable(self):
        import json

        json.dumps(self._finding().to_dict())

    def test_run_findings_are_all_attributed_to_the_native_engine(self):
        """Every finding a native run emits must say so, or the UI mislabels it."""
        templates, _ = ve.load_corpus()
        one = [t for t in templates if t.id == "hsts-missing"]
        assert one, "the corpus lost the hsts-missing template"

        def fetcher(url, method, headers):
            return 200, {"Content-Type": "text/html"}, "<html>no hsts here</html>"

        result = ve.run("example.com", one, fetcher=fetcher)
        assert result.findings, "the template matched nothing against a bare response"
        assert all(f.engine == "native" for f in result.findings)
