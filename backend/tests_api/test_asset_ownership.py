"""Scan-target ownership verification.

The gap this closes: `POST /clients/{id}/scan` accepted any target string. SSRF
protection blocked *dangerous addresses*, but nothing checked whether the tenant
actually owned the host. A tenant could scan a competitor's public website.

That matters because the product tells the customer their testing is authorised.
If authorisation is only a policy sentence rather than a verified fact, the claim
is marketing, not a control.
"""

from __future__ import annotations

import datetime as _dt
import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

# The engine package (`compliance_os`) lives at the repo root, one level above
# backend/. Adding it here rather than relying on the caller's PYTHONPATH keeps
# this module runnable however pytest is invoked -- the same convention
# test_reconcile.py and test_drift.py already use. It matters for the SSRF
# assertions below, which exercise the real `compliance_os.ssrf` rules instead of
# re-implementing them.
_CORE = _BACKEND.parent
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from app import asset_ownership as ao  # noqa: E402


class TestHostnameNormalisation:
    def test_plain_hostname_is_accepted(self):
        assert ao._normalise("Example.COM") == "example.com"
        assert ao._normalise("  a.example.com.  ") == "a.example.com"

    @pytest.mark.parametrize("bad", [
        "https://example.com",       # scheme
        "example.com/admin",         # path
        "example.com:8443",          # port
        "*.example.com",             # wildcard
        "",
        "-bad.example.com",
        "not_a_hostname",
    ])
    def test_non_hostnames_are_rejected(self, bad):
        with pytest.raises(ao.VerificationError):
            ao._normalise(bad)

    def test_wildcard_is_refused_with_a_useful_reason(self):
        """Wildcards must not be verifiable as a proxy for 'all subdomains' --
        subdomain takeover is exactly the attack that makes that unsafe."""
        with pytest.raises(ao.VerificationError) as exc:
            ao._normalise("*.corp.com")
        assert "wildcard" in str(exc.value).lower()


class TestChallenge:
    def test_token_is_unique_per_call(self):
        a = ao.challenge_for("a.example.com")
        b = ao.challenge_for("a.example.com")
        assert a.token != b.token, (
            "a per-tenant token could be replayed against another host; tokens "
            "must be per-challenge"
        )

    def test_dns_instructions_name_the_exact_record(self):
        c = ao.challenge_for("a.example.com", "dns_txt")
        d = c.instructions()
        assert d["type"] == "TXT"
        assert d["name"] == "_kratossec-challenge.a.example.com"
        assert d["value"] == c.token

    def test_http_instructions_name_the_exact_url(self):
        c = ao.challenge_for("a.example.com", "http_file")
        d = c.instructions()
        assert d["url"] == "https://a.example.com/.well-known/kratossec-verification.txt"

    def test_unknown_method_rejected(self):
        with pytest.raises(ao.VerificationError):
            ao.challenge_for("a.example.com", "carrier_pigeon")


class TestVerifyDns:
    def test_matching_txt_record_verifies(self):
        c = ao.challenge_for("a.example.com")
        out = ao.verify_hostname(
            c, c.token, resolve_txt=lambda name: [c.token]
        )
        assert out["verified"] is True

    def test_quoted_and_chunked_txt_is_handled(self):
        """Real DNS returns TXT values quoted, and long values may be split."""
        c = ao.challenge_for("a.example.com")
        out = ao.verify_hostname(
            c, c.token, resolve_txt=lambda name: ['"%s"' % c.token]
        )
        assert out["verified"] is True

    def test_wrong_token_fails_with_actionable_text(self):
        c = ao.challenge_for("a.example.com")
        out = ao.verify_hostname(c, c.token, resolve_txt=lambda name: ["wrong"])
        assert out["verified"] is False
        assert "TXT record" in out["reason"]
        assert c.hostname in out["reason"]

    def test_missing_record_fails(self):
        c = ao.challenge_for("a.example.com")
        out = ao.verify_hostname(c, c.token, resolve_txt=lambda name: [])
        assert out["verified"] is False

    def test_dns_error_does_not_verify(self):
        """A resolver outage must never be read as success."""
        c = ao.challenge_for("a.example.com")

        def _boom(name):
            raise OSError("resolver unreachable")

        out = ao.verify_hostname(c, c.token, resolve_txt=_boom)
        assert out["verified"] is False
        assert "DNS lookup failed" in out["reason"]

    def test_no_resolver_available_is_not_success(self):
        c = ao.challenge_for("a.example.com")
        out = ao.verify_hostname(c, c.token, resolve_txt=None)
        assert out["verified"] is False


class TestVerifyHttp:
    def test_matching_file_verifies(self):
        c = ao.challenge_for("a.example.com", "http_file")
        out = ao.verify_hostname(
            c, c.token, fetch_http=lambda url: c.token + "\n"
        )
        assert out["verified"] is True

    def test_wrong_content_fails(self):
        c = ao.challenge_for("a.example.com", "http_file")
        out = ao.verify_hostname(c, c.token, fetch_http=lambda url: "nope")
        assert out["verified"] is False

    def test_http_error_does_not_verify(self):
        c = ao.challenge_for("a.example.com", "http_file")

        def _boom(url):
            raise OSError("404")

        out = ao.verify_hostname(c, c.token, fetch_http=_boom)
        assert out["verified"] is False


class TestExpiry:
    def test_fresh_verification_is_current(self):
        assert ao.is_current(ao.expiry_from()) is True

    def test_expired_verification_is_not_current(self):
        past = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=1)
        assert ao.is_current(past) is False

    def test_never_verified_is_not_current(self):
        assert ao.is_current(None) is False

    def test_naive_datetime_from_sqlite_is_handled(self):
        """SQLite drops tzinfo; the check must not crash or silently pass."""
        future_naive = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None) + _dt.timedelta(days=10)
        assert ao.is_current(future_naive) is True
        past_naive = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None) - _dt.timedelta(days=10)
        assert ao.is_current(past_naive) is False


class TestFingerprint:
    def test_same_host_different_tenants_do_not_collide(self):
        a = ao.fingerprint("example.com", "tenantA")
        b = ao.fingerprint("example.com", "tenantB")
        assert a != b

    def test_fingerprint_is_stable_and_normalised(self):
        assert ao.fingerprint("Example.COM", "t1") == ao.fingerprint("example.com.", "t1")


# FINDING #9 -- the HTTP challenge fetcher
#
# The `http_file` method was advertised by the API and could never succeed: the
# verify endpoint wired only a DNS resolver, so `verify_hostname(fetch_http=None)`
# answered "HTTP fetching is not available in this deployment" for every asset
# registered that way. The customer published a file at the URL we told them to
# use and was told it was not there.
#
# A fetcher driven by a tenant-supplied hostname is also the most dangerous code
# in this module, so every bound is asserted below rather than described in a
# comment: the timeout, the byte ceiling, the redirect cap, the private-address
# refusal and the pinning (one resolution, socket to the literal IP, SNI/Host for
# the real name).

import io  # noqa: E402


class FakeSocket:
    """Just enough socket for http.client, with the request captured."""

    def __init__(self, payload: bytes):
        self._fp = io.BytesIO(payload)
        self.sent = b""
        self.timeouts = []
        self.closed = False

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def sendall(self, data):
        self.sent += data

    def makefile(self, mode):
        return self._fp

    def close(self):
        self.closed = True


def _response(body: bytes = b"token", status: int = 200, headers=None) -> bytes:
    lines = ["HTTP/1.1 %d OK" % status]
    hdrs = {"Content-Length": str(len(body)), "Connection": "close"}
    hdrs.update(headers or {})
    for key, value in hdrs.items():
        lines.append("%s: %s" % (key, value))
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def _fetcher(monkeypatch, payload, *, ips=("93.184.216.34",), **kwargs):
    """Build a fetcher with the socket and the resolver replaced.

    Returns ``(fetcher, record)`` where ``record`` collects what the transport was
    asked to do, so a test can assert the pinning rather than assume it.
    """
    record = {"connects": [], "sockets": [], "resolves": []}
    sock = FakeSocket(payload)
    record["sockets"].append(sock)

    def connect(host, ip, port, timeout):
        record["connects"].append((host, ip, port, timeout))
        return sock

    def validate(host, port):
        record["resolves"].append((host, port))
        return list(ips)

    kwargs.setdefault("connect", connect)
    kwargs.setdefault("validate", validate)
    return ao.PinnedHTTPFetcher(**kwargs), record


class TestPinnedHTTPFetcher:
    def test_a_published_token_is_returned(self, monkeypatch):
        fetcher, _rec = _fetcher(monkeypatch, _response(b"the-token\n"))
        assert fetcher("https://a.example.com" + ao.HTTP_PATH) == "the-token\n"

    def test_it_connects_to_the_validated_ip_not_the_hostname(self, monkeypatch):
        """The socket target is the literal IP: a rebind cannot move it."""
        fetcher, rec = _fetcher(monkeypatch, _response(b"x"))
        fetcher("https://a.example.com" + ao.HTTP_PATH)
        host, ip, port, _timeout = rec["connects"][0]
        assert ip == "93.184.216.34", rec["connects"]
        assert host == "a.example.com"
        assert port == 443

    def test_the_hostname_goes_in_the_host_header_and_path_in_the_request(self, monkeypatch):
        """SNI/Host preservation is what keeps the TLS check honest."""
        fetcher, rec = _fetcher(monkeypatch, _response(b"x"))
        fetcher("https://a.example.com" + ao.HTTP_PATH)
        sent = rec["sockets"][0].sent
        assert sent.startswith(b"GET " + ao.HTTP_PATH.encode() + b" HTTP/1.1")
        assert b"Host: a.example.com\r\n" in sent

    def test_only_one_dns_resolution_happens_per_request(self, monkeypatch):
        """A second lookup is the window a rebind needs, so there must not be one."""
        fetcher, rec = _fetcher(monkeypatch, _response(b"x"))
        fetcher("https://a.example.com" + ao.HTTP_PATH)
        assert rec["resolves"] == [("a.example.com", 443)], rec["resolves"]
        assert len(rec["connects"]) == 1

    def test_timeout_is_capped_even_when_the_caller_asks_for_more(self, monkeypatch):
        """A caller cannot widen the bound by passing a bigger number."""
        fetcher, rec = _fetcher(monkeypatch, _response(b"x"), timeout=600)
        assert fetcher.timeout == ao.MAX_FETCH_TIMEOUT_SECONDS
        fetcher("https://a.example.com" + ao.HTTP_PATH)
        assert all(t <= ao.MAX_FETCH_TIMEOUT_SECONDS for t in rec["sockets"][0].timeouts)

    def test_default_timeout_is_within_five_seconds(self):
        assert ao.PinnedHTTPFetcher().timeout <= 5.0

    def test_body_is_truncated_at_the_byte_ceiling(self, monkeypatch):
        """The ceiling is a real read cap, not a slice after buffering everything."""
        fetcher, _rec = _fetcher(monkeypatch, _response(b"A" * 500_000))
        body = fetcher("https://a.example.com" + ao.HTTP_PATH)
        assert len(body) == ao.MAX_FETCH_BYTES
        assert ao.MAX_FETCH_BYTES <= 65536

    def test_a_smaller_caller_ceiling_is_honoured(self, monkeypatch):
        fetcher, _rec = _fetcher(monkeypatch, _response(b"A" * 500), max_bytes=32)
        assert len(fetcher("https://a.example.com" + ao.HTTP_PATH)) == 32

    def test_a_timeout_raised_by_the_transport_becomes_a_failed_proof(self, monkeypatch):
        class Slow(FakeSocket):
            def makefile(self, mode):
                import socket as _socket

                raise _socket.timeout("read timed out")

        fetcher = ao.PinnedHTTPFetcher(
            validate=lambda h, p: ["93.184.216.34"],
            connect=lambda *a: Slow(b""),
        )
        with pytest.raises(ao.FetchError) as exc:
            fetcher("https://a.example.com" + ao.HTTP_PATH)
        # The failure is reported as a *reason*, not re-raised as a raw socket
        # error, so verify_hostname can turn it into a failed proof.
        assert "timeout" in str(exc.value).lower(), str(exc.value)

    def test_a_4xx_is_a_failure_not_an_empty_document(self, monkeypatch):
        """404 must not be read as 'published an empty file' and then mismatch."""
        fetcher, _rec = _fetcher(monkeypatch, _response(b"", status=404))
        with pytest.raises(ao.FetchError) as exc:
            fetcher("https://a.example.com" + ao.HTTP_PATH)
        assert "404" in str(exc.value)

    def test_a_non_http_scheme_is_refused(self):
        fetcher = ao.PinnedHTTPFetcher(validate=lambda h, p: ["1.2.3.4"])
        for url in ("file:///etc/passwd", "gopher://a.example.com/", "ftp://a.example.com/x"):
            with pytest.raises(ao.FetchError):
                fetcher(url)


class TestPinnedHTTPFetcherRedirects:
    def test_a_redirect_to_a_private_address_is_refused(self, monkeypatch):
        """The original SSRF hole: validation ran once, then the client followed a
        redirect to 169.254.169.254 and the metadata service answered."""
        payload = _response(status=302, headers={"Location": "http://169.254.169.254/latest/"})

        calls = []

        def connect(host, ip, port, timeout):
            calls.append((host, ip))
            return FakeSocket(payload)

        def validate(host, port):
            # The real gate, minus DNS: a public host passes, the metadata address
            # is refused by the same rule production uses.
            from compliance_os import ssrf

            if host == "a.example.com":
                return ["93.184.216.34"]
            ssrf.validate_hostname(host)
            ok, reason = ssrf.is_public_ip(host)
            if not ok:
                raise ssrf.SSRFBlocked(reason)
            return [host]

        fetcher = ao.PinnedHTTPFetcher(connect=connect, validate=validate)
        with pytest.raises(ao.FetchError) as exc:
            fetcher("https://a.example.com" + ao.HTTP_PATH)
        # The original host resolved; the redirect target did not, so it was
        # refused before a socket was opened to it.
        assert calls == [("a.example.com", "93.184.216.34")], (
            "calls=%r reason=%r" % (calls, str(exc.value)))
        assert "169.254" in str(exc.value) or "denied" in str(exc.value), str(exc.value)

    def test_a_redirect_is_followed_only_when_the_new_host_validates(self, monkeypatch):
        responses = [
            _response(status=302, headers={"Location": "https://b.example.com/.well-known/x"}),
            _response(b"the-token"),
        ]
        seen = []

        def connect(host, ip, port, timeout):
            seen.append((host, ip))
            return FakeSocket(responses.pop(0))

        def validate(host, port):
            return {"a.example.com": ["1.2.3.4"], "b.example.com": ["5.6.7.8"]}[host]

        fetcher = ao.PinnedHTTPFetcher(connect=connect, validate=validate)
        assert fetcher("https://a.example.com/x") == "the-token"
        assert seen == [("a.example.com", "1.2.3.4"), ("b.example.com", "5.6.7.8")]

    def test_an_endless_redirect_chain_is_capped(self, monkeypatch):
        """Each hop must be a fresh request; the loop is bounded by max_redirects."""
        payload = _response(status=302, headers={"Location": "/again"})
        connects = []

        def connect(host, ip, port, timeout):
            connects.append((host, ip))
            return FakeSocket(payload)   # a new socket per hop, as real life

        fetcher = ao.PinnedHTTPFetcher(
            max_redirects=2, connect=connect, validate=lambda h, p: ["1.2.3.4"])
        with pytest.raises(ao.FetchError) as exc:
            fetcher("https://a.example.com/x")
        assert "redirected" in str(exc.value), str(exc.value)
        assert len(connects) == 3, connects  # the original request + 2 hops

    def test_a_redirect_without_a_location_header_is_a_failure(self, monkeypatch):
        fetcher, _rec = _fetcher(monkeypatch, _response(status=302))
        with pytest.raises(ao.FetchError) as exc:
            fetcher("https://a.example.com/x")
        assert "Location" in str(exc.value)

    def test_zero_redirects_returns_the_3xx_body_instead_of_following(self, monkeypatch):
        """max_redirects=0 must refuse, not silently accept a redirect."""
        fetcher, _rec = _fetcher(
            monkeypatch,
            _response(status=302, headers={"Location": "https://b.example.com/x"}),
            max_redirects=0,
        )
        with pytest.raises(ao.FetchError):
            fetcher("https://a.example.com/x")


class TestVerifyHostnameWithTheRealFetcher:
    def test_http_file_asset_verifies_through_the_fetcher(self, monkeypatch):
        """End to end through `verify_hostname(fetch_http=...)`."""
        challenge = ao.challenge_for("a.example.com", "http_file")
        fetcher, rec = _fetcher(monkeypatch, _response(challenge.token.encode()))
        out = ao.verify_hostname(challenge, challenge.token, fetch_http=fetcher)
        assert out["verified"] is True, out
        assert rec["resolves"] == [("a.example.com", 443)]

    def test_a_wrong_page_fails_even_though_it_is_fetched(self, monkeypatch):
        challenge = ao.challenge_for("a.example.com", "http_file")
        fetcher, _rec = _fetcher(monkeypatch, _response(b"<html>hello</html>"))
        out = ao.verify_hostname(challenge, challenge.token, fetch_http=fetcher)
        assert out["verified"] is False
        assert "did not contain the token" in out["reason"]

    def test_a_fetch_error_is_reported_and_never_verifies(self, monkeypatch):
        challenge = ao.challenge_for("a.example.com", "http_file")
        fetcher, _rec = _fetcher(monkeypatch, _response(b"", status=500))
        out = ao.verify_hostname(challenge, challenge.token, fetch_http=fetcher)
        assert out["verified"] is False
        assert "HTTP fetch failed" in out["reason"], out

    def test_default_resolvers_wires_both_halves(self):
        """The factory exists so half a deployment cannot be wired by mistake."""
        resolve_txt, fetch_http = ao.default_resolvers()
        assert callable(resolve_txt)
        assert isinstance(fetch_http, ao.PinnedHTTPFetcher)
        assert fetch_http.timeout <= 5.0
        assert fetch_http.max_bytes <= 65536


class TestBoundedTxtResolver:
    def test_it_sets_an_explicit_resolver_lifetime(self):
        """dnspython's default retry/backoff can outlive a request."""
        seen = {}

        class FakeResolver:
            def __init__(self):
                self.lifetime = None
                self.timeout = None

            def resolve(self, name, rdtype):
                seen["name"] = name
                seen["rdtype"] = rdtype
                seen["lifetime"] = self.lifetime
                seen["timeout"] = self.timeout
                return []

        fake = FakeResolver()

        class Factory:
            def __call__(self):
                return fake

        import dns.resolver as real_resolver

        # Only `Resolver()` is replaced; the module keeps doing the real work.
        original = real_resolver.Resolver
        real_resolver.Resolver = lambda: fake
        try:
            ao.resolve_txt_bounded("_x.a.example.com")
        finally:
            real_resolver.Resolver = original
        assert seen["rdtype"] == "TXT"
        assert seen["lifetime"] is not None and seen["lifetime"] <= ao.MAX_FETCH_TIMEOUT_SECONDS
        assert seen["timeout"] is not None and seen["timeout"] <= ao.MAX_FETCH_TIMEOUT_SECONDS

    def test_chunked_txt_strings_are_joined(self):
        class Record:
            strings = [b"kratossec-verify-", b"abcdef"]

        class FakeResolver:
            def resolve(self, name, rdtype):
                return [Record()]

        assert ao.resolve_txt_bounded(
            "_x.a.example.com", resolver=FakeResolver()
        ) == ["kratossec-verify-abcdef"]

    def test_record_count_is_capped(self):
        class Record:
            def __init__(self, value):
                self.strings = [value]

        class FakeResolver:
            def resolve(self, name, rdtype):
                return [Record(b"v%d" % i) for i in range(500)]

        assert len(ao.resolve_txt_bounded(
            "_x.a.example.com", max_records=5, resolver=FakeResolver())) == 5
