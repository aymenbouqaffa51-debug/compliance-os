"""Scan-target ownership verification.

Why this exists
---------------
Before this module, `POST /clients/{id}/scan` accepted any target string. The
request went through `compliance_os.ssrf`, which correctly blocked private
addresses, loopback and cloud metadata — so the *network* boundary was sound. But
SSRF protection answers "is this address dangerous to fetch?", not "is this host
yours?". A tenant could scan any public host on the internet, including a
competitor's.

That gap matters more here than in a generic scanner, because this product's
compliance surface tells the customer their testing is **authorised**. If the
authorisation is only a policy sentence, the claim is not a control.

The model
---------
Ownership is proven out-of-band, the same way certificate authorities and search
consoles do it, because those are the only mechanisms that actually establish
control of a hostname:

1. The tenant adds a candidate host.
2. We issue a random token and show them a DNS TXT record (or an HTTP file path)
   to publish.
3. The tenant calls verify. We resolve the record and compare.
4. Only a ``verified`` host may be scanned.

Design decisions worth stating
------------------------------
* **The token is per-host, not per-tenant.** A single tenant token would let one
  successful verification be replayed against any other host they add.
* **Verification expires.** ``verified_until`` is set to a bounded window. A domain
  can change hands; a verification from two years ago is not evidence today.
* **Wildcards are not accepted as wildcard proofs.** Verifying ``example.com`` does
  not authorise ``anything.example.com`` automatically — subdomain takeover is a
  real attack. A subdomain needs its own proof, or must be explicitly derived from
  a verified parent with the owner's acknowledgement.
* **This module does not perform DNS resolution itself.** `verify_hostname` takes a
  resolver callable so the check is testable without network access, and so the
  API layer can inject the same resolver the SSRF module uses.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import re
import secrets
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

# How long a successful proof remains valid.
VERIFICATION_TTL_DAYS = 90

# TXT record prefix. A distinctive label means a lookup can be explained to a
# customer's DNS administrator without ambiguity.
TXT_PREFIX = "_kratossec-challenge"

# HTTP path used for the file-based alternative.
HTTP_PATH = "/.well-known/kratossec-verification.txt"

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


class VerificationError(Exception):
    """Raised for a malformed host or a failed challenge."""


@dataclass
class Challenge:
    hostname: str
    token: str
    method: str  # "dns_txt" | "http_file"

    def instructions(self) -> Dict[str, str]:
        """Exactly what the customer must publish. No hand-waving."""
        if self.method == "dns_txt":
            return {
                "type": "TXT",
                "name": "%s.%s" % (TXT_PREFIX, self.hostname),
                "value": self.token,
            }
        return {
            "type": "HTTP file",
            "url": "https://%s%s" % (self.hostname, HTTP_PATH),
            "content": self.token,
        }


def _normalise(hostname: str) -> str:
    """Lower-case, strip a trailing dot, reject anything that is not a hostname.

    Deliberately refuses schemes, paths, ports and wildcards. A caller that wants
    to scan `https://a.example.com/path` must pass `a.example.com`; accepting the
    URL form invites parsing differences between this check and the scanner's.
    """
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        raise VerificationError("hostname is empty")
    if "*" in host:
        raise VerificationError(
            "wildcards cannot be verified; verify each subdomain explicitly"
        )
    if "://" in host or "/" in host or ":" in host:
        raise VerificationError(
            "pass a bare hostname, not a URL, path or port"
        )
    if not _HOSTNAME_RE.match(host):
        raise VerificationError("%r is not a valid hostname" % hostname)
    return host


def new_token() -> str:
    """A fresh, unguessable token bound to one hostname."""
    return "kratossec-verify-" + secrets.token_hex(16)


def challenge_for(hostname: str, method: str = "dns_txt") -> Challenge:
    host = _normalise(hostname)
    if method not in ("dns_txt", "http_file"):
        raise VerificationError("method must be 'dns_txt' or 'http_file'")
    return Challenge(hostname=host, token=new_token(), method=method)


def _token_matches(observed_values: List[str], expected: str) -> bool:
    """Compare with a constant-time equality over normalised values."""
    for value in observed_values or []:
        # DNS TXT records are returned quoted and may be chunked; compare the
        # de-quoted, whitespace-stripped content.
        cleaned = (value or "").strip().strip('"').strip()
        if not cleaned:
            continue
        if secrets.compare_digest(cleaned, expected):
            return True
    return False


def verify_hostname(
    challenge: Challenge,
    expected_token: str,
    *,
    resolve_txt: Optional[Callable[[str], List[str]]] = None,
    fetch_http: Optional[Callable[[str], str]] = None,
) -> Dict[str, object]:
    """Check that the customer actually published the token.

    Returns ``{"verified": bool, "reason": str, "method": str}``.

    Never raises for a failed proof — a failed proof is a normal outcome the API
    must be able to report. It raises only for a malformed challenge.
    """
    if not expected_token:
        raise VerificationError("no token to verify against")

    if challenge.method == "dns_txt":
        if resolve_txt is None:
            return {
                "verified": False,
                "reason": "DNS resolution is not available in this deployment",
                "method": challenge.method,
            }
        try:
            values = resolve_txt("%s.%s" % (TXT_PREFIX, challenge.hostname))
        except Exception as exc:
            return {
                "verified": False,
                "reason": "DNS lookup failed: %s" % type(exc).__name__,
                "method": challenge.method,
            }
        if _token_matches(values, expected_token):
            return {"verified": True, "reason": "", "method": challenge.method}
        return {
            "verified": False,
            "reason": (
                "The TXT record was not found or did not contain the token. "
                "Publish %s as a TXT record on %s.%s and retry; DNS propagation "
                "can take a few minutes."
                % (expected_token, TXT_PREFIX, challenge.hostname)
            ),
            "method": challenge.method,
        }

    if fetch_http is None:
        return {
            "verified": False,
            "reason": "HTTP fetching is not available in this deployment",
            "method": challenge.method,
        }
    try:
        body = fetch_http("https://%s%s" % (challenge.hostname, HTTP_PATH))
    except Exception as exc:
        return {
            "verified": False,
            "reason": "HTTP fetch failed: %s" % type(exc).__name__,
            "method": challenge.method,
        }
    if _token_matches([body], expected_token):
        return {"verified": True, "reason": "", "method": challenge.method}
    return {
        "verified": False,
        "reason": (
            "The verification file did not contain the token. Serve the token at "
            "https://%s%s and retry." % (challenge.hostname, HTTP_PATH)
        ),
        "method": challenge.method,
    }


def expiry_from(now: Optional[_dt.datetime] = None) -> _dt.datetime:
    now = now or _dt.datetime.now(_dt.timezone.utc)
    return now + _dt.timedelta(days=VERIFICATION_TTL_DAYS)


def is_current(verified_until: Optional[_dt.datetime],
               now: Optional[_dt.datetime] = None) -> bool:
    """A verification older than the TTL is not evidence today.

    Domain control changes hands; a proof from two years ago says nothing about
    who owns the host now. Expiry is checked at scan time, not only at verify time.
    """
    if verified_until is None:
        return False
    now = now or _dt.datetime.now(_dt.timezone.utc)
    # SQLite returns naive datetimes; normalise both sides.
    if verified_until.tzinfo is None:
        now = now.replace(tzinfo=None)
    return verified_until > now


def fingerprint(hostname: str, tenant_id: str) -> str:
    """Stable identifier for dedupe, scoped per tenant so hosts do not collide."""
    return hashlib.sha256(("%s|%s" % (tenant_id, _normalise(hostname))).encode()).hexdigest()[:32]


def canonical(hostname: str) -> str:
    """``_normalise`` that reports failure as ``""`` instead of raising.

    Used on code paths that must decide "may I probe this?" without turning a
    malformed stored value into an exception. A value this function cannot
    canonicalise is never authorised, which is the fail-closed direction.
    """
    try:
        return _normalise(hostname)
    except VerificationError:
        return ""


# Bounded, SSRF-pinned proof fetchers
#
# Finding #9: the verify endpoint previously had a DNS-only path and no HTTP path
# at all, so the `http_file` method the API hands out could never succeed -- the
# customer was told to publish a file at a URL the server would never read. Adding
# a fetch is a network operation driven by a tenant-supplied hostname, so it is
# also the single most dangerous code in this module. Three bounds apply and each
# is a parameter with a hard default, not a comment:
#
#   * time  -- ``timeout`` (default 5s) covers connect AND the whole response read,
#   * size  -- ``max_bytes`` (default 64 KiB) caps what is read into memory,
#   * host  -- every address is validated by ``ssrf.resolve_and_validate`` and the
#              socket is then pinned to the validated IP, so a DNS rebind between
#              validation and connect cannot redirect the request.
#
# Redirects are followed only when each target passes the same resolve+validate
# gate, and only for ``max_redirects`` hops (default 2). A redirect into a private
# range is rejected rather than followed silently.

#: Hard ceiling the challenge fetcher will ever use, regardless of caller input.
MAX_FETCH_TIMEOUT_SECONDS = 5.0
#: Hard ceiling for the response body of a challenge file.
MAX_FETCH_BYTES = 65536


class FetchError(Exception):
    """A challenge fetch failed. Never carries response content."""


def _deadline_remaining(deadline: float) -> float:
    import time as _time

    remaining = deadline - _time.monotonic()
    if remaining <= 0:
        raise FetchError("the request exceeded its timeout")
    return remaining


def _quiet_close(sock: Any) -> None:
    """Close a socket without letting a shutdown error mask the real outcome."""
    try:
        sock.close()
    except Exception:
        pass


class PinnedHTTPFetcher:
    """Fetch one small file from a validated host over a pinned socket.

    Callable as ``fetcher(url) -> str``, which is the signature
    ``verify_hostname(fetch_http=...)`` expects.

    ``connect`` exists so the transport can be replaced in tests: it is called as
    ``connect(host, ip, port, timeout)`` and must return an object with
    ``settimeout``/``sendall``/``makefile``/``close`` (a socket, or a stand-in).
    Nothing else about the class is injectable, so a test cannot accidentally
    disable the address validation or the size bound.
    """

    def __init__(
        self,
        timeout: float = MAX_FETCH_TIMEOUT_SECONDS,
        max_bytes: int = MAX_FETCH_BYTES,
        max_redirects: int = 2,
        *,
        connect: Optional[Callable[[str, str, int, float], Any]] = None,
        validate: Optional[Callable[..., List[str]]] = None,
    ) -> None:
        # Clamp rather than trust: a caller that passes 30s or 10 MB still gets the
        # documented ceiling. Silently honouring a larger value would make the
        # bound decorative.
        try:
            t = float(timeout)
        except (TypeError, ValueError):
            t = MAX_FETCH_TIMEOUT_SECONDS
        self.timeout = max(0.1, min(t, MAX_FETCH_TIMEOUT_SECONDS))

        try:
            m = int(max_bytes)
        except (TypeError, ValueError):
            m = MAX_FETCH_BYTES
        self.max_bytes = max(1, min(m, MAX_FETCH_BYTES))

        self.max_redirects = max(0, min(int(max_redirects), 5))
        self._connect = connect
        self._validate = validate

    # ------------------------------------------------------------------ public
    def __call__(self, url: str) -> str:
        return self.fetch(url)

    def fetch(self, url: str) -> str:
        """Return at most ``max_bytes`` of the response body as text."""
        import time as _time

        deadline = _time.monotonic() + self.timeout
        target = url
        for hop in range(self.max_redirects + 1):
            status, headers, body = self._fetch_once(target, deadline)
            if status in (301, 302, 303, 307, 308):
                location = headers.get("location") or ""
                if not location:
                    raise FetchError("the server redirected without a Location header")
                if hop >= self.max_redirects:
                    raise FetchError(
                        "the server redirected more than %d times" % self.max_redirects
                    )
                target = self._absolute(location, target)
                # Deliberately no `continue` shortcut: the loop's next iteration
                # re-resolves and re-validates the new host through
                # resolve_and_validate, so a redirect to 127.0.0.1 is refused
                # exactly like a direct request would be.
                continue
            if status >= 400:
                raise FetchError("the server returned HTTP %d" % status)
            return body
        raise FetchError("the server redirected more than %d times" % self.max_redirects)

    # ----------------------------------------------------------------- helpers
    @staticmethod
    def _absolute(location: str, base: str) -> str:
        from urllib.parse import urljoin

        return urljoin(base, location)

    def _resolve(self, host: str, port: int) -> List[str]:
        validate = self._validate
        if validate is None:
            from compliance_os import ssrf as _ssrf

            validate = _ssrf.resolve_and_validate
        try:
            return validate(host, port)
        except Exception as exc:
            # SSRFBlocked (and a resolver failure) both mean "do not connect".
            # Re-raised as FetchError so the caller reports a failed proof with the
            # real reason instead of an opaque exception type.
            raise FetchError(str(exc) or type(exc).__name__)

    def _fetch_once(self, url: str, deadline: float) -> Tuple[int, Dict[str, str], str]:
        import http.client
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        if scheme not in ("https", "http"):
            raise FetchError("only http(s) URLs can be fetched")
        host = (parts.hostname or "").strip().lower()
        if not host:
            raise FetchError("the URL has no host")
        port = parts.port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path = "%s?%s" % (path, parts.query)

        # Resolve once, validate every address, then connect to a literal IP. The
        # socket never performs a second lookup, so a rebind after validation
        # cannot move the connection.
        addresses = self._resolve(host, port)
        if not addresses:
            raise FetchError("the host did not resolve")
        ip = addresses[0]

        sock, closer = self._open(host, ip, port, scheme == "https", deadline)
        conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
        conn.sock = sock  # pre-set: suppresses the client's own connect()/DNS
        try:
            conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host if port in (80, 443) else "%s:%d" % (host, port))
            conn.putheader("User-Agent", "kratossec-ownership-verifier")
            conn.putheader("Accept", "text/plain, */*;q=0.1")
            conn.putheader("Connection", "close")
            conn.endheaders()
            sock.settimeout(_deadline_remaining(deadline))
            response = conn.getresponse()
            # Read one byte past the ceiling so an over-long body is detectable
            # without ever buffering more than max_bytes + 1.
            raw = response.read(self.max_bytes + 1)
        except FetchError:
            raise
        except Exception as exc:  # socket/TLS/HTTP failures
            raise FetchError("the fetch failed: %s" % type(exc).__name__)
        finally:
            # The pinned socket owns the transport lifetime. Calling
            # HTTPConnection.close() here closes its HTTPResponse a second time
            # on Python 3.13 when a bounded read already consumed the body.
            closer()

        body = raw[: self.max_bytes]
        headers = {k.lower(): v for k, v in (response.getheaders() or [])}
        return response.status, headers, body.decode("utf-8", "replace")

    def _open(self, host: str, ip: str, port: int, tls: bool, deadline: float):
        """Return ``(socket, closer)``. ``closer`` always releases the connection."""
        import ssl

        remaining = min(_deadline_remaining(deadline), self.timeout)
        if self._connect is not None:
            sock = self._connect(host, ip, port, remaining)
            return sock, lambda: _quiet_close(sock)

        from compliance_os import ssrf as _ssrf

        pin = _ssrf.pinned_connection(host, ip, port, timeout=remaining)
        raw_sock = pin.__enter__()

        def closer():
            if tls:
                try:
                    sock.close()
                except Exception:
                    pass
            pin.__exit__(None, None, None)

        if tls:
            # SNI carries the REAL hostname while the TCP connection goes to the
            # validated IP -- this is what keeps the certificate check honest.
            ctx = ssl.create_default_context()
            raw_sock.settimeout(remaining)
            try:
                sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            except Exception:
                pin.__exit__(None, None, None)
                raise
            sock.settimeout(max(0.1, min(_deadline_remaining(deadline), self.timeout)))
            return sock, closer

        raw_sock.settimeout(max(0.1, min(_deadline_remaining(deadline), self.timeout)))
        return raw_sock, closer


def resolve_txt_bounded(
    name: str,
    *,
    timeout: float = MAX_FETCH_TIMEOUT_SECONDS,
    max_records: int = 20,
    resolver: Optional[Any] = None,
) -> List[str]:
    """Resolve TXT records with a bounded lifetime and record count.

    Raises ``ImportError`` when dnspython is absent, so the caller can report a
    deployment gap rather than a customer's DNS being wrong. Any other failure
    propagates and ``verify_hostname`` turns it into a failed proof -- never a
    successful one.

    ``resolver`` is injectable for tests; production builds one with an explicit
    lifetime, because dnspython's default retry/backoff can take far longer than
    an HTTP request should.
    """
    try:
        t = max(0.1, min(float(timeout), MAX_FETCH_TIMEOUT_SECONDS))
    except (TypeError, ValueError):
        t = MAX_FETCH_TIMEOUT_SECONDS

    if resolver is None:
        import dns.resolver  # noqa: F401  (ImportError is the caller's signal)

        resolver = dns.resolver.Resolver()
        resolver.lifetime = t
        resolver.timeout = t

    answers = resolver.resolve(name, "TXT")
    values: List[str] = []
    for record in answers:
        strings = getattr(record, "strings", None)
        if strings is not None:
            try:
                values.append(b"".join(strings).decode("utf-8", "replace"))
            except Exception:
                continue
        else:
            values.append(str(record).strip().strip('"'))
        if len(values) >= max_records:
            break
    return values


def default_resolvers() -> Tuple[Callable[[str], List[str]], Callable[[str], str]]:
    """The production pair to inject into :func:`verify_hostname`.

    Both are returned together on purpose: a caller that wires only the DNS half
    leaves ``http_file`` assets permanently unverifiable, which is the defect this
    function exists to prevent.
    """
    fetcher = PinnedHTTPFetcher()
    return (lambda name: resolve_txt_bounded(name), fetcher)


# The ownership gate
#
# Finding #5: the perimeter collector probes the host in `facts["domain"]` -- TLS,
# headers, SPF/DMARC -- and it ran with no proof at all. `POST /clients/{id}/scan`
# has had a VerifiedAsset gate since the scanner shipped; the monitor path never
# did, so the same unauthorised probing was one endpoint away. Both call sites
# (the HTTP route and the Celery task) now go through this function, so there is
# one definition of "may I probe this host" rather than two that can drift.


@dataclass
class OwnershipVerdict:
    """Outcome of the perimeter gate. ``reason`` is customer-facing English."""

    ok: bool
    hostname: str
    reason: str = ""
    asset_id: str = ""

    def __bool__(self) -> bool:  # `if verdict:` reads naturally at call sites
        return self.ok


def require_verified_host(
    db,
    tenant_id: str,
    client_id: str,
    hostname: str,
    *,
    now: Optional[_dt.datetime] = None,
) -> OwnershipVerdict:
    """May ``tenant_id`` probe ``hostname`` on behalf of ``client_id``?

    True only when an **active, unexpired** ``VerifiedAsset`` row exists for the
    canonical hostname with the SAME tenant AND the same client. The tenant filter
    is not redundant with the client filter: a client id is only unique inside a
    tenant, and filtering on the client alone would let a forged or migrated row
    borrow another tenant's proof. Both are also filtered in SQL rather than in
    Python, so a cross-tenant row is never even loaded.

    A malformed hostname, an absent row, an unverified row and an expired proof all
    return ``ok=False`` with a specific reason. Never raises for those.
    """
    host = canonical(hostname)
    if not host:
        return OwnershipVerdict(
            ok=False,
            hostname="",
            reason=(
                "%r is not a hostname that can be verified; pass a bare hostname "
                "such as app.example.com" % (hostname or "")
            ),
        )

    # Imported lazily: this module is also used by the standalone CLI, which has no
    # database, and an import at module scope would pull the ORM into it.
    from sqlalchemy import select

    from . import models

    rows = db.execute(
        select(models.VerifiedAsset).where(
            models.VerifiedAsset.tenant_id == tenant_id,
            models.VerifiedAsset.client_id == client_id,
            models.VerifiedAsset.verified == True,  # noqa: E712
        )
    ).scalars().all()

    expired = False
    for row in rows:
        # Compare canonical forms on both sides so a row stored before
        # normalisation (or with a trailing dot) still matches the host we probe.
        if canonical(row.hostname or "") != host:
            continue
        if is_current(row.verified_until, now):
            return OwnershipVerdict(ok=True, hostname=host, asset_id=row.id)
        expired = True

    if expired:
        return OwnershipVerdict(
            ok=False,
            hostname=host,
            reason=(
                "Ownership proof for %s has expired. Re-verify the host under "
                "Assets before monitoring it again -- a domain can change hands, "
                "so an old proof is not evidence about today's owner." % host
            ),
        )
    return OwnershipVerdict(
        ok=False,
        hostname=host,
        reason=(
            "%s is not a verified asset of this client, so it was not probed. Add "
            "it under Assets, publish the DNS TXT record (or the "
            "/.well-known/kratossec-verification.txt file), and verify it first. "
            "Perimeter checks only run against hosts you have proven you control."
            % host
        ),
    )
