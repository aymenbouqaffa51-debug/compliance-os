"""Outbound webhook delivery with SSRF protections applied at send time.

WHY THIS MODULE EXISTS
Drift alerts are POSTed to a URL an operator typed. That URL was checked once, on save,
for nothing more than an `https://` prefix, and then sent with
`urllib.request.urlopen`, which:

  * resolves DNS again at send time (so a name that resolved publicly at save time can
    resolve to 169.254.169.254 later -- DNS rebinding),
  * follows redirects (so an allowed https host can 302 the request to
    `http://backend:8000/internal`), and
  * has no pin, so even a validated address is not the address it connects to.

The result was a server-side request forgery primitive available to anyone who could
save an alert channel: internal metadata, the compose network, and any service that
trusts its peer address.

THIS MODULE'S RULES
  1. Validate the URL at SAVE time as well (see `validate_webhook_url`), so an operator
     gets an immediate error instead of silently storing something undeliverable.
  2. Re-validate at SEND time. The check at save time cannot protect a request that
     happens days later.
  3. Connect to the pinned IP from validation. A second resolution is the rebinding hole.
  4. Never follow a redirect. A 3xx is a delivery failure, not a hop.
  5. Refuse non-https outright -- a drift alert carries control names and tenant identity.

The connection is made with `http.client.HTTPSConnection` against a literal IP while
presenting SNI for the real hostname, which is the same technique `pinned_connection`
uses for the scanner.
"""

from __future__ import annotations

import http.client
import hashlib
import hmac
import time
import json
import ssl
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

from compliance_os import ssrf


class WebhookRejected(Exception):
    """The target is not an acceptable destination. Raised at save AND send time."""


# Ports that may legitimately receive a webhook. Anything else is almost always an
# attempt to reach an internal service (Redis 6379, Postgres 5432, the API itself).
ALLOWED_PORTS = (443,)


def _parse(url: str) -> Tuple[str, str, int, str]:
    """Split and sanity-check a webhook URL.

    Returns (scheme, host, port, path). Raises WebhookRejected for anything that cannot
    be a legitimate external webhook endpoint.
    """
    if not isinstance(url, str) or not url.strip():
        raise WebhookRejected("webhook URL is empty")

    parts = urlsplit(url.strip())

    scheme = (parts.scheme or "").lower()
    if scheme != "https":
        # Not a style preference: the payload contains control identifiers and tenant
        # identity, and cleartext delivery would leak exactly what the alert reports on.
        raise WebhookRejected("webhook URL must use https://")

    host = parts.hostname or ""
    if not host:
        raise WebhookRejected("webhook URL has no host")

    # Credentials in the URL would be sent to the target and logged in transit.
    if parts.username or parts.password:
        raise WebhookRejected("webhook URL must not contain credentials")

    port = parts.port or 443
    if port not in ALLOWED_PORTS:
        raise WebhookRejected(
            "webhook URL port %d is not allowed; only %s are accepted"
            % (port, ", ".join(str(p) for p in ALLOWED_PORTS))
        )

    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    return scheme, host, port, path


def _check_literal_ip(host: str) -> None:
    """Reject a host that IS a literal private/loopback/metadata address.

    A literal address needs no DNS, so this check is safe to run at save time in an
    environment with no network. A hostname is a different matter -- see below.
    """
    import ipaddress

    candidate = host.strip("[]")
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return  # not a literal address; nothing to check here
    ok, reason = ssrf.is_public_ip(str(ip))
    if not ok:
        raise WebhookRejected("webhook target is a non-public address: %s" % reason)


def validate_webhook_url(url: str, *, resolve: bool = True) -> str:
    """Validate a webhook target. Returns the URL unchanged.

    TWO MODES, ON PURPOSE
    ``resolve=True`` (default) validates structure AND resolves DNS. Used at SEND time,
    where the answer is authoritative because it is the answer the connection will use.

    ``resolve=False`` validates structure and any literal IP, but does not touch DNS.
    The save-time route uses this. Resolving at save time has **no** security value --
    the address that matters is the one the request dials, days later -- and it has real
    cost: a transient resolver blip would refuse a legitimate target, and an offline or
    air-gapped deployment could never save a webhook at all. Structure plus literal-IP
    checking still catches `https://169.254.169.254/` instantly, which is the mistake an
    operator actually makes.
    """
    _scheme, host, port, _path = _parse(url)
    _check_literal_ip(host)
    if resolve:
        try:
            ssrf.resolve_and_validate(host, port)
        except ssrf.SSRFBlocked as exc:
            raise WebhookRejected(str(exc))
    return url.strip()


def _pinned_post(host: str, ip: str, port: int, path: str, body: bytes,
                 timeout: float, headers: Optional[Dict[str, str]] = None) -> Tuple[int, bytes]:
    """POST to a literal IP while presenting SNI for `host`.

    `http.client` will not follow redirects -- a 3xx is returned as-is, which is what we
    want. Redirect following is the second half of the SSRF hole this closes.
    """
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)

    # Route the TCP connect to the validated IP rather than letting the library resolve
    # the name again. This is the rebinding defence: the address checked is the address
    # used.
    conn._create_connection = _connect_to(ip, port, timeout)  # type: ignore[attr-defined]

    try:
        request_headers = {"Content-Type": "application/json",
                           "User-Agent": "KratoSsec-Webhook/1.0"}
        request_headers.update(headers or {})
        conn.request("POST", path, body=body, headers=request_headers)
        resp = conn.getresponse()
        return resp.status, resp.read(2048)
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001 - closing must never mask the delivery result
            pass


def _connect_to(ip: str, port: int, timeout: float):
    """Build a factory that dials the pinned IP."""
    import socket

    def factory(address, _timeout=None, source_address=None):  # noqa: ANN001
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if source_address:
            sock.bind(source_address)
        sock.connect((ip, port))
        return sock

    return factory


def deliver(url: str, payload: Dict[str, Any], *, timeout: float = 15.0,
            signing_secret: str = "", tenant_id: str = "") -> Dict[str, Any]:
    """Deliver one webhook. Returns a result dict; never raises for a delivery failure.

    A failed webhook is an operational fact to record, not an exception that aborts the
    drift sweep and hides the other channels.
    """
    result: Dict[str, Any] = {"url_host": "", "ok": False, "status": None, "error": None}

    try:
        _scheme, host, port, path = _parse(url)
        result["url_host"] = host
    except WebhookRejected as exc:
        result["error"] = "rejected: %s" % exc
        return result

    # Re-validate NOW. The save-time check cannot protect a request issued days later.
    try:
        ips = ssrf.resolve_and_validate(host, port)
    except ssrf.SSRFBlocked as exc:
        result["error"] = "blocked at send: %s" % exc
        return result

    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    headers: Dict[str, str] = {}
    if signing_secret:
        # Tenant-derived key prevents one tenant's captured signature from being
        # replayed as another tenant. Receivers verify HMAC-SHA256 over timestamp.body.
        tenant_key = hmac.new(signing_secret.encode("utf-8"), tenant_id.encode("utf-8"),
                              hashlib.sha256).digest()
        timestamp = str(int(time.time()))
        signed = timestamp.encode("ascii") + b"." + body
        signature = hmac.new(tenant_key, signed, hashlib.sha256).hexdigest()
        headers = {"X-Kratos-Timestamp": timestamp,
                   "X-Kratos-Signature": "sha256=" + signature}
    last_error: Optional[str] = None

    # Try each validated address. `resolve_and_validate` already proved every one is
    # public; trying them in order is availability, not a security relaxation.
    for ip in ips:
        try:
            if headers:
                status, _resp = _pinned_post(host, ip, port, path, body, timeout, headers=headers)
            else:
                status, _resp = _pinned_post(host, ip, port, path, body, timeout)
        except Exception as exc:  # noqa: BLE001 - record and try the next address
            last_error = "%s: %s" % (type(exc).__name__, exc)
            continue

        result["status"] = status
        if 200 <= status < 300:
            result["ok"] = True
            result["error"] = None
            return result

        # A redirect is a refusal, not a hop. Following it is how an allowed host turns
        # into an internal request.
        if 300 <= status < 400:
            result["error"] = ("target answered %d redirect; redirects are not followed "
                               "for webhooks" % status)
            return result

        result["error"] = "target answered %d" % status
        return result

    result["error"] = last_error or "no address could be reached"
    return result
