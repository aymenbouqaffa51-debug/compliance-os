"""Webhook delivery must not be an SSRF primitive.

THE VULNERABILITY THIS PREVENTS
An operator (or anyone who could reach the alert-channel endpoint) stored a URL, and the
drift worker POSTed to it with `urllib.request.urlopen`. Three distinct holes:

  1. **No address validation.** `https://169.254.169.254/latest/meta-data/` passed a
     prefix check and reached cloud metadata.
  2. **DNS rebinding.** Even a name that resolved publicly when saved could resolve to an
     internal address when the alert fired, because urlopen resolved it again.
  3. **Redirect following.** An allowed https host could answer `302 http://backend:8000/`
     and urlopen would follow it into the compose network.

These tests exercise the sender directly, because that is where the request is made.
They use a monkeypatched resolver rather than the network so each case is deterministic
and runs offline.
"""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from compliance_os import webhook_delivery  # noqa: E402

# ─────────────────────────────────────────────────── URL shape rejections

@pytest.mark.parametrize("url", [
    "http://example.com/hook",              # cleartext
    "ftp://example.com/hook",
    "file:///etc/passwd",
    "gopher://example.com/",
    "",
    "   ",
    "https://",                              # no host
])
def test_rejects_non_https_or_malformed(url):
    with pytest.raises(webhook_delivery.WebhookRejected):
        webhook_delivery.validate_webhook_url(url)


@pytest.mark.parametrize("url", [
    "https://user:pass@example.com/hook",    # creds would be logged/sent
    "https://example.com:6379/",             # Redis
    "https://example.com:5432/",             # Postgres
    "https://example.com:8000/",             # the API itself
    "https://example.com:22/",
])
def test_rejects_credentials_and_internal_ports(url):
    with pytest.raises(webhook_delivery.WebhookRejected):
        webhook_delivery.validate_webhook_url(url)


# ──────────────────────────────────────── loopback / metadata / link-local

@pytest.mark.parametrize("host", [
    "127.0.0.1",
    "127.0.0.254",
    "localhost",
    "169.254.169.254",     # AWS/GCP/Azure metadata
    "::1",
    "10.0.0.5",
    "192.168.1.10",
    "172.16.5.4",
    "0.0.0.0",
])
def test_rejects_loopback_metadata_and_private_ranges(host):
    """These are the addresses an attacker would aim for."""
    with pytest.raises(webhook_delivery.WebhookRejected):
        webhook_delivery.validate_webhook_url("https://%s/hook" % host)


def test_rejects_when_any_resolved_address_is_private(monkeypatch):
    """
    A host resolving to one public and one private address must be rejected outright.
    Accepting the public subset lets an attacker place 169.254.169.254 second in the
    answer list and rely on the client trying it.
    """
    def fake_getaddrinfo(host, port, *a, **kw):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(webhook_delivery.WebhookRejected) as exc:
        webhook_delivery.validate_webhook_url("https://mixed.example.com/hook")
    assert "non-public" in str(exc.value)


def test_accepts_a_public_host(monkeypatch):
    def fake_getaddrinfo(host, port, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert webhook_delivery.validate_webhook_url("https://hooks.example.com/drift")


# ────────────────────────────────── re-validation at send time (rebinding)

def test_send_time_revalidation_blocks_a_host_that_resolves_privately_later(monkeypatch):
    """
    The rebinding case. At save time the name resolved publicly; by the time the alert
    fires it resolves to loopback. A save-time-only check would let this through, which
    is exactly why delivery validates again.
    """
    def fake_getaddrinfo(host, port, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    result = webhook_delivery.deliver("https://rebind.example.com/hook", {"a": 1}, timeout=1)
    assert result["ok"] is False
    assert "blocked at send" in (result["error"] or "")
    # And nothing was connected to.
    assert result["status"] is None


def test_deliver_refuses_metadata_ip_without_connecting(monkeypatch):
    """169.254.169.254 must be refused before any socket is opened."""
    opened = {"count": 0}

    def boom(*a, **kw):
        opened["count"] += 1
        raise AssertionError("a socket was opened for a metadata address")

    monkeypatch.setattr(socket, "socket", boom)
    result = webhook_delivery.deliver(
        "https://169.254.169.254/latest/meta-data/", {"a": 1}, timeout=1
    )
    assert result["ok"] is False
    assert opened["count"] == 0


# ───────────────────────────────────────────────────────── redirect refusal

def test_redirect_is_a_failure_not_a_hop(monkeypatch):
    """
    An allowed https host answering 302 must not be followed. This is the second half of
    the original hole: urlopen would chase it to http://backend:8000/.
    """
    def fake_getaddrinfo(host, port, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    def fake_post(host, ip, port, path, body, timeout):
        return 302, b""

    monkeypatch.setattr(webhook_delivery, "_pinned_post", fake_post)

    result = webhook_delivery.deliver("https://hooks.example.com/hook", {"a": 1}, timeout=1)
    assert result["ok"] is False
    assert "redirect" in (result["error"] or "")


def test_successful_delivery_reports_ok(monkeypatch):
    def fake_getaddrinfo(host, port, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(webhook_delivery, "_pinned_post",
                        lambda *a, **kw: (204, b""))

    result = webhook_delivery.deliver("https://hooks.example.com/hook", {"a": 1}, timeout=1)
    assert result["ok"] is True
    assert result["status"] == 204


def test_worker_no_longer_uses_urlopen_for_webhooks():
    """
    Source guard. The vulnerability was `urlopen` resolving DNS a second time and
    following redirects, so its return to the webhook path would restore the hole even
    if the new delivery module stayed correct.
    """
    worker = (_ROOT / "backend" / "app" / "worker.py").read_text(encoding="utf-8")

    # Scope to the drift-alert function itself. A fixed character window would silently
    # truncate and make this guard pass or fail for the wrong reason.
    start_fn = worker.find("def notify_drift")
    assert start_fn > 0, "notify_drift not found"
    boundary = worker.find(chr(10) + "def ", start_fn + 10)
    fn = worker[start_fn:boundary if boundary > 0 else len(worker)]

    assert "webhook_delivery.deliver" in fn, (
        "the webhook path no longer calls the hardened sender"
    )
    assert "urllib.request.urlopen" not in fn, (
        "notify_drift still posts with urlopen, which re-resolves DNS and follows "
        "redirects; the SSRF hole is open again"
    )
