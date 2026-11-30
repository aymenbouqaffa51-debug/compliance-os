from __future__ import annotations

import struct

import pytest

from backend.app import storage


class _FakeScanner:
    def __init__(self, response: bytes = b"stream: OK\0"):
        self.response = response
        self.sent: list[bytes] = []
        self.timeout = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def settimeout(self, value):
        self.timeout = value

    def sendall(self, value):
        self.sent.append(value)

    def recv(self, size):
        if self.response:
            value, self.response = self.response[:size], self.response[size:]
            return value
        return b""


def _required_scanner(monkeypatch, fake: _FakeScanner):
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_AV_SCAN_MODE", "required")
    monkeypatch.setenv("COMPLIANCE_AV_SCANNER_HOST", "clamd.internal")
    monkeypatch.setenv("COMPLIANCE_AV_SCANNER_PORT", "3310")
    monkeypatch.setattr(storage.socket, "create_connection", lambda address, timeout: fake)


def test_required_scanner_uses_clamav_instream_frames(monkeypatch):
    fake = _FakeScanner()
    _required_scanner(monkeypatch, fake)
    payload = b"safe-document-content"

    storage.scan_upload_bytes(payload)

    assert fake.sent[0] == b"zINSTREAM\0"
    assert struct.unpack("!I", fake.sent[1])[0] == len(payload)
    assert fake.sent[2] == payload
    assert fake.sent[3] == struct.pack("!I", 0)


def test_malware_verdict_rejects_upload(monkeypatch):
    fake = _FakeScanner(b"stream: Eicar-Test-Signature FOUND\0")
    _required_scanner(monkeypatch, fake)
    with pytest.raises(storage.StorageError, match="rejected by antivirus"):
        storage.scan_upload_bytes(b"malicious-payload")


def test_required_scanner_unavailability_fails_closed(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_AV_SCAN_MODE", "required")
    monkeypatch.setenv("COMPLIANCE_AV_SCANNER_HOST", "clamd.internal")

    def unavailable(*args, **kwargs):
        raise OSError("connection refused")

    monkeypatch.setattr(storage.socket, "create_connection", unavailable)
    with pytest.raises(storage.StorageError, match="upload was not stored"):
        storage.scan_upload_bytes(b"test")


@pytest.mark.parametrize("mode", ["off", "optional"])
def test_production_requires_mandatory_antivirus_scanning(monkeypatch, mode):
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_AV_SCAN_MODE", mode)
    with pytest.raises(storage.StorageError, match="require COMPLIANCE_AV_SCAN_MODE=required"):
        storage.scan_upload_bytes(b"test")
