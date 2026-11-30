"""The redaction chokepoint in the provider layer.

The unit tests in test_redaction.py prove the redactor works. These prove it is REACHED:
a control that exists but is not on the outbound path is decorative, and that is exactly
what docs/AI_DATA_BOUNDARY.md used to admit. Each test captures the real payload handed
to the transport function and asserts on the bytes that would have left the process.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compliance_os import ai_provider  # noqa: E402


@pytest.fixture
def provider(monkeypatch):
    """Configure a fake provider and capture the outbound payload."""
    monkeypatch.setenv("AI_PROVIDER", "openai")
    monkeypatch.setenv("AI_API_KEY", "sk-test-not-real")
    monkeypatch.setenv("AI_MODEL", "gpt-4o-mini")
    monkeypatch.delenv("AI_REDACT_IPS", raising=False)

    captured = {}

    def fake_post(url, payload, headers, timeout=45):
        captured["payload"] = payload
        captured["url"] = url
        return {"choices": [{"message": {"content": "polished [Control: A.8.9]"}}]}

    monkeypatch.setattr(ai_provider, "_post_json", fake_post)
    return captured


class TestNothingSecretLeaves:
    def test_email_is_not_sent(self, provider):
        ai_provider.polish("Contact aymen.bouqaffa@acme.ma about the finding.", [])
        blob = json.dumps(provider["payload"])
        assert "aymen.bouqaffa@acme.ma" not in blob
        assert "[REDACTED_EMAIL" in blob

    def test_labelled_password_is_not_sent(self, provider):
        ai_provider.polish("The config had db_password=SuperSecret123! in it.", [])
        blob = json.dumps(provider["payload"])
        assert "SuperSecret123" not in blob

    def test_cloud_key_is_not_sent(self, provider):
        ai_provider.polish("Key AKIAIOSFODNN7EXAMPLE was committed.", [])
        assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(provider["payload"])

    def test_authorization_header_is_not_sent(self, provider):
        ai_provider.polish("Request had Authorization: Bearer abcdef123456789012345.", [])
        assert "abcdef123456789012345" not in json.dumps(provider["payload"])

    def test_facts_are_redacted_too(self, provider):
        """The chokepoint covers supporting_facts, not only the answer text."""
        ai_provider.polish("ok", [], facts={"owner": "ops@acme.ma"})
        assert "ops@acme.ma" not in json.dumps(provider["payload"])

    def test_citations_are_redacted_too(self, provider):
        """A citation title can carry a hostname or email from evidence."""
        ai_provider.polish("ok", [
            {"kind": "evidence", "ref": "ev-1", "title": "owned by a@b.ma"}
        ])
        assert "a@b.ma" not in json.dumps(provider["payload"])


class TestUsefulnessPreserved:
    def test_control_ids_survive(self, provider):
        """Redaction must not destroy the thing the assistant is for."""
        ai_provider.polish("A.8.9 and CC6.1 both apply [Control: A.8.9].", [])
        blob = json.dumps(provider["payload"])
        assert "A.8.9" in blob
        assert "CC6.1" in blob

    def test_ordinary_prose_survives_unchanged(self, provider):
        text = "The ISO 27001 control A.8.9 requires configuration baselines."
        ai_provider.polish(text, [])
        assert text in json.dumps(provider["payload"])

    def test_ip_is_kept_by_default(self, provider):
        """An IP is load-bearing context for asset questions."""
        ai_provider.polish("Asset 203.0.113.42 is affected.", [])
        assert "203.0.113.42" in json.dumps(provider["payload"])

    def test_ip_redacted_when_switched_on(self, provider, monkeypatch):
        monkeypatch.setenv("AI_REDACT_IPS", "1")
        ai_provider.polish("Asset 203.0.113.42 is affected.", [])
        blob = json.dumps(provider["payload"])
        assert "203.0.113.42" not in blob
        assert "[REDACTED_IP" in blob


class TestUnconfigured:
    def test_no_provider_raises_and_sends_nothing(self, monkeypatch):
        monkeypatch.delenv("AI_PROVIDER", raising=False)
        monkeypatch.delenv("AI_API_KEY", raising=False)
        called = {"n": 0}
        monkeypatch.setattr(ai_provider, "_post_json",
                            lambda *a, **k: called.__setitem__("n", called["n"] + 1))
        with pytest.raises(RuntimeError):
            ai_provider.polish("text with a@b.ma", [])
        assert called["n"] == 0, "transport was called with no provider configured"
