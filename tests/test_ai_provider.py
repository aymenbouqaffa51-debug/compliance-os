"""Tests for the optional AI polish layer.

The deterministic agent is what makes this product trustworthy: it cites rows it
read, so it cannot invent an article number. A generative layer sits on top to
reword answers for a given audience, and the whole risk of that layer is that it
introduces a reference or a number that was never in the grounded input.

So the guardrail is the part that must never regress, and it is what these tests
cover. They do not require a provider to be configured, which means they run in
CI with no API key and no network.
"""

from __future__ import annotations

import pytest

from compliance_os import ai_provider


# --------------------------------------------------------------- availability
class TestAvailability:
    def test_not_available_without_configuration(self, monkeypatch):
        for var in ("AI_PROVIDER", "AI_API_KEY", "AI_MODEL", "AI_BASE_URL"):
            monkeypatch.delenv(var, raising=False)
        assert ai_provider.available() is False

    def test_hosted_provider_requires_a_key(self, monkeypatch):
        monkeypatch.setenv("AI_PROVIDER", "groq")
        monkeypatch.delenv("AI_API_KEY", raising=False)
        assert ai_provider.available() is False

    def test_hosted_provider_with_a_key_is_available(self, monkeypatch):
        monkeypatch.setenv("AI_PROVIDER", "groq")
        monkeypatch.setenv("AI_API_KEY", "test-key")
        assert ai_provider.available() is True

    def test_ollama_needs_no_key(self, monkeypatch):
        monkeypatch.setenv("AI_PROVIDER", "ollama")
        monkeypatch.setenv("AI_BASE_URL", "http://127.0.0.1:11434")
        monkeypatch.delenv("AI_API_KEY", raising=False)
        assert ai_provider.available() is True

    def test_polish_raises_a_clear_error_when_unconfigured(self, monkeypatch):
        for var in ("AI_PROVIDER", "AI_API_KEY"):
            monkeypatch.delenv(var, raising=False)
        with pytest.raises(RuntimeError) as exc:
            ai_provider.polish("A.8.8 is not met.", [{"kind": "control", "ref": "A.8.8"}])
        # The message must tell the operator this is not a failure state.
        assert "deterministic" in str(exc.value).lower()


# ------------------------------------------------------------------ guardrail
class TestCitationGuardrail:
    """A rewrite may paraphrase. It may not invent a reference."""

    CITE = [{"kind": "control", "ref": "A.8.8", "note": "vulnerability management"}]

    def test_accepts_pure_paraphrase(self):
        original = "A.8.8 is not met; 3 gaps remain."
        rewritten = (
            "Vulnerability management (A.8.8) is not yet implemented, "
            "leaving three open gaps."
        )
        assert ai_provider.enforce_citations(original, rewritten, self.CITE) is True

    def test_rejects_invented_control_reference(self):
        original = "A.8.8 is not met."
        rewritten = "A.8.8 is not met, and A.5.12 also needs attention."
        assert ai_provider.enforce_citations(original, rewritten, self.CITE) is False

    def test_rejects_invented_gdpr_article(self):
        original = "The transfer has no documented legal basis."
        rewritten = "The transfer breaches GDPR-Art44 and needs remediation."
        assert ai_provider.enforce_citations(original, rewritten, []) is False

    def test_rejects_invented_moroccan_reference(self):
        original = "Prior CNDP authorisation is required."
        rewritten = "Prior CNDP authorisation is required under MA09-08-02."
        # MA09-08-02 is real but was NOT in the input, so the model added a claim
        # the grounding did not support. Rejected.
        assert ai_provider.enforce_citations(original, rewritten, []) is False

    def test_accepts_reference_present_in_citations_only(self):
        """A citation the grounded text omitted may still be referenced."""
        original = "Vulnerability management is not met."
        rewritten = "A.8.8 (vulnerability management) is not met."
        assert ai_provider.enforce_citations(original, rewritten, self.CITE) is True

    def test_accepts_text_with_no_references_at_all(self):
        original = "Three controls remain unimplemented."
        rewritten = "You still have three controls to implement."
        assert ai_provider.enforce_citations(original, rewritten, []) is True

    def test_accepts_soc2_style_ids(self):
        original = "CC6.1 failed."
        rewritten = "Access control (CC6.1) failed the test."
        assert ai_provider.enforce_citations(
            original, rewritten, [{"kind": "control", "ref": "CC6.1", "note": ""}]
        ) is True

    def test_rejects_invented_soc2_id(self):
        original = "CC6.1 failed."
        rewritten = "CC6.1 and CC7.4 both failed."
        assert ai_provider.enforce_citations(
            original, rewritten, [{"kind": "control", "ref": "CC6.1", "note": ""}]
        ) is False

    def test_rejects_invented_dora_reference(self):
        original = "Incident notification is missing."
        rewritten = "DORA-6 notification is missing."
        assert ai_provider.enforce_citations(original, rewritten, []) is False

    def test_guardrail_is_conservative_on_unknown_shapes(self):
        """Numbers and prose pass through; only control-shaped tokens are checked."""
        original = "Readiness is 42%."
        rewritten = "Your readiness stands at 42 percent."
        assert ai_provider.enforce_citations(original, rewritten, []) is True


# -------------------------------------------------------------- prompt safety
class TestSystemPrompt:
    def test_prompt_forbids_certification_claims(self):
        lowered = ai_provider.SYSTEM_PROMPT.lower()
        assert "certified" in lowered
        assert "never claim" in lowered

    def test_prompt_forbids_inventing_references(self):
        lowered = ai_provider.SYSTEM_PROMPT.lower()
        assert "never invent" in lowered

    def test_prompt_requires_preserving_citations(self):
        lowered = ai_provider.SYSTEM_PROMPT.lower()
        assert "citation" in lowered
