"""The documented AI provider must actually be the one that runs.

Audit hypothesis 9 was CONFIRMED: `docs/AI-PROVIDER.md` documented a multi-provider
adapter (Groq / Gemini / Cerebras / OpenRouter / Ollama) in
`compliance_os/ai_provider.py`, but nothing imported it. The live polish path read
`OPENAI_API_KEY` and posted to `api.openai.com` directly.

The practical consequence was not cosmetic. An operator who set
`AI_PROVIDER=ollama` to keep customer data on their own infrastructure got no
polish at all -- the documented data-residency control did not exist. These tests
pin the wiring so the documentation cannot drift from behaviour again.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compliance_os import agent, ai_provider  # noqa: E402


class _Answer:
    """Minimal stand-in for AgentAnswer, which is what polish_with_llm mutates."""

    def __init__(self, text="Control A.5.1 is implemented. Gap in A.5.7."):
        self.text = text
        self.intent = "gaps"
        self.grounded = True
        self.used_llm = False
        self.citations = []


class _Citation:
    def __init__(self, ref, note=""):
        self.ref = ref
        self.note = note


class TestNoProviderConfigured:
    def test_returns_the_grounded_answer_unchanged(self, monkeypatch):
        """The product must work with no AI at all -- that is a supported mode."""
        monkeypatch.delenv("AI_PROVIDER", raising=False)
        monkeypatch.delenv("AI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)

        answer = _Answer()
        before = answer.text
        out = agent.polish_with_llm(answer, "what are my gaps", None)

        assert out.text == before
        assert out.used_llm is False


class TestConfiguredProviderIsConsulted:
    def test_polish_uses_ai_provider_not_openai_directly(self, monkeypatch):
        """THE regression test for H9.

        If someone reintroduces a direct OpenAI call, `ai_provider.polish` stops
        being called and this fails.
        """
        calls = {}

        def _fake_available():
            return True

        def _fake_polish(text, citations, **kwargs):
            calls["hit"] = True
            calls["text"] = text
            return "Rewritten: " + text

        monkeypatch.setattr(ai_provider, "available", _fake_available)
        monkeypatch.setattr(ai_provider, "polish", _fake_polish)

        answer = _Answer()
        out = agent.polish_with_llm(answer, "what are my gaps", None)

        assert calls.get("hit") is True, (
            "ai_provider.polish was not called -- the route is bypassing the "
            "documented provider abstraction again"
        )
        assert out.used_llm is True

    def test_a_self_hosted_provider_choice_is_honoured(self, monkeypatch):
        """AI_PROVIDER=ollama must reach the provider module, not be ignored.

        This is the data-residency case: if the choice is ignored, a customer who
        asked for on-premise inference is silently sent to a cloud endpoint.
        """
        seen = {}

        monkeypatch.setenv("AI_PROVIDER", "ollama")
        monkeypatch.setenv("AI_API_KEY", "not-a-real-key")
        monkeypatch.setattr(ai_provider, "available", lambda: True)

        def _fake_polish(text, citations, **kwargs):
            seen["provider"] = ai_provider._config().get("provider")
            return "ok, rewritten text that is long enough"

        monkeypatch.setattr(ai_provider, "polish", _fake_polish)
        agent.polish_with_llm(_Answer(), "q", None)

        assert seen.get("provider") == "ollama", (
            "the configured provider was not passed through to the adapter"
        )


class TestCitationGuardrail:
    def test_a_rewrite_that_invents_a_control_id_is_rejected(self, monkeypatch):
        """A fabricated citation must never reach an auditor-facing summary."""
        monkeypatch.setattr(ai_provider, "available", lambda: True)
        monkeypatch.setattr(
            ai_provider, "polish",
            lambda text, citations, **kw: "Everything is fine. See ISO-A.9.9 for proof.",
        )

        answer = _Answer("Control A.5.1 is implemented.")
        out = agent.polish_with_llm(answer, "status", None)

        # The invented ISO-A.9.9 was not in the grounded text, so the rewrite is dropped.
        assert "A.9.9" not in out.text
        assert out.used_llm is False

    def test_a_faithful_rewrite_is_accepted(self, monkeypatch):
        monkeypatch.setattr(ai_provider, "available", lambda: True)
        monkeypatch.setattr(
            ai_provider, "polish",
            lambda text, citations, **kw: "Control A.5.1 is implemented; A.5.7 remains a gap.",
        )

        answer = _Answer("Control A.5.1 is implemented. Gap in A.5.7.")
        out = agent.polish_with_llm(answer, "status", None)

        assert out.used_llm is True


class TestProviderFailureIsHarmless:
    def test_a_provider_exception_keeps_the_grounded_answer(self, monkeypatch):
        monkeypatch.setattr(ai_provider, "available", lambda: True)

        def _boom(*a, **k):
            raise RuntimeError("provider 500")

        monkeypatch.setattr(ai_provider, "polish", _boom)

        answer = _Answer()
        before = answer.text
        out = agent.polish_with_llm(answer, "q", None)

        assert out.text == before, "a polish failure must never cost the user their answer"
        assert out.used_llm is False

    def test_a_too_short_rewrite_is_discarded(self, monkeypatch):
        monkeypatch.setattr(ai_provider, "available", lambda: True)
        monkeypatch.setattr(ai_provider, "polish", lambda text, c, **kw: "ok")

        answer = _Answer()
        before = answer.text
        out = agent.polish_with_llm(answer, "q", None)
        assert out.text == before
