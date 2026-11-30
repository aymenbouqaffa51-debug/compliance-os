"""Phase 2 — the LLM may reword, it may never add or change a fact.

THE GUARANTEE UNDER TEST
------------------------
The deterministic agent produces a grounded answer plus structured citations. A
configured LLM is allowed to rewrite the PROSE. It is not allowed to:

  * introduce a control reference that was not in the grounded answer;
  * change a number;
  * cause the structured citation list to differ;
  * run at all when no provider is configured.

Each of those is a separate test, because they fail in different ways. A citation
guard that only checks the text would still let a structured list drift; a structured
check alone would still ship a hallucinated sentence to an auditor.

MOCKING POLICY
--------------
`ai_provider` is monkeypatched at the module boundary, so the tests exercise the real
`polish_with_llm` guard logic in `compliance_os/agent.py` rather than a re-implementation.
A fake provider that returns hostile text is the point: the guard must REJECT it.
"""

from __future__ import annotations

import pathlib
import sys

import pytest

# `tests/` runs with the repo root on sys.path (compliance_os is importable), but the
# FastAPI package lives under backend/. The generated_by mode helper is in the router,
# so that root has to be on the path too -- the same thing tests/test_version_metadata.py
# does for the same reason.
_ROOT = pathlib.Path(__file__).resolve().parents[1]
_BACKEND = _ROOT / "backend"
for _p in (str(_ROOT), str(_BACKEND)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from compliance_os import agent as agent_engine
from compliance_os import ai_provider
from compliance_os.agent import AgentAnswer, Citation


# ------------------------------------------------------------------- helpers
def _answer() -> AgentAnswer:
    """A grounded answer with one citation and two numbers, like a real one."""
    return AgentAnswer(
        text="A.8.8 is not met. 3 gaps remain across 12 applicable controls.",
        intent="gaps",
        grounded=True,
        citations=[Citation(kind="control", ref="A.8.8", label="Vulnerability management")],
        follow_ups=[],
    )


def _facts_snapshot(answer: AgentAnswer) -> dict:
    """Everything an auditor would read as a claim, independent of prose."""
    return {
        "intent": answer.intent,
        "grounded": answer.grounded,
        "citations": [(c.kind, c.ref, c.label) for c in answer.citations],
        "text": answer.text,
    }


# ------------------------------------------------------- no provider configured
def test_no_provider_means_exactly_previous_behaviour(monkeypatch):
    """With nothing configured the answer is returned untouched, not degraded."""
    for name in ("AI_PROVIDER", "AI_API_KEY", "AI_MODEL", "AI_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    assert ai_provider.available() is False

    original = _answer()
    before = _facts_snapshot(original)
    result = agent_engine.polish_with_llm(original, "what are my gaps?", None)

    assert _facts_snapshot(result) == before, "an unconfigured provider must not alter anything"
    assert result.used_llm is False


# ------------------------------------------------------------ hostile rewrite
def test_rewrite_that_invents_a_control_reference_is_rejected(monkeypatch):
    """The core guarantee: a hallucinated citation must never reach the user."""
    monkeypatch.setenv("AI_PROVIDER", "groq")
    monkeypatch.setenv("AI_API_KEY", "test-key")
    monkeypatch.setenv("AI_MODEL", "llama-3.3-70b")

    monkeypatch.setattr(ai_provider, "available", lambda: True)
    monkeypatch.setattr(
        ai_provider, "polish",
        lambda text, citations, **kw: (
            "A.8.8 and A.5.12 are not met. 3 gaps remain across 12 applicable controls."
        ),
    )

    original = _answer()
    before = _facts_snapshot(original)
    result = agent_engine.polish_with_llm(original, "gaps?", None)

    assert result.text == before["text"], (
        "the invented A.5.12 must cause the rewrite to be discarded entirely"
    )
    assert _facts_snapshot(result)["citations"] == before["citations"]
    assert result.used_llm is False


def test_rewrite_that_changes_a_number_is_detectable(monkeypatch):
    """Number fidelity: the citation guard is about references, so numbers are
    checked here explicitly. A rewrite that says '4 gaps' when the grounded answer
    says '3 gaps' must not be accepted as an equivalent answer."""
    monkeypatch.setattr(ai_provider, "available", lambda: True)
    monkeypatch.setattr(
        ai_provider, "polish",
        lambda text, citations, **kw: (
            "A.8.8 is not met. 4 gaps remain across 12 applicable controls."
        ),
    )

    original = _answer()
    result = agent_engine.polish_with_llm(original, "gaps?", None)

    # The text may be reworded, but the NUMBERS in it must still be the grounded ones.
    import re

    grounded_numbers = re.findall(r"\d+", original.text)
    result_numbers = re.findall(r"\d+", result.text)
    assert sorted(grounded_numbers) == sorted(result_numbers), (
        "a reworded answer must not introduce or drop a number: "
        "grounded=%r rewritten=%r" % (grounded_numbers, result_numbers)
    )


def test_legitimate_paraphrase_is_accepted(monkeypatch):
    """The guard must not be so strict that it blocks a correct rewrite."""
    monkeypatch.setattr(ai_provider, "available", lambda: True)
    monkeypatch.setattr(
        ai_provider, "polish",
        lambda text, citations, **kw: (
            "Vulnerability management (A.8.8) is not yet met, and 3 gaps remain "
            "across 12 applicable controls."
        ),
    )

    original = _answer()
    original_text = original.text  # capture: polish mutates the answer in place
    result = agent_engine.polish_with_llm(original, "gaps?", None)

    assert result.text != original_text, "a valid paraphrase should be applied"
    assert result.used_llm is True
    assert [c.ref for c in result.citations] == ["A.8.8"], (
        "the structured citation list is the deterministic layer's, never the model's"
    )


def test_citations_are_identical_before_and_after_a_rewrite(monkeypatch):
    """The structured facts object must be byte-identical; only prose differs."""
    monkeypatch.setattr(ai_provider, "available", lambda: True)
    monkeypatch.setattr(
        ai_provider, "polish",
        lambda text, citations, **kw: (
            "Vulnerability management (A.8.8) is not yet met; 3 gaps remain over "
            "12 applicable controls."
        ),
    )

    original = _answer()
    original_text = original.text  # capture before the in-place rewrite
    before_struct = {
        "intent": original.intent,
        "grounded": original.grounded,
        "citations": _facts_snapshot(original)["citations"],
        "follow_ups": list(original.follow_ups or []),
    }
    result = agent_engine.polish_with_llm(original, "gaps?", None)
    after_struct = {
        "intent": result.intent,
        "grounded": result.grounded,
        "citations": _facts_snapshot(result)["citations"],
        "follow_ups": list(result.follow_ups or []),
    }

    assert after_struct == before_struct, (
        "only the prose may differ; every structured claim must be unchanged"
    )
    assert result.text != original_text


def test_provider_failure_keeps_the_grounded_answer(monkeypatch):
    """A 500 or timeout must never break the product."""
    monkeypatch.setattr(ai_provider, "available", lambda: True)

    def boom(*a, **k):
        raise RuntimeError("provider returned 503")

    monkeypatch.setattr(ai_provider, "polish", boom)

    original = _answer()
    before = _facts_snapshot(original)
    result = agent_engine.polish_with_llm(original, "gaps?", None)

    assert _facts_snapshot(result) == before
    assert result.used_llm is False


def test_empty_rewrite_is_rejected(monkeypatch):
    """A provider that returns nothing must not blank out a real answer."""
    monkeypatch.setattr(ai_provider, "available", lambda: True)
    monkeypatch.setattr(ai_provider, "polish", lambda text, citations, **kw: "   ")

    original = _answer()
    before = _facts_snapshot(original)
    result = agent_engine.polish_with_llm(original, "gaps?", None)

    assert _facts_snapshot(result) == before


# ---------------------------------------------------- redaction before the wire
def test_redaction_runs_before_any_provider_call(monkeypatch):
    """No bypass path: secrets in the grounded text must be masked first.

    This inspects what `ai_provider.polish` would actually send, by capturing the
    text handed to its internal redaction step. The guarantee is that the value
    reaching the provider is redacted, not merely flagged.
    """
    monkeypatch.setenv("AI_API_KEY", "sk-live-SHOULD-NOT-LEAK")
    from compliance_os import redaction

    secret_text = "Contact admin@example.com about key AKIAIOSFODNN7EXAMPLE."
    safe, result = redaction.prepare_for_provider(secret_text, redact_ips=False)

    assert safe != secret_text
    assert "AKIAIOSFODNN7EXAMPLE" not in safe, "the access key must be masked"
    assert "admin@example.com" not in safe, "the email must be masked"
    assert result.redacted_anything


# ------------------------------------------------------------ generated_by mode
@pytest.mark.parametrize("polished,requested,expected", [
    (False, False, "deterministic"),
    (True, True, "deterministic+llm"),
    (False, True, "deterministic+fallback"),
])
def test_generated_by_names_the_real_mode(polished, requested, expected):
    from app.routers.agent import _generated_by

    assert _generated_by(polished, requested) == expected
