"""WS5: citation-verified AI questionnaire synthesis.

THE INVARIANTS UNDER TEST
-------------------------
1. The zero-network deterministic path stays the DEFAULT and never claims to be AI.
2. An unresolvable citation is STRIPPED, and stripping forces human review.
3. A provider failure degrades to a grounded excerpt, never to a 500 or an invented answer.
4. Grounding is tenant-scoped and only approved+published policy text is used.
"""
from __future__ import annotations

import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for entry in (str(ROOT), str(ROOT / "backend")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from compliance_os import ai_provider  # noqa: E402
from compliance_os import questionnaire_ai as QA  # noqa: E402


class Row:
    """Generic record shape used by the retrieval tests."""

    def __init__(self, **kw):
        for key, value in kw.items():
            setattr(self, key, value)


def _policy(pid="p1", approved="ciso", published=True, body="MFA on admins."):
    return Row(id=pid, title="T-" + pid, body_md=body, approved_by=approved,
               published=published, published_at="2026-01-01", tenant_id="t1")


@pytest.fixture(autouse=True)
def _restore_provider():
    """Every test that stubs the provider must leave it as it found it."""
    original_polish = ai_provider.polish
    original_available = QA.available
    yield
    ai_provider.polish = original_polish
    QA.available = original_available


# ------------------------------------------------------------------ retrieval
def test_only_approved_and_published_policies_are_grounding():
    docs = QA.retrieve_context(
        policies=[_policy("ok"), _policy("draft", published=False),
                  _policy("unapproved", approved="")],
        tenant_id="t1")
    assert [d.ref for d in docs] == ["ok"], "unpublished/unapproved text must not ground"


def test_a_policy_with_no_body_is_not_grounding():
    docs = QA.retrieve_context(policies=[_policy(body="   ")], tenant_id="t1")
    assert docs == []


def test_control_grounding_requires_notes_not_just_a_state_word():
    states = [Row(framework_id="iso-27001-2022", control_id="A.5.17", state="implemented",
                  assessment_notes="", updated_at="", tenant_id="t1")]
    assert QA.retrieve_context(control_states=states, tenant_id="t1") == []


def test_unapproved_prior_answers_are_ignored():
    answers = [Row(id="a1", answer="we do x", approved=True, question="q", approved_at=""),
               Row(id="a2", answer="we do y", approved=False, question="q", approved_at="")]
    docs = QA.retrieve_context(approved_answers=answers, tenant_id="t1")
    assert [d.ref for d in docs] == ["a1"]


# ------------------------------------------------------------ deterministic path
def test_default_path_is_not_llm_generated():
    docs = QA.retrieve_context(policies=[_policy()], tenant_id="t1")
    QA.available = lambda: False
    out = QA.synthesise("Do you enforce MFA?", docs)
    assert out["draft_is_llm_generated"] is False
    assert out["review_flag"] == "NEEDS_HUMAN_REVIEW"
    # It still produces a usable, cited excerpt -- not an empty string.
    assert "[Policy: p1]" in out["text"]


def test_no_documents_means_no_answer_rather_than_a_fabricated_one():
    QA.available = lambda: True
    out = QA.synthesise("Anything?", [])
    assert out["text"] == ""
    assert out["review_flag"] == "NEEDS_HUMAN_REVIEW"
    assert out["fallback_reason"] == "no grounding documents"


# --------------------------------------------------------------------- AI path
def test_unverifiable_citation_is_stripped_and_forces_review():
    docs = QA.retrieve_context(policies=[_policy(), _policy("p2")], tenant_id="t1")
    QA.available = lambda: True
    ai_provider.polish = lambda text, citations, **kw: (
        "We enforce MFA [Policy: p1]. We hold ISO 9001 [Policy: GHOST].")

    out = QA.synthesise("MFA?", docs, settled=True)
    assert out["draft_is_llm_generated"] is True
    assert out["stripped_citations"] == ["[Policy: GHOST]"]
    assert "GHOST" not in out["text"], "the invented token must be removed from the text"
    assert out["review_flag"] == "NEEDS_HUMAN_REVIEW"


def test_provenance_labels_are_exact():
    docs = QA.retrieve_context(policies=[_policy(), _policy("p2")], tenant_id="t1")
    QA.available = lambda: True
    ai_provider.polish = lambda text, citations, **kw: "Grounded claim [Policy: p1]."

    out = QA.synthesise("MFA?", docs, settled=True)
    assert out["label_en"] == "AI-Synthesized Draft (Citation-Verified)"
    assert out["label_fr"] == "Brouillon synthétisé par IA (citations vérifiées)"


def test_an_unsettled_control_forces_review_even_with_clean_citations():
    docs = QA.retrieve_context(policies=[_policy(), _policy("p2")], tenant_id="t1")
    QA.available = lambda: True
    ai_provider.polish = lambda text, citations, **kw: "Claim [Policy: p1]."

    out = QA.synthesise("MFA?", docs, settled=False)
    assert out["stripped_citations"] == []
    assert out["review_flag"] == "NEEDS_HUMAN_REVIEW"


def test_a_clean_settled_answer_needs_no_review():
    docs = QA.retrieve_context(policies=[_policy(), _policy("p2")], tenant_id="t1")
    QA.available = lambda: True
    ai_provider.polish = lambda text, citations, **kw: "Claim [Policy: p1]."

    out = QA.synthesise("MFA?", docs, settled=True)
    assert out["review_flag"] == ""


def test_provider_failure_degrades_to_a_grounded_excerpt():
    docs = QA.retrieve_context(policies=[_policy(), _policy("p2")], tenant_id="t1")
    QA.available = lambda: True

    def boom(*a, **kw):
        raise RuntimeError("upstream 503")

    ai_provider.polish = boom
    out = QA.synthesise("MFA?", docs, settled=True)
    assert out["draft_is_llm_generated"] is False
    assert "provider error" in out["fallback_reason"]
    assert out["text"]


# --------------------------------------------------------------- redaction/wiring
def test_redaction_runs_on_retrieved_text_and_the_question():
    source = (ROOT / "compliance_os/questionnaire_ai.py").read_text()
    assert "redaction.redact(question)" in source
    assert "redaction.redact(doc.content)" in source


def test_settled_requires_at_least_one_state():
    assert QA.settled_from_states([]) is False, "absence of evidence is not settled"
    assert QA.settled_from_states([Row(state="implemented")]) is True
    assert QA.settled_from_states([Row(state="gap")]) is False
    assert QA.settled_from_states([Row(state="partial")]) is False
    assert QA.settled_from_states([Row(state="not_assessed")]) is False


def test_endpoint_is_opt_in_and_wired():
    source = (ROOT / "backend/app/routers/questionnaires_api.py").read_text()
    assert "/synthesize" in source
    assert "use_ai_synthesis: bool = False" in source
    assert "DRAFT_IS_LLM_GENERATED = False" in source, "the default must stay deterministic"
