"""Citation-verified AI synthesis for questionnaire answers (WS5).

THE PROBLEM THIS SOLVES
-----------------------
A buyer sends 180 security questions. Deterministic matching answers them from the control
register with zero network calls and no hallucination risk -- that stays the default. But some
questions ask something the register does not phrase directly ("describe how you handle
third-party onboarding"), and a blank answer costs a deal.

An LLM can synthesise those, but an ungrounded LLM in a compliance document is worse than a
blank field: it invents a control that does not exist and the customer signs it.

THE CONTRACT
------------
1. **Ground first.** Only text the tenant actually owns is retrieved: approved+published
   policies, their own control assessments, their evidence summaries, and answers a human
   already approved. The model sees no other tenant's data.
2. **Redact before egress.** Every retrieved snippet AND the buyer's question pass through
   `redaction.redact()` before leaving the process.
3. **Cite or strip.** Every factual claim must carry `[Kind: ref]`. `rag.verify_and_strip`
   resolves each token against a server-built allow-list; anything that does not resolve is
   removed and reported back to the user.
4. **Say it is AI.** Provenance is explicit (`draft_is_llm_generated: True`), and any answer
   resting on a `gap`/`partial`/`not_assessed` control -- or one whose citations were stripped --
   is forced to `NEEDS_HUMAN_REVIEW`.

A blank answer is honest. A fabricated one is a liability.
"""
from __future__ import annotations

import datetime as _dt
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import ai_provider, rag, redaction

LABEL_EN = "AI-Synthesized Draft (Citation-Verified)"
LABEL_FR = "Brouillon synthétisé par IA (citations vérifiées)"

#: A control in any of these states is not evidence of a working control, so an answer built
#: on it must be reviewed by a human before it goes to a buyer.
UNSETTLED_STATES = {"gap", "partial", "not_assessed"}

#: Refuse to spend a model call on a context this thin -- an answer grounded on one policy is
#: a paraphrase, not a synthesis, and the deterministic path already does paraphrase.
MIN_DOCS_FOR_SYNTHESIS = 2


def available() -> bool:
    """Whether an AI provider is configured. The UI uses this to disable the toggle."""
    try:
        return bool(ai_provider.available())
    except Exception:  # noqa: BLE001
        return False


# --------------------------------------------------------------------- retrieval
def retrieve_context(
    *,
    policies: Iterable[Any] = (),
    control_states: Iterable[Any] = (),
    evidence_records: Iterable[Any] = (),
    approved_answers: Iterable[Any] = (),
    tenant_id: str = "",
    limit: int = 24,
) -> List[rag.RetrievedDoc]:
    """Build the tenant-scoped grounding set.

    Rows are plain objects; this module never touches the database, so the retrieval rule is
    unit-testable with literals and the caller cannot accidentally widen the scope.
    """
    docs: List[rag.RetrievedDoc] = []
    now = _dt.datetime.now(_dt.timezone.utc).isoformat()

    for policy in policies:
        # Only approved AND published policy bodies are authoritative text.
        if not getattr(policy, "approved_by", ""):
            continue
        if not getattr(policy, "published", False):
            continue
        body = (getattr(policy, "body_md", "") or "").strip()
        if not body:
            continue
        docs.append(rag.RetrievedDoc(
            ref=str(getattr(policy, "id", "")),
            kind="policy",
            title=str(getattr(policy, "title", "") or ""),
            content=body[:2000],
            source="policy_register",
            observed_at=str(getattr(policy, "published_at", "") or now),
            tenant_id=str(getattr(policy, "tenant_id", "") or tenant_id),
        ))

    for state in control_states:
        notes = (getattr(state, "assessment_notes", "") or "").strip()
        # A control with no reasoning is not grounding; its bare state word is not a sentence.
        if not notes:
            continue
        docs.append(rag.RetrievedDoc(
            ref="%s/%s" % (getattr(state, "framework_id", ""), getattr(state, "control_id", "")),
            kind="control",
            title="%s %s" % (getattr(state, "framework_id", ""), getattr(state, "control_id", "")),
            content=("state=%s. %s" % (getattr(state, "state", ""), notes))[:1200],
            source="control_register",
            observed_at=str(getattr(state, "updated_at", "") or now),
            tenant_id=str(getattr(state, "tenant_id", "") or tenant_id),
        ))

    for record in evidence_records:
        summary = (getattr(record, "summary", "") or getattr(record, "title", "") or "").strip()
        if not summary:
            continue
        docs.append(rag.RetrievedDoc(
            ref=str(getattr(record, "id", "")),
            kind="evidence",
            title=str(getattr(record, "title", "") or ""),
            content=summary[:1200],
            source="evidence_register",
            observed_at=str(getattr(record, "created_at", "") or now),
            tenant_id=str(getattr(record, "tenant_id", "") or tenant_id),
        ))

    for answer in approved_answers:
        # Prior HUMAN-approved answers are the strongest grounding: a person already stood
        # behind this wording to a previous buyer.
        text = (getattr(answer, "answer", "") or getattr(answer, "draft", "") or "").strip()
        if not text or not getattr(answer, "approved", False):
            continue
        docs.append(rag.RetrievedDoc(
            ref=str(getattr(answer, "id", "")),
            kind="evidence",
            title=str(getattr(answer, "question", "") or "approved answer")[:120],
            content=text[:1500],
            source="approved_answer",
            observed_at=str(getattr(answer, "approved_at", "") or now),
            tenant_id=str(getattr(answer, "tenant_id", "") or tenant_id),
        ))

    return docs[:limit]


# ------------------------------------------------------------------- synthesis
def synthesise(
    question: str,
    docs: Sequence[rag.RetrievedDoc],
    *,
    language: str = "en",
    audience: str = "the client's security reviewer",
    settled: Optional[bool] = None,
) -> Dict[str, Any]:
    """Ground an answer in `docs`, with every citation verified server-side.

    Returns a result dict that is ALWAYS usable: when the provider is unavailable, or the
    context is too thin, it falls back to the best-matching retrieved text and says so.
    """
    question = (question or "").strip()
    result: Dict[str, Any] = {
        "question": question,
        "draft_is_llm_generated": False,
        "label_en": "",
        "label_fr": "",
        "text": "",
        "stripped_citations": [],
        "verified_citations": [],
        "review_flag": "",
        "provider_used": "",
        "fallback_reason": "",
    }

    if not docs:
        result["fallback_reason"] = "no grounding documents"
        result["review_flag"] = "NEEDS_HUMAN_REVIEW"
        return result

    if len(docs) < MIN_DOCS_FOR_SYNTHESIS or not available():
        # Deterministic fallback: the single most relevant retrieved excerpt, quoted. Honest,
        # traceable, and it does not pretend to be a synthesis.
        primary = docs[0]
        result["text"] = "%s [%s: %s]" % (
            primary.content[:400], primary.kind.capitalize(), primary.ref)
        result["verified_citations"] = ["%s: %s" % (primary.kind, primary.ref)]
        result["fallback_reason"] = (
            "context too thin for synthesis" if available() else "no AI provider configured")
        result["review_flag"] = "NEEDS_HUMAN_REVIEW"
        return result

    # ---- redact BOTH the question and every snippet before egress ----------
    safe_question = redaction.redact(question).text
    safe_docs: List[rag.RetrievedDoc] = []
    for doc in docs:
        safe_docs.append(rag.RetrievedDoc(
            ref=doc.ref, kind=doc.kind, title=doc.title,
            content=redaction.redact(doc.content).text,
            source=doc.source, observed_at=doc.observed_at, tenant_id=doc.tenant_id,
        ))

    citations = [{"ref": "%s: %s" % (d.kind, d.ref), "note": d.title} for d in safe_docs]

    try:
        drafted = ai_provider.polish(
            rag.build_prompt(safe_question, safe_docs),
            citations,
            audience=audience,
            language=language,
        )
    except Exception as exc:  # noqa: BLE001 - a provider failure is not a 500
        primary = docs[0]
        result["text"] = "%s [%s: %s]" % (
            primary.content[:400], primary.kind.capitalize(), primary.ref)
        result["fallback_reason"] = "provider error: %s" % type(exc).__name__
        result["review_flag"] = "NEEDS_HUMAN_REVIEW"
        return result

    if not drafted:
        result["fallback_reason"] = "provider returned nothing"
        result["review_flag"] = "NEEDS_HUMAN_REVIEW"
        return result

    # ---- SERVER-SIDE citation verification --------------------------------
    allowed = rag.build_allowed_set(safe_docs)
    check = rag.verify_and_strip(drafted, allowed)

    result["text"] = check.stripped_text.strip()
    result["stripped_citations"] = sorted(set(check.invalid))
    result["verified_citations"] = sorted(set(check.valid))
    result["draft_is_llm_generated"] = True
    result["label_en"] = LABEL_EN
    result["label_fr"] = LABEL_FR
    result["provider_used"] = "ai_provider"

    # ---- review flag ------------------------------------------------------
    # Forced when the grounding is unsettled OR when anything had to be stripped: a sentence
    # that lost a citation is a sentence whose support is now unknown.
    if check.invalid or settled is False:
        result["review_flag"] = "NEEDS_HUMAN_REVIEW"
    return result


def settled_from_states(states: Iterable[Any]) -> bool:
    """True only when every state backing the answer is `implemented`."""
    seen = False
    for state in states or []:
        seen = True
        if str(getattr(state, "state", "") or "").lower() in UNSETTLED_STATES:
            return False
    # No states at all is not "settled" -- absence of evidence is not evidence.
    return seen
