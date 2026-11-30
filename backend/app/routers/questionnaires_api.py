"""Questionnaires answered from controls, not from prose.

THE COMMERCIALLY IMPORTANT IDEA
------------------------------
A buyer's security questionnaire asks ~120 questions. There are two ways to
answer one:

  (a) type a confident paragraph, and
  (b) point at the control that implements it and the evidence recorded against
      that control.

(b) is worth more, and not for a soft reason: an answer resting on a control with
evidence can be *checked*, so it survives the follow-up call. This module stores
``control_refs`` per answer and resolves each reference against this client's
actual ``ControlState`` and ``EvidenceRecord`` rows at read time, so the UI can
show "answered from A.5.15 · 2 evidence items" next to a bare paragraph and let
the difference be visible.

That resolution is computed, never stored. A stored "backed" flag would go stale
the moment evidence was added or a control regressed, and a stale claim about
evidence is worse than no claim.

ROUTE COLLISION WITH routers/workspace.py
-----------------------------------------
``workspace.py`` owns the uploaded-file pipeline under the same two list/detail
paths (``GET .../questionnaires`` and ``GET .../questionnaires/{q_id}``). This
router is registered before it in ``main.py``, so it owns those responses, and
the detail handler falls through to the workspace handler when the id belongs to
an uploaded document. That keeps ``/questionnaires/upload``, the export endpoint
and the legacy answer-edit endpoint working untouched.
"""

from __future__ import annotations

import datetime as _dt
import json

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models
from .. import models_surfaces as surf
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, get_principal, require_write
from . import workspace as workspace_router

router = APIRouter(prefix="/api", tags=["questionnaires"])


# ============================================================ drafting labels
#
# WHAT THIS LABEL IS FOR
# Drafting here is DETERMINISTIC: `questionnaire.answer_questionnaire` matches each
# question to a control by keyword and renders the control's recorded state. Its own
# docstring says so -- "no LLM, no network". `ai_provider` is never called on this path.
#
# The UI, however, shipped the heading "AI autofill from evidence", which claims a
# language model wrote answers that were in fact produced by a string match. That is
# not a cosmetic wording problem: a compliance answer presented as machine-generated
# invites the reader to assume it was reviewed by something, and a buyer relying on it
# may not check it against the evidence. The label must name what actually happened.
#
# These strings are returned as DATA by the drafting endpoints, so the UI renders them
# rather than composing its own claim. If a future version does call a model, the label
# must be changed here, in one place, and `draft_is_llm_generated` with it.
DRAFT_LABEL_EN = "Suggested Draft (Evidence-Matched)"
DRAFT_LABEL_FR = "Brouillon suggéré (recoupé avec les preuves)"

# False for every path in this module today. Exposed so a caller can assert on the
# claim instead of inferring it from prose.
DRAFT_IS_LLM_GENERATED = False


def _draft_provenance() -> dict:
    """The honest description of how a draft in this module was produced."""
    return {
        "label_en": DRAFT_LABEL_EN,
        "label_fr": DRAFT_LABEL_FR,
        "draft_is_llm_generated": DRAFT_IS_LLM_GENERATED,
        "method": "deterministic: each question is matched to framework controls and "
                  "answered from their recorded state and evidence; no language model "
                  "was invoked",
    }




class SynthesisIn(BaseModel):
    """Opt-in AI synthesis for one question.

    `use_ai_synthesis` defaults False so the zero-network deterministic path stays the
    default: a workspace with no AI provider configured behaves exactly as before.
    """

    question: str = Field(min_length=3, max_length=2000)
    use_ai_synthesis: bool = False
    language: str = Field(default="en", max_length=5)


# --------------------------------------------------------------------- helpers
def _load_list(raw: str) -> list[str]:
    try:
        value = json.loads(raw or "[]")
        return [str(v) for v in value] if isinstance(value, list) else []
    except Exception:
        return []


def _days_until(date_str: str) -> int | None:
    if not date_str:
        return None
    try:
        due = _dt.date.fromisoformat(date_str[:10])
    except ValueError:
        return None
    return (due - _dt.date.today()).days


def _control_index(db: Session, client: models.ClientRecord) -> dict[str, dict]:
    """control_id -> what this client actually has for it.

    Keyed by control id alone rather than (framework, control) because an answer
    cites "A.5.15", not "iso-27001-2022/A.5.15". When the same control id appears
    in two frameworks the evidence is pooled, which is the right answer for a
    questionnaire: the buyer is asking whether access is restricted, not which
    certificate you are chasing.
    """
    index: dict[str, dict] = {}
    for row in db.execute(
        select(models.ControlState).where(models.ControlState.client_id == client.id)
    ).scalars().all():
        entry = index.setdefault(row.control_id, {
            "state": "", "frameworks": [], "evidence_count": 0, "owner": "",
        })
        # "implemented" is the strongest state seen for this control id.
        if row.state == "implemented" or not entry["state"]:
            entry["state"] = row.state
        if row.framework_id not in entry["frameworks"]:
            entry["frameworks"].append(row.framework_id)
        if row.owner:
            entry["owner"] = row.owner

    for ev in db.execute(
        select(models.EvidenceRecord).where(models.EvidenceRecord.client_id == client.id)
    ).scalars().all():
        entry = index.setdefault(ev.control_id, {
            "state": "", "frameworks": [], "evidence_count": 0, "owner": "",
        })
        entry["evidence_count"] += 1
    return index


def _resolve_controls(refs: list[str], index: dict[str, dict]) -> list[dict]:
    out: list[dict] = []
    for ref in refs:
        info = index.get(ref)
        out.append({
            "control_ref": ref,
            "known": info is not None,
            "state": (info or {}).get("state", ""),
            "frameworks": (info or {}).get("frameworks", []),
            "evidence_count": (info or {}).get("evidence_count", 0),
        })
    return out


def _is_backed(resolved: list[dict]) -> bool:
    """An answer is backed when at least one cited control has real evidence.

    Evidence is required, not merely a control reference: a reference to a
    control nobody has evidenced is a citation of an intention.
    """
    return any(r["evidence_count"] > 0 for r in resolved)


def _answer_payload(row: surf.QuestionAnswer, index: dict[str, dict]) -> dict:
    resolved = _resolve_controls(_load_list(row.control_refs), index)
    backed = _is_backed(resolved)
    return {
        "id": row.id,
        "question": row.question,
        "answer_md": row.answer_md,
        "status": row.status,
        "framework_refs": _load_list(row.framework_refs),
        "control_refs": _load_list(row.control_refs),
        "controls": resolved,
        # The distinction the whole module exists for, returned explicitly so the
        # UI never has to infer it from three other fields.
        "backed_by_evidence": backed,
        "evidence_note": row.evidence_note,
        "position": row.position,
    }


def _questionnaire_payload(row: surf.Questionnaire, answers: list[dict]) -> dict:
    total = len(answers)
    answered = sum(1 for a in answers if a["status"] in ("answered", "na"))
    backed = sum(1 for a in answers if a["backed_by_evidence"])
    days = _days_until(row.due_date)
    return {
        "id": row.id,
        "name": row.name,
        "customer": row.customer,
        "due_date": row.due_date,
        "due_in_days": days,
        "overdue": bool(days is not None and days < 0),
        "status": row.status,
        "framework_hint": row.framework_hint,
        "total_questions": total,
        "answered": answered,
        "backed_by_evidence": backed,
        "pct_answered": round(100.0 * answered / total, 1) if total else 0.0,
        "pct_backed": round(100.0 * backed / total, 1) if total else 0.0,
        "answers": answers,
        # Honest provenance for anything the operator will read as a draft.
        "draft": _draft_provenance(),
        "created_at": row.created_at.isoformat() if row.created_at else "",
        "updated_at": row.updated_at.isoformat() if row.updated_at else "",
    }


def _get_or_404(db: Session, principal: Principal, client: models.ClientRecord,
                qid: str) -> surf.Questionnaire:
    row = db.get(surf.Questionnaire, qid)
    if row is None or row.client_id != client.id or row.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "questionnaire not found")
    return row


def _answers_for(db: Session, qid: str) -> list[surf.QuestionAnswer]:
    return list(db.execute(
        select(surf.QuestionAnswer)
        .where(surf.QuestionAnswer.questionnaire_id == qid)
        .order_by(surf.QuestionAnswer.position, surf.QuestionAnswer.created_at)
    ).scalars().all())


# ---------------------------------------------------------------------- inputs
class QuestionnaireIn(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    customer: str = Field(default="", max_length=255)
    due_date: str = Field(default="", max_length=20)
    framework_hint: str = Field(default="", max_length=80)
    status: str = "draft"


class QuestionnairePatch(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=255)
    customer: str | None = Field(default=None, max_length=255)
    due_date: str | None = Field(default=None, max_length=20)
    framework_hint: str | None = Field(default=None, max_length=80)
    status: str | None = None


class QuestionItem(BaseModel):
    """One row of a pasted-in questionnaire.

    ``control_refs`` is optional on import so a plain list of questions can be
    dropped in, and filled in as each is answered.
    """

    question: str = Field(min_length=3)
    answer_md: str = ""
    status: str = "unanswered"
    framework_refs: list[str] = []
    control_refs: list[str] = []
    evidence_note: str = ""


class AnswerImportIn(BaseModel):
    questions: list[QuestionItem] = Field(min_length=1)
    # Import appends by default. Replacing would silently discard answers already
    # written, which is the kind of data loss nobody notices until a deadline.
    replace: bool = False


class AnswerPatch(BaseModel):
    question: str | None = None
    answer_md: str | None = None
    status: str | None = None
    framework_refs: list[str] | None = None
    control_refs: list[str] | None = None
    evidence_note: str | None = None


# ------------------------------------------------------------------ endpoints
@router.get("/clients/{client_id}/questionnaires")
def list_questionnaires(client_id: str,
                        principal: Principal = Depends(get_principal),
                        db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(surf.Questionnaire)
        .where(surf.Questionnaire.client_id == client.id)
        .order_by(surf.Questionnaire.created_at.desc())
    ).scalars().all()

    index = _control_index(db, client)
    out = []
    for r in rows:
        answers = [_answer_payload(a, index) for a in _answers_for(db, r.id)]
        payload = _questionnaire_payload(r, answers)
        # The list view does not need every question body; sending them makes a
        # 120-answer questionnaire a half-megabyte payload per row.
        payload.pop("answers")
        out.append(payload)
    return out


@router.post("/clients/{client_id}/questionnaires", status_code=201)
def create_questionnaire(client_id: str, body: QuestionnaireIn, request: Request,
                         principal: Principal = Depends(require_write),
                         db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    if body.status not in surf.QUESTIONNAIRE_STATUSES:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "status must be one of: %s" % ", ".join(surf.QUESTIONNAIRE_STATUSES),
        )
    row = surf.Questionnaire(
        tenant_id=principal.tenant_id, client_id=client.id,
        name=body.name, customer=body.customer, due_date=body.due_date,
        status=body.status, framework_hint=body.framework_hint,
    )
    db.add(row)
    db.flush()
    audit(db, principal, "questionnaire.create", "questionnaire", row.id,
          {"name": row.name, "customer": row.customer}, request)
    db.commit()
    return _questionnaire_payload(row, [])


@router.get("/clients/{client_id}/questionnaires/{qid}")
def get_questionnaire(client_id: str, qid: str,
                      principal: Principal = Depends(get_principal),
                      db: Session = Depends(get_db)):
    """One questionnaire with every answer resolved, or the uploaded document
    that ``workspace.py`` parsed. See the module docstring.
    """
    client = get_client_or_404(db, principal, client_id)
    row = db.get(surf.Questionnaire, qid)
    if row is not None and row.client_id == client.id and row.tenant_id == principal.tenant_id:
        index = _control_index(db, client)
        answers = [_answer_payload(a, index) for a in _answers_for(db, row.id)]
        return _questionnaire_payload(row, answers)
    return workspace_router.get_questionnaire(client_id, qid, principal, db)


@router.patch("/clients/{client_id}/questionnaires/{qid}")
def patch_questionnaire(client_id: str, qid: str, body: QuestionnairePatch,
                        request: Request,
                        principal: Principal = Depends(require_write),
                        db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    row = _get_or_404(db, principal, client, qid)
    data = body.model_dump(exclude_unset=True)

    if data.get("status") is not None:
        if data["status"] not in surf.QUESTIONNAIRE_STATUSES:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "status must be one of: %s" % ", ".join(surf.QUESTIONNAIRE_STATUSES),
            )
        if data["status"] == "submitted":
            # Submitting is a claim to a customer. Reopening is allowed precisely
            # because that claim is sometimes made too early.
            answers = _answers_for(db, row.id)
            open_count = sum(1 for a in answers if a.status == "unanswered")
            if open_count:
                raise HTTPException(
                    status.HTTP_400_BAD_REQUEST,
                    "%d question(s) are still unanswered, so submitting now would "
                    "send a customer an incomplete questionnaire. Answer them, mark "
                    "them 'na' if they genuinely do not apply, or keep the status as "
                    "in_progress." % open_count,
                )

    for field in ("name", "customer", "due_date", "framework_hint", "status"):
        if field in data and data[field] is not None:
            setattr(row, field, data[field])

    audit(db, principal, "questionnaire.update", "questionnaire", row.id,
          {"fields": sorted(data.keys())}, request)
    db.commit()
    return {"id": row.id, "status": row.status, "name": row.name}


@router.post("/clients/{client_id}/questionnaires/{qid}/answers", status_code=201)
def import_answers(client_id: str, qid: str, body: AnswerImportIn, request: Request,
                   principal: Principal = Depends(require_write),
                   db: Session = Depends(get_db)):
    """Bulk-import questions -- the paste-a-spreadsheet moment.

    Positions continue from the existing maximum so appending keeps the original
    order rather than interleaving.
    """
    client = get_client_or_404(db, principal, client_id)
    row = _get_or_404(db, principal, client, qid)

    if body.replace:
        for old in _answers_for(db, row.id):
            db.delete(old)
        db.flush()
        start = 0
    else:
        existing = _answers_for(db, row.id)
        start = (existing[-1].position + 1) if existing else 0

    for item in body.questions:
        if item.status not in surf.ANSWER_STATUSES:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "answer status must be one of: %s" % ", ".join(surf.ANSWER_STATUSES),
            )

    created: list[surf.QuestionAnswer] = []
    for offset, item in enumerate(body.questions):
        rec = surf.QuestionAnswer(
            tenant_id=principal.tenant_id, client_id=client.id,
            questionnaire_id=row.id, question=item.question,
            answer_md=item.answer_md,
            status=item.status,
            framework_refs=json.dumps(list(item.framework_refs)),
            control_refs=json.dumps(list(item.control_refs)),
            evidence_note=item.evidence_note,
            position=start + offset,
        )
        db.add(rec)
        created.append(rec)

    # A questionnaire with questions is no longer a draft. Deriving the status
    # instead of asking the operator keeps the list view honest.
    if row.status == "draft" and created:
        row.status = "in_progress"

    db.flush()
    audit(db, principal, "questionnaire.answers.import", "questionnaire", row.id,
          {"count": len(created), "replace": body.replace}, request)
    db.commit()

    index = _control_index(db, client)
    return {
        "imported": len(created),
        "questionnaire_id": row.id,
        "status": row.status,
        "answers": [_answer_payload(r, index) for r in created],
        # Labelled here because this is where the draft is handed to a human: the
        # answers were matched against controls deterministically, no model ran.
        "draft": _draft_provenance(),
    }




@router.post("/clients/{client_id}/questionnaires/{qid}/synthesize")
def synthesize_answer(client_id: str, qid: str, body: SynthesisIn,
                      principal: Principal = Depends(require_write),
                      db: Session = Depends(get_db)):
    """Draft one answer, optionally with citation-verified AI synthesis.

    Deterministic matching is the default. When `use_ai_synthesis` is true AND a provider is
    configured, the answer is grounded in tenant-owned text, every snippet and the buyer's
    question are redacted before egress, and every `[Kind: ref]` token is verified server-side
    -- an unresolvable citation is STRIPPED and the answer is flagged for human review.
    """
    from compliance_os import questionnaire_ai as QA

    client = get_client_or_404(db, principal, client_id)
    _get_or_404(db, principal, client, qid)

    # Grounding set: only this tenant's approved/published text.
    policies = db.execute(
        select(surf.Policy).where(
            surf.Policy.tenant_id == principal.tenant_id,
            surf.Policy.client_id == client.id,
        )
    ).scalars().all()
    states = db.execute(
        select(models.ControlState).where(
            models.ControlState.tenant_id == principal.tenant_id,
            models.ControlState.client_id == client.id,
        )
    ).scalars().all()
    approved = db.execute(
        select(surf.QuestionAnswer).where(
            surf.QuestionAnswer.tenant_id == principal.tenant_id,
            surf.QuestionAnswer.client_id == client.id,
        )
    ).scalars().all()

    docs = QA.retrieve_context(
        policies=policies,
        control_states=states,
        approved_answers=[a for a in approved if getattr(a, "status", "") == "answered"],
        tenant_id=principal.tenant_id,
    )

    if not body.use_ai_synthesis:
        # Explicit deterministic path: no model, no egress, and the provenance says so.
        return {
            "question": body.question,
            "use_ai_synthesis": False,
            "grounding_docs": len(docs),
            "ai_available": QA.available(),
            "provenance": _draft_provenance(),
            "result": None,
        }

    settled = QA.settled_from_states(states)
    result = QA.synthesise(body.question, docs, language=body.language, settled=settled)

    return {
        "question": body.question,
        "use_ai_synthesis": True,
        "grounding_docs": len(docs),
        "ai_available": QA.available(),
        "result": result,
    }


@router.patch("/clients/{client_id}/questionnaires/{qid}/answers/{answer_id}")
def patch_answer(client_id: str, qid: str, answer_id: str, body: AnswerPatch,
                 request: Request,
                 principal: Principal = Depends(require_write),
                 db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    row = _get_or_404(db, principal, client, qid)
    answer = db.get(surf.QuestionAnswer, answer_id)
    if answer is None or answer.questionnaire_id != row.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "answer not found")

    data = body.model_dump(exclude_unset=True)

    if data.get("status") is not None:
        if data["status"] not in surf.ANSWER_STATUSES:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "status must be one of: %s" % ", ".join(surf.ANSWER_STATUSES),
            )
        # Marking a question answered with no answer text is the most common way
        # a questionnaire looks finished and is not.
        if data["status"] == "answered" and not (
            (data.get("answer_md") or answer.answer_md) or "").strip():
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "Cannot mark this question 'answered' with an empty answer. Write "
                "the answer, or use status 'na' if the question genuinely does not "
                "apply to you.",
            )

    for list_field in ("framework_refs", "control_refs"):
        if data.get(list_field) is not None:
            setattr(answer, list_field, json.dumps(list(data.pop(list_field))))
        else:
            data.pop(list_field, None)

    for field in ("question", "answer_md", "status", "evidence_note"):
        if field in data and data[field] is not None:
            setattr(answer, field, data[field])

    audit(db, principal, "questionnaire.answer.update", "answer", answer.id,
          {"fields": sorted(body.model_dump(exclude_unset=True).keys())}, request)
    db.commit()

    index = _control_index(db, client)
    return _answer_payload(answer, index)


@router.get("/clients/{client_id}/questionnaires/{qid}/coverage")
def questionnaire_coverage(client_id: str, qid: str,
                           principal: Principal = Depends(get_principal),
                           db: Session = Depends(get_db)):
    """How much of this questionnaire is actually done -- in two numbers.

    ``pct_answered`` is progress. ``pct_backed`` is strength: the share of
    questions whose answer rests on a control with evidence. A questionnaire at
    100% answered and 20% backed is finished in the wrong sense, and showing both
    is the only way a reader can tell.
    """
    client = get_client_or_404(db, principal, client_id)
    row = _get_or_404(db, principal, client, qid)

    index = _control_index(db, client)
    answers = [_answer_payload(a, index) for a in _answers_for(db, row.id)]

    by_status = {s: 0 for s in surf.ANSWER_STATUSES}
    for a in answers:
        by_status[a["status"]] = by_status.get(a["status"], 0) + 1

    open_questions = [
        {"id": a["id"], "question": a["question"][:140], "status": a["status"]}
        for a in answers if a["status"] == "unanswered"
    ]
    # An answered question resting on prose is the follow-up risk: a buyer asks
    # "can you show me?" and the answer is no.
    prose_only = [
        {"id": a["id"], "question": a["question"][:140],
         "control_refs": a["control_refs"]}
        for a in answers
        if a["status"] == "answered" and not a["backed_by_evidence"]
    ]

    total = len(answers)
    answered = by_status.get("answered", 0) + by_status.get("na", 0)
    backed = sum(1 for a in answers if a["backed_by_evidence"])

    return {
        "questionnaire_id": row.id,
        "name": row.name,
        "total_questions": total,
        "pct_answered": round(100.0 * answered / total, 1) if total else 0.0,
        "pct_backed": round(100.0 * backed / total, 1) if total else 0.0,
        "answered": answered,
        "backed_by_evidence": backed,
        "by_status": by_status,
        "unanswered": open_questions,
        "answered_from_prose_only": prose_only,
        "note": (
            "pct_answered counts questions closed (answered or not-applicable). "
            "pct_backed counts questions whose answer cites a control that has "
            "evidence recorded against it -- those survive a buyer's follow-up."
        ),
    }
