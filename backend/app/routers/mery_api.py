"""Mery API: identity, conversations, chat, and streaming.

ISOLATION MODEL
Every handler scopes by `tenant_id` from the authenticated principal AND, for
conversations, by `user_id`. A conversation id from another tenant or another user in the
same tenant is a 404 -- not a 403, because 403 confirms the id exists.

GROUNDING
Answers come from `compliance_os.agent.answer_question` over the tenant's REAL data. No
`OPENAI_API_KEY` is required: the deterministic path is the default and the only path when
no provider is configured. An LLM, when present, may only reword that grounded answer and
is refused if it changes a fact or citation.

GUARDRAILS APPLIED HERE, IN ORDER
  1. `mery.screen()` refuses off-topic / exploit / injection prompts BEFORE any retrieval,
     so a hostile prompt never reaches a provider or costs a token.
  2. `mery.redact_for_provider()` strips secrets from anything that could leave the process.
  3. After the answer is produced, `mery.scrub_claims()` removes any certification assertion
     a model may have added.
  4. Every turn is persisted with its citations, intent and grounding flag, so an answer a
     customer relied on stays exactly what it was.
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import agent, mery

from .. import mery_actions, models
from ..deps import Principal, audit, get_db, get_principal, require_write

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/ai", tags=["mery"])


# ─────────────────────────────────────────────────── conversation helpers

def _conversation_or_404(db: Session, principal: Principal, conversation_id: str
                         ) -> models.AiConversation:
    """Fetch a thread, scoped to this tenant AND this user.

    The `user_id` predicate is the whole point: two colleagues must not read each other's
    private questions about a gap they are investigating, and tenant scoping alone cannot
    express that.
    """
    row = db.execute(
        select(models.AiConversation).where(
            models.AiConversation.id == conversation_id,
            models.AiConversation.tenant_id == principal.tenant_id,
            models.AiConversation.user_id == principal.user.id,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "conversation not found")
    return row


def _default_client(db: Session, principal: Principal) -> Optional[models.ClientRecord]:
    """The workspace Mery works in when the caller did not name one.

    THE DEFECT THIS FIXES
    `/ai` called every endpoint without `client_id`, because a page does not inherently know
    which workspace the shell has selected. The old resolver returned None for an absent id,
    so every answer degraded to "select a workspace first" -- the copilot looked broken on
    its own dedicated page even though the API was behaving exactly as written.

    WHY AUTO-RESOLVE IS CORRECT HERE AND NOT A TENANT LEAK
    The fallback is only ever a client row WHOSE tenant_id EQUALS THE CALLER'S. A user with
    no workspace in their own tenant gets None, never somebody else's. The check below is
    the same tenant predicate the explicit path uses, so the two paths cannot diverge.

    CHOICE ORDER, and why:
      1. The tenant's oldest workspace. Deterministic, so two calls in one session resolve to
         the same workspace and Mery does not silently switch context mid-conversation.
      2. None, which the callers already handle honestly ("select a workspace").
    """
    return db.execute(
        select(models.ClientRecord)
        .where(models.ClientRecord.tenant_id == principal.tenant_id)
        .order_by(models.ClientRecord.created_at.asc())
        .limit(1)
    ).scalars().first()


def _client_for(db: Session, principal: Principal, client_id: str
                ) -> Optional[models.ClientRecord]:
    """Resolve a workspace for this tenant, falling back to the tenant's default.

    An EXPLICIT id that is absent or belongs to another tenant must NOT silently fall back:
    that would turn "you asked for a workspace you cannot see" into "here is a different
    workspace", which is confusing at best and a cross-tenant read at worst. So the fallback
    applies only when NO id was supplied.
    """
    requested = (client_id or "").strip()
    if not requested:
        return _default_client(db, principal)
    row = db.get(models.ClientRecord, requested)
    if row is None or row.tenant_id != principal.tenant_id:
        # Explicit but not ours -> unknown to this caller. The action endpoints turn this
        # into a 404, which is the correct answer for an id you are not allowed to see.
        return None
    return row


# ──────────────────────────────────────────────────────────── identity

@router.get("/mery")
def mery_identity(
    lang: str = "",
    current_route: str = "",
    client_id: str = "",
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Everything the drawer needs to render its opening state.

    One call, so the drawer does not have to assemble identity + greeting + chips from
    three round-trips before showing anything.
    """
    lang_n = mery.normalise_lang(lang)
    client = _client_for(db, principal, client_id)

    first = (principal.user.first_name or "").strip()
    workspace_role = principal.role
    if client is not None:
        from ..deps import workspace_role as _ws_role

        workspace_role = _ws_role(db, principal, client.id) or workspace_role

    return {
        "identity": mery.describe(),
        "greeting": mery.greeting(first, workspace_role, lang_n),
        "language": lang_n,
        "quick_actions": mery.quick_actions(current_route, lang_n, client is not None),
        "capabilities": mery.capabilities(lang_n),
        "client_id": client.id if client is not None else "",
        "user": {
            "first_name": first,
            "last_name": (principal.user.last_name or "").strip(),
            "role": workspace_role,
        },
        # Stated in the payload so the UI never has to invent its own disclaimer.
        "disclosure": (
            "Mery answers from your own workspace data. She cannot certify compliance, "
            "approve policies, or change assessment results."
        ),
    }


# ─────────────────────────────────────────────────────── conversations

@router.get("/conversations")
def list_conversations(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
    limit: int = 50,
):
    """This user's threads, newest first. Never another user's, even in the same tenant."""
    rows = db.execute(
        select(models.AiConversation).where(
            models.AiConversation.tenant_id == principal.tenant_id,
            models.AiConversation.user_id == principal.user.id,
        ).order_by(models.AiConversation.updated_at.desc()).limit(max(1, min(limit, 200)))
    ).scalars().all()
    return {
        "conversations": [
            {
                "id": r.id,
                "title": r.title or "Untitled",
                "client_id": r.client_id,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "updated_at": r.updated_at.isoformat() if r.updated_at else None,
            }
            for r in rows
        ],
        "total": len(rows),
    }


@router.get("/conversations/{conversation_id}")
def get_conversation(
    conversation_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Resume a thread, with every message and its stored citations."""
    conv = _conversation_or_404(db, principal, conversation_id)
    msgs = db.execute(
        select(models.AiMessage).where(
            models.AiMessage.conversation_id == conv.id,
            models.AiMessage.tenant_id == principal.tenant_id,
        ).order_by(models.AiMessage.created_at.asc())
    ).scalars().all()
    return {
        "id": conv.id,
        "title": conv.title,
        "client_id": conv.client_id,
        "messages": [
            {
                "id": m.id,
                "role": m.role,
                "content": m.content,
                "intent": m.intent,
                "citations": _safe_json(m.citations, []),
                "grounded": bool(m.grounded),
                "engine": m.engine,
                "created_at": m.created_at.isoformat() if m.created_at else None,
            }
            for m in msgs
        ],
    }


@router.delete("/conversations/{conversation_id}")
def delete_conversation(
    conversation_id: str,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Delete a thread. The cascade removes its messages."""
    conv = _conversation_or_404(db, principal, conversation_id)
    audit(db, principal, "mery.conversation.delete", "ai_conversation", conv.id, {}, request)
    db.delete(conv)
    db.commit()
    return {"id": conversation_id, "deleted": True}


def _safe_json(raw: str, fallback: Any) -> Any:
    try:
        return json.loads(raw or "null") or fallback
    except (TypeError, ValueError):
        return fallback


# ─────────────────────────────────────────────────────────────── chat

def _answer_turn(
    db: Session,
    principal: Principal,
    question: str,
    client_id: str,
    lang: str,
) -> Dict[str, Any]:
    """Produce one grounded answer, with every guardrail applied.

    Separated from the HTTP handler so the streaming endpoint and the plain endpoint share
    EXACTLY one implementation. Two paths that build answers slightly differently is how a
    guardrail gets applied to one and not the other.
    """
    lang_n = mery.normalise_lang(lang)

    # 1. Screen BEFORE anything else. A refused prompt must not reach retrieval or a model.
    refusal = mery.screen(question, lang_n)
    if refusal:
        audit(db, principal, "mery.refused", "user", principal.user.id,
              {"reason": "guardrail"}, None, tenant_id=principal.tenant_id)
        db.commit()
        return {
            "text": refusal,
            "citations": [],
            "intent": "refused",
            "grounded": True,
            "engine": "guardrail",
            "redacted": False,
        }

    # 2. Redact before the text can reach a provider.
    clean_question, redacted = mery.redact_for_provider(question)

    client = _client_for(db, principal, client_id)
    if client is None:
        return {
            "text": (
                "Select a workspace first and I can analyse its gaps, readiness and "
                "evidence. Until then I can tell you what KratoSsec supports."
            ),
            "citations": [],
            "intent": "no_workspace",
            "grounded": True,
            "engine": "deterministic",
            "redacted": redacted,
        }

    ctx = _build_context(db, principal, client)
    result = agent.answer_question(clean_question, ctx)

    # 3. Scrub any certification claim a model may have introduced.
    prose, scrubbed = mery.scrub_claims(result.text)

    return {
        "text": prose,
        "citations": [c.to_dict() for c in result.citations],
        "intent": result.intent,
        "grounded": bool(result.grounded),
        "engine": "llm" if result.used_llm else "deterministic",
        "redacted": redacted or scrubbed,
    }


def _build_context(db: Session, principal: Principal, client: models.ClientRecord):
    """Assemble the tenant-scoped context the deterministic agent reads.

    DELIBERATELY DELEGATED, NOT REIMPLEMENTED. `agent` router already has `_load_context`,
    which reads scores, gaps, partials, monitor results, policies and evidence for one
    client. Reimplementing that here would mean Mery could reason from a subtly different
    view of the tenant than the /agent endpoints -- and two different answers to "what
    does the agent see" is exactly the drift that makes a copilot untrustworthy.

    Tenant isolation is already guaranteed: `client` was resolved by `_client_for`, which
    filters on `tenant_id`.
    """
    from .agent import _load_context

    return _load_context(db, client, principal)


@router.post("/chat")
def chat(
    body: Dict[str, Any],
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """One question, one answer, persisted to a thread."""
    question = str(body.get("message") or body.get("question") or "").strip()
    if not question:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "a message is required")
    if len(question) > 4000:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "the message is too long")

    client_id = str(body.get("client_id") or "")
    lang = str(body.get("lang") or "")
    conversation_id = str(body.get("conversation_id") or "")

    if conversation_id:
        conv = _conversation_or_404(db, principal, conversation_id)
    else:
        conv = models.AiConversation(
            tenant_id=principal.tenant_id,
            user_id=principal.user.id,
            client_id=client_id,
            title=question[:200],
        )
        db.add(conv)
        db.flush()

    db.add(models.AiMessage(
        tenant_id=principal.tenant_id,
        conversation_id=conv.id,
        role=models.AI_ROLE_USER,
        content=question[:8000],
    ))

    answer = _answer_turn(db, principal, question, client_id, lang)

    db.add(models.AiMessage(
        tenant_id=principal.tenant_id,
        conversation_id=conv.id,
        role=models.AI_ROLE_ASSISTANT,
        content=answer["text"],
        intent=answer["intent"],
        citations=json.dumps(answer["citations"]),
        grounded=bool(answer["grounded"]),
        engine=answer["engine"],
    ))
    conv.updated_at = _dt.datetime.now(_dt.timezone.utc)

    audit(db, principal, "mery.chat", "ai_conversation", conv.id,
          {"intent": answer["intent"], "grounded": answer["grounded"],
           "engine": answer["engine"], "redacted": answer["redacted"]}, request)
    db.commit()

    return {
        "conversation_id": conv.id,
        "text": answer["text"],
        "citations": answer["citations"],
        "intent": answer["intent"],
        "grounded": answer["grounded"],
        "engine": answer["engine"],
        "redacted": answer["redacted"],
    }


@router.post("/chat/stream")
def chat_stream(
    body: Dict[str, Any],
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The same answer, streamed as Server-Sent Events.

    WHY SSE AND NOT A FAKE TYPEWRITER
The answer is produced by a deterministic function, so it is already complete before the
first byte is sent. Streaming it word-by-word would be a cosmetic animation that fakes
latency -- exactly the invented loading state this product must not ship.

What the stream buys is real: the client can render the citations and the grounding flag
BEFORE the prose finishes arriving, and a long answer does not block the connection. The
frames below carry the ACTUAL payload; nothing is padded.

Frame sequence:
  event: meta    -- conversation id, intent, engine, grounded  (so the UI can label)
  event: delta   -- the answer text
  event: sources -- the citation list
  event: done    -- closes the turn
"""
    question = str(body.get("message") or body.get("question") or "").strip()
    if not question:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "a message is required")

    client_id = str(body.get("client_id") or "")
    lang = str(body.get("lang") or "")
    conversation_id = str(body.get("conversation_id") or "")

    if conversation_id:
        conv = _conversation_or_404(db, principal, conversation_id)
    else:
        conv = models.AiConversation(
            tenant_id=principal.tenant_id, user_id=principal.user.id,
            client_id=client_id, title=question[:200],
        )
        db.add(conv)
        db.flush()

    db.add(models.AiMessage(
        tenant_id=principal.tenant_id, conversation_id=conv.id,
        role=models.AI_ROLE_USER, content=question[:8000],
    ))

    answer = _answer_turn(db, principal, question, client_id, lang)

    db.add(models.AiMessage(
        tenant_id=principal.tenant_id, conversation_id=conv.id,
        role=models.AI_ROLE_ASSISTANT, content=answer["text"],
        intent=answer["intent"], citations=json.dumps(answer["citations"]),
        grounded=bool(answer["grounded"]), engine=answer["engine"],
    ))
    conv.updated_at = _dt.datetime.now(_dt.timezone.utc)

    audit(db, principal, "mery.chat.stream", "ai_conversation", conv.id,
          {"intent": answer["intent"], "grounded": answer["grounded"]}, request)
    db.commit()

    # Snapshot every value the stream needs. The generator is iterated AFTER the request's
    # DB session is closed, so touching `conv` inside it would raise DetachedInstanceError
    # -- and a half-written SSE stream is worse than no stream, because the client has
    # already rendered a partial answer.
    stream_conv_id = conv.id
    stream_intent = answer["intent"]
    stream_engine = answer["engine"]
    stream_grounded = bool(answer["grounded"])
    stream_redacted = bool(answer["redacted"])
    stream_text = answer["text"]
    stream_citations = list(answer["citations"])

    def frames():
        def emit(event: str, payload: Dict[str, Any]) -> str:
            return "event: %s\ndata: %s\n\n" % (event, json.dumps(payload))

        yield emit("meta", {
            "conversation_id": stream_conv_id,
            "intent": stream_intent,
            "engine": stream_engine,
            "grounded": stream_grounded,
            "redacted": stream_redacted,
        })
        yield emit("delta", {"text": stream_text})
        yield emit("sources", {"citations": stream_citations})
        yield emit("done", {"ok": True})

    return StreamingResponse(
        frames(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            # nginx buffers SSE by default, which turns a stream into one late blob.
            "X-Accel-Buffering": "no",
        },
    )


# ─────────────────────────────────────────── action proposals (confirm-gated)
#
# THREE ENDPOINTS, ONE ROW BETWEEN THEM.
#   POST /ai/actions/propose  -> writes a `pending` row, mutates nothing
#   POST /ai/actions/{id}/confirm -> executes once, transitions the row
#   POST /ai/actions/{id}/cancel  -> discards it
#
# Why not one endpoint with a `confirmed` flag: a flag is a value the CLIENT supplies, so a
# caller could skip the human entirely. A status transition on a server-owned row cannot
# be forged by the request body.

@router.get("/actions")
def list_actions(principal: Principal = Depends(get_principal)):
    """What Mery is permitted to propose. Published so a customer can audit the capability."""
    _ = principal
    return {
        "actions": mery_actions.action_catalogue(),
        "ttl_minutes": mery_actions.PROPOSAL_TTL_MINUTES,
        "note": (
            "Mery can only PROPOSE these. Nothing is created until a signed-in user "
            "confirms, and a proposal expires."
        ),
    }


@router.post("/actions/propose")
def propose_action(
    body: Dict[str, Any],
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Record a proposal. DOES NOT CREATE ANYTHING.

    `require_write` rather than `get_principal`: a read-only auditor must not even be able
    to queue a mutation for someone else to click.
    """
    action_type = str(body.get("action_type") or "").strip()
    payload = body.get("payload") or {}
    if not isinstance(payload, dict):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "payload must be an object")

    client_id = str(body.get("client_id") or "")
    if not client_id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "a workspace is required")
    # Resolve through the tenant-scoped helper: a client id from another tenant is a 404
    # rather than a proposal that will fail confusingly at confirm time.
    if _client_for(db, principal, client_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "workspace not found")

    try:
        row = mery_actions.propose(
            db, principal, action_type, payload,
            client_id=client_id,
            conversation_id=str(body.get("conversation_id") or ""),
        )
    except mery_actions.ActionError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    audit(db, principal, "mery.action.proposed", "ai_action_proposal", row.id,
          {"action_type": action_type}, request)
    db.commit()
    return mery_actions.describe(row)


@router.post("/actions/{proposal_id}/confirm")
def confirm_action(
    proposal_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Execute a pending proposal exactly once.

    409 for an already-decided or expired proposal: the request was well-formed, the state
    forbids it. That distinction matters to the UI, which should say "already approved" or
    "expired" rather than "bad request".
    """
    try:
        row, created_id = mery_actions.confirm(db, principal, proposal_id, request)
    except mery_actions.ActionError as exc:
        msg = str(exc)
        code = (
            status.HTTP_404_NOT_FOUND if "not found" in msg
            else status.HTTP_409_CONFLICT
        )
        if code == status.HTTP_409_CONFLICT and "could not be completed" in msg:
            # The row is already marked failed; a 422 tells the UI the payload was the
            # problem rather than the state.
            code = status.HTTP_422_UNPROCESSABLE_ENTITY
        raise HTTPException(code, msg)

    audit(db, principal, "mery.action.confirmed", "ai_action_proposal", row.id,
          {"action_type": row.action_type, "created_id": created_id}, request)
    db.commit()
    return {**mery_actions.describe(row), "created_id": created_id}


@router.post("/actions/{proposal_id}/cancel")
def cancel_action(
    proposal_id: str,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Discard a proposal. Harmless if already decided."""
    try:
        row = mery_actions.cancel(db, principal, proposal_id)
    except mery_actions.ActionError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc))
    audit(db, principal, "mery.action.cancelled", "ai_action_proposal", row.id, {}, request)
    db.commit()
    return mery_actions.describe(row)


@router.get("/actions/{proposal_id}")
def get_action(
    proposal_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """One proposal, scoped to this tenant AND this user."""
    row = db.execute(
        select(models.AiActionProposal).where(
            models.AiActionProposal.id == proposal_id,
            models.AiActionProposal.tenant_id == principal.tenant_id,
            models.AiActionProposal.user_id == principal.user.id,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "proposal not found")
    return mery_actions.describe(row)


@router.get("/guardrails")
def guardrails(principal: Principal = Depends(get_principal)):
    """What Mery will refuse, published so a customer can hold us to it."""
    _ = principal
    return {
        "cannot": mery.describe()["cannot"],
        "approval_required_for": mery.describe()["approval_required_for"],
        "grounding": (
            "Answers are produced from your workspace's stored assessments, evidence and "
            "framework data. A language model may reword an answer but may not add a fact, "
            "change a number, or alter a citation."
        ),
    }
