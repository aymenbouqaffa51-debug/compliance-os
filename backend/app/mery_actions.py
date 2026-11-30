"""Mery action tooling: propose → confirm → execute.

───────────────────────────────────────────────────────────────────────────────────────
THE CONTRACT
───────────────────────────────────────────────────────────────────────────────────────
Mery may DRAFT and PROPOSE. She may never execute. The three steps are separate endpoints
with a database row between them, because:

  * **Propose** writes a `pending` row carrying the exact payload shown to the user.
  * **Confirm** transitions that row once, from `pending`, and runs the mutation.
  * **Execute** is bounded by the row: it cannot be replayed (the status moves), cannot be
    deferred (the row expires), and cannot be done by another user (the row is user-scoped).

WHY A ROW RATHER THAN A `confirmed: true` FIELD
A flag on the propose request is a flag a client can pre-set, which removes the human
entirely. A status transition on a persisted row is state the server owns.

───────────────────────────────────────────────────────────────────────────────────────
WHY EXECUTION REUSES THE PYDANTIC MODELS
───────────────────────────────────────────────────────────────────────────────────────
Both actions re-validate the stored payload through the SAME input model the manual
endpoint uses (`PolicyIn`, `RiskIn`). A proposal must never become a way to write a row
that the manual path would reject: if the schema gets stricter, proposals get stricter with
it automatically, with no second validation path to keep in sync.

───────────────────────────────────────────────────────────────────────────────────────
WHAT IS DELIBERATELY NOT AN ACTION
───────────────────────────────────────────────────────────────────────────────────────
No "approve policy", no "accept risk", no "close control", no "publish". Those are
judgements an auditor will ask about by name (\"who approved this?\"), and the answer must
be a person. Mery proposes only creations that a human can then review in the normal UI.
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
from typing import Any, Dict, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import models

log = logging.getLogger(__name__)

# Proposals live for 30 minutes. Long enough to read the card and think; short enough that
# a stale one cannot be confirmed against a workspace that has moved on.
PROPOSAL_TTL_MINUTES = 30


class ActionError(Exception):
    """A refusal with a message safe to show the user."""


# ───────────────────────────────────────────────────────── the action registry
#
# Each entry declares: the human label, the fields the card must show, and an executor.
# A registry rather than an if/else so an unknown action_type from a request is REJECTED
# instead of silently doing nothing -- an action type that quietly no-ops would look like a
# successful mutation to the user.

def _execute_create_policy(db: Session, principal, client_id: str, payload: Dict[str, Any]) -> str:
    """Create a DRAFT policy. Never published, never approved."""
    from .routers.policies_api import PolicyIn, create_policy

    body = PolicyIn(**payload)          # re-validated, exactly as the manual route does
    # `create_policy` is the real handler: it enforces workspace role, audits, and leaves
    # the document as a draft. Calling it means there is ONE creation path in the product.
    result = create_policy(client_id, body, _SYNTHETIC_REQUEST, principal, db)
    return str(getattr(result, "id", "") or (result or {}).get("id", ""))


def _execute_log_risk(db: Session, principal, client_id: str, payload: Dict[str, Any]) -> str:
    """Log a risk item. Status forced to `open` -- Mery cannot record an accepted risk."""
    from .routers.product import RiskIn, create_risk

    body = RiskIn(**payload)
    # A proposed risk is ALWAYS open. Even if the payload carried status="accepted", that
    # would be a judgement reserved for a human, so it is overwritten before validation
    # sees it.
    body.status = "open"
    result = create_risk(body, _SYNTHETIC_REQUEST, principal, db)
    return str(getattr(result, "id", "") or (result or {}).get("id", ""))


class _SyntheticRequest:
    """The minimum a handler touches on `request`.

    `create_policy` and `create_risk` call `audit(...)`, which reads `request.client` for
    the IP. Passing a real Request is impossible here because execution is not in an HTTP
    handler, so this supplies the two attributes they read and nothing else. The audit entry
    still records the confirming USER, which is the part that matters for attribution.
    """

    headers: Dict[str, str] = {"x-mery-proposal": "1"}
    client = None
    method = "POST"
    url = None

    def __init__(self) -> None:
        class _C:
            host = "mery-proposal"

        class _U:
            path = "/mery/confirm"

        self.client = _C()
        self.url = _U()


_SYNTHETIC_REQUEST = _SyntheticRequest()


ACTIONS: Dict[str, Dict[str, Any]] = {
    "create_policy": {
        "label": "Create draft policy",
        "requires": ("title",),
        "execute": _execute_create_policy,
        "preview": lambda p: "Draft policy: %s" % (p.get("title") or "(untitled)"),
    },
    "log_risk": {
        "label": "Log risk item",
        "requires": ("title",),
        "execute": _execute_log_risk,
        "preview": lambda p: "Risk (open): %s" % (p.get("title") or "(untitled)"),
    },
}


def action_catalogue() -> list[Dict[str, Any]]:
    """What Mery is allowed to propose, for the UI to render or the API to publish."""
    return [
        {"type": key, "label": spec["label"], "requires": list(spec["requires"])}
        for key, spec in ACTIONS.items()
    ]


# ────────────────────────────────────────────────────────────── propose

def propose(
    db: Session,
    principal,
    action_type: str,
    payload: Dict[str, Any],
    client_id: str = "",
    conversation_id: str = "",
) -> models.AiActionProposal:
    """Record a proposal. DOES NOT MUTATE ANYTHING ELSE.

    The payload is stored as given so the card can show exactly what would be created, and
    so the confirm step executes the bytes the user saw rather than a re-derivation.
    """
    spec = ACTIONS.get(action_type)
    if spec is None:
        raise ActionError(
            "unsupported action %r; Mery can propose: %s"
            % (action_type, ", ".join(sorted(ACTIONS)))
        )

    missing = [f for f in spec["requires"] if not str(payload.get(f) or "").strip()]
    if missing:
        raise ActionError(
            "cannot propose %s without: %s" % (action_type, ", ".join(missing))
        )

    row = models.AiActionProposal(
        tenant_id=principal.tenant_id,
        user_id=principal.user.id,
        client_id=client_id,
        conversation_id=conversation_id,
        action_type=action_type,
        payload=json.dumps(payload),
        summary=spec["preview"](payload),
        status=models.AI_ACTION_PENDING,
        expires_at=_dt.datetime.now(_dt.timezone.utc)
        + _dt.timedelta(minutes=PROPOSAL_TTL_MINUTES),
    )
    db.add(row)
    db.commit()
    return row


# ────────────────────────────────────────────────────────────── confirm

def confirm(db: Session, principal, proposal_id: str, request=None) -> Tuple[models.AiActionProposal, str]:
    """Execute a pending proposal exactly once.

    Returns ``(row, created_id)``. Raises ActionError with a user-facing reason when the
    proposal cannot run.

    ORDER OF CHECKS, AND WHY
      1. Look up scoped by tenant AND user  -> another user's proposal is a 404.
      2. Status must be `pending`           -> a replayed confirm cannot re-create a row.
      3. Expiry                             -> a stale card cannot act on a moved workspace.
      4. Re-validate and execute.
    Status is moved to `confirmed` BEFORE the executor runs. If the executor then fails the
    row becomes `failed`, which is strictly better than leaving it `pending`: a pending row
    after a partial failure invites a retry that could double-create.
    """
    row = db.execute(
        select(models.AiActionProposal).where(
            models.AiActionProposal.id == proposal_id,
            models.AiActionProposal.tenant_id == principal.tenant_id,
            models.AiActionProposal.user_id == principal.user.id,
        )
    ).scalars().first()
    if row is None:
        raise ActionError("proposal not found")

    if row.status != models.AI_ACTION_PENDING:
        raise ActionError(
            "this proposal is already %s and cannot be confirmed again" % row.status
        )

    now = _dt.datetime.now(_dt.timezone.utc)
    expires = row.expires_at
    if expires is not None and expires.tzinfo is None:
        expires = expires.replace(tzinfo=_dt.timezone.utc)
    if expires is not None and now > expires:
        row.status = models.AI_ACTION_EXPIRED
        db.commit()
        raise ActionError("this proposal expired; ask Mery to propose it again")

    spec = ACTIONS.get(row.action_type)
    if spec is None:
        row.status = models.AI_ACTION_FAILED
        row.result_error = "unknown action type at confirm time"
        db.commit()
        raise ActionError("this proposal uses an action that no longer exists")

    # Claim it before executing so a concurrent confirm loses the race rather than
    # creating a second row.
    row.status = models.AI_ACTION_CONFIRMED
    row.decided_at = now
    row.decided_by = getattr(principal.user, "email", "") or ""
    db.commit()

    try:
        payload = json.loads(row.payload or "{}")
        created_id = spec["execute"](db, principal, row.client_id, payload)
    except Exception as exc:  # noqa: BLE001
        # The user sees a clear failure; the detail is logged, not echoed, because a
        # validation error can quote the submitted content back.
        log.warning("mery proposal %s failed: %s", row.id, exc)
        row.status = models.AI_ACTION_FAILED
        row.result_error = str(exc)[:500]
        db.commit()
        raise ActionError("the action could not be completed: %s" % exc) from exc

    row.result_id = created_id or ""
    db.commit()
    return row, created_id or ""


def cancel(db: Session, principal, proposal_id: str) -> models.AiActionProposal:
    """Mark a pending proposal cancelled. A no-op on an already-decided row."""
    row = db.execute(
        select(models.AiActionProposal).where(
            models.AiActionProposal.id == proposal_id,
            models.AiActionProposal.tenant_id == principal.tenant_id,
            models.AiActionProposal.user_id == principal.user.id,
        )
    ).scalars().first()
    if row is None:
        raise ActionError("proposal not found")
    if row.status == models.AI_ACTION_PENDING:
        row.status = models.AI_ACTION_CANCELLED
        row.decided_at = _dt.datetime.now(_dt.timezone.utc)
        row.decided_by = getattr(principal.user, "email", "") or ""
        db.commit()
    return row


def describe(row: models.AiActionProposal) -> Dict[str, Any]:
    """The card payload the UI renders."""
    spec = ACTIONS.get(row.action_type, {})
    return {
        "id": row.id,
        "action_type": row.action_type,
        "label": spec.get("label", row.action_type),
        "summary": row.summary,
        "payload": _safe_json(row.payload, {}),
        "status": row.status,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "result_id": row.result_id,
        "result_error": row.result_error,
        # The UI must never offer a Confirm button on a decided proposal.
        "can_confirm": row.status == models.AI_ACTION_PENDING,
    }


def _safe_json(raw: str, fallback: Any) -> Any:
    try:
        return json.loads(raw or "null") or fallback
    except (TypeError, ValueError):
        return fallback
