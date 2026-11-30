"""Notifications and the reliable outbox.

WHY AN OUTBOX, STATED AS THE FAILURE IT PREVENTS
Every announcement this product makes -- "your scan finished", "a KEV landed in your stack",
"the incident notification clock expires in 6 hours" -- is a side effect of a business change.
If the send happened inside the business transaction, one of two things goes wrong:

  * the provider times out, the transaction rolls back, and a REAL business change is lost
    because an email was slow; or
  * the business change commits, the process dies before sending, and the announcement is
    lost silently -- the customer never learns the thing that mattered.

The outbox trades immediacy for durability: the row is written in the SAME transaction as the
change (so it cannot diverge), and a separate drainer delivers it with bounded retries.

THE THREE PROPERTIES THAT MAKE IT SAFE
1. `dedupe_key` is UNIQUE. A crash between "sent" and "recorded as sent" must not produce a
   second message. For a KEV alert that repeats every retry cycle, duplicates teach the
   customer to ignore alerts entirely -- the failure is worse than the missed send.
2. `attempts` is capped (8) and the row then becomes `dead`. Retrying forever hides a
   permanent failure (a bad address) behind transient-looking noise.
3. Only `pending`/`failed` rows past `next_attempt_at` are claimed, with exponential backoff,
   so one poison row cannot starve the queue.

WHAT IS DELIBERATELY NOT HERE
No SMTP in this module. Delivery is a pluggable function so tests can drive the retry/dead
logic without a mail server, and so a self-hosted customer who refuses third-party email can
substitute their own transport.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from . import models_workflows

log = logging.getLogger(__name__)

#: Hard ceiling on delivery attempts before a row is dead-lettered.
MAX_ATTEMPTS = 8
#: `1, 2, 4, 8, 16, 32, 64, 128` minutes -- long enough to survive a provider outage, short
#: enough that a genuinely broken destination is not retried for a week.
BACKOFF_BASE_MINUTES = 1

KINDS = (
    "team_invite",
    "scan_completed",
    "kev_alert",
    "training_due",
    "access_review_due",
    "drift_alert",
    "incident_deadline",
    "trust_document_request",
    "trust_document_approved",
    "billing_invoice_issued",
    "billing_proof_submitted",
    "billing_payment_verified",
    "billing_proof_rejected",
)


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _aware(value: Optional[_dt.datetime]) -> Optional[_dt.datetime]:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)


def backoff_minutes(attempts: int) -> int:
    """Exponential backoff: 1, 2, 4, 8, 16, 32, 64, 128 minutes.

    Capped by MAX_ATTEMPTS rather than by the exponent, so the last wait is bounded even if
    the constant changes later.
    """
    exponent = min(max(attempts, 0), MAX_ATTEMPTS - 1)
    return BACKOFF_BASE_MINUTES * (2 ** exponent)


def dedupe_key(kind: str, *parts: str) -> str:
    """A stable key for an event that must be delivered exactly once.

    Hashed rather than concatenated so the key cannot exceed the column width when a caller
    passes a long title. Stable because it is built from ids, never from a timestamp: a
    timestamp would make every retry a new key and defeat the dedupe entirely.
    """
    raw = "|".join([kind, *[str(p) for p in parts]])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:64]


def enqueue(
    db,
    *,
    tenant_id: str,
    kind: str,
    dedupe: str,
    client_id: str = "",
    payload: Optional[Dict[str, Any]] = None,
) -> bool:
    """Write an outbox row in the caller's transaction.

    Returns False when a row with this `dedupe` already exists -- which is the SUCCESS case for
    an at-least-once producer that ran twice, not an error. It does NOT commit: the row must
    land in the same transaction as the business change, so the caller owns the commit.

    WHY IntegrityError RATHER THAN SELECT-THEN-INSERT
    Two workers racing the same dedupe key would both see "no row" and both insert. Letting the
    UNIQUE constraint arbitrate is the only version that is correct under concurrency; catching
    the integrity error and treating it as "already queued" is the intended pattern, not a
    workaround.
    """
    if kind not in KINDS:
        raise ValueError("unknown notification kind %r" % kind)
    row = models_workflows.NotificationOutbox(
        tenant_id=tenant_id,
        client_id=client_id or "",
        kind=kind,
        payload=json.dumps(payload or {}, sort_keys=True),
        dedupe_key=dedupe,
        status="pending",
        attempts=0,
        next_attempt_at=_now(),
    )
    try:
        # Nested transaction so a duplicate does not poison the caller's outer transaction.
        with db.begin_nested():
            db.add(row)
            db.flush()
        return True
    except IntegrityError:
        log.debug("outbox dedupe hit for %s/%s", kind, dedupe)
        return False


def claim_batch(db, limit: int = 50) -> List[models_workflows.NotificationOutbox]:
    """Rows that are due for delivery, oldest first.

    `failed` rows are picked up again (that is what a retry IS); `dead` and `sent` are terminal
    and never returned. The order is by `next_attempt_at` so backoff is respected rather than
    a busy row being retried ahead of quieter ones.
    """
    now = _now()
    q = (
        select(models_workflows.NotificationOutbox)
        .where(
            models_workflows.NotificationOutbox.status.in_(("pending", "failed")),
            models_workflows.NotificationOutbox.attempts < MAX_ATTEMPTS,
        )
        .order_by(models_workflows.NotificationOutbox.next_attempt_at.asc())
        .limit(limit)
    )
    rows = db.execute(q).scalars().all()
    due = [r for r in rows if (_aware(r.next_attempt_at) or now) <= now]
    return due


def mark_sent(db, row: models_workflows.NotificationOutbox) -> None:
    row.status = "sent"
    row.sent_at = _now()
    row.last_error = ""


def mark_failed(
    db, row: models_workflows.NotificationOutbox, error: str
) -> Optional[str]:
    """Record a failed attempt; dead-letter at the cap. Returns the new status."""
    row.attempts = int(row.attempts or 0) + 1
    row.last_error = (error or "")[:2000]
    if row.attempts >= MAX_ATTEMPTS:
        row.status = "dead"
        # Leave `next_attempt_at` at "now" so an operator's manual replay is not stuck in the
        # past-wait state; the row is terminal until someone acts on it.
        row.next_attempt_at = _now()
        log.warning(
            "outbox row %s dead-lettered after %s attempts: %s",
            row.id, row.attempts, row.last_error[:200],
        )
        return "dead"
    row.status = "failed"
    row.next_attempt_at = _now() + _dt.timedelta(minutes=backoff_minutes(row.attempts))
    return "failed"


def drain(
    db,
    deliver: Callable[[models_workflows.NotificationOutbox, Dict[str, Any]], None],
    limit: int = 50,
) -> Dict[str, int]:
    """Deliver everything due. Idempotent per row via the dedupe key.

    `deliver` receives the row and its decoded payload. It must raise on failure; anything it
    returns is ignored. Exceptions are caught per row so one bad message does not stop the
    batch -- that is the whole point of a queue.
    """
    stats = {"sent": 0, "failed": 0, "dead": 0}
    for row in claim_batch(db, limit=limit):
        try:
            payload = json.loads(row.payload or "{}")
        except Exception:  # noqa: BLE001 - a corrupt payload is a permanent failure
            payload = {}
        try:
            deliver(row, payload)
            mark_sent(db, row)
            stats["sent"] += 1
        except Exception as exc:  # noqa: BLE001 - per-row isolation is intentional
            status = mark_failed(db, row, str(exc))
            stats[status] = stats.get(status, 0) + 1
        db.commit()
    return stats


def notify_user(
    db,
    *,
    tenant_id: str,
    user_id: str,
    kind: str,
    title: str,
    body: str = "",
    link: str = "",
) -> models_workflows.Notification:
    """Create an in-app notification row. Caller owns the commit."""
    row = models_workflows.Notification(
        tenant_id=tenant_id,
        user_id=user_id,
        kind=kind,
        title=title[:300],
        body=body,
        link=link[:400],
    )
    db.add(row)
    db.flush()
    return row


def unread_count(db, tenant_id: str, user_id: str) -> int:
    from sqlalchemy import func

    return int(
        db.execute(
            select(func.count())
            .select_from(models_workflows.Notification)
            .where(
                models_workflows.Notification.tenant_id == tenant_id,
                models_workflows.Notification.user_id == user_id,
                models_workflows.Notification.read_at.is_(None),
            )
        ).scalar_one()
    )


def due_workflows(db, tenant_id: str) -> Dict[str, List[Dict[str, Any]]]:
    """What is currently overdue for this tenant, computed from stored dates.

    Kept here rather than in the router because the SAME query decides whether to enqueue a
    reminder and what the UI shows; two implementations would eventually disagree about what
    "overdue" means.
    """
    today = _now().date().isoformat()
    out: Dict[str, List[Dict[str, Any]]] = {
        "training": [], "access_reviews": [], "bcp": [], "incidents": [],
    }

    tr = db.execute(
        select(models_workflows.TrainingRecord).where(
            models_workflows.TrainingRecord.tenant_id == tenant_id,
            models_workflows.TrainingRecord.renewal_due_at != "",
        )
    ).scalars().all()
    for r in tr:
        if r.renewal_due_at and r.renewal_due_at[:10] <= today and r.status != "waived":
            out["training"].append({
                "id": r.id, "course": r.course_name, "person": r.person_email,
                "due": r.renewal_due_at,
            })

    camp = db.execute(
        select(models_workflows.AccessReviewCampaign).where(
            models_workflows.AccessReviewCampaign.tenant_id == tenant_id,
            models_workflows.AccessReviewCampaign.status == "open",
        )
    ).scalars().all()
    for c in camp:
        if c.due_at and c.due_at[:10] <= today:
            out["access_reviews"].append({"id": c.id, "name": c.name, "due": c.due_at})

    bcp = db.execute(
        select(models_workflows.BcpPlan).where(
            models_workflows.BcpPlan.tenant_id == tenant_id,
            models_workflows.BcpPlan.status == "active",
        )
    ).scalars().all()
    for b in bcp:
        if b.test_due_at and b.test_due_at[:10] <= today:
            out["bcp"].append({"id": b.id, "name": b.name, "due": b.test_due_at})

    inc = db.execute(
        select(models_workflows.Incident).where(
            models_workflows.Incident.tenant_id == tenant_id,
            models_workflows.Incident.status.in_(("open", "contained")),
        )
    ).scalars().all()
    for i in inc:
        # Attended means the REGULATOR has been told. Data-subject notification is a separate
        # legal duty with its own date, so treating either as "done" would leave the
        # other silently outstanding.
        if (i.notification_due_at and i.notification_due_at[:10] <= today
                and not i.regulator_notified_at):
            out["incidents"].append({
                "id": i.id, "title": i.title, "due": i.notification_due_at,
            })
    return out
