"""Per-check cadence scheduling (2d).

THE PROBLEM THIS SOLVES
Before this, continuous monitoring was one sweep every 6 hours over every integration. Two
consequences, both bad:

  * a check whose subject changes hourly (a public S3 bucket) was re-evaluated every 6h -- fine;
  * a check whose subject changes yearly (an approved policy) was ALSO re-evaluated every 6h,
    which is pure noise that teaches operators to ignore results; and
  * nothing at all was re-evaluated between sweeps, so a drift that appeared 20 minutes after a
    sweep was invisible for almost six hours.

A per-check `cadence_days` makes the sweep interval a property of what is being observed. The
beat task runs every 15 minutes and only touches checks that are actually due.

WHAT COUNTS AS DRIFT
A check that was `pass` and is now `fail`. That is the only transition that justifies an alert.
`unknown -> fail` is NOT drift: the previous state was "we cannot see this", and alerting on it
would fire for every newly-connected integration on its first run. `fail -> fail` is not drift
either -- it is the same known problem, and re-alerting every cadence is how a queue becomes
ignored.
"""

from __future__ import annotations

import datetime as _dt
import logging
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select

from . import models_workflows, notify

log = logging.getLogger(__name__)

#: Only these transitions are reported. Ordered by what an operator must act on.
DRIFT_TRANSITIONS = (("pass", "fail"),)


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _aware(value: Optional[_dt.datetime]) -> Optional[_dt.datetime]:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)


def is_due(
    last_checked_at: Optional[_dt.datetime], cadence_days: int, now: Optional[_dt.datetime] = None
) -> bool:
    """Whether a check must be re-evaluated now.

    `cadence_days == 0` means "every sweep", which is how an urgent check opts in to the
    fastest interval the beat provides rather than a special case in the caller.
    A check that has NEVER run is always due -- otherwise a new integration would never be
    evaluated at all, because "last checked" does not exist to be stale.
    """
    if last_checked_at is None:
        return True
    if cadence_days <= 0:
        return True
    now = now or _now()
    elapsed = now - _aware(last_checked_at)
    return elapsed >= _dt.timedelta(days=cadence_days)


def due_checks(
    db,
    *,
    tenant_id: str,
    client_id: str,
    checks: List[Any],
    now: Optional[_dt.datetime] = None,
) -> List[Any]:
    """The subset of `checks` that are due for this (tenant, client).

    ONE QUERY, NOT ONE PER CHECK. With 369 check definitions and N customers, a per-check
    SELECT is 369 round trips per sweep. The state rows are fetched in a single query and
    joined in memory against the definition list.
    """
    states = db.execute(
        select(models_workflows.CheckScheduleState).where(
            models_workflows.CheckScheduleState.tenant_id == tenant_id,
            models_workflows.CheckScheduleState.client_id == client_id,
        )
    ).scalars().all()
    by_id = {s.check_id: s for s in states}

    out = []
    for chk in checks:
        st = by_id.get(chk.id)
        cadence = st.cadence_days if st is not None else chk.cadence_days
        last = st.last_checked_at if st is not None else None
        if is_due(last, cadence, now=now):
            out.append(chk)
    return out


def _state_row(db, tenant_id: str, client_id: str, check_id: str):
    row = db.execute(
        select(models_workflows.CheckScheduleState).where(
            models_workflows.CheckScheduleState.tenant_id == tenant_id,
            models_workflows.CheckScheduleState.client_id == client_id,
            models_workflows.CheckScheduleState.check_id == check_id,
        )
    ).scalars().first()
    if row is None:
        row = models_workflows.CheckScheduleState(
            tenant_id=tenant_id, client_id=client_id, check_id=check_id
        )
        db.add(row)
    return row


def record_outcome(
    db,
    *,
    tenant_id: str,
    client_id: str,
    check_id: str,
    outcome: str,
    cadence_days: int = 30,
    now: Optional[_dt.datetime] = None,
) -> Tuple[str, bool]:
    """Persist one check outcome. Returns `(previous_outcome, drifted)`.

    The caller decides what to do about drift; this function only reports it, so the alerting
    policy stays in one place (`sweep_client`) rather than being duplicated per caller.
    """
    row = _state_row(db, tenant_id, client_id, check_id)
    previous = row.last_outcome or ""
    drifted = (previous, outcome) in DRIFT_TRANSITIONS
    row.last_outcome = outcome
    row.last_checked_at = now or _now()
    row.cadence_days = int(cadence_days)
    row.updated_at = _now()
    return previous, drifted


def sweep_client(db, *, tenant_id: str, client_id: str, checks: List[Any], evaluate) -> Dict[str, int]:
    """Re-evaluate the due checks for one client and enqueue drift alerts.

    `evaluate(check) -> outcome` is injected so this function can be driven by the real
    collector in production and by a stub in tests without either knowing about the other.

    DRIFT ALERTS ARE DEDUPED PER (check, client, day). A regression that persists for a week
    must not produce 96 identical outbox rows (one per 15-minute sweep) -- the operator would
    see the first and treat the rest as noise. The dedupe key therefore includes the date, so
    the reminder re-fires daily while the condition holds, and stops when it clears.
    """
    stats = {"due": 0, "evaluated": 0, "drifted": 0, "alerts": 0}
    due = due_checks(db, tenant_id=tenant_id, client_id=client_id, checks=checks)
    stats["due"] = len(due)
    today = _now().date().isoformat()

    for chk in due:
        try:
            outcome = evaluate(chk)
        except Exception as exc:  # noqa: BLE001 - one bad check must not stop the sweep
            log.warning("check %s raised: %s", chk.id, exc)
            outcome = "unknown"
        previous, drifted = record_outcome(
            db,
            tenant_id=tenant_id,
            client_id=client_id,
            check_id=chk.id,
            outcome=outcome,
            cadence_days=getattr(chk, "cadence_days", 30),
        )
        stats["evaluated"] += 1
        if drifted:
            stats["drifted"] += 1
            queued = notify.enqueue(
                db,
                tenant_id=tenant_id,
                client_id=client_id,
                kind="drift_alert",
                dedupe=notify.dedupe_key("drift_alert", client_id, chk.id, today),
                payload={
                    "check_id": chk.id,
                    "title": getattr(chk, "title", chk.id),
                    "severity": getattr(chk, "severity", "medium"),
                    "previous": previous,
                    "outcome": outcome,
                    "date": today,
                },
            )
            if queued:
                stats["alerts"] += 1
    db.commit()
    return stats
