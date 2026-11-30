"""Onboarding funnel: record steps, then measure where signups actually stop.

WHY THIS MODULE EXISTS
Registration already creates a tenant, a workspace and a first user, so the onboarding PATH
was built. What did not exist was any record of how far a real signup got before abandoning --
which means "onboarding is fine" was a belief, not a measurement. Every screen could render
perfectly and still lose 80% of users at the first integration.

TWO DESIGN CONSTRAINTS, BOTH FROM THE PRODUCT'S OWN POSITIONING
1. NO THIRD-PARTY BEACON. This is sold to banks and to Moroccan entities under Law 09-08.
   Shipping signup behaviour to an external analytics service would be a processor disclosure
   nobody asked for, and self-hosted customers often forbid it outright. Events are stored in
   the customer's own database.
2. A CLOSED STEP SET. Free-form event names become uncountable within a month ("connected_aws",
   "aws_connected", "aws connect"). STEPS is the contract; anything else is rejected.

WHAT IS DELIBERATELY NOT STORED
No email bodies, no request bodies, no IP addresses, no free text. `properties` is for small
scalars a funnel needs (provider name, plan id). A funnel that quietly becomes a PII store is
the classic way product analytics turns into a compliance liability.
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

#: The onboarding steps, in order. Order matters: the funnel is reported against this list so
#: a step that is skipped shows as a drop, not as absent data.
STEPS: Tuple[str, ...] = (
    # `signup_started` is deliberately ABSENT: the register endpoint only observes a completed
    # signup, and inventing a "started" event would make every next-step pointer unresolvable.
    "signup_completed",
    "email_verified",
    "workspace_created",
    "integration_connected",
    "scan_started",
    "first_evidence",
    "first_finding",
)

#: Steps that a NEW tenant is expected to reach inside the first session for the product to
#: demonstrate value. Used by `activation_summary`.
ACTIVATION_STEPS: Tuple[str, ...] = (
    "email_verified",
    "integration_connected",
    "scan_started",
)


def record(
    db,
    models_module,
    *,
    tenant_id: str,
    event: str,
    client_id: str = "",
    user_id: str = "",
    properties: Optional[Dict[str, Any]] = None,
) -> bool:
    """Record one step. Returns False when the event name is not in the closed set.

    WHY IT NEVER RAISES
    Telemetry must not be able to break a signup. If the insert fails, the user still gets
    their account; the loss is one funnel data point, which is strictly better than a 500 on
    the registration path. The failure is logged so a silent stop is still visible.
    """
    if event not in STEPS:
        log.warning("product_event rejected: %r is not in the closed step set", event)
        return False
    safe: Dict[str, Any] = {}
    for key, value in (properties or {}).items():
        # Only small scalars. A dict or list here is how a funnel becomes an arbitrary
        # data store, so it is flattened away rather than serialised.
        if isinstance(value, (str, int, float, bool)) and len(str(value)) <= 200:
            safe[str(key)[:40]] = value
    try:
        db.add(
            models_module.ProductEvent(
                tenant_id=tenant_id,
                client_id=client_id or "",
                user_id=user_id or "",
                event=event,
                properties_json=json.dumps(safe, sort_keys=True),
            )
        )
        db.flush()
        return True
    except Exception as exc:  # noqa: BLE001 - telemetry must never break the caller
        log.warning("product_event insert failed for %r: %s", event, exc)
        return False


def funnel(db, models_module, *, since: Optional[_dt.datetime] = None,
           tenant_id: str = "") -> Dict[str, Any]:
    """Step-by-step counts with conversion, over a window.

    Counts are DISTINCT TENANTS per step, not event rows. A tenant that connects two
    integrations once is one step forward; counting rows would make the conversion rate rise
    simply because an active customer used the feature more, which is the opposite of what a
    funnel should say.
    """
    if since is None:
        since = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=30)

    ev = models_module.ProductEvent
    q = db.query(ev.tenant_id, ev.event).filter(ev.occurred_at >= since)
    if tenant_id:
        q = q.filter(ev.tenant_id == tenant_id)

    per_step: Dict[str, set] = {step: set() for step in STEPS}
    for tid, event in q.all():
        if event in per_step:
            per_step[event].add(tid)

    steps: List[Dict[str, Any]] = []
    previous: Optional[int] = None
    for step in STEPS:
        count = len(per_step[step])
        # Conversion is against the PREVIOUS step, not against signups: at step 5 the useful
        # question is "of those who verified, how many connected something", and blending
        # that with signup volume hides the cliff.
        conversion = None
        if previous is not None:
            conversion = round(count / previous, 4) if previous else None
        steps.append({
            "step": step,
            "tenants": count,
            "conversion_from_previous": conversion,
        })
        previous = count

    return {
        "since": since.isoformat(),
        "steps": steps,
        "scoped_to_tenant": bool(tenant_id),
    }


def activation_summary(db, models_module, *, within_hours: int = 24) -> Dict[str, Any]:
    """How many tenants reached the activation steps inside the first N hours.

    Time-boxed on purpose: an integration connected on day 40 does not mean onboarding works,
    it means persistence. The number that predicts retention is the first-session one.
    """
    now = _dt.datetime.now(_dt.timezone.utc)
    horizon = now - _dt.timedelta(hours=within_hours)
    ev = models_module.ProductEvent

    signups = {
        tid for (tid,) in db.query(ev.tenant_id)
        .filter(ev.event == "signup_completed")
        .all()
    }
    if not signups:
        return {"window_hours": within_hours, "signups": 0, "steps": {},
                "note": "no signups recorded in this installation yet"}

    out: Dict[str, int] = {}
    for step in ACTIVATION_STEPS:
        out[step] = len({
            tid for (tid,) in db.query(ev.tenant_id)
            .filter(ev.event == step, ev.occurred_at >= horizon)
            .all()
        })
    return {
        "window_hours": within_hours,
        "signups": len(signups),
        "steps": out,
    }
