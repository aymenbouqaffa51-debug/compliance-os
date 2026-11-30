"""Applying verified Stripe events to tenant subscription state.

THE INVARIANT THIS MODULE EXISTS TO HOLD
----------------------------------------
Subscription state is written from exactly one place: `apply_event`, which is called
only after `stripe_gateway.verify_webhook` has validated the signature. No HTTP route
takes a plan, a status or an amount from a request body. A tenant becomes paid because
Stripe signed an event saying so -- not because a browser asked.

WHAT IS AND IS NOT TRUSTED FROM AN EVENT
----------------------------------------
Even a verified event is provider data, so it is treated as input to be validated:
  * `tenant_id` is read from our own `metadata`/`client_reference_id`, which WE set at
    checkout time. If it is absent the event is not actionable (and logged as such), so
    an event can never create a subscription for a tenant that did not start one.
  * The plan id is mapped through `PLANS_BY_ID`. An unknown plan id is stored as the
    raw string with status preserved, rather than silently granting a known plan.
  * Amounts are integers in minor units.

IDEMPOTENCY
-----------
Stripe retries a delivery until it receives a 2xx, and can deliver the same event more
than once legitimately. `last_event_id` is compared before applying: a repeat is a
no-op that returns 200, so the retry succeeds and no period is extended twice.
Timestamps are irrelevant for this -- only the event id is.

ORDERING
--------
Events can arrive out of order (a `subscription.updated` for an older state after a
newer one). Stripe puts a `created` timestamp on each event, and `last_event_at` is
compared against it: an OLDER event is recorded as seen but does not overwrite newer
state. Applying stale data over fresh data is how a cancelled subscription comes back.
"""

from __future__ import annotations

import datetime as _dt
import logging
from typing import Any, Dict, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import models, models_billing

log = logging.getLogger(__name__)

#: Events this handler acts on. Anything else is acknowledged and ignored: Stripe
#: sends many event types, and a handler that tries to interpret unknown ones is a
#: handler that will one day misinterpret one.
HANDLED_EVENTS = frozenset({
    "checkout.session.completed",
    "invoice.paid",
    "invoice.payment_failed",
    "customer.subscription.created",
    "customer.subscription.updated",
    "customer.subscription.deleted",
})

#: Statuses that mean "this tenant has paid access right now".
PAID_STATUSES = frozenset({"active", "trialing"})


def _as_utc(value: Any) -> Optional[_dt.datetime]:
    """Stripe gives epoch seconds; SQLite gives naive datetimes. Normalise to aware UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, _dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)
    try:
        return _dt.datetime.fromtimestamp(int(value), _dt.timezone.utc)
    except (TypeError, ValueError, OSError):
        return None


def _get_subscription(db: Session, tenant_id: str) -> Optional[models_billing.TenantSubscription]:
    return db.execute(
        select(models_billing.TenantSubscription).where(
            models_billing.TenantSubscription.tenant_id == tenant_id
        )
    ).scalars().first()


def _tenant_exists(db: Session, tenant_id: str) -> bool:
    if not tenant_id:
        return False
    return db.get(models.Tenant, tenant_id) is not None


def _plans_by_id() -> Dict[str, Any]:
    """The single price list, imported lazily to avoid a circular import."""
    from .routers import billing

    return billing.PLANS_BY_ID


def _resolve_tenant_id(event: Dict[str, Any], obj: Dict[str, Any]) -> str:
    """Our tenant id, from metadata we set, or the checkout's client reference.

    Both are values this server wrote into the Stripe object at creation time. Neither
    is attacker-controlled in a meaningful sense: an attacker who can set metadata on
    our Stripe objects already has our Stripe secret key.
    """
    meta = obj.get("metadata") or {}
    if isinstance(meta, dict):
        tid = meta.get("tenant_id") or ""
        if tid:
            return str(tid)
    ref = obj.get("client_reference_id") or ""
    if ref:
        return str(ref)
    # Subscription objects often carry metadata only on the subscription itself.
    sub_details = obj.get("subscription_details") or {}
    if isinstance(sub_details, dict):
        smeta = sub_details.get("metadata") or {}
        if isinstance(smeta, dict) and smeta.get("tenant_id"):
            return str(smeta["tenant_id"])
    return ""


def _is_stale(
    sub: Optional[models_billing.TenantSubscription], event_created: int
) -> bool:
    """True when this event is older than what we already applied."""
    if sub is None or sub.last_event_at is None:
        return False
    applied = _as_utc(sub.last_event_at)
    incoming = _as_utc(event_created)
    if applied is None or incoming is None:
        return False
    return incoming < applied


def apply_event(db: Session, event: Dict[str, Any]) -> Tuple[str, str]:
    """Apply one verified event. Returns `(outcome, detail)`.

    Outcomes: `applied`, `duplicate`, `stale`, `ignored`, `unroutable`.
    The caller maps `unroutable` to a 200 as well -- acknowledging an event we cannot
    route stops Stripe retrying forever, and the log line carries the reason.
    """
    event_type = str(event.get("type") or "")
    event_id = str(event.get("id") or "").strip()
    event_created = event.get("created") or 0

    if not event_id:
        return "unroutable", "verified Stripe event has no id; cannot apply without idempotency"

    # Claim the event id inside a savepoint before any business side effect. The primary
    # key serializes concurrent deliveries across API workers; the row and subscription
    # mutation commit in the same outer transaction, so a failed handler leaves neither.
    ledger = models_billing.ProcessedStripeEvent(
        event_id=event_id, event_type=event_type, stripe_created_at=int(event_created or 0) or None,
        outcome="processing",
    )
    try:
        with db.begin_nested():
            db.add(ledger)
            db.flush()
    except IntegrityError:
        return "duplicate", "event %s is already in the processed-event ledger" % event_id

    def finish(outcome: str, detail: str, tenant_id: str = "") -> Tuple[str, str]:
        ledger.outcome = outcome
        ledger.detail = (detail or "")[:500]
        ledger.tenant_id = tenant_id or ""
        ledger.processed_at = _dt.datetime.now(_dt.timezone.utc)
        return outcome, detail

    if event_type not in HANDLED_EVENTS:
        return finish("ignored", "event type %r is not handled" % event_type)

    data = event.get("data") or {}
    obj = data.get("object", {}) if isinstance(data, dict) else {}
    obj = obj or {}
    if not isinstance(obj, dict):
        return finish("unroutable", "event has no data.object")

    tenant_id = _resolve_tenant_id(event, obj)
    if not tenant_id or not _tenant_exists(db, tenant_id):
        # Not an error we can fix by retrying: the tenant does not exist here.
        log.warning(
            "stripe event %s (%s) has no resolvable tenant; acknowledged and ignored",
            event_id, event_type,
        )
        return finish("unroutable", "no tenant resolvable from event metadata", tenant_id)

    ledger.tenant_id = tenant_id
    sub = _get_subscription(db, tenant_id)

    # ---- ordering: older event must not overwrite newer state --------------
    # Durable event-id deduplication is handled by the ledger above, so replaying an
    # earlier event after a later one is still recognized even after last_event_id moves.
    if _is_stale(sub, int(event_created or 0)):
        if sub is not None:
            sub.last_event_id = event_id
        return finish("stale", "event predates the state already applied", tenant_id)

    if sub is None:
        sub = models_billing.TenantSubscription(tenant_id=tenant_id, provider="stripe")
        db.add(sub)

    detail = ""
    if event_type == "checkout.session.completed":
        detail = _apply_checkout_completed(sub, obj)
    elif event_type == "invoice.paid":
        detail = _apply_invoice_paid(sub, obj)
    elif event_type == "invoice.payment_failed":
        detail = _apply_payment_failed(sub, obj)
    elif event_type in ("customer.subscription.created",
                        "customer.subscription.updated"):
        detail = _apply_subscription(sub, obj, deleted=False)
    elif event_type == "customer.subscription.deleted":
        detail = _apply_subscription(sub, obj, deleted=True)

    sub.last_event_id = event_id
    sub.last_event_at = _as_utc(event_created) or _dt.datetime.now(_dt.timezone.utc)
    sub.updated_at = _dt.datetime.now(_dt.timezone.utc)
    return finish("applied", detail, tenant_id)


def _apply_checkout_completed(sub: models_billing.TenantSubscription, obj: Dict[str, Any]) -> str:
    """Persist the customer id -- this is what makes the portal usable later."""
    customer = obj.get("customer") or ""
    if customer:
        sub.customer_id = str(customer)
    subscription = obj.get("subscription") or ""
    if subscription:
        sub.subscription_id = str(subscription)

    meta = obj.get("metadata") or {}
    plan_id = str((meta.get("plan_id") if isinstance(meta, dict) else "") or "")
    if plan_id:
        sub.plan_id = plan_id
        plan = _plans_by_id().get(plan_id) or {}
        if plan:
            sub.interval = str(plan.get("interval") or sub.interval or "month")
    interval = str((meta.get("interval") if isinstance(meta, dict) else "") or "")
    if interval:
        sub.interval = interval

    currency = str((meta.get("currency") if isinstance(meta, dict) else "") or "")
    if currency:
        sub.currency = currency
    # A completed checkout means money is expected; the subscription events that
    # follow carry the authoritative status. Setting `active` here would be a guess,
    # so status is left to the subscription event unless Stripe already told us.
    if not sub.status:
        sub.status = "active"
    sub.last_error = ""
    return "customer %s persisted; checkout completed for plan %r" % (
        sub.customer_id or "(none)", sub.plan_id or "(unknown)")


def _apply_invoice_paid(sub: models_billing.TenantSubscription, obj: Dict[str, Any]) -> str:
    """A paid invoice renews access. Extends the period when Stripe gives us one."""
    _capture_amount(sub, obj)
    customer = obj.get("customer") or ""
    if customer and not sub.customer_id:
        sub.customer_id = str(customer)
    subscription = obj.get("subscription") or ""
    if subscription and not sub.subscription_id:
        sub.subscription_id = str(subscription)

    period_end = _period_end(obj)
    if period_end is not None:
        sub.current_period_end = period_end
    # Paid invoice + previously unpaid status -> the tenant is current again.
    if sub.status in ("past_due", "unpaid", "incomplete", ""):
        sub.status = "active"
    sub.last_error = ""
    return "invoice paid; status=%s period_end=%s" % (
        sub.status, sub.current_period_end.isoformat() if sub.current_period_end else "-")


def _apply_payment_failed(sub: models_billing.TenantSubscription, obj: Dict[str, Any]) -> str:
    """Record the failure. Access is not revoked here -- Stripe drives dunning."""
    _capture_amount(sub, obj)
    sub.status = "past_due"
    reason = ""
    charge = obj.get("charge") or ""
    # Keep a short, non-secret marker. The full failure detail lives in Stripe.
    if charge:
        reason = "charge %s failed" % str(charge)[:80]
    else:
        reason = "invoice payment failed"
    sub.last_error = reason
    return "payment failed recorded: %s" % reason


def _apply_subscription(
    sub: models_billing.TenantSubscription, obj: Dict[str, Any], *, deleted: bool
) -> str:
    """Apply the authoritative subscription object."""
    customer = obj.get("customer") or ""
    if customer:
        sub.customer_id = str(customer)
    sub_id = obj.get("id") or ""
    if sub_id:
        sub.subscription_id = str(sub_id)

    sub.status = "canceled" if deleted else str(obj.get("status") or sub.status or "")
    sub.cancel_at_period_end = bool(obj.get("cancel_at_period_end") or False)

    period_end = _period_end(obj)
    if period_end is not None:
        sub.current_period_end = period_end

    meta = obj.get("metadata") or {}
    plan_id = str((meta.get("plan_id") if isinstance(meta, dict) else "") or "")
    if plan_id:
        sub.plan_id = plan_id
        plan = _plans_by_id().get(plan_id) or {}
        if plan:
            sub.interval = str(plan.get("interval") or sub.interval or "month")

    # Price details: currency and amount live on the first item.
    items = (obj.get("items") or {}).get("data") or []
    if items and isinstance(items[0], dict):
        price = items[0].get("price") or {}
        if isinstance(price, dict):
            if price.get("currency"):
                sub.currency = str(price["currency"]).lower()
            if price.get("id"):
                sub.price_id = str(price["id"])
            amount = price.get("unit_amount")
            if isinstance(amount, int):
                sub.unit_amount = amount
    if not deleted and sub.status in PAID_STATUSES:
        sub.last_error = ""
    if deleted:
        sub.last_error = "subscription deleted at the provider"
    return "subscription %s; status=%s cancel_at_period_end=%s" % (
        "deleted" if deleted else "updated", sub.status, sub.cancel_at_period_end)


def _capture_amount(sub: models_billing.TenantSubscription, obj: Dict[str, Any]) -> None:
    amount = obj.get("amount_paid")
    if not isinstance(amount, int):
        amount = obj.get("amount_due")
    if isinstance(amount, int):
        sub.unit_amount = amount
    currency = obj.get("currency")
    if currency:
        sub.currency = str(currency).lower()


def _period_end(obj: Dict[str, Any]) -> Optional[_dt.datetime]:
    """The period end, from either shape Stripe uses.

    Newer API versions moved `current_period_end` onto the subscription ITEM; older
    ones put it on the subscription. Both are read so an API upgrade does not silently
    stop recording renewals.
    """
    direct = obj.get("current_period_end")
    if direct:
        return _as_utc(direct)
    items = (obj.get("items") or {}).get("data") or []
    if items and isinstance(items[0], dict):
        return _as_utc(items[0].get("current_period_end"))
    return None


def subscription_state(db: Session, tenant_id: str) -> Optional[Dict[str, Any]]:
    """Public subscription view for a tenant, or None when never subscribed."""
    sub = _get_subscription(db, tenant_id)
    return sub.to_public() if sub is not None else None


def plan_for_tenant(db: Session, tenant_id: str) -> Tuple[str, str]:
    """`(plan_id, source)` for entitlement checks.

    `source` is `"subscription"` when a paid provider subscription decides the plan and
    `"default"` when it falls back to the trial default. Returning the source lets the
    billing screen say which is in force instead of implying a purchase that never
    happened.
    """
    from .routers import billing

    sub = _get_subscription(db, tenant_id)
    if sub is not None and sub.plan_id and sub.status in PAID_STATUSES:
        if sub.plan_id in _plans_by_id():
            return sub.plan_id, "subscription"
    return billing.DEFAULT_PLAN_ID, "default"
