"""Plan entitlements: the limits are enforced, not displayed.

THE GAP THIS CLOSES
-------------------
The billing router already counted usage and returned a ``used``/``limit`` pair with a
percentage. Nothing read those numbers before writing. A tenant on a plan that includes
20 client workspaces could create 200, and the UI would show a metric at 100% with
nothing happening. A plan limit that is only rendered is not a control; it is a
suggestion, and it means the pricing page and the product disagree.

Enforcement lives here rather than in the routers so there is exactly one place that
decides, and so it can be tested without HTTP.

DESIGN DECISIONS
----------------
**1. Unknown plan = no entitlement, but not a lockout.**
A tenant whose plan string is unrecognised gets the *most restrictive* numeric limits
rather than unlimited access, and a clear reason. Failing open on an unknown plan is how
a typo in a subscription row becomes free enterprise access.

**2. Unlimited is 0, and 0 is not "no allowance".**
The existing plan schema uses 0 for unlimited. That is a footgun in the other direction:
a naive ``used >= limit`` check makes every unlimited plan reject at the first write.
Handled explicitly, and tested, because getting it backwards either locks out paying
customers or grants everything.

**3. Hard limits reject; soft limits warn.**
Evidence records, engagements and scans are retained as history, so their limits are soft.
Client workspaces, active seats and distinct assessed frameworks are finite plan resources,
so adding a new one is a hard limit. Existing framework assessments remain editable after a
plan downgrade.

**4. Enforcement is a dependency, not a decorator on the handler.**
A route forgets to check a decorator. A dependency is visible in the signature and is
applied by FastAPI before the body runs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

# Metrics a plan can meter, and whether exceeding them is a hard stop.
HARD_METRICS = ("clients", "seats", "frameworks")
SOFT_METRICS = ("evidence", "engagements", "scans_per_month")

# Fallback when the subscription's plan id is not recognised. Deliberately the smallest
# paid tier rather than unlimited: a bad subscription row must not grant enterprise.
UNKNOWN_PLAN_LIMITS: Dict[str, int] = {
    "clients": 2,
    "seats": 3,
    "frameworks": 5,
    "evidence": 0,
    "engagements": 0,
    "scans_per_month": 50,
}

PLAN_RANK = {"starter": 1, "growth": 2, "enterprise": 3}


class EntitlementError(Exception):
    """A write that the tenant's plan does not allow."""

    def __init__(self, metric: str, used: int, limit: int, message: str = ""):
        self.metric = metric
        self.used = used
        self.limit = limit
        self.message = message or (
            "Your plan includes %d %s and you are using %d. Upgrade, or remove an "
            "existing one first." % (limit, metric, used)
        )
        super().__init__(self.message)


class UsageCountUnavailable(RuntimeError):
    """A metered usage query failed; callers must not substitute a fake zero."""


@dataclass
class Entitlement:
    """One metered metric for one tenant, with the verdict pre-computed."""

    metric: str
    used: int
    limit: int          # 0 = unlimited
    hard: bool = True

    @property
    def unlimited(self) -> bool:
        return self.limit == 0

    @property
    def remaining(self) -> Optional[int]:
        """None means unlimited rather than a large number.

        Returning a sentinel like 999999 would get printed in a UI as a real figure.
        """
        if self.unlimited:
            return None
        return max(0, self.limit - self.used)

    @property
    def at_limit(self) -> bool:
        return not self.unlimited and self.used >= self.limit

    @property
    def pct(self) -> Optional[float]:
        if self.unlimited:
            return None
        return round(min(100.0, 100.0 * self.used / self.limit), 1)

    def check_can_add(self, quantity: int = 1) -> Tuple[bool, str]:
        """Can the tenant add `quantity` more?

        Returns a verdict and a reason. Unlimited always allows; a hard metric at or over
        its limit refuses; a soft metric allows but says so.
        """
        if quantity < 1:
            return True, ""
        if self.unlimited:
            return True, ""
        if self.used + quantity <= self.limit:
            return True, ""
        if not self.hard:
            return True, (
                "This exceeds the %d included %s. The operation is allowed because %s "
                "is history rather than a billed resource, but the account is now over "
                "its plan on this metric." % (self.limit, self.metric, self.metric)
            )
        return False, (
            "Your plan includes %d %s and you are using %d. %s"
            % (self.limit, self.metric, self.used,
               "Upgrade to add more, or remove one first."
               if self.metric != "seats" else
               "Deactivate a seat before adding a new one.")
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metric": self.metric,
            "used": self.used,
            "limit": self.limit,
            "unlimited": self.unlimited,
            "remaining": self.remaining,
            "pct": self.pct,
            "hard": self.hard,
            "at_limit": self.at_limit,
        }


def limits_for_plan(plan: Dict[str, Any]) -> Dict[str, int]:
    """Numeric limits for a plan dict, tolerating partial plan definitions."""
    if not plan:
        return dict(UNKNOWN_PLAN_LIMITS)
    return {
        "clients": int(plan.get("clients_included", UNKNOWN_PLAN_LIMITS["clients"])),
        "seats": int(plan.get("seats", UNKNOWN_PLAN_LIMITS["seats"])),
        "frameworks": int(plan.get("frameworks_included",
                                  UNKNOWN_PLAN_LIMITS["frameworks"])),
        "evidence": 0,
        "engagements": 0,
        "scans_per_month": int(plan.get("scans_per_month", UNKNOWN_PLAN_LIMITS["scans_per_month"])),
    }


def build_entitlements(
    plan: Optional[Dict[str, Any]],
    usage: Dict[str, int],
) -> Dict[str, Entitlement]:
    """Compute every entitlement for a tenant from its plan and live usage."""
    limits = limits_for_plan(plan) if plan else dict(UNKNOWN_PLAN_LIMITS)
    out: Dict[str, Entitlement] = {}
    for metric, limit in limits.items():
        out[metric] = Entitlement(
            metric=metric,
            used=int(usage.get(metric, 0)),
            limit=int(limit),
            hard=metric in HARD_METRICS,
        )
    return out


def seat_gate(db, tenant_id: str):
    """Return ``(allowed, reason)`` for adding ONE more member to a tenant.

    WHY THIS EXISTS AS A FUNCTION
    `seats` was advertised on every plan and enforced nowhere. Membership creation and SCIM
    provisioning are two doors into the same room, and enforcing only one of them means an
    identity provider can silently exceed the paid seat count -- which is both a revenue
    leak and a support problem when the invoice does not match the user list.

    Both callers go through here so the rule cannot diverge.
    """
    from . import billing_service, models
    from .routers import billing  # lazy: the price list imports this module

    plan_id, _source = billing_service.plan_for_tenant(db, tenant_id)
    plan = billing.PLANS_BY_ID.get(plan_id, billing.PLANS_BY_ID[billing.DEFAULT_PLAN_ID])

    from sqlalchemy import func, select

    used = db.execute(
        select(func.count()).select_from(models.User).where(
            models.User.tenant_id == tenant_id,
            models.User.is_active.is_(True),
        )
    ).scalar() or 0

    ents = build_entitlements(plan, {"seats": int(used)})
    return require_capacity(ents, "seats", 1)



def frameworks_gate(db, tenant_id: str, framework_ids) -> Tuple[bool, str]:
    """Atomically check whether this tenant may assess the requested frameworks.

    Framework entitlements are tenant-wide, not per-client: assessing the same framework
    for a second client does not consume another slot. The tenant row is locked before the
    usage count so concurrent first-time writes cannot both spend the final slot on
    PostgreSQL. Existing frameworks remain editable when an account is already over limit.
    """
    requested = {str(fid).strip() for fid in (framework_ids or []) if str(fid).strip()}
    if not requested:
        return True, ""

    from sqlalchemy import func, select
    from . import billing_service, models
    from .routers import billing

    tenant = db.execute(
        select(models.Tenant.id)
        .where(models.Tenant.id == tenant_id)
        .with_for_update()
    ).first()
    if tenant is None:
        return False, "Tenant no longer exists; framework capacity cannot be verified."

    try:
        existing = set(db.execute(
            select(models.ControlState.framework_id)
            .where(models.ControlState.tenant_id == tenant_id)
            .distinct()
        ).scalars().all())
        plan_id, _source = billing_service.plan_for_tenant(db, tenant_id)
    except Exception as exc:  # noqa: BLE001 - billing must fail closed on an unreadable count
        raise UsageCountUnavailable("framework usage could not be verified") from exc

    new_frameworks = requested - existing
    if not new_frameworks:
        return True, ""

    plan = billing.PLANS_BY_ID.get(plan_id)
    ents = build_entitlements(plan, {"frameworks": len(existing)})
    return require_capacity(ents, "frameworks", len(new_frameworks))



def monthly_scan_usage(db, models_module, tenant_id: str) -> int:
    """How many scans this tenant has started in the current UTC calendar month.

    WHY A WINDOW AND NOT A STORED COUNTER
    A stored counter can drift (a failed run that incremented, a deleted row that did not
    decrement), and once it drifts there is no way to tell whether a tenant is over the limit
    or the counter is wrong. Counting rows in the window is always reproducible, and an
    auditor can recompute it from the same table.

    Scans with no timestamp are excluded rather than assumed current: guessing would let a
    clock bug silently grant quota.
    """
    import datetime as _dt

    now = _dt.datetime.now(_dt.timezone.utc)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    try:
        scan_cls = models_module.ScanRun
    except AttributeError as exc:  # pragma: no cover - broken runtime must not fake zero usage
        raise UsageCountUnavailable("scan run model is unavailable") from exc
    try:
        return int(
            db.query(scan_cls)
            .filter(
                scan_cls.tenant_id == tenant_id,
                scan_cls.started_at >= month_start,
            )
            .count()
        )
    except Exception as exc:  # noqa: BLE001 - a failed counter must never become a fake zero
        raise UsageCountUnavailable("monthly scan usage could not be verified") from exc


def require_capacity(
    entitlements: Dict[str, Entitlement],
    metric: str,
    quantity: int = 1,
) -> Tuple[bool, str]:
    """The single gate every write path calls.

    Returns ``(allowed, reason)``. An unknown metric is allowed with a warning rather
    than refused: refusing on a metric name we do not recognise would turn a
    deployments-side typo into a customer outage.
    """
    ent = entitlements.get(metric)
    if ent is None:
        return True, "metric %r is not metered by any plan" % metric
    return ent.check_can_add(quantity)


def plan_is_at_least(plan_id: str, minimum: str) -> bool:
    """Feature gating helper. Unknown plans are treated as below every minimum."""
    have = PLAN_RANK.get((plan_id or "").lower(), 0)
    need = PLAN_RANK.get((minimum or "").lower(), 99)
    return have >= need


def feature_enabled(plan: Dict[str, Any], feature_key: str) -> bool:
    """Explicit feature flags on a plan, absent meaning off.

    Absent-means-off is the safe direction: a plan that predates a feature flag must not
    silently grant it.
    """
    flags = (plan or {}).get("features_map") or {}
    return bool(flags.get(feature_key, False))


# ---------------------------------------------------------------- billing states
#: The adapter states a billing integration can be in. `not_configured` is a first-class
#: state, not an error: a self-hosted deployment has no payment provider and must be able
#: to say so without pretending checkout is broken.
BILLING_STATES = ("not_configured", "configured_untested", "live", "degraded", "disabled")


@dataclass
class BillingState:
    """What the billing integration can actually do right now.

    Separating ``configured_untested`` from ``live`` matters: credentials present does
    not mean a charge will succeed, and telling a customer payments are live when nobody
    has ever run one is the kind of claim that ends badly.
    """

    state: str = "not_configured"
    provider: str = ""
    detail: str = ""
    last_success_at: str = ""
    last_failure_at: str = ""
    last_failure_reason: str = ""

    @property
    def can_checkout(self) -> bool:
        return self.state in ("live", "degraded")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "state": self.state,
            "provider": self.provider,
            "can_checkout": self.can_checkout,
            "detail": self.detail,
            "last_success_at": self.last_success_at,
            "last_failure_at": self.last_failure_at,
            "last_failure_reason": self.last_failure_reason,
        }


def resolve_billing_state(
    secret_key: str = "",
    webhook_secret: str = "",
    provider: str = "stripe",
    last_success_at: str = "",
    last_failure_at: str = "",
    last_failure_reason: str = "",
    explicitly_disabled: bool = False,
) -> BillingState:
    """Derive the billing state from what is actually configured.

    Never raises and never guesses upward. The states are ordered by how much they claim:

      * ``disabled``            — an operator turned it off deliberately.
      * ``not_configured``      — no credentials. Checkout is honestly unavailable.
      * ``configured_untested`` — credentials present, no successful charge recorded.
      * ``degraded``            — worked before, most recent attempt failed.
      * ``live``                — credentials present AND a success recorded after the
                                  last failure.
    """
    if explicitly_disabled:
        return BillingState(
            state="disabled", provider=provider,
            detail="Billing was disabled by an operator. Checkout is unavailable.",
        )

    if not (secret_key and webhook_secret):
        missing = []
        if not secret_key:
            missing.append("secret key")
        if not webhook_secret:
            missing.append("webhook signing secret")
        return BillingState(
            state="not_configured", provider=provider,
            detail=(
                "Payment provider is not configured (%s missing). Checkout is "
                "unavailable, and the product says so rather than failing at the last "
                "step." % " and ".join(missing)
            ),
        )

    if last_failure_at and (not last_success_at or last_failure_at > last_success_at):
        return BillingState(
            state="degraded", provider=provider,
            detail="The most recent payment attempt failed; checkout may not complete.",
            last_success_at=last_success_at,
            last_failure_at=last_failure_at,
            last_failure_reason=last_failure_reason,
        )

    if last_success_at:
        return BillingState(
            state="live", provider=provider,
            detail="Payment provider is configured and a charge has succeeded.",
            last_success_at=last_success_at,
        )

    return BillingState(
        state="configured_untested", provider=provider,
        detail=(
            "Payment credentials are configured but no charge has been completed yet. "
            "Treat checkout as untested until one is."
        ),
    )
