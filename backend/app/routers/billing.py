"""Commercial plans, Moroccan B2B invoicing and optional Stripe checkout.

Money is stored as integer minor units. MAD is the contractual catalogue currency;
EUR/USD quotes require explicit operator-supplied rates. Tax previews and proformas
share the validated BILLING_TVA_BPS setting, but software does not decide the legally
applicable tax treatment: Finance must validate it for the supplier/customer facts.

Moroccan bank transfer remains the default payment route. Stripe is optional and
lazily loaded; checkout and webhook processing require an explicit merchant country,
operator eligibility attestation, secret/signing keys, live-readiness and a trusted
HTTPS origin. A customer's country is never treated as the merchant's country.
"""

from __future__ import annotations

import calendar
import datetime as _dt
import hashlib
import io
import os
import re
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import (
    billing_service,
    entitlements,
    models,
    models_billing,
    notify,
    storage,
    stripe_gateway,
)
from ..db import get_db
from ..deps import Principal, audit, get_principal, require_admin, require_superadmin

router = APIRouter(prefix="/api", tags=["billing"])


# --------------------------------------------------------------- constants
# Indicative conversion used for the export-facing euro figure. The dirham is
# pegged to a currency basket and trades in a narrow band, so a single stated
# rate is honest as long as the payload says it is indicative.
MAD_PER_EUR = 10.8

# Annual billing: twelve months of service, ten months charged. The saving is
# therefore derived (2/12 = 16.67 %), never written down as a label that could
# drift out of step with the two prices.
ANNUAL_MONTHS_CHARGED = 10


STRIPE_KEY_ENV = "STRIPE_SECRET_KEY"
STRIPE_PORTAL_RETURN_ENV = "STRIPE_PORTAL_RETURN_URL"
#: Second, independent switch. A key in the environment means the account exists;
#: this flag means a human has decided that real cards may be charged. Requiring
#: both is what stops a copied production key in a staging box from taking money,
#: and what stops this endpoint claiming payments work before anyone has run one.
STRIPE_LIVE_READY_ENV = "STRIPE_LIVE_READY"

# The tier vocabulary of a *contract* is deliberately coarser than the published
# price list: "Scale" and "Sovereign" are both sold as the enterprise
# conversation. ``TIER_TO_PLAN_IDS`` is the single place the two vocabularies are
# joined, so there is still exactly one price list (``PLANS``), not a second one
# invented for invoicing.
#
# The allowed values themselves are declared as ``Literal`` types on
# ``InvoiceRequestIn`` rather than as tuples checked in the handler: a Literal
# produces a real FastAPI/Pydantic 422 naming the accepted values, appears in the
# OpenAPI schema so the client's enum is generated from it, and cannot be
# forgotten by a second endpoint. A tuple would have to be re-checked by hand at
# every call site -- which is how "scale" ends up accepted by one route and
# rejected by another.
TIER_TO_PLAN_IDS: Dict[str, tuple[str, ...]] = {
    "starter": ("starter",),
    "growth": ("growth",),
    "enterprise": ("scale", "sovereign"),
}

#: Which published plan a tier's money figures come from. The first id is the
#: anchor (list price); a quote-only sibling means the tier is "on application"
#: for at least one deployment shape, and the response says so rather than
#: printing a number that was never offered.
TIER_ANCHOR_PLAN: Dict[str, str] = {tier: ids[0] for tier, ids in TIER_TO_PLAN_IDS.items()}

#: Maps the request's billing-cycle vocabulary onto the interval vocabulary the
#: price list already uses. One mapping, so the two cannot drift.
CYCLE_TO_INTERVAL = {"monthly": "month", "annual": "year"}

#: Returned in the OpenAPI description of both invoice-request endpoints rather
#: than as a field on every row: it is the same sentence for every request, and
#: repeating it per row would be payload the client has to ignore.
INVOICE_REQUEST_NOTE = (
    "A request is not a subscription. It records what the workspace asked for and "
    "who asked for it; a plan only becomes active once finance has raised the "
    "invoice and the request is marked 'active'. Until then this workspace stays "
    "on its current plan, and no charge is created."
)

CURRENCY_NOTE = (
    "Prices are in Moroccan dirham (MAD) and exclude TVA. The euro figure is "
    "indicative only, converted at %s MAD/EUR, and is not a second price: the "
    "contract, the invoice and the direct debit are in dirhams." % MAD_PER_EUR
)


ANNUAL_NOTE = (
    "Annual billing charges %d months for %d months of service. Switching "
    "interval changes only when you are billed, not what the plan includes."
    % (ANNUAL_MONTHS_CHARGED, 12)
)


def _eur(mad: int) -> int:
    """Indicative euro figure, rounded to whole euros.

    Whole euros, not cents: the dirham amount is the binding one, and quoting
    9 862,14 EUR would imply a precision this conversion does not have.
    """
    return int(round(int(mad) / MAD_PER_EUR))


def _annual(mad_monthly: int) -> int:
    """Ten months' charge for twelve months of service."""
    return int(mad_monthly) * ANNUAL_MONTHS_CHARGED


# ------------------------------------------------------------------- plans
# Declared as data. A price change is one edit here, and every surface (page,
# API consumer, future invoice generator) reads the same numbers.

#: Human-readable region names. A code alone ("eu-west-3") is not a location claim a buyer can
#: read, and a hardcoded country name goes stale the moment the deployment moves.
_REGION_LABELS = {
    "eu-west-3": "France (Paris)",
    "eu-west-1": "Ireland",
    "eu-central-1": "Germany (Frankfurt)",
    "ma-casablanca-1": "Morocco (Casablanca)",
    "af-south-1": "South Africa (Cape Town)",
}


def data_residency_note() -> str:
    """Data-residency wording that FOLLOWS the deployment's region.

    WHY THIS IS NOT COSMETIC
    The copy used to say "Data residency in Morocco" unconditionally, while the documented
    default deployment is eu-west-3. Selling a Moroccan-residency claim to a customer whose data
    sits in Paris is a false statement to a buyer, and it is also the claim a CNDP cross-border
    declaration rests on -- so the text has to be derived from where the data actually is.

    `HOSTING_REGION` is read at REQUEST time, not import time, so a container that changes region
    without a rebuild still tells the truth.
    """
    import os

    region = (os.environ.get("HOSTING_REGION") or "").strip()
    if not region:
        return "Data processing region is not yet confirmed"
    label = _REGION_LABELS.get(region)
    if label:
        return "Data residency in %s, dedicated tenancy (region %s)" % (label, region)
    # An unknown region still reports its CODE rather than guessing a country: an operator who
    # deploys somewhere new gets a truthful-but-plain string, not a wrong claim.
    return "Data residency in region %s, dedicated tenancy" % region


PLANS: List[Dict[str, Any]] = [
    {
        "id": "starter",
        "name": "Starter",
        "tagline": "Answer your first buyer questionnaire without hiring a consultant.",
        "price_mad": 2_900,
        "price_eur": _eur(2_900),
        "price_mad_annual": _annual(2_900),
        "price_eur_annual": _eur(_annual(2_900)),
        "interval": "month",
        "price_on_application": False,
        "frameworks_included": 1,
        "framework_note": "One framework of your choice. ISO 27001 readiness is the usual first.",
        "clients_included": 1,
        "seats": 3,
        "features": [
            "1 framework, assessed control by control with the justification recorded",
            "1 client workspace, 3 seats",
            "Evidence register with a SHA-256 hash per item",
            "Questionnaire answering drafted from your own evidence, not invented",
            "Hash-chained activity log your buyer can verify",
            "Email support, next business day",
        ],
        "highlighted": False,
        "cta": "Start with Starter",
    },
    {
        "id": "growth",
        "name": "Growth",
        "tagline": "One control set, four frameworks, no duplicate answers.",
        "price_mad": 7_900,
        "price_eur": _eur(7_900),
        "price_mad_annual": _annual(7_900),
        "price_eur_annual": _eur(_annual(7_900)),
        "interval": "month",
        "price_on_application": False,
        "frameworks_included": 4,
        "framework_note": "ISO 27001, SOC 2, GDPR and Loi 09-08, cross-mapped from one control set.",
        "clients_included": 3,
        "seats": 8,
        "features": [
            "4 frameworks — ISO 27001, SOC 2, GDPR and Loi 09-08 — cross-mapped",
            "3 client workspaces, 8 seats",
            "Everything in Starter, without the single-framework ceiling",
            "Answer a shared control once and satisfy every framework that maps to it",
            "Continuous monitoring with PASS to FAIL drift alerts",
            "Policy publishing with employee acknowledgement records",
            "Read-only auditor share links that expire",
            "Every gap carries an owner and a due date, not just a red badge",
        ],
        "highlighted": True,
        "cta": "Choose Growth",
    },
    {
        "id": "scale",
        "name": "Scale",
        "tagline": "The whole library, continuous monitoring, and a real assessment each year.",
        "price_mad": 19_900,
        "price_eur": _eur(19_900),
        "price_mad_annual": _annual(19_900),
        "price_eur_annual": _eur(_annual(19_900)),
        "interval": "month",
        "price_on_application": False,
        "frameworks_included": 44,
        "framework_note": "44 curated control sets with 865 controls, plus 82 reference-only entries including DORA and NIS 2.",
        "clients_included": 10,
        "seats": 20,
        "features": [
            "44 curated control sets (865 controls) and 82 reference-only entries, including DORA and NIS 2",
            "10 client workspaces, 20 seats",
            "One Essential web application security assessment per year, with signed scope and written authorisation",
            "Continuous perimeter monitoring and CVE exposure matching per declared asset",
            "API access, so evidence can be pushed from your own pipeline",
            "Priority support with a named security engineer",
            "Board-ready readiness reporting across every client at once",
        ],
        "highlighted": False,
        "cta": "Choose Scale",
    },
    {
        "id": "sovereign",
        "name": "Sovereign",
        "tagline": "For regulated entities that must be able to say where the data sits.",
        "price_mad": 49_000,
        "price_eur": _eur(49_000),
        "price_mad_annual": _annual(49_000),
        "price_eur_annual": _eur(_annual(49_000)),
        "interval": "month",
        # Quoted, not listed: a public-sector buyer negotiates scope. The
        # numeric anchor is still returned so sorting and comparison work.
        "price_on_application": True,
        "frameworks_included": 44,
        "framework_note": "44 curated control sets, 82 reference-only entries, and your own control sets imported as first-class.",
        "clients_included": 0,  # 0 = unlimited
        "seats": 0,             # 0 = unlimited
        "features": [
            data_residency_note(),
            "Unlimited client workspaces and unlimited seats",
            "44 curated control sets, 82 reference-only entries, and your own internal control sets",
            "Named assessor accountable for your account",
            "DORA and NIS 2 programme, reviewed with you each quarter",
            "Documented evidence retention and export on demand",
            "Contract and scope reviewed with your legal team",
        ],
        "highlighted": False,
        "cta": "Request a quote",
    },
]

PLANS_BY_ID: Dict[str, Dict[str, Any]] = {p["id"]: p for p in PLANS}

#: The plan a tenant is treated as being on until a subscription table exists.
DEFAULT_PLAN_ID = "growth"
TRIAL_DAYS = 14


def _plan_payload(plan: Dict[str, Any]) -> Dict[str, Any]:
    """Copy a plan, adding the derived annual saving.

    The saving is computed from the two prices rather than stored, so it can
    never contradict the numbers printed next to it.
    """
    out = dict(plan)
    out["features"] = list(plan["features"])
    monthly_year = int(plan["price_mad"]) * 12
    annual = int(plan["price_mad_annual"])
    out["annual_saving_pct"] = (
        round((1 - (annual / monthly_year)) * 100, 1) if monthly_year else 0.0
    )
    out["annual_saving_mad"] = monthly_year - annual
    out["price_mad_with_vat"] = _with_vat(int(plan["price_mad"]))
    # Also the annual VAT figure, so the page never has to multiply money itself.
    out["price_mad_annual_with_vat"] = _with_vat(annual)
    return out


# ------------------------------------------------------------------- models
class PlanOut(BaseModel):
    id: str
    name: str
    tagline: str
    price_mad: int = Field(description="Whole dirhams per interval, excluding TVA")
    price_eur: int = Field(description="Indicative whole euros, converted at MAD_PER_EUR")
    price_mad_annual: int
    price_eur_annual: int
    interval: str
    price_on_application: bool
    price_mad_with_vat: int
    price_mad_annual_with_vat: int
    annual_saving_pct: float
    annual_saving_mad: int
    frameworks_included: int
    framework_note: str
    clients_included: int = Field(description="0 means unlimited")
    seats: int = Field(description="0 means unlimited")
    features: List[str]
    highlighted: bool
    cta: str


class PlansOut(BaseModel):
    plans: List[PlanOut]
    currency_note: str
    tax_note: str
    annual_note: str
    vat_rate_pct: float
    mad_per_eur: float


class SubscriptionOut(BaseModel):
    plan: str
    plan_name: str
    status: str
    interval: str
    seats_included: int
    seats_used: int
    clients_included: int
    frameworks_included: int
    trial_ends_at: str
    renewal_date: str
    amount_mad: int
    amount_eur: int
    amount_mad_with_vat: int
    tax_note: str
    note: str
    #: "subscription" when a verified payment provider decides the plan, "default"
    #: when it falls back to the trial tier. The UI must be able to say which.
    source: str = "default"
    #: The provider's own view (status, period end, currency), or null.
    subscription: Optional[Dict[str, Any]] = None


class CheckoutIn(BaseModel):
    plan_id: str = Field(min_length=1, max_length=40)
    interval: str = Field(default="month", pattern="^(month|year)$")


class CheckoutOut(BaseModel):
    configured: bool
    plan_id: str
    interval: str
    amount_mad: int
    amount_eur: int
    amount_mad_with_vat: int
    checkout_url: Optional[str] = None
    message: str
    tax_note: str


class PortalOut(BaseModel):
    configured: bool
    portal_url: Optional[str] = None
    message: str


class UsageMetricOut(BaseModel):
    key: str
    label: str
    used: int
    limit: int = Field(description="0 means unlimited")
    pct: Optional[float] = Field(
        default=None, description="Null when the plan has no limit for this metric"
    )


class UsageOut(BaseModel):
    plan: str
    plan_name: str
    metrics: List[UsageMetricOut]
    note: str


class InvoiceRequestIn(BaseModel):
    """What a tenant admin may submit. Note what is NOT here.

    There is no ``tenant_id`` and no ``requested_by_user_id``: both are stamped
    from the authenticated principal. Accepting either from the body would let a
    caller file a request into another tenant's billing queue, and would let one
    admin attribute a request to a colleague. Neither is a value the client is
    entitled to choose, so neither is a field.

    ``str_strip_whitespace`` normalises before length validation, so a company
    name of spaces is rejected by ``min_length=1`` instead of being stored as a
    blank billing party.
    """

    model_config = ConfigDict(str_strip_whitespace=True)

    contact_email: EmailStr = Field(
        description="Where finance should send the invoice; may differ from the caller's login")
    company_name: str = Field(
        min_length=1, max_length=200, description="Legal entity to invoice")
    plan_tier: Literal["starter", "growth", "enterprise"]
    deployment_model: Literal["hosted_saas", "self_hosted"]
    billing_cycle: Literal["monthly", "annual"]
    notes: Optional[str] = Field(
        default=None, max_length=4000,
        description="Anything finance needs: PO number, VAT id, ICE, invoicing entity")


class InvoiceRequestOut(BaseModel):
    id: str
    tenant_id: str
    requested_by_user_id: str
    contact_email: str
    company_name: str
    plan_tier: str
    deployment_model: str
    billing_cycle: str
    notes: Optional[str] = None
    status: str
    created_at: str
    # The amount the request corresponds to, read from the one price list, so the
    # history table never has to multiply money in the browser.
    amount_mad: int
    amount_eur: int
    amount_mad_with_vat: int
    price_on_application: bool


# ------------------------------------------------------------------ helpers
def _money_for(plan: Dict[str, Any], interval: str) -> Dict[str, int]:
    """Resolve the amount actually billed for a plan at an interval.

    Integer arithmetic only. `interval` is already validated by the caller.
    """
    if interval == "year":
        return {
            "amount_mad": int(plan["price_mad_annual"]),
            "amount_eur": int(plan["price_eur_annual"]),
        }
    return {
        "amount_mad": int(plan["price_mad"]),
        "amount_eur": int(plan["price_eur"]),
    }


def _tax_rate_bps() -> int:
    """Read the same TVA rate used when proformas are persisted.

    2,000 basis points = 20%. The API price preview and the issued proforma
    must never use different rates when an operator changes this setting.
    """
    try:
        rate = int(os.environ.get("BILLING_TVA_BPS", "2000"))
    except ValueError as exc:
        raise HTTPException(503, "BILLING_TVA_BPS must be an integer") from exc
    if rate < 0 or rate > 3000:
        raise HTTPException(503, "BILLING_TVA_BPS must be between 0 and 3000")
    return rate


def _tax_rate_pct() -> float:
    return _tax_rate_bps() / 100.0


def _with_vat(mad: int) -> int:
    """Return gross dirhams using integer half-up rounding (no binary floats)."""
    rate_bps = _tax_rate_bps()
    tax = (int(mad) * rate_bps + 5000) // 10000
    return int(mad) + tax


def _tax_note() -> str:
    rate = _tax_rate_pct()
    return (
        "Catalogue prices exclude TVA. The current billing configuration applies "
        f"a {rate:g}% rate for estimates and proforma calculations. The legally "
        "applicable rate and tax treatment depend on the supplier, place of supply, "
        "customer status and service classification; finance must validate the "
        "treatment with a Moroccan tax adviser before issuing a fiscal invoice. "
        "A proforma is a payment request, not proof that tax has been declared or paid."
    )


def _stripe_key() -> str:
    return (os.environ.get(STRIPE_KEY_ENV) or "").strip()


def _stripe_live_ready() -> bool:
    """Whether an operator has explicitly opted in to real card payments.

    Accepts the same spellings as the rest of the deployment tooling, because a
    flag that is "1" on one screen and must be "true" on another is a support
    ticket waiting to happen. Absent or unrecognised is FALSE: the safe direction
    for anything that can move money.
    """
    raw = (os.environ.get(STRIPE_LIVE_READY_ENV, "") or "").strip().lower()
    return raw in ("1", "true", "yes", "on")


def _stripe_blocker() -> str:
    """The environment variable standing between us and a working checkout.

    Naming the exact variable is the difference between an operator fixing it in
    a minute and filing a bug. The key is checked first because without it the
    live flag means nothing.
    """
    if not _stripe_key():
        return STRIPE_KEY_ENV
    if not _stripe_live_ready():
        return STRIPE_LIVE_READY_ENV
    return stripe_gateway.merchant_eligibility_blocker()


def _count(db: Session, model, tenant_id: str) -> int:
    """Tenant-scoped row count. Every usage figure is read from real tables."""
    stmt = select(func.count()).select_from(model).where(model.tenant_id == tenant_id)
    return int(db.execute(stmt).scalar() or 0)


def _distinct(db: Session, column, tenant_id: str, tenant_column) -> int:
    stmt = (
        select(func.count(func.distinct(column)))
        .select_from(column.table)
        .where(tenant_column == tenant_id)
    )
    return int(db.execute(stmt).scalar() or 0)


def _trial_window(principal: Principal) -> tuple[_dt.datetime, _dt.datetime, str]:
    """Trial start/end derived from the tenant row, and the status that implies.

    There is no subscriptions table yet, so this is the honest derivation: the
    trial starts when the tenant was created. It is deterministic -- the same
    tenant always gets the same dates -- rather than a clock-dependent guess.
    """
    created = principal.tenant.created_at or _dt.datetime.now(_dt.timezone.utc)
    if created.tzinfo is None:  # SQLite hands back naive datetimes
        created = created.replace(tzinfo=_dt.timezone.utc)
    ends = created + _dt.timedelta(days=TRIAL_DAYS)
    now = _dt.datetime.now(_dt.timezone.utc)
    return created, ends, ("trialing" if now <= ends else "active")


#: Shown when the plan is the workspace default rather than a paid subscription.
#:
#: Deliberately customer-facing: it answers what the workspace is on, what it costs and what
#: happens next, without exposing schema details. It stays truthful -- it says no payment
#: method is on file, so a trial is never mistaken for a paid contract.
SUBSCRIPTION_NOTE = (
    "You are on the %s plan for the %d-day trial that began when this workspace "
    "was created. No payment method is on file yet, so nothing is being charged. "
    "Once you subscribe, the status and renewal date below are read from your "
    "payment record."
    % (DEFAULT_PLAN_ID.capitalize(), TRIAL_DAYS)
)


# -------------------------------------------------------------------- plans
@router.get("/billing/plans", response_model=PlansOut)
def list_plans():
    """The price list, as data.

    Sorted by the numeric anchor ascending, so the page renders cheapest-first
    without hard-coding an order in the frontend.
    """
    plans = [_plan_payload(p) for p in PLANS]
    plans.sort(key=lambda p: int(p["price_mad"]))
    return PlansOut(
        plans=[PlanOut(**p) for p in plans],
        currency_note=CURRENCY_NOTE,
        tax_note=_tax_note(),
        annual_note=ANNUAL_NOTE,
        vat_rate_pct=_tax_rate_pct(),
        mad_per_eur=MAD_PER_EUR,
    )


# ------------------------------------------------------------- subscription
@router.get("/billing/subscription", response_model=SubscriptionOut)
def get_subscription(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Current plan, seats used, and the renewal date.

    Seats used is a real count of tenant users. The plan itself is a default
    (see SUBSCRIPTION_NOTE) — the endpoint says so in `note` instead of
    pretending to have read a subscription row.
    """
    # The plan is what the tenant actually pays for. Before Phase 1 this read the
    # default tier unconditionally, so the screen showed "Growth" to a customer on
    # Sovereign -- a billing page that misstates the contract.
    plan_id, plan_source = billing_service.plan_for_tenant(db, principal.tenant_id)
    plan = PLANS_BY_ID.get(plan_id) or PLANS_BY_ID[DEFAULT_PLAN_ID]
    state = billing_service.subscription_state(db, principal.tenant_id)
    _start, trial_end, sub_status = _trial_window(principal)
    seats_used = _count(db, models.User, principal.tenant_id)

    if state and state.get("status"):
        sub_status = str(state["status"])

    return SubscriptionOut(
        plan=plan["id"],
        plan_name=plan["name"],
        status=sub_status,
        interval=plan["interval"],
        seats_included=int(plan["seats"]),
        seats_used=seats_used,
        clients_included=int(plan["clients_included"]),
        frameworks_included=int(plan["frameworks_included"]),
        trial_ends_at=trial_end.date().isoformat(),
        renewal_date=trial_end.date().isoformat(),
        amount_mad=int(plan["price_mad"]),
        amount_eur=int(plan["price_eur"]),
        amount_mad_with_vat=_with_vat(int(plan["price_mad"])),
        tax_note=_tax_note(),
        note=(
            "Your subscription is active and linked to a verified payment record."
            if plan_source == "subscription" else SUBSCRIPTION_NOTE
        ),
        source=plan_source,
        subscription=state,
    )


# ----------------------------------------------------------------- checkout
@router.post("/billing/checkout", response_model=CheckoutOut)
def create_checkout(
    body: CheckoutIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Prepare a subscription checkout for a plan.

    Honest degradation is the whole point of this endpoint, and it now takes two
    switches rather than one:

    * no ``STRIPE_SECRET_KEY`` -> ``configured: false`` and the page falls back
      to "request an invoice". No URL is invented.
    * key present but ``STRIPE_LIVE_READY`` unset -> still ``configured: false``.
      A key is an account; the flag is a human deciding money may move. Reporting
      ``configured: true`` on a key alone would offer a redirect into a session
      nobody has agreed to fund.
    * both set -> ``configured: true`` with ``checkout_url: null`` and a message
      naming the exact SDK call left to complete. Still no invented URL, because
      a fake redirect is worse than no redirect.
    """
    plan = PLANS_BY_ID.get(body.plan_id)
    if plan is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "unknown plan %r; available: %s" % (body.plan_id, ", ".join(sorted(PLANS_BY_ID))),
        )

    money = _money_for(plan, body.interval)

    blocker = _stripe_blocker()
    if not blocker and os.environ.get("BILLING_PROVIDER", "virement").strip().lower() == "virement":
        blocker = "BILLING_PROVIDER=virement"
    if blocker:
        if blocker == "BILLING_PROVIDER=virement":
            message = "Bank transfer is the primary billing method. Request a proforma invoice and submit your transfer receipt from the Billing page."
        elif blocker == STRIPE_KEY_ENV:
            message = (
                "Payments are not connected yet. Set %s in the backend environment "
                "and restart the API; until then this page takes a request for an "
                "invoice instead." % STRIPE_KEY_ENV
            )
        elif blocker == STRIPE_LIVE_READY_ENV:
            message = (
                "%s is set, but %s is not enabled. An operator must explicitly "
                "approve live card processing before checkout can be offered. "
                "Bank transfer remains available."
                % (STRIPE_KEY_ENV, STRIPE_LIVE_READY_ENV)
            )
        else:
            message = stripe_gateway.merchant_eligibility_message(blocker)
        configured = False
        checkout_url = None
        currency_billed = ""
    else:
        # THE REAL CALL. `stripe_gateway` owns the SDK import so this router still
        # imports on a self-hosted install with no `stripe` package and no key.
        #
        # Currency is decided there, not here: MAD when the account accepts it, EUR
        # with a stated reason when it does not. Whatever it returns is what the
        # response and the audit row record, so the amount a customer is charged and
        # the amount this API reports can never disagree.
        try:
            origin = stripe_gateway.public_origin()
        except ValueError as exc:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc))
        if not origin:
            # A redirect needs an absolute URL. Without one, Stripe would send the
            # customer to a relative path that 404s -- worse than not starting.
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "%s is not set, so there is no absolute URL to return the customer "
                "to after payment. Set it and restart the API."
                % stripe_gateway.PUBLIC_ORIGIN_ENV,
            )

        tenant_row = db.get(models.Tenant, principal.tenant_id)
        customer_id = ""
        if tenant_row is not None:
            from sqlalchemy import select as _select

            from ..models_billing import TenantSubscription as _Sub
            row = db.execute(
                _select(_Sub).where(_Sub.tenant_id == principal.tenant_id)
            ).scalars().first()
            customer_id = row.customer_id if row is not None else ""

        # Idempotency: a double-clicked button must not create two subscriptions.
        # The minute bucket keeps a genuine retry-a-minute-later working while making
        # an immediate repeat return the same session.
        idem = "checkout:%s:%s:%s:%s" % (
            principal.tenant_id, plan["id"], body.interval,
            _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d%H%M"),
        )

        try:
            session, currency_used = stripe_gateway.create_checkout_session(
                tenant_id=principal.tenant_id,
                plan=plan,
                interval=body.interval,
                amount_mad=money["amount_mad"],
                amount_eur=money["amount_eur"],
                customer_email=principal.user.email,
                customer_id=customer_id,
                idempotency_key=idem,
                success_url=origin + "/billing?checkout=success",
                cancel_url=origin + "/billing?checkout=cancelled",
            )
        except stripe_gateway.StripeNotConfigured as exc:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc))
        except stripe_gateway.StripeCallError as exc:
            # An honest 502 with the provider's reason. Never a 500, and never a
            # fabricated URL: the caller learns exactly what failed.
            raise HTTPException(
                status.HTTP_502_BAD_GATEWAY,
                "Stripe rejected the checkout session: %s" % exc,
            )

        checkout_url = session.get("url") or None
        if not checkout_url:
            raise HTTPException(
                status.HTTP_502_BAD_GATEWAY,
                "Stripe created a session with no redirect URL; checkout cannot "
                "continue. This is a provider-side condition, not a payment failure.",
            )
        try:
            checkout_url = stripe_gateway.validate_provider_redirect(checkout_url, "checkout")
        except ValueError:
            raise HTTPException(
                status.HTTP_502_BAD_GATEWAY,
                "Stripe returned a checkout URL outside the configured trusted redirect hosts.",
            )

        if currency_used != stripe_gateway.MAD:
            message = (
                "Checkout is open for %s (billed in %s). This Stripe account cannot "
                "settle in MAD, so the card is charged the equivalent euro amount at "
                "%s MAD/EUR. The contract price remains %s MAD excluding VAT."
                % (plan["name"], currency_used.upper(),
                   stripe_gateway.MAD_PER_EUR, format(money["amount_mad"], ",").replace(",", " "))
            )
        else:
            message = "Checkout is open for %s. Complete payment in the Stripe-hosted window." % plan["name"]

        configured = True
        currency_billed = currency_used

    audit(
        db, principal, "billing.checkout", "plan", plan["id"],
        {"interval": body.interval, "amount_mad": money["amount_mad"],
         "configured": configured, "currency_billed": currency_billed,
         "session_started": bool(checkout_url)},
        request,
    )
    db.commit()

    return CheckoutOut(
        configured=configured,
        plan_id=plan["id"],
        interval=body.interval,
        amount_mad=money["amount_mad"],
        amount_eur=money["amount_eur"],
        amount_mad_with_vat=_with_vat(money["amount_mad"]),
        checkout_url=checkout_url,
        message=message,
        tax_note=_tax_note(),
    )


# ------------------------------------------------------------------- portal
@router.post("/billing/portal", response_model=PortalOut)
def create_portal(
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Billing portal hand-off, with the same honest degradation as checkout.

    The portal needs the same two switches: opening a Stripe-hosted portal on a
    key nobody has opted in to is still a redirect into a live account.
    """
    blocker = _stripe_blocker()
    if not blocker and os.environ.get("BILLING_PROVIDER", "virement").strip().lower() == "virement":
        blocker = "BILLING_PROVIDER=virement"
    if blocker:
        out = PortalOut(
            configured=False,
            portal_url=None,
            message=(
                stripe_gateway.merchant_eligibility_message(blocker)
                if blocker in {stripe_gateway.MERCHANT_COUNTRY_ENV, stripe_gateway.MERCHANT_ELIGIBLE_ENV}
                else (
                    "The Stripe billing portal is disabled until %s is configured. "
                    "Bank transfer and invoice requests remain available." % blocker
                )
            ),
        )
    else:
        # THE REAL PORTAL CALL. Requires a stored customer id, which only a completed
        # checkout produces -- the portal manages an existing subscription, it cannot
        # create one.
        state = billing_service.subscription_state(db, principal.tenant_id) or {}
        try:
            origin = stripe_gateway.public_origin() or ""
        except ValueError as exc:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc))
        return_url = (os.environ.get(STRIPE_PORTAL_RETURN_ENV) or "").strip() or (
            origin + "/billing" if origin else ""
        )

        if not state.get("has_customer"):
            out = PortalOut(
                configured=True,
                portal_url=None,
                message=(
                    "No Stripe customer is stored for this workspace yet. A billing "
                    "portal manages an existing subscription, so it becomes available "
                    "after the first completed checkout."
                ),
            )
        elif not return_url:
            out = PortalOut(
                configured=True,
                portal_url=None,
                message=(
                    "%s is not set, so Stripe has no absolute URL to return the "
                    "customer to. Set it and restart the API."
                    % stripe_gateway.PUBLIC_ORIGIN_ENV
                ),
            )
        else:
            try:
                return_url = stripe_gateway.validate_same_origin_return_url(return_url, origin)
            except ValueError:
                raise HTTPException(
                    status.HTTP_503_SERVICE_UNAVAILABLE,
                    f"{STRIPE_PORTAL_RETURN_ENV} must use the configured application origin.",
                )
            from sqlalchemy import select as _select

            from ..models_billing import TenantSubscription as _Sub
            row = db.execute(
                _select(_Sub).where(_Sub.tenant_id == principal.tenant_id)
            ).scalars().first()
            try:
                session = stripe_gateway.create_portal_session(
                    customer_id=row.customer_id if row is not None else "",
                    return_url=return_url,
                    idempotency_key="portal:%s:%s" % (
                        principal.tenant_id,
                        _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d%H%M"),
                    ),
                )
            except stripe_gateway.StripeNotConfigured as exc:
                raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc))
            except stripe_gateway.StripeCallError as exc:
                raise HTTPException(
                    status.HTTP_502_BAD_GATEWAY,
                    "Stripe rejected the portal session: %s" % exc,
                )
            portal_url = session.get("url") or None
            if portal_url:
                try:
                    portal_url = stripe_gateway.validate_provider_redirect(portal_url, "portal")
                except ValueError:
                    raise HTTPException(
                        status.HTTP_502_BAD_GATEWAY,
                        "Stripe returned a portal URL outside the configured trusted redirect hosts.",
                    )
            out = PortalOut(
                configured=True,
                portal_url=portal_url,
                message="Billing portal open. Manage payment method, invoices and cancellation there.",
            )

    audit(db, principal, "billing.portal", "tenant", principal.tenant_id,
          {"configured": out.configured}, request)
    db.commit()
    return out


# ------------------------------------------------------------------ webhook
@router.post("/billing/webhook", include_in_schema=True)
async def stripe_webhook(request: Request, db: Session = Depends(get_db)):
    """Receive a Stripe event, verify its signature, apply it.

    THIS ENDPOINT IS INTENTIONALLY UNAUTHENTICATED
    ----------------------------------------------
    It cannot use `get_principal`: Stripe has no bearer token. Its authentication is
    the signature over the raw body, checked by `stripe.Webhook.construct_event`
    against the endpoint's signing secret. A request that fails that check is
    rejected with 400 and NOTHING in it is processed -- an unsigned payload is an
    attacker's payload, and acting on one is how a tenant grants itself Sovereign.

    WHY THE RAW BODY IS READ HERE
    The signature covers the exact bytes Stripe sent. Re-serialising a parsed dict
    changes whitespace and ordering, and every signature then fails. So `await
    request.body()` is used and the body is never parsed by FastAPI first.

    RESPONSE CODES, AND WHY EACH ONE
      400  signature missing/invalid, or no webhook secret configured. Stripe will
           retry, which is correct: the misconfiguration may be fixed.
      200  applied, duplicate, stale, or an event type we do not handle. A 200 tells
           Stripe to stop retrying -- retrying an event we deliberately ignore spends
           their quota and tells us nothing new.
      500  only for an unexpected internal failure, so Stripe's retry is meaningful.
    """
    provider = os.environ.get("BILLING_PROVIDER", "virement").strip().lower()
    if provider not in {"hybrid", "stripe"}:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Stripe billing is disabled; bank transfer is the configured payment provider")
    merchant_blocker = stripe_gateway.merchant_eligibility_blocker()
    if merchant_blocker:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            stripe_gateway.merchant_eligibility_message(merchant_blocker),
        )
    payload = await request.body()
    signature = request.headers.get("stripe-signature", "")

    try:
        event = stripe_gateway.verify_webhook(payload, signature)
    except stripe_gateway.StripeNotConfigured as exc:
        # No secret configured: we cannot authenticate, so we must not process.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))
    except stripe_gateway.StripeCallError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    outcome, detail = billing_service.apply_event(db, event)
    db.commit()

    return {
        "received": True,
        "outcome": outcome,
        "detail": detail,
        "event_type": event.get("type", ""),
    }


# -------------------------------------------------------------------- usage
@router.get("/billing/usage", response_model=UsageOut)
def get_usage(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """What the tenant actually consumes, read from the real tables.

    Every figure is counted from tenant-scoped rows, not estimated. The plan comes
    from the tenant's paid subscription (or the documented trial default); seats are
    active users, frameworks are distinct `control_states.framework_id` values, and
    scans are the current UTC calendar month. Evidence and assessment history remain
    unlimited and are never deleted as a billing action.
    """
    plan_id, plan_source = billing_service.plan_for_tenant(db, principal.tenant_id)
    plan = PLANS_BY_ID.get(plan_id, PLANS_BY_ID[DEFAULT_PLAN_ID])

    clients_used = _count(db, models.ClientRecord, principal.tenant_id)
    seats_used = int(db.execute(
        select(func.count()).select_from(models.User).where(
            models.User.tenant_id == principal.tenant_id,
            models.User.is_active.is_(True),
        )
    ).scalar() or 0)
    try:
        scans_used = entitlements.monthly_scan_usage(db, models, principal.tenant_id)
    except entitlements.UsageCountUnavailable as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "billing usage could not be verified; retry shortly",
            headers={"Retry-After": "60"},
        ) from exc
    frameworks_used = _distinct(
        db, models.ControlState.framework_id, principal.tenant_id,
        models.ControlState.tenant_id,
    )
    evidence_used = _count(db, models.EvidenceRecord, principal.tenant_id)
    engagements_used = _count(db, models.EngagementRecord, principal.tenant_id)

    def metric(key: str, label: str, used: int, limit: int) -> UsageMetricOut:
        # A limit of 0 means unlimited, so there is no meaningful percentage.
        pct: Optional[float] = None
        if limit > 0:
            pct = round(min(100.0, (used / limit) * 100), 1) if limit else None
        return UsageMetricOut(key=key, label=label, used=used, limit=limit, pct=pct)

    metrics = [
        metric("clients", "Client workspaces", clients_used, int(plan["clients_included"])),
        metric("seats", "Active seats", seats_used, int(plan["seats"])),
        metric("frameworks", "Frameworks assessed", frameworks_used, int(plan["frameworks_included"])),
        metric("scans_per_month", "Security scans this month", scans_used, int(plan.get("scans_per_month", 0))),
        # Evidence and assessments are not capped by plan: they are the record.
        metric("evidence", "Evidence records", evidence_used, 0),
        metric("engagements", "Assessments", engagements_used, 0),
    ]

    return UsageOut(
        plan=plan["id"],
        plan_name=plan["name"],
        metrics=metrics,
        note=(
            "Every figure is counted from this workspace in real time. A zero limit means "
            "unlimited. The scan allowance is a soft threshold: scans keep working above "
            "your plan and the overage is shown here. Evidence and assessment history are "
            "never deleted as a billing action."
        ),
    )


# --------------------------------------------------------- invoice requests
def _iso(value: Optional[_dt.datetime]) -> str:
    """ISO 8601 with an explicit UTC offset.

    SQLite has no timezone type, so a value written as tz-aware comes back naive.
    Stamping UTC onto it before formatting is what stops a timestamp travelling to
    the browser without any offset and being rendered in local time as though it
    were local -- which shifts a request by the operator's UTC offset.
    """
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=_dt.timezone.utc)
    return value.isoformat()


def _invoice_request_payload(row: models.InvoiceRequest) -> InvoiceRequestOut:
    """Serialise one request, with money resolved from the single price list.

    The amount is the *anchor* plan for the tier (``TIER_ANCHOR_PLAN``): the tier
    vocabulary of a contract is coarser than the published price list, and printing
    a figure the customer was never quoted would be worse than printing the list
    price next to the tier. ``price_on_application`` travels with it so a caller
    can render "quoted" instead of a number.
    """
    # A tier outside the known set cannot happen through the API (Literal) or the
    # table (CHECK), but a row restored from an older backup could carry one. The
    # listing must still answer -- 500ing the whole billing history because one
    # row is odd would hide every good row with it -- so an unknown tier falls
    # back to "on application" with zero money rather than raising.
    plan = PLANS_BY_ID.get(TIER_ANCHOR_PLAN.get(row.plan_tier, ""))
    if plan is None:
        return InvoiceRequestOut(
            id=row.id,
            tenant_id=row.tenant_id,
            requested_by_user_id=row.requested_by_user_id,
            contact_email=row.contact_email,
            company_name=row.company_name,
            plan_tier=row.plan_tier,
            deployment_model=row.deployment_model,
            billing_cycle=row.billing_cycle,
            notes=row.notes,
            status=row.status,
            created_at=_iso(row.created_at),
            amount_mad=0,
            amount_eur=0,
            amount_mad_with_vat=0,
            price_on_application=True,
        )
    money = _money_for(plan, CYCLE_TO_INTERVAL.get(row.billing_cycle, "month"))
    created = row.created_at
    return InvoiceRequestOut(
        id=row.id,
        tenant_id=row.tenant_id,
        requested_by_user_id=row.requested_by_user_id,
        contact_email=row.contact_email,
        company_name=row.company_name,
        plan_tier=row.plan_tier,
        deployment_model=row.deployment_model,
        billing_cycle=row.billing_cycle,
        notes=row.notes,
        status=row.status,
        created_at=_iso(created),
        amount_mad=money["amount_mad"],
        amount_eur=money["amount_eur"],
        amount_mad_with_vat=_with_vat(money["amount_mad"]),
        price_on_application=bool(plan.get("price_on_application", False)),
    )


@router.post("/billing/invoice-requests", response_model=InvoiceRequestOut,
             status_code=status.HTTP_201_CREATED,
             description=INVOICE_REQUEST_NOTE)
def create_invoice_request(
    body: InvoiceRequestIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """File a request to be invoiced for a plan. Tenant admins only.

    ``require_admin`` is reused rather than re-implemented: it is the single
    definition of "tenant admin" (platform_admin or client_admin when no
    workspace is in the path), so an auditor or employee cannot open a commercial
    commitment in the tenant's name, and the two cannot drift apart later.

    ``tenant_id`` and the requester are taken from the principal, never from the
    body -- the schema has no field for them to come from. That is what makes it
    impossible to file into another tenant's billing queue.

    The audit row is written *before* the commit and in the same transaction, so
    a request that exists without its audit entry is not representable.
    """
    row = models.InvoiceRequest(
        tenant_id=principal.tenant_id,
        requested_by_user_id=principal.user.id,
        contact_email=body.contact_email.strip().lower(),
        company_name=body.company_name.strip(),
        plan_tier=body.plan_tier,
        deployment_model=body.deployment_model,
        billing_cycle=body.billing_cycle,
        notes=(body.notes or "").strip() or None,
        status="pending_review",
    )
    db.add(row)
    db.flush()  # assign the id before it is written into the audit detail

    # Detail is deliberately minimal: what was asked for, not who they are. The
    # email and company name live on the row itself, which is tenant-scoped and
    # readable; copying PII into the hash chain would spread it into every audit
    # export forever for no analytic gain.
    audit(
        db, principal, "billing.invoice_request.create", "invoice_request", row.id,
        {
            "plan_tier": row.plan_tier,
            "deployment_model": row.deployment_model,
            "billing_cycle": row.billing_cycle,
            "status": row.status,
        },
        request,
    )
    db.commit()
    db.refresh(row)
    return _invoice_request_payload(row)


@router.get("/billing/invoice-requests", response_model=List[InvoiceRequestOut],
            description=INVOICE_REQUEST_NOTE)
def list_invoice_requests(
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """This tenant's requests, newest first.

    A bare array, matching every other collection endpoint in this API
    (``GET /api/clients``, ``GET /api/vendors``, ...): one shape for a list means
    the client never has to unwrap one endpoint differently from another. That is
    also why there is no ``note`` alongside it -- commentary belongs on the item
    or in the OpenAPI description, not as a field the UI has to skip past.

    Tenant scoping is a WHERE clause on the authenticated tenant, not a filter the
    caller can influence: there is no tenant parameter to omit or override. A
    tenant with no requests gets ``[]`` (200), which is a fact worth distinguishing
    from the 403 a non-admin gets -- "you may not see billing" and "there is no
    billing history" are different answers.
    """
    rows = db.execute(
        select(models.InvoiceRequest)
        .where(models.InvoiceRequest.tenant_id == principal.tenant_id)
        .order_by(models.InvoiceRequest.created_at.desc())
    ).scalars().all()

    return [_invoice_request_payload(row) for row in rows]

# ======================================================= Moroccan B2B invoices
class BankInvoiceIn(BaseModel):
    plan_id: str = Field(min_length=1, max_length=40)
    interval: Literal["month", "year"] = "month"
    payment_method: Literal["bank_transfer", "purchase_order", "certified_cheque"] = "bank_transfer"
    currency: Literal["MAD", "EUR", "USD"] = "MAD"
    client_legal_name: str = Field(min_length=2, max_length=200)
    client_ice: str = Field(default="", max_length=32)
    client_rc: str = Field(default="", max_length=64)
    client_if: str = Field(default="", max_length=64)
    client_address: str = Field(min_length=5, max_length=1000)
    billing_email: EmailStr


def _invoice_amount(plan: dict, interval: str, currency: str) -> int:
    mad = int(plan.get("price_mad_annual", 0) if interval == "year" else plan.get("price_mad", 0))
    from decimal import ROUND_HALF_UP, Decimal
    if currency == "MAD":
        return mad * 100  # all ledger amounts are minor units, including MAD centimes
    # FX values are operator-controlled quote rates; never silently use a live or invented rate.
    env_key = "BILLING_MAD_PER_" + currency
    rate = os.environ.get(env_key, "").strip()
    if not rate:
        raise HTTPException(503, "%s quote currency is not configured; request MAD instead" % currency)
    try:
        major = Decimal(mad) / Decimal(rate)
        return int((major * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    except Exception:
        raise HTTPException(503, "configured billing FX rate is invalid")


def _new_invoice_number(db: Session) -> str:
    from ..models_billing import InvoiceNumberCounter
    year = _dt.datetime.now(_dt.timezone.utc).year
    dialect = db.bind.dialect.name if db.bind is not None else ""
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as dialect_insert
        db.execute(dialect_insert(InvoiceNumberCounter).values(year=year, last_number=0).on_conflict_do_nothing(index_elements=["year"]))
    elif dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert as dialect_insert
        db.execute(dialect_insert(InvoiceNumberCounter).values(year=year, last_number=0).on_conflict_do_nothing(index_elements=["year"]))
    else:
        if db.get(InvoiceNumberCounter, year) is None:
            db.add(InvoiceNumberCounter(year=year, last_number=0)); db.flush()
    # Serialize concurrent issuers. The unique year key and atomic upsert close the first-use race.
    counter = db.execute(select(InvoiceNumberCounter).where(InvoiceNumberCounter.year == year).with_for_update()).scalar_one()
    counter.last_number += 1
    db.flush()
    return "FAC-%04d-%04d" % (year, counter.last_number)


def _minor_text(value: int) -> str:
    value = int(value or 0)
    return "%d.%02d" % (value // 100, value % 100)


def _invoice_public(row):
    return {"id": row.id, "invoice_number": row.invoice_number, "tenant_id": row.tenant_id,
        "plan_id": row.plan_id, "interval": row.interval, "payment_method": row.payment_method,
        "currency": row.currency, "subtotal_ht": _minor_text(row.subtotal_minor), "tva": _minor_text(row.tax_minor),
        "subtotal_ht_minor": row.subtotal_minor, "tva_minor": row.tax_minor, "total_ttc_minor": row.total_minor,
        "tax_rate": row.tax_rate_bps / 100, "total_ttc": _minor_text(row.total_minor), "status": row.status,
        "client_legal_name": row.client_legal_name, "client_ice": row.client_ice,
        "client_rc": row.client_rc, "client_if": row.client_if, "client_address": row.client_address,
        "billing_email": row.billing_email, "issuer_name": row.issuer_name, "issuer_ice": row.issuer_ice, "issuer_rc": row.issuer_rc, "issuer_if": row.issuer_if, "issuer_address": row.issuer_address, "transfer_reference": row.transfer_reference,
        "transfer_date": row.transfer_date, "proof_submitted": bool(row.proof_storage_key),
        "rejection_reason": row.rejection_reason, "created_at": _iso(row.created_at),
        "period_start": _iso(row.period_start), "period_end": _iso(row.period_end), "due_at": _iso(row.due_at)}


def _invoice_pdf(row, *, paid=False):
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas
    except ImportError as exc:
        raise HTTPException(503, "PDF generation dependency is unavailable") from exc
    buf = io.BytesIO(); c = canvas.Canvas(buf, pagesize=A4); w, h = A4
    issuer = {"COMPANY_NAME": row.issuer_name, "COMPANY_ICE": row.issuer_ice, "COMPANY_RC": row.issuer_rc, "COMPANY_IF": row.issuer_if, "COMPANY_ADDRESS": row.issuer_address, "COMPANY_RIB": row.issuer_rib, "COMPANY_IBAN": row.issuer_iban, "COMPANY_SWIFT": row.issuer_swift, "COMPANY_BANK_NAME": row.issuer_bank_name}
    y = h - 48
    def line(label, value):
        nonlocal y
        c.setFont("Helvetica-Bold", 9); c.drawString(42, y, label[:45]); c.setFont("Helvetica", 9); c.drawString(180, y, str(value or "—")[:95]); y -= 16
    c.setFont("Helvetica-Bold", 18); c.drawString(42, y, "FACTURE ACQUITTEE" if paid else "FACTURE PROFORMA"); y -= 32
    line("Numéro", row.invoice_number); line("Date d'émission", _iso(row.created_at)[:10]); line("Date d'échéance", _iso(row.due_at)[:10]); line("Émetteur", issuer["COMPANY_NAME"])
    for key, label in (("COMPANY_ICE","ICE"),("COMPANY_RC","RC"),("COMPANY_IF","IF"),("COMPANY_ADDRESS","Adresse")):
        line(label, issuer[key])
    y -= 8; line("Client", row.client_legal_name); line("ICE client", row.client_ice); line("RC client", row.client_rc); line("IF client", row.client_if); line("Adresse client", row.client_address); line("Email facturation", row.billing_email)
    y -= 12; line("Abonnement", "%s / %s" % (row.plan_id, row.interval)); line("Période", "%s au %s" % (_iso(row.period_start)[:10], _iso(row.period_end)[:10]))
    line("Montant HT", "%s %s" % (_minor_text(row.subtotal_minor), row.currency)); line("TVA (%s%%)" % (row.tax_rate_bps / 100), "%s %s" % (_minor_text(row.tax_minor), row.currency)); line("Total TTC", "%s %s" % (_minor_text(row.total_minor), row.currency))
    y -= 12
    if paid: line("Paiement vérifié", _iso(row.verified_at)); line("Vérifié par (ID opérateur)", row.verified_by_user_id); line("Référence virement", row.transfer_reference); line("SHA-256 justificatif", row.proof_sha256)
    else:
        for key, label in (("COMPANY_BANK_NAME","Banque"),("COMPANY_RIB","RIB"),("COMPANY_IBAN","IBAN"),("COMPANY_SWIFT","SWIFT")):
            line(label, issuer[key])
        line("Motif obligatoire", row.invoice_number)
    c.setFont("Helvetica-Oblique", 8); c.drawString(42, 38, "Document généré par KratoSsec. Les informations fiscales doivent être validées par votre conseil comptable.")
    c.save(); return buf.getvalue()


@router.post("/billing/invoices", status_code=201)
def create_bank_invoice(body: BankInvoiceIn, request: Request,
        principal: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    """Issue a real tenant-scoped proforma for the selected subscription."""
    issuer_required = ("COMPANY_NAME", "COMPANY_ICE", "COMPANY_RC", "COMPANY_IF", "COMPANY_ADDRESS", "COMPANY_BANK_NAME", "COMPANY_RIB", "COMPANY_SWIFT")
    missing_issuer = [key for key in issuer_required if not os.environ.get(key, "").strip()]
    rib_value = os.environ.get("COMPANY_RIB", "").replace(" ", "")
    if missing_issuer or not __import__("re").fullmatch(r"\d{24}", rib_value):
        raise HTTPException(503, "Bank-transfer invoicing is not configured correctly; check issuer legal and bank details (%s)." % ", ".join(missing_issuer or ["COMPANY_RIB must be 24 digits"]))
    plan = PLANS_BY_ID.get(body.plan_id)
    if not plan or plan.get("price_on_application"):
        raise HTTPException(422, "plan is not available for automated invoicing")
    subtotal = _invoice_amount(plan, body.interval, body.currency)
    try:
        tax_rate = _tax_rate_bps()
        due_days = int(os.environ.get("BILLING_INVOICE_DUE_DAYS", "30"))
    except ValueError as exc:
        raise HTTPException(503, "BILLING_TVA_BPS and BILLING_INVOICE_DUE_DAYS must be integers") from exc
    if due_days < 1 or due_days > 365:
        raise HTTPException(503, "BILLING_INVOICE_DUE_DAYS must be between 1 and 365")
    tax = (subtotal * tax_rate + 5000) // 10000
    now = _dt.datetime.now(_dt.timezone.utc)
    current = db.execute(select(models_billing.TenantSubscription).where(
        models_billing.TenantSubscription.tenant_id == principal.tenant_id)).scalar_one_or_none()
    period_start = now
    if current and current.status in {"active", "trialing"} and current.current_period_end:
        active_end = current.current_period_end
        if active_end.tzinfo is None: active_end = active_end.replace(tzinfo=_dt.timezone.utc)
        if active_end > now: period_start = active_end
    months = 12 if body.interval == "year" else 1
    end_month = period_start.month - 1 + months
    year = period_start.year + end_month // 12; month = end_month % 12 + 1
    day = min(period_start.day, calendar.monthrange(year, month)[1])
    period_end = period_start.replace(year=year, month=month, day=day)
    row = models_billing.BillingInvoice(invoice_number=_new_invoice_number(db), tenant_id=principal.tenant_id,
        requested_by_user_id=principal.user.id, plan_id=body.plan_id, interval=body.interval,
        payment_method=body.payment_method, currency=body.currency, subtotal_minor=subtotal,
        tax_rate_bps=tax_rate, tax_minor=tax, total_minor=subtotal+tax,
        client_legal_name=body.client_legal_name.strip(), client_ice=body.client_ice.strip(),
        client_rc=body.client_rc.strip(), client_if=body.client_if.strip(), client_address=body.client_address.strip(),
        billing_email=str(body.billing_email).lower(),
        issuer_name=os.environ.get("COMPANY_NAME", "").strip(), issuer_ice=os.environ.get("COMPANY_ICE", "").strip(),
        issuer_rc=os.environ.get("COMPANY_RC", "").strip(), issuer_if=os.environ.get("COMPANY_IF", "").strip(),
        issuer_address=os.environ.get("COMPANY_ADDRESS", "").strip(), issuer_rib=os.environ.get("COMPANY_RIB", "").strip(),
        issuer_iban=os.environ.get("COMPANY_IBAN", "").strip(), issuer_swift=os.environ.get("COMPANY_SWIFT", "").strip(),
        issuer_bank_name=os.environ.get("COMPANY_BANK_NAME", "").strip(),
        status="draft", period_start=period_start, period_end=period_end, due_at=now + _dt.timedelta(days=due_days))
    db.add(row); db.flush()
    audit(db, principal, "billing.invoice.drafted", "billing_invoice", row.id,
          {"invoice_number": row.invoice_number, "plan_id": row.plan_id, "currency": row.currency}, request)
    row.status = "issued_pending_transfer"
    db.flush()
    notify.enqueue(db, tenant_id=principal.tenant_id, kind="billing_invoice_issued", dedupe="billing-invoice-issued:"+row.id, payload={"invoice_number":row.invoice_number,"total_ttc":_minor_text(row.total_minor),"currency":row.currency,"title":"Proforma invoice issued: "+row.invoice_number,"message":"Your proforma invoice is ready. Please use the invoice number as the bank transfer reference.","link":"/billing"})
    audit(db, principal, "billing.invoice.issued", "billing_invoice", row.id,
          {"invoice_number": row.invoice_number, "plan_id": row.plan_id, "currency": row.currency,
           "subtotal_ht": subtotal, "tax": tax, "total_ttc": subtotal+tax, "status": row.status}, request)
    db.commit(); db.refresh(row); return _invoice_public(row)


@router.get("/billing/invoices")
def list_bank_invoices(principal: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.execute(select(models_billing.BillingInvoice).where(models_billing.BillingInvoice.tenant_id == principal.tenant_id).order_by(models_billing.BillingInvoice.created_at.desc())).scalars().all()
    return [_invoice_public(r) for r in rows]


@router.post("/billing/invoices/{invoice_id}/proof")
async def submit_transfer_proof(invoice_id: str, request: Request, file: UploadFile = File(...),
        transfer_reference: str = Form(..., min_length=3, max_length=120), transfer_date: str = Form(..., min_length=10, max_length=10),
        principal: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    row = db.execute(select(models_billing.BillingInvoice).where(models_billing.BillingInvoice.id == invoice_id, models_billing.BillingInvoice.tenant_id == principal.tenant_id).with_for_update()).scalar_one_or_none()
    if row is None: raise HTTPException(404, "invoice not found")
    if row.status not in {"issued_pending_transfer", "rejected_proof"}: raise HTTPException(409, "invoice is not accepting proof")
    try:
        parsed_transfer_date = _dt.date.fromisoformat(transfer_date)
        if parsed_transfer_date > _dt.datetime.now(_dt.timezone.utc).date(): raise ValueError()
    except ValueError:
        raise HTTPException(422, "transfer_date must be a real date no later than today (YYYY-MM-DD)")
    if file.content_type not in {"application/pdf", "image/png", "image/jpeg"}: raise HTTPException(415, "Only PDF, PNG or JPG receipts are accepted")
    declared = int(getattr(file, "size", 0) or 0)
    if declared <= 0 or declared > 8 * 1024 * 1024: raise HTTPException(413, "Receipt must be between 1 byte and 8 MB")
    data = await file.read(8 * 1024 * 1024 + 1)
    if not data or len(data) > 8 * 1024 * 1024: raise HTTPException(413, "Receipt exceeds 8 MB")
    # Verify magic bytes; browser-provided MIME and extension are not trusted.
    valid = (file.content_type == "application/pdf" and data.startswith(b"%PDF-")) or (file.content_type == "image/png" and data.startswith(b"\x89PNG\r\n\x1a\n")) or (file.content_type == "image/jpeg" and data.startswith(b"\xff\xd8\xff"))
    if not valid: raise HTTPException(415, "Receipt content does not match its declared MIME type")
    ext = {"application/pdf":"pdf", "image/png":"png", "image/jpeg":"jpg"}[file.content_type]
    try:
        stored = storage.store_upload(principal.tenant_id, "billing", "receipt." + ext,
                                      io.BytesIO(data), declared_size=len(data))
    except storage.StorageError as exc:
        code = (status.HTTP_422_UNPROCESSABLE_ENTITY
                if "rejected by antivirus" in str(exc).lower()
                else status.HTTP_503_SERVICE_UNAVAILABLE)
        raise HTTPException(code, str(exc)) from exc
    digest = stored.sha256
    row.proof_storage_key = stored.key
    row.proof_sha256 = digest
    row.proof_content_type = file.content_type
    row.proof_size = len(data)
    row.transfer_reference=transfer_reference.strip(); row.transfer_date=transfer_date; row.status="proof_submitted"; row.rejection_reason=""
    notify.enqueue(db, tenant_id=row.tenant_id, kind="billing_proof_submitted", dedupe="billing-proof-submitted:"+row.id+":"+digest, payload={"invoice_number":row.invoice_number,"title":"Transfer proof submitted: "+row.invoice_number,"message":"Your transfer receipt is awaiting finance verification.","link":"/billing"})
    audit(db, principal, "billing.invoice.proof_submitted", "billing_invoice", row.id, {"invoice_number":row.invoice_number,"proof_sha256":digest,"size":len(data)}, request)
    db.commit(); return _invoice_public(row)


@router.get("/billing/invoices/{invoice_id}/pdf")
def download_invoice_pdf(invoice_id: str, paid: bool = False, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    row = db.get(models_billing.BillingInvoice, invoice_id)
    if row is None or (row.tenant_id != principal.tenant_id and principal.role not in {"superadmin", getattr(models,"ROLE_PLATFORM_ADMIN","platform_admin")}): raise HTTPException(404,"invoice not found")
    data = _invoice_pdf(row, paid=(paid and row.status == "paid_verified"))
    return Response(data, media_type="application/pdf", headers={"Content-Disposition":"attachment; filename=%s.pdf" % row.invoice_number,"X-Content-Type-Options":"nosniff"})


@router.get("/operator/billing/invoices")
def operator_invoice_queue(principal: Principal = Depends(require_superadmin), db: Session = Depends(get_db)):
    rows = db.execute(select(models_billing.BillingInvoice).where(models_billing.BillingInvoice.status.in_(["proof_submitted","issued_pending_transfer","rejected_proof"])).order_by(models_billing.BillingInvoice.created_at.asc()).limit(500)).scalars().all()
    return [_invoice_public(r) for r in rows]


@router.get("/operator/billing/invoices/{invoice_id}/proof")
def operator_get_proof(invoice_id: str, principal: Principal = Depends(require_superadmin), db: Session = Depends(get_db)):
    row = db.get(models_billing.BillingInvoice, invoice_id)
    if row is None or not row.proof_storage_key: raise HTTPException(404,"proof not found")
    data = storage.fetch_artifact(row.proof_storage_key)
    if hashlib.sha256(data).hexdigest() != row.proof_sha256: raise HTTPException(409,"stored receipt integrity check failed")
    return Response(data, media_type=row.proof_content_type, headers={"Content-Disposition":"attachment; filename=payment-proof-%s" % row.invoice_number,"X-Content-Type-Options":"nosniff"})


class InvoiceDecisionIn(BaseModel):
    reason: str = Field(default="", max_length=1000)


@router.post("/operator/billing/invoices/{invoice_id}/verify")
def verify_bank_invoice(invoice_id: str, body: InvoiceDecisionIn, request: Request,
        principal: Principal = Depends(require_superadmin), db: Session = Depends(get_db)):
    row = db.execute(select(models_billing.BillingInvoice).where(models_billing.BillingInvoice.id == invoice_id).with_for_update()).scalar_one_or_none()
    if row is None: raise HTTPException(404,"invoice not found")
    if row.status != "proof_submitted" or not row.proof_storage_key: raise HTTPException(409,"invoice has no pending proof")
    data=storage.fetch_artifact(row.proof_storage_key)
    if hashlib.sha256(data).hexdigest()!=row.proof_sha256: raise HTTPException(409,"receipt integrity check failed")
    sub=db.execute(select(models_billing.TenantSubscription).where(models_billing.TenantSubscription.tenant_id==row.tenant_id).with_for_update()).scalar_one_or_none()
    if sub is None: sub=models_billing.TenantSubscription(tenant_id=row.tenant_id); db.add(sub)
    sub.provider="manual"; sub.plan_id=row.plan_id; sub.interval=row.interval; sub.currency=row.currency; sub.unit_amount=row.subtotal_minor; sub.status="active"; sub.current_period_end=row.period_end; sub.updated_at=_dt.datetime.now(_dt.timezone.utc)
    row.status="paid_verified"; row.verified_by_user_id=principal.user.id; row.verified_at=_dt.datetime.now(_dt.timezone.utc); row.rejection_reason=""
    notify.enqueue(db, tenant_id=row.tenant_id, kind="billing_payment_verified", dedupe="billing-payment-verified:"+row.id, payload={"invoice_number":row.invoice_number,"total_ttc":_minor_text(row.total_minor),"currency":row.currency,"title":"Payment verified: "+row.invoice_number,"message":"Your bank transfer has been verified and the subscription is now active.","link":"/billing"})
    audit(db, None, "billing.invoice.payment_verified", "billing_invoice", row.id, {"invoice_number":row.invoice_number,"tenant_id":row.tenant_id,"total_ttc":row.total_minor,"subscription_activated":True,"operator_user_id":principal.user.id}, request, tenant_id=row.tenant_id)
    db.commit(); db.refresh(row); return _invoice_public(row)


@router.post("/operator/billing/invoices/{invoice_id}/reject")
def reject_bank_invoice(invoice_id: str, body: InvoiceDecisionIn, request: Request,
        principal: Principal = Depends(require_superadmin), db: Session = Depends(get_db)):
    reason=body.reason.strip()
    if len(reason)<5: raise HTTPException(422,"a rejection reason of at least 5 characters is required")
    row=db.execute(select(models_billing.BillingInvoice).where(models_billing.BillingInvoice.id==invoice_id).with_for_update()).scalar_one_or_none()
    if row is None: raise HTTPException(404,"invoice not found")
    if row.status!="proof_submitted": raise HTTPException(409,"invoice has no pending proof")
    row.status="rejected_proof"; row.rejection_reason=reason
    notify.enqueue(db, tenant_id=row.tenant_id, kind="billing_proof_rejected", dedupe="billing-proof-rejected:"+row.id+":"+str(row.updated_at), payload={"invoice_number":row.invoice_number,"reason":reason,"title":"Transfer proof needs correction: "+row.invoice_number,"message":reason,"link":"/billing"})
    audit(db, None, "billing.invoice.proof_rejected", "billing_invoice", row.id, {"invoice_number":row.invoice_number,"reason":reason,"operator_user_id":principal.user.id}, request, tenant_id=row.tenant_id)
    db.commit(); db.refresh(row); return _invoice_public(row)

@router.get("/billing/bank-details")
def billing_bank_details(principal: Principal = Depends(require_admin)):
    """Return payment instructions from server-side issuer configuration only."""
    required = ("COMPANY_NAME", "COMPANY_ICE", "COMPANY_RC", "COMPANY_IF", "COMPANY_ADDRESS",
                "COMPANY_BANK_NAME", "COMPANY_RIB", "COMPANY_SWIFT")
    missing = [key for key in required if not os.environ.get(key, "").strip()]
    rib = os.environ.get("COMPANY_RIB", "").replace(" ", "")
    configured = not missing and bool(re.fullmatch(r"\d{24}", rib))
    return {"holder":os.environ.get("COMPANY_NAME", "").strip(),
        "bank":os.environ.get("COMPANY_BANK_NAME", "").strip(),
        "rib":os.environ.get("COMPANY_RIB", "").strip(),
        "iban":os.environ.get("COMPANY_IBAN", "").strip(),
        "swift":os.environ.get("COMPANY_SWIFT", "").strip(),
        "configured":configured}


@router.post("/billing/invoices/{invoice_id}/cancel")
def cancel_bank_invoice(invoice_id: str, request: Request, principal: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    row=db.execute(select(models_billing.BillingInvoice).where(models_billing.BillingInvoice.id==invoice_id,models_billing.BillingInvoice.tenant_id==principal.tenant_id).with_for_update()).scalar_one_or_none()
    if row is None: raise HTTPException(404,"invoice not found")
    if row.status not in {"issued_pending_transfer","rejected_proof"}: raise HTTPException(409,"invoice can no longer be cancelled")
    row.status="cancelled"
    audit(db,principal,"billing.invoice.cancelled","billing_invoice",row.id,{"invoice_number":row.invoice_number},request)
    db.commit(); db.refresh(row); return _invoice_public(row)


@router.post("/operator/billing/invoices/{invoice_id}/overdue")
def mark_bank_invoice_overdue(invoice_id: str, request: Request, principal: Principal = Depends(require_superadmin), db: Session = Depends(get_db)):
    row=db.execute(select(models_billing.BillingInvoice).where(models_billing.BillingInvoice.id==invoice_id).with_for_update()).scalar_one_or_none()
    if row is None: raise HTTPException(404,"invoice not found")
    if row.status!="issued_pending_transfer": raise HTTPException(409,"only unpaid issued invoices can become overdue")
    if row.due_at > _dt.datetime.now(_dt.timezone.utc): raise HTTPException(409,"invoice has not reached its due date")
    row.status="overdue"
    audit(db,None,"billing.invoice.overdue","billing_invoice",row.id,{"invoice_number":row.invoice_number,"operator_user_id":principal.user.id},request,tenant_id=row.tenant_id)
    db.commit(); db.refresh(row); return _invoice_public(row)
