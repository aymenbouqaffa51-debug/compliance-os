"""Persistent subscription state, written only from verified payment/finance actions.

WHY THIS TABLE EXISTS
---------------------
Before it, the billing router derived a tenant's plan from `DEFAULT_PLAN_ID` and its
trial window from `tenant.created_at`. That was honest but inert: paying changed
nothing, because there was nowhere to record that a payment had happened.

This table is that record. It is written by exactly one code path -- the Stripe
webhook handler, after `stripe.Webhook.construct_event` has verified the signature --
and read by the billing router. The direction matters: nothing a browser sends can
set a plan. A tenant becomes paid because Stripe told us so, signed.

WHY STATUS AND PLAN ARE SEPARATE COLUMNS
----------------------------------------
Stripe models a subscription as (status, price). A subscription can be `active` on a
plan someone will cancel at period end, or `past_due` while still nominally on that
plan. Storing only a plan would make a failed payment look like a healthy account;
storing only a status would lose what they are paying for. Both are kept, and
`to_public` reports both rather than collapsing them.

NO AMOUNT IS STORED AS A FLOAT. `unit_amount` on the Stripe side is minor units
(centimes); it is stored as an integer for the same reason every price in this
codebase is an integer.
"""

from __future__ import annotations

import datetime as _dt
import uuid

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


class TenantSubscription(Base):
    """One tenant's payment-provider subscription, as last confirmed by webhook.

    `tenant_id` is UNIQUE: a tenant has at most one live subscription. Stripe itself
    allows several, but this product sells one plan per workspace, and allowing a
    second row would make "what is this tenant paying for" ambiguous -- the exact
    ambiguity that produces a support ticket and a refund.
    """

    __tablename__ = "tenant_subscriptions"
    __table_args__ = (
        Index("ix_tenant_subscriptions_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), unique=True, index=True
    )

    # ---- provider identifiers -------------------------------------------------
    # The Stripe customer id, persisted on first successful checkout so the billing
    # portal can be opened later without asking the customer to pay twice.
    provider: Mapped[str] = mapped_column(String(20), default="stripe")
    customer_id: Mapped[str] = mapped_column(String(120), default="", index=True)
    subscription_id: Mapped[str] = mapped_column(String(120), default="", index=True)
    price_id: Mapped[str] = mapped_column(String(120), default="")

    # ---- what they are paying for ---------------------------------------------
    plan_id: Mapped[str] = mapped_column(String(40), default="")
    interval: Mapped[str] = mapped_column(String(20), default="month")
    #: Minor units (centimes for MAD/EUR), integer. 0 when unknown.
    unit_amount: Mapped[int] = mapped_column(Integer, default=0)
    currency: Mapped[str] = mapped_column(String(8), default="")

    # ---- lifecycle ------------------------------------------------------------
    #: Mirrors the Stripe status string verbatim (active, trialing, past_due,
    #: canceled, incomplete, unpaid). Stored rather than mapped onto a private enum:
    #: a status Stripe adds tomorrow must not be silently swallowed, and the UI can
    #: show it as given.
    status: Mapped[str] = mapped_column(String(40), default="")
    current_period_end: Mapped[_dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cancel_at_period_end: Mapped[bool] = mapped_column(default=False)

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    #: The id of the last webhook event applied. Idempotency guard: Stripe retries
    #: deliveries, and applying `invoice.paid` twice must not double-extend a period.
    last_event_id: Mapped[str] = mapped_column(String(120), default="")
    last_event_at: Mapped[_dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    #: Free-text last error from a failed provider call, for the status screen. Never
    #: a secret: the caller redacts before writing.
    last_error: Mapped[str] = mapped_column(Text, default="")

    def to_public(self) -> dict:
        """The shape the billing router returns. No provider secrets, ever."""
        return {
            "plan_id": self.plan_id,
            "interval": self.interval,
            "status": self.status,
            "currency": self.currency,
            "unit_amount": int(self.unit_amount or 0),
            "current_period_end": (
                self.current_period_end.isoformat() if self.current_period_end else None
            ),
            "cancel_at_period_end": bool(self.cancel_at_period_end),
            "has_customer": bool(self.customer_id),
            "provider": self.provider,
        }


class ProcessedStripeEvent(Base):
    """Durable event-id ledger; webhook replays remain idempotent after later events.

    The provider event id is the primary key. Only routing metadata and the resulting
    outcome are retained, never the full Stripe payload (which can contain customer
    and payment details). `tenant_id` is intentionally not a foreign key so a tenant
    erasure does not make the delivery ledger impossible to retain for deduplication.
    """

    __tablename__ = "processed_stripe_events"
    __table_args__ = (
        Index("ix_processed_stripe_events_tenant", "tenant_id"),
        Index("ix_processed_stripe_events_processed", "processed_at"),
    )

    event_id: Mapped[str] = mapped_column(String(255), primary_key=True)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    tenant_id: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    stripe_created_at: Mapped[int | None] = mapped_column(Integer, nullable=True)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False, default="processing")
    detail: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    processed_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

class BillingInvoice(Base):
    """Immutable commercial snapshot and auditable Moroccan B2B payment lifecycle."""
    __tablename__ = "billing_invoices"
    __table_args__ = (
        Index("ix_billing_invoice_tenant_created", "tenant_id", "created_at"),
        Index("ix_billing_invoice_status_created", "status", "created_at"),
        CheckConstraint("status IN ('draft','issued_pending_transfer','proof_submitted','paid_verified','rejected_proof','overdue','cancelled')", name="ck_billing_invoice_status"),
        CheckConstraint("currency IN ('MAD','EUR','USD')", name="ck_billing_invoice_currency"),
        CheckConstraint("payment_method IN ('bank_transfer','purchase_order','certified_cheque')", name="ck_billing_invoice_payment_method"),
        CheckConstraint("subtotal_minor >= 0 AND tax_minor >= 0 AND total_minor = subtotal_minor + tax_minor", name="ck_billing_invoice_amounts"),
    )
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    invoice_number: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    requested_by_user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    plan_id: Mapped[str] = mapped_column(String(40), nullable=False)
    interval: Mapped[str] = mapped_column(String(12), nullable=False)
    payment_method: Mapped[str] = mapped_column(String(24), nullable=False, default="bank_transfer")
    currency: Mapped[str] = mapped_column(String(3), nullable=False, default="MAD")
    subtotal_minor: Mapped[int] = mapped_column(Integer, nullable=False)
    tax_rate_bps: Mapped[int] = mapped_column(Integer, nullable=False, default=2000)
    tax_minor: Mapped[int] = mapped_column(Integer, nullable=False)
    total_minor: Mapped[int] = mapped_column(Integer, nullable=False)
    client_legal_name: Mapped[str] = mapped_column(String(200), nullable=False)
    client_ice: Mapped[str] = mapped_column(String(32), default="")
    client_rc: Mapped[str] = mapped_column(String(64), default="")
    client_if: Mapped[str] = mapped_column(String(64), default="")
    client_address: Mapped[str] = mapped_column(Text, default="")
    billing_email: Mapped[str] = mapped_column(String(320), nullable=False)
    issuer_name: Mapped[str] = mapped_column(String(200), default="")
    issuer_ice: Mapped[str] = mapped_column(String(32), default="")
    issuer_rc: Mapped[str] = mapped_column(String(64), default="")
    issuer_if: Mapped[str] = mapped_column(String(64), default="")
    issuer_address: Mapped[str] = mapped_column(Text, default="")
    issuer_rib: Mapped[str] = mapped_column(String(64), default="")
    issuer_iban: Mapped[str] = mapped_column(String(64), default="")
    issuer_swift: Mapped[str] = mapped_column(String(32), default="")
    issuer_bank_name: Mapped[str] = mapped_column(String(120), default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="issued_pending_transfer")
    transfer_reference: Mapped[str] = mapped_column(String(120), default="")
    transfer_date: Mapped[str] = mapped_column(String(10), default="")
    proof_storage_key: Mapped[str] = mapped_column(Text, default="")
    proof_sha256: Mapped[str] = mapped_column(String(64), default="")
    proof_content_type: Mapped[str] = mapped_column(String(80), default="")
    proof_size: Mapped[int] = mapped_column(Integer, default=0)
    rejection_reason: Mapped[str] = mapped_column(Text, default="")
    verified_by_user_id: Mapped[str] = mapped_column(String(32), default="")
    verified_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    period_start: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    period_end: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    due_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class InvoiceNumberCounter(Base):
    __tablename__ = "invoice_number_counters"
    year: Mapped[int] = mapped_column(Integer, primary_key=True)
    last_number: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
