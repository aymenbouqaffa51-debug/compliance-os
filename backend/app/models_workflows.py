"""Models for Phase 2: GRC workflow persistence, training, notifications, outbox.

WHY ONE MODULE
These tables are one lifecycle: a workflow (access review, incident, BCP test) becomes due,
which produces a notification, which is delivered through the outbox. Splitting them across
files would scatter a single causal chain and make the drainer's queries unreadable.

CONVENTIONS copied from models.py / models_surfaces.py on purpose, so nothing downstream has
to care which module a table came from: 32-char uuid-hex primary keys, calendar dates as ISO
strings (a date must not shift with a timezone), JSON as text, and EVERY row carries
`tenant_id`, with `client_id` where the row belongs to one workspace.
"""

from __future__ import annotations

import datetime as _dt
import uuid
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


# ============================================================ 2a: access reviews
class AccessReviewCampaign(Base):
    """One access-review cycle for one workspace.

    WHY A CAMPAIGN ROW EXISTS AT ALL
    The engine in `grc_workflows.py` is pure functions over `ReviewItem` dataclasses -- it has
    no notion of "this review is closed" or "who owns it". Persisting only the items would mean
    `can_close_campaign` could never be enforced, because nothing would remember that a
    campaign is a thing with a lifecycle.
    """

    __tablename__ = "access_review_campaigns"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(200), default="")
    #: `open` | `closed`. Closing is gated by `can_close_campaign`, which refuses while any
    #: entitlement is still unreviewed -- an access review that closes with nobody having
    #: looked at half the entitlements is worse than no review, because it produces evidence
    #: that a control operated when it did not.
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    due_at: Mapped[str] = mapped_column(String(40), default="")
    closed_at: Mapped[str] = mapped_column(String(40), default="")
    closed_by: Mapped[str] = mapped_column(String(320), default="")
    created_by: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AccessReviewDecision(Base):
    """One entitlement belonging to one person, plus the decision recorded about it.

    `entitlement` is free text rather than a foreign key into an integrations table, matching
    the engine's reasoning: most customers review systems we never connect to, and modelling
    only connected systems would exclude the access that matters most (the domain controller,
    the HR system, the bank portal).
    """

    __tablename__ = "access_review_decisions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), index=True
    )
    campaign_id: Mapped[str] = mapped_column(String(32), index=True, default="")
    person_email: Mapped[str] = mapped_column(String(320), default="")
    person_name: Mapped[str] = mapped_column(String(200), default="")
    system: Mapped[str] = mapped_column(String(200), default="")
    entitlement: Mapped[str] = mapped_column(String(400), default="")
    privileged: Mapped[bool] = mapped_column(Boolean, default=False)
    #: "" until decided. Valid values come from `grc_workflows.ACCESS_DECISIONS`.
    decision: Mapped[str] = mapped_column(String(20), default="", index=True)
    decided_by: Mapped[str] = mapped_column(String(320), default="")
    decided_at: Mapped[str] = mapped_column(String(40), default="")
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ================================================================= 2a: incidents
class Incident(Base):
    """A security or privacy incident, mirroring `grc_workflows.Incident`.

    WHY THE TABLE MIRRORS THE ENGINE FIELD-FOR-FIELD
    The engine encodes the Law 09-08 obligations this product exists to make auditable:
    whether personal data was involved, WHO signed the notification determination and WHEN,
    and the two distinct notification dates (regulator vs data subjects). Persisting a
    reduced version would discard precisely the facts an auditor asks for, and the engine
    could then never be run against stored state.

    WHY THE DEADLINE IS STORED, NOT COMPUTED ON READ
    The clock starts at `detected_at`, and the window depends on the regime. Computing it at
    read time from a hardcoded number would silently rewrite every historical incident the day
    that number changes. `notification_due_at` freezes what the customer was held to.
    """

    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), index=True
    )
    title: Mapped[str] = mapped_column(String(300), default="")
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    narrative: Mapped[str] = mapped_column(Text, default="")
    detected_at: Mapped[str] = mapped_column(String(40), default="")
    contained_at: Mapped[str] = mapped_column(String(40), default="")
    #: Frozen regulatory deadline, computed once at creation from detected_at + window.
    notification_due_at: Mapped[str] = mapped_column(String(40), default="")
    #: Personal-data involvement is recorded EXPLICITLY, never inferred from the narrative.
    involves_personal_data: Mapped[bool] = mapped_column(Boolean, default=False)
    data_subjects_affected_estimate: Mapped[int] = mapped_column(Integer, default=0)
    #: Nullable tri-state: None = not yet determined, True/False = a human decided.
    notification_required: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    notification_determined_by: Mapped[str] = mapped_column(String(320), default="")
    notification_determined_at: Mapped[str] = mapped_column(String(40), default="")
    regulator_notified_at: Mapped[str] = mapped_column(String(40), default="")
    subjects_notified_at: Mapped[str] = mapped_column(String(40), default="")
    review_owner: Mapped[str] = mapped_column(String(320), default="")
    review_due_at: Mapped[str] = mapped_column(String(40), default="")
    review_completed_at: Mapped[str] = mapped_column(String(40), default="")
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    corrective_actions: Mapped[str] = mapped_column(Text, default="[]")
    closed_at: Mapped[str] = mapped_column(String(40), default="")
    created_by: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ==================================================================== 2a: BCP
class BcpPlan(Base):
    """A business-continuity plan and when it was last tested.

    `last_tested_at` and `test_interval_days` are separate from `test_due_at` so the UI can say
    "never tested" distinctly from "test overdue". A plan that has never been tested is a
    materially different finding from one tested last year, and collapsing both into a single
    overdue flag loses that.
    """

    __tablename__ = "bcp_plans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(300), default="")
    scope: Mapped[str] = mapped_column(Text, default="")
    owner: Mapped[str] = mapped_column(String(320), default="")
    rto_hours: Mapped[int] = mapped_column(Integer, default=0)
    test_interval_days: Mapped[int] = mapped_column(Integer, default=365)
    last_tested_at: Mapped[str] = mapped_column(String(40), default="")
    test_due_at: Mapped[str] = mapped_column(String(40), default="")
    status: Mapped[str] = mapped_column(String(20), default="active", index=True)
    created_by: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ============================================================ 2b: training records
class TrainingRecord(Base):
    """One person's completion of one course.

    REPLACES `models_product.security_training_at`
    That column was a single ISO date per person -- it could not express WHICH course, could
    not represent an expired certificate, and could not distinguish "assigned" from "waived".
    A compliance programme needs all three, so the scalar is migrated into rows and dropped.

    `certificate_key` is an object-store key, never a public URL: a training certificate can
    carry a person's name and a score, and a guessable URL would leak it.
    """

    __tablename__ = "training_records"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), index=True
    )
    #: Points at a personnel row when the person is in the register; free text otherwise.
    user_or_personnel_id: Mapped[str] = mapped_column(String(64), default="", index=True)
    person_email: Mapped[str] = mapped_column(String(320), default="", index=True)
    course_name: Mapped[str] = mapped_column(String(300), default="")
    campaign_id: Mapped[str] = mapped_column(String(64), default="", index=True)
    #: assigned | in_progress | completed | overdue | waived
    status: Mapped[str] = mapped_column(String(20), default="assigned", index=True)
    assigned_at: Mapped[str] = mapped_column(String(40), default="")
    completed_at: Mapped[str] = mapped_column(String(40), default="")
    renewal_due_at: Mapped[str] = mapped_column(String(40), default="")
    certificate_key: Mapped[str] = mapped_column(String(400), default="")
    created_by: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        # One row per person per course per campaign. Without this, the CSV importer would
        # duplicate on re-import and the completion percentage would exceed 100%.
        Index("ix_training_unique", "tenant_id", "client_id", "person_email",
              "course_name", "campaign_id"),
    )


# ================================================================ 2c: notifications
class Notification(Base):
    """An in-app notification for one user.

    NOT an email record and NOT the outbox: this is what the bell icon counts. Keeping it
    separate from `NotificationOutbox` matters because they have different guarantees -- a
    notification must survive forever (the user may log in next week), whereas an outbox row
    is deleted or marked dead once delivery is settled.
    """

    __tablename__ = "notifications"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    user_id: Mapped[str] = mapped_column(String(32), index=True, default="")
    kind: Mapped[str] = mapped_column(String(60), default="")
    title: Mapped[str] = mapped_column(String(300), default="")
    body: Mapped[str] = mapped_column(Text, default="")
    link: Mapped[str] = mapped_column(String(400), default="")
    read_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, index=True
    )


class NotificationOutbox(Base):
    """A reliable-delivery row for an outgoing message.

    WHY AN OUTBOX AND NOT A DIRECT SEND
    Sending inside the business transaction means a provider timeout rolls back the business
    change, or a committed change is never announced. The outbox decouples them: the row is
    written in the SAME transaction as the change (so it cannot be lost), and a drainer
    delivers it afterwards with retries.

    `dedupe_key` is UNIQUE and is what makes the drainer idempotent. Without it, a crash
    between "sent" and "marked sent" duplicates the message -- and for a KEV alert or an
    incident-deadline reminder, a duplicate every retry cycle is how a customer learns to
    ignore alerts entirely.

    `status`: pending -> sent | failed -> dead. `attempts` caps at 8; beyond that the row is
    marked `dead` and left visible for an operator rather than retried forever.
    """

    __tablename__ = "notification_outbox"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    client_id: Mapped[str] = mapped_column(String(32), default="", index=True)
    kind: Mapped[str] = mapped_column(String(60), default="")
    payload: Mapped[str] = mapped_column(Text, default="{}")
    dedupe_key: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, index=True
    )
    last_error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    sent_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("dedupe_key", name="uq_notification_outbox_dedupe"),
    )

# ============================================== 2d: per-check scheduling state
class CheckScheduleState(Base):
    """When one (tenant, client, check) was last evaluated, and what it said.

    WHY A ROW PER CHECK RATHER THAN A COLUMN ON THE CONTROL
    A control can be evidenced by many checks (AWS root MFA, an MDM policy, a manual attestation).
    Storing `last_checked_at` on the control would collapse them into one timestamp and lose the
    ability to re-run ONLY the stale ones -- which is the entire point of a per-check cadence.

    WHY THE LAST OUTCOME IS STORED
    Drift is a CHANGE, not a state. To report "this regressed" the scheduler must know what the
    check said last time; recomputing it from the evidence register would require re-deriving
    history that is cheaper and more honest to record at the moment it was observed.
    """

    __tablename__ = "check_schedule_state"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), index=True
    )
    check_id: Mapped[str] = mapped_column(String(120), index=True)
    #: ``pass`` | ``fail`` | ``unknown`` -- the engine's OUTCOMES vocabulary.
    last_outcome: Mapped[str] = mapped_column(String(20), default="", index=True)
    last_checked_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    #: Copied from the check definition at run time, so a later YAML change does not
    #: retroactively make a check "due" for every existing customer.
    cadence_days: Mapped[int] = mapped_column(Integer, default=30)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        # One state row per (tenant, client, check). Without this the scheduler would insert a
        # new row every sweep and `last_checked_at` would never describe a single check.
        UniqueConstraint(
            "tenant_id", "client_id", "check_id", name="uq_check_state_scope"
        ),
    )

# ================================================ 2e: gated trust documents
class TrustDocument(Base):
    """A document behind the Trust Center gate (pentest summary, SOC report, DPA...).

    `storage_key` IS NEVER SERIALISED TO AN ANONYMOUS VISITOR.
    The public listing exposes type, title, scope and date only. A file URL -- even an
    unguessable one -- is a bearer credential, and putting one in a public page is the same class
    of mistake as a token in a URL: it survives in caches, referrers and screenshots.
    """

    __tablename__ = "trust_documents"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), index=True
    )
    #: e.g. ``pentest_summary`` | ``soc2`` | ``dpa`` | ``iso_certificate``
    doc_type: Mapped[str] = mapped_column(String(60), default="")
    title: Mapped[str] = mapped_column(String(300), default="")
    scope: Mapped[str] = mapped_column(String(300), default="")
    document_date: Mapped[str] = mapped_column(String(40), default="")
    #: Object-store key. Internal only; never returned by a public endpoint.
    storage_key: Mapped[str] = mapped_column(String(500), default="")
    #: Whether the file needs an approved NDA-backed request to download.
    gated: Mapped[bool] = mapped_column(Boolean, default=True)
    published: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_by: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class TrustDocumentRequest(Base):
    """An anonymous visitor's request for a gated document.

    WHY THE REQUEST IS A ROW AND NOT AN EMAIL
    An approval with an expiry needs durable state: the download endpoint must re-check
    approval, expiry and revocation on EVERY call. If approval lived only in a mailbox, every
download would be unverifiable.

    `nda_version_hash` records WHICH revision of the NDA the visitor accepted. A version label
    stops being proof the moment the text is edited; a hash can be re-checked against the bytes.
    """

    __tablename__ = "trust_document_requests"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), index=True
    )
    document_id: Mapped[str] = mapped_column(String(32), index=True)
    requester_name: Mapped[str] = mapped_column(String(200), default="")
    requester_email: Mapped[str] = mapped_column(String(320), default="", index=True)
    requester_company: Mapped[str] = mapped_column(String(200), default="")
    nda_accepted: Mapped[bool] = mapped_column(Boolean, default=False)
    nda_version_hash: Mapped[str] = mapped_column(String(64), default="")
    #: pending | approved | denied | revoked
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    decided_by: Mapped[str] = mapped_column(String(320), default="")
    decided_at: Mapped[str] = mapped_column(String(40), default="")
    #: Approval window. The download endpoint refuses past this on EVERY request.
    expires_at: Mapped[str] = mapped_column(String(40), default="")
    deny_reason: Mapped[str] = mapped_column(String(500), default="")
    #: Set when the requester first downloads, so a "who has seen this" question is answerable.
    first_downloaded_at: Mapped[str] = mapped_column(String(40), default="")
    download_count: Mapped[int] = mapped_column(Integer, default=0)
    #: SHA-256 of the claim session value. THE COOKIE IS ONLY HONOURED WHEN THIS MATCHES.
    #:
    #: It used to be computed in `claim_download` and thrown away (`_ = row_claim`), and the
    #: download endpoint read only the part of the cookie before the dot. Anyone who knew a
    #: request id -- returned by the original request call -- could send
    #: `trust_requester=<request_id>.anything` and download every gated PDF without proving
    #: the email or ever calling claim. Only a digest is stored, so a database read yields
    #: nothing that can be replayed as a cookie.
    claim_token_hash: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
