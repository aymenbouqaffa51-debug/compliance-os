"""Models for three buyer-facing surfaces: trust centre, policies, questionnaires.

Why a separate module rather than appending to ``models.py``: these three tables
are one coherent feature (what a vendor shows a buyer, and the paperwork that
backing it up requires), and keeping them together means a future reader can see
the whole lifecycle in one file instead of hunting through 500 lines of
assessment tables.

Two naming collisions with ``models.py`` are deliberate and worth knowing about:

  * ``models.Questionnaire`` / ``models.PolicyDocument`` are the older, uploaded
    -file pipeline: a whole questionnaire parsed into one JSON blob, and a
    generated policy document versioned for acknowledgement. They are still used
    by ``routers/workspace.py`` and are left untouched.
  * ``Questionnaire`` and ``Policy`` here are the row-per-question, row-per-policy
    registers a compliance programme is actually operated from. Different tables
    (``questionnaire_campaigns``, ``policy_register``) so the class name can stay
    the obvious one without colliding at the SQL level.

Conventions are copied from ``models.py`` on purpose so nothing downstream has
to care which module a table came from: 32-char uuid hex primary keys, calendar
dates stored as ISO strings (a date must not shift with a timezone), JSON lists
stored as text, and every row carrying ``tenant_id`` plus a ``client_id``.
"""

from __future__ import annotations

import datetime as _dt
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


# --------------------------------------------------------------- trust centre
class TrustCenterConfig(Base):
    """One public trust page per client workspace.

    The booleans are not cosmetic: each one is a decision about what a buyer, a
    competitor and a search engine are allowed to see. They are stored rather
    than derived so that changing what a page exposes is an explicit, auditable
    act instead of a side effect of adding a column somewhere else.

    ``verify_token`` backs an optional secondary URL that a procurement team can
    use to confirm a page is genuinely the vendor's and reproduces it. It is not
    a secret -- the page it confirms is public -- it exists so a link pasted into
    an email can be checked against the same page fetched independently.
    """

    __tablename__ = "trust_center_configs"
    __table_args__ = (
        UniqueConstraint("client_id", name="uq_trust_center_client"),
        UniqueConstraint("slug", name="uq_trust_center_slug"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)

    # Public identifier. Two tenants may both have a client called "atlas", so the
    # slug is globally unique and is generated from the client slug at creation.
    slug: Mapped[str] = mapped_column(String(80), nullable=False, index=True)

    headline: Mapped[str] = mapped_column(String(200), default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    contact_email: Mapped[str] = mapped_column(String(320), default="")

    show_frameworks: Mapped[bool] = mapped_column(Boolean, default=True)
    show_controls_count: Mapped[bool] = mapped_column(Boolean, default=True)
    show_evidence_categories: Mapped[bool] = mapped_column(Boolean, default=True)
    show_policies: Mapped[bool] = mapped_column(Boolean, default=True)
    show_subprocessors: Mapped[bool] = mapped_column(Boolean, default=True)
    show_uptime: Mapped[bool] = mapped_column(Boolean, default=False)

    published: Mapped[bool] = mapped_column(Boolean, default=False)
    verify_token: Mapped[str] = mapped_column(String(64), default="", index=True)

    # `require_nda` is a deliberate decision, not an inherited default: a Trust Center
    # that publishes pen-test summaries should gate them, and the vendor must choose.
    # `nda_sha256_at_publish` records which agreement text was in force, so the public
    # page can tell a returning reader that the terms changed under them.
    require_nda: Mapped[bool] = mapped_column(Boolean, default=False)
    nda_title: Mapped[str] = mapped_column(String(200), default="")
    nda_text: Mapped[str] = mapped_column(Text, default="")

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now)


class Subprocessor(Base):
    """A third party that processes data *for this client*, published on its page.

    Deliberately client-scoped rather than reusing ``models_product.Vendor``.
    The vendor register is tenant-wide by design (one programme per SME), so
    publishing it would show a consultancy's entire supplier list on every
    client's public page. A trust page is read by strangers; the source of what
    it publishes has to be scoped to the company the page is about.

    Only four fields are ever published -- name, country, category, purpose --
    and the public projection reads them through an explicit allowlist, so a
    column added here later does not silently become public.
    """

    __tablename__ = "subprocessors"
    __table_args__ = (
        UniqueConstraint("client_id", "name", name="uq_subprocessor_name"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    country: Mapped[str] = mapped_column(String(80), default="")
    category: Mapped[str] = mapped_column(String(60), default="")
    purpose: Mapped[str] = mapped_column(String(200), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


# -------------------------------------------------------------------- policies
POLICY_CATEGORIES = ["access", "operations", "hr", "privacy", "security", "continuity", "other"]
POLICY_STATUSES = ["draft", "in_review", "approved", "published", "retired"]


class Policy(Base):
    """A controlled document with a lifecycle, not a file upload.

    The lifecycle is the whole point, and the router enforces it: a policy cannot
    be approved without a named approver, and cannot be published until it has
    been approved. That is the sequence an auditor checks, and a system that lets
    you skip it produces documents that prove nothing.

    ``review_due`` is a calendar date (ISO string). An approval that never
    expires is how a policy library rots; the page surfaces overdue reviews.
    """

    __tablename__ = "policy_register"
    __table_args__ = (
        Index("ix_policy_client_status", "client_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(30), default="other")
    version: Mapped[int] = mapped_column(Integer, default=1)
    status: Mapped[str] = mapped_column(String(20), default="draft")

    owner: Mapped[str] = mapped_column(String(200), default="")
    approved_by: Mapped[str] = mapped_column(String(200), default="")
    approved_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_due: Mapped[str] = mapped_column(String(20), default="")

    framework_refs: Mapped[str] = mapped_column(Text, default="[]")
    body_md: Mapped[str] = mapped_column(Text, default="")
    published: Mapped[bool] = mapped_column(Boolean, default=False)

    # When this version last came into force. Not in the original field list, and
    # added for a reason that shows up in the audit trail: `published` alone is a
    # boolean that goes back to False when a policy is withdrawn, so without this
    # column there is no way to tell "never published" from "withdrawn", and an
    # edit after withdrawal would silently reuse the old version number. A
    # re-publication of a policy that was once in force must be a new version,
    # because the approval on file covers the previous text.
    published_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now)


# -------------------------------------------------------------- questionnaires
QUESTIONNAIRE_STATUSES = ["draft", "in_progress", "submitted"]
ANSWER_STATUSES = ["unanswered", "draft", "answered", "na"]


class Questionnaire(Base):
    """A buyer's security questionnaire, tracked as individual questions.

    One row per questionnaire, one ``QuestionAnswer`` row per question. The older
    ``models.Questionnaire`` stores everything as a JSON blob because it only ever
    had to hold a drafted document; this one has to answer "which questions are
    still open, and which of the closed ones rest on real evidence", which is a
    query, not a blob read.
    """

    __tablename__ = "questionnaire_campaigns"
    __table_args__ = (
        Index("ix_questionnaire_client_status", "client_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    customer: Mapped[str] = mapped_column(String(255), default="")
    due_date: Mapped[str] = mapped_column(String(20), default="")
    status: Mapped[str] = mapped_column(String(20), default="draft")
    framework_hint: Mapped[str] = mapped_column(String(80), default="")

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now)


class QuestionAnswer(Base):
    """One question, its answer, and — the commercially important part — what
    backs that answer.

    ``control_refs`` names the controls this answer rests on. When at least one
    referenced control has evidence recorded against it, the answer is *backed*:
    a buyer can audit it. When it does not, the answer is a typed paragraph,
    which is worth less. The API returns that distinction so the UI can show it,
    because "answered from control A.5.15 with evidence" is what closes a deal
    and a confident paragraph is not.
    """

    __tablename__ = "questionnaire_answers"
    __table_args__ = (
        Index("ix_answer_questionnaire", "questionnaire_id"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    questionnaire_id: Mapped[str] = mapped_column(
        ForeignKey("questionnaire_campaigns.id", ondelete="CASCADE"))

    question: Mapped[str] = mapped_column(Text, nullable=False)
    answer_md: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="unanswered")

    framework_refs: Mapped[str] = mapped_column(Text, default="[]")
    control_refs: Mapped[str] = mapped_column(Text, default="[]")
    evidence_note: Mapped[str] = mapped_column(Text, default="")

    position: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now)


# ============================================================== auditor workflow
#
# An auditor is not a read-only user with fewer buttons. They are an outside party who
# must be able to ASK for evidence, COMMENT in a preserved thread, and RECEIVE a package
# whose contents are provably the bytes we held. The `external_auditor` role already
# cannot write control state (it is excluded from WRITE_ROLES); these tables add the
# part that makes the relationship usable without weakening that independence.


class EvidenceRequest(Base):
    """An auditor asking a client for specific evidence.

    Deliberately has NO verdict field. Adequacy is the auditor's conclusion in their
    report, not a column in our database. Putting it here would move the auditor's
    judgement inside the vendor's system, which is the independence an audit depends on.
    """

    __tablename__ = "evidence_requests"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    control_id: Mapped[str] = mapped_column(String(40), default="")
    framework_id: Mapped[str] = mapped_column(String(80), default="")
    title: Mapped[str] = mapped_column(String(300), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    requested_by: Mapped[str] = mapped_column(String(255), default="")
    requested_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    due_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="open")
    # JSON list of evidence refs the client attached.
    supplied_evidence_refs: Mapped[str] = mapped_column(Text, default="[]")
    supplied_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    supplied_by: Mapped[str] = mapped_column(String(255), default="")
    auditor_note: Mapped[str] = mapped_column(Text, default="")


class AuditComment(Base):
    """A thread comment whose revision history is append-only.

    ``revisions`` holds every version as JSON. Deleting sets ``deleted_at`` and keeps
    the text. An auditor thread that can be silently rewritten after the fact is not
    evidence of anything, and the whole point of an audit trail is that the past stays
    the past.
    """

    __tablename__ = "audit_comments"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    request_id: Mapped[str] = mapped_column(String(32), default="", index=True)
    control_id: Mapped[str] = mapped_column(String(40), default="")
    author_email: Mapped[str] = mapped_column(String(255), default="")
    author_role: Mapped[str] = mapped_column(String(40), default="")
    visibility: Mapped[str] = mapped_column(String(30), default="client_and_auditor")
    revisions: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    deleted_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditPackage(Base):
    """A hashed manifest of evidence, shareable for a bounded time.

    Integrity does not rest on trusting us: the recipient re-hashes each artefact and
    compares against ``items``, and ``manifest_hash`` covers the item list itself so it
    cannot be edited later.

    ``access_token_hash`` stores only the hash of the token. The token is returned once
    at creation and never again -- storing it in clear would make a database read enough
    to open someone's evidence package.
    """

    __tablename__ = "audit_packages"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    access_token_hash: Mapped[str] = mapped_column(String(64), default="", index=True)
    items: Mapped[str] = mapped_column(Text, default="[]")
    manifest_hash: Mapped[str] = mapped_column(String(64), default="")
    revoked_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class NdaAcceptance(Base):
    """A Trust Center clickwrap acceptance — the record, not the session.

    ``agreement_sha256`` rather than a version label: a version string stops being proof
    the moment the text is edited, while a hash can always be re-checked against the
    bytes we can reproduce. The five facts that make a clickwrap defensible are all here
    — who, what, when, how, which revision.

    This does not decide legal enforceability; it makes the record reliable. Counsel
    decides whether the record is sufficient.
    """

    __tablename__ = "nda_acceptances"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(200), default="")
    organisation: Mapped[str] = mapped_column(String(200), default="")
    agreement_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    agreement_title: Mapped[str] = mapped_column(String(200), default="")
    accepted_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(400), default="")
    checkbox_label: Mapped[str] = mapped_column(String(200), default="")
    access_token_hash: Mapped[str] = mapped_column(String(64), default="", index=True)
    expires_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)

class CustomFramework(Base):
    __tablename__ = "custom_frameworks"
    __table_args__ = (
        UniqueConstraint("client_id", "slug", name="uq_custom_framework_client_slug"),
        Index("ix_custom_framework_client_status", "client_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    version: Mapped[str] = mapped_column(String(40), default="1.0")
    category: Mapped[str] = mapped_column(String(30), default="security")
    authority: Mapped[str] = mapped_column(String(200), default="Internal")
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="draft")
    controls_json: Mapped[str] = mapped_column(Text, default="[]")
    created_by: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class CustomFrameworkControlState(Base):
    __tablename__ = "custom_framework_control_states"
    __table_args__ = (
        UniqueConstraint("custom_framework_id", "control_id", name="uq_custom_framework_control_state"),
        Index("ix_custom_framework_state_client", "client_id", "custom_framework_id"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    custom_framework_id: Mapped[str] = mapped_column(ForeignKey("custom_frameworks.id", ondelete="CASCADE"), index=True)
    control_id: Mapped[str] = mapped_column(String(80), nullable=False)
    state: Mapped[str] = mapped_column(String(30), default="not_assessed")
    notes: Mapped[str] = mapped_column(Text, default="")
    owner: Mapped[str] = mapped_column(String(200), default="")
    due: Mapped[str] = mapped_column(String(20), default="")
    signed_off_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    signed_off_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)
