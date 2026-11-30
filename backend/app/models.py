"""SQLAlchemy models for the multi-tenant platform.

Tenancy model: every row that holds client data carries a tenant_id. Every
query in the routers filters on the authenticated user's tenant. There is no
cross-tenant read path except for platform_admin, which is explicit.

The audit_logs table is hash-chained: each row's hash covers the previous row's
hash plus its own content, so editing or deleting history is detectable.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import json
import os
import uuid
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    false,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Workspace-level MFA policy. Defaults to False: defaulting to True would lock
    # out every existing member of every existing tenant the moment the column
    # appeared, which is a migration that causes an outage rather than preventing
    # one. Enforcement is a decision an admin opts into.
    enforce_mfa: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())

    # ---------------------------------------------------------- B2B onboarding
    #
    # These describe the ORGANISATION that signed up. They are captured during
    # registration because asking for them later means asking a customer who has already
    # invested effort to re-enter facts they believe they supplied -- and because the
    # first workspace needs a jurisdiction and a scope to be useful at all.
    #
    # Every column is nullable or defaulted. A registration that omits an optional field
    # must still succeed: an onboarding form that rejects a real company because it has no
    # UK company number is a worse outcome than a profile that is incomplete and editable.
    legal_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    # Bounded enum rather than free text. "About 50 people" cannot be segmented, and a
    # support or pricing decision that depends on size needs a value you can group by.
    company_size: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)

    # ISO 3166-1 alpha-2. Stored as a code, not a name: "Côte d'Ivoire" / "Ivory Coast" /
    # "CI" are the same jurisdiction and must not become three.
    country_code: Mapped[Optional[str]] = mapped_column(String(2), nullable=True)

    industry: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)

    # JSON list of framework ids the customer intends to pursue, e.g.
    # ["iso-27001-2022", "soc2"]. Stored as text rather than a join table because this is
    # an onboarding INTENT, not an assessment record: the authoritative link between a
    # workspace and a framework is the assessment rows, which carry progress. Duplicating
    # that here as a relation would create two answers to "which frameworks is this
    # workspace doing".
    target_frameworks: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    users: Mapped[list["User"]] = relationship(back_populates="tenant")


# Roles, in ascending order of privilege within a tenant.
ROLE_PLATFORM_ADMIN = "platform_admin"
ROLE_CONSULTANT = "consultant"
ROLE_CLIENT_ADMIN = "client_admin"
ROLE_CLIENT_MEMBER = "client_member"
ROLE_EXTERNAL_AUDITOR = "external_auditor"

ROLES = [
    ROLE_PLATFORM_ADMIN,
    ROLE_CONSULTANT,
    ROLE_CLIENT_ADMIN,
    ROLE_CLIENT_MEMBER,
    ROLE_EXTERNAL_AUDITOR,
]

# Roles allowed to mutate control state. An external auditor never can.
WRITE_ROLES = {ROLE_PLATFORM_ADMIN, ROLE_CONSULTANT, ROLE_CLIENT_ADMIN}


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(40), default=ROLE_CLIENT_MEMBER)
    # ENCRYPTED AT REST. This column used to hold the raw base32 TOTP seed. A database
    # dump -- or a backup, or a replica handed to a contractor -- therefore handed the
    # attacker the second factor for every account in the tenant, which defeats the
    # entire point of enrolling one. It now stores Fernet ciphertext under the same
    # credential key as integration secrets (`security.encrypt_secret`). 512 chars
    # because a Fernet token is ~120 bytes for a 32-char seed; 64 was the plaintext
    # length and would truncate the ciphertext.
    totp_secret: Mapped[str] = mapped_column(String(512), default="")
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    #: Encrypted secret for an enrolment IN PROGRESS. Kept separate from `totp_secret` so an
    #: abandoned re-enrolment cannot disturb the factor that is currently protecting the
    #: account: the live secret and `totp_enabled` are only replaced once a code is proven.
    totp_pending_secret: Mapped[str] = mapped_column(Text, default="")
    #: Tag of the secret `totp_last_counter` was recorded for. A counter from a DIFFERENT
    #: secret must not be compared, or a reseeded account looks like a replay.
    totp_counter_secret_tag: Mapped[str] = mapped_column(String(32), default="")

    # ------------------------------------------------------- personal profile
    #
    # Split into first/last rather than one `name`. A single field forces every consumer
    # (email greetings, audit exports, auditor invitations) to guess where the split is,
    # and guesses are wrong for a large share of real names outside the anglosphere.
    first_name: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    last_name: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    job_title: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)

    # ── profile & account hub ────────────────────────────────────────────────
    # These back the /account page and the sidebar profile card.

    #: Storage key for the uploaded avatar (NOT a URL we serve verbatim -- the bytes are
    #: fetched through an authorization check, so a leaked key is not a leaked photo).
    avatar_path: Mapped[str] = mapped_column(String(300), default="")
    department: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    bio: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    timezone: Mapped[str] = mapped_column(String(64), default="UTC")
    #: Interface locale. Deliberately a small enum in the API layer, not a free string.
    locale: Mapped[str] = mapped_column(String(8), default="en")
    #: Free-form handles (GitHub, LinkedIn, PGP fingerprint...) as JSON. JSON rather than
    #: named columns because the set of relevant handles differs per customer and a schema
    #: change per handle would be absurd.
    security_handles_json: Mapped[str] = mapped_column(Text, default="{}")
    #: When the profile was last edited, for the audit trail shown on /account.
    profile_updated_at: Mapped[Optional[_dt.datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # NOTE ON PHONE: `users.phone` (declared below with the SMS factor) is the ONE phone
    # column. A second `phone_e164` field was drafted here and removed: two columns holding
    # the same number is two answers to one question, and the SMS verifier would have read
    # whichever the ORM happened to resolve.

    # Single-use recovery codes, so a lost phone is not a permanent lockout and so
    # "re-enrol an existing factor" can be authorised by something the user has.
    # Stored as salted hashes, comma-separated, each consumed by blanking its slot.
    totp_recovery_hashes: Mapped[str] = mapped_column(Text, default="")

    # The last TOTP time-step counter this user successfully authenticated with.
    #
    # Storing the COUNTER (not the code) is what makes a code single-use: every code
    # derived from a step at or below this value is refused, so a code seen once cannot be
    # replayed even if it is still inside its validity window. The column is nullable so
    # existing rows -- which have never used a counter -- are accepted once and then
    # brought under the new rule.
    totp_last_counter: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    # Whether the address has been proven by clicking a single-use link.
    #
    # Defaults to True so every EXISTING account keeps working: they registered before
    # verification existed and locking them out on upgrade would be a self-inflicted
    # outage. New registrations are created with False explicitly, in the register route.
    # The column therefore means "not known to be unverified", which is the honest
    # reading for the historical rows.
    email_verified: Mapped[bool] = mapped_column(Boolean, default=True)

    # E.164 phone number for SMS second factor, and whether it has been proven.
    # Stored only after we have verified it, because an unverified number is not a
    # second factor -- it is an attacker-supplied destination for the next OTP.
    phone: Mapped[str] = mapped_column(String(32), default="")
    phone_verified: Mapped[bool] = mapped_column(Boolean, default=False)

    # Which second factor the user enrolled. "totp" (authenticator app) or "sms".
    # Empty means no factor. A single column rather than two booleans so the enrolment
    # state cannot be contradictory (both true), which was a real possibility with
    # separate flags.
    mfa_method: Mapped[str] = mapped_column(String(16), default="")

    # The last SMS code issued, hashed, and when it expires. Hashing means a database
    # read does not hand the attacker a live code.
    sms_code_hash: Mapped[str] = mapped_column(String(128), default="")
    sms_code_expires_at: Mapped[Optional[_dt.datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True)
    sms_code_attempts: Mapped[int] = mapped_column(Integer, default=0)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_login_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    tenant: Mapped[Tenant] = relationship(back_populates="users")


class AccountToken(Base):
    """A single-use, purpose-scoped credential sent to a user by email.

    WHY A TABLE AND NOT A JWT
    A signed token cannot be revoked before it expires, and "we sent a reset link and then
    the account was compromised" requires revoking it. A row can be deleted, can record
    that it was used, and can be listed for an audit.

    ONLY THE HASH IS STORED. The plaintext token exists in the email and nowhere else, so
    a database dump -- or a backup, or a replica -- does not let anyone reset an account or
    verify an address. Same rule as password hashes, for the same reason.

    One table serves both purposes because the lifecycle is identical: issue, expire,
    consume once, audit. Two tables would have duplicated every one of those rules and
    given them somewhere to drift apart. `purpose` keeps them distinguishable.
    """

    __tablename__ = "account_tokens"
    __table_args__ = (
        Index("ix_account_token_lookup", "token_hash", "purpose"),
        Index("ix_account_token_user", "user_id", "purpose"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)

    # "email_verify" | "password_reset"
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)

    # sha256 of the token that went into the email. Unique so the same token cannot be
    # issued twice (which would make consumption ambiguous).
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)

    expires_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[_dt.datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True)

    # Who asked, for the audit trail: a reset link requested from a new country is worth
    # being able to see afterwards.
    requested_ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)



class WorkspaceMembership(Base):
    __tablename__ = "workspace_memberships"
    __table_args__ = (
        UniqueConstraint("client_id", "user_id", name="uq_workspace_member"),
        Index("ix_workspace_membership_tenant_user", "tenant_id", "user_id"),
        Index("ix_workspace_membership_client_role", "client_id", "role"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="employee")
    assigned_controls: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    assigned_policies: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    assigned_tasks: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class ClientRecord(Base):
    """Mirror of the CLI workspace client, so the API and CLI share a model."""

    __tablename__ = "clients"
    __table_args__ = (UniqueConstraint("tenant_id", "slug", name="uq_client_slug"),)

    # ---- active-scanning authorization (2g) --------------------------------------------
    # A penetration test against a host nobody authorized is unauthorized access, full stop.
    # These three fields are the evidence that a human with authority confirmed the scope, and
    # they are REQUIRED before any active scan launches.
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    #: When the confirmation was given. Stored separately from `confirmed_by` so an audit can
    #: answer "who" and "when" independently.
    authorization_confirmed_at: Mapped[str] = mapped_column(String(40), default="")
    confirmed_by_user_id: Mapped[str] = mapped_column(String(320), default="")
    #: What exactly was authorized. A bare boolean cannot answer "were these hosts in scope?".
    authorized_scope: Mapped[str] = mapped_column(Text, default="")

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    legal_name: Mapped[str] = mapped_column(String(255), nullable=False)
    sector: Mapped[str] = mapped_column(String(120), default="")
    headcount: Mapped[str] = mapped_column(String(40), default="")
    rc: Mapped[str] = mapped_column(String(80), default="")
    ice: Mapped[str] = mapped_column(String(80), default="")
    footprint: Mapped[str] = mapped_column(Text, default="{}")   # JSON of client facts
    # How often the continuous scheduler re-runs this workspace's posture cycle.
    # `manual` is the safe default: enabling a schedule is an explicit act, never a
    # side effect of creating a workspace.
    monitor_cadence: Mapped[str] = mapped_column(String(16), default="manual")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

    assessments: Mapped[list["ControlState"]] = relationship(back_populates="client")


class ControlState(Base):
    """State of one control for one client. Evidence lives in EvidenceRecord."""

    __tablename__ = "control_states"
    __table_args__ = (
        UniqueConstraint("client_id", "framework_id", "control_id", name="uq_control_state"),
        Index("ix_control_client_fw", "client_id", "framework_id"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    framework_id: Mapped[str] = mapped_column(String(80), nullable=False)
    control_id: Mapped[str] = mapped_column(String(40), nullable=False)
    state: Mapped[str] = mapped_column(String(30), default="not_assessed")
    # Human assessment is stored separately from the reconciled state. A scanner
    # may detect a critical issue after a human review; that observation must not
    # rewrite who assessed the control or what the person signed off.
    assessment_state: Mapped[str | None] = mapped_column(String(30), nullable=True)
    # Keep reviewer rationale separate from reconciler diagnostics. Scanner updates
    # may rewrite `notes`; they must never erase or impersonate human sign-off context.
    assessment_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str] = mapped_column(Text, default="")
    owner: Mapped[str] = mapped_column(String(120), default="")
    due: Mapped[str] = mapped_column(String(40), default="")
    signed_off_by: Mapped[str] = mapped_column(String(320), default="")
    signed_off_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)

    client: Mapped[ClientRecord] = relationship(back_populates="assessments")


class EvidenceRecord(Base):
    """An evidence item: metadata plus a POINTER to the stored artifact.

    The bytes live in object storage (S3/MinIO) or on the evidence volume, never in this
    table. A 25 MB PDF in a row would travel with every database dump, slow every query
    that scans the table, and make a restore take minutes instead of seconds.

    `artifact_sha256` duplicates `sha256` deliberately. `sha256` is a hash a human may
    supply for an attestation they typed in ("here is the hash of our signed policy");
    `artifact_sha256` is computed from the bytes WE stored and is what download verifies
    against. Collapsing them would let a caller assert a hash for a file they never sent.
    """

    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    control_id: Mapped[str] = mapped_column(String(40), index=True)
    framework_id: Mapped[str] = mapped_column(String(80), default="")
    kind: Mapped[str] = mapped_column(String(40), default="attestation")
    summary: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(255), default="")
    sha256: Mapped[str] = mapped_column(String(64), default="")
    collector: Mapped[str] = mapped_column(String(60), default="")
    collected_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    meta: Mapped[str] = mapped_column(Text, default="{}")
    review_cadence_days: Mapped[int] = mapped_column(Integer, default=90)
    expires_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_review_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_reviewed_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_state: Mapped[str] = mapped_column(String(20), default="current")
    review_flagged_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # ─────────────────────────────────────────── stored artifact (P1-1)
    # Storage key, e.g. "<tenant>/<client>/<random>.pdf". Empty when the record is a
    # metadata-only attestation with no uploaded file.
    artifact_key: Mapped[str] = mapped_column(String(400), default="")
    artifact_filename: Mapped[str] = mapped_column(String(255), default="")
    artifact_bytes: Mapped[int] = mapped_column(Integer, default=0)
    artifact_content_type: Mapped[str] = mapped_column(String(120), default="")
    # Hash of the bytes actually stored. See the class docstring for why this is separate
    # from `sha256`.
    artifact_sha256: Mapped[str] = mapped_column(String(64), default="")
    # 1 for the first upload of a given document, incremented when superseded. Kept on the
    # row rather than a separate versions table because evidence is append-only history:
    # the old row stays as the record of what was submitted then.
    artifact_version: Mapped[int] = mapped_column(Integer, default=1)
    artifact_uploaded_at: Mapped[_dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True)


# ───────────────────────────────────────────── Mery action proposals
#
# WHY A PERSISTED PROPOSAL AND NOT A ONE-SHOT CALL
# Mery may DRAFT and PROPOSE; a human must CONFIRM. If confirmation were a second field on
# the chat request, a client could skip it. Making the proposal a ROW with its own status
# and expiry means the confirm step is a separate, auditable act that: cannot be replayed
# (the row transitions once), cannot be deferred indefinitely (it expires), and carries the
# exact payload that was shown to the user (so what they approved is what executes).
#
# The payload is stored as JSON and re-validated on execute through the same Pydantic model
# the manual endpoint uses. That is deliberate: a proposal can never be a back door around
# server-side validation.
AI_ACTION_PENDING = "pending"
AI_ACTION_CONFIRMED = "confirmed"
AI_ACTION_CANCELLED = "cancelled"
AI_ACTION_EXPIRED = "expired"
AI_ACTION_FAILED = "failed"


class AiActionProposal(Base):
    """One proposed mutation awaiting explicit human confirmation."""

    __tablename__ = "ai_action_proposals"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    # Scoped to the user who was shown the card. Another user in the same tenant must not
    # be able to confirm a proposal they never saw.
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(String(32), default="", index=True)
    conversation_id: Mapped[str] = mapped_column(String(32), default="")
    # "create_policy" | "log_risk". Validated against a registry, never free-form.
    action_type: Mapped[str] = mapped_column(String(40), nullable=False)
    # The exact JSON payload shown in the card. Re-validated at execute time.
    payload: Mapped[str] = mapped_column(Text, default="{}")
    # Human-readable preview, so the record shows what was approved even after the payload
    # schema evolves.
    summary: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default=AI_ACTION_PENDING, index=True)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by: Mapped[str] = mapped_column(String(320), default="")
    # The id of the row this proposal created, so the audit trail links proposal -> result.
    result_id: Mapped[str] = mapped_column(String(32), default="")
    result_error: Mapped[str] = mapped_column(Text, default="")


class AiConversation(Base):
    """One Mery thread.

    SCOPED TO BOTH TENANT AND USER, not just tenant. Two colleagues in the same workspace
    must not read each other's private questions about a gap they are investigating, and
    the tenant column alone cannot express that. `tenant_id` is still stored because every
    query is tenant-filtered first -- defence in depth, and it lets a tenant-level purge
    delete a whole customer's history without a join.
    """

    __tablename__ = "ai_conversations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)
    # The workspace the conversation was started in, if any. Nullable because a user can
    # ask Mery a question before choosing a workspace.
    client_id: Mapped[str] = mapped_column(String(32), default="", index=True)
    # First user message, truncated. Used as the thread label so the list is readable
    # without loading every message.
    title: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


# Roles in a thread. Stored, not inferred, so a transcript renders identically even if the
# prompt format changes later.
AI_ROLE_USER = "user"
AI_ROLE_ASSISTANT = "assistant"


class AiMessage(Base):
    """One turn in a Mery thread, with the grounding attached.

    CITATIONS AND INTENT ARE PERSISTED WITH THE MESSAGE. Recomputing them on read would
    mean an old answer could cite a control that has since been deleted, or silently
    change its meaning when the framework catalogue is updated -- and an answer a customer
    relied on must remain exactly what it was.
    """

    __tablename__ = "ai_messages"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    conversation_id: Mapped[str] = mapped_column(
        ForeignKey("ai_conversations.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(16), default=AI_ROLE_USER)
    content: Mapped[str] = mapped_column(Text, default="")
    # Intent the deterministic classifier assigned, so an investigation can answer "what did
    # Mery think this was?" without re-running it.
    intent: Mapped[str] = mapped_column(String(40), default="")
    # JSON list of {label, kind, id, href} the answer is grounded in.
    citations: Mapped[str] = mapped_column(Text, default="[]")
    # False when the answer had no supporting data. Persisted because an ungrounded answer
    # must never later be mistaken for a grounded one.
    grounded: Mapped[bool] = mapped_column(Boolean, default=True)
    # "deterministic" or the provider name when the prose was rewritten. Recorded so a
    # customer can see whether a model touched the wording.
    engine: Mapped[str] = mapped_column(String(40), default="deterministic")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class EnterpriseApproval(Base):
    __tablename__ = "enterprise_approval_events"
    __table_args__ = (
        Index("ix_approval_tenant_client_object", "tenant_id", "client_id", "object_type", "object_id"),
        Index("ix_approval_client_created", "client_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    object_type: Mapped[str] = mapped_column(String(40), nullable=False)
    object_id: Mapped[str] = mapped_column(String(80), nullable=False)
    state: Mapped[str] = mapped_column(String(24), nullable=False)
    reviewer_id: Mapped[str] = mapped_column(String(32), default="")
    reviewer_email: Mapped[str] = mapped_column(String(320), default="")
    comment: Mapped[str] = mapped_column(Text, default="")
    previous_hash: Mapped[str] = mapped_column(String(64), default="")
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class IntegrationCredential(Base):
    """Encrypted credential for a read-only integration.

    The secret is Fernet-encrypted with a key derived from COMPLIANCE_SECRET_KEY.
    It is never returned by any endpoint, and never logged.
    """

    __tablename__ = "integration_credentials"
    __table_args__ = (UniqueConstraint("client_id", "provider", name="uq_integration"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    provider: Mapped[str] = mapped_column(String(40), nullable=False)  # github | aws | workspace
    ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    config: Mapped[str] = mapped_column(Text, default="{}")  # non-secret config e.g. org name
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

    # ONE "last_used_at" WAS THREE DIFFERENT FACTS. It was stamped after every run
    # regardless of what happened, so a provider that authenticated and returned data
    # looked identical on screen to one that timed out. An operator debugging "why is
    # Okta still Awaiting Source while it says last used five minutes ago" could not
    # tell a successful collection from a failed one. They are now separate columns,
    # written from the actual collector outcome:
    #
    #   last_attempted_at  set whenever the collector was invoked
    #   last_success_at    set only when it returned an Observation with no errors
    #   last_error_at      set only when it raised, or returned errors
    #
    # `last_used_at` is kept and mirrors last_success_at for backward compatibility
    # with existing rows and the current API contract.
    last_attempted_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(Text, default="")
    last_used_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MonitorRunRecord(Base):
    __tablename__ = "monitor_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), default="")
    previous_fingerprint: Mapped[str] = mapped_column(String(64), default="")
    score: Mapped[float] = mapped_column(default=0.0)
    counts: Mapped[str] = mapped_column(Text, default="{}")
    results: Mapped[str] = mapped_column(Text, default="[]")
    sources: Mapped[str] = mapped_column(Text, default="[]")
    started_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class VerifiedAsset(Base):
    """A host this tenant has PROVEN they control.

    Ownership is established by an out-of-band challenge (DNS TXT or an HTTP file),
    because those are the only mechanisms that actually demonstrate control of a
    hostname. An unverified host cannot be scanned -- see
    ``routers/scanners.run_scan``, which refuses with 403.

    ``verified_until`` exists because domain control changes hands. A proof from two
    years ago is not evidence about today's owner, so expiry is checked at scan
    time as well as at verify time.
    """

    __tablename__ = "verified_assets"
    __table_args__ = (UniqueConstraint("tenant_id", "client_id", "hostname",
                                       name="uq_asset_host"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    method: Mapped[str] = mapped_column(String(20), default="dns_txt")
    # The challenge token is stored so a retry uses the same proof, and so an
    # operator can see what was published. Not secret: it is public DNS data.
    token: Mapped[str] = mapped_column(String(80), default="")
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    verified_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_until: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


def _audit_hmac_key() -> bytes:
    """The audit-chain key, or b"" when unconfigured.

    Read from the environment on every call rather than cached at import: a test or an
    operator can rotate it without restarting, and a cached key would silently keep signing
    with the old one after a rotation.

    The key must NOT live in the database. If it does, it travels with every dump and the
    HMAC buys nothing over a plain digest -- the whole point is that the two are separated.
    """
    raw = (os.environ.get("COMPLIANCE_AUDIT_HMAC_KEY") or "").strip()
    if not raw:
        return b""
    return raw.encode("utf-8")


class AuditLog(Base):
    """Hash-chained audit log. Append-only by convention; the chain detects edits."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    actor_id: Mapped[str] = mapped_column(String(32), default="")
    actor_email: Mapped[str] = mapped_column(String(320), default="")
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    object_type: Mapped[str] = mapped_column(String(60), default="")
    object_id: Mapped[str] = mapped_column(String(64), default="")
    detail: Mapped[str] = mapped_column(Text, default="{}")
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    # Monotonic append order. `id` is a random uuid4 and therefore NOT sortable by
    # insertion; ordering the chain by it silently scrambled the links. `seq` is
    # assigned by deps.audit() under the same lock it already takes for the tail
    # read, so ORDER BY seq reproduces insertion order exactly.
    seq: Mapped[int] = mapped_column(BigInteger, default=0, index=True)
    previous_hash: Mapped[str] = mapped_column(String(64), default="")
    hash: Mapped[str] = mapped_column(String(64), default="")

    @staticmethod
    def compute_hash(previous_hash: str, payload: dict) -> str:
        """Hash one link of the audit chain.

        HMAC, NOT A BARE SHA-256.
        A plain digest proves only that a row is self-consistent: anyone who can write to
        the database can edit a row and recompute the whole chain forward, and the nightly
        integrity check passes. Keying the hash with a secret held OUTSIDE the database
        means rewriting history also requires that secret, so a database-only compromise
        (a leaked dump, a read replica, a compromised admin console) cannot silently
        rewrite what the audit log says happened.

        BACKWARD COMPATIBILITY, DELIBERATELY
        Rows written before the key existed were hashed with plain SHA-256 and CANNOT be
        re-keyed -- re-hashing them would require their original payloads, which is the
        thing being protected. So verification accepts the legacy digest for historical
        rows (see `verify_tenant_chain`) while every NEW row is keyed. The alternative,
        invalidating every existing chain on upgrade, would report tamper on every customer
        the day they upgraded and destroy the credibility of the control.
        """
        body = json.dumps(payload, sort_keys=True, default=str)
        material = (previous_hash + body).encode("utf-8")
        key = _audit_hmac_key()
        if key:
            return hmac.new(key, material, hashlib.sha256).hexdigest()
        # No key configured (development, or a deployment mid-migration). Falls back to the
        # legacy digest so nothing breaks, and `audit_chain_status()` reports the mode so
        # an operator can SEE that the chain is unkeyed rather than assuming otherwise.
        return hashlib.sha256(material).hexdigest()

    @staticmethod
    def compute_legacy_hash(previous_hash: str, payload: dict) -> str:
        """The pre-HMAC digest, kept only so historical rows still verify."""
        body = json.dumps(payload, sort_keys=True, default=str)
        return hashlib.sha256((previous_hash + body).encode("utf-8")).hexdigest()

    @staticmethod
    def canonical_timestamp(value) -> str:
        """Timezone-stable timestamp string for hashing.

        SQLite has no timezone type. A tz-aware datetime written as
        ``...+00:00`` is read back naive, so hashing ``.isoformat()`` on the way in
        and on the way out produces two different strings and every verification
        fails. Normalising both sides to naive-UTC makes the hash reproducible on
        SQLite and PostgreSQL without changing what is stored.
        """
        import datetime as _d

        if value is None:
            return ""
        if isinstance(value, str):
            try:
                value = _d.datetime.fromisoformat(value)
            except ValueError:
                return value
        if getattr(value, "tzinfo", None) is not None:
            value = value.astimezone(_d.timezone.utc).replace(tzinfo=None)
        return value.isoformat()


class Questionnaire(Base):
    """An uploaded buyer security questionnaire and its drafted answers.

    The uploaded file is PARSED AND DISCARDED -- only the extracted questions
    and the drafted answers are stored. Warehousing a customer's vendor
    questionnaire would mean holding a third party's document under no
    processing agreement, which is exactly what Law 09-08 art. 12 is about.
    """

    __tablename__ = "questionnaires"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    source_file: Mapped[str] = mapped_column(String(255), default="")
    total_questions: Mapped[int] = mapped_column(Integer, default=0)
    counts: Mapped[str] = mapped_column(Text, default="{}")          # JSON
    answers: Mapped[str] = mapped_column(Text, default="[]")         # JSON list
    file_sha256: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[str] = mapped_column(String(30), default="drafted")
    created_by: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class PolicyDocument(Base):
    """A published, versioned policy that employees must acknowledge."""

    __tablename__ = "policy_documents"
    __table_args__ = (UniqueConstraint("client_id", "policy_id", "version", name="uq_policy_version"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    policy_id: Mapped[str] = mapped_column(String(60), nullable=False)
    title: Mapped[str] = mapped_column(String(255), default="")
    version: Mapped[int] = mapped_column(Integer, default=1)
    language: Mapped[str] = mapped_column(String(5), default="fr")
    body: Mapped[str] = mapped_column(Text, default="")
    controls: Mapped[str] = mapped_column(Text, default="[]")        # JSON list
    content_sha256: Mapped[str] = mapped_column(String(64), default="")
    published_by: Mapped[str] = mapped_column(String(320), default="")
    published_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    is_current: Mapped[bool] = mapped_column(Boolean, default=True)
    requires_acknowledgement: Mapped[bool] = mapped_column(Boolean, default=True)


class PolicyAcknowledgement(Base):
    """One authenticated person accepting ONE EXACT VERSION of one policy.

    This is the evidence. An unsigned policy is a document, not a control -- and a
    signature by nobody in particular is not evidence either.

    WHAT WAS WRONG WITH THE PREVIOUS SHAPE, AND WHY IT IS NOT A COSMETIC CHANGE
    -------------------------------------------------------------------------
    The old row stored `person_email` taken from `body.person_email`: a field the
    BROWSER supplied. Any authenticated member could therefore file an acceptance as
    `ceo@customer.example` without controlling that mailbox, and the acceptance rate
    an auditor read was partly fiction. Worse, the unique key was
    (policy_document_id, person_email), so there was no way to distinguish "person A
    accepted" from "someone typed person A's address".

    Identity is now DERIVED FROM THE AUTHENTICATED SESSION (`user_id`), never from the
    request body, and bound to the exact artifact that was accepted:

      accepted_version    the policy version number at acceptance time
      content_sha256      the hash of the body that was displayed
      user_agent / locale / ip   the context of the event
      acceptance_event    an explicit marker that the person AFFIRMATIVELY accepted

    `content_sha256` is what makes the record survivable: if the policy body is edited
    in place (a bug, a direct DB edit, a re-publish that reuses a version number), the
    stored hash no longer matches the document and the divergence is detectable. A
    timestamp alone proves only that a row was inserted.

    `person_email`/`person_name` are KEPT and backfilled from the authenticated user.
    They are a denormalised convenience for reporting and for rows that predate this
    migration; they are no longer the identity, and nothing authorises on them.

    SCOPE OF THE CLAIM -- READ BEFORE DESCRIBING THIS IN A SALES CALL
    ----------------------------------------------------------------
    This is a recorded AUTHENTICATED ACCEPTANCE. It is NOT a qualified electronic
    signature under eIDAS, Moroccan Loi 53-05, or any similar regime, and the API says
    so in its response and in the UI copy. Calling a click an "electronic signature"
    would be a legal claim this product cannot support.
    """

    __tablename__ = "policy_acknowledgements"
    __table_args__ = (
        # One acceptance per (document version, authenticated user). A second attempt
        # returns the FIRST record rather than creating a duplicate, so the evidence is
        # "when did this person first accept" and cannot be re-timestamped by retrying.
        UniqueConstraint("policy_document_id", "user_id", name="uq_policy_ack_user"),
        Index("ix_policy_ack_doc_user", "policy_document_id", "user_id"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    policy_document_id: Mapped[str] = mapped_column(
        ForeignKey("policy_documents.id", ondelete="CASCADE"), index=True)

    # THE identity. Nullable ONLY so rows written before this migration can be backfilled
    # from the email they carried; every new row sets it from the session.
    user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)

    person_email: Mapped[str] = mapped_column(String(320), nullable=False)
    person_name: Mapped[str] = mapped_column(String(200), default="")
    acknowledged_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    ip: Mapped[str] = mapped_column(String(64), default="")
    method: Mapped[str] = mapped_column(String(30), default="web")

    # ---- what exactly was accepted, and in what context ---------------------
    accepted_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1,
                                                  server_default=text("1"))
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="",
                                                server_default=text("''"))
    user_agent: Mapped[str] = mapped_column(String(400), default="")
    locale: Mapped[str] = mapped_column(String(8), default="")
    acceptance_event: Mapped[str] = mapped_column(String(40), default="policy_accept",
                                                  server_default=text("'policy_accept'"))


class DriftAlertChannel(Base):
    """Per-client notification target for PASS->FAIL regressions."""

    __tablename__ = "drift_alert_channels"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    channel: Mapped[str] = mapped_column(String(30), nullable=False)   # webhook | slack | email
    target: Mapped[str] = mapped_column(Text, nullable=False)          # URL or address
    min_severity: Mapped[str] = mapped_column(String(20), default="medium")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)



class ScanRun(Base):
    """One check-engine execution against one client target.

    Kept even when it produced nothing: a scan that ran and found no issue is
    evidence, and a scan that failed to run must be distinguishable from a clean
    result. `available` and `errors` carry that distinction.
    """

    __tablename__ = "scan_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    target: Mapped[str] = mapped_column(String(253), default="")
    engine_version: Mapped[str] = mapped_column(String(40), default="")
    # Explicit selection is part of the scan evidence and must survive retrieval/export.
    profile_id: Mapped[str] = mapped_column(
        String(80), nullable=False, default="full-web-api", server_default=text("'full-web-api'")
    )
    available: Mapped[bool] = mapped_column(Boolean, default=True)
    exit_code: Mapped[int] = mapped_column(Integer, default=0)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    templates_executed: Mapped[int] = mapped_column(Integer, default=0)
    requests_made: Mapped[int] = mapped_column(Integer, default=0)
    counts: Mapped[str] = mapped_column(Text, default="{}")      # JSON severity counts
    errors: Mapped[str] = mapped_column(Text, default="[]")       # JSON list
    started_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    created_by: Mapped[str] = mapped_column(String(320), default="")


class ScanFinding(Base):
    """A normalised check-engine detection, deduplicated by fingerprint.

    `first_seen` vs `last_seen` is what makes drift meaningful: a finding whose
    first_seen is this run is new; one that reappears after disappearing is a
    regression.
    """

    __tablename__ = "scan_findings"
    __table_args__ = (
        UniqueConstraint("client_id", "fingerprint", name="uq_scan_finding"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    scan_run_id: Mapped[str] = mapped_column(String(32), default="")
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    template_id: Mapped[str] = mapped_column(String(200), default="")
    name: Mapped[str] = mapped_column(String(400), default="")
    severity: Mapped[str] = mapped_column(String(20), default="unknown")
    matched_at: Mapped[str] = mapped_column(Text, default="")
    host: Mapped[str] = mapped_column(String(253), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    cve_ids: Mapped[str] = mapped_column(Text, default="[]")
    cwe_ids: Mapped[str] = mapped_column(Text, default="[]")
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    tags: Mapped[str] = mapped_column(Text, default="[]")
    extracted: Mapped[str] = mapped_column(Text, default="[]")
    # Structured scanner evidence and operator remediation are separate from `poc`:
    # evidence describes why the detector matched; poc is the masked HTTP exchange.
    evidence: Mapped[str] = mapped_column(Text, default="{}", server_default=text("'{}'"))
    remediation: Mapped[str] = mapped_column(Text, default="", server_default=text("''"))
    status: Mapped[str] = mapped_column(String(20), default="open")
    #: The Risk Register row this finding was promoted to, if any. Makes promotion
    #: idempotent: a second click returns the existing risk rather than a duplicate.
    promoted_risk_id: Mapped[str] = mapped_column(String(32), default="")
    first_seen: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


    # ---- 2h: false-positive dismissal record ----------------------------------------
    # Stored beside the finding (not only in the audit log) so the score, the dashboard and the
    # PDF can all honour the dismissal without re-deriving it. `fp_reason` is a CLOSED-SET value:
    # "why do we have 40 false positives" needs a category, not prose.
    fp_reason: Mapped[str] = mapped_column(String(40), default="")
    fp_note: Mapped[str] = mapped_column(Text, default="")
    fp_by: Mapped[str] = mapped_column(String(320), default="")
    # ---- 2h: per-finding control confirmations --------------------------------------
    # JSON list of {framework, control, by, at}. Stored PER FINDING rather than by editing the
    # corpus YAML: the YAML is the product's default suggestion, while a confirmation is this
    # customer's assertion about THEIR implementation. Editing the default would silently change
    # what every other tenant is told.
    confirmed_controls: Mapped[str] = mapped_column(Text, default="[]")
    # ---- 2h: retest record ----------------------------------------------------------
    # `last_retest_verdict` keeps "unverified" distinct from "fixed", because a network blip
    # must never close a real finding.
    last_retest_at: Mapped[str] = mapped_column(String(40), default="")
    last_retest_verdict: Mapped[str] = mapped_column(String(20), default="")
    # ---- 2h: the captured HTTP exchange (truncated, secret-masked) --------------------
    # JSON {"request","response","redactions","truncated"}. Masked BEFORE storage: a PoC is
    # emailed inside a PDF and shown to a client, so an unmasked Authorization header would make
    # the evidence artefact itself a credential leak.
    poc: Mapped[str] = mapped_column(Text, default="")

class OffensiveFindingRecord(Base):
    """A manually verified finding from the offensive team."""

    __tablename__ = "offensive_findings"
    __table_args__ = (
        UniqueConstraint("client_id", "fingerprint", name="uq_offensive_finding"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(400), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    status: Mapped[str] = mapped_column(String(30), default="open")
    category: Mapped[str] = mapped_column(String(80), default="")
    asset: Mapped[str] = mapped_column(String(253), default="")
    endpoint: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    reproduction: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    proof: Mapped[str] = mapped_column(Text, default="[]")
    cve_ids: Mapped[str] = mapped_column(Text, default="[]")
    cwe_ids: Mapped[str] = mapped_column(Text, default="[]")
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    controls: Mapped[str] = mapped_column(Text, default="[]")
    nuclei_template: Mapped[str] = mapped_column(String(200), default="")
    tester: Mapped[str] = mapped_column(String(200), default="")
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    #: The engagement that authorized this finding. Empty for legacy rows, which is honest: they predate engagements and must be re-attributed rather than silently guessed.
    engagement_id: Mapped[str] = mapped_column(String(32), default="", index=True)
    #: The retest that closed it. Required to reach verified_fixed.
    closing_retest_id: Mapped[str] = mapped_column(String(32), default="")
    reported_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    due_at: Mapped[str] = mapped_column(String(20), default="")
    resolved_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=True)


class SecurityReviewEngagement(Base):
    """One authorized penetration-test engagement.

    WHY AN ENGAGEMENT IS A RECORD AND NOT A FIELD ON A FINDING
    --------------------------------------------------------
    A security review finding is only defensible if it traces to a mandate: who authorized the
    testing, against which systems, between which dates, under which methodology. That is
    the first question an auditor asks, and a finding with no engagement cannot answer it.

    The authorization fields are not decoration. `scope_assets` is the ONLY set of hosts a
    finding may name, `scope_exclusions` is what the customer said NOT to touch, and
    `authorized_by` plus `rules_of_engagement_ref` are what let a customer's counsel see
    that testing was commissioned rather than assumed.
    """

    __tablename__ = "security_review_engagements"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)

    name: Mapped[str] = mapped_column(String(200), default="")
    #: web | api | cloud | internal | mobile -- mirrors offensive.METHODOLOGIES.
    methodology: Mapped[str] = mapped_column(String(40), default="web")
    #: planned | active | reporting | closed
    status: Mapped[str] = mapped_column(String(30), default="planned")

    #: In-scope assets as a JSON list of hostnames/CIDRs. A finding outside this is refused.
    scope_assets: Mapped[str] = mapped_column(Text, default="[]")
    #: Explicit exclusions -- the systems the customer said NOT to touch.
    scope_exclusions: Mapped[str] = mapped_column(Text, default="[]")

    #: What authorizes this work. Both required before an engagement may become `active`.
    authorized_by: Mapped[str] = mapped_column(String(200), default="")
    rules_of_engagement_ref: Mapped[str] = mapped_column(String(300), default="")

    starts_on: Mapped[str] = mapped_column(String(10), default="")
    ends_on: Mapped[str] = mapped_column(String(10), default="")
    lead_tester: Mapped[str] = mapped_column(String(200), default="")

    #: Set when the report is issued: the ledger of what the client actually received.
    report_issued_at: Mapped[Optional[_dt.datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    report_ref: Mapped[str] = mapped_column(String(300), default="")

    created_by: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class SecurityReviewRetest(Base):
    """Evidence that a reported finding was actually fixed.

    `verified_fixed` used to be a status an operator could set with nothing behind it -- an
    assertion, not a verification. This table is what a retest leaves behind: who re-tested,
    when, what they observed, and the artifact proving it. A finding cannot reach
    `verified_fixed` without a passed retest.
    """

    __tablename__ = "security_review_retests"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[str] = mapped_column(String(32), index=True)

    #: passed | failed | inconclusive. An inconclusive retest must not close a finding.
    outcome: Mapped[str] = mapped_column(String(20), default="inconclusive")
    observed: Mapped[str] = mapped_column(Text, default="")
    #: Storage key of the proof artifact, if one was attached.
    artifact_key: Mapped[str] = mapped_column(String(300), default="")
    artifact_sha256: Mapped[str] = mapped_column(String(64), default="")

    tested_by: Mapped[str] = mapped_column(String(320), default="")
    tested_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ProductEvent(Base):
    """One step a user actually reached in a product flow.

    WHY A TABLE AND NOT A LOG LINE
    A funnel is only trustworthy if the steps are counted from durable rows with a stable
    name and a timestamp. Log scraping cannot answer "how many tenants connected an
    integration within 24h of signup", and an external analytics SDK cannot either once the
    deployment is self-hosted by a bank that refuses third-party beacons.

    NOT A REPLACEMENT FOR THE AUDIT LOG. `audit_logs` is tamper-evident and records
    security-relevant change; this is coarse product telemetry that may be pruned freely.
    Mixing them would either bloat the audit chain with noise or make the funnel
    un-deletable under retention policy.
    """

    __tablename__ = "product_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    #: Nullable: a step can happen before a workspace exists.
    client_id: Mapped[str] = mapped_column(String(32), default="", index=True)
    user_id: Mapped[str] = mapped_column(String(32), default="", index=True)

    #: Stable step name from a CLOSED set (see product_events.STEPS). Free-form names make
    #: the funnel uncountable within a month.
    event: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    #: JSON object; never credentials, never request bodies, never PII beyond ids.
    properties_json: Mapped[str] = mapped_column(Text, default="{}")

    occurred_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, index=True
    )


class CveExposureRecord(Base):
    """A stored CVE matched to a declared client asset."""

    __tablename__ = "cve_exposures"
    __table_args__ = (
        UniqueConstraint("client_id", "cve_id", "asset", name="uq_cve_exposure"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    cve_id: Mapped[str] = mapped_column(String(20), nullable=False)
    asset: Mapped[str] = mapped_column(String(253), default="")
    matched_on: Mapped[str] = mapped_column(String(200), default="")
    severity: Mapped[str] = mapped_column(String(20), default="unknown")
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    description: Mapped[str] = mapped_column(Text, default="")
    first_seen: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    resolved: Mapped[bool] = mapped_column(Boolean, default=False)


class CustomTemplate(Base):
    """A tenant-supplied nucleusi template, validated at upload."""

    __tablename__ = "custom_templates"
    __table_args__ = (
        UniqueConstraint("tenant_id", "template_id", name="uq_custom_template"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    template_id: Mapped[str] = mapped_column(String(200), nullable=False)
    name: Mapped[str] = mapped_column(String(400), default="")
    severity: Mapped[str] = mapped_column(String(20), default="unknown")
    tags: Mapped[str] = mapped_column(Text, default="[]")
    body: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class EngagementRecord(Base):
    """A scoped, authorised human assessment engagement.

    The signed-authorisation fields are not optional metadata: the module refuses
    to let an engagement start without them, because testing a system you were
    not authorised to test is an offence regardless of intent.
    """

    __tablename__ = "engagements"
    __table_args__ = (
        UniqueConstraint("client_id", "fingerprint", name="uq_engagement"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)

    type_id: Mapped[str] = mapped_column(String(60), default="")
    status: Mapped[str] = mapped_column(String(30), default="draft")
    title: Mapped[str] = mapped_column(String(400), default="")

    scope_hosts: Mapped[str] = mapped_column(Text, default="[]")
    scope_notes: Mapped[str] = mapped_column(Text, default="")
    out_of_scope: Mapped[str] = mapped_column(Text, default="[]")

    scope_signed: Mapped[bool] = mapped_column(Boolean, default=False)
    authorisation_ref: Mapped[str] = mapped_column(String(200), default="")
    authorisation_contact: Mapped[str] = mapped_column(String(320), default="")
    emergency_contact: Mapped[str] = mapped_column(String(320), default="")

    window_start: Mapped[str] = mapped_column(String(20), default="")
    window_end: Mapped[str] = mapped_column(String(20), default="")

    tester: Mapped[str] = mapped_column(String(200), default="")
    price_mad: Mapped[int] = mapped_column(Integer, default=0)
    price_eur: Mapped[int] = mapped_column(Integer, default=0)
    days: Mapped[float] = mapped_column(Float, default=0.0)

    started_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    delivered_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    retest_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    report_ref: Mapped[str] = mapped_column(String(200), default="")
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class TesterProfile(Base):
    """A human assessor the startup engages per assignment.

    The business model is: the startup owns the client relationship and the
    platform, and pays an experienced tester per engagement. This table holds
    what is needed to contract and schedule them, and — critically — the
    attestation that they are competent for the work being sold.
    """

    __tablename__ = "tester_profiles"
    __table_args__ = (
        UniqueConstraint("tenant_id", "contact_email", name="uq_tester_email"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    contact_email: Mapped[str] = mapped_column(String(320), nullable=False)
    phone: Mapped[str] = mapped_column(String(60), default="")
    location: Mapped[str] = mapped_column(String(120), default="")

    # What they can credibly deliver
    specialisms: Mapped[str] = mapped_column(Text, default="[]")
    certifications: Mapped[str] = mapped_column(Text, default="[]")
    years_experience: Mapped[int] = mapped_column(Integer, default=0)

    # Commercials
    day_rate_mad: Mapped[int] = mapped_column(Integer, default=0)
    day_rate_eur: Mapped[int] = mapped_column(Integer, default=0)

    # Compliance: NDA and engagement terms must be on file before client data
    # is shared. Same logic as the engagement gate.
    nda_signed: Mapped[bool] = mapped_column(Boolean, default=False)
    nda_ref: Mapped[str] = mapped_column(String(200), default="")
    terms_ref: Mapped[str] = mapped_column(String(200), default="")

    active: Mapped[bool] = mapped_column(Boolean, default=True)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AuditorShare(Base):
    """A time-boxed, read-only link for an external auditor."""

    __tablename__ = "auditor_shares"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    #: SHA-256 of the token. The plaintext is NEVER stored: a database dump must not yield
    #: usable auditor credentials. Lookup is by hash, so verification is a single indexed
    #: equality -- there is nothing to compare in constant time because we never see the
    #: original value twice.
    token_hash: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True, default=""
    )
    #: Legacy plaintext column. Present only so the two-step migration can backfill; the
    #: follow-up revision drops it. Application code MUST NOT read or write it.
    token: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    label: Mapped[str] = mapped_column(String(200), default="")
    expires_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AuditorSession(Base):
    """A server-side session created by exchanging an auditor token once.

    WHY A ROW AND NOT A JWT
    A self-contained JWT cannot be revoked without a denylist, and an auditor link is exactly
    the credential an operator will need to kill mid-engagement. A row is one UPDATE to
    revoke, and it lets revocation be checked on EVERY request rather than at issue time.

    The session is bound to the share it came from, so revoking the share (or letting it
    expire) invalidates live sessions too -- otherwise "revoke" would only stop NEW exchanges,
    which is not what an operator means when they click it.
    """

    __tablename__ = "auditor_sessions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE"), index=True
    )
    share_id: Mapped[str] = mapped_column(String(32), index=True, default="")
    #: SHA-256 of the opaque session id given to the browser in the cookie.
    session_hash: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True, default=""
    )
    expires_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen_at: Mapped[Optional[_dt.datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

class EpssSnapshot(Base):
    """One stored EPSS observation for one CVE on one date.

    WHY A TABLE, NOT A COLUMN ON THE CVE ROW
    ----------------------------------------
    EPSS is republished daily and answers "probability of exploitation in the next 30".
    A single current score can say how urgent something is; it cannot say whether that
    urgency is CLIMBING. A CVE at 0.30 rising from 0.02 and a CVE at 0.30 decaying from
    0.72 are different triage decisions, and without history the daily sync silently
    discards the only signal that separates them.

    ``model_version`` is stored because FIRST revises the model. Comparing scores across
    versions is not a like-for-like trend, so a delta must be able to say so rather than
    imply precision it does not have.

    The unique constraint on (cve_id, score_date) is load-bearing: FIRST reissues daily
    files, and two rows for one date would make every delta wrong by an arbitrary amount.
    Same-day re-sync must UPSERT, never append.
    """

    __tablename__ = "epss_snapshots"
    __table_args__ = (
        UniqueConstraint("cve_id", "score_date", name="uq_epss_cve_date"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    score_date: Mapped[str] = mapped_column(String(10), nullable=False, index=True)
    epss: Mapped[float] = mapped_column(Float, nullable=False)
    percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    model_version: Mapped[str] = mapped_column(String(40), default="")
    recorded_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now)


class InvoiceRequest(Base):
    """A tenant admin's request to be invoiced for a plan.

    WHY THIS TABLE EXISTS INSTEAD OF A SUBSCRIPTION COLUMN
    ------------------------------------------------------
    A ``plan`` column would claim the tenant is on a paid plan the moment somebody
    clicked a button. Billing here is a human step: the customer asks to be
    invoiced, finance raises the invoice, and only then is the plan active. Those
    are three different facts with three different owners, so they are recorded as
    a request with a lifecycle rather than a single mutable field. The row is also
    the evidence trail a finance department asks for ("when did they ask, what did
    they ask for, who approved it"), which a boolean cannot provide.

    ``status`` is a plain string rather than a native enum because this schema is
    deployed on SQLite for evaluation and PostgreSQL in production; a CHECK
    constraint plus a validated Literal on the API is portable across both, while
    a native enum type is not (SQLite has no enum, and PostgreSQL enums need DDL
    to gain a value, which is a migration for what is really a data decision).

    ``tenant_id`` and ``requested_by_user_id`` are both stored even though the
    requester's tenant is derivable from the user: the tenant is the billing
    party and must stay correct if a user is moved, and the composite index on
    ``(tenant_id, created_at)`` is what makes the tenant-scoped listing an index
    scan instead of a table scan.
    """

    __tablename__ = "invoice_requests"
    __table_args__ = (
        Index("ix_invoice_requests_tenant_created", "tenant_id", "created_at"),
        # The API validates these against Literal types, so a violation here means
        # something wrote around the router -- a seed script, a console, a future
        # admin tool. A status of "actve" would silently never match the query that
        # looks for accepted requests, so the value space is pinned in the schema too.
        CheckConstraint(
            "plan_tier IN ('starter','growth','enterprise')",
            name="ck_invoice_request_plan_tier"),
        CheckConstraint(
            "deployment_model IN ('hosted_saas','self_hosted')",
            name="ck_invoice_request_deployment"),
        CheckConstraint(
            "billing_cycle IN ('monthly','annual')",
            name="ck_invoice_request_cycle"),
        CheckConstraint(
            "status IN ('pending_review','invoiced','active','declined')",
            name="ck_invoice_request_status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True, nullable=False)
    requested_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    contact_email: Mapped[str] = mapped_column(String(320), nullable=False)
    company_name: Mapped[str] = mapped_column(String(200), nullable=False)
    # Free-form strings so a plan rename is a data change, not a migration. The
    # allowed set is enforced at the API boundary (Literal) where a bad value can
    # be answered with a 422 that names the alternatives.
    plan_tier: Mapped[str] = mapped_column(String(20), nullable=False)
    deployment_model: Mapped[str] = mapped_column(String(20), nullable=False)
    billing_cycle: Mapped[str] = mapped_column(String(20), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="pending_review")
    created_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now)


# ---------------------------------------------------------------- API keys
# Scopes are coarse on purpose. A compliance platform's CI integration either
# reads posture, writes evidence, or ingests a scan result; anything finer would
# imply an authorization model the product does not enforce at the object level.
API_KEY_SCOPES = ("read:posture", "write:evidence", "ci:ingest")


class ApiKey(Base):
    """A workspace API key for CI/CD ingestion.

    Only ``sha256(secret)`` is stored. The raw key is returned exactly once, at
    creation, and never persisted or logged -- so a database dump cannot be
    replayed against the API, which is the whole point of hashing it.

    ``key_prefix`` is retained in clear so an operator can distinguish eight keys
    in a list without any of them being recoverable from the display.
    """

    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    created_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    scopes: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    last_used_at: Mapped[Optional[_dt.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[_dt.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

    @staticmethod
    def hash_secret(secret: str) -> str:
        return hashlib.sha256(secret.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- sessions
class UserSession(Base):
    """One authenticated session, so a user can see and revoke their own logins.

    ``session_token`` is the ``sid`` claim inside the issued JWT. Revocation is
    checked against this table on every request, which is what makes "Revoke"
    take effect immediately instead of when the token happens to expire.
    """

    __tablename__ = "user_sessions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    session_token: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    user_agent: Mapped[str] = mapped_column(String(400), nullable=False, default="")
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen_at: Mapped[Optional[_dt.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[_dt.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


# -------------------------------------------------- public trust requests
TRUST_REQUEST_KINDS = ("audit_package", "nda", "questionnaire")
TRUST_REQUEST_STATUSES = ("pending", "approved", "declined", "fulfilled")


class TrustAccessRequest(Base):
    """A public visitor's request for an audit package, NDA or questionnaire.

    Deliberately tenant-scoped rather than client-scoped: a Trust Center speaks
    for the legal entity that would sign the NDA, and that is the tenant.
    """

    __tablename__ = "trust_access_requests"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    requester_name: Mapped[str] = mapped_column(String(200), nullable=False)
    requester_email: Mapped[str] = mapped_column(String(320), nullable=False)
    requester_company: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    request_kind: Mapped[str] = mapped_column(String(20), nullable=False)
    message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    handled_by_user_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ------------------------------------------------------------- PBC requests
PBC_STATUSES = ("open", "evidence_submitted", "in_review", "accepted", "needs_revision")


class PbcRequest(Base):
    """A Provided-By-Client evidence request raised by an auditor.

    ``framework_id`` and ``control_id`` are plain strings rather than foreign
    keys because controls live in the YAML catalogue, not in a table -- a real FK
    would force the catalogue into the database and lose the property that a new
    framework ships as a data file.
    """

    __tablename__ = "pbc_requests"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    framework_id: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    control_id: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    title: Mapped[str] = mapped_column(String(400), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    assignee_user_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    created_by_user_id: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    review_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    due_at: Mapped[Optional[_dt.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )
