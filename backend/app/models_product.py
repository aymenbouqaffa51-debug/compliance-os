"""SQLAlchemy models for the five Vanta-parity product surfaces.

These are the registers a compliance programme is actually run from, as opposed
to the control-by-control assessment in ``models.ControlState``:

    vendors         third-party risk (who touches our data)
    risks           the risk register, inherent and residual
    personnel       staff, access review and offboarding
    commitments     promises made to customers, tracked against controls
    ai_systems      AI governance, EU AI Act risk classification

Every row carries ``tenant_id`` and every query in ``routers/product.py``
filters on the authenticated tenant. None of these tables reference a client
workspace: an SME runs one programme, and forcing a client_id here would make
the registers useless to the single-tenant case that is most of the market.

Conventions copied from ``models.py`` on purpose: a 32-char uuid hex string as
the primary key, dates stored as ISO strings where the value is a calendar date
rather than a timestamp (so a date never shifts with a timezone), and JSON lists
stored as text with ``json.dumps``. Keeping the conventions identical means a
future migration or query helper does not need to know which module a table
came from.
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


# --------------------------------------------------------------------- vendors
class Vendor(Base):
    """A third party that touches the company's data or its continuity.

    ``risk_score`` is a denormalised copy, written on every create and update by
    ``routers/product.py::vendor_risk`` -- the same function that returns the
    component breakdown to the UI. It exists so a list or a report can sort by
    risk without recomputing every row, and so the number is stable for anything
    that queries the table directly.

    The API never reads it back as truth: ``GET /api/vendors`` returns a score
    recomputed from the current fields, plus the components, so a row edited
    outside this router cannot produce a number its own explanation contradicts.
    """

    __tablename__ = "vendors"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_vendor_name"),
        Index("ix_vendor_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(40), default="other")
    criticality: Mapped[str] = mapped_column(String(20), default="medium")
    data_access: Mapped[str] = mapped_column(String(20), default="none")
    country: Mapped[str] = mapped_column(String(80), default="")

    dpa_signed: Mapped[bool] = mapped_column(Boolean, default=False)
    dpa_ref: Mapped[str] = mapped_column(String(200), default="")

    security_review_at: Mapped[str] = mapped_column(String(40), default="")
    review_due: Mapped[str] = mapped_column(String(40), default="")

    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(30), default="active")
    notes: Mapped[str] = mapped_column(Text, default="")

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ----------------------------------------------------------------------- risks
class Risk(Base):
    """One row of the risk register.

    Inherent score is ``likelihood * impact`` before controls; residual is the
    same product after the controls described in ``controls``. Both are stored
    because a residual that silently follows inherent from an edit is how a
    register turns into a comfort blanket.
    """

    __tablename__ = "risks"
    __table_args__ = (Index("ix_risk_tenant_status", "tenant_id", "status"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(60), default="operational")

    likelihood: Mapped[int] = mapped_column(Integer, default=3)
    impact: Mapped[int] = mapped_column(Integer, default=3)
    inherent_score: Mapped[int] = mapped_column(Integer, default=9)

    controls: Mapped[str] = mapped_column(Text, default="")
    residual_likelihood: Mapped[int] = mapped_column(Integer, default=3)
    residual_impact: Mapped[int] = mapped_column(Integer, default=3)
    residual_score: Mapped[int] = mapped_column(Integer, default=9)

    owner: Mapped[str] = mapped_column(String(160), default="")
    status: Mapped[str] = mapped_column(String(30), default="open")
    due: Mapped[str] = mapped_column(String(40), default="")

    # Why an accepted risk was accepted. Enforced non-empty for status=accepted
    # in the router: "accepted" with no reason is an undocumented decision.
    acceptance_reason: Mapped[str] = mapped_column(Text, default="")

    framework_refs: Mapped[str] = mapped_column(Text, default="[]")

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ------------------------------------------------------------------- personnel
class Personnel(Base):
    """A member of staff or a contractor, with the facts access review needs."""

    __tablename__ = "personnel"
    __table_args__ = (
        UniqueConstraint("tenant_id", "email", name="uq_personnel_email"),
        Index("ix_personnel_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)

    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    role: Mapped[str] = mapped_column(String(160), default="")
    department: Mapped[str] = mapped_column(String(120), default="")
    employment: Mapped[str] = mapped_column(String(20), default="employee")

    start_date: Mapped[str] = mapped_column(String(40), default="")
    end_date: Mapped[str] = mapped_column(String(40), default="")

    # Retained as a compatibility projection for older integrations while the
    # normalized training_records table remains the authoritative training ledger.
    security_training_at: Mapped[str] = mapped_column(
        String(40), default="", server_default=""
    )
    background_check: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)

    access_review_at: Mapped[str] = mapped_column(String(40), default="")
    privileged: Mapped[bool] = mapped_column(Boolean, default=False)

    status: Mapped[str] = mapped_column(String(20), default="active")
    notes: Mapped[str] = mapped_column(Text, default="")

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ----------------------------------------------------------------- commitments
class Commitment(Base):
    """A promise made to a named customer, tracked against a control.

    The commercial point: a promise in a signed contract that is not mapped to a
    control is a promise nobody is working on. ``framework_refs`` is what makes
    the link explicit, and the summary reports the unmapped ones.
    """

    __tablename__ = "commitments"
    __table_args__ = (Index("ix_commitment_tenant_status", "tenant_id", "status"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)

    customer_name: Mapped[str] = mapped_column(String(255), nullable=False)
    commitment: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(30), default="contract")
    due_date: Mapped[str] = mapped_column(String(40), default="")
    status: Mapped[str] = mapped_column(String(20), default="not_tracked")
    framework_refs: Mapped[str] = mapped_column(Text, default="[]")
    evidence_note: Mapped[str] = mapped_column(Text, default="")

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ------------------------------------------------------------------ ai_systems
class AISystem(Base):
    """An AI system in production or planned, classified per the EU AI Act.

    ``annex_iii`` records whether the system falls in the Annex III high-risk
    list, which is what turns "high risk" from a self-assessment into a citation.
    """

    __tablename__ = "ai_systems"
    __table_args__ = (Index("ix_ai_system_tenant_class", "tenant_id", "risk_class"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    purpose: Mapped[str] = mapped_column(Text, default="")
    vendor: Mapped[str] = mapped_column(String(200), default="")

    risk_class: Mapped[str] = mapped_column(String(20), default="minimal")
    annex_iii: Mapped[bool] = mapped_column(Boolean, default=False)
    human_oversight: Mapped[bool] = mapped_column(Boolean, default=False)

    data_used: Mapped[str] = mapped_column(Text, default="")
    model_ref: Mapped[str] = mapped_column(String(200), default="")

    deployed: Mapped[bool] = mapped_column(Boolean, default=False)
    assessment_at: Mapped[str] = mapped_column(String(40), default="")
    notes: Mapped[str] = mapped_column(Text, default="")

    # Art. 5: a prohibited practice cannot be put into service, and the only way
    # past it is a recorded review that says why this system is not caught by the
    # prohibition. Stored so the waiver carries a date and an author, not a vibe.
    prohibition_review: Mapped[str] = mapped_column(Text, default="")

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

# ------------------------------------------------------- endpoint posture agent
class EndpointDevice(Base):
    """One enrolled workstation and its last reported posture.

    WHY THIS EXISTS
    ---------------
    Enterprises without Intune/Jamf/Kandji still have to prove disk encryption, screen
    lock, patch level, host firewall and EDR presence. Those are the same facts the MDM
    checks assert; without a commercial MDM the customer had no way to evidence them, so
    MDM-01..MDM-06 read UNKNOWN forever.

    The agent posts only OBSERVED values. A field the agent could not read is stored as
    NULL, never as a comfortable default, so the check engine sees UNKNOWN rather than a
    fabricated PASS.
    """

    __tablename__ = "endpoint_devices"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    client_id: Mapped[str] = mapped_column(String(32), index=True)

    hostname: Mapped[str] = mapped_column(String(255), default="")
    #: macos | windows | linux
    os_family: Mapped[str] = mapped_column(String(20), default="")
    os_version: Mapped[str] = mapped_column(String(120), default="")

    #: Three-state: True/False are observed facts, NULL means "the agent could not read it".
    disk_encrypted: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    firewall_enabled: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    edr_running: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    #: Seconds of inactivity before the screen locks. NULL when unreadable.
    screen_lock_seconds: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    #: SHA-256 of the hardware serial. The serial itself is never stored: it is a stable
    #: identifier that a customer may consider personal data, and a hash is enough to
    #: deduplicate a device across check-ins.
    serial_hash: Mapped[str] = mapped_column(String(64), default="")
    agent_version: Mapped[str] = mapped_column(String(40), default="")

    last_checkin_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=True)
    #: SHA-256 of the raw posted posture JSON, so the exact evidence can be re-verified
    #: without storing the (potentially large) body.
    raw_posture_sha256: Mapped[str] = mapped_column(String(64), default="")

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

    __table_args__ = (
        # One row per physical device per client: a re-check-in updates in place.
        UniqueConstraint("client_id", "serial_hash", name="uq_endpoint_device_client_serial"),
    )


class EndpointEnrollmentToken(Base):
    """A scoped, rotatable credential the agent uses to check in.

    NOT A USER SESSION
    ------------------
    The token grants exactly one capability: POST posture for one client. It carries no
    user identity, cannot read anything, and is useless anywhere else in the API.

    Only the SHA-256 of the token is stored. The plaintext is returned once at creation,
    so a database read cannot be replayed as a credential -- the same rule the Trust Center
    claim token follows.
    """

    __tablename__ = "endpoint_enrollment_tokens"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    client_id: Mapped[str] = mapped_column(String(32), index=True)

    #: SHA-256 hex of the plaintext token. Compared with hmac.compare_digest.
    token_hash: Mapped[str] = mapped_column(String(64), index=True)
    label: Mapped[str] = mapped_column(String(120), default="")
    created_by: Mapped[str] = mapped_column(String(255), default="")

    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    revoked_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)
    #: Optional absolute expiry. NULL means "no expiry", which is the default so an
    #: operator's agent does not silently stop reporting without anyone noticing.
    expires_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)

    last_used_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None)
    checkin_count: Mapped[int] = mapped_column(Integer, default=0)

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
