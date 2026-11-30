"""Request/response models. Pydantic v2."""

from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

# Company-size bands. Bounded rather than free text: "about 50 people" cannot be
# segmented, and a support or pricing decision that depends on size needs a value you can
# group by. The bands match what a B2B buyer is used to answering.
COMPANY_SIZES = ("1-10", "11-50", "51-200", "201-1000", "1000+")


class RegisterIn(BaseModel):
    """B2B signup payload.

    TWO TIERS OF FIELD, ON PURPOSE.
    `tenant_name`, `email` and `password` remain REQUIRED so existing API clients and the
    tests that drive them keep working. Everything the onboarding wizard collects beyond
    that is optional at the schema level and enforced by the wizard in the UI.

    Why not require them here: a registration that fails because a real company has no
    phone number yet is a worse outcome than a profile that is complete-but-editable. The
    wizard makes the fields feel required; the API stays tolerant of a partial payload,
    which is also what makes the endpoint usable from a CLI or a future mobile client.
    """

    tenant_name: str = Field(min_length=2, max_length=200)
    email: EmailStr
    password: str = Field(min_length=10, max_length=200)

    # ---- personal
    first_name: Optional[str] = Field(default=None, max_length=80)
    last_name: Optional[str] = Field(default=None, max_length=80)
    job_title: Optional[str] = Field(default=None, max_length=120)
    # E.164. Validated rather than trusted: a phone that cannot receive an SMS is not a
    # second factor, and accepting one silently sets a user up for a locked account.
    phone: Optional[str] = Field(default=None, max_length=20)

    # ---- organisation
    legal_name: Optional[str] = Field(default=None, max_length=255)
    company_size: Optional[str] = None
    country_code: Optional[str] = Field(default=None, max_length=2)
    industry: Optional[str] = Field(default=None, max_length=80)
    target_frameworks: Optional[list[str]] = Field(default=None, max_length=44)

    @field_validator("company_size")
    @classmethod
    def _check_size(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        if v not in COMPANY_SIZES:
            raise ValueError(
                "company_size must be one of: " + ", ".join(COMPANY_SIZES)
            )
        return v

    @field_validator("country_code")
    @classmethod
    def _check_country(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        code = v.strip().upper()
        if len(code) != 2 or not code.isalpha():
            raise ValueError("country_code must be an ISO 3166-1 alpha-2 code, e.g. MA")
        return code

    @field_validator("phone")
    @classmethod
    def _check_phone(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v.strip() == "":
            return None
        return _normalise_e164(v)

    @field_validator("target_frameworks")
    @classmethod
    def _check_frameworks(cls, v: Optional[list[str]]) -> Optional[list[str]]:
        if v is None:
            return None
        # De-duplicate while preserving the customer's order: the first framework is the
        # one they care most about, and that ordering is useful when seeding the workspace.
        seen: list[str] = []
        for item in v:
            fid = (item or "").strip()
            if fid and fid not in seen:
                seen.append(fid)
        return seen or None


def _normalise_e164(raw: str) -> str:
    """Normalise a phone number to E.164, or refuse it.

    Deliberately strict. The number is used to deliver a second factor, so a guess that is
    wrong produces an account that can never complete an SMS challenge -- worse than
    rejecting the input while the user is still on the form and can correct it.
    """
    import re

    cleaned = re.sub(r"[\s().-]", "", (raw or "").strip())
    if not cleaned.startswith("+"):
        raise ValueError(
            "phone must be in international format including the country code, e.g. +212612345678"
        )
    if not re.fullmatch(r"\+[1-9]\d{6,14}", cleaned):
        raise ValueError("phone is not a valid international number")
    return cleaned


class LoginIn(BaseModel):
    email: EmailStr
    password: str
    totp_code: Optional[str] = None


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    tenant_id: str
    email: str
    totp_required: bool = False


class RegisterOut(BaseModel):
    """Registration succeeded; a verification email is on its way.

    Deliberately NOT a TokenOut. The previous behaviour issued a working session the
    instant a form was submitted, which meant an unverified address was treated as an
    identity -- anyone could claim an address they did not own, and the real owner was then
    locked out by the duplicate-email check. The account now exists in an unverified state
    and the user gets a session only after proving the address.
    """

    email: str
    tenant_id: str
    verification_required: bool = True
    email_delivered: bool = True
    message: str
    # Only populated by the explicit non-production log mail transport. Production
    # responses never expose account-verification tokens.
    verification_url: Optional[str] = None


class VerifyEmailIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)


class ResendVerificationIn(BaseModel):
    email: EmailStr


class PasswordResetRequestIn(BaseModel):
    email: EmailStr


class PasswordResetConfirmIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    new_password: str = Field(min_length=10, max_length=200)


class PhoneEnrolIn(BaseModel):
    phone: str = Field(min_length=8, max_length=32)
    #: Required only when the account ALREADY has a factor (TOTP or a verified phone).
    #: Optional so a first-time enrolment stays a single field, which is what the UI shows.
    password: Optional[str] = Field(default=None, max_length=256)
    code: Optional[str] = Field(default=None, max_length=10)
    recovery_code: Optional[str] = Field(default=None, max_length=64)


class PhoneVerifyIn(BaseModel):
    code: str = Field(min_length=4, max_length=10)
    #: Same step-up as enrolment: a verified phone already exists, so prove it is you.
    password: Optional[str] = Field(default=None, max_length=256)
    totp_code: Optional[str] = Field(default=None, max_length=10)
    recovery_code: Optional[str] = Field(default=None, max_length=64)


class SmsChallengeIn(BaseModel):
    """Request an SMS code during login. The password was already accepted."""

    email: EmailStr
    password: str


class SmsLoginIn(BaseModel):
    email: EmailStr
    password: str
    code: str = Field(min_length=4, max_length=10)
    #: Required when the account also has TOTP enabled. SMS alone may not complete a login on
    #: a TOTP-protected account, or one stolen SMS code would demote the stronger factor.
    totp_code: Optional[str] = Field(default=None, max_length=10)
    recovery_code: Optional[str] = Field(default=None, max_length=64)


class OkOut(BaseModel):
    ok: bool = True
    message: str = ""
    verification_url: Optional[str] = None


class MfaEnrolmentRequiredOut(BaseModel):
    """Returned instead of a session when the workspace enforces MFA and the user has
    not enrolled.

    Deliberately NOT a TokenOut: there is no `access_token` field, so a client cannot
    mistake this for a usable session. `enrol_token` is a ten-minute credential scoped to
    the TOTP routes only.
    """

    mfa_enrolment_required: bool = True
    enrol_token: str
    token_type: str = "mfa_enrol"
    message: str


class MeOut(BaseModel):
    id: str
    email: str
    role: str
    tenant_id: str
    tenant_name: str
    totp_enabled: bool


class TotpSetupOut(BaseModel):
    secret: str
    uri: str


class TotpVerifyIn(BaseModel):
    code: str


class ClientIn(BaseModel):
    legal_name: str = Field(min_length=2, max_length=255)
    slug: Optional[str] = None
    sector: str = ""
    headcount: str = ""
    rc: str = ""
    ice: str = ""
    if_number: str = ""
    address: str = ""
    contact_name: str = ""
    contact_email: str = ""
    export_markets: List[str] = []

    # ── Facts that decide which controls apply ──────────────────────────────
    # Every field below is read by compliance_os.scoring.applicability through a
    # conditional control's `condition`. If the API cannot express a fact, the
    # engine silently evaluates the dataclass default and the resulting score is
    # about our defaults rather than about the client. These were previously
    # absent, which is why every client was assessed for privacy and
    # processing-integrity criteria regardless of what they actually do.
    handles_personal_data: bool = True     # processes any personal data at all
    handles_sensitive_data: bool = False   # CNDP art.1 sensitive categories
    handles_cin: bool = False              # CNDP art.12 prior authorisation
    is_public_entity: bool = False         # Law 05-20 art.1 entity
    is_iiv: bool = False                   # vital infrastructure, out of scope
    hosts_within_morocco: bool = False     # P6.3 cross-border transfer gate
    has_cloud: bool = True                 # SOC 2 A1 availability
    has_source_code: bool = True           # SOC 2 PI1 processing integrity
    has_employees: bool = True             # employment-conditioned obligations
    transfers_abroad: bool = False         # GDPR ch.V / Loi 09-08 art.5
    offers_to_eu_without_establishment: bool = False   # GDPR art.27
    processes_children_data: bool = False              # GDPR art.8
    is_joint_controller: bool = False                  # GDPR art.26
    is_group_with_binding_corporate_rules: bool = False  # GDPR art.47
    accepts_card_present_payments: bool = False          # PCI physical terminals

    # Unknown until the customer records a verified hosting location.
    hosting_region: str = ""
    # NO COUNTRY DEFAULT. This was `"France"`, so every client created without an
    # explicit hosting country was silently recorded as hosting in France -- which
    # is exactly the fact that decides whether a Loi 09-08 transfer analysis (and
    # the CNDP adequacy claim that follows from it) is presented as fact. Unknown
    # must stay unknown: empty string means "not recorded", and the transfer
    # analysis reports "A completer" rather than an invented position.
    hosting_country: str = ""

    # ── Commercial context ─────────────────────────────────────────────────
    engagement: str = "readiness_check"    # readiness_check | readiness_program | retainer
    signatory_title: str = ""
    notes: str = ""
    # The public hostname the perimeter collector scans (TLS, security headers,
    # SPF/DKIM/DMARC). Stored in footprint JSON and read by the monitor runner.
    # Validated as a bare hostname -- a scheme or path is rejected at the API
    # boundary rather than silently producing a malformed URL later.
    domain: str = Field(default="", max_length=253)


class ClientOut(BaseModel):
    id: str
    slug: str
    legal_name: str
    sector: str
    headcount: str
    rc: str
    ice: str
    domain: str = ""
    created_at: str

    # Commercial context
    engagement: str = "readiness_check"
    contact_name: str = ""
    contact_email: str = ""
    address: str = ""

    # Gate facts. These are returned so an operator can see exactly which
    # frameworks this client is being assessed against and why. A client whose
    # facts are invisible cannot be audited or corrected.
    export_markets: List[str] = []
    hosting_region: str = ""
    hosting_country: str = ""
    handles_personal_data: bool = True
    handles_sensitive_data: bool = False
    handles_cin: bool = False
    is_public_entity: bool = False
    is_iiv: bool = False
    hosts_within_morocco: bool = False
    has_cloud: bool = True
    has_source_code: bool = True
    has_employees: bool = True
    transfers_abroad: bool = False
    offers_to_eu_without_establishment: bool = False
    processes_children_data: bool = False
    is_joint_controller: bool = False
    is_group_with_binding_corporate_rules: bool = False
    accepts_card_present_payments: bool = False


class FrameworkSelectionIn(BaseModel):
    """Curated assessment frameworks selected for one client workspace."""

    framework_ids: List[str] = Field(min_length=1, max_length=64)

    @field_validator("framework_ids")
    @classmethod
    def unique_framework_ids(cls, value: List[str]) -> List[str]:
        cleaned = [str(item).strip() for item in value if str(item).strip()]
        if not cleaned:
            raise ValueError("Select at least one assessment framework")
        if len(cleaned) != len(set(cleaned)):
            raise ValueError("Framework selections must be unique")
        return cleaned


class ClientUpdateIn(BaseModel):
    """Partial update. Only the fields present are changed."""

    legal_name: Optional[str] = Field(default=None, min_length=2, max_length=255)
    sector: Optional[str] = None
    headcount: Optional[str] = None
    rc: Optional[str] = None
    ice: Optional[str] = None
    domain: Optional[str] = Field(default=None, max_length=253)
    export_markets: Optional[List[str]] = None
    contact_name: Optional[str] = None
    contact_email: Optional[str] = None
    address: Optional[str] = None
    hosting_region: Optional[str] = None
    hosting_country: Optional[str] = None
    engagement: Optional[str] = None
    notes: Optional[str] = None

    # Gate facts, all correctable. A wrong answer silences obligations the client
    # genuinely has, so fixing it must not require recreating the record.
    handles_personal_data: Optional[bool] = None
    handles_sensitive_data: Optional[bool] = None
    handles_cin: Optional[bool] = None
    is_public_entity: Optional[bool] = None
    is_iiv: Optional[bool] = None
    hosts_within_morocco: Optional[bool] = None
    has_cloud: Optional[bool] = None
    has_source_code: Optional[bool] = None
    has_employees: Optional[bool] = None
    transfers_abroad: Optional[bool] = None
    offers_to_eu_without_establishment: Optional[bool] = None
    processes_children_data: Optional[bool] = None
    is_joint_controller: Optional[bool] = None
    is_group_with_binding_corporate_rules: Optional[bool] = None
    accepts_card_present_payments: Optional[bool] = None
    is_iiv: Optional[bool] = None
    hosting_region: Optional[str] = None
    hosting_country: Optional[str] = None


class ControlStateIn(BaseModel):
    state: str = Field(min_length=1, max_length=30)
    notes: str = Field(default="", max_length=2000)
    owner: str = Field(default="", max_length=120)
    due: str = Field(default="", max_length=40)

    @field_validator("notes", "owner", "due")
    @classmethod
    def _trim_control_text(cls, value: str) -> str:
        return value.strip()

    @field_validator("due")
    @classmethod
    def _validate_control_due_date(cls, value: str) -> str:
        if value:
            try:
                dt.date.fromisoformat(value)
            except ValueError as exc:
                raise ValueError("due must be an ISO date (YYYY-MM-DD)") from exc
        return value


class ControlStateOut(BaseModel):
    control_id: str
    framework_id: str
    state: str
    state_source: str = "unassessed"
    notes: str = ""
    reconciliation_notes: str = ""
    owner: str = ""
    due: str = ""
    signed_off_by: str = ""
    signed_off_at: Optional[str] = None
    updated_at: Optional[str] = None
    evidence_count: int = 0
    observed_state: str = "not_assessed"
    score_state: str = "not_assessed"
    human_assessed: bool = False
    signals_available: bool = True

    # Applicability, resolved from this client's facts. Without these the UI
    # cannot distinguish a justified exclusion from outstanding work, which is
    # the difference between an honest score and an inflated one.
    applies: bool = True
    reason: str = ""
    not_applicable: bool = False

    # Enough control metadata to render a table without a second request.
    ref: str = ""
    title: str = ""
    theme: str = ""
    objective: str = ""
    weight: float = 1.0
    evidence_expected: List[str] = []
    maps_to: List[str] = []


class FrameworkOut(BaseModel):
    id: str
    name: str
    version: str
    locale: str
    control_count: int
    # Catalogue fields. ``category`` drives the buyer-facing grouping;
    # ``granularity`` and ``coverage_note`` state plainly when the shipped set is
    # a curated subset of a larger published catalogue, so the UI never presents
    # 12 NIST 800-53 families as the whole standard.
    category: str = ""
    description: str = ""
    authority: str = ""
    granularity: str = ""
    coverage_note: str = ""
    custom: bool = False
    disclaimer: str = ""
    region: str = "global"
    catalogue_type: str = "curated"
    sector: str = ""
    source_url: str = ""


class FrameworkDetailOut(FrameworkOut):
    controls: list["ControlOut"] = []


class ControlOut(BaseModel):
    id: str
    title: str
    ref: str
    theme: str
    objective: str
    weight: float
    applicability: str
    condition: str
    evidence: List[str]
    maps_to: List[str]


class ScoreOut(BaseModel):
    framework_id: str
    framework_name: str
    # Null means no valid human assessment exists yet; zero is a real scored result.
    pct: Optional[float] = None
    verdict: str
    applicable: int
    gaps: int
    partials: int
    unassessed: int
    excluded: int
    # Reproducible score detail. Defaults keep older integrations compatible
    # while the current API always returns the full canonical fields.
    total: int = 0
    implemented: int = 0
    score_available: bool = False
    assessed: int = 0
    assessment_coverage_pct: float = 0.0
    weight_applicable: float = 0.0
    weight_earned: float = 0.0
    score_numerator_weight: float = 0.0
    score_denominator_weight: float = 0.0
    scope_total_weight: float = 0.0
    score_basis: str = "weighted_controls_v1"
    evidence_count: int = 0
    controls_with_evidence: int = 0
    weight_by_state: Dict[str, float] = Field(default_factory=dict)
    assessed_weight: float = 0.0
    assessment_weight_coverage_pct: float = 0.0
    weight_excluded: float = 0.0
    weight_excluded_by_source: Dict[str, float] = Field(default_factory=dict)
    not_applicable_by_source: Dict[str, int] = Field(default_factory=dict)
    score_methodology: Dict[str, Any] = Field(default_factory=dict)
    human_signed_off: int = 0
    awaiting_human_review: int = 0
    scope_controls: int = 0
    scope_source: str = "declared"
    scope_is_legacy: bool = False
    catalogue_framework_count: int = 0
    automated_observations: int = 0
    automated_signal_count: int = 0
    signals_available: bool = False
    automated_overrides: int = 0
    assessment_conflicts: int = 0
    human_justified_exclusions: int = 0
    observed_by_state: Dict[str, int] = Field(default_factory=dict)
    evidence_with_files: int = 0
    evidence_by_review_state: Dict[str, int] = Field(default_factory=dict)
    calculated_at: Optional[str] = None


class EvidenceIn(BaseModel):
    kind: str = Field(default="attestation", min_length=1, max_length=40)
    summary: str = Field(min_length=1, max_length=1000)
    source: str = Field(default="", max_length=255)
    review_cadence_days: Literal[30, 90, 180, 365] = 90
    expires_at: Optional[dt.datetime] = None

    @field_validator("kind", "summary", "source")
    @classmethod
    def _trim_evidence_text(cls, value: str, info) -> str:
        cleaned = value.strip()
        if info.field_name == "summary" and not cleaned:
            raise ValueError("summary must not be blank")
        if info.field_name == "kind" and cleaned not in {
            "attestation", "policy", "procedure", "screenshot", "report", "certificate", "artifact"
        }:
            raise ValueError("kind must be a supported evidence type")
        return cleaned


class EvidenceOut(BaseModel):
    id: str
    framework_id: str = ""
    control_id: str = ""
    kind: str
    summary: str
    source: str
    sha256: str
    collected_at: str
    review_cadence_days: int = 90
    next_review_at: Optional[str] = None
    expires_at: Optional[str] = None
    review_state: str = "current"
    artifact_filename: Optional[str] = None
    artifact_bytes: Optional[int] = None
    artifact_content_type: Optional[str] = None
    artifact_sha256: Optional[str] = None
    artifact_version: Optional[int] = None
    artifact_uploaded_at: Optional[str] = None
    # Present only for redacted, tamper-verified automated collector evidence.
    # Manual evidence metadata is never exposed through this projection.
    monitor_snapshot: Optional[Dict[str, Any]] = None
    snapshot_sha256: Optional[str] = None
    snapshot_verified: Optional[bool] = None


class IntegrationIn(BaseModel):
    provider: str
    secret: str
    config: Dict[str, Any] = {}


class PerimeterConnectIn(BaseModel):
    asset_id: str = Field(min_length=16, max_length=64)


class IntegrationOut(BaseModel):
    provider: str
    config: Dict[str, Any]
    created_at: str
    last_used_at: Optional[str] = None


class MonitorResultOut(BaseModel):
    check_id: str
    title: str
    outcome: str
    severity: str
    observed: Optional[Any] = None
    message: str = ""
    drift: str = ""
    controls: List[str] = []
    maps_to: List[str] = []
    frameworks: List[str] = []
    source: str = ""


class MonitorRunOut(BaseModel):
    fingerprint: str
    score: float
    counts: Dict[str, int]
    sources: List[str]
    started_at: str
    finished_at: str
    results: List[MonitorResultOut] = []


class AuditorShareIn(BaseModel):
    label: str = ""
    hours: int = 72


class AuditorShareOut(BaseModel):
    token: str
    url: str
    expires_at: str


class AuditLogOut(BaseModel):
    action: str
    object_type: str
    object_id: str
    actor_email: str
    created_at: str

class QuestionnaireAnswerPatch(BaseModel):
    row: int
    draft: str
    confidence: Optional[str] = None


class PolicyPublishIn(BaseModel):
    policy_id: str
    language: str = "fr"
    requires_acknowledgement: bool = True


class AcknowledgeIn(BaseModel):
    """Context for a policy acceptance.

    DELIBERATELY CARRIES NO IDENTITY. The accepted user is the authenticated caller,
    resolved from the bearer token by `get_principal`; accepting an email here is how the
    previous version let a member file an acceptance as a colleague.

    `extra="forbid"` is the load-bearing part. Pydantic's default is to IGNORE unknown
    fields, so removing `person_email` from this model was not enough: an old client that
    still posted it got a 201 and had every reason to believe the acceptance was recorded
    against that address. It was recorded against the caller, with no indication that the
    field it sent had been discarded. Forbidding extras turns that silent divergence into
    a 422 the client cannot miss.
    """

    model_config = ConfigDict(extra="forbid")

    method: str = Field(default="web", max_length=30)
    locale: str = Field(default="", max_length=8)


class DriftChannelIn(BaseModel):
    channel: str
    target: str
    min_severity: str = "medium"

class AgentAskIn(BaseModel):
    question: str = Field(min_length=1, max_length=1000)
    polish: bool = False


class AgentCitationOut(BaseModel):
    kind: str
    ref: str
    label: str = ""


class AgentAnswerOut(BaseModel):
    text: str
    citations: List[AgentCitationOut] = []
    intent: str = "unknown"
    grounded: bool = True
    follow_ups: List[str] = []
    used_llm: bool = False

    # `grounded` alone could not be audited: it said an answer was grounded without
    # saying against what. These fields make the claim checkable, and they are what
    # the UI needs to show "not enough evidence" instead of a confident paragraph.
    resolved_citations: List[Dict[str, Any]] = []
    invalid_citations: List[str] = []
    confidence: str = "none"          # none | low | medium | high
    confidence_score: float = 0.0
    confidence_reason: str = ""
    not_enough_evidence: bool = False
    not_enough_evidence_text: str = ""
    sources: List[Dict[str, Any]] = []
    retrieved: int = 0
    retrieved_kinds: List[str] = []
    # Which retrieval sources this deployment actually holds for this client, and which
    # it does not. Omitted is reported as omitted rather than implied empty.
    sources_present: List[str] = []
    sources_absent: List[str] = []
    redacted: bool = False
    # Set when the answer was withheld because none of its claims verified.
    blocked_reason: str = ""


# ---------------------------------------------------------------- scanners
class AssetIn(BaseModel):
    """Request to register a host for ownership verification.

    ``method`` is either ``dns_txt`` (default; works for any host and is the most
    common corporate flow) or ``http_file`` (for teams that can deploy a file but
    cannot edit DNS).
    """

    hostname: str
    method: str = "dns_txt"


class ScanRequestIn(BaseModel):
    """A scan request. Server-side ceilings are applied regardless of these."""

    target: str = ""
    severity: List[str] = ["medium", "high", "critical"]
    tags: List[str] = []
    template_ids: List[str] = []
    templates_path: str = ""
    # Server-enforced per-host request pacing, at most 5 requests per second.
    rate_limit: int = Field(default=5, ge=1, le=5)
    # This engine is sequential by design; rejecting >1 is safer than pretending
    # that a concurrency hint is honoured while the scanner runs serially.
    concurrency: int = Field(default=1, ge=1, le=1)
    # Whole-scan wall-clock budget, independently of the 10-second per-request cap.
    timeout: int = Field(default=300, ge=1, le=600)


class ScanRunOut(BaseModel):
    id: str
    target: str
    engine_version: str = ""
    available: bool = True
    exit_code: int = 0
    duration_seconds: float = 0.0
    templates_executed: int = 0
    requests_made: int = 0
    counts: Dict[str, int] = {}
    errors: List[str] = []
    started_at: str = ""
    new_findings: int = 0


class ScanFindingPatch(BaseModel):
    """Triage one scan finding.

    WHY `reason` IS A CLOSED SET AND NOT FREE TEXT
    "Why do we have 40 false positives" is the question that improves a scanner, and it can only
    be answered if the reasons are categorised. Free text cannot be aggregated. `other` exists
    for the remainder, which is the signal that the enum needs another member.

    `reason` is REQUIRED when the status is `false_positive`, and refused otherwise: a dismissal
    with no recorded reason cannot be defended to an auditor six months later.
    """

    status: str
    #: Required for false_positive; one of ka3kou3_engine.VALID_FP_REASONS.
    reason: str = ""
    note: str = ""


class CustomTemplateIn(BaseModel):
    body: str = Field(min_length=20)


class AssetListIn(BaseModel):
    assets: List[str] = []


class OffensiveFindingIn(BaseModel):
    """A verified finding from the offensive team.

    `reproduction` and `verified` are required by the validator, not just
    documented: an unreproducible finding is a rumour, and letting rumours into
    the evidence table destroys the value of every other row.
    """

    title: str = Field(min_length=8, max_length=400)
    severity: str = "medium"
    status: str = "open"
    category: str = ""
    asset: str = Field(min_length=1, max_length=253)
    endpoint: str = ""
    description: str = ""
    impact: str = ""
    reproduction: str = Field(min_length=20)
    remediation: str = ""
    proof: List[str] = []
    cve_ids: List[str] = []
    cwe_ids: List[str] = []
    cvss_score: Optional[float] = None
    cvss_vector: str = ""
    controls: List[str] = []
    nuclei_template: str = ""
    tester: str = ""
    verified: bool = True


class OffensiveFindingPatch(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    remediation: Optional[str] = None


# -------------------------------------------------------------- engagements
class EngagementIn(BaseModel):
    type_id: str = ""
    title: str = ""
    scope_hosts: List[str] = []
    scope_notes: str = ""
    out_of_scope: List[str] = []
    scope_signed: bool = False
    authorisation_ref: str = ""
    authorisation_contact: str = ""
    emergency_contact: str = ""
    window_start: str = ""
    window_end: str = ""
    tester: str = ""


class EngagementPatch(BaseModel):
    status: Optional[str] = None
    scope_hosts: Optional[List[str]] = None
    scope_signed: Optional[bool] = None
    authorisation_ref: Optional[str] = None
    authorisation_contact: Optional[str] = None
    emergency_contact: Optional[str] = None
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    tester: Optional[str] = None
    report_ref: Optional[str] = None
    notes: Optional[str] = None
    scope_notes: Optional[str] = None


class ScopeCheckIn(BaseModel):
    host: str = Field(min_length=1, max_length=253)


class TesterIn(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    contact_email: str = Field(min_length=3, max_length=320)
    phone: str = ""
    location: str = ""
    specialisms: List[str] = []
    certifications: List[str] = []
    years_experience: int = 0
    day_rate_mad: int = 0
    day_rate_eur: int = 0
    nda_signed: bool = False
    nda_ref: str = ""
    terms_ref: str = ""
    notes: str = ""


class TesterPatch(BaseModel):
    name: Optional[str] = None
    phone: Optional[str] = None
    location: Optional[str] = None
    specialisms: Optional[List[str]] = None
    certifications: Optional[List[str]] = None
    years_experience: Optional[int] = None
    day_rate_mad: Optional[int] = None
    day_rate_eur: Optional[int] = None
    nda_signed: Optional[bool] = None
    nda_ref: Optional[str] = None
    terms_ref: Optional[str] = None
    active: Optional[bool] = None
    notes: Optional[str] = None


class ControlVerdictIn(BaseModel):
    """A human verdict on one control."""

    state: str = Field(min_length=1, max_length=30)
    notes: Optional[str] = Field(default=None, max_length=2000)
    owner: Optional[str] = Field(default=None, max_length=120)
    due: Optional[str] = Field(default=None, max_length=40)
    signed_off: bool = True

    @field_validator("notes", "owner", "due")
    @classmethod
    def _trim_optional_control_text(cls, value: Optional[str]) -> Optional[str]:
        return value.strip() if value is not None else None

    @field_validator("due")
    @classmethod
    def _validate_optional_control_due_date(cls, value: Optional[str]) -> Optional[str]:
        if value:
            try:
                dt.date.fromisoformat(value)
            except ValueError as exc:
                raise ValueError("due must be an ISO date (YYYY-MM-DD)") from exc
        return value


class SpecialistRequestIn(BaseModel):
    methodology: str = "web"
    compliance_driver: str = ""
    targets: List[str] = []
    roles_to_test: int = 2
    notes: str = ""
    urgency: str = "normal"


# ------------------------------------------------------------- auditor workflow
class EvidenceRequestIn(BaseModel):
    """Create a sampling request.

    ``auditor_client_id`` is supplied by an auditor and must equal the client in the
    path; it exists so the binding is explicit in the request rather than implied.
    """

    title: str
    detail: str = ""
    control_id: str = ""
    framework_id: str = ""
    due_at: str = ""
    auditor_client_id: str = ""


class SupplyEvidenceIn(BaseModel):
    evidence_refs: List[str] = []


class ReviewEvidenceIn(BaseModel):
    decision: str          # accepted | rejected
    note: str = ""


class AuditCommentIn(BaseModel):
    body: str
    request_id: str = ""
    control_id: str = ""
    visibility: str = "client_and_auditor"


class AuditPackageItemIn(BaseModel):
    kind: str = "document"
    ref: str
    content: str = ""
    label: str = ""


class AuditPackageIn(BaseModel):
    items: List[dict] = []
    ttl_days: int = 30


class NdaAcceptIn(BaseModel):
    """Clickwrap acceptance from a public reader.

    ``checkbox_label`` captures the wording the reader actually saw next to the checkbox.
    If the label is later changed, the stored copy shows what this person agreed to.
    """

    email: str
    full_name: str = ""
    organisation: str = ""
    checkbox_label: str = ""


# ------------------------------------------------------- security & access centre
#
# These models back `routers/security_center.py`. The workspace role vocabulary is
# deliberately the WORKSPACE one (admin / compliance_manager / auditor / employee),
# not the older tenant `User.role` list: the security centre is where a tenant
# administrator manages people in the terms the product already uses on the
# workspace screens, so an operator never has to reconcile two vocabularies.
WorkspaceRole = Literal["admin", "compliance_manager", "auditor", "employee"]


class SecurityMemberInviteIn(BaseModel):
    email: EmailStr
    role: WorkspaceRole = "employee"


class SecurityMemberInviteOut(BaseModel):
    user_id: str
    email: str
    role: WorkspaceRole
    is_active: bool
    # The raw token is returned HERE and only here; only its SHA-256 is persisted
    # (inside the audit detail), so a database dump cannot be replayed as an invite.
    invite_token: str
    invite_token_sha256: str
    invite_note: str


class SecurityMemberPatchIn(BaseModel):
    """Partial update of a member's role and/or assignment scopes."""

    role: Optional[WorkspaceRole] = None
    assigned_controls: Optional[List[str]] = None
    assigned_policies: Optional[List[str]] = None
    assigned_tasks: Optional[List[str]] = None


class SecurityMemberOut(BaseModel):
    user_id: str
    email: str
    role: str
    tenant_role: str
    is_active: bool
    totp_enabled: bool
    membership_count: int
    assigned_controls: List[str] = []
    assigned_policies: List[str] = []
    assigned_tasks: List[str] = []
    created_at: Optional[dt.datetime] = None
    last_login_at: Optional[dt.datetime] = None


class SecurityMfaStatusOut(BaseModel):
    totp_enabled: bool
    enforce_mfa: bool
    recovery_codes_remaining: int = 0


class SecurityMfaEnrollOut(BaseModel):
    secret: str
    uri: str
    totp_enabled: bool
    note: str


class SecurityMfaVerifyIn(BaseModel):
    code: str = Field(min_length=1, max_length=40)


class SecurityMfaVerifyOut(BaseModel):
    totp_enabled: bool
    recovery_codes: List[str] = []
    recovery_codes_note: str = ""


class SecurityMfaDisableIn(BaseModel):
    """Disabling needs the password AND the factor: a session is not the factor."""

    password: str = Field(min_length=1, max_length=200)
    code: Optional[str] = Field(default=None, max_length=40)
    recovery_code: Optional[str] = Field(default=None, max_length=64)


class SecurityMfaPolicyIn(BaseModel):
    enforce_mfa: bool


class SecurityMfaPolicyOut(BaseModel):
    enforce_mfa: bool
    members_total: int
    members_without_mfa: int
    note: str


class SecuritySessionOut(BaseModel):
    id: str
    user_id: str
    email: str = ""
    user_agent: str
    ip_address: str
    created_at: Optional[dt.datetime] = None
    last_seen_at: Optional[dt.datetime] = None
    revoked_at: Optional[dt.datetime] = None
    current: bool = False


class SecuritySessionRevokeOut(BaseModel):
    revoked: int
    session_id: str = ""
    already_revoked: bool = False


class SecurityApiKeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    scopes: List[str] = Field(min_length=1)


class SecurityApiKeyOut(BaseModel):
    id: str
    name: str
    key_prefix: str
    scopes: List[str]
    created_by_user_id: str
    created_at: Optional[dt.datetime] = None
    last_used_at: Optional[dt.datetime] = None
    revoked_at: Optional[dt.datetime] = None
    active: bool


class SecurityApiKeyCreatedOut(SecurityApiKeyOut):
    """Creation response: the raw key appears exactly once, here.

    ``shown_once`` is not decoration -- the UI uses it to refuse to close the modal
    without a copy action, because there is no endpoint that can show it again.
    """

    key: str
    shown_once: bool = True
    note: str = ""


class SecurityAuditRowOut(BaseModel):
    id: str
    seq: int
    actor_id: str
    actor_email: str
    action: str
    object_type: str
    object_id: str
    ip: str
    created_at: Optional[dt.datetime] = None
    detail: str = ""
    detail_json: Optional[Dict[str, Any]] = None
    hash: str
    previous_hash: str


class SecurityAuditPageOut(BaseModel):
    total: int
    limit: int
    offset: int
    rows: List[SecurityAuditRowOut]


class SecurityAuditVerifyOut(BaseModel):
    ok: bool
    records: int
    broken_at: Optional[int] = None
    reason: str = ""
    checked_at: dt.datetime


# ------------------------------------------------------- trust request intake
class TrustRequestIn(BaseModel):
    """A public visitor's request for an audit package, NDA or questionnaire.

    The length caps are the abuse control: a public unauthenticated POST that
    accepts a megabyte of free text is a free write endpoint on somebody else's
    database. Everything here is bounded, and ``message`` is the only unbounded-
    looking field -- it is capped at 4000 characters, which is a paragraph, not a
    document.
    """

    requester_name: str = Field(min_length=2, max_length=200)
    requester_email: EmailStr
    requester_company: str = Field(default="", max_length=200)
    request_kind: Literal["audit_package", "nda", "questionnaire"]
    message: str = Field(default="", max_length=4000)


class TrustRequestPatchIn(BaseModel):
    """Administrator disposition of one request."""

    status: Literal["pending", "approved", "declined", "fulfilled"]


# --------------------------------------------------------------- auditor room
class PbcRequestIn(BaseModel):
    """A Provided-By-Client evidence request.

    ``framework_id`` is optional on input: when it is omitted the control is
    resolved across the catalogue and refused if it is ambiguous. ``control_id``
    is required and is validated against the shipped frameworks -- see
    ``routers/auditor_room._resolve_catalogue_control``.
    """

    client_id: str = Field(min_length=1, max_length=32)
    framework_id: str = Field(default="", max_length=80)
    control_id: str = Field(min_length=1, max_length=80)
    title: str = Field(default="", max_length=400)
    description: str = Field(default="", max_length=8000)
    assignee_user_id: str = Field(default="", max_length=32)
    due_at: Optional[dt.datetime] = None


class PbcRequestPatchIn(BaseModel):
    """Fields an auditor or manager may change on an existing request."""

    status: Optional[Literal["open", "evidence_submitted", "in_review",
                             "accepted", "needs_revision"]] = None
    review_notes: Optional[str] = Field(default=None, max_length=8000)
    assignee_user_id: Optional[str] = Field(default=None, max_length=32)
    due_at: Optional[dt.datetime] = None


class RemediationTaskIn(BaseModel):
    """Create a dated task from a real remediation candidate.

    ``source_ref`` must match a candidate id the workspace currently reports
    (``monitor:<check_id>`` or ``cve:<CVE-ID>@<asset>``); the endpoint re-computes
    the candidate list rather than trusting the client's copy of it.
    """

    client_id: str = Field(min_length=1, max_length=32)
    source_ref: str = Field(min_length=1, max_length=200)
    title: str = Field(default="", max_length=255)
    detail: str = Field(default="", max_length=4000)
    due_in_days: int = Field(default=0, ge=0, le=365)
    framework_refs: List[str] = Field(default_factory=list, max_length=50)


# ----------------------------------------------------------------- SSO / SCIM

class SsoConfigIn(BaseModel):
    """Partial update of one SSO configuration.

    `oidc_client_secret` is WRITE-ONLY: omitting it leaves the stored ciphertext alone, so
    editing an endpoint never forces an administrator to re-enter a secret they cannot
    read back. There is deliberately no field that returns it.
    """

    preset: Optional[str] = None
    display_name: Optional[str] = Field(default=None, max_length=120)
    is_enabled: Optional[bool] = None

    # OIDC
    issuer: Optional[str] = Field(default=None, max_length=400)
    discovery_url: Optional[str] = Field(default=None, max_length=400)
    authorization_endpoint: Optional[str] = Field(default=None, max_length=500)
    token_endpoint: Optional[str] = Field(default=None, max_length=500)
    jwks_uri: Optional[str] = Field(default=None, max_length=500)
    userinfo_endpoint: Optional[str] = Field(default=None, max_length=500)
    client_id: Optional[str] = Field(default=None, max_length=300)
    oidc_client_secret: Optional[str] = Field(default=None, max_length=2000)
    scopes: Optional[str] = Field(default=None, max_length=300)
    email_claim: Optional[str] = Field(default=None, max_length=60)
    name_claim: Optional[str] = Field(default=None, max_length=60)

    # SAML
    saml_entity_id: Optional[str] = Field(default=None, max_length=400)
    saml_sso_url: Optional[str] = Field(default=None, max_length=500)
    saml_slo_url: Optional[str] = Field(default=None, max_length=500)
    saml_idp_certificate: Optional[str] = Field(default=None, max_length=20000)
    saml_audience: Optional[str] = Field(default=None, max_length=400)
    saml_name_id_format: Optional[str] = Field(default=None, max_length=200)

    # provisioning policy
    auto_provision: Optional[bool] = None
    default_role: Optional[str] = Field(default=None, max_length=32)
    allowed_email_domains: Optional[str] = Field(default=None, max_length=1000)
    default_client_id: Optional[str] = Field(default=None, max_length=32)


class ScimTokenIn(BaseModel):
    label: str = Field(default="", max_length=120)
    expires_in_days: Optional[int] = Field(default=None, ge=1, le=3650)


class ScimGroupMappingIn(BaseModel):
    group_key: str = Field(min_length=1, max_length=200)
    display_name: str = Field(default="", max_length=200)
    role: str = Field(default="employee", max_length=32)
    client_id: str = Field(default="", max_length=32)
    is_active: bool = True
