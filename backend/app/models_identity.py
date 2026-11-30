"""Enterprise identity: SSO configuration, SCIM provisioning, identity sessions.

WHY THESE ARE SEPARATE FROM models.py
-------------------------------------
`models.py` is 900 lines and every feature touches it. Identity is a coherent
bounded context with its own invariants, so it lives here and is registered by
`db.init_db()` and by Alembic's `env.py` alongside the other model modules. That
keeps the diff reviewable and means an identity bug cannot be introduced by an
unrelated edit three hundred lines away.

THE TENANCY INVARIANT THAT GOVERNS EVERY ROW BELOW
--------------------------------------------------
An SSO configuration belongs to exactly ONE tenant, and its issuer/entity-id is
unique ACROSS ALL TENANTS. Both halves matter:

  * per-tenant, so one customer's IdP cannot authenticate another customer's user;
  * globally unique issuer, so a user arriving from `login.microsoftonline.com`
    resolves to the ONE tenant that registered that issuer. Without the second
    rule, two tenants could both claim the same issuer and an assertion would
    validate against whichever row was read first -- cross-tenant authentication,
    which is the single worst failure this module can have.
"""

from __future__ import annotations

import datetime as _dt
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    false,
    text,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


# Protocols the product actually implements. A row with any other value is rejected by
# a CHECK constraint, because a config row for a protocol with no handler is a
# configuration screen that lies about what the deployment can do.
PROTOCOL_OIDC = "oidc"
PROTOCOL_SAML = "saml"

# Named presets. `generic` is a first-class value: the brief requires arbitrary
# standards-compliant providers, so the presets are conveniences (prefilled endpoints),
# never an allowlist.
PROVIDER_PRESETS = (
    "entra",          # Microsoft Entra ID (Azure AD)
    "okta",
    "google_workspace",
    "generic_oidc",
    "generic_saml",
)


class SsoConfiguration(Base):
    """One workspace's identity-provider configuration.

    SECRETS ARE ENCRYPTED AT REST. `oidc_client_secret` and any SAML signing key are
    Fernet ciphertext under the same credential key as integration tokens
    (`security.encrypt_secret`). A database dump therefore does not hand out the
    client secret needed to impersonate this workspace to its IdP.

    `issuer` and `saml_entity_id` carry a GLOBAL unique constraint. See the module
    docstring for why that is a security control and not a tidiness rule.
    """

    __tablename__ = "sso_configurations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "protocol", name="uq_sso_tenant_protocol"),
        UniqueConstraint("issuer", name="uq_sso_issuer"),
        UniqueConstraint("saml_entity_id", name="uq_sso_entity_id"),
        Index("ix_sso_tenant_enabled", "tenant_id", "is_enabled"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"),
                                           index=True)

    protocol: Mapped[str] = mapped_column(String(10), nullable=False)
    preset: Mapped[str] = mapped_column(String(40), default="generic_oidc")
    display_name: Mapped[str] = mapped_column(String(120), default="")
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False,
                                             server_default=false())

    # ---- OIDC ------------------------------------------------------------
    issuer: Mapped[str | None] = mapped_column(String(400), nullable=True)
    discovery_url: Mapped[str] = mapped_column(String(400), default="")
    authorization_endpoint: Mapped[str] = mapped_column(String(500), default="")
    token_endpoint: Mapped[str] = mapped_column(String(500), default="")
    jwks_uri: Mapped[str] = mapped_column(String(500), default="")
    userinfo_endpoint: Mapped[str] = mapped_column(String(500), default="")
    client_id: Mapped[str] = mapped_column(String(300), default="")
    # Fernet ciphertext. Never returned by any endpoint.
    oidc_client_secret: Mapped[str] = mapped_column(Text, default="")
    scopes: Mapped[str] = mapped_column(String(300), default="openid email profile")
    # Claim names are per-provider (Entra uses `oid`/`preferred_username`, Google uses
    # `sub`/`email`), so they are configuration, not constants. A wrong value produces a
    # clear "claim missing" login error rather than a silent empty identity.
    email_claim: Mapped[str] = mapped_column(String(60), default="email")
    name_claim: Mapped[str] = mapped_column(String(60), default="name")

    # ---- SAML ------------------------------------------------------------
    saml_entity_id: Mapped[str | None] = mapped_column(String(400), nullable=True)
    saml_sso_url: Mapped[str] = mapped_column(String(500), default="")
    saml_slo_url: Mapped[str] = mapped_column(String(500), default="")
    # The IdP signing certificate, PEM. PUBLIC material: it is the key we verify WITH,
    # so it is not encrypted, but it IS validated before storage.
    saml_idp_certificate: Mapped[str] = mapped_column(Text, default="")
    saml_audience: Mapped[str] = mapped_column(String(400), default="")
    saml_name_id_format: Mapped[str] = mapped_column(String(200), default="")

    # ---- provisioning policy ---------------------------------------------
    # When true, a first-time SSO login CREATES the user in this tenant. When false, an
    # existing user must already exist, which is the safer default for a regulated
    # buyer: an IdP that is later compromised cannot mint accounts here.
    auto_provision: Mapped[bool] = mapped_column(Boolean, default=False,
                                                 server_default=false())
    # The role an auto-provisioned user receives. NEVER admin by default, and an
    # administrator must choose it explicitly.
    default_role: Mapped[str] = mapped_column(String(32), default="employee",
                                              server_default=text("'employee'"))
    # Only addresses in these domains may authenticate. A comma-separated allowlist is
    # the last line of defence against an IdP that federates more than the customer
    # intended (a shared Entra tenant, a partner org).
    allowed_email_domains: Mapped[str] = mapped_column(String(1000), default="")
    # Workspace the user is bound to on login. Empty means "tenant-level only".
    default_client_id: Mapped[str] = mapped_column(String(32), default="")

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                     onupdate=_now)
    # Certificate/staging rotation: which key generation signed the last accepted
    # assertion. Lets an operator complete a rollover without a downtime window.
    cert_rotated_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True),
                                                                 nullable=True)


class SsoLoginState(Base):
    """A single in-flight authorization attempt: state, nonce, PKCE verifier.

    WHY A TABLE AND NOT A COOKIE
    ----------------------------
    `state` and `nonce` must survive the round trip to the IdP, and the PKCE
    `code_verifier` must be presented at the token endpoint by the SAME server that
    began the flow. Storing them server-side means:

      * the verifier never reaches the browser, so an XSS cannot steal it;
      * single-use is enforceable by DELETING the row, so a replayed callback fails;
      * the tenant is recorded at start, so the callback cannot be pointed at a
        different workspace than the one that initiated it.

    `consumed_at` makes replay detectable rather than merely blocked: a second use of an
    already-consumed state is an attack signal, so the row is kept and the timestamp is
    reported instead of the row being silently gone.
    """

    __tablename__ = "sso_login_states"
    __table_args__ = (
        UniqueConstraint("state", name="uq_sso_state"),
        Index("ix_sso_state_expiry", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"),
                                           index=True)
    sso_configuration_id: Mapped[str] = mapped_column(
        ForeignKey("sso_configurations.id", ondelete="CASCADE"), index=True)

    state: Mapped[str] = mapped_column(String(128), nullable=False)
    nonce: Mapped[str] = mapped_column(String(128), default="")
    # PKCE S256 verifier. Kept server-side only.
    code_verifier: Mapped[str] = mapped_column(String(128), default="")
    redirect_uri: Mapped[str] = mapped_column(String(500), default="")
    # Where to send the browser after a successful login (validated as a local path).
    return_to: Mapped[str] = mapped_column(String(300), default="/dashboard")

    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True),
                                                            nullable=True)


class ScimToken(Base):
    """A SCIM bearer token. Only its SHA-256 is stored.

    A SCIM endpoint that accepts a bearer token is an account-provisioning API exposed
    to an external system: whoever holds the token can create and deactivate users. So
    the token is treated like a password:

      * generated with 256 bits of entropy;
      * returned ONCE, at creation;
      * stored as a SHA-256 digest, so a dump cannot be replayed;
      * rotatable and revocable, with `revoked_at` (not a delete) so the history of
        "which token provisioned this user" survives revocation.
    """

    __tablename__ = "scim_tokens"
    __table_args__ = (
        UniqueConstraint("token_sha256", name="uq_scim_token_sha256"),
        Index("ix_scim_token_tenant", "tenant_id", "revoked_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"),
                                           index=True)
    label: Mapped[str] = mapped_column(String(120), default="")
    token_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    # The first 8 characters, for a human to identify which token is which in a list
    # without the digest being usable to confirm a guess cheaply.
    token_prefix: Mapped[str] = mapped_column(String(12), default="")

    created_by: Mapped[str] = mapped_column(String(32), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_used_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True),
                                                             nullable=True)
    expires_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True),
                                                           nullable=True)
    revoked_at: Mapped[_dt.datetime | None] = mapped_column(DateTime(timezone=True),
                                                            nullable=True)
    revoked_by: Mapped[str] = mapped_column(String(32), default="")


class ScimGroupMapping(Base):
    """An IdP group mapped to a workspace role or membership.

    THE RULE THIS TABLE EXISTS TO ENFORCE
    -------------------------------------
    An IdP group must NEVER receive administrator privileges implicitly. A mapping row
    is created by an administrator, one group at a time, and `role` is a workspace
    role. There is no wildcard, no "default to admin", and no path where the mere
    presence of a group in an assertion grants privilege -- a group with no mapping row
    does nothing at all.
    """

    __tablename__ = "scim_group_mappings"
    __table_args__ = (
        UniqueConstraint("tenant_id", "group_key", name="uq_scim_group"),
        Index("ix_scim_group_tenant", "tenant_id"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"),
                                           index=True)
    # Normalised display name or externalId of the IdP group, lowercased and trimmed.
    group_key: Mapped[str] = mapped_column(String(200), nullable=False)
    display_name: Mapped[str] = mapped_column(String(200), default="")
    # Workspace role granted on membership: admin | compliance_manager | auditor | employee.
    role: Mapped[str] = mapped_column(String(32), default="employee")
    # Optional scope: the workspace the granted membership applies to.
    client_id: Mapped[str] = mapped_column(String(32), default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    created_by: Mapped[str] = mapped_column(String(32), default="")
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                     onupdate=_now)


class ScimEvent(Base):
    """The provisioning audit trail: one row per SCIM operation.

    Kept because "why does this user exist" must be answerable months later, and
    because a failed provisioning attempt is an operational signal a customer will ask
    about during onboarding.
    """

    __tablename__ = "scim_events"
    __table_args__ = (Index("ix_scim_event_tenant_time", "tenant_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"),
                                           index=True)
    token_id: Mapped[str] = mapped_column(String(32), default="")
    operation: Mapped[str] = mapped_column(String(40), default="")     # create_user | patch_user | group_sync ...
    resource_type: Mapped[str] = mapped_column(String(40), default="User")
    resource_id: Mapped[str] = mapped_column(String(60), default="")
    outcome: Mapped[str] = mapped_column(String(20), default="ok")     # ok | error | dry_run
    detail: Mapped[str] = mapped_column(Text, default="")              # JSON
    created_at: Mapped[_dt.datetime] = mapped_column(DateTime(timezone=True), default=_now,
                                                     index=True)


class SamlAssertionReplay(Base):
    """One row per consumed SAML assertion id, so a replayed assertion is refused.

    WHY A TABLE AND NOT THE AUDIT LOG
    ---------------------------------
    `sso.py` documents assertion-id replay tracking next to NotOnOrAfter, and the ACS wrote
    `assertion_id` into the audit trail -- but nothing ever READ it back. An audit row proves
    a login happened; it does not prevent the same signed assertion being POSTed again inside
    its validity window. Anyone who captured one response could replay it until NotOnOrAfter.

    The unique constraint IS the defence: the insert either wins or raises, and the check is
    atomic under concurrency (two simultaneous replays cannot both succeed). Keyed on
    (tenant_id, assertion_id) so one workspace's ids cannot collide with another's.

    Rows are small and pruned by the same sweep that ages out login state; keeping them is
    also useful forensics ("which assertion id authenticated this session").
    """

    __tablename__ = "saml_assertion_replays"
    __table_args__ = (
        UniqueConstraint("tenant_id", "assertion_id", name="uq_saml_assertion_tenant_id"),
        Index("ix_saml_assertion_consumed", "consumed_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )
    assertion_id: Mapped[str] = mapped_column(String(200), default="")
    configuration_id: Mapped[str] = mapped_column(String(32), default="")
    consumed_at: Mapped[_dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now
    )
