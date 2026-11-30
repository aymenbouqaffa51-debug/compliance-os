"""enterprise identity: SSO configurations, login states, SCIM tokens and groups

Revision ID: b8c9d0e1f2a3
Revises: a7b8c9d0e1f2
Create Date: 2026-11-25 13:00:00.000000

WHAT THIS ADDS, AND THE ONE CONSTRAINT THAT MATTERS MOST
-------------------------------------------------------
Five tables for enterprise identity. Every one is tenant-scoped, and two carry a GLOBAL
unique constraint:

    uq_sso_issuer      (issuer)
    uq_sso_entity_id   (saml_entity_id)

Those two are a SECURITY control, not tidiness. If two tenants could register the same
OIDC issuer, an ID token would validate against whichever configuration row happened to
be read first -- cross-tenant authentication, the worst possible failure in this module.
A global unique index makes that state unrepresentable in the database rather than a bug
to catch in review.

WHY `sso_login_states` IS A TABLE
---------------------------------
It holds the PKCE `code_verifier`, the `nonce` and the tenant of an in-flight
authorisation. Server-side storage means the verifier never reaches the browser (so XSS
cannot steal it), single-use is enforceable by setting `consumed_at`, and the tenant is
fixed at `/start` rather than taken from the callback. `consumed_at` keeps the row after
use so a REPLAY is detectable and reported, instead of looking like an unknown state.

WHY `scim_tokens.token_sha256` IS UNIQUE AND NOT THE TOKEN
----------------------------------------------------------
A SCIM bearer token provisions accounts. Storing the digest means a database dump cannot
be replayed against the provisioning endpoint, and the unique index lets authentication be
a single indexed lookup rather than a scan over candidate rows.

REVERSIBILITY
-------------
Additive only. `downgrade` drops the five tables in dependency order, so a rollback cannot
strand a login-state row pointing at a dropped configuration.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "b8c9d0e1f2a3"
down_revision: Union[str, None] = "a7b8c9d0e1f2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "sso_configurations",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("protocol", sa.String(length=10), nullable=False),
        sa.Column("preset", sa.String(length=40), nullable=False,
                  server_default=sa.text("'generic_oidc'")),
        sa.Column("display_name", sa.String(length=120), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        # OIDC
        sa.Column("issuer", sa.String(length=400), nullable=True),
        sa.Column("discovery_url", sa.String(length=400), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("authorization_endpoint", sa.String(length=500), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("token_endpoint", sa.String(length=500), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("jwks_uri", sa.String(length=500), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("userinfo_endpoint", sa.String(length=500), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("client_id", sa.String(length=300), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("oidc_client_secret", sa.Text(), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("scopes", sa.String(length=300), nullable=False,
                  server_default=sa.text("'openid email profile'")),
        sa.Column("email_claim", sa.String(length=60), nullable=False,
                  server_default=sa.text("'email'")),
        sa.Column("name_claim", sa.String(length=60), nullable=False,
                  server_default=sa.text("'name'")),
        # SAML
        sa.Column("saml_entity_id", sa.String(length=400), nullable=True),
        sa.Column("saml_sso_url", sa.String(length=500), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("saml_slo_url", sa.String(length=500), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("saml_idp_certificate", sa.Text(), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("saml_audience", sa.String(length=400), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("saml_name_id_format", sa.String(length=200), nullable=False,
                  server_default=sa.text("''")),
        # provisioning policy
        sa.Column("auto_provision", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("default_role", sa.String(length=32), nullable=False,
                  server_default=sa.text("'employee'")),
        sa.Column("allowed_email_domains", sa.String(length=1000), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("default_client_id", sa.String(length=32), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cert_rotated_at", sa.DateTime(timezone=True), nullable=True),
        # THE SECURITY CONSTRAINTS
        sa.UniqueConstraint("tenant_id", "protocol", name="uq_sso_tenant_protocol"),
        sa.UniqueConstraint("issuer", name="uq_sso_issuer"),
        sa.UniqueConstraint("saml_entity_id", name="uq_sso_entity_id"),
        sa.CheckConstraint("protocol IN ('oidc','saml')", name="ck_sso_protocol"),
    )
    op.create_index("ix_sso_configurations_tenant_id", "sso_configurations", ["tenant_id"])
    op.create_index("ix_sso_tenant_enabled", "sso_configurations",
                    ["tenant_id", "is_enabled"])

    op.create_table(
        "sso_login_states",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("sso_configuration_id", sa.String(length=32),
                  sa.ForeignKey("sso_configurations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("state", sa.String(length=128), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("code_verifier", sa.String(length=128), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("redirect_uri", sa.String(length=500), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("return_to", sa.String(length=300), nullable=False,
                  server_default=sa.text("'/dashboard'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("state", name="uq_sso_state"),
    )
    op.create_index("ix_sso_login_states_tenant_id", "sso_login_states", ["tenant_id"])
    op.create_index("ix_sso_login_states_sso_configuration_id", "sso_login_states",
                    ["sso_configuration_id"])
    op.create_index("ix_sso_state_expiry", "sso_login_states", ["expires_at"])

    op.create_table(
        "scim_tokens",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("label", sa.String(length=120), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("token_sha256", sa.String(length=64), nullable=False),
        sa.Column("token_prefix", sa.String(length=12), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("created_by", sa.String(length=32), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.String(length=32), nullable=False,
                  server_default=sa.text("''")),
        sa.UniqueConstraint("token_sha256", name="uq_scim_token_sha256"),
    )
    op.create_index("ix_scim_tokens_tenant_id", "scim_tokens", ["tenant_id"])
    op.create_index("ix_scim_token_tenant", "scim_tokens", ["tenant_id", "revoked_at"])

    op.create_table(
        "scim_group_mappings",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("group_key", sa.String(length=200), nullable=False),
        sa.Column("display_name", sa.String(length=200), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("role", sa.String(length=32), nullable=False,
                  server_default=sa.text("'employee'")),
        sa.Column("client_id", sa.String(length=32), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by", sa.String(length=32), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "group_key", name="uq_scim_group"),
        # A mapping can never grant a role outside the workspace vocabulary, and never a
        # tenant-level role. 'employee' is the floor; there is no NULL/empty role.
        sa.CheckConstraint(
            "role IN ('admin','compliance_manager','auditor','employee')",
            name="ck_scim_group_role",
        ),
    )
    op.create_index("ix_scim_group_mappings_tenant_id", "scim_group_mappings", ["tenant_id"])
    op.create_index("ix_scim_group_tenant", "scim_group_mappings", ["tenant_id"])

    op.create_table(
        "scim_events",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("token_id", sa.String(length=32), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("operation", sa.String(length=40), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("resource_type", sa.String(length=40), nullable=False,
                  server_default=sa.text("'User'")),
        sa.Column("resource_id", sa.String(length=60), nullable=False,
                  server_default=sa.text("''")),
        sa.Column("outcome", sa.String(length=20), nullable=False,
                  server_default=sa.text("'ok'")),
        sa.Column("detail", sa.Text(), nullable=False, server_default=sa.text("''")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_scim_events_tenant_id", "scim_events", ["tenant_id"])
    op.create_index("ix_scim_events_created_at", "scim_events", ["created_at"])
    op.create_index("ix_scim_event_tenant_time", "scim_events", ["tenant_id", "created_at"])


def downgrade() -> None:
    # Reverse dependency order: events and states reference configurations.
    op.drop_table("scim_events")
    op.drop_table("scim_group_mappings")
    op.drop_table("scim_tokens")
    op.drop_table("sso_login_states")
    op.drop_table("sso_configurations")
