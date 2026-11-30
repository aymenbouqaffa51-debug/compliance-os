"""access-control surface: api keys, sessions, trust requests, PBC, tenant MFA policy

Revision ID: f1a2b3c4d5e6
Revises: c9d0e1f2a3b4
Create Date: 2026-11-24 19:00:00.000000

WHY ONE MIGRATION FOR FIVE TABLES
---------------------------------
These five arrive together because they share one invariant: every one of them is
a *credential, a session, or a request that crosses a trust boundary*. Splitting
them would create four intermediate schema versions where, say, an API key exists
but the tenant MFA policy flag does not -- and a reviewer reading the chain could
not tell whether that was a deliberate compatibility window or an oversight.

WHY CHECK CONSTRAINTS ON TOP OF Literal TYPES
---------------------------------------------
The routers validate enum-ish fields with ``Literal``, which protects the HTTP
surface but not a seed script, a data migration or a console session. A
``status`` of ``'revoekd'`` would be a row that never matches the revocation
filter and therefore never expires -- a security bug introduced by a typo. The
constraint costs one line and removes the class. Plain VARCHAR + CHECK, not a
native PG ENUM, because SQLite has no enum and extending a PG enum is DDL for
what is really a data decision.

WHY enforce_mfa DEFAULTS TO FALSE
---------------------------------
Defaulting to true would lock every existing member out of every existing tenant
the moment the migration ran. Enforcement is a policy a human opts into.

REVERSIBILITY
-------------
Additive only. ``downgrade`` drops the five tables and the one added column, so a
rollback cannot strand an API key hash that still authenticates.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "f1a2b3c4d5e6"
down_revision: Union[str, None] = "c9d0e1f2a3b4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # ---------------------------------------------------------------- tenants
    op.add_column(
        "tenants",
        sa.Column("enforce_mfa", sa.Boolean(), nullable=False, server_default=sa.false()),
    )

    # --------------------------------------------------------------- api_keys
    op.create_table(
        "api_keys",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        # Only the SHA-256 of the secret is stored. The raw key is shown once at
        # creation and never persisted, so a database dump cannot be replayed.
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        # Prefix kept in clear so an operator can tell eight keys apart without
        # revealing any secret material.
        sa.Column("key_prefix", sa.String(length=24), nullable=False),
        sa.Column("scopes", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_api_keys_tenant_id", "api_keys", ["tenant_id"])
    # UNIQUE on the hash: authentication looks up by hash, so a duplicate would
    # make "which key is this?" ambiguous.
    op.create_index("ix_api_keys_key_hash", "api_keys", ["key_hash"], unique=True)

    # ----------------------------------------------------------- user_sessions
    op.create_table(
        "user_sessions",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("user_id", sa.String(length=32), nullable=False),
        # The token's unique claim. Storing the session id (not the token) lets
        # revocation be checked on every request without retaining bearer tokens.
        sa.Column("session_token", sa.String(length=64), nullable=False),
        sa.Column("user_agent", sa.String(length=400), nullable=False, server_default=""),
        sa.Column("ip_address", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_user_sessions_tenant_id", "user_sessions", ["tenant_id"])
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])
    op.create_index("ix_user_sessions_session_token", "user_sessions", ["session_token"],
                    unique=True)

    # ------------------------------------------------ trust_access_requests
    # A public visitor asking for the audit package or an NDA. ``slug`` is
    # denormalised so the request survives a trust-page rename.
    op.create_table(
        "trust_access_requests",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("requester_name", sa.String(length=200), nullable=False),
        sa.Column("requester_email", sa.String(length=320), nullable=False),
        sa.Column("requester_company", sa.String(length=200), nullable=False,
                  server_default=""),
        sa.Column("request_kind", sa.String(length=20), nullable=False),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="pending"),
        sa.Column("handled_by_user_id", sa.String(length=32), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.CheckConstraint("request_kind IN ('audit_package','nda','questionnaire')",
                           name="ck_trust_req_kind"),
        sa.CheckConstraint("status IN ('pending','approved','declined','fulfilled')",
                           name="ck_trust_req_status"),
    )
    op.create_index("ix_trust_access_requests_tenant_id", "trust_access_requests", ["tenant_id"])
    op.create_index("ix_trust_access_requests_tenant_status", "trust_access_requests",
                    ["tenant_id", "status"])

    # ------------------------------------------------------------ pbc_requests
    op.create_table(
        "pbc_requests",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("client_id", sa.String(length=32), nullable=False),
        sa.Column("framework_id", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("control_id", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("title", sa.String(length=400), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("assignee_user_id", sa.String(length=32), nullable=True),
        sa.Column("created_by_user_id", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="open"),
        sa.Column("review_notes", sa.Text(), nullable=True),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.CheckConstraint(
            "status IN ('open','evidence_submitted','in_review','accepted','needs_revision')",
            name="ck_pbc_status"),
    )
    op.create_index("ix_pbc_requests_tenant_id", "pbc_requests", ["tenant_id"])
    op.create_index("ix_pbc_requests_client_id", "pbc_requests", ["client_id"])
    op.create_index("ix_pbc_requests_tenant_status", "pbc_requests", ["tenant_id", "status"])


def downgrade() -> None:
    op.drop_index("ix_pbc_requests_tenant_status", table_name="pbc_requests")
    op.drop_index("ix_pbc_requests_client_id", table_name="pbc_requests")
    op.drop_index("ix_pbc_requests_tenant_id", table_name="pbc_requests")
    op.drop_table("pbc_requests")

    op.drop_index("ix_trust_access_requests_tenant_status", table_name="trust_access_requests")
    op.drop_index("ix_trust_access_requests_tenant_id", table_name="trust_access_requests")
    op.drop_table("trust_access_requests")

    op.drop_index("ix_user_sessions_session_token", table_name="user_sessions")
    op.drop_index("ix_user_sessions_user_id", table_name="user_sessions")
    op.drop_index("ix_user_sessions_tenant_id", table_name="user_sessions")
    op.drop_table("user_sessions")

    op.drop_index("ix_api_keys_key_hash", table_name="api_keys")
    op.drop_index("ix_api_keys_tenant_id", table_name="api_keys")
    op.drop_table("api_keys")

    op.drop_column("tenants", "enforce_mfa")
