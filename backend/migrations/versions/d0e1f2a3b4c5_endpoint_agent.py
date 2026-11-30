"""Endpoint posture agent: device inventory + scoped enrollment tokens.

ADDITIVE ONLY. Two new tables, both tenant-scoped, both protected by the same RLS policy the
`b7c8d9e0f1a2` migration installed on the other 69:

    tenant_id = current_setting('app.current_tenant_id', true)

The enrollment token table carries `tenant_id` too, because the agent authenticates WITHOUT a
user session: `deps.get_principal` never runs, so nothing would otherwise bind a tenant to the
connection and the policy would reject every row. `endpoints.checkin` therefore calls
`set_tenant_context` explicitly, which is what makes the policy work on a machine-to-machine
request rather than only on a logged-in one.
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "d0e1f2a3b4c5"
down_revision: Union[str, None] = "b7c8d9e0f1a2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: Tables this migration creates. Kept as a literal list so
#: `test_rls_coverage` can read it the same way it reads the original migration.
ENDPOINT_TABLES = ["endpoint_devices", "endpoint_enrollment_tokens"]

POLICY_NAME = "tenant_isolation"


def _is_postgresql() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def upgrade() -> None:
    op.create_table(
        "endpoint_devices",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("client_id", sa.String(length=32), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("os_family", sa.String(length=20), nullable=False, server_default=""),
        sa.Column("os_version", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("disk_encrypted", sa.Boolean(), nullable=True),
        sa.Column("firewall_enabled", sa.Boolean(), nullable=True),
        sa.Column("edr_running", sa.Boolean(), nullable=True),
        sa.Column("screen_lock_seconds", sa.Integer(), nullable=True),
        sa.Column("serial_hash", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("agent_version", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("last_checkin_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("raw_posture_sha256", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("client_id", "serial_hash",
                            name="uq_endpoint_device_client_serial"),
    )
    op.create_index("ix_endpoint_devices_tenant_id", "endpoint_devices", ["tenant_id"])
    op.create_index("ix_endpoint_devices_client_id", "endpoint_devices", ["client_id"])

    op.create_table(
        "endpoint_enrollment_tokens",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("client_id", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("label", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("checkin_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_endpoint_enrollment_tokens_tenant_id",
                    "endpoint_enrollment_tokens", ["tenant_id"])
    op.create_index("ix_endpoint_enrollment_tokens_client_id",
                    "endpoint_enrollment_tokens", ["client_id"])
    op.create_index("ix_endpoint_enrollment_tokens_token_hash",
                    "endpoint_enrollment_tokens", ["token_hash"])

    if not _is_postgresql():
        # SQLite has no RLS; the application predicates remain the only gate, which is the
        # same contract the earlier migration documented.
        return

    for table in ENDPOINT_TABLES:
        op.execute(sa.text("ALTER TABLE %s ENABLE ROW LEVEL SECURITY" % table))
        op.execute(sa.text("ALTER TABLE %s FORCE ROW LEVEL SECURITY" % table))
        op.execute(sa.text(
            "CREATE POLICY %s ON %s USING "
            "(tenant_id = current_setting('app.current_tenant_id', true))"
            % (POLICY_NAME, table)
        ))


def downgrade() -> None:
    if _is_postgresql():
        for table in ENDPOINT_TABLES:
            op.execute(sa.text("DROP POLICY IF EXISTS %s ON %s" % (POLICY_NAME, table)))
            op.execute(sa.text("ALTER TABLE %s DISABLE ROW LEVEL SECURITY" % table))

    op.drop_index("ix_endpoint_enrollment_tokens_token_hash",
                  table_name="endpoint_enrollment_tokens")
    op.drop_index("ix_endpoint_enrollment_tokens_client_id",
                  table_name="endpoint_enrollment_tokens")
    op.drop_index("ix_endpoint_enrollment_tokens_tenant_id",
                  table_name="endpoint_enrollment_tokens")
    op.drop_table("endpoint_enrollment_tokens")

    op.drop_index("ix_endpoint_devices_client_id", table_name="endpoint_devices")
    op.drop_index("ix_endpoint_devices_tenant_id", table_name="endpoint_devices")
    op.drop_table("endpoint_devices")
