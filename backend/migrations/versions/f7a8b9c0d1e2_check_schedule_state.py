"""2d: per-check scheduling state.

A row per (tenant, client, check) holding `last_checked_at`, the last outcome, and the cadence
that applied when it ran. The unique constraint is what makes `last_checked_at` describe a
SINGLE check; without it every sweep would insert a new row and "last checked" would always
look fresh.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "f7a8b9c0d1e2"
down_revision = "e6f7a8b9c0d1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "check_schedule_state",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column(
            "tenant_id", sa.String(32),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column(
            "client_id", sa.String(32),
            sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("check_id", sa.String(120), nullable=False),
        sa.Column("last_outcome", sa.String(20), nullable=False, server_default=""),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cadence_days", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint(
            "tenant_id", "client_id", "check_id", name="uq_check_state_scope"
        ),
    )
    op.create_index("ix_css_tenant", "check_schedule_state", ["tenant_id"])
    op.create_index("ix_css_client", "check_schedule_state", ["client_id"])
    op.create_index("ix_css_check", "check_schedule_state", ["check_id"])
    op.create_index("ix_css_outcome", "check_schedule_state", ["last_outcome"])
    op.create_index("ix_css_last", "check_schedule_state", ["last_checked_at"])


def downgrade() -> None:
    op.drop_index("ix_css_last", table_name="check_schedule_state")
    op.drop_index("ix_css_outcome", table_name="check_schedule_state")
    op.drop_index("ix_css_check", table_name="check_schedule_state")
    op.drop_index("ix_css_client", table_name="check_schedule_state")
    op.drop_index("ix_css_tenant", table_name="check_schedule_state")
    op.drop_table("check_schedule_state")
