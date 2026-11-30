from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "8b1c2d3e4f5a"
down_revision: Union[str, None] = "7a0b1c2d3e4f"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("evidence", sa.Column("review_cadence_days", sa.Integer(), nullable=False, server_default="90"))
    op.add_column("evidence", sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("evidence", sa.Column("next_review_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("evidence", sa.Column("last_reviewed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("evidence", sa.Column("review_state", sa.String(length=20), nullable=False, server_default="current"))
    op.add_column("evidence", sa.Column("review_flagged_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_evidence_review_due", "evidence", ["tenant_id", "client_id", "review_state", "next_review_at"])

    op.create_table(
        "enterprise_approval_events",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("client_id", sa.String(length=32), nullable=False),
        sa.Column("object_type", sa.String(length=40), nullable=False),
        sa.Column("object_id", sa.String(length=80), nullable=False),
        sa.Column("state", sa.String(length=24), nullable=False),
        sa.Column("reviewer_id", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("reviewer_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("comment", sa.Text(), nullable=False, server_default=""),
        sa.Column("previous_hash", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("event_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_enterprise_approval_events_tenant_id", "enterprise_approval_events", ["tenant_id"])
    op.create_index("ix_enterprise_approval_events_client_id", "enterprise_approval_events", ["client_id"])
    op.create_index("ix_approval_tenant_client_object", "enterprise_approval_events", ["tenant_id", "client_id", "object_type", "object_id"])
    op.create_index("ix_approval_client_created", "enterprise_approval_events", ["client_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_approval_client_created", table_name="enterprise_approval_events")
    op.drop_index("ix_approval_tenant_client_object", table_name="enterprise_approval_events")
    op.drop_index("ix_enterprise_approval_events_client_id", table_name="enterprise_approval_events")
    op.drop_index("ix_enterprise_approval_events_tenant_id", table_name="enterprise_approval_events")
    op.drop_table("enterprise_approval_events")
    op.drop_index("ix_evidence_review_due", table_name="evidence")
    op.drop_column("evidence", "review_flagged_at")
    op.drop_column("evidence", "review_state")
    op.drop_column("evidence", "last_reviewed_at")
    op.drop_column("evidence", "next_review_at")
    op.drop_column("evidence", "expires_at")
    op.drop_column("evidence", "review_cadence_days")
