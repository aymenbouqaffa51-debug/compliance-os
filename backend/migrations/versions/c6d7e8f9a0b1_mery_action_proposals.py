"""Mery action proposals: a human-confirmed mutation, never an automatic one.

WHY A TABLE
If confirmation were a flag on the chat request, a client could set it and skip the human.
A persisted proposal makes the confirm step a separate, auditable act that:
  * cannot be replayed -- the row transitions once, from `pending`;
  * cannot be deferred forever -- `expires_at` bounds it;
  * carries the exact payload shown in the card, so what was approved is what executes;
  * links proposal -> created row via `result_id`, closing the audit trail.

DOWNGRADE drops the table. No assessment data is touched -- only unexecuted proposals,
which by definition have not changed anything.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c6d7e8f9a0b1"
down_revision = "b5c6d7e8f9a0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ai_action_proposals",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.String(32),
                  sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(32), nullable=False, server_default=""),
        sa.Column("conversation_id", sa.String(32), nullable=False, server_default=""),
        sa.Column("action_type", sa.String(40), nullable=False),
        sa.Column("payload", sa.Text(), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        # NOT NULL on purpose: a proposal with no expiry is one that can be confirmed
        # months later against a workspace that has moved on.
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_by", sa.String(320), nullable=False, server_default=""),
        sa.Column("result_id", sa.String(32), nullable=False, server_default=""),
        sa.Column("result_error", sa.Text(), nullable=True),
    )
    op.create_index("ix_ai_prop_tenant", "ai_action_proposals", ["tenant_id"])
    op.create_index("ix_ai_prop_user", "ai_action_proposals", ["user_id"])
    op.create_index("ix_ai_prop_client", "ai_action_proposals", ["client_id"])
    op.create_index("ix_ai_prop_status", "ai_action_proposals", ["status"])


def downgrade() -> None:
    op.drop_index("ix_ai_prop_status", table_name="ai_action_proposals")
    op.drop_index("ix_ai_prop_client", table_name="ai_action_proposals")
    op.drop_index("ix_ai_prop_user", table_name="ai_action_proposals")
    op.drop_index("ix_ai_prop_tenant", table_name="ai_action_proposals")
    op.drop_table("ai_action_proposals")
