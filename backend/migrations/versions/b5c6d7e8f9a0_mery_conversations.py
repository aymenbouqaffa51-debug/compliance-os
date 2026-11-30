"""Mery: persistent AI conversations and messages.

WHY PERSIST AT ALL
Mery previously answered a question and forgot it. A compliance officer investigating a
gap has a multi-turn conversation -- "which controls are failing?", "why is A.5.15 one of
them?", "what evidence would close it?" -- and losing the thread means re-reading three
answers to find the one that mentioned the control. Persistence is what makes it a
copilot rather than a search box.

WHY MESSAGES CARRY THEIR OWN CITATIONS AND INTENT
An answer a customer acted on must remain EXACTLY what it was. If citations were recomputed
on read, an old answer could cite a control that has since been deleted, or change meaning
when the framework catalogue is updated -- and the customer's record of what they were told
would silently shift.

SCOPING
Both tables carry `tenant_id` for a tenant-wide purge and indexed filtering. The
conversation additionally carries `user_id` because two colleagues must not read each
other's private questions.

DOWNGRADE
Drops both tables. Conversation history is lost; assessment data is untouched.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "b5c6d7e8f9a0"
down_revision = "a4b5c6d7e8f9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ai_conversations",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32), sa.ForeignKey("tenants.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("user_id", sa.String(32), sa.ForeignKey("users.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("client_id", sa.String(32), nullable=False, server_default=""),
        sa.Column("title", sa.String(200), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_ai_conv_tenant", "ai_conversations", ["tenant_id"])
    op.create_index("ix_ai_conv_user", "ai_conversations", ["user_id"])
    op.create_index("ix_ai_conv_client", "ai_conversations", ["client_id"])

    op.create_table(
        "ai_messages",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32), sa.ForeignKey("tenants.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("conversation_id", sa.String(32),
                  sa.ForeignKey("ai_conversations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("role", sa.String(16), nullable=False, server_default="user"),
        sa.Column("content", sa.Text(), nullable=True),
        sa.Column("intent", sa.String(40), nullable=False, server_default=""),
        sa.Column("citations", sa.Text(), nullable=True),
        sa.Column("grounded", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("engine", sa.String(40), nullable=False, server_default="deterministic"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_ai_msg_tenant", "ai_messages", ["tenant_id"])
    op.create_index("ix_ai_msg_conv", "ai_messages", ["conversation_id"])


def downgrade() -> None:
    op.drop_index("ix_ai_msg_conv", table_name="ai_messages")
    op.drop_index("ix_ai_msg_tenant", table_name="ai_messages")
    op.drop_table("ai_messages")
    op.drop_index("ix_ai_conv_client", table_name="ai_conversations")
    op.drop_index("ix_ai_conv_user", table_name="ai_conversations")
    op.drop_index("ix_ai_conv_tenant", table_name="ai_conversations")
    op.drop_table("ai_conversations")
