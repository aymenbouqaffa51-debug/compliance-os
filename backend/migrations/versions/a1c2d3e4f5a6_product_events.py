"""Product funnel events.

Additive: one new table, no changes to existing ones. Retention on this table is deliberately
NOT hard-coded -- a customer's own data-retention policy decides, and this table is not
tamper-evident audit data.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "a1c2d3e4f5a6"
down_revision = "f9a0b1c2d3e4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "product_events",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(32), nullable=False, server_default=""),
        sa.Column("user_id", sa.String(32), nullable=False, server_default=""),
        sa.Column("event", sa.String(60), nullable=False),
        sa.Column("properties_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_product_events_tenant_id", "product_events", ["tenant_id"])
    op.create_index("ix_product_events_client_id", "product_events", ["client_id"])
    op.create_index("ix_product_events_user_id", "product_events", ["user_id"])
    op.create_index("ix_product_events_event", "product_events", ["event"])
    op.create_index("ix_product_events_occurred_at", "product_events", ["occurred_at"])


def downgrade() -> None:
    op.drop_index("ix_product_events_occurred_at", table_name="product_events")
    op.drop_index("ix_product_events_event", table_name="product_events")
    op.drop_index("ix_product_events_user_id", table_name="product_events")
    op.drop_index("ix_product_events_client_id", table_name="product_events")
    op.drop_index("ix_product_events_tenant_id", table_name="product_events")
    op.drop_table("product_events")
