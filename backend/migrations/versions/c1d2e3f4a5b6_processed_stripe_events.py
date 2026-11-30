"""Persist Stripe webhook event ids for durable idempotency.

Revision ID: c1d2e3f4a5b6
Revises: c0d1e2f3a4b5
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c1d2e3f4a5b6"
down_revision = "c0d1e2f3a4b5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "processed_stripe_events",
        sa.Column("event_id", sa.String(length=255), primary_key=True),
        sa.Column("event_type", sa.String(length=100), nullable=False, server_default=""),
        sa.Column("tenant_id", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("stripe_created_at", sa.Integer(), nullable=True),
        sa.Column("outcome", sa.String(length=24), nullable=False, server_default="processing"),
        sa.Column("detail", sa.String(length=500), nullable=False, server_default=""),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
    )
    op.create_index(
        "ix_processed_stripe_events_tenant", "processed_stripe_events", ["tenant_id"]
    )
    op.create_index(
        "ix_processed_stripe_events_processed", "processed_stripe_events", ["processed_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_processed_stripe_events_processed", table_name="processed_stripe_events")
    op.drop_index("ix_processed_stripe_events_tenant", table_name="processed_stripe_events")
    op.drop_table("processed_stripe_events")
