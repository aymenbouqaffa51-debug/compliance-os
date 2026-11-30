"""Tenant subscriptions, written only by a signature-verified Stripe webhook.

Revision ID: c9d1e2f3a4b5
Revises: b8c9d0e1f2a3
Create Date: 2026-11-25

WHY A NEW TABLE RATHER THAN A COLUMN ON `tenants`
------------------------------------------------
A `tenants.plan` column would carry one fact. A subscription carries a status, a
provider customer, a period end and the id of the last event applied -- and it must
be possible to answer "when did this tenant stop paying" without reading an audit
log. It is also written from a single webhook path under a `tenant_id` that is
UNIQUE, so a duplicate delivery cannot create a second row.

DOWNGRADE DROPS THE TABLE AND NOTHING ELSE. There is no data migration back into
`tenants`, because there is nowhere honest to put it: the pre-7.2.0 code derived a
plan from `DEFAULT_PLAN_ID` and would ignore the column anyway.
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c9d1e2f3a4b5"
down_revision: Union[str, None] = "b8c9d0e1f2a3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "tenant_subscriptions",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("provider", sa.String(length=20), nullable=False, server_default="stripe"),
        sa.Column("customer_id", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("subscription_id", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("price_id", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("plan_id", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("interval", sa.String(length=20), nullable=False, server_default="month"),
        sa.Column("unit_amount", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("currency", sa.String(length=8), nullable=False, server_default=""),
        sa.Column("status", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("current_period_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancel_at_period_end", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_event_id", sa.String(length=120), nullable=False, server_default=""),
        sa.Column("last_event_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=False, server_default=""),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    # UNIQUE on tenant_id: one subscription per workspace, enforced by the database
    # rather than by a `first()` in a query that a second writer can race.
    op.create_index(
        "ix_tenant_subscriptions_tenant_id", "tenant_subscriptions", ["tenant_id"], unique=True
    )
    op.create_index(
        "ix_tenant_subscriptions_customer_id", "tenant_subscriptions", ["customer_id"]
    )
    op.create_index(
        "ix_tenant_subscriptions_subscription_id", "tenant_subscriptions", ["subscription_id"]
    )
    op.create_index("ix_tenant_subscriptions_status", "tenant_subscriptions", ["status"])


def downgrade() -> None:
    op.drop_index("ix_tenant_subscriptions_status", table_name="tenant_subscriptions")
    op.drop_index("ix_tenant_subscriptions_subscription_id", table_name="tenant_subscriptions")
    op.drop_index("ix_tenant_subscriptions_customer_id", table_name="tenant_subscriptions")
    op.drop_index("ix_tenant_subscriptions_tenant_id", table_name="tenant_subscriptions")
    op.drop_table("tenant_subscriptions")
