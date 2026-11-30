"""invoice_requests: an auditable commercial invoice/activation request

Revision ID: c9d0e1f2a3b4
Revises: 8b1c2d3e4f5a
Create Date: 2026-11-24 16:20:00.000000

WHY A REQUEST TABLE AND NOT A SUBSCRIPTION COLUMN
------------------------------------------------
The billing page could claim a tenant is on a paid plan the instant somebody
clicked a button. In this product a plan is activated by a human: the customer
asks for an invoice, finance raises it, and only then is the tenant active. Those
are separate facts with separate owners, so the request is stored with a status
lifecycle instead of being flattened into one mutable column. It is also the
record a finance department asks for later -- who asked, for what, when.

SCHEMA NOTES CARRIED FORWARD
----------------------------
* ``tenant_id`` and ``requested_by_user_id`` are both stored. The tenant is the
  billing party; the requester is the audit actor. Deriving one from the other
  would lose the billing party if a user were ever moved between tenants.
* ``(tenant_id, created_at)`` is indexed because the listing endpoint is always
  "newest first, for my tenant" and a tenant may accumulate requests over years.
* The allowed values are pinned with CHECK constraints as well as validated by
  ``Literal`` types in the router. The router is the user-facing gate; the
  constraint is what stops a seed script or a console session from writing
  ``status='actve'``, a row that would silently never match "active".
  Plain VARCHAR + CHECK (rather than a native PG ENUM) because SQLite has no
  enum and extending a PG enum is DDL for what is really a data decision.

REVERSIBILITY
-------------
Additive only: one new table, its two indexes and the inline CHECK constraints.
Downgrade drops the table, so a rollback cannot affect tenants, users,
subscriptions or the audit chain.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c9d0e1f2a3b4"
down_revision: Union[str, None] = "8b1c2d3e4f5a"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "invoice_requests",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("requested_by_user_id", sa.String(length=32), nullable=False),
        sa.Column("contact_email", sa.String(length=320), nullable=False),
        sa.Column("company_name", sa.String(length=200), nullable=False),
        sa.Column("plan_tier", sa.String(length=20), nullable=False),
        sa.Column("deployment_model", sa.String(length=20), nullable=False),
        sa.Column("billing_cycle", sa.String(length=20), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=20), nullable=False,
                  server_default="pending_review"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["requested_by_user_id"], ["users.id"],
                                ondelete="CASCADE"),
        sa.CheckConstraint("plan_tier IN ('starter','growth','enterprise')",
                           name="ck_invoice_request_plan_tier"),
        sa.CheckConstraint("deployment_model IN ('hosted_saas','self_hosted')",
                           name="ck_invoice_request_deployment"),
        sa.CheckConstraint("billing_cycle IN ('monthly','annual')",
                           name="ck_invoice_request_cycle"),
        sa.CheckConstraint(
            "status IN ('pending_review','invoiced','active','declined')",
            name="ck_invoice_request_status"),
    )
    # Separate single-column index on tenant_id: every other tenant-scoped table
    # in this schema has one, and a "list all requests for this tenant regardless
    # of date" query (counts, exports) should not have to walk the composite.
    op.create_index("ix_invoice_requests_tenant_id", "invoice_requests", ["tenant_id"])
    op.create_index("ix_invoice_requests_tenant_created", "invoice_requests",
                    ["tenant_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_invoice_requests_tenant_created", table_name="invoice_requests")
    op.drop_index("ix_invoice_requests_tenant_id", table_name="invoice_requests")
    op.drop_table("invoice_requests")
