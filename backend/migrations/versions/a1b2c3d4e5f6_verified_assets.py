"""verified_assets: prove host ownership before scanning

Revision ID: a1b2c3d4e5f6
Revises: 9a1f4c7e2b30
Create Date: 2026-11-23 19:00:00.000000

WHY
---
SSRF protection answers "is this address dangerous to fetch?". It does not answer
"does this tenant own this host?". Before this table, `POST /clients/{id}/scan`
accepted any target string, so a tenant could scan any public hostname including a
competitor's website.

The product tells customers their testing is authorised. Authorisation has to be a
verified fact, not a policy sentence -- otherwise the claim is marketing.

DESIGN NOTES CARRIED INTO SCHEMA
--------------------------------
* Unique per (tenant, client, hostname): the same host may legitimately be verified
  for two different clients of one consultancy, but not twice for the same one.
* `verified_until` is nullable and NULL means "never verified" -- the scan gate
  treats NULL as unauthorised (`asset_ownership.is_current(None)` is False). That
  is deliberate: a column default of "now + 90d" would silently authorise a row the
  moment it was created.
* `token` is stored in clear. It is published in public DNS by design, so it is not
  a secret; storing it lets an operator see what was asked for and lets a retry
  reuse the same proof.

REVERSIBILITY
-------------
Additive: one new table. Downgrade drops it. No existing table or column is altered,
so a rollback cannot affect audit history, assessments or findings.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, None] = "9a1f4c7e2b30"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "verified_assets",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(length=32),
                  sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False),
        sa.Column("hostname", sa.String(length=253), nullable=False),
        sa.Column("method", sa.String(length=20), nullable=False, server_default="dns_txt"),
        sa.Column("token", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "client_id", "hostname", name="uq_asset_host"),
    )
    op.create_index("ix_verified_assets_tenant_id", "verified_assets", ["tenant_id"])
    op.create_index("ix_verified_assets_client_id", "verified_assets", ["client_id"])


def downgrade() -> None:
    op.drop_index("ix_verified_assets_client_id", table_name="verified_assets")
    op.drop_index("ix_verified_assets_tenant_id", table_name="verified_assets")
    op.drop_table("verified_assets")
