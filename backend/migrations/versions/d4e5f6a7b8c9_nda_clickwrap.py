"""NDA clickwrap: acceptance records and gated-reading columns

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-11-23 21:00:00.000000

WHY
---
A Trust Center that publishes pen-test summaries behind a checkbox is pretending to
control disclosure. This adds the two things that make the gate real:

1. `nda_acceptances` — the RECORD of who agreed to what, when, from where, and to which
   exact text. `agreement_sha256` rather than a version label, because a version string
   stops being proof the moment the text is edited.
2. `require_nda` / `nda_title` / `nda_text` on `trust_center_configs` — so gating is a
   decision the vendor makes, not a default they inherit.

Neither column decides legal enforceability. They make the record reliable; counsel
decides whether the record is sufficient.

MIGRATION SAFETY
----------------
`require_nda` is added with `server_default=false`. That is the conservative direction:
existing pages stay ungated when the migration runs, so no live Trust Center suddenly
starts refusing readers at deploy time. A vendor must then choose to gate.

REVERSIBILITY
-------------
Additive: one new table, three new columns with server defaults. Downgrade drops all
four. No existing column is altered, so a rollback cannot affect published pages or
their content.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "d4e5f6a7b8c9"
down_revision: Union[str, None] = "c3d4e5f6a7b8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "nda_acceptances",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(length=32),
                  sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("organisation", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("agreement_sha256", sa.String(length=64), nullable=False),
        sa.Column("agreement_title", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("ip_address", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("user_agent", sa.String(length=400), nullable=False, server_default=""),
        sa.Column("checkbox_label", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("access_token_hash", sa.String(length=64), nullable=False, server_default=""),
        # No server default: an acceptance without an expiry must not be storable.
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_nda_acceptances_tenant_id", "nda_acceptances", ["tenant_id"])
    op.create_index("ix_nda_acceptances_client_id", "nda_acceptances", ["client_id"])
    op.create_index("ix_nda_acceptances_access_token_hash", "nda_acceptances",
                    ["access_token_hash"])

    # Existing pages stay ungated. Gating is an explicit act.
    op.add_column("trust_center_configs",
                  sa.Column("require_nda", sa.Boolean(), nullable=False,
                            server_default=sa.false()))
    op.add_column("trust_center_configs",
                  sa.Column("nda_title", sa.String(length=200), nullable=False,
                            server_default=""))
    op.add_column("trust_center_configs",
                  sa.Column("nda_text", sa.Text(), nullable=False, server_default=""))


def downgrade() -> None:
    op.drop_column("trust_center_configs", "nda_text")
    op.drop_column("trust_center_configs", "nda_title")
    op.drop_column("trust_center_configs", "require_nda")

    op.drop_index("ix_nda_acceptances_access_token_hash", table_name="nda_acceptances")
    op.drop_index("ix_nda_acceptances_client_id", table_name="nda_acceptances")
    op.drop_index("ix_nda_acceptances_tenant_id", table_name="nda_acceptances")
    op.drop_table("nda_acceptances")
