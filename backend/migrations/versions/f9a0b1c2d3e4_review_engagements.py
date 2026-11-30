"""Security review engagements and retest evidence.

WHY THIS MIGRATION EXISTS
A penetration-test finding is only defensible if it traces to an authorized mandate, and a
"verified fixed" claim is only true if someone re-tested and recorded what they saw. The
previous schema had neither: `offensive_findings` held a status string an operator could set
to `verified_fixed` with nothing behind it.

ADDITIVE ONLY. Two new tables and two nullable-string columns on an existing one, every
column with a server default, so existing rows keep working and read as "not yet attributed"
-- which is exactly what they are.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "f9a0b1c2d3e4"
down_revision = "e8f9a0b1c2d3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_review_engagements",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(32),
                  sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(200), nullable=False, server_default=""),
        sa.Column("methodology", sa.String(40), nullable=False, server_default="web"),
        sa.Column("status", sa.String(30), nullable=False, server_default="planned"),
        sa.Column("scope_assets", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("scope_exclusions", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("authorized_by", sa.String(200), nullable=False, server_default=""),
        sa.Column("rules_of_engagement_ref", sa.String(300), nullable=False, server_default=""),
        sa.Column("starts_on", sa.String(10), nullable=False, server_default=""),
        sa.Column("ends_on", sa.String(10), nullable=False, server_default=""),
        sa.Column("lead_tester", sa.String(200), nullable=False, server_default=""),
        sa.Column("report_issued_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("report_ref", sa.String(300), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(320), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_pentest_engagements_tenant_id", "security_review_engagements", ["tenant_id"])
    op.create_index("ix_pentest_engagements_client_id", "security_review_engagements", ["client_id"])

    op.create_table(
        "security_review_retests",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_id", sa.String(32), nullable=False),
        sa.Column("outcome", sa.String(20), nullable=False, server_default="inconclusive"),
        sa.Column("observed", sa.Text(), nullable=False, server_default=""),
        sa.Column("artifact_key", sa.String(300), nullable=False, server_default=""),
        sa.Column("artifact_sha256", sa.String(64), nullable=False, server_default=""),
        sa.Column("tested_by", sa.String(320), nullable=False, server_default=""),
        sa.Column("tested_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_pentest_retests_tenant_id", "security_review_retests", ["tenant_id"])
    op.create_index("ix_pentest_retests_finding_id", "security_review_retests", ["finding_id"])

    op.add_column(
        "offensive_findings",
        sa.Column("engagement_id", sa.String(32), nullable=False, server_default=""),
    )
    op.add_column(
        "offensive_findings",
        sa.Column("closing_retest_id", sa.String(32), nullable=False, server_default=""),
    )
    op.create_index("ix_offensive_findings_engagement", "offensive_findings", ["engagement_id"])


def downgrade() -> None:
    op.drop_index("ix_offensive_findings_engagement", table_name="offensive_findings")
    op.drop_column("offensive_findings", "closing_retest_id")
    op.drop_column("offensive_findings", "engagement_id")
    op.drop_index("ix_pentest_retests_finding_id", table_name="security_review_retests")
    op.drop_index("ix_pentest_retests_tenant_id", table_name="security_review_retests")
    op.drop_table("security_review_retests")
    op.drop_index("ix_pentest_engagements_client_id", table_name="security_review_engagements")
    op.drop_index("ix_pentest_engagements_tenant_id", table_name="security_review_engagements")
    op.drop_table("security_review_engagements")
