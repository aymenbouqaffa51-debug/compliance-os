"""Ka3kou3: a finding remembers which risk it was promoted to.

WHY
Promotion is a one-click action, so it will be clicked twice. Without a recorded link the
second click files a duplicate and the Risk Register fills with copies of one issue -- which
destroys its value as a register. `promoted_risk_id` makes the operation idempotent and gives
the audit trail a durable edge from detection to risk.

ADDITIVE AND SAFE: nullable string with a server default, so existing findings keep working
and read as "not promoted", which is exactly what they are.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "d7e8f9a0b1c2"
down_revision = "c6d7e8f9a0b1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scan_findings",
        sa.Column("promoted_risk_id", sa.String(32), nullable=False, server_default=""),
    )
    op.create_index("ix_scan_findings_promoted_risk", "scan_findings", ["promoted_risk_id"])


def downgrade() -> None:
    op.drop_index("ix_scan_findings_promoted_risk", table_name="scan_findings")
    op.drop_column("scan_findings", "promoted_risk_id")
