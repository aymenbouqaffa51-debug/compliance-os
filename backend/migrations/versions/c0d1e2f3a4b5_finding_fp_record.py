"""Phase 3 (2/4): false-positive dismissal record on scan findings.

Three columns beside the finding rather than only in the audit log, so the score, the dashboard
and the PDF can all honour a dismissal without re-deriving it. `fp_reason` is a closed-set value:
"why do we have 40 false positives" needs a category, not prose.

Defaults are empty, so existing rows read as "no dismissal recorded" rather than implying one.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c0d1e2f3a4b5"
down_revision = "b9c0d1e2f3a4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # BATCH MODE: SQLite cannot ADD COLUMN with a NOT NULL default in every case.
    with op.batch_alter_table("scan_findings") as batch:
        batch.add_column(
            sa.Column("fp_reason", sa.String(40), nullable=False, server_default="")
        )
        batch.add_column(sa.Column("fp_note", sa.Text(), nullable=False, server_default=""))
        batch.add_column(
            sa.Column("fp_by", sa.String(320), nullable=False, server_default="")
        )
        # Per-finding control confirmations and the retest record. Shipped in the same migration
        # as the FP columns because they are one feature: a triage decision, the mapping it
        # evidences, and the retest that closed it.
        batch.add_column(
            sa.Column("confirmed_controls", sa.Text(), nullable=False, server_default="[]")
        )
        batch.add_column(
            sa.Column("last_retest_at", sa.String(40), nullable=False, server_default="")
        )
        batch.add_column(
            sa.Column("last_retest_verdict", sa.String(20), nullable=False, server_default="")
        )
        # The masked, truncated HTTP exchange. Stored because the inspector and the PDF must
        # show what was observed, not a re-derived guess.
        batch.add_column(sa.Column("poc", sa.Text(), nullable=False, server_default=""))


def downgrade() -> None:
    with op.batch_alter_table("scan_findings") as batch:
        batch.drop_column("poc")
        batch.drop_column("last_retest_verdict")
        batch.drop_column("last_retest_at")
        batch.drop_column("confirmed_controls")
        batch.drop_column("fp_by")
        batch.drop_column("fp_note")
        batch.drop_column("fp_reason")
