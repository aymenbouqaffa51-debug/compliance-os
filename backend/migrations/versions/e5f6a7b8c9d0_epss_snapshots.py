"""epss_snapshots: daily EPSS history for trend deltas

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-11-23 22:10:00.000000

WHY
---
EPSS is republished daily and answers "probability of exploitation in the next 30 days".
A single current score says how urgent something is; it cannot say whether that urgency
is CLIMBING. A CVE at 0.30 rising from 0.02 and one at 0.30 decaying from 0.72 are
different triage decisions, and the daily sync previously discarded the only signal that
separates them.

DESIGN NOTES CARRIED INTO SCHEMA
--------------------------------
* UNIQUE (cve_id, score_date). FIRST reissues daily files. Two rows for one date would
  make every delta wrong by an arbitrary amount, so same-day re-sync must UPSERT.
* `score_date` is a DATE STRING (YYYY-MM-DD), not a timestamp: EPSS is published per day
  and a timestamp would imply intra-day precision the feed does not have.
* `model_version` is stored because FIRST revises the model; a delta across versions is
  not a like-for-like comparison and the application reports that rather than hiding it.
* `epss` is a Float with a CHECK-style application guard (0..1); a probability above 1 is
  a unit error that would make every trend nonsense.

REVERSIBILITY
-------------
Additive: one new table. Downgrade drops it. Nothing existing is altered, so a rollback
cannot affect findings, assessments or the audit chain.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "e5f6a7b8c9d0"
down_revision: Union[str, None] = "d4e5f6a7b8c9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "epss_snapshots",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("score_date", sa.String(length=10), nullable=False),
        sa.Column("epss", sa.Float(), nullable=False),
        sa.Column("percentile", sa.Float(), nullable=True),
        sa.Column("model_version", sa.String(length=40), nullable=False,
                  server_default=""),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint("cve_id", "score_date", name="uq_epss_cve_date"),
    )
    op.create_index("ix_epss_snapshots_cve_id", "epss_snapshots", ["cve_id"])
    op.create_index("ix_epss_snapshots_score_date", "epss_snapshots", ["score_date"])
    # Composite index for the trend query: latest N rows for one CVE by date.
    op.create_index("ix_epss_snapshots_cve_date", "epss_snapshots",
                    ["cve_id", "score_date"])


def downgrade() -> None:
    op.drop_index("ix_epss_snapshots_cve_date", table_name="epss_snapshots")
    op.drop_index("ix_epss_snapshots_score_date", table_name="epss_snapshots")
    op.drop_index("ix_epss_snapshots_cve_id", table_name="epss_snapshots")
    op.drop_table("epss_snapshots")
