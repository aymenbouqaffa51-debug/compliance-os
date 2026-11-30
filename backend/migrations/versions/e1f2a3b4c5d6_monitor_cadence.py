"""Per-workspace monitor cadence for the continuous scheduler.

Additive: one column, defaulted to `manual`. A workspace that existed before this migration
keeps behaving exactly as it did -- it is never silently switched onto a schedule, because
enabling automated collection is an operator decision, not a upgrade side effect.
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "e1f2a3b4c5d6"
down_revision: Union[str, None] = "d0e1f2a3b4c5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "clients",
        sa.Column("monitor_cadence", sa.String(length=16), nullable=False,
                  server_default="manual"),
    )


def downgrade() -> None:
    op.drop_column("clients", "monitor_cadence")
