"""Record the Ka3kou3 profile selected for each scan run.

Revision ID: d2e3f4a5b6c7
Revises: c1d2e3f4a5b6
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "d2e3f4a5b6c7"
down_revision = "c1d2e3f4a5b6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scan_runs",
        sa.Column(
            "profile_id", sa.String(length=80), nullable=False,
            server_default=sa.text("'full-web-api'"),
        ),
    )


def downgrade() -> None:
    op.drop_column("scan_runs", "profile_id")
