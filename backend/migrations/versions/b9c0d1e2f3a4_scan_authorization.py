"""2g: active-scanning authorization on the client workspace.

Four columns, not a boolean: an audit needs WHO confirmed, WHEN, and WHAT was in scope. A bare
`authorization_confirmed = true` cannot answer "was this specific host authorized?", which is the
question that matters when a scan produces an intrusion-detection alert on the customer's side.

Defaults are `false`/empty so every EXISTING workspace is treated as unauthorized until a human
confirms -- the safe direction. Backfilling `true` would retroactively authorize scans nobody
approved.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "b9c0d1e2f3a4"
down_revision = "a8b9c0d1e2f3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # BATCH MODE because SQLite cannot ADD COLUMN with a NOT NULL default in every case, and
    # because these columns are added to a table that already exists on both engines.
    with op.batch_alter_table("clients") as batch:
        batch.add_column(
            sa.Column("authorization_confirmed", sa.Boolean(), nullable=False,
                      server_default=sa.false())
        )
        batch.add_column(
            sa.Column("authorization_confirmed_at", sa.String(40), nullable=False,
                      server_default="")
        )
        batch.add_column(
            sa.Column("confirmed_by_user_id", sa.String(320), nullable=False,
                      server_default="")
        )
        batch.add_column(
            sa.Column("authorized_scope", sa.Text(), nullable=False, server_default="")
        )


def downgrade() -> None:
    with op.batch_alter_table("clients") as batch:
        batch.drop_column("authorized_scope")
        batch.drop_column("confirmed_by_user_id")
        batch.drop_column("authorization_confirmed_at")
        batch.drop_column("authorization_confirmed")
