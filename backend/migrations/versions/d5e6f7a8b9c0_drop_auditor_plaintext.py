"""Series 2/2: drop the plaintext auditor token column.

Kept as a SEPARATE revision so a rollback at any point leaves a working system: during the
window between the two revisions both `token` and `token_hash` exist, and the application reads
only the hash. Dropping the plaintext is the irreversible half, so it is isolated -- an operator
who needs to roll back the application can stop after series 1 and lose nothing.

`downgrade()` re-adds the column as NULLABLE and empty rather than fabricating tokens: the
plaintext genuinely no longer exists, and inventing one would be worse than admitting it.
Existing shares keep working because `token_hash` was never touched.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "d5e6f7a8b9c0"
down_revision = "c4d5e6f7a8b9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # BATCH MODE, for two SQLite reasons that PostgreSQL does not have:
    #
    #  1. SQLite cannot DROP COLUMN through a rebuild that still carries an index referencing
    #     the dropped column -- it fails with "error in index ix_auditor_shares_token after
    #     drop column: no such column: token".
    #  2. `batch_alter_table` rebuilds the table without that index, so the drop succeeds; on
    #     PostgreSQL it degrades to a plain ALTER TABLE DROP COLUMN.
    #
    # Dropping the index explicitly first also makes the intent obvious to a reader: the index
    # existed only for `token` and cannot outlive it.
    # Drop the unique index on `token` FIRST, by name and outside batch mode.
    #
    # Original failure chain, recorded because it took three attempts:
    #  1. plain drop_column -> SQLite: "error in index ix_auditor_shares_token after drop
    #     column: no such column: token";
    #  2. batch_alter_table alone -> SQLite tries to RE-CREATE the index during its rebuild
    #     and fails with "no such column: token" — batch mode reflects the existing indexes and
    #     replays them, so an index on the doomed column must be gone before the rebuild.
    #  3. drop_index then batch drop_column -> succeeds on SQLite, and on PostgreSQL the
    #     drop_index is a normal DROP INDEX.
    # The index existed only for `token` (its unique constraint), so it cannot outlive it.
    op.drop_index("ix_auditor_shares_token", table_name="auditor_shares")

    with op.batch_alter_table("auditor_shares") as batch:
        batch.drop_column("token")


def downgrade() -> None:
    op.add_column(
        "auditor_shares",
        sa.Column("token", sa.String(64), nullable=True),
    )
    # Restore the index the upgrade removed. NOT unique: the column is empty for every row
    # after a downgrade, and a unique index would allow exactly one such row.
    op.create_index("ix_auditor_shares_token", "auditor_shares", ["token"], unique=False)
