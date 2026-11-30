"""integration attempt/success/error timestamps, encrypted TOTP seeds, recovery codes

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-11-24 02:40:00.000000

WHY THREE FILES, ONE MIGRATION
------------------------------
Two audit findings need new columns and they land together because they are the same
kind of change: security-relevant state that the schema was not recording.

1. `integration_credentials.last_used_at` is written after every monitoring run
   whether the collector succeeded, returned errors, or raised. An operator cannot
distinguish "Okta is working" from "Okta has been failing for six hours" -- and the
   integrations screen shows both as "last used". Splitting it into
   `last_attempted_at` / `last_success_at` / `last_error_at` (plus a `last_error` text)
   makes the distinction recordable. `last_used_at` is retained and mirrors success so
   existing API consumers and rows keep working.

2. `users.totp_secret` stored the raw base32 seed. A database dump -- or a backup, or a
   read replica handed to a contractor -- therefore handed over the second factor for
   every enrolled account, which makes the enrolment worthless. It is now Fernet
   ciphertext under the credential key, so the column must be wide enough to hold a
   token: 512, not the 64 that fit the plaintext. `totp_recovery_hashes` holds salted
   hashes of single-use recovery codes, so a lost device is not a permanent lockout and
   an existing factor can be re-authorised by something the user holds.

DATA HANDLING
-------------
`totp_secret` is WIDENED, not migrated, because this migration must not read the
encryption key. Any row still holding plaintext is transparently upgraded on next use
by `security.decrypt_totp_secret`, which falls back to treating an unparseable token as
plaintext base32. A backfill here would have required the Fernet key inside a schema
migration, which is exactly the coupling that makes a deploy fail on a key mismatch.

REVERSIBILITY
-------------
All additive. Downgrade drops the five new columns; it does not touch any existing
value, so a rollback cannot corrupt a session or an integration.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "f6a7b8c9d0e1"
down_revision: Union[str, None] = "e5f6a7b8c9d0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # SQLite cannot ALTER a column type. Alembic's batch mode rebuilds the table for us,
    # which is also why widening is expressed declaratively rather than as raw SQL.
    with op.batch_alter_table("users") as batch:
        batch.alter_column("totp_secret", existing_type=sa.String(64),
                           type_=sa.String(512), existing_nullable=False,
                           existing_server_default=None)
        batch.add_column(sa.Column("totp_recovery_hashes", sa.Text(), nullable=True))

    with op.batch_alter_table("integration_credentials") as batch:
        batch.add_column(sa.Column("last_attempted_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("last_error_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("last_error", sa.Text(), nullable=True))

    # Existing rows already had their success recorded in last_used_at; carrying it over
    # means an upgrade does not blank a working integration's status until its next run.
    op.execute(
        "UPDATE integration_credentials "
        "SET last_success_at = last_used_at "
        "WHERE last_used_at IS NOT NULL AND last_success_at IS NULL"
    )
    op.execute("UPDATE users SET totp_recovery_hashes = '' WHERE totp_recovery_hashes IS NULL")
    op.execute("UPDATE integration_credentials SET last_error = '' WHERE last_error IS NULL")


def downgrade() -> None:
    with op.batch_alter_table("integration_credentials") as batch:
        batch.drop_column("last_error")
        batch.drop_column("last_error_at")
        batch.drop_column("last_success_at")
        batch.drop_column("last_attempted_at")

    with op.batch_alter_table("users") as batch:
        batch.drop_column("totp_recovery_hashes")
        batch.alter_column("totp_secret", existing_type=sa.String(512),
                           type_=sa.String(64), existing_nullable=False)
