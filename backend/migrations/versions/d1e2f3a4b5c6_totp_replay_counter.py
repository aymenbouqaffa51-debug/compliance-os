"""TOTP replay protection: record the last accepted time-step counter.

WHY A MIGRATION IS NEEDED
`verify_totp` accepted any code inside the current step plus one step of drift, and never
recorded that a code had been used. A TOTP code therefore remained replayable for up to
~90 seconds after it was observed -- one shoulder, one proxy log, one compromised endpoint
away from a second authentication. Storing the accepted counter makes each time-step
usable once.

SAFE ON EXISTING DATA
The column is nullable. Existing users have `NULL`, which the application treats as "no
step has been consumed yet", so their next login succeeds and their counter is then set.
A NOT NULL column with a default of 0 would have refused every existing user's current
code for one step interval, which is a self-inflicted outage on a security fix.

DOWNGRADE
Dropping the column is reversible in the schema sense but loses replay state. A rollback
therefore re-exposes the window for users mid-step. That is acceptable and documented, but
it is the reason this is a forward-only fix in practice.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "d1e2f3a4b5c6"
down_revision = "c9d1e2f3a4b5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("totp_last_counter", sa.Integer(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("users", "totp_last_counter")
