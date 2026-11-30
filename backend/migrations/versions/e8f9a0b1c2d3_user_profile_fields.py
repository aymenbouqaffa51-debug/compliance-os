"""Profile & account hub: the columns the /account page needs.

SCOPE
Seven columns, all nullable-or-defaulted, so every existing row stays valid and reads as
"no profile set yet" -- which is exactly what an un-edited profile is. No backfill, no
downtime, no data loss.

A DELIBERATE OMISSION: no `phone_e164`.
`users.phone` already exists and the model records that a second phone column was drafted and
rejected, because two columns holding one number means the SMS verifier reads whichever the
ORM happens to resolve. Re-adding it here would re-introduce that bug, so this migration adds
only what is genuinely absent.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "e8f9a0b1c2d3"
down_revision = "d7e8f9a0b1c2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("avatar_path", sa.String(300), nullable=False,
                                     server_default=""))
    op.add_column("users", sa.Column("department", sa.String(120), nullable=True))
    op.add_column("users", sa.Column("bio", sa.Text(), nullable=True))
    op.add_column("users", sa.Column("timezone", sa.String(64), nullable=False,
                                     server_default="UTC"))
    op.add_column("users", sa.Column("locale", sa.String(8), nullable=False,
                                     server_default="en"))
    op.add_column("users", sa.Column("security_handles_json", sa.Text(), nullable=False,
                                     server_default="{}"))
    op.add_column("users", sa.Column("profile_updated_at", sa.DateTime(timezone=True),
                                     nullable=True))



def downgrade() -> None:
    for column in ("profile_updated_at", "security_handles_json", "locale", "timezone",
                   "bio", "department", "avatar_path"):
        op.drop_column("users", column)
