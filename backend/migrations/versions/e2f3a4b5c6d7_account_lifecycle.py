"""Account lifecycle: email verification, password reset, SMS second factor.

WHY THIS MIGRATION EXISTS
Registration created an account and issued a session immediately, with no proof the
registrant owned the address. That let anyone claim an address they did not own -- which
both blocks the real owner ("email already registered") and means an unverified address is
treated as an identity. There was also no password reset at all, so a forgotten password
was an unrecoverable account.

WHAT IT ADDS
  users.email_verified      proven by a single-use link. DEFAULT TRUE so existing accounts
                            are not locked out by the upgrade; new registrations set it
                            False explicitly.
  users.phone               E.164 number for SMS MFA.
  users.phone_verified      only a proven number may be used as a factor.
  users.mfa_method          'totp' | 'sms' | ''. One column, so the state cannot be
                            contradictory the way two booleans can.
  users.sms_code_hash       hashed, never plaintext: a database read must not hand an
                            attacker a live code.
  users.sms_code_expires_at, users.sms_code_attempts
  account_tokens            single-use tokens for both flows. Only the SHA-256 is stored.

WHY ONE TOKEN TABLE
Verification and reset have an identical lifecycle: issue, expire, consume exactly once,
audit. Two tables would duplicate those four rules and give them somewhere to diverge.
`purpose` keeps them distinguishable and lets each flow query its own rows.

DOWNGRADE
Dropping the columns re-opens the unverified-registration hole and destroys any outstanding
link. Documented rather than prevented, because a downgrade during an incident is a
legitimate operator choice.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "e2f3a4b5c6d7"
down_revision = "d1e2f3a4b5c6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Verified-by-default for existing rows: they registered before verification existed,
    # and marking them unverified would lock out every current customer on upgrade.
    op.add_column(
        "users",
        sa.Column("email_verified", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.add_column(
        "users",
        sa.Column("phone", sa.String(length=32), nullable=False, server_default=""),
    )
    op.add_column(
        "users",
        sa.Column("phone_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "users",
        sa.Column("mfa_method", sa.String(length=16), nullable=False, server_default=""),
    )
    op.add_column(
        "users",
        sa.Column("sms_code_hash", sa.String(length=128), nullable=False, server_default=""),
    )
    op.add_column(
        "users",
        sa.Column("sms_code_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "users",
        sa.Column("sms_code_attempts", sa.Integer(), nullable=False, server_default="0"),
    )

    op.create_table(
        "account_tokens",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=32),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("requested_ip", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
    )
    op.create_index("ix_account_tokens_user_id", "account_tokens", ["user_id"])
    op.create_index("ix_account_tokens_token_hash", "account_tokens", ["token_hash"],
                    unique=True)
    op.create_index("ix_account_token_lookup", "account_tokens", ["token_hash", "purpose"])
    op.create_index("ix_account_token_user", "account_tokens", ["user_id", "purpose"])


def downgrade() -> None:
    op.drop_index("ix_account_token_user", table_name="account_tokens")
    op.drop_index("ix_account_token_lookup", table_name="account_tokens")
    op.drop_index("ix_account_tokens_token_hash", table_name="account_tokens")
    op.drop_index("ix_account_tokens_user_id", table_name="account_tokens")
    op.drop_table("account_tokens")

    for column in (
        "sms_code_attempts",
        "sms_code_expires_at",
        "sms_code_hash",
        "mfa_method",
        "phone_verified",
        "phone",
        "email_verified",
    ):
        op.drop_column("users", column)
