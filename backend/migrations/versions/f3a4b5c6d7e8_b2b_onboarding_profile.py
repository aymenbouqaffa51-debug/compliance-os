"""B2B onboarding profile: organisation facts and personal profile.

WHY THESE COLUMNS EXIST
Registration previously captured three fields (tenant name, email, password). A B2B GRC
customer needs a jurisdiction and a target scope before the product can do anything
useful for them, and asking for those after signup means asking a customer who believes
they already answered.

SAFE ON EXISTING DATA
Every column is nullable or has a server default, so existing tenants and users keep
working with no backfill. `mfa_method` defaults to "none", which is the correct reading of
an account that has never enrolled a factor -- an existing TOTP user has
`totp_enabled=true` and will be migrated to "totp" by the data step below, not by a guess.

DOWNGRADE
Drops the columns. Onboarding profile data is lost; assessment data is untouched.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "f3a4b5c6d7e8"
down_revision = "e2f3a4b5c6d7"
branch_labels = None
depends_on = None

TENANT_COLUMNS = (
    ("legal_name", sa.String(255)),
    ("company_size", sa.String(20)),
    ("country_code", sa.String(2)),
    ("industry", sa.String(80)),
    ("target_frameworks", sa.Text()),
)

USER_COLUMNS = (
    ("first_name", sa.String(80)),
    ("last_name", sa.String(80)),
    ("job_title", sa.String(120)),
    ("phone_e164", sa.String(20)),
)


def upgrade() -> None:
    for name, type_ in TENANT_COLUMNS:
        op.add_column("tenants", sa.Column(name, type_, nullable=True))

    for name, type_ in USER_COLUMNS:
        op.add_column("users", sa.Column(name, type_, nullable=True))

    # `phone_verified` and `mfa_method` are NOT added here: the account-lifecycle
    # migration (e2f3a4b5c6d7) already created both. Re-adding them raised
    # "duplicate column name" on a fresh upgrade and would have been silently skipped on
    # an existing database, leaving schema drift between fresh and upgraded installs.
    #
    # Backfill: an account with a TOTP seed enrolled is already using TOTP, so record that
    # as its method. This is a DERIVATION from stored state, not a guess -- the seed exists
    # and `totp_enabled` is set, which is precisely what "uses TOTP" means here. The
    # existing column defaults to "", so only blank values are set and any deliberate
    # choice is preserved.
    op.execute("UPDATE users SET mfa_method = 'totp' WHERE totp_enabled = TRUE AND (mfa_method IS NULL OR mfa_method = '')")

    # `tenants.name` remains the display name; `legal_name` starts empty and is filled by
    # the customer. Copying name into legal_name would assert a legal identity nobody
    # confirmed, which is exactly the class of invented fact this product must not store.


def downgrade() -> None:
    # Both columns belong to e2f3a4b5c6d7; this migration must not drop them.
    for name, _ in reversed(USER_COLUMNS):
        op.drop_column("users", name)
    for name, _ in reversed(TENANT_COLUMNS):
        op.drop_column("tenants", name)
