"""Series 1/2: store only a hash of an auditor token, and add the session table.

WHY SPLIT INTO TWO REVISIONS
Step 1 (this one) adds `token_hash`, backfills it from the existing plaintext, and makes it
NOT NULL -- while LEAVING `token` in place. Step 2 (`b2c3d4e5f6a7`) drops `token`.

The split is what makes the change deployable on a live system: if step 2 fails or is rolled
back, the app still works because both columns exist during the window. A single revision that
added the hash and dropped the plaintext in one transaction would leave no working state to
roll back to if the backfill hit an unexpected value.

BACKFILL IS IN PYTHON, NOT SQL
`hashlib.sha256` output must be identical to what the application computes. Reimplementing
SHA-256 in SQLite/PostgreSQL SQL would be a second implementation that could disagree, and a
disagreement means every existing auditor link 404s after upgrade -- a silent outage for the
one group of users who cannot call support.
"""

from __future__ import annotations

import hashlib

import sqlalchemy as sa
from alembic import op

revision = "c4d5e6f7a8b9"
down_revision = "a1c2d3e4f5a6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Add the hash column, nullable at first so existing rows do not violate NOT NULL.
    op.add_column(
        "auditor_shares",
        sa.Column("token_hash", sa.String(64), nullable=True),
    )

    # 2. Backfill from the plaintext with the SAME function the app uses.
    bind = op.get_bind()
    rows = bind.execute(
        sa.text("SELECT id, token FROM auditor_shares WHERE token IS NOT NULL")
    ).mappings().all()
    for row in rows:
        if not row["token"]:
            continue
        digest = hashlib.sha256(row["token"].encode("utf-8")).hexdigest()
        bind.execute(
            sa.text("UPDATE auditor_shares SET token_hash = :h WHERE id = :i")
            .bindparams(h=digest, i=row["id"])
        )

    # 3. Rows with neither value cannot be used and cannot be verified; leaving them would
    #    break the NOT NULL below with an unhelpful error. Revoke them explicitly so the
    #    operator can see what happened rather than discovering it via a 500.
    bind.execute(
        sa.text(
            "UPDATE auditor_shares SET revoked = :t "
            "WHERE token_hash IS NULL OR token_hash = ''"
        ).bindparams(t=True)
    )
    bind.execute(
        sa.text(
            "UPDATE auditor_shares SET token_hash = 'orphaned-' || id "
            "WHERE token_hash IS NULL OR token_hash = ''"
        )
    )

    # `ALTER COLUMN ... SET NOT NULL` is not supported by SQLite at all. `batch_alter_table`
    # rebuilds the table on SQLite and emits a plain ALTER on PostgreSQL, so this single call
    # works on BOTH engines -- which is the requirement, because the suite runs on SQLite and
    # production runs on PostgreSQL. Without batch mode, `alembic upgrade head` fails on the
    # first fresh SQLite database while PostgreSQL succeeds, so the divergence would only be
    # discovered by a developer, not by CI.
    with op.batch_alter_table("auditor_shares") as batch:
        batch.alter_column(
            "token_hash", existing_type=sa.String(64), nullable=False
        )
    op.create_index(
        "ix_auditor_shares_token_hash", "auditor_shares", ["token_hash"], unique=True
    )

    # 4. The session table that makes URL tokens unnecessary.
    op.create_table(
        "auditor_sessions",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(32),
                  sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False),
        sa.Column("share_id", sa.String(32), nullable=False, server_default=""),
        sa.Column("session_hash", sa.String(64), nullable=False, server_default=""),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_auditor_sessions_tenant_id", "auditor_sessions", ["tenant_id"])
    op.create_index("ix_auditor_sessions_client_id", "auditor_sessions", ["client_id"])
    op.create_index("ix_auditor_sessions_share_id", "auditor_sessions", ["share_id"])
    op.create_index(
        "ix_auditor_sessions_session_hash", "auditor_sessions", ["session_hash"], unique=True
    )


def downgrade() -> None:
    op.drop_index("ix_auditor_sessions_session_hash", table_name="auditor_sessions")
    op.drop_index("ix_auditor_sessions_share_id", table_name="auditor_sessions")
    op.drop_index("ix_auditor_sessions_client_id", table_name="auditor_sessions")
    op.drop_index("ix_auditor_sessions_tenant_id", table_name="auditor_sessions")
    op.drop_table("auditor_sessions")
    op.drop_index("ix_auditor_shares_token_hash", table_name="auditor_shares")
    # `token` was never removed here, so the downgrade restores a fully working system.
    op.drop_column("auditor_shares", "token_hash")
