"""audit_logs.seq: monotonic append order for the hash chain

Revision ID: 9a1f4c7e2b30
Revises: 44bc7d4a2e71
Create Date: 2026-11-23 18:30:00.000000

WHY THIS COLUMN EXISTS
----------------------
``AuditLog`` is hash-chained: each row's ``hash`` covers the previous row's hash
plus its own payload. ``deps.audit()`` read the chain tail with
``ORDER BY id DESC LIMIT 1``, but ``id`` is ``uuid.uuid4().hex`` — a *random*
value. Random UUIDs do not sort by insertion, so "the last row" was an arbitrary
row and the chain links pointed at the wrong predecessors.

That made the chain structurally invalid before any tampering occurred, which is
almost certainly why no verifier was ever written: the first honest attempt would
fail on every row.

``seq`` is a plain integer assigned by the writer as ``MAX(seq)+1`` inside the same
transaction that takes the ``FOR UPDATE`` tail lock (PostgreSQL) or relies on
SQLite's writer serialisation. ``ORDER BY seq`` therefore reproduces insertion order
exactly.

BACKFILL AND WHY IT IS NOT A LIE
--------------------------------
Existing rows get a ``seq`` from their current physical position (``rowid`` on
SQLite, ``ctid`` on PostgreSQL is not stable — so this backfill orders by
``created_at`` then ``id`` as the best available proxy).

**Rows written before this revision remain cryptographically unverifiable**, because
they were hashed with a payload the database never stored (a tz-aware timestamp was
hashed while a naive one was persisted, and the tail might have been read out of
order). The backfill puts them in a stable order so the chain can be *read*, but
``audit_chain.verify_tenant_chain`` will report those rows as mismatched. That is
correct behaviour, not a defect: silently marking pre-fix history as verified would
be the exact dishonesty this work exists to remove. Operators should treat any
pre-upgrade tenant as "chain predates verifiability" and re-baseline by recording a
``head_hash`` going forward.

REVERSIBILITY
-------------
Additive only. The downgrade drops the column and the index; no data outside this
column is touched, so a rollback cannot lose audit history.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "9a1f4c7e2b30"
down_revision: Union[str, None] = "44bc7d4a2e71"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Nullable at first so the backfill can run without a NOT NULL violation.
    op.add_column("audit_logs", sa.Column("seq", sa.BigInteger(), nullable=True))
    op.create_index("ix_audit_logs_seq", "audit_logs", ["seq"], unique=False)

    bind = op.get_bind()
    dialect = bind.dialect.name

    # Backfill per tenant, in the best available insertion proxy order.
    if dialect == "sqlite":
        # SQLite exposes `rowid`, which IS physical insertion order -- a better
        # proxy than created_at and available here.
        bind.execute(sa.text(
            """
            UPDATE audit_logs
            SET seq = (
                SELECT COUNT(*)
                FROM audit_logs AS a2
                WHERE a2.tenant_id = audit_logs.tenant_id
                  AND a2.rowid <= audit_logs.rowid
            )
            """
        ))
    else:
        # Portable fallback: order by created_at then id within each tenant.
        bind.execute(sa.text(
            """
            WITH ordered AS (
                SELECT id,
                       ROW_NUMBER() OVER (
                           PARTITION BY tenant_id
                           ORDER BY created_at ASC, id ASC
                       ) AS rn
                FROM audit_logs
            )
            UPDATE audit_logs
            SET seq = ordered.rn
            FROM ordered
            WHERE audit_logs.id = ordered.id
            """
        ))

    # Any row the backfill somehow missed gets 0 rather than blocking the NOT NULL.
    bind.execute(sa.text("UPDATE audit_logs SET seq = 0 WHERE seq IS NULL"))


def downgrade() -> None:
    op.drop_index("ix_audit_logs_seq", table_name="audit_logs")
    op.drop_column("audit_logs", "seq")
