"""2e: gated trust documents + request/approval records.

`storage_key` is internal-only: the public listing never serialises it, because a file URL -- even
an unguessable one -- is a bearer credential that survives caches, referrers and screenshots.

`nda_version_hash` stores the SHA-256 of the NDA text accepted, not a version label: a label stops
being proof the moment the text is edited.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "a8b9c0d1e2f3"
down_revision = "f7a8b9c0d1e2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "trust_documents",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(32),
                  sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False),
        sa.Column("doc_type", sa.String(60), nullable=False, server_default=""),
        sa.Column("title", sa.String(300), nullable=False, server_default=""),
        sa.Column("scope", sa.String(300), nullable=False, server_default=""),
        sa.Column("document_date", sa.String(40), nullable=False, server_default=""),
        sa.Column("storage_key", sa.String(500), nullable=False, server_default=""),
        sa.Column("gated", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("published", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_by", sa.String(320), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_td_tenant", "trust_documents", ["tenant_id"])
    op.create_index("ix_td_client", "trust_documents", ["client_id"])
    op.create_index("ix_td_published", "trust_documents", ["published"])

    op.create_table(
        "trust_document_requests",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(32),
                  sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False),
        sa.Column("document_id", sa.String(32), nullable=False),
        sa.Column("requester_name", sa.String(200), nullable=False, server_default=""),
        sa.Column("requester_email", sa.String(320), nullable=False, server_default=""),
        sa.Column("requester_company", sa.String(200), nullable=False, server_default=""),
        sa.Column("nda_accepted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("nda_version_hash", sa.String(64), nullable=False, server_default=""),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("decided_by", sa.String(320), nullable=False, server_default=""),
        sa.Column("decided_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("expires_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("deny_reason", sa.String(500), nullable=False, server_default=""),
        sa.Column("first_downloaded_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("download_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_tdr_tenant", "trust_document_requests", ["tenant_id"])
    op.create_index("ix_tdr_client", "trust_document_requests", ["client_id"])
    op.create_index("ix_tdr_doc", "trust_document_requests", ["document_id"])
    op.create_index("ix_tdr_status", "trust_document_requests", ["status"])
    op.create_index("ix_tdr_email", "trust_document_requests", ["requester_email"])


def downgrade() -> None:
    for name in ("ix_tdr_email", "ix_tdr_status", "ix_tdr_doc", "ix_tdr_client", "ix_tdr_tenant"):
        op.drop_index(name, table_name="trust_document_requests")
    op.drop_table("trust_document_requests")
    for name in ("ix_td_published", "ix_td_client", "ix_td_tenant"):
        op.drop_index(name, table_name="trust_documents")
    op.drop_table("trust_documents")
