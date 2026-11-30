"""auditor workflow: evidence requests, comment threads, audit packages

Revision ID: c3d4e5f6a7b8
Revises: a1b2c3d4e5f6
Create Date: 2026-11-23 20:30:00.000000

WHY
---
An `external_auditor` could not do the three things an auditor must do: ask for
specific evidence, keep a preserved comment thread, and receive a package whose
contents are verifiable. The role already could not mutate control state (it is
excluded from `WRITE_ROLES`), so the read-only half existed. This adds the usable half
without weakening that boundary.

DESIGN NOTES CARRIED INTO SCHEMA
--------------------------------
* `evidence_requests` has **no verdict column**. Adequacy is the auditor's conclusion in
  their report, not a field in the vendor's database. A `verdict` column here would move
  the auditor's judgement inside our system, which is the independence an audit depends
  on.
* `audit_comments.revisions` is JSON and append-only. Deleting sets `deleted_at` and
  keeps the text, because a thread that can be silently rewritten is not evidence.
* `audit_packages.access_token_hash` stores only a SHA-256. The token is returned once at
  creation and is unrecoverable afterwards -- a database read must not be enough to open
  someone's evidence package.
* `expires_at` is NOT NULL. An unauthenticated permanent link to a company's evidence is
  a data breach with a delay timer, so a package without an expiry cannot be stored.

REVERSIBILITY
-------------
Additive: three new tables. Downgrade drops them. No existing table or column is
altered, so a rollback cannot affect audit history, assessments or findings.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c3d4e5f6a7b8"
down_revision: Union[str, None] = "a1b2c3d4e5f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "evidence_requests",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(length=32),
                  sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False),
        sa.Column("control_id", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("framework_id", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("title", sa.String(length=300), nullable=False, server_default=""),
        sa.Column("detail", sa.Text(), nullable=False, server_default=""),
        sa.Column("requested_by", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="open"),
        sa.Column("supplied_evidence_refs", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("supplied_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("supplied_by", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("auditor_note", sa.Text(), nullable=False, server_default=""),
    )
    op.create_index("ix_evidence_requests_tenant_id", "evidence_requests", ["tenant_id"])
    op.create_index("ix_evidence_requests_client_id", "evidence_requests", ["client_id"])

    op.create_table(
        "audit_comments",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(length=32),
                  sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False),
        sa.Column("request_id", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("control_id", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("author_email", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("author_role", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("visibility", sa.String(length=30), nullable=False,
                  server_default="client_and_auditor"),
        sa.Column("revisions", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_audit_comments_tenant_id", "audit_comments", ["tenant_id"])
    op.create_index("ix_audit_comments_client_id", "audit_comments", ["client_id"])
    op.create_index("ix_audit_comments_request_id", "audit_comments", ["request_id"])

    op.create_table(
        "audit_packages",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("tenant_id", sa.String(length=32),
                  sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("client_id", sa.String(length=32),
                  sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        # Server-side default is intentionally absent: an expiry must be supplied by the
        # application, never assumed by the database.
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("access_token_hash", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("items", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("manifest_hash", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_audit_packages_tenant_id", "audit_packages", ["tenant_id"])
    op.create_index("ix_audit_packages_client_id", "audit_packages", ["client_id"])
    op.create_index("ix_audit_packages_access_token_hash", "audit_packages",
                    ["access_token_hash"])


def downgrade() -> None:
    op.drop_index("ix_audit_packages_access_token_hash", table_name="audit_packages")
    op.drop_index("ix_audit_packages_client_id", table_name="audit_packages")
    op.drop_index("ix_audit_packages_tenant_id", table_name="audit_packages")
    op.drop_table("audit_packages")

    op.drop_index("ix_audit_comments_request_id", table_name="audit_comments")
    op.drop_index("ix_audit_comments_client_id", table_name="audit_comments")
    op.drop_index("ix_audit_comments_tenant_id", table_name="audit_comments")
    op.drop_table("audit_comments")

    op.drop_index("ix_evidence_requests_client_id", table_name="evidence_requests")
    op.drop_index("ix_evidence_requests_tenant_id", table_name="evidence_requests")
    op.drop_table("evidence_requests")
