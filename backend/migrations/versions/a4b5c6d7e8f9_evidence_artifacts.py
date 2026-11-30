"""Evidence artifact storage: point at a stored object instead of only hashing metadata.

WHY
`evidence` recorded a control id, a summary and a hash of something the customer typed.
There was nowhere to put the actual document, so an auditor could never be given the PDF --
the single most requested thing in a GRC platform.

WHAT IS ADDED
The bytes live in object storage (S3/MinIO) or on the evidence volume. These columns hold
the pointer and the integrity record:

  artifact_key           storage key, namespaced <tenant>/<client>/<random>.<ext>
  artifact_filename      the original name, for Content-Disposition
  artifact_bytes         exact size, so a download can be length-checked
  artifact_content_type  canonical type from the allowlist
  artifact_sha256        hash computed from the stored bytes -- NOT client-supplied
  artifact_version       1, incremented when a document is superseded
  artifact_uploaded_at   when it landed

SAFE ON EXISTING DATA
Every column is nullable or defaulted, so existing attestation-only rows keep working with
`artifact_key = ""`, which the upload/download paths treat as "no file attached".

DOWNGRADE
Drops the columns. Stored objects are NOT deleted -- a downgrade must not destroy customer
documents, and the keys are recoverable from a backup of the upgraded database.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "a4b5c6d7e8f9"
down_revision = "f3a4b5c6d7e8"
branch_labels = None
depends_on = None

COLUMNS = (
    ("artifact_key", sa.String(400), False, ""),
    ("artifact_filename", sa.String(255), False, ""),
    ("artifact_bytes", sa.Integer(), False, 0),
    ("artifact_content_type", sa.String(120), False, ""),
    ("artifact_sha256", sa.String(64), False, ""),
    ("artifact_version", sa.Integer(), False, 1),
)


def upgrade() -> None:
    for name, type_, nullable, default in COLUMNS:
        op.add_column(
            "evidence",
            sa.Column(name, type_, nullable=nullable, server_default=str(default)),
        )

    op.add_column(
        "evidence",
        sa.Column("artifact_uploaded_at", sa.DateTime(timezone=True), nullable=True),
    )

    # Lookup by storage key happens on download-verification paths; without an index a
    # deployment with a large evidence register does a full scan per artifact check.
    op.create_index("ix_evidence_artifact_key", "evidence", ["artifact_key"])


def downgrade() -> None:
    op.drop_index("ix_evidence_artifact_key", table_name="evidence")
    op.drop_column("evidence", "artifact_uploaded_at")
    for name, _type, _nullable, _default in reversed(COLUMNS):
        op.drop_column("evidence", name)
