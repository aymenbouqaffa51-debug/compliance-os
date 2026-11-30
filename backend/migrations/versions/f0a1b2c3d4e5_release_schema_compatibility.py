"""Restore compatibility columns required by current model/API contracts.

Revision ID: f0a1b2c3d4e5
Revises: e9f0a1b2c3d4
"""
from alembic import op
import sqlalchemy as sa

revision = "f0a1b2c3d4e5"
down_revision = "e9f0a1b2c3d4"
branch_labels = None
depends_on = None


def _columns(table: str) -> set[str]:
    return {column["name"] for column in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    """Add absent compatibility fields without failing on partially upgraded DBs."""
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "personnel" in tables and "security_training_at" not in _columns("personnel"):
        op.add_column(
            "personnel",
            sa.Column("security_training_at", sa.String(length=40), nullable=False,
                      server_default=""),
        )
    if "scan_findings" in tables:
        existing = _columns("scan_findings")
        if "evidence" not in existing:
            op.add_column(
                "scan_findings",
                sa.Column("evidence", sa.Text(), nullable=False,
                          server_default=sa.text("'{}'")),
            )
        if "remediation" not in existing:
            op.add_column(
                "scan_findings",
                sa.Column("remediation", sa.Text(), nullable=False,
                          server_default=""),
            )


def downgrade() -> None:
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "scan_findings" in tables:
        existing = _columns("scan_findings")
        if "remediation" in existing:
            op.drop_column("scan_findings", "remediation")
        if "evidence" in existing:
            op.drop_column("scan_findings", "evidence")
    if "personnel" in tables and "security_training_at" in _columns("personnel"):
        op.drop_column("personnel", "security_training_at")
