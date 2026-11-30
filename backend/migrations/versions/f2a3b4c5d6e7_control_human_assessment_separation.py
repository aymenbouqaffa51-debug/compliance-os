"""Keep signed human assessment separate from reconciled scanner state.

Revision ID: f2a3b4c5d6e7
Revises: f0a1b2c3d4e5
"""
from alembic import op
import sqlalchemy as sa

revision = "f2a3b4c5d6e7"
down_revision = "f0a1b2c3d4e5"
branch_labels = None
depends_on = None


def _columns(table: str) -> set[str]:
    return {column["name"] for column in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "control_states" not in tables:
        return
    if "assessment_state" not in _columns("control_states"):
        op.add_column("control_states", sa.Column("assessment_state", sa.String(length=30), nullable=True))
    if "assessment_notes" not in _columns("control_states"):
        op.add_column("control_states", sa.Column("assessment_notes", sa.Text(), nullable=True))
    if "custom_framework_control_states" in tables:
        custom_columns = _columns("custom_framework_control_states")
        if "signed_off_by" not in custom_columns:
            op.add_column("custom_framework_control_states", sa.Column("signed_off_by", sa.String(length=320), nullable=True))
        if "signed_off_at" not in custom_columns:
            op.add_column("custom_framework_control_states", sa.Column("signed_off_at", sa.DateTime(timezone=True), nullable=True))
    # Legacy rows do not contain a reliable separation between human assessments and
    # reconciler observations: the previous reconciler could overwrite both state and
    # notes after a human sign-off. Do not backfill assessment_state from that ambiguous
    # value. Existing rows re-enter the human review queue; legacy actor/time columns are
    # retained for audit history but are not presented as a current sign-off.


def downgrade() -> None:
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "control_states" in tables and "assessment_notes" in _columns("control_states"):
        op.drop_column("control_states", "assessment_notes")
    if "control_states" in tables and "assessment_state" in _columns("control_states"):
        op.drop_column("control_states", "assessment_state")
    if "custom_framework_control_states" in tables:
        custom_columns = _columns("custom_framework_control_states")
        if "signed_off_at" in custom_columns:
            op.drop_column("custom_framework_control_states", "signed_off_at")
        if "signed_off_by" in custom_columns:
            op.drop_column("custom_framework_control_states", "signed_off_by")
