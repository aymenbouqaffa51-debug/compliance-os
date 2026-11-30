from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a7c8d9e0f1a2"
down_revision: Union[str, None] = "f6a7b8c9d0e1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "custom_frameworks",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("client_id", sa.String(length=32), nullable=False),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("version", sa.String(length=40), nullable=False),
        sa.Column("category", sa.String(length=30), nullable=False),
        sa.Column("authority", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("controls_json", sa.Text(), nullable=False),
        sa.Column("created_by", sa.String(length=320), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("client_id", "slug", name="uq_custom_framework_client_slug"),
    )
    op.create_index("ix_custom_frameworks_tenant_id", "custom_frameworks", ["tenant_id"])
    op.create_index("ix_custom_frameworks_client_id", "custom_frameworks", ["client_id"])
    op.create_index("ix_custom_framework_client_status", "custom_frameworks", ["client_id", "status"])

    op.create_table(
        "custom_framework_control_states",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("client_id", sa.String(length=32), nullable=False),
        sa.Column("custom_framework_id", sa.String(length=32), nullable=False),
        sa.Column("control_id", sa.String(length=80), nullable=False),
        sa.Column("state", sa.String(length=30), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("owner", sa.String(length=200), nullable=False),
        sa.Column("due", sa.String(length=20), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["custom_framework_id"], ["custom_frameworks.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("custom_framework_id", "control_id", name="uq_custom_framework_control_state"),
    )
    op.create_index("ix_custom_framework_control_states_tenant_id", "custom_framework_control_states", ["tenant_id"])
    op.create_index("ix_custom_framework_control_states_client_id", "custom_framework_control_states", ["client_id"])
    op.create_index("ix_custom_framework_control_states_custom_framework_id", "custom_framework_control_states", ["custom_framework_id"])
    op.create_index("ix_custom_framework_state_client", "custom_framework_control_states", ["client_id", "custom_framework_id"])


def downgrade() -> None:
    op.drop_index("ix_custom_framework_state_client", table_name="custom_framework_control_states")
    op.drop_index("ix_custom_framework_control_states_custom_framework_id", table_name="custom_framework_control_states")
    op.drop_index("ix_custom_framework_control_states_client_id", table_name="custom_framework_control_states")
    op.drop_index("ix_custom_framework_control_states_tenant_id", table_name="custom_framework_control_states")
    op.drop_table("custom_framework_control_states")
    op.drop_index("ix_custom_framework_client_status", table_name="custom_frameworks")
    op.drop_index("ix_custom_frameworks_client_id", table_name="custom_frameworks")
    op.drop_index("ix_custom_frameworks_tenant_id", table_name="custom_frameworks")
    op.drop_table("custom_frameworks")
