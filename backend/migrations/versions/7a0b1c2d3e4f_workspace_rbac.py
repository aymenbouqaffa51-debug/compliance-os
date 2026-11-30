from __future__ import annotations

import uuid
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "7a0b1c2d3e4f"
down_revision: Union[str, None] = "a7c8d9e0f1a2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "workspace_memberships",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.String(length=32), nullable=False),
        sa.Column("client_id", sa.String(length=32), nullable=False),
        sa.Column("user_id", sa.String(length=32), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False, server_default="employee"),
        sa.Column("assigned_controls", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("assigned_policies", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("assigned_tasks", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["clients.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("client_id", "user_id", name="uq_workspace_member"),
    )
    op.create_index("ix_workspace_memberships_tenant_id", "workspace_memberships", ["tenant_id"])
    op.create_index("ix_workspace_memberships_client_id", "workspace_memberships", ["client_id"])
    op.create_index("ix_workspace_memberships_user_id", "workspace_memberships", ["user_id"])
    op.create_index("ix_workspace_membership_tenant_user", "workspace_memberships", ["tenant_id", "user_id"])
    op.create_index("ix_workspace_membership_client_role", "workspace_memberships", ["client_id", "role"])

    bind = op.get_bind()
    clients = bind.execute(sa.text("SELECT id, tenant_id FROM clients")).mappings().all()
    # Portable boolean literal: PostgreSQL rejects `boolean = integer`. A bound
    # parameter renders per-dialect, so this works on both engines, not only SQLite.
    users = bind.execute(
        sa.text("SELECT id, tenant_id, role FROM users WHERE is_active = :t").bindparams(t=True)
    ).mappings().all()
    roles = {
        "platform_admin": "admin",
        "consultant": "compliance_manager",
        "client_admin": "admin",
        "client_member": "employee",
        "external_auditor": "auditor",
    }
    now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    for client in clients:
        for user in users:
            if user["tenant_id"] != client["tenant_id"]:
                continue
            bind.execute(
                sa.text(
                    "INSERT INTO workspace_memberships "
                    "(id, tenant_id, client_id, user_id, role, assigned_controls, assigned_policies, assigned_tasks, is_active, created_at, updated_at) "
                    "VALUES (:id, :tenant_id, :client_id, :user_id, :role, '[]', '[]', '[]', :is_active, :created_at, :updated_at)"
                ),
                {
                    "id": uuid.uuid4().hex,
                    "tenant_id": client["tenant_id"],
                    "client_id": client["id"],
                    "user_id": user["id"],
                    "role": roles.get(user["role"], "employee"),
                    "is_active": True,
                    "created_at": now,
                    "updated_at": now,
                },
            )


def downgrade() -> None:
    op.drop_index("ix_workspace_membership_client_role", table_name="workspace_memberships")
    op.drop_index("ix_workspace_membership_tenant_user", table_name="workspace_memberships")
    op.drop_index("ix_workspace_memberships_user_id", table_name="workspace_memberships")
    op.drop_index("ix_workspace_memberships_client_id", table_name="workspace_memberships")
    op.drop_index("ix_workspace_memberships_tenant_id", table_name="workspace_memberships")
    op.drop_table("workspace_memberships")
