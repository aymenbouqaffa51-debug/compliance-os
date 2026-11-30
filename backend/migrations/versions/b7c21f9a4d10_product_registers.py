"""product registers: vendors, risks, personnel, commitments, ai systems

Revision ID: b7c21f9a4d10
Revises: ecf7319e358b
Create Date: 2026-11-23 13:50:00.000000

Five new tenant-scoped registers behind ``routers/product.py``. They are created
here rather than left to ``create_all`` because the app prefers Alembic whenever
``backend/alembic.ini`` exists: a table that only ``create_all`` knows about would
never appear on an instance whose database was built by migrations.

Every table carries ``tenant_id`` with ``ON DELETE CASCADE`` to ``tenants.id`` --
a deleted tenant must not leave orphan registers behind, and the router's
tenant filter is only as good as the column being there.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'b7c21f9a4d10'
down_revision: Union[str, None] = 'ecf7319e358b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'vendors',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('category', sa.String(length=40), nullable=False),
        sa.Column('criticality', sa.String(length=20), nullable=False),
        sa.Column('data_access', sa.String(length=20), nullable=False),
        sa.Column('country', sa.String(length=80), nullable=False),
        sa.Column('dpa_signed', sa.Boolean(), nullable=False),
        sa.Column('dpa_ref', sa.String(length=200), nullable=False),
        sa.Column('security_review_at', sa.String(length=40), nullable=False),
        sa.Column('review_due', sa.String(length=40), nullable=False),
        sa.Column('risk_score', sa.Integer(), nullable=False),
        sa.Column('status', sa.String(length=30), nullable=False),
        sa.Column('notes', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'name', name='uq_vendor_name'),
    )
    with op.batch_alter_table('vendors', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_vendors_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index('ix_vendor_tenant_status', ['tenant_id', 'status'], unique=False)

    op.create_table(
        'risks',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('category', sa.String(length=60), nullable=False),
        sa.Column('likelihood', sa.Integer(), nullable=False),
        sa.Column('impact', sa.Integer(), nullable=False),
        sa.Column('inherent_score', sa.Integer(), nullable=False),
        sa.Column('controls', sa.Text(), nullable=False),
        sa.Column('residual_likelihood', sa.Integer(), nullable=False),
        sa.Column('residual_impact', sa.Integer(), nullable=False),
        sa.Column('residual_score', sa.Integer(), nullable=False),
        sa.Column('owner', sa.String(length=160), nullable=False),
        sa.Column('status', sa.String(length=30), nullable=False),
        sa.Column('due', sa.String(length=40), nullable=False),
        sa.Column('acceptance_reason', sa.Text(), nullable=False),
        sa.Column('framework_refs', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('risks', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_risks_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index('ix_risk_tenant_status', ['tenant_id', 'status'], unique=False)

    op.create_table(
        'personnel',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('full_name', sa.String(length=200), nullable=False),
        sa.Column('email', sa.String(length=320), nullable=False),
        sa.Column('role', sa.String(length=160), nullable=False),
        sa.Column('department', sa.String(length=120), nullable=False),
        sa.Column('employment', sa.String(length=20), nullable=False),
        sa.Column('start_date', sa.String(length=40), nullable=False),
        sa.Column('end_date', sa.String(length=40), nullable=False),
        sa.Column('security_training_at', sa.String(length=40), nullable=False),
        sa.Column('background_check', sa.Boolean(), nullable=False),
        sa.Column('mfa_enabled', sa.Boolean(), nullable=False),
        sa.Column('access_review_at', sa.String(length=40), nullable=False),
        sa.Column('privileged', sa.Boolean(), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('notes', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'email', name='uq_personnel_email'),
    )
    with op.batch_alter_table('personnel', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_personnel_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index('ix_personnel_tenant_status', ['tenant_id', 'status'], unique=False)

    op.create_table(
        'commitments',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('customer_name', sa.String(length=255), nullable=False),
        sa.Column('commitment', sa.Text(), nullable=False),
        sa.Column('source', sa.String(length=30), nullable=False),
        sa.Column('due_date', sa.String(length=40), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('framework_refs', sa.Text(), nullable=False),
        sa.Column('evidence_note', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('commitments', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_commitments_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index('ix_commitment_tenant_status', ['tenant_id', 'status'], unique=False)

    op.create_table(
        'ai_systems',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('purpose', sa.Text(), nullable=False),
        sa.Column('vendor', sa.String(length=200), nullable=False),
        sa.Column('risk_class', sa.String(length=20), nullable=False),
        sa.Column('annex_iii', sa.Boolean(), nullable=False),
        sa.Column('human_oversight', sa.Boolean(), nullable=False),
        sa.Column('data_used', sa.Text(), nullable=False),
        sa.Column('model_ref', sa.String(length=200), nullable=False),
        sa.Column('deployed', sa.Boolean(), nullable=False),
        sa.Column('assessment_at', sa.String(length=40), nullable=False),
        sa.Column('notes', sa.Text(), nullable=False),
        sa.Column('prohibition_review', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('ai_systems', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_ai_systems_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index('ix_ai_system_tenant_class', ['tenant_id', 'risk_class'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('ai_systems', schema=None) as batch_op:
        batch_op.drop_index('ix_ai_system_tenant_class')
        batch_op.drop_index(batch_op.f('ix_ai_systems_tenant_id'))
    op.drop_table('ai_systems')

    with op.batch_alter_table('commitments', schema=None) as batch_op:
        batch_op.drop_index('ix_commitment_tenant_status')
        batch_op.drop_index(batch_op.f('ix_commitments_tenant_id'))
    op.drop_table('commitments')

    with op.batch_alter_table('personnel', schema=None) as batch_op:
        batch_op.drop_index('ix_personnel_tenant_status')
        batch_op.drop_index(batch_op.f('ix_personnel_tenant_id'))
    op.drop_table('personnel')

    with op.batch_alter_table('risks', schema=None) as batch_op:
        batch_op.drop_index('ix_risk_tenant_status')
        batch_op.drop_index(batch_op.f('ix_risks_tenant_id'))
    op.drop_table('risks')

    with op.batch_alter_table('vendors', schema=None) as batch_op:
        batch_op.drop_index('ix_vendor_tenant_status')
        batch_op.drop_index(batch_op.f('ix_vendors_tenant_id'))
    op.drop_table('vendors')
