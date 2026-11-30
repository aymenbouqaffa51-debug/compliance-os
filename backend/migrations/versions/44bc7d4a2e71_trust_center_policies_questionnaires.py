"""trust centre, policy register, questionnaire campaigns and answers

Revision ID: 44bc7d4a2e71
Revises: b7c21f9a4d10
Create Date: 2026-11-23 14:01:59.654843

Four tables behind ``routers/trust_center.py``, ``routers/policies_api.py`` and
``routers/questionnaires_api.py``.

Created here rather than left to ``create_all`` because ``main._apply_schema``
prefers Alembic whenever ``backend/alembic.ini`` exists: a table only
``create_all`` knows about would never appear on an instance whose database was
built from migrations.

ON THE ONE THING THIS REVISION DOES NOT DO
------------------------------------------
``alembic revision --autogenerate`` also wanted to change ``monitor_runs.score``
from DOUBLE to Float. That is pre-existing drift (SQLite reflects a ``Float()``
column back as DOUBLE), it belongs to the monitoring module rather than to these
surfaces, and an unrequested type change on a column holding live scores is not
something to slip into an unrelated migration. It is left alone deliberately; a
future migration that owns that table should carry it.

CONVENTIONS
-----------
``tenant_id`` with ``ON DELETE CASCADE`` on every table: the routers filter by
tenant, and that filter is only as trustworthy as the column being present.
``questionnaire_answers`` cascades from ``questionnaire_campaigns`` as well, so
deleting a questionnaire cannot leave orphan answers that no query would ever
surface.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '44bc7d4a2e71'
down_revision: Union[str, None] = 'b7c21f9a4d10'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # ------------------------------------------------------ policy register
    op.create_table(
        'policy_register',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('client_id', sa.String(length=32), nullable=False),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('category', sa.String(length=30), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('owner', sa.String(length=200), nullable=False),
        sa.Column('approved_by', sa.String(length=200), nullable=False),
        sa.Column('approved_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('review_due', sa.String(length=20), nullable=False),
        sa.Column('framework_refs', sa.Text(), nullable=False),
        sa.Column('body_md', sa.Text(), nullable=False),
        sa.Column('published', sa.Boolean(), nullable=False),
        sa.Column('published_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('policy_register', schema=None) as batch_op:
        batch_op.create_index('ix_policy_client_status', ['client_id', 'status'], unique=False)
        batch_op.create_index(batch_op.f('ix_policy_register_client_id'), ['client_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_policy_register_tenant_id'), ['tenant_id'], unique=False)

    # --------------------------------------------------- questionnaire list
    op.create_table(
        'questionnaire_campaigns',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('client_id', sa.String(length=32), nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('customer', sa.String(length=255), nullable=False),
        sa.Column('due_date', sa.String(length=20), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('framework_hint', sa.String(length=80), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('questionnaire_campaigns', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_questionnaire_campaigns_client_id'), ['client_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_questionnaire_campaigns_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index('ix_questionnaire_client_status', ['client_id', 'status'], unique=False)

    # ------------------------------------------------------- subprocessors
    op.create_table(
        'subprocessors',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('client_id', sa.String(length=32), nullable=False),
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('country', sa.String(length=80), nullable=False),
        sa.Column('category', sa.String(length=60), nullable=False),
        sa.Column('purpose', sa.String(length=200), nullable=False),
        sa.Column('active', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('client_id', 'name', name='uq_subprocessor_name'),
    )
    with op.batch_alter_table('subprocessors', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_subprocessors_client_id'), ['client_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_subprocessors_tenant_id'), ['tenant_id'], unique=False)

    # ------------------------------------------------------- trust centre
    op.create_table(
        'trust_center_configs',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('client_id', sa.String(length=32), nullable=False),
        sa.Column('slug', sa.String(length=80), nullable=False),
        sa.Column('headline', sa.String(length=200), nullable=False),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('contact_email', sa.String(length=320), nullable=False),
        sa.Column('show_frameworks', sa.Boolean(), nullable=False),
        sa.Column('show_controls_count', sa.Boolean(), nullable=False),
        sa.Column('show_evidence_categories', sa.Boolean(), nullable=False),
        sa.Column('show_policies', sa.Boolean(), nullable=False),
        sa.Column('show_subprocessors', sa.Boolean(), nullable=False),
        sa.Column('show_uptime', sa.Boolean(), nullable=False),
        sa.Column('published', sa.Boolean(), nullable=False),
        sa.Column('verify_token', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('client_id', name='uq_trust_center_client'),
        sa.UniqueConstraint('slug', name='uq_trust_center_slug'),
    )
    with op.batch_alter_table('trust_center_configs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_trust_center_configs_client_id'), ['client_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_trust_center_configs_slug'), ['slug'], unique=False)
        batch_op.create_index(batch_op.f('ix_trust_center_configs_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_trust_center_configs_verify_token'), ['verify_token'], unique=False)

    # ---------------------------------------------------- questionnaire answers
    op.create_table(
        'questionnaire_answers',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('tenant_id', sa.String(length=32), nullable=False),
        sa.Column('client_id', sa.String(length=32), nullable=False),
        sa.Column('questionnaire_id', sa.String(length=32), nullable=False),
        sa.Column('question', sa.Text(), nullable=False),
        sa.Column('answer_md', sa.Text(), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('framework_refs', sa.Text(), nullable=False),
        sa.Column('control_refs', sa.Text(), nullable=False),
        sa.Column('evidence_note', sa.Text(), nullable=False),
        sa.Column('position', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['client_id'], ['clients.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['questionnaire_id'], ['questionnaire_campaigns.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('questionnaire_answers', schema=None) as batch_op:
        batch_op.create_index('ix_answer_questionnaire', ['questionnaire_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_questionnaire_answers_client_id'), ['client_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_questionnaire_answers_tenant_id'), ['tenant_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('questionnaire_answers', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_questionnaire_answers_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_questionnaire_answers_client_id'))
        batch_op.drop_index('ix_answer_questionnaire')
    op.drop_table('questionnaire_answers')

    with op.batch_alter_table('trust_center_configs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_trust_center_configs_verify_token'))
        batch_op.drop_index(batch_op.f('ix_trust_center_configs_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_trust_center_configs_slug'))
        batch_op.drop_index(batch_op.f('ix_trust_center_configs_client_id'))
    op.drop_table('trust_center_configs')

    with op.batch_alter_table('subprocessors', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_subprocessors_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_subprocessors_client_id'))
    op.drop_table('subprocessors')

    with op.batch_alter_table('questionnaire_campaigns', schema=None) as batch_op:
        batch_op.drop_index('ix_questionnaire_client_status')
        batch_op.drop_index(batch_op.f('ix_questionnaire_campaigns_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_questionnaire_campaigns_client_id'))
    op.drop_table('questionnaire_campaigns')

    with op.batch_alter_table('policy_register', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_policy_register_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_policy_register_client_id'))
        batch_op.drop_index('ix_policy_client_status')
    op.drop_table('policy_register')
