"""Row-Level Security on every tenant-scoped table (FIND-06).

WHY THIS EXISTS
---------------
Isolation was enforced ONLY by SQLAlchemy predicates (`WHERE tenant_id = ...` in
`get_client_or_404` and friends). That is correct in the ORM, but it is a single layer: one
future endpoint, one raw `text()` query, one `select()` written without the predicate, and a
customer reads another customer's rows. For hospital and government buyers the containment
must survive application mistakes, which is what a database policy is for.

THE CONTRACT
------------
`get_db()` sets `app.current_tenant_id` for the duration of each request. The policies below
compare `tenant_id` against that setting. `current_setting('app.current_tenant_id', true)`
returns NULL rather than raising when it was never set, which matters for migrations,
`alembic`, the worker and the test-suite: those run without a tenant, and a policy that threw
would break them. When the setting is absent the predicate is `IS NULL`, so a scoped table is
readable only when the caller explicitly declared a tenant -- but `FORCE` is deliberately NOT
used, so the table OWNER (migrations, seed scripts) keeps full access.

ROLLBACK
--------
`downgrade()` drops every policy it created and resets the flag. It is safe to run repeatedly:
policy creation is guarded and the helper is idempotent.

Revision ID: b7c8d9e0f1a2
Revises: f2a3b4c5d6e7
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "b7c8d9e0f1a2"
down_revision = "f2a3b4c5d6e7"
branch_labels = None
depends_on = None

#: Every table that carries a tenant_id at the time of this revision. Generated from the ORM
#: metadata and then frozen here on purpose: a migration must describe what it did, not what
#: the models happen to look like when it is later replayed. `tests/test_rls_coverage.py`
#: asserts this list still matches the models, so a new tenant table cannot be forgotten.
TENANT_TABLES = [
    "access_review_campaigns", "access_review_decisions", "ai_action_proposals",
    "ai_conversations", "ai_messages", "ai_systems", "api_keys", "audit_comments",
    "audit_logs", "audit_packages", "auditor_sessions", "auditor_shares", "bcp_plans",
    "billing_invoices", "check_schedule_state", "clients", "commitments", "control_states",
    "custom_framework_control_states", "custom_frameworks", "custom_templates",
    "cve_exposures", "drift_alert_channels", "engagements", "enterprise_approval_events",
    "evidence", "evidence_requests", "incidents", "integration_credentials",
    "invoice_requests", "monitor_runs", "nda_acceptances", "notification_outbox",
    "notifications", "offensive_findings", "pbc_requests", "personnel",
    "policy_acknowledgements", "policy_documents", "policy_register",
    "processed_stripe_events", "product_events", "questionnaire_answers",
    "questionnaire_campaigns", "questionnaires", "risks", "saml_assertion_replays",
    "scan_findings", "scan_runs", "scim_events", "scim_group_mappings", "scim_tokens",
    "security_review_engagements", "security_review_retests", "sso_configurations",
    "sso_login_states", "subprocessors", "tenant_subscriptions", "tester_profiles",
    "training_records", "trust_access_requests", "trust_center_configs",
    "trust_document_requests", "trust_documents", "user_sessions", "users", "vendors",
    "verified_assets", "workspace_memberships",
]

POLICY_NAME = "tenant_isolation"


def _policy_predicate(table: str) -> str:
    """The USING/WITH CHECK clause for one table.

    An absent setting yields NULL, and NULL comparisons are never true, so a request that
    never declared a tenant sees nothing in a scoped table. That is the fail-closed direction.
    """
    return (
        "tenant_id IS NOT NULL AND tenant_id = "
        "current_setting('app.current_tenant_id', true)"
    )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        # SQLite has no policies; the application-level predicates remain the only gate there
        # and the API test-suite still proves isolation end-to-end on it.
        return

    for table in TENANT_TABLES:
        op.execute(sa.text(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY'))
        op.execute(sa.text(f'DROP POLICY IF EXISTS "{POLICY_NAME}" ON "{table}"'))
        predicate = _policy_predicate(table)
        op.execute(sa.text(
            f'CREATE POLICY "{POLICY_NAME}" ON "{table}" '
            f"FOR ALL USING ({predicate}) WITH CHECK ({predicate})"
        ))


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    for table in TENANT_TABLES:
        op.execute(sa.text(f'DROP POLICY IF EXISTS "{POLICY_NAME}" ON "{table}"'))
        op.execute(sa.text(f'ALTER TABLE "{table}" DISABLE ROW LEVEL SECURITY'))
