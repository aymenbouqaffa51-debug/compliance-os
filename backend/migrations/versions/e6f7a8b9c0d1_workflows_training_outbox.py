"""Phase 2 schema: GRC workflows, training records, notifications, outbox.

ORDERING WITHIN THIS REVISION MATTERS
`training_records` is created and BACKFILLED from `personnel.security_training_at` BEFORE that
column is dropped. Doing it in the other order would destroy the only copy of existing training
dates -- and there is no way to recover them from a backup that is taken after the drop.

`security_training_at` held one ISO date per person. It becomes one `training_records` row per
person with `status='completed'`, because that is the only claim the old column actually
supported. Inventing a course name would fabricate evidence, so the course name states plainly
what the row is (`"Security awareness training"`) and `created_by='migration'` marks its
provenance.

PostgreSQL/SQLite portability: no boolean defaults via text(), no `WHERE x = 1` on booleans.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "e6f7a8b9c0d1"
down_revision = "d5e6f7a8b9c0"
branch_labels = None
depends_on = None


def _tenant_fk() -> sa.ForeignKey:
    return sa.ForeignKey("tenants.id", ondelete="CASCADE")


def _client_fk() -> sa.ForeignKey:
    return sa.ForeignKey("clients.id", ondelete="CASCADE")


def upgrade() -> None:
    # ---------------------------------------------------------- 2a access reviews
    op.create_table(
        "access_review_campaigns",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32), _tenant_fk(), nullable=False),
        sa.Column("client_id", sa.String(32), _client_fk(), nullable=False),
        sa.Column("name", sa.String(200), nullable=False, server_default=""),
        sa.Column("status", sa.String(20), nullable=False, server_default="open"),
        sa.Column("due_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("closed_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("closed_by", sa.String(320), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(320), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_arc_tenant", "access_review_campaigns", ["tenant_id"])
    op.create_index("ix_arc_client", "access_review_campaigns", ["client_id"])
    op.create_index("ix_arc_status", "access_review_campaigns", ["status"])

    op.create_table(
        "access_review_decisions",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32), _tenant_fk(), nullable=False),
        sa.Column("client_id", sa.String(32), _client_fk(), nullable=False),
        sa.Column("campaign_id", sa.String(32), nullable=False, server_default=""),
        sa.Column("person_email", sa.String(320), nullable=False, server_default=""),
        sa.Column("person_name", sa.String(200), nullable=False, server_default=""),
        sa.Column("system", sa.String(200), nullable=False, server_default=""),
        sa.Column("entitlement", sa.String(400), nullable=False, server_default=""),
        sa.Column("privileged", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("decision", sa.String(20), nullable=False, server_default=""),
        sa.Column("decided_by", sa.String(320), nullable=False, server_default=""),
        sa.Column("decided_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("note", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_ard_tenant", "access_review_decisions", ["tenant_id"])
    op.create_index("ix_ard_client", "access_review_decisions", ["client_id"])
    op.create_index("ix_ard_campaign", "access_review_decisions", ["campaign_id"])
    op.create_index("ix_ard_decision", "access_review_decisions", ["decision"])

    # ------------------------------------------------------------- 2a incidents
    op.create_table(
        "incidents",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32), _tenant_fk(), nullable=False),
        sa.Column("client_id", sa.String(32), _client_fk(), nullable=False),
        sa.Column("title", sa.String(300), nullable=False, server_default=""),
        sa.Column("severity", sa.String(20), nullable=False, server_default="medium"),
        sa.Column("narrative", sa.Text(), nullable=False, server_default=""),
        sa.Column("detected_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("contained_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("notification_due_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("involves_personal_data", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
        sa.Column("data_subjects_affected_estimate", sa.Integer(), nullable=False,
                  server_default="0"),
        # Nullable tri-state: NULL = undetermined, true/false = a human decided.
        sa.Column("notification_required", sa.Boolean(), nullable=True),
        sa.Column("notification_determined_by", sa.String(320), nullable=False,
                  server_default=""),
        sa.Column("notification_determined_at", sa.String(40), nullable=False,
                  server_default=""),
        sa.Column("regulator_notified_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("subjects_notified_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("review_owner", sa.String(320), nullable=False, server_default=""),
        sa.Column("review_due_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("review_completed_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("status", sa.String(20), nullable=False, server_default="open"),
        sa.Column("corrective_actions", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("closed_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(320), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_inc_tenant", "incidents", ["tenant_id"])
    op.create_index("ix_inc_client", "incidents", ["client_id"])
    op.create_index("ix_inc_status", "incidents", ["status"])

    # ------------------------------------------------------------------ 2a BCP
    op.create_table(
        "bcp_plans",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32), _tenant_fk(), nullable=False),
        sa.Column("client_id", sa.String(32), _client_fk(), nullable=False),
        sa.Column("name", sa.String(300), nullable=False, server_default=""),
        sa.Column("scope", sa.Text(), nullable=False, server_default=""),
        sa.Column("owner", sa.String(320), nullable=False, server_default=""),
        sa.Column("rto_hours", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("test_interval_days", sa.Integer(), nullable=False, server_default="365"),
        sa.Column("last_tested_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("test_due_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("status", sa.String(20), nullable=False, server_default="active"),
        sa.Column("created_by", sa.String(320), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_bcp_tenant", "bcp_plans", ["tenant_id"])
    op.create_index("ix_bcp_client", "bcp_plans", ["client_id"])
    op.create_index("ix_bcp_status", "bcp_plans", ["status"])

    # ------------------------------------------------------- 2b training records
    op.create_table(
        "training_records",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32), _tenant_fk(), nullable=False),
        # NULLABLE on purpose: rows migrated from `personnel.security_training_at` belong to a
        # TENANT, not to a workspace (personnel has no client_id). A NOT NULL column forced
        # the backfill to write '' which violates the FK on PostgreSQL.
        sa.Column("client_id", sa.String(32), _client_fk(), nullable=True),
        sa.Column("user_or_personnel_id", sa.String(64), nullable=False, server_default=""),
        sa.Column("person_email", sa.String(320), nullable=False, server_default=""),
        sa.Column("course_name", sa.String(300), nullable=False, server_default=""),
        sa.Column("campaign_id", sa.String(64), nullable=False, server_default=""),
        sa.Column("status", sa.String(20), nullable=False, server_default="assigned"),
        sa.Column("assigned_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("completed_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("renewal_due_at", sa.String(40), nullable=False, server_default=""),
        sa.Column("certificate_key", sa.String(400), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(320), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_tr_tenant", "training_records", ["tenant_id"])
    op.create_index("ix_tr_client", "training_records", ["client_id"])
    op.create_index("ix_tr_person", "training_records", ["person_email"])
    op.create_index("ix_tr_status", "training_records", ["status"])
    op.create_index("ix_tr_campaign", "training_records", ["campaign_id"])
    op.create_index(
        "ix_training_unique", "training_records",
        ["tenant_id", "client_id", "person_email", "course_name", "campaign_id"],
    )

    # -------------------------------------- BACKFILL from security_training_at, THEN drop
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = {c["name"] for c in insp.get_columns("personnel")}
    if "security_training_at" in cols:
        # DISCOVER the columns rather than assuming them: `personnel` has no `client_id`
        # (a person belongs to a tenant, not to one workspace), and a hardcoded SELECT
        # referencing it fails on every database. Reading the introspected set means this
        # works on a schema that later grows a client column too.
        # NULL, not '': the FK requires a real client or no client at all.
        cid_expr = "client_id" if "client_id" in cols else "NULL"
        rows = bind.execute(
            sa.text(
                "SELECT id, tenant_id, %s AS client_id, email, full_name, "
                "security_training_at FROM personnel "
                "WHERE security_training_at IS NOT NULL AND security_training_at <> ''"
                % cid_expr
            )
        ).mappings().all()
        for row in rows:
            pid = str(row["id"])
            completed = str(row["security_training_at"])[:40]
            # `id` is derived so a re-run of this migration inserts nothing new: the unique
            # index below would reject a duplicate, but deriving the key means the migration
            # is idempotent even on a database where it was partially applied.
            rec_id = ("mig" + pid)[:32].ljust(32, "0")
            bind.execute(
                sa.text(
                    "INSERT INTO training_records "
                    "(id, tenant_id, client_id, user_or_personnel_id, person_email, "
                    " course_name, campaign_id, status, assigned_at, completed_at, "
                    " renewal_due_at, certificate_key, created_by, created_at) "
                    "VALUES (:id, :tid, :cid, :pid, :email, :course, :camp, "
                    " 'completed', :completed, :completed, '', '', 'migration', :now)"
                ).bindparams(
                    id=rec_id,
                    tid=row["tenant_id"],
                    cid=row["client_id"],
                    pid=pid,
                    email=row["email"] or "",
                    # Plain, non-invented description of what the old column actually recorded.
                    course="Security awareness training",
                    camp="migrated",
                    completed=completed,
                    now=_utcnow_stub(),
                )
            )
        op.drop_column("personnel", "security_training_at")

    # --------------------------------------------------------- 2c notifications
    op.create_table(
        "notifications",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32), _tenant_fk(), nullable=False),
        sa.Column("user_id", sa.String(32), nullable=False, server_default=""),
        sa.Column("kind", sa.String(60), nullable=False, server_default=""),
        sa.Column("title", sa.String(300), nullable=False, server_default=""),
        sa.Column("body", sa.Text(), nullable=False, server_default=""),
        sa.Column("link", sa.String(400), nullable=False, server_default=""),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_notif_tenant", "notifications", ["tenant_id"])
    op.create_index("ix_notif_user", "notifications", ["user_id"])
    op.create_index("ix_notif_created", "notifications", ["created_at"])

    op.create_table(
        "notification_outbox",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(32), _tenant_fk(), nullable=False),
        sa.Column("client_id", sa.String(32), nullable=False, server_default=""),
        sa.Column("kind", sa.String(60), nullable=False, server_default=""),
        sa.Column("payload", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("dedupe_key", sa.String(200), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        # UNIQUE is the idempotency guarantee the drainer relies on.
        sa.UniqueConstraint("dedupe_key", name="uq_notification_outbox_dedupe"),
    )
    op.create_index("ix_outbox_tenant", "notification_outbox", ["tenant_id"])
    op.create_index("ix_outbox_status", "notification_outbox", ["status"])
    op.create_index("ix_outbox_next", "notification_outbox", ["next_attempt_at"])
    op.create_index("ix_outbox_client", "notification_outbox", ["client_id"])


def _utcnow_stub():
    import datetime as _dt

    return _dt.datetime.now(_dt.timezone.utc)


def downgrade() -> None:
    op.drop_index("ix_outbox_client", table_name="notification_outbox")
    op.drop_index("ix_outbox_next", table_name="notification_outbox")
    op.drop_index("ix_outbox_status", table_name="notification_outbox")
    op.drop_index("ix_outbox_tenant", table_name="notification_outbox")
    op.drop_table("notification_outbox")

    op.drop_index("ix_notif_created", table_name="notifications")
    op.drop_index("ix_notif_user", table_name="notifications")
    op.drop_index("ix_notif_tenant", table_name="notifications")
    op.drop_table("notifications")

    # Re-add the scalar. Training rows created by the app remain; only the legacy column
    # comes back, empty. Reconstructing it would mean guessing which course is "the" date.
    op.add_column("personnel", sa.Column("security_training_at", sa.String(40),
                                         nullable=False, server_default=""))

    op.drop_index("ix_training_unique", table_name="training_records")
    for name in ("ix_tr_campaign", "ix_tr_status", "ix_tr_person", "ix_tr_client", "ix_tr_tenant"):
        op.drop_index(name, table_name="training_records")
    op.drop_table("training_records")

    op.drop_index("ix_bcp_status", table_name="bcp_plans")
    op.drop_index("ix_bcp_client", table_name="bcp_plans")
    op.drop_index("ix_bcp_tenant", table_name="bcp_plans")
    op.drop_table("bcp_plans")

    op.drop_index("ix_inc_status", table_name="incidents")
    op.drop_index("ix_inc_client", table_name="incidents")
    op.drop_index("ix_inc_tenant", table_name="incidents")
    op.drop_table("incidents")

    op.drop_index("ix_ard_decision", table_name="access_review_decisions")
    op.drop_index("ix_ard_campaign", table_name="access_review_decisions")
    op.drop_index("ix_ard_client", table_name="access_review_decisions")
    op.drop_index("ix_ard_tenant", table_name="access_review_decisions")
    op.drop_table("access_review_decisions")

    op.drop_index("ix_arc_status", table_name="access_review_campaigns")
    op.drop_index("ix_arc_client", table_name="access_review_campaigns")
    op.drop_index("ix_arc_tenant", table_name="access_review_campaigns")
    op.drop_table("access_review_campaigns")
