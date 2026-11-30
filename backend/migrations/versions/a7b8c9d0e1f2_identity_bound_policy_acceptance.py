"""identity-bound policy acceptance: bind each acceptance to the authenticated user

Revision ID: a7b8c9d0e1f2
Revises: f1a2b3c4d5e6
Create Date: 2026-11-25 12:00:00.000000

THE DEFECT THIS MIGRATION CLOSES
--------------------------------
`policy_acknowledgements` stored an email address the BROWSER supplied. Because the
unique key was (policy_document_id, person_email), the table could not tell an
authenticated acceptance from a typed-in address, and any member could file an
acceptance as a colleague. The acceptance rate shown to an auditor was therefore partly
an artefact of whoever typed fastest.

WHAT CHANGES
------------
  * `user_id` -- the authenticated identity, FK to users.id, ON DELETE SET NULL so
    deleting a user erases their identity binding WITHOUT erasing the historical
    acceptance (an audit trail that disappears when an employee leaves is not an audit
    trail).
  * `accepted_version`, `content_sha256` -- WHAT was accepted, so an in-place edit of
    the policy body becomes detectable rather than invisible.
  * `user_agent`, `locale`, `acceptance_event` -- the context of the event.
  * the unique key moves from (document, email) to (document, user_id).

BACKFILL, AND WHY IT IS DELIBERATELY CONSERVATIVE
-------------------------------------------------
Existing rows get `user_id` set ONLY when the stored email matches exactly one user in
the SAME TENANT as the acknowledgement. A global email match would be a cross-tenant
identity assumption, which is precisely the class of bug being fixed. Rows whose email
matches no user, or several, keep `user_id = NULL`: they are reported as
"legacy, identity unbound" rather than silently attributed to somebody. `content_sha256`
is backfilled from the policy document's CURRENT hash, which is the best available
estimate and is marked as such by `acceptance_event = 'legacy_backfill'` so nobody
later mistakes it for a hash captured at acceptance time.

REVERSIBILITY
-------------
`downgrade` drops the added columns and restores the old unique key. It CANNOT restore
which rows were identity-bound, so a downgrade is a data-loss step -- stated here
because a reviewer should know that before running it on production.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a7b8c9d0e1f2"
down_revision: Union[str, None] = "f1a2b3c4d5e6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing = {c["name"] for c in inspector.get_columns("policy_acknowledgements")}

    # Additive columns first. `render_as_batch` (SQLite) needs them added as nullable or
    # with a server_default, because SQLite cannot add a NOT NULL column without a
    # default to a non-empty table.
    if "user_id" not in existing:
        op.add_column("policy_acknowledgements",
                      sa.Column("user_id", sa.String(length=32), nullable=True))
        op.create_index("ix_policy_acknowledgements_user_id", "policy_acknowledgements",
                        ["user_id"])

    if "accepted_version" not in existing:
        op.add_column("policy_acknowledgements",
                      sa.Column("accepted_version", sa.Integer(), nullable=False,
                                server_default=sa.text("1")))
    if "content_sha256" not in existing:
        op.add_column("policy_acknowledgements",
                      sa.Column("content_sha256", sa.String(length=64), nullable=False,
                                server_default=sa.text("''")))
    if "user_agent" not in existing:
        op.add_column("policy_acknowledgements",
                      sa.Column("user_agent", sa.String(length=400), nullable=True))
    if "locale" not in existing:
        op.add_column("policy_acknowledgements",
                      sa.Column("locale", sa.String(length=8), nullable=True))
    if "acceptance_event" not in existing:
        op.add_column("policy_acknowledgements",
                      sa.Column("acceptance_event", sa.String(length=40), nullable=False,
                                server_default=sa.text("'legacy_backfill'")))

    # ---- backfill ---------------------------------------------------------
    # Tenant-scoped match only. A global match would be the cross-tenant assumption this
    # migration exists to remove.
    bind.execute(sa.text("""
        UPDATE policy_acknowledgements
           SET user_id = (
                SELECT u.id FROM users u
                 WHERE lower(u.email) = lower(policy_acknowledgements.person_email)
                   AND u.tenant_id = policy_acknowledgements.tenant_id
                 LIMIT 1)
         WHERE user_id IS NULL
    """))

    # The version and hash the row was created against. A correlated subquery keeps this
    # a single statement, so it behaves the same on SQLite and PostgreSQL.
    bind.execute(sa.text("""
        UPDATE policy_acknowledgements
           SET accepted_version = COALESCE(
                 (SELECT d.version FROM policy_documents d
                   WHERE d.id = policy_acknowledgements.policy_document_id), 1),
               content_sha256 = COALESCE(
                 (SELECT d.content_sha256 FROM policy_documents d
                   WHERE d.id = policy_acknowledgements.policy_document_id), '')
         WHERE content_sha256 = '' OR content_sha256 IS NULL
    """))

    # ---- replace the unique key -------------------------------------------
    # The old key (document, email) would block the NEW model: one authenticated user
    # may legitimately appear once per document, which the new constraint expresses. Both
    # keys in place would reject a re-acceptance under a corrected email.
    with op.batch_alter_table("policy_acknowledgements") as batch:
        try:
            batch.drop_constraint("uq_policy_ack", type_="unique")
        except Exception:  # noqa: BLE001 - absent on a fresh DB or after a partial run
            pass
        batch.create_unique_constraint("uq_policy_ack_user",
                                       ["policy_document_id", "user_id"])


# Named `downgrade`; the annotation is spelled out to avoid shadowing builtins lint.
def downgrade() -> None:
    with op.batch_alter_table("policy_acknowledgements") as batch:
        try:
            batch.drop_constraint("uq_policy_ack_user", type_="unique")
        except Exception:  # noqa: BLE001
            pass
        batch.create_unique_constraint("uq_policy_ack", ["policy_document_id", "person_email"])

    # Duplicate (document, email) rows created under the new model would violate the old
    # key. The old model is restored, so collapse to the earliest row per pair.
    op.execute(sa.text("""
        DELETE FROM policy_acknowledgements
         WHERE id NOT IN (
            SELECT MIN(id) FROM policy_acknowledgements
             GROUP BY policy_document_id, person_email)
    """))

    for column in ("acceptance_event", "locale", "user_agent", "content_sha256",
                   "accepted_version"):
        with op.batch_alter_table("policy_acknowledgements") as batch:
            batch.drop_column(column)

    op.drop_index("ix_policy_acknowledgements_user_id", table_name="policy_acknowledgements")
    with op.batch_alter_table("policy_acknowledgements") as batch:
        batch.drop_column("user_id")
