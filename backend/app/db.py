"""Database session management.

Default is SQLite so the platform runs on a laptop with zero configuration;
set DATABASE_URL to a PostgreSQL DSN in production. Nothing else changes.
"""

from __future__ import annotations

import os

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DATABASE_URL = os.environ.get("DATABASE_URL", "")
if not DATABASE_URL:
    _default_path = os.environ.get(
        "COMPLIANCE_DB", os.path.join(os.path.expanduser("~"), "compliance-os.db")
    )
    DATABASE_URL = "sqlite:///" + _default_path

# pool_pre_ping keeps a long-lived worker honest after a DB restart.
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

# Pool sizing is a correctness setting here, not tuning.
#
# The defaults are pool_size=5, max_overflow=10, pool_timeout=30 -- i.e. at most 15
# concurrent checkouts, then a 30-second BLOCK before SQLAlchemy raises
# `TimeoutError: QueuePool limit ... connection timed out`. That exception is
# raised inside a FastAPI dependency (`get_principal` reads the User row), so it
# happens before the route body runs. With a 30s wait per queued request, a burst
# of slow handlers held connections far longer than the client's patience: the
# Next.js rewrite proxy gave up at its own timeout and the browser saw
# `socket hang up` / ECONNRESET, while the backend eventually answered 500. A slow
# status endpoint therefore presented as a network fault.
#
# Two changes make the failure mode honest:
#   * a much larger ceiling, so a normal burst never queues at all;
#   * pool_timeout=5, so if it *does* queue the request fails in 5s with a clear
#     error instead of hanging for 30s and being reported as a reset.
#
# SQLite needs no real concurrency limit and every connection is cheap, so it gets
# the large pool with a generous overflow. A server DB gets a bigger base pool too,
# because this app is sync-route heavy and each in-flight request wants a
# connection.
_is_sqlite = DATABASE_URL.startswith("sqlite")
_pool_kwargs = (
    {"pool_size": 20, "max_overflow": 40, "pool_timeout": 5}
    if _is_sqlite
    else {"pool_size": 20, "max_overflow": 40, "pool_timeout": 5, "pool_recycle": 1800}
)

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    connect_args=connect_args,
    future=True,
    **_pool_kwargs,
)

if DATABASE_URL.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.close()

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


class Base(DeclarativeBase):
    pass


def set_tenant_context(db, tenant_id: str) -> None:
    """Bind the connection's RLS tenant for this request (PostgreSQL only).

    `SET LOCAL` is scoped to the current transaction, so the value cannot leak to the next
    request that reuses a pooled connection. Every read inside the request then matches the
    database policy installed by migration `b7c8d9e0f1a2`.

    No-ops on SQLite, where the application predicates are the only gate.
    """
    if db.bind is None or db.bind.dialect.name != "postgresql":
        return
    from sqlalchemy import text as _text

    db.execute(_text("SELECT set_config('app.current_tenant_id', :tid, true)"),
               {"tid": tenant_id or ""})


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def register_all_models() -> None:
    """Import every model module so its mappers and tables are registered.

    WHY THIS IS A FUNCTION AND NOT FOUR IMPORTS INSIDE init_db()
    -----------------------------------------------------------
    There are now more than three model modules, and alembic's `env.py` needs the SAME
    set as the application. It previously imported them itself, which meant a module
    added here and forgotten there produced an autogenerate diff that wanted to DROP a
    table the app was actively using -- the worst possible failure mode for a schema
    tool. One list, imported by both, cannot drift.

    A new model module is registered by adding ONE line here.
    """
    from . import (
        models,  # noqa: F401  (core tenancy, evidence, audit chain)
        models_billing,  # noqa: F401  (subscriptions and durable webhook event ledger)
        models_identity,  # noqa: F401  (SSO, SCIM, login states)
        models_product,  # noqa: F401  (vendors, risks, personnel, commitments, AI systems)
        models_surfaces,  # noqa: F401  (trust centre, policies, questionnaires)
        models_workflows,  # noqa: F401  (access reviews, incidents, BCP, training,
        #                                   notifications, outbox)
    )


def init_db() -> None:
    register_all_models()
    Base.metadata.create_all(bind=engine)
    _ensure_sqlite_columns()


def _ensure_sqlite_columns() -> None:
    """Add columns introduced after an existing SQLite database was created.

    ``create_all`` creates missing tables but intentionally does not alter existing
    ones. SQLite deployments therefore need this small, idempotent compatibility
    migration until they have all been moved onto the Alembic chain. The definitions
    below are deliberately limited to additive, non-destructive columns with defaults;
    PostgreSQL remains exclusively managed by Alembic.
    """
    if engine.dialect.name != "sqlite":
        return

    additions = {
        "personnel": {
            "security_training_at": "VARCHAR(40) NOT NULL DEFAULT ''",
        },
        "scan_findings": {
            "evidence": "TEXT NOT NULL DEFAULT '{}'",
            "remediation": "TEXT NOT NULL DEFAULT ''",
        },
        "trust_document_requests": {
            "claim_token_hash": "VARCHAR(64) NOT NULL DEFAULT ''",
        },
        "users": {
            "totp_pending_secret": "TEXT NOT NULL DEFAULT ''",
            "totp_counter_secret_tag": "VARCHAR(32) NOT NULL DEFAULT ''",
        },
        # Continuous-scheduler cadence. Default `manual`, so an existing workspace is
        # never silently switched onto a schedule by an upgrade.
        "clients": {
            "monitor_cadence": "VARCHAR(16) NOT NULL DEFAULT 'manual'",
        },
    }

    with engine.begin() as connection:
        inspector = inspect(connection)
        tables = set(inspector.get_table_names())
        for table, columns in additions.items():
            if table not in tables:
                continue
            existing = {column["name"] for column in inspector.get_columns(table)}
            for column, definition in columns.items():
                if column in existing:
                    continue
                # Identifiers come only from the fixed migration map above.
                connection.execute(text(
                    f'ALTER TABLE "{table}" ADD COLUMN "{column}" {definition}'
                ))
                existing.add(column)
