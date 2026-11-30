"""The demo seed must produce a workspace an evaluator can actually sign into.

Why this test exists
--------------------
`scripts/seed_demo.py` is the first thing a reviewer runs, and the failure it has
to survive is specific: an evaluator who previously enrolled 2FA on the demo
account, or a `--reset` run that leaves the old TOTP seed behind, produces an
account that asks for a six-digit code nobody has. The documented password then
"does not work", which looks like a broken login rather than a stale second
factor.

So this test asserts the three things that make the demo reproducible:

  1. the seed runs into a scratch database and populates real tables;
  2. the demo user's password verifies AND `totp_enabled` is false with an empty
     secret -- i.e. the login path will not demand a code;
  3. running `--reset` twice does not crash and does not fork the workspace into
     two tenants.

The script is imported as a module and its `main()` is driven with argv, against a
`COMPLIANCE_DB` set before `app.db` is imported. That ordering matters: `app/db.py`
builds its engine at import time, so a later env change would leave the script
writing to the developer's own database -- a test that passes while testing the
wrong file.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


# The child-process environment for the CURRENT test. Populated by `scratch_db` and
# consumed by `_run_seed`; cleared at the start of each test so one test cannot inherit
# another's database path.
_SEED_ENV: dict[str, str] = {}


@pytest.fixture()
def scratch_db(tmp_path):
    """A database path unique to this test, used only by the seed SUBPROCESS.

    The env is built here and handed to the child process, never applied to this
    interpreter -- so `app.db` in THIS process is untouched and the API suite keeps
    the engine its own conftest built.
    """
    db_path = tmp_path / "demo-seed.db"
    env = dict(os.environ)
    env["COMPLIANCE_DB"] = str(db_path)
    env["COMPLIANCE_JWT_SECRET"] = "seed-test-secret-not-for-deployment"
    env["COMPLIANCE_SECRET_KEY"] = (
        "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM="
    )
    # Keep the child importable from the repo root without inheriting a caller's
    # PYTHONPATH that might point at a different checkout.
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    _SEED_ENV.clear()
    _SEED_ENV.update(env)
    return db_path


def _run_seed(scratch_db, *argv):
    """Run `scripts/seed_demo.py` as a SUBPROCESS and return its exit status.

    Deliberately not an in-process `main()` call: importing the script executes
    `app.db`, whose engine is module-level and built at import time. The previous
    implementation purged `sys.modules["app*"]` to force a rebuild, which silently
    broke any already-imported API test module. A subprocess has its own module
    table, so the isolation is real rather than simulated.
    """
    env = dict(_SEED_ENV)
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "seed_demo.py"), *argv],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=180,
    )
    # Surface the child's output on failure: a bare non-zero status tells the next
    # person nothing about WHY the seed broke.
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout[-4000:])
        sys.stderr.write(proc.stderr[-4000:])
    return proc.returncode


def _read_user(scratch_db):
    """Read the demo row straight from SQLite, bypassing the ORM identity map."""
    import sqlite3

    conn = sqlite3.connect(str(scratch_db))
    try:
        row = conn.execute(
            "select id, tenant_id, email, password_hash, totp_enabled, totp_secret "
            "from users where email = ?",
            ("demo@kratossec.example",),
        ).fetchone()
        return row
    finally:
        conn.close()


def _count(scratch_db, table):
    import sqlite3

    conn = sqlite3.connect(str(scratch_db))
    try:
        return conn.execute("select count(*) from %s" % table).fetchone()[0]
    finally:
        conn.close()


def test_seed_populates_the_workspace(scratch_db):
    assert _run_seed(scratch_db) == 0

    # One workspace, with control states across several frameworks.
    assert _count(scratch_db, "tenants") == 1
    assert _count(scratch_db, "clients") == 1
    assert _count(scratch_db, "control_states") > 200
    assert _count(scratch_db, "workspace_memberships") == 1

    # The dashboards read these; an empty table is an empty state, not a demo.
    for table in ("monitor_runs", "cve_exposures", "scan_findings", "evidence",
                  "vendors", "risks", "personnel", "commitments", "ai_systems",
                  "policy_documents", "policy_acknowledgements",
                  "questionnaire_campaigns", "subprocessors", "audit_logs"):
        assert _count(scratch_db, table) > 0, "seed left %s empty" % table

    framework_count = None
    import sqlite3

    conn = sqlite3.connect(str(scratch_db))
    try:
        framework_count = conn.execute(
            "select count(distinct framework_id) from control_states"
        ).fetchone()[0]
    finally:
        conn.close()
    assert framework_count >= 8, "expected the eight assessed frameworks, got %s" % framework_count


def test_demo_login_works_with_totp_disabled(scratch_db):
    """The whole point: the documented password signs in without a code."""
    assert _run_seed(scratch_db) == 0

    row = _read_user(scratch_db)
    assert row is not None, "the demo user was not created"
    _id, _tenant_id, email, password_hash, totp_enabled, totp_secret = row
    assert email == "demo@kratossec.example"

    # Assert on the two conditions the LOGIN HANDLER branches on, not on a guess:
    # routers/auth.py raises 401 "TOTP code required" only when totp_enabled is
    # true, so a false flag with an empty secret is a password-only login.
    assert bool(totp_enabled) is False, "totp_enabled must be 0 or login demands a code"
    assert (totp_secret or "") == "", "a leftover secret re-enables the TOTP branch"

    from app import security

    assert security.verify_password("demo-password-1234", password_hash) is True
    assert security.verify_password("wrong-password-1234", password_hash) is False


def test_reset_clears_totp_and_does_not_duplicate_the_tenant(
    scratch_db
):
    """A second `--reset` must repair 2FA and must not fork the workspace."""
    assert _run_seed(scratch_db) == 0

    # Simulate a reviewer who enrolled a second factor on the demo account.
    import sqlite3

    conn = sqlite3.connect(str(scratch_db))
    try:
        conn.execute(
            "update users set totp_enabled = 1, totp_secret = ?, "
            "totp_recovery_hashes = ? where email = ?",
            ("gAAAAA-fake-fernet-token", "hash:a,hash:b", "demo@kratossec.example"),
        )
        conn.commit()
    finally:
        conn.close()

    assert _read_user(scratch_db)[4] == 1

    assert _run_seed(scratch_db, "--reset") == 0
    assert _run_seed(scratch_db, "--reset") == 0

    # Exactly one tenant and one client: a reset replaces, it does not append.
    assert _count(scratch_db, "tenants") == 1
    assert _count(scratch_db, "clients") == 1
    assert _count(scratch_db, "users") == 1

    row = _read_user(scratch_db)
    assert bool(row[4]) is False, "reset must clear totp_enabled"
    assert (row[5] or "") == "", "reset must clear totp_secret"

    from app import security

    assert security.verify_password("demo-password-1234", row[3]) is True


def test_rerun_without_reset_still_repairs_totp(scratch_db):
    """Even a plain re-run clears a stale factor -- no --reset required to get in."""
    assert _run_seed(scratch_db) == 0

    import sqlite3

    conn = sqlite3.connect(str(scratch_db))
    try:
        conn.execute(
            "update users set totp_enabled = 1, totp_secret = ? where email = ?",
            ("stale-token", "demo@kratossec.example"),
        )
        conn.commit()
    finally:
        conn.close()

    # Without --reset the script reports "already exists" and returns 0; it must
    # still have repaired the login on the way.
    assert _run_seed(scratch_db) == 0
    row = _read_user(scratch_db)
    assert bool(row[4]) is False
    assert (row[5] or "") == ""


def test_seeded_audit_chain_verifies(scratch_db):
    """Audit rows are written through the real hash chain, so they must verify."""
    assert _run_seed(scratch_db) == 0

    # Verify in a SEPARATE, explicitly-bound session on the seed's file. The ORM engine in
    # this process belongs to the API conftest's temp database, so using it here would read
    # an empty schema and "prove" the chain broken when it is fine.
    from app import audit_chain, models
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_engine("sqlite:///" + str(scratch_db), future=True)
    Session = sessionmaker(bind=engine, future=True)
    session = Session()
    try:
        tenant = session.query(models.Tenant).one()
        result = audit_chain.verify_tenant_chain(session, models, tenant.id)
    finally:
        session.close()
        engine.dispose()
    assert result["ok"] is True, result
    assert result["records"] >= 5
