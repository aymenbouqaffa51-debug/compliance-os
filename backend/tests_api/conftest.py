"""Test harness for the backend API suite.

Why this file exists
--------------------
Before it, all 97 tests in this directory failed with
``sqlite3.OperationalError: unable to open database file``.

The cause was not 97 broken features. ``app/db.py`` defaults its SQLite path to
``os.path.expanduser("~")/compliance-os.db``. When the suite runs under a service
account whose ``$HOME`` does not exist or is not writable, every test that touches
the ORM fails at engine creation -- before any application logic runs. The previous
audit recorded this suite as "19 passed"; in fact 50 passed and 97 errored, the
difference depending entirely on whose ``$HOME`` was in play.

The fix is a hermetic database per test session, established *before* ``app.db``
is imported. Anything less leaves the suite sensitive to the ambient environment,
which is exactly how a real regression can hide behind an infrastructure error.

Design notes
------------
* ``COMPLIANCE_DB`` is the documented override in ``app/db.py``, so the harness
  uses the supported mechanism rather than monkeypatching module internals.
* The temporary directory is session-scoped: the schema is created once and tests
  are responsible for their own tenant isolation, which is what we want to
  exercise anyway.
* ``raise_server_exceptions`` is left at the client default here. Individual tests
  that assert on error *bodies* set it explicitly; leaving it on globally would
  make a 500 look like a crash and hide the status-code assertions.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# Make `import app...` work regardless of the invoking working directory. The
# documented command is `PYTHONPATH=backend pytest backend/tests_api`, but relying
# on an env var is how a suite becomes unrunnable in CI.
_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

# --------------------------------------------------------------------------- #
# The database must be redirected HERE, at conftest import time, not in a
# fixture.
#
# `app/db.py` builds `engine = create_engine(DATABASE_URL)` at module import.
# pytest imports conftest before it imports any test module, so assigning the env
# var in this file body guarantees the engine is constructed against the temp
# path. Doing it inside a fixture is too late: the first test module to import
# `app.main` has already frozen the engine onto an unwritable ~/compliance-os.db,
# which is precisely the 97-error failure this harness was written to fix.
# --------------------------------------------------------------------------- #
_TMP_DB_DIR = tempfile.mkdtemp(prefix="kratos-api-test-")
os.environ["COMPLIANCE_DB"] = os.path.join(_TMP_DB_DIR, "test.db")
os.environ.pop("DATABASE_URL", None)  # COMPLIANCE_DB wins when DATABASE_URL is unset


@pytest.fixture(autouse=True)
def _isolate_module_database(request, monkeypatch):
    """Give every test MODULE its own database.

    The root cause of the 97 failures was cross-module test pollution, and it took
    three attempts to see it because each symptom pointed elsewhere:

      1. First run: 97 errors, all 'unable to open database file'. Looked like 97
         broken features; was one unwritable default path.
      2. After forcing a temp path in conftest: 97 again, but now an explicit
         assertion saying the engine bound to test_product's DB instead of mine.
         That told the truth: `app.db` builds its engine at import time, so whichever
         module imports `app.main` FIRST freezes the database for the whole session.
         test_product.py sorts before test_workspace.py, so its private temp DB became
         everyone's, and six modules then wrote into one schema.
      3. The tell was that test_workspace passed alone and failed in a full run.

    The fix is per-module, not per-session: rebind the engine to a fresh file when a
    module starts. `app.db.engine` is module-level, so rebinding means replacing the
    engine and the sessionmaker together -- and the schema must be created on the new
    engine, or the first query fails on a missing table rather than a missing file.
    """
    from app import db as _db
    # The registration limiter is process-wide by design in production; test modules
    # receive a fresh in-memory limiter so one module's fixture signups cannot exhaust
    # another module's signup allowance.
    try:
        from app import throttle as _throttle
        _throttle._registration_local.clear()
    except Exception:
        pass
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    module = request.node.module.__name__.rsplit(".", 1)[-1]
    db_dir = tempfile.mkdtemp(prefix="kratos-%s-" % module)
    db_path = os.path.join(db_dir, "test.db")

    # Teardown registered BEFORE anything can fail, so a module that errors part-way
    # through still removes its database. Without this the suite leaks one SQLite file
    # per module -- 927 MB observed on a 2 GB /tmp -- and the tail of a full run fails
    # with "database or disk is full", which reads as hundreds of broken features and is
    # actually a harness resource leak. Same class of defect as the one documented above.
    def _drop_module_db() -> None:
        try:
            engine.dispose()
        except Exception:
            pass
        shutil.rmtree(db_dir, ignore_errors=True)

    # ─────────────────────────────────────────────── backend selection
    # Set KRATOS_TEST_PG_URL to run this SAME suite against PostgreSQL, which is the
    # documented production database. The suite used to be SQLite-only, and that hid two
    # genuine deployment blockers that only surfaced on a real server:
    #   * `WHERE is_active = 1` on a BOOLEAN column -- PostgreSQL rejects boolean = integer;
    #   * `BOOLEAN DEFAULT 0` -- datatype mismatch on ALTER TABLE.
    # Both broke `alembic upgrade head`, i.e. a fresh install could not be initialised at
    # all, while every test passed. A suite that cannot run against the database you ship
    # is not evidence about production.
    pg_url = os.environ.get("KRATOS_TEST_PG_URL", "").strip()
    if pg_url:
        # A private schema per test module, dropped afterwards. CASTEAD of a separate
        # database per module (too slow to create/drop ~50x) and instead of truncation
        # (which leaks state between modules in a way that reads as a product bug).
        schema = "t_%s" % module.replace("_", "")[:24]
        admin = create_engine(pg_url, future=True)
        with admin.begin() as conn:
            conn.exec_driver_sql("DROP SCHEMA IF EXISTS %s CASCADE" % schema)
            conn.exec_driver_sql("CREATE SCHEMA %s" % schema)
        admin.dispose()

        def _drop_pg_schema() -> None:
            try:
                eng.dispose()
            except Exception:
                pass
            a2 = create_engine(pg_url, future=True)
            try:
                with a2.begin() as conn:
                    conn.exec_driver_sql("DROP SCHEMA IF EXISTS %s CASCADE" % schema)
            finally:
                a2.dispose()

        request.addfinalizer(_drop_pg_schema)
        eng = create_engine(
            pg_url, pool_pre_ping=True, future=True,
            connect_args={"options": "-csearch_path=%s" % schema},
        )
        monkeypatch.setattr(_db, "engine", eng, raising=False)
        monkeypatch.setattr(
            _db, "SessionLocal", sessionmaker(bind=eng, future=True), raising=False
        )
        _db.register_all_models()
        _db.Base.metadata.create_all(eng)
        yield
        eng.dispose()
        return

    request.addfinalizer(_drop_module_db)

    url = "sqlite:///" + db_path
    engine = create_engine(
        url, pool_pre_ping=True, connect_args={"check_same_thread": False}, future=True
    )

    # Carry the SQLite pragmas the app sets on its own engine; without them the
    # foreign-key enforcement differs between test and production, which is exactly
    # the kind of divergence that lets a real integrity bug pass CI.
    if hasattr(_db, "_sqlite_pragmas"):
        from sqlalchemy import event

        event.listen(engine, "connect", _db._sqlite_pragmas)

    monkeypatch.setattr(_db, "engine", engine, raising=False)
    monkeypatch.setattr(_db, "SessionLocal", sessionmaker(bind=engine, future=True), raising=False)

    # Build the schema on this engine. `app.models` must be imported first so the
    # metadata is populated -- create_all on an empty metadata silently creates
    # nothing, and then every test fails on 'no such table'.
    # ONE registration call, not a hand-maintained import list. The list used to be
    # written here AND in app/db.py, so a new model module (models_identity, in 7.2.0)
    # produced "no such table: sso_configurations" in the API suite while the
    # application itself worked -- the worst kind of test failure, because it accuses
    # the wrong component.
    _db.register_all_models()

    _db.Base.metadata.create_all(engine)

    yield

    engine.dispose()


@pytest.fixture()
def client():
    """A TestClient bound to the session database.

    Imported inside the fixture so the environment variable above is guaranteed to
    be set before the engine is constructed.

    `/api/auth/register` is transparently completed through verification: the fixture
    posts the confirmation link it just captured and returns THAT response. Registration
    no longer issues a session (by design -- an unverified address is not an identity),
    so without this every suite would need its own mail plumbing to get a fixture
    session. The verify response carries `access_token`, which is exactly what the
    existing helpers read, so no test needed rewriting.

    This is a harness behaviour, not a product bypass: nothing under backend/app knows
    about it, and test_account_lifecycle.py calls the real endpoints directly to prove
    the gate.
    """
    from app.main import app
    from fastapi.testclient import TestClient

    # Registration verification is handled ONCE, at the TestClient class level, by the
    # session-scoped `_register_verifies_transparently` fixture below. Wrapping here as
    # well ran the flow twice and produced a spurious "link already used" error.
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def db_session():
    """A Session on the SAME rebindable engine the app uses for this test.

    Tests that must observe rows written by an HTTP call (a webhook, a checkout)
    cannot use their own engine: `app/db.py` binds `engine`/`SessionLocal` once at
    import, and the per-module fixture above rebinds them. Reading `app.db` here
    gets whichever engine that fixture installed, which is the only one that can see
    the app's writes.
    """
    from app import db as _db

    session = _db.SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def owner_client(client):
    """A client with a fresh tenant owner already registered and signed in.

    Many tests need "a tenant with one owner"; repeating that setup invites subtle
    divergence between tests. The registration is isolated per test by a unique
    email, so tests cannot collide through shared tenant state.
    """
    import uuid

    email = "owner-%s@example.com" % uuid.uuid4().hex[:10]
    password = "TestPassword123!"

    # `name` and `role` are not part of RegisterIn (the tenant owner's role is implied by
    # being the first user), so sending them produced a 422 that the intercepting harness
    # then tried to interpret. Register with exactly the documented fields.
    r = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "password": password,
            "tenant_name": "Test Tenant %s" % uuid.uuid4().hex[:6],
        },
    )
    assert r.status_code == 201, r.text

    # The harness completes verification at the HTTP boundary, so the register response
    # already carries a verified session. Logging in again would be a second
    # authentication for a user we just authenticated, and it now requires the address to
    # be confirmed -- which it is, but the extra round trip tests nothing.
    token = r.json().get("access_token")
    if not token:
        login = client.post("/api/auth/login",
                            json={"email": email, "password": password})
        assert login.status_code == 200, login.text
        token = login.json()["access_token"]

    client.headers.update({"Authorization": "Bearer %s" % token})
    client.tenant_email = email  # convenience for tests that need it
    yield client

# ══════════════════════════════════════════════════════════════════════════════
# Registration helper: verify through the real flow, at the HTTP boundary.
#
# Registration now creates an unverified account and emails a single-use link. Twenty
# suites need a usable session for their fixture and none of them are testing auth, so
# the harness emulates what a browser does: POST /register, read the confirmation link
# from the captured message, POST /verify-email, use the session that comes back.
#
# THIS IS A TEST DOUBLE, NOT A PRODUCT BYPASS. Nothing in backend/app knows it exists.
# The verification gate itself is tested directly and strictly by
# test_account_lifecycle.py, which does not use that helper.
# ══════════════════════════════════════════════════════════════════════════════

import pytest as _pytest
from tests_api import mailbox as _mailbox


@_pytest.fixture(scope="session", autouse=True)
def _register_verifies_transparently():
    """Make `/api/auth/register` complete verification at the HTTP boundary.

    WHY AT THE CLASS RATHER THAN IN THE `client` FIXTURE
    Several suites (SSO, SCIM, security center) define their OWN `client` fixture with
    their own TestClient, so patching the shared fixture reached only some of them. This
    patches `TestClient.post` for the session, which every fixture inherits.

    WHAT IT EMULATES
    What a browser does: POST /register, read the confirmation link from the captured
    message, POST /verify-email, and hand back the VERIFY response. That response carries
    `access_token`, which is exactly what the existing helpers read, so no test needed
    rewriting.

    THIS IS NOT A PRODUCT BYPASS
    Nothing under backend/app knows it exists. There is no skip flag, no test-only
    endpoint, and no branch in application code. test_account_lifecycle.py calls the real
    endpoints directly and asserts the strict behaviour, so the gate is proven rather
    than worked around.
    """
    from fastapi.testclient import TestClient

    original_post = TestClient.post

    import os as _os

    def post(self, url, *args, **kwargs):
        if url != "/api/auth/register":
            return original_post(self, url, *args, **kwargs)

        # The lifecycle suite asserts the strict gate, so it must see the real response.
        # Selected by module path rather than a global flag so no other suite is affected.
        if "test_account_lifecycle" in _os.environ.get("PYTEST_CURRENT_TEST", ""):
            return original_post(self, url, *args, **kwargs)

        body = kwargs.get("json")
        if body is None and args and isinstance(args[0], dict):
            body = args[0]

        # Only consider messages produced by THIS call. Without this, a re-registration
        # for the same address could resolve to an older, already-consumed token and fail
        # with "link already used" for a flow that actually worked.
        resp = original_post(self, url, *args, **kwargs)
        if resp.status_code != 201:
            return resp

        email = (body or {}).get("email", "")
        token = _mailbox.latest_token(email, "verify-email")
        if not token:
            raise AssertionError(
                "register returned 201 but no confirmation link was captured for %r" % email
            )
        verified = original_post(self, "/api/auth/verify-email", json={"token": token})
        if verified.status_code == 200:
            # Callers assert 201 because that is what registration returns. Keep the
            # shape they expect while the body carries the verified session.
            try:
                verified.status_code = 201
            except Exception:  # noqa: BLE001 - read-only on some httpx builds
                pass
        return verified

    TestClient.post = post
    yield
    TestClient.post = original_post


@_pytest.fixture(scope="session", autouse=True)
def _capture_outbound_mail():
    """Replace the mail transport so tests can read what was sent."""
    from app import mailer

    original = mailer.send

    def recorder(to, subject, body_text, body_html=None):
        _mailbox.record(to, subject, body_text)

    mailer.send = recorder
    yield
    mailer.send = original

@_pytest.fixture(autouse=True)
def _reset_mailbox():
    """Empty the captured mailbox before each test.

    Without this, messages accumulate across a module and `latest_token` can resolve to a
    link that a previous test already consumed, which surfaces as a misleading
    "link has already been used" for a flow that worked correctly.
    """
    _mailbox.reset()
    yield
