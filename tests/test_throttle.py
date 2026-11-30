"""Login throttling.

A cybersecurity vendor whose sign-in endpoint accepts unlimited password attempts
is a counter-example to its own product. PBKDF2 at 600k iterations makes each
attempt expensive, which is a speed bump, not a control: an attacker simply keeps
going.

These tests pin the properties that make the control real rather than decorative.
"""

from __future__ import annotations

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "backend"))

from app import throttle  # noqa: E402


@pytest.fixture(autouse=True)
def _clean():
    throttle.reset_all()
    yield
    throttle.reset_all()


# --------------------------------------------------------------------------- #
# Router-level tests.
#
# These instantiate the real FastAPI app, which needs a database. The app reads
# its path from $HOME, so the fixture below creates a temporary directory and
# points HOME at it for the duration of the test. That keeps the tests hermetic:
# no prepared workspace, no shared state, safe in CI.
# --------------------------------------------------------------------------- #

import os
import tempfile as _tempfile

import pytest as _pytest


@_pytest.fixture()
def app_client(monkeypatch):
    """A TestClient over an isolated database, with server exceptions surfaced.

    WHY THIS NO LONGER RELOADS MODULES
    ----------------------------------
    This fixture used to do `importlib.reload(app.db)` and `importlib.reload(app.main)`
    to rebind the engine to a throwaway $HOME. Reloading a module does NOT update the
    references other modules already hold:

      * `backend/tests_api/test_sso_api.py` does `from app.main import app` at IMPORT
        time and keeps that object in a module global.
      * `importlib.reload(app.main)` builds a NEW application object; the old one the
        test module holds still points at the OLD `app.db`, whose engine was replaced
        by the first reload.
      * The rebound engine has no schema, so the first query fails with
        `no such table: users` -- reported against the test module, which is innocent.

    Measured on this tree:
      pytest tests/test_throttle.py backend/tests_api/test_sso_api.py -> 3 failed, 13 errors
      pytest backend/tests_api/test_sso_api.py tests/test_throttle.py -> 36 passed

    That order dependence is the signature of harness damage, and it is what made the
    documented combined command report hundreds of product failures that do not exist.

    The fix is to stop mutating process-global module state:
      * APP ALREADY IMPORTED (the API suite's conftest owns an isolated per-module
        database by then) -- use that app untouched.
      * FIRST IMPORT IN THIS PROCESS (`tests/` run alone) -- point COMPLIANCE_DB at a
        throwaway file BEFORE `app.db` builds its engine, which is the documented
        override rather than a reload.
    """
    import sys as _sys

    from fastapi.testclient import TestClient

    if "app.main" in _sys.modules:
        # Already bound and already isolated upstream. Touch nothing.
        from app.main import app as _app

        with TestClient(_app, raise_server_exceptions=True) as client:
            yield client
        return

    # First import here: the env var must be set before app.db is imported.
    tmp = _tempfile.mkdtemp(prefix="kratos-test-")
    monkeypatch.setenv("COMPLIANCE_DB", os.path.join(tmp, "throttle.db"))
    monkeypatch.setenv("COMPLIANCE_SECRET_KEY",
                       "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=")

    from app.main import app as _app

    with TestClient(_app, raise_server_exceptions=True) as client:
        yield client


class TestFirstAttemptsAreFree:
    def test_not_locked_before_the_threshold(self):
        for _ in range(throttle.FREE_ATTEMPTS - 1):
            throttle.record_failure("a@b.co", "1.2.3.4")
            assert throttle.check("a@b.co", "1.2.3.4") is None, (
                "a user who mistypes a few times must not be locked out"
            )

    def test_locked_at_the_threshold(self):
        for _ in range(throttle.FREE_ATTEMPTS):
            throttle.record_failure("a@b.co", "1.2.3.4")
        assert throttle.check("a@b.co", "1.2.3.4") is not None


class TestLockoutGrowsButIsCapped:
    def test_backoff_escalates(self):
        first = throttle._lockout_for(throttle.FREE_ATTEMPTS)
        second = throttle._lockout_for(throttle.FREE_ATTEMPTS + 1)
        assert second > first, "repeated failure must cost more each time"

    def test_backoff_is_capped(self):
        # An uncapped lockout is a denial-of-service primitive: an attacker could
        # lock every customer out permanently by failing their login repeatedly.
        assert throttle._lockout_for(999) == throttle.MAX_LOCKOUT_SECONDS

    def test_cap_is_bounded_in_minutes(self):
        assert throttle.MAX_LOCKOUT_SECONDS <= 15 * 60


class TestTwoIndependentKeys:
    def test_account_lock_survives_a_new_ip(self):
        """A distributed attack on one victim must still be stopped."""
        for i in range(throttle.FREE_ATTEMPTS):
            throttle.record_failure("victim@b.co", "10.0.0.%d" % i)
        assert throttle.check("victim@b.co", "10.0.0.99") is not None, (
            "switching IP must not reset a targeted attack on one account"
        )

    def test_ip_lock_stops_spraying_many_accounts(self):
        """One host trying many accounts must be stopped even if no single account
        reaches the threshold."""
        for i in range(throttle.FREE_ATTEMPTS):
            throttle.record_failure("user%d@b.co" % i, "192.0.2.7")
        assert throttle.check("brand-new@b.co", "192.0.2.7") is not None

    def test_unrelated_caller_is_unaffected(self):
        for _ in range(throttle.FREE_ATTEMPTS):
            throttle.record_failure("a@b.co", "10.0.0.1")
        assert throttle.check("other@b.co", "10.0.0.2") is None, (
            "throttling one attacker must not degrade service for everyone else"
        )


class TestSuccessClears:
    def test_success_resets_both_counters(self):
        for _ in range(throttle.FREE_ATTEMPTS - 1):
            throttle.record_failure("a@b.co", "1.2.3.4")
        throttle.record_success("a@b.co", "1.2.3.4")
        # After a success the budget is whole again.
        for _ in range(throttle.FREE_ATTEMPTS - 1):
            throttle.record_failure("a@b.co", "1.2.3.4")
        assert throttle.check("a@b.co", "1.2.3.4") is None


class TestNoAccountEnumeration:
    def test_unknown_account_throttles_identically(self):
        """Lockout must not distinguish 'no such user' from 'wrong password'.

        If an unknown address never locked, an attacker could enumerate accounts by
        watching which addresses keep returning 401 instead of 429.
        """
        for _ in range(throttle.FREE_ATTEMPTS):
            throttle.record_failure("does-not-exist@nowhere.test", "203.0.113.5")
        assert throttle.check("does-not-exist@nowhere.test", "203.0.113.5") is not None


class TestLoginEndpointIsWired:
    def test_login_calls_check_before_hashing(self):
        """A locked attempt must not cost a PBKDF2 round trip.

        The throttle has to run before password verification, otherwise the lockout
        itself becomes the amplification an attacker wants.
        """
        src = (pathlib.Path(__file__).resolve().parent.parent
               / "backend" / "app" / "routers" / "auth.py").read_text(encoding="utf-8")
        login = src[src.index("def login("):]
        login = login[: login.index("@router.")] if "@router." in login else login
        assert "throttle.check(" in login
        assert login.index("throttle.check(") < login.index("verify_password"), (
            "the throttle must be consulted before the expensive hash"
        )

    def test_login_counts_failures_on_both_paths(self):
        src = (pathlib.Path(__file__).resolve().parent.parent
               / "backend" / "app" / "routers" / "auth.py").read_text(encoding="utf-8")
        login = src[src.index("def login("):]
        # Unknown user and wrong password must both count, or enumeration leaks.
        assert login.count("throttle.record_failure(") >= 2

    def test_login_clears_on_success(self):
        src = (pathlib.Path(__file__).resolve().parent.parent
               / "backend" / "app" / "routers" / "auth.py").read_text(encoding="utf-8")
        assert "throttle.record_success(" in src


class TestThrottleIsActuallyImported:
    """The bug this catches cost a real debugging cycle.

    A string-replace added `throttle.check(...)` to the login handler but the
    corresponding import edit silently did nothing, so every login raised
    NameError and returned 500. The unit tests above passed because they import
    throttle directly and never touch the router.

    These two tests exercise the router itself so a missing import fails here
    rather than in production.
    """

    def test_login_does_not_raise_nameerror(self, app_client):
        from app import throttle as _t

        _t.reset_all()
        client = app_client
        # raise_server_exceptions=True means a NameError propagates instead of
        # being masked as a bare 500.
        r = client.post(
            "/api/auth/login",
            json={"email": "nobody@example.com", "password": "definitely-wrong-password"},
        )
        assert r.status_code in (401, 429), (
            f"login returned {r.status_code}; a NameError would surface as 500"
        )

    def test_lockout_engages_after_threshold(self, app_client):
        from app import throttle as _t

        _t.reset_all()
        client = app_client
        codes = []
        for i in range(throttle.FREE_ATTEMPTS + 2):
            r = client.post(
                "/api/auth/login",
                json={"email": "target@example.com", "password": "wrong-password-%d" % i},
            )
            codes.append(r.status_code)
        assert 401 in codes, "wrong credentials must be rejected"
        assert 429 in codes, (
            "repeated failures must eventually be throttled; codes were %r" % codes
        )
        _t.reset_all()


    def test_invalid_email_is_rejected_before_auth(self, app_client):
        """Schema validation runs first, so an invalid body never costs a PBKDF2
        round trip. EmailStr also rejects reserved TLDs such as .test, which is how
        this assertion was found.
        """
        client = app_client
        r = client.post("/api/auth/login", json={"email": "not-an-email", "password": "short"})
        assert r.status_code == 422, (
            f"expected schema rejection, got {r.status_code}"
        )
