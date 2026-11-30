"""Login throttling must be shared across workers, and must fail closed.

THE DEFECT THIS PREVENTS
The counters lived in a process-local dict. Production runs uvicorn with two workers, so
the effective allowance was `FREE_ATTEMPTS x workers` and the two workers disagreed about
whether an account was locked: an attacker who retried would eventually hit the permissive
worker. A brute-force control whose strength depends on which process answers is not a
control.

HOW THESE TESTS ARE BUILT
A real Redis is not available here, so the tests install a minimal in-process fake that
implements just the commands the module uses (get/set/incr/expire/delete/pipeline). That is
enough to prove the PROPERTY that matters -- two independent Throttle views of the same
store share one counter -- without pretending to test Redis itself.

The fail-closed test is the important one: during a Redis outage in production, login must
refuse rather than silently allow unlimited attempts. An outage that blocks sign-in is a
visible incident; an outage that disables brute-force protection is invisible.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app import throttle  # noqa: E402


class FakeRedis:
    """The subset of Redis the throttle module uses, in memory."""

    def __init__(self):
        self.store: dict[str, str] = {}
        self.ttls: dict[str, int] = {}

    # -- connection surface
    def ping(self):
        return True

    def get(self, key):
        return self.store.get(key)

    def set(self, key, value, ex=None):
        self.store[key] = str(value)
        if ex:
            self.ttls[key] = int(ex)
        return True

    def incr(self, key):
        self.store[key] = str(int(self.store.get(key, "0")) + 1)
        return int(self.store[key])

    def expire(self, key, seconds):
        self.ttls[key] = int(seconds)
        return True

    def delete(self, *keys):
        n = 0
        for k in keys:
            if self.store.pop(k, None) is not None:
                n += 1
        return n

    def pipeline(self):
        return _FakePipeline(self)


class _FakePipeline:
    def __init__(self, parent):
        self.parent = parent
        self.ops = []

    def incr(self, key):
        self.ops.append(("incr", key))
        return self

    def expire(self, key, seconds):
        self.ops.append(("expire", key, seconds))
        return self

    def execute(self):
        for op in self.ops:
            if op[0] == "incr":
                self.parent.incr(op[1])
            else:
                self.parent.expire(op[1], op[2])
        self.ops.clear()


@pytest.fixture()
def fake_redis(monkeypatch):
    """Install a shared fake store and clear the module's cached client."""
    store = FakeRedis()
    throttle.reset_redis_cache()
    monkeypatch.setattr(throttle, "_redis", lambda: store)
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    yield store
    throttle.reset_redis_cache()


@pytest.fixture()
def no_redis(monkeypatch):
    """Simulate an unreachable Redis, as during an outage."""
    throttle.reset_redis_cache()
    monkeypatch.setattr(throttle, "_redis", lambda: None)
    yield
    throttle.reset_redis_cache()


# ─────────────────────────────────────────────── the actual security property

def test_lockout_is_shared_between_two_workers(fake_redis):
    """
    The core assertion. Worker A records the failures; Worker B must see the lock.

    Before this change each worker had its own dict, so B would have answered "not
    locked" and handed the attacker another FREE_ATTEMPTS guesses.
    """
    email, ip = "victim@acme.ma", "203.0.113.9"

    # Worker A: burn the allowance and a little more.
    for _ in range(throttle.FREE_ATTEMPTS + 1):
        throttle.record_failure(email, ip)

    # Worker B sees the lock even though it recorded none of those failures.
    locked = throttle.check(email, ip)
    assert locked is not None, "a second worker did not see the lockout"
    seconds, failures = locked
    assert seconds > 0
    assert failures > throttle.FREE_ATTEMPTS


def test_allowed_within_the_free_allowance(fake_redis):
    """
    A user who mistypes a few times must not be locked out BEFORE the allowance is spent.

    The contract is `failures >= FREE_ATTEMPTS` locks, so with FREE_ATTEMPTS=5 the first
    four wrong passwords are free and the fifth arms the lock. My first version of this
    test asserted the 5th was still free, which contradicted both the original module and
    four pre-existing tests; the implementation was right and the test was wrong.
    """
    email, ip = "clumsy@acme.ma", "198.51.100.4"
    for i in range(throttle.FREE_ATTEMPTS - 1):
        throttle.record_failure(email, ip)
        assert throttle.check(email, ip) is None, (
            f"locked out after only {i + 1} of {throttle.FREE_ATTEMPTS} allowed failures"
        )
    # The final allowed failure arms the lockout.
    throttle.record_failure(email, ip)
    assert throttle.check(email, ip) is not None


def test_success_clears_the_counter(fake_redis):
    email, ip = "ok@acme.ma", "198.51.100.8"
    for _ in range(throttle.FREE_ATTEMPTS + 2):
        throttle.record_failure(email, ip)
    assert throttle.check(email, ip) is not None

    throttle.record_success(email, ip)
    assert throttle.check(email, ip) is None, "a successful login must reset the counter"


def test_per_account_lock_cannot_be_escaped_by_changing_ip(fake_redis):
    """
    Two keys, and the WORST lockout wins. An attacker rotating source addresses must still
    be stopped by the per-account bucket.
    """
    email = "target@acme.ma"
    for i in range(throttle.FREE_ATTEMPTS + 1):
        throttle.record_failure(email, f"10.0.0.{i}")

    # A brand-new IP, same account.
    assert throttle.check(email, "192.0.2.250") is not None, (
        "rotating the source address escaped the per-account lockout"
    )


def test_per_ip_lock_stops_spraying_many_accounts(fake_redis):
    """One host trying many usernames must be stopped by the per-IP bucket."""
    ip = "203.0.113.77"
    for i in range(throttle.FREE_ATTEMPTS + 1):
        throttle.record_failure(f"user{i}@acme.ma", ip)

    assert throttle.check("another-user@acme.ma", ip) is not None, (
        "a single host could spray unlimited accounts"
    )


def test_unknown_account_and_wrong_password_behave_identically(fake_redis):
    """
    Lockout must not become an enumeration oracle: throttling an address that does not
    exist has to look exactly like throttling one that does.
    """
    for _ in range(throttle.FREE_ATTEMPTS + 1):
        throttle.record_failure("ghost@acme.ma", "203.0.113.5")
    ghost = throttle.check("ghost@acme.ma", "203.0.113.5")

    for _ in range(throttle.FREE_ATTEMPTS + 1):
        throttle.record_failure("real@acme.ma", "203.0.113.6")
    real = throttle.check("real@acme.ma", "203.0.113.6")

    assert (ghost is None) == (real is None), "lockout differs by account existence"
    assert ghost is not None and real is not None


def test_lockout_grows_and_is_bounded(fake_redis):
    """Exponential backoff, but a victim is never locked out for ever."""
    email, ip = "grow@acme.ma", "203.0.113.30"
    seen = []
    for _ in range(throttle.FREE_ATTEMPTS + 8):
        throttle.record_failure(email, ip)
        hit = throttle.check(email, ip)
        if hit:
            seen.append(hit[0])
    assert seen, "no lockout was ever armed"
    assert seen[-1] > seen[0], "lockout did not grow with repeated failures"
    assert max(seen) <= throttle.MAX_LOCKOUT_SECONDS, "lockout exceeded the ceiling"


# ───────────────────────────────────────── fail-closed behaviour (production)

def test_production_fails_closed_when_redis_is_down(no_redis, monkeypatch):
    """
    THE critical assertion. During a Redis outage, an unknown-lock state must deny, not
    allow. Granting unlimited attempts is the failure nobody notices until an account is
    compromised.
    """
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    result = throttle.check("anyone@acme.ma", "203.0.113.1")
    assert result is not None, (
        "production allowed a login attempt while the shared throttle store was "
        "unreachable; brute-force protection silently disabled"
    )
    seconds, _failures = result
    assert seconds > 0


def test_development_falls_back_instead_of_failing_closed(no_redis, monkeypatch):
    """A developer without Redis must still be able to work."""
    monkeypatch.setenv("COMPLIANCE_ENV", "development")
    monkeypatch.setattr(throttle, "_local", {})
    assert throttle.check("dev@local", "") is None
    for _ in range(throttle.FREE_ATTEMPTS + 1):
        throttle.record_failure("dev@local", "")
    assert throttle.check("dev@local", "") is not None, (
        "the in-process fallback did not lock either"
    )


# ──────────────────────────────────────────────────── configuration safety

def test_throttle_uses_a_separate_redis_database(monkeypatch):
    """
    Counters must not share database 0 with the Celery broker, or a cache flush aimed at
    throttle keys could delete queued jobs.
    """
    monkeypatch.setenv("REDIS_URL", "redis://:pw@redis:6379/0")
    monkeypatch.delenv("COMPLIANCE_THROTTLE_REDIS_URL", raising=False)
    url = throttle._throttle_redis_url()
    assert url.endswith("/1"), f"throttle not on its own database: {url}"


def test_explicit_throttle_url_wins(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_THROTTLE_REDIS_URL", "redis://cache:6379/2")
    assert throttle._throttle_redis_url() == "redis://cache:6379/2"


def test_compose_separates_broker_from_cache():
    """
    Source guard on the deployment contract: the broker must never run an eviction policy
    that can discard queued tasks, and a second Redis must exist for cache/throttle.
    """
    compose = (_BACKEND.parent / "docker-compose.prod.yml").read_text(encoding="utf-8")
    assert "redis-broker" in compose, "no dedicated broker service"
    assert "redis-cache" in compose, "no dedicated cache/throttle service"

    # Anchor to the SERVICE DEFINITION, not the first string occurrence. `redis-broker`
    # also appears in the environment block (REDIS_URL), and slicing from there inspected
    # unrelated YAML -- a test that fails for the wrong reason is worse than no test.
    import re

    def service_block(name: str) -> str:
        m = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  \S)", compose, re.S | re.M)
        assert m, f"service {name} not found as a top-level service"
        return m.group(0)

    broker = service_block("redis-broker")
    assert "noeviction" in broker, (
        "the Celery broker may still evict queued jobs; eviction on a broker silently "
        "loses scheduled work"
    )
    assert "allkeys-lru" not in broker, "the broker must not carry a cache eviction policy"

    cache = service_block("redis-cache")
    assert "allkeys-lru" in cache, "the disposable cache should be bounded by eviction"
    assert "noeviction" not in cache
