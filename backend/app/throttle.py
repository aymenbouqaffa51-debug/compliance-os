"""Login throttling, shared across workers.

A cybersecurity vendor whose own sign-in endpoint accepts unlimited password attempts is a
walking counter-example, and PBKDF2 at 600k iterations does not help when an attacker can
simply keep guessing. This module adds a bounded, per-account and per-IP attempt counter
with exponential lockout.

───────────────────────────────────────────────────────────────────────────────────────
WHAT CHANGED AND WHY (the defect this replaces)
───────────────────────────────────────────────────────────────────────────────────────
The counters used to live in a process-local dict. Production runs uvicorn with two
workers, so the real allowance was `FREE_ATTEMPTS x workers` and, worse, the two workers
disagreed about whether an account was locked: an attacker who lost the race hit the
permissive worker. A security control whose strength depends on which process answers the
request is not a control.

Counters now live in Redis, which every worker shares. Redis is the SAME instance as the
Celery broker but on a SEPARATE logical database (`/1`), because a cache flush or eviction
policy decision about throttle keys must never be able to touch queued jobs.

DESIGN CHOICES THAT SURVIVE THE MOVE
* **Count failures, not requests.** A successful login clears the counter, so a user who
  mistypes twice and then succeeds is never penalised.
* **Two independent keys.** Per-account stops a distributed attack on one victim; per-IP
  stops one host spraying many accounts. Either tripping is enough.
* **No lockout that reveals account existence.** Unknown users and wrong passwords are
  throttled identically, so lockout cannot be used as an enumeration oracle.
* **Fail CLOSED in production.** If Redis is unreachable in production, login refuses
  rather than silently granting unlimited attempts. An outage that blocks sign-in is a
  visible incident; an outage that disables brute-force protection is an invisible one.
  In development the in-process fallback is used so a developer without Redis can work.
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from dataclasses import dataclass
from typing import Optional, Tuple

# Failures allowed before the first lockout, and how the lockout grows.
FREE_ATTEMPTS = 5
BASE_LOCKOUT_SECONDS = 60          # first lockout
MAX_LOCKOUT_SECONDS = 15 * 60      # ceiling, so a victim is never locked out forever
WINDOW_SECONDS = 15 * 60           # failures older than this are forgotten

# Logical Redis database for counters. Deliberately NOT 0: Celery uses 0 for the broker,
# and a `FLUSHDB` or an eviction policy aimed at cache keys must not be able to delete
# queued tasks.
THROTTLE_REDIS_DB = int(os.environ.get("COMPLIANCE_THROTTLE_REDIS_DB", "1"))

_KEY_PREFIX = "kratos:throttle:"
_REGISTRATION_KEY_PREFIX = "kratos:registration:"
REGISTRATION_LIMIT = 5
REGISTRATION_WINDOW_SECONDS = 60 * 60
_SCAN_KEY_PREFIX = "kratos:scan-start:"
SCAN_START_LIMIT = 5
SCAN_START_WINDOW_SECONDS = 60


class ThrottleUnavailable(RuntimeError):
    """Shared rate-limit storage is unavailable in a fail-closed deployment."""



def _is_production() -> bool:
    return (os.environ.get("COMPLIANCE_ENV") or "").strip().lower() in ("production", "prod")


def _throttle_redis_url() -> str:
    """The Redis URL for counters.

    `COMPLIANCE_THROTTLE_REDIS_URL` wins if set; otherwise `REDIS_URL` with the database
    index replaced by THROTTLE_REDIS_DB. Two names because a deployment may legitimately
    want rate limiting on a separate instance from the broker.
    """
    explicit = (os.environ.get("COMPLIANCE_THROTTLE_REDIS_URL") or "").strip()
    if explicit:
        return explicit
    base = (os.environ.get("REDIS_URL") or "").strip()
    if not base:
        return ""
    # Replace a trailing /<n> with the throttle database.
    head, sep, tail = base.rpartition("/")
    if sep and tail.isdigit():
        return f"{head}/{THROTTLE_REDIS_DB}"
    return f"{base.rstrip('/')}/{THROTTLE_REDIS_DB}"


_client = None
_client_failed = False
_client_lock = threading.Lock()


def _redis():
    """Lazily build a Redis client, or return None when unavailable.

    One attempt to connect is cached, including the failure: retrying a connection on
    every login attempt would add a TCP timeout to each request during an outage.
    """
    global _client, _client_failed
    if _client is not None:
        return _client
    if _client_failed:
        return None
    with _client_lock:
        if _client is not None:
            return _client
        url = _throttle_redis_url()
        if not url:
            _client_failed = True
            return None
        try:
            import redis  # local import: redis is optional in development

            if (os.environ.get("AZURE_REDIS_ENTRA_ENABLED") or "").strip().lower() in ("1", "true", "yes"):
                from urllib.parse import urlparse
                from redis_entraid.cred_provider import create_from_default_azure_credential

                parsed = urlparse(url)
                if parsed.scheme not in ("rediss", "redis") or not parsed.hostname:
                    raise ValueError("Azure Managed Redis requires a valid Redis endpoint URL")
                if parsed.scheme != "rediss":
                    raise ValueError("Azure Managed Redis Entra authentication requires TLS (rediss://)")
                provider = create_from_default_azure_credential(("https://redis.azure.com/.default",))
                client = redis.Redis(
                    host=parsed.hostname,
                    port=parsed.port or 10000,
                    ssl=True,
                    credential_provider=provider,
                    socket_timeout=1.5,
                    socket_connect_timeout=1.5,
                    decode_responses=True,
                )
            else:
                client = redis.Redis.from_url(url, socket_timeout=1.5,
                                              socket_connect_timeout=1.5, decode_responses=True)
            client.ping()
            _client = client
            return _client
        except Exception:  # noqa: BLE001 - any failure means "no shared store"
            _client_failed = True
            return None


def reset_all() -> None:
    """Clear every counter AND forget the cached Redis client.

    Kept as the name the existing test-suite uses. It clears both the in-process fallback
    and the shared store, so a test that asserted a lock in one case cannot leave a lock
    behind for the next one -- a leaked throttle state is the classic cause of a suite
    that passes alone and fails in a batch.
    """
    global _client, _client_failed
    with _local_lock:
        _local.clear()
    with _registration_local_lock:
        _registration_local.clear()
    with _scan_local_lock:
        _scan_local.clear()
    with _trust_local_lock:
        _trust_local.clear()
    client = _redis()
    if client is not None:
        try:
            # Only this module's keys. A FLUSHDB here would delete the Celery broker's
            # database in a deployment that (wrongly) shared it.
            for pattern in (_KEY_PREFIX + "*", _REGISTRATION_KEY_PREFIX + "*", _SCAN_KEY_PREFIX + "*", _TRUST_KEY_PREFIX + "*"):
                for key in client.scan_iter(match=pattern):
                    client.delete(key)
        except Exception:  # noqa: BLE001 - a test helper must not raise on a flaky store
            pass
    with _client_lock:
        _client = None
        _client_failed = False


def reset_redis_cache() -> None:
    """Forget the cached client. Used by tests and after a config change."""
    global _client, _client_failed
    with _client_lock:
        _client = None
        _client_failed = False


@dataclass
class _Bucket:
    failures: int = 0
    first_failure_at: float = 0.0
    locked_until: float = 0.0


# ── in-process fallback (development only, or when production is failing closed) ──

_local: dict[str, _Bucket] = {}
_local_lock = threading.Lock()
_registration_local: dict[str, tuple[int, float]] = {}
_registration_local_lock = threading.Lock()
_scan_local: dict[str, tuple[int, float]] = {}
_scan_local_lock = threading.Lock()


def _lockout_for(failures: int) -> float:
    """Exponential lockout, bounded.

    `failures - FREE_ATTEMPTS` is the number of failures past the free allowance, so the
    first lockout is BASE and each further failure doubles it up to the ceiling.
    """
    over = max(0, failures - FREE_ATTEMPTS)
    return min(BASE_LOCKOUT_SECONDS * (2 ** over), MAX_LOCKOUT_SECONDS)


def _check_local(key: str, now: float) -> Optional[Tuple[int, int]]:
    with _local_lock:
        b = _local.get(key)
        if b is None:
            return None
        if b.locked_until > now:
            return int(b.locked_until - now), b.failures
        if b.first_failure_at and now - b.first_failure_at > WINDOW_SECONDS:
            _local.pop(key, None)
        return None


def _fail_local(key: str, now: float) -> None:
    with _local_lock:
        b = _local.setdefault(key, _Bucket())
        if b.first_failure_at == 0.0 or now - b.first_failure_at > WINDOW_SECONDS:
            b.failures = 0
            b.first_failure_at = now
        b.failures += 1
        if b.failures >= FREE_ATTEMPTS:
            b.locked_until = now + _lockout_for(b.failures)


def _success_local(key: str) -> None:
    with _local_lock:
        _local.pop(key, None)


# ───────────────────────────────────────────────────────────────── the public API

def _keys(email: str, ip: str) -> list[str]:
    """Both buckets that must be clear for an attempt to proceed."""
    out = []
    if email:
        out.append(f"{_KEY_PREFIX}email:{email.strip().lower()}")
    if ip:
        out.append(f"{_KEY_PREFIX}ip:{ip.strip()}")
    return out


def check(email: str, ip: str = "") -> Optional[Tuple[int, int]]:
    """Return `(seconds_remaining, failures)` when locked, else None.

    Checks EVERY key and returns the LONGEST remaining lockout, so a caller cannot escape
    a per-account lock by changing IP.
    """
    now = time.time()
    worst: Optional[Tuple[int, int]] = None
    client = _redis()

    if client is None:
        if _is_production():
            # FAIL CLOSED. Granting unlimited attempts during an outage is the failure
            # mode nobody notices until an account is compromised.
            return (BASE_LOCKOUT_SECONDS, FREE_ATTEMPTS)
        for key in _keys(email, ip):
            hit = _check_local(key, now)
            if hit and (worst is None or hit[0] > worst[0]):
                worst = hit
        return worst

    for key in _keys(email, ip):
        try:
            raw_failures = client.get(key + ":failures")
            raw_until = client.get(key + ":locked_until")
        except Exception:  # noqa: BLE001
            return (BASE_LOCKOUT_SECONDS, FREE_ATTEMPTS) if _is_production() else None
        if raw_until:
            try:
                until = float(raw_until)
            except ValueError:
                continue
            if until > now:
                remaining = int(until - now)
                failures = int(raw_failures or FREE_ATTEMPTS)
                if worst is None or remaining > worst[0]:
                    worst = (remaining, failures)
    return worst


def record_failure(email: str, ip: str = "") -> None:
    """Record one failed attempt against every key, arming a lockout past the allowance."""
    now = time.time()
    client = _redis()

    if client is None:
        if _is_production():
            return  # nothing to write to; `check` already fails closed
        for key in _keys(email, ip):
            _fail_local(key, now)
        return

    for key in _keys(email, ip):
        try:
            pipe = client.pipeline()
            pipe.incr(key + ":failures")
            # Expire the counter even if the caller never comes back, so a stale key does
            # not hold a memory slot for ever.
            pipe.expire(key + ":failures", WINDOW_SECONDS + MAX_LOCKOUT_SECONDS)
            pipe.execute()
            failures = int(client.get(key + ":failures") or 0)
            if failures >= FREE_ATTEMPTS:
                client.set(key + ":locked_until", now + _lockout_for(failures),
                           ex=MAX_LOCKOUT_SECONDS + WINDOW_SECONDS)
        except Exception:  # noqa: BLE001
            # A write failure must not grant an attempt: fall back to local so THIS worker
            # still counts it.
            _fail_local(key, now)


def record_success(email: str, ip: str = "") -> None:
    """Clear the account counter on success.

    The per-IP counter is cleared too: a legitimate user behind a shared NAT should not
    keep a neighbour's failures pinned on them for the whole window once they prove they
    know the password.
    """
    client = _redis()
    if client is None:
        for key in _keys(email, ip):
            _success_local(key)
        return
    for key in _keys(email, ip):
        try:
            client.delete(key + ":failures", key + ":locked_until")
        except Exception:  # noqa: BLE001
            _success_local(key)


def check_registration(ip: str) -> Optional[int]:
    """Return retry seconds when an IP has exhausted the signup allowance.

    The Redis Lua script increments and attaches the expiry atomically, so concurrent
    API workers cannot race the first request and create an unbounded counter. IPs are
    hashed before becoming Redis keys to avoid retaining raw client addresses in keyspace.
    Production never falls back to process-local state: a restart or a second worker must
    not reset the registration budget.
    """
    address = (ip or "unknown").strip() or "unknown"
    digest = hashlib.sha256(address.encode("utf-8", errors="replace")).hexdigest()[:32]
    key = _REGISTRATION_KEY_PREFIX + digest
    client = _redis()
    if client is not None:
        try:
            count, ttl = client.eval(
                "local n=redis.call('INCR',KEYS[1]); "
                "if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; "
                "return {n,redis.call('TTL',KEYS[1])}",
                1, key, REGISTRATION_WINDOW_SECONDS,
            )
            return max(1, int(ttl)) if int(count) > REGISTRATION_LIMIT else None
        except Exception as exc:  # noqa: BLE001 - rate-limit store is a security dependency
            if _is_production():
                raise ThrottleUnavailable("registration rate-limit store is unavailable") from exc
    elif _is_production():
        raise ThrottleUnavailable("registration rate-limit store is unavailable")

    now = time.time()
    with _registration_local_lock:
        count, expires_at = _registration_local.get(key, (0, 0.0))
        if expires_at <= now:
            count, expires_at = 0, now + REGISTRATION_WINDOW_SECONDS
        count += 1
        _registration_local[key] = (count, expires_at)
        return max(1, int(expires_at - now)) if count > REGISTRATION_LIMIT else None


def check_scan_start(tenant_id: str) -> Optional[int]:
    """Limit scan launches per tenant; return Retry-After seconds when exhausted.

    This is a shared fixed-window counter in Redis, not a per-process limiter. A
    missing or failing Redis store is a production 503, never an unbounded scan API.
    Tenant identifiers are hashed before key construction.
    """
    identity = (tenant_id or "unknown-tenant").strip() or "unknown-tenant"
    digest = hashlib.sha256(identity.encode("utf-8", errors="replace")).hexdigest()[:32]
    key = _SCAN_KEY_PREFIX + digest
    client = _redis()
    if client is not None:
        try:
            count, ttl = client.eval(
                "local n=redis.call('INCR',KEYS[1]); "
                "if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; "
                "return {n,redis.call('TTL',KEYS[1])}",
                1, key, SCAN_START_WINDOW_SECONDS,
            )
            return max(1, int(ttl)) if int(count) > SCAN_START_LIMIT else None
        except Exception as exc:  # noqa: BLE001 - scan launch protection is security-relevant
            if _is_production():
                raise ThrottleUnavailable("scan rate-limit store is unavailable") from exc
    elif _is_production():
        raise ThrottleUnavailable("scan rate-limit store is unavailable")

    now = time.time()
    with _scan_local_lock:
        count, expires_at = _scan_local.get(key, (0, 0.0))
        if expires_at <= now:
            count, expires_at = 0, now + SCAN_START_WINDOW_SECONDS
        count += 1
        _scan_local[key] = (count, expires_at)
        return max(1, int(expires_at - now)) if count > SCAN_START_LIMIT else None

# Public Trust Center intake uses the same shared Redis instance as auth throttles.
# A dedicated prefix prevents accidental key collisions with login/registration.
_TRUST_KEY_PREFIX = "kratos:trust-intake:"
_trust_local: dict[str, tuple[int, float]] = {}
_trust_local_lock = threading.Lock()


def consume_trust_request(key: str, limit: int, window_seconds: int) -> int:
    """Consume one public Trust Center request slot; return Retry-After (0 if allowed).

    Redis INCR+EXPIRE is atomic via Lua, so multiple API replicas share one fixed window.
    Production refuses intake when Redis is unavailable rather than silently falling back
    to per-process counters. Development keeps a small in-memory fallback for local work.
    """
    redis_client = _redis()
    redis_key = _TRUST_KEY_PREFIX + hashlib.sha256(key.encode("utf-8")).hexdigest()
    if redis_client is not None:
        script = """
        local n = redis.call('INCR', KEYS[1])
        if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
        local ttl = redis.call('TTL', KEYS[1])
        return {n, ttl}
        """
        try:
            count, ttl = redis_client.eval(script, 1, redis_key, int(window_seconds))
            if int(count) > int(limit):
                return max(1, int(ttl))
            return 0
        except Exception as exc:  # noqa: BLE001
            if _is_production():
                raise ThrottleUnavailable("shared Trust Center throttle unavailable") from exc
    elif _is_production():
        raise ThrottleUnavailable("shared Trust Center throttle unavailable")

    now = time.monotonic()
    with _trust_local_lock:
        count, expires = _trust_local.get(redis_key, (0, now + window_seconds))
        if now >= expires:
            count, expires = 0, now + window_seconds
        if count >= limit:
            return max(1, int(expires - now) + 1)
        _trust_local[redis_key] = (count + 1, expires)
        return 0
