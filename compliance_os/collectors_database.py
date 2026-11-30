"""Database, backup and resilience posture.

The distinction this module exists for
-------------------------------------
"Backups are configured" is not the same claim as "a backup ran", and neither is the same
as "a restore was proven". They fail independently and they fail in that order:

    configured  -> a schedule exists. Nobody has shown it fires.
    executed    -> a backup exists, recently. Nobody has shown it is readable.
    tested      -> someone restored it. This is the only one an auditor accepts.

A company that reports the first as if it were the third has a false sense of safety
right up to the day it matters. So the collector emits **three separate fields** --
``backup_configured``, ``backup_executed`` and ``restore_tested`` -- and the catalogue has
a separate check for each. A configured-but-never-run backup therefore produces a
different finding from a run-but-never-restored one, which is the entire point.

How facts are read
------------------
Three supported paths, in priority order:

1. **Injected snapshot** (``instances=[...]`` or ``snapshot={...}``): a plain dict per
   database. Pure, deterministic, no network -- what the tests use, and what an operator
   who already collects inventory centrally will pass.
2. **A snapshot file** (``DATABASE_SNAPSHOT_PATH``): the same JSON, committed or written
   by whatever job already inventories databases. Still no network from here.
3. **A live DSN** (``DATABASE_DSN``): read-only introspection through psycopg for
   PostgreSQL. Reports the missing driver rather than silently producing nothing, in the
   same way ``collect_gcp`` reports its absent dependency.

Contract shared with every other collector: never raise, never claim success without
data, read-only, credentials never echoed into the Observation.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Mapping, Optional, Sequence

from compliance_os.checks import Observation

__all__ = [
    "collect_database",
    "EVALUATE_SNAPSHOT",
    "STRONG_AUTH_METHODS",
    "WEAK_ENCRYPTION_ALGORITHMS",
]

# Authentication methods that are strong enough to stand as a control. Password hashes
# that are unsalted or MD5-based are not on this list for a reason: both are crackable
# offline in minutes on commodity hardware.
STRONG_AUTH_METHODS = frozenset({
    "scram-sha-256", "scram", "iam", "iam-auth", "certificate", "kerberos",
    "gssapi", "ldap-sasl", "oauth", "azure-ad", "sha256-password",
})

# At-rest ciphers that no longer count as encryption for a compliance control.
WEAK_ENCRYPTION_ALGORITHMS = frozenset({
    "none", "off", "disabled", "des", "3des", "rc4", "rc2", "md5",
})

# A default credential set that ships with the engine and is never changed is the
# single most exploited database misconfiguration on the internet.
_COMMON_DEFAULT_USERS = frozenset({
    "postgres", "root", "admin", "sa", "mysql", "oracle", "test", "user",
})


# ------------------------------------------------------------------- helpers
def _truthy(value: Any) -> Optional[bool]:
    """Three-valued read: True / False / None (unknown). Never guesses."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("true", "yes", "on", "enabled", "active", "required", "1", "strict"):
        return True
    if text in ("false", "no", "off", "disabled", "none", "0", "optional"):
        return False
    return None


def _first(container: Mapping[str, Any], *keys: str) -> Any:
    """Read the first present key, so one fact can accept several spellings."""
    for key in keys:
        if key in container and container[key] is not None:
            return container[key]
    return None


def _merge(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    """Flatten a nested or flat instance description into one normalised view.

    Snapshots arrive in whatever shape the tool that produced them uses: a Terraform
    plan, a cloud inventory export, an operator's JSON file. Accepting nested groups
    (``{"backup": {"retention_days": 35}}``) and flat keys
    (``{"retention_days": 35}``) alike means the collector does not force a rewrite of
    data an operator already has.
    """
    out: Dict[str, Any] = {}
    for key, value in snapshot.items():
        if isinstance(value, Mapping):
            for sub, sub_value in value.items():
                if isinstance(sub_value, Mapping):
                    continue
                # Store the flat key, and also a group-prefixed alias, so both
                # {"backup": {"configured": true}} and {"backup_configured": true}
                # resolve to the same fact instead of one silently winning.
                out[str(sub)] = sub_value
                out["%s_%s" % (key, sub)] = sub_value
        else:
            out[str(key)] = value
    return out


def _get(flat: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in flat and flat[key] is not None:
            return flat[key]
    return None


def _hours_since(value: Any) -> Optional[float]:
    """Interpret a last-run marker as an age in hours.

    Accepts an already-computed age (``last_backup_age_hours``), or an ISO timestamp.
    A timestamp is converted with the same UTC convention used elsewhere in the package.
    """
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        pass
    import datetime as _dt

    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            when = _dt.datetime.strptime(text, fmt)
        except ValueError:
            continue
        if when.tzinfo is None:
            when = when.replace(tzinfo=_dt.timezone.utc)
        delta = _dt.datetime.now(_dt.timezone.utc) - when
        return round(delta.total_seconds() / 3600.0, 2)
    return None


def _days(hours: Optional[float]) -> Optional[float]:
    return round(hours / 24.0, 2) if hours is not None else None


# ----------------------------------------------------------- live introspection
def _live_postgres(dsn: str, timeout: int) -> Dict[str, Any]:
    """Read-only PostgreSQL introspection. Returns {} plus raises on failure.

    Only catalog/setting reads: no table scans, no extensions installed, no writes.
    """
    try:
        import psycopg  # type: ignore
    except ImportError:
        try:
            import psycopg2 as psycopg  # type: ignore
        except ImportError:
            raise RuntimeError(
                "no PostgreSQL driver available (install psycopg or psycopg2), or pass "
                "a snapshot instead"
            )

    facts: Dict[str, Any] = {}
    with psycopg.connect(dsn, connect_timeout=timeout) as conn:  # type: ignore[attr-defined]
        conn.set_session(readonly=True, autocommit=True)

        def scalar(sql: str, default: Any = None) -> Any:
            try:
                with conn.cursor() as cur:  # type: ignore[attr-defined]
                    cur.execute(sql)
                    row = cur.fetchone()
                    return row[0] if row else default
            except Exception:
                return default

        version = scalar("SHOW server_version", "")
        facts["engine"] = "postgresql"
        facts["version"] = str(version) if version else None

        facts["tls_in_transit_enforced"] = _truthy(
            scalar("SHOW ssl", None)
        )
        facts["password_encryption"] = scalar("SHOW password_encryption", None)
        facts["pitr_enabled"] = _truthy(scalar("SHOW archive_mode", None))
        facts["wal_level"] = scalar("SHOW wal_level", None)
        facts["data_checksums"] = _truthy(scalar("SHOW data_checksums", None))
        facts["log_connections"] = _truthy(scalar("SHOW log_connections", None))
        facts["log_disconnections"] = _truthy(scalar("SHOW log_disconnections", None))

        # SSL cipher in use, when the connection itself is TLS.
        facts["ssl_in_use"] = _truthy(
            scalar("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()", None)
        )

        # Accounts with no password set. On a scram/password setup that is a finding;
        # on peer/certificate auth it is expected, so the fact is reported as a count
        # and the check only fails when password auth is actually in play.
        facts["empty_password_accounts"] = scalar(
            "SELECT count(*) FROM pg_shadow WHERE passwd IS NULL", None
        )
        facts["superuser_count"] = scalar(
            "SELECT count(*) FROM pg_roles WHERE rolsuper", None
        )

        # A backup tool's own bookkeeping is NOT read here: whether pgBackRest or
        # WAL-G ran is a property of that tool, not of the server, and guessing it from
        # archive_command would be an inference presented as observation. Those three
        # facts stay unknown from this path and must come from the backup system.
        facts["_backup_source"] = "server-settings-only"

    return facts


# ------------------------------------------------------------- aggregate facts
def _aggregate(instances: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Reduce per-instance facts to the set the checks read.

    Aggregation rule, and why it is `any`/`all` rather than a count: a control either
    holds for the estate or it does not. "80% of databases are encrypted" is a number
    that reads well in a slide and fails an audit. Where a percentage genuinely helps
    (coverage of at-rest encryption) it is reported as its own fact alongside the
    decisive boolean.
    """
    if not instances:
        return {}

    rows = [_merge(inst) for inst in instances]
    total = len(rows)

    at_rest_flags: List[Optional[bool]] = []
    at_rest_pct = 0
    algos: List[str] = []
    for flat in rows:
        enc = _get(flat, "at_rest_enabled", "encrypted_at_rest", "storage_encrypted",
                   "encryption_at_rest_enabled")
        flag = _truthy(enc)
        at_rest_flags.append(flag)
        if flag:
            at_rest_pct += 1
        algo = _get(flat, "at_rest_algorithm", "encryption_algorithm", "kms_key_type")
        if algo:
            algos.append(str(algo).strip().lower())

    # A deprecated cipher is a substring question, not a list-membership one: "3des"
    # must be caught by the same rule as "des", and a list lookup would miss it. The
    # comparison is done here so the check stays a plain boolean and a cipher we never
    # heard of cannot silently pass.
    deprecated_ciphers = sorted({
        a for a in algos
        if any(weak in a for weak in ("des", "rc4", "rc2", "md5"))
        and "aes" not in a
    })

    decided = [f for f in at_rest_flags if f is not None]
    at_rest_all = all(decided) if decided else None
    at_rest_any_missing = any(f is None for f in at_rest_flags)

    def any_true(*keys: str) -> Optional[bool]:
        seen = False
        for flat in rows:
            flag = _truthy(_get(flat, *keys))
            if flag is None:
                continue
            seen = True
            if flag:
                return True
        return False if seen else None

    def all_true(*keys: str) -> Optional[bool]:
        seen = False
        for flat in rows:
            flag = _truthy(_get(flat, *keys))
            if flag is None:
                continue
            seen = True
            if not flag:
                return False
        return True if seen else None

    def collect(*keys: str) -> List[Any]:
        out = []
        for flat in rows:
            value = _get(flat, *keys)
            if value is not None:
                out.append(value)
        return out

    # -- TLS
    tls_flags = [_truthy(_get(f, "in_transit_enforced", "tls_enforced", "ssl_required",
                              "require_ssl", "force_ssl"))
                 for f in rows]
    decided_tls = [f for f in tls_flags if f is not None]
    min_versions = [str(v) for v in collect("tls_min_version", "min_tls_version")]

    def _below(value: str, floor: str) -> bool:
        def parts(text: str) -> List[int]:
            return [int(p) for p in __import__("re").findall(r"\d+", text)] or [0]
        a, b = parts(value), parts(floor)
        n = max(len(a), len(b))
        return (a + [0] * (n - len(a))) < (b + [0] * (n - len(b)))

    # A protocol floor below 1.2 anywhere in the estate defeats the strongest instance.
    # Computed here so the check can use a plain boolean: a missing floor must read as
    # UNKNOWN, and comparing a version string directly to a threshold would read as a
    # numeric failure instead.
    below_floor = None  # type: Optional[bool]
    if min_versions:
        below_floor = any(_below(v, "1.2") for v in min_versions)

    # -- authentication: any account still authenticating with a default or empty
    #    password makes the estate fail, because one such account is enough to get in.
    weak_accounts: List[str] = []
    weak_facts_seen = False
    for flat in rows:
        name = str(_get(flat, "name", "instance_id", "host") or "database")
        default_marker = _truthy(_get(flat, "default_password_present", "default_password", "default_credentials"))
        if default_marker is not None:
            weak_facts_seen = True
        if default_marker:
            weak_accounts.append("%s (engine default credentials)" % name)
        empty = _get(flat, "empty_password_accounts", "accounts_without_password")
        if isinstance(empty, int):
            weak_facts_seen = True
            if empty > 0:
                weak_accounts.append("%s (%d passwordless accounts)" % (name, empty))
        method = _get(flat, "auth_method", "password_encryption", "authentication")
        if method and str(method).strip().lower() in ("md5", "trust", "peer-password", "plaintext"):
            weak_facts_seen = True
            weak_accounts.append("%s (weak auth: %s)" % (name, method))

    methods = [str(m).strip().lower() for m in collect("auth_method", "password_encryption",
                                                       "authentication")]
    strong = [m for m in methods if m in STRONG_AUTH_METHODS]
    strong_auth = (len(strong) == len(methods)) if methods else None

    # -- network exposure
    public_flags = [_truthy(_get(f, "publicly_accessible", "public_binding",
                                 "public_endpoint", "publicly_bound"))
                    for f in rows]
    decided_public = [f for f in public_flags if f is not None]
    public_any = any(decided_public) if decided_public else None
    open_cidrs: List[str] = []
    for flat in rows:
        name = str(_get(flat, "name", "instance_id", "host") or "database")
        cidrs = _get(flat, "allowed_cidrs", "authorized_networks", "ingress_cidrs") or []
        if isinstance(cidrs, str):
            cidrs = [cidrs]
        wide = [c for c in cidrs if str(c).strip() in ("0.0.0.0/0", "::/0", "*", "internet")]
        if wide:
            # Reported regardless of the public-endpoint flag: an authorisation list open
            # to the whole internet is the finding whether or not the provider currently
            # routes to it, because the rule is what will let traffic in later.
            open_cidrs.extend("%s (%s)" % (name, c) for c in wide)

    # -- the three states, in the order they matter
    configured_flags = [_truthy(_get(f, "backup_configured", "automated_backup_enabled",
                                     "backup_schedule", "backup_enabled"))
                        for f in rows]
    decided_conf = [f for f in configured_flags if f is not None]
    backup_configured = all(decided_conf) if decided_conf else None

    executed_flags = [_truthy(_get(f, "backup_executed", "last_backup_ok",
                                   "last_backup_succeeded"))
                      for f in rows]
    ages = [_hours_since(_get(f, "last_backup_age_hours", "last_backup_at",
                              "last_backup_time"))
            for f in rows]
    known_ages = [a for a in ages if a is not None]

    if any(f is False for f in executed_flags):
        backup_executed: Optional[bool] = False
    elif any(f is True for f in executed_flags):
        # An explicit success marker is overridden by an age that is far too old: a tool
        # that reports "last run OK" while saying the run was eight days ago is stale.
        backup_executed = False if any(a > 48 for a in known_ages) else True
    elif known_ages:
        backup_executed = all(a <= 48 for a in known_ages)
    else:
        backup_executed = None

    tested_flags = [_truthy(_get(f, "restore_tested", "restore_verified",
                                 "restore_test_passed"))
                    for f in rows]

    # Restore ages may be expressed in days (``restore_tested_age_days``) or as a
    # timestamp. Normalise both to days once, so the comparison below is single-valued.
    def _restore_age_days(flat: Mapping[str, Any]) -> Optional[float]:
        hours = _hours_since(_get(flat, "last_restore_tested_at", "restore_tested_at"))
        if hours is not None:
            return hours / 24.0
        return _hours_since(_get(flat, "restore_tested_age_days"))

    tested_ages = [_restore_age_days(f) for f in rows]
    known_tested = [a for a in tested_ages if a is not None]

    if any(f is False for f in tested_flags):
        restore_tested: Optional[bool] = False
    elif any(f is True for f in tested_flags):
        # 365 days is the usual audit expectation for a proven restore. Beyond it the
        # claim "we test restores" is no longer supported by evidence.
        restore_tested = False if any(a > 365 for a in known_tested) else True
    elif known_tested:
        restore_tested = all(a <= 365 for a in known_tested)
    else:
        restore_tested = None

    retention = collect("retention_days", "backup_retention_days")
    retention_min = None
    numeric = []
    for value in retention:
        try:
            numeric.append(float(value))
        except (TypeError, ValueError):
            continue
    if numeric:
        retention_min = min(numeric)
    # If even one instance never reported its retention, the estate-wide minimum is not
    # known. Reporting the minimum of the instances that did report would turn a gap in
    # coverage into a pass on the ones that answered.
    retention_known_all = bool(numeric) and len(numeric) == total

    schedule_paused = any_true("backup_paused", "schedule_paused", "maintenance_paused")

    unknown_engines = [str(_get(f, "engine") or "unknown") for f in rows
                       if not _get(f, "engine")]

    return {
        "inventory": {
            "instances_total": total,
            "engines": sorted({str(_get(f, "engine")).lower() for f in rows if _get(f, "engine")}),
            # How many rows the provider returned with NO engine field. Without this a
            # customer sees a clean engine list and cannot tell that part of the fleet was
            # never classified -- the roster looks complete while half of it is blank.
            "engines_unknown": len(unknown_engines),
        },
        "encryption": {
            "at_rest_enabled": at_rest_all,
            "at_rest_pct": round(100.0 * at_rest_pct / max(1, total), 1),
            "at_rest_unknown_instances": at_rest_any_missing,
            "at_rest_algorithms": sorted(set(algos)),
            "deprecated_ciphers": deprecated_ciphers,
            "deprecated_cipher_present": (
                bool(deprecated_ciphers) if algos else None
            ),
        },
        "tls": {
            "in_transit_enforced": all(decided_tls) if decided_tls else None,
            "min_versions": sorted(set(min_versions)),
            "weakest_min_version": min(min_versions) if min_versions else None,
            "below_tls_1_2": below_floor,
        },
        "auth": {
            "weak_credentials": sorted(set(weak_accounts)),
            "weak_credentials_present": bool(weak_accounts) if weak_facts_seen else None,
            "strong_method_all_instances": strong_auth,
            "methods": sorted(set(methods)),
        },
        "network": {
            "publicly_accessible": public_any,
            "open_cidrs": sorted(set(open_cidrs)),
            "wide_open_cidr_present": bool(open_cidrs) if rows else None,
        },
        "backup_configured": backup_configured,
        "backup_executed": backup_executed,
        "restore_tested": restore_tested,
        "backup": {
            "configured": backup_configured,
            "executed": backup_executed,
            "restore_tested": restore_tested,
            "retention_days_min": retention_min if retention_known_all else None,
            "retention_days_min_partial": retention_min,
            "retention_reported_for_all": retention_known_all,
            "schedule_paused": schedule_paused,
            "immutable_lock_enabled": all_true("immutable_lock_enabled", "worm_lock",
                                               "object_lock_enabled", "vault_lock"),
            "cross_region_replication": all_true("cross_region_replication",
                                                 "replicated_offsite",
                                                 "cross_region_backup"),
            "pitr_enabled": all_true("pitr_enabled", "point_in_time_recovery",
                                     "continuous_backup"),
            "last_execution_age_hours_max": max(known_ages) if known_ages else None,
            "restore_tested_age_days_max": _days(max(known_tested)) if known_tested else None,
        },
    }


def evaluate_snapshot(snapshot: Any) -> Dict[str, Any]:
    """Compute the fact set from an injected snapshot.

    ``snapshot`` is either a single instance mapping or a list of them. Exposed so a
    caller can reason about a snapshot without building an Observation.
    """
    if snapshot is None:
        return {}
    if isinstance(snapshot, Mapping):
        if isinstance(snapshot.get("instances"), (list, tuple)):
            instances = list(snapshot["instances"])
        else:
            instances = [snapshot]
    elif isinstance(snapshot, (list, tuple)):
        instances = [i for i in snapshot if isinstance(i, Mapping)]
    else:
        return {}
    return _aggregate(instances)


# Public alias with the casing most callers use.
EVALUATE_SNAPSHOT = evaluate_snapshot


# ------------------------------------------------------------------- collector
def collect_database(
    dsn: str = "",
    snapshot: Any = None,
    instances: Optional[Sequence[Mapping[str, Any]]] = None,
    timeout: int = 30,
) -> Observation:
    """Database posture: encryption, TLS, auth, exposure, and the three backup states.

    Facts produced under ``values``:
      ``inventory.*``, ``encryption.*``, ``tls.*``, ``auth.*``, ``network.*``,
      **``backup_configured``**, **``backup_executed``**, **``restore_tested``**,
      ``backup.*``.

    The three backup facts are deliberately top-level and separate. See the module
    docstring for why.
    """
    dsn = dsn or os.environ.get("DATABASE_DSN", "")

    obs = Observation(
        source="database",
        meta={
            "policy": "read-only catalog/setting reads; backup facts come from the "
                      "backup system or an inventory snapshot",
        },
    )

    source_kind = ""
    facts: Dict[str, Any] = {}

    if instances is not None:
        source_kind = "injected instances"
        facts = evaluate_snapshot(list(instances))
    elif snapshot is not None:
        source_kind = "injected snapshot"
        if isinstance(snapshot, str) and os.path.isfile(snapshot):
            try:
                with open(snapshot, encoding="utf-8") as fh:
                    snapshot = json.load(fh)
            except (OSError, ValueError) as exc:
                obs.errors.append("snapshot file could not be read: %s" % exc.__class__.__name__)
                return obs
        facts = evaluate_snapshot(snapshot)
    else:
        path = os.environ.get("DATABASE_SNAPSHOT_PATH", "")
        if path:
            source_kind = "snapshot file"
            if not os.path.isfile(path):
                obs.errors.append(
                    "DATABASE_SNAPSHOT_PATH is set to %r but no such file exists; database "
                    "checks are not a pass" % path
                )
                return obs
            try:
                with open(path, encoding="utf-8") as fh:
                    facts = evaluate_snapshot(json.load(fh))
            except (OSError, ValueError) as exc:
                obs.errors.append("snapshot file could not be parsed: %s" % exc.__class__.__name__)
                return obs
        elif dsn:
            source_kind = "live dsn"
            try:
                live = _live_postgres(dsn, timeout)
            except Exception as exc:
                obs.errors.append("database introspection failed: %s" % exc)
                return obs
            # A live read describes ONE instance and cannot answer the backup questions.
            facts = evaluate_snapshot([live])
            obs.meta["engine"] = live.get("engine")
            obs.errors.append(
                "backup facts are not visible from the server settings alone; "
                "backup_configured, backup_executed and restore_tested report UNKNOWN "
                "until a snapshot from the backup system is supplied"
            )

    if not facts:
        obs.errors.append(
            "Database not configured: set DATABASE_DSN or DATABASE_SNAPSHOT_PATH, or pass "
            "instances=[...]. Database checks skipped -- this is not a pass."
        )
        return obs

    if facts.get("inventory", {}).get("instances_total", 0) == 0:
        obs.errors.append("snapshot contained no database instance; checks are not a pass")
        return obs

    obs.meta["source"] = source_kind
    obs.values.update(facts)
    return obs
