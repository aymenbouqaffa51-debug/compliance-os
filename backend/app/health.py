"""Liveness and readiness probes that check DEPENDENCIES, not just the process.

WHY TWO ENDPOINTS AND NOT ONE
-----------------------------
A single `/health` returning `{"status": "ok"}` whenever the process is alive is the
most common lie in a container deployment. It answers "is Python running?" when the
operator's real question is "can this instance serve a customer right now?".

  /health/livez   Is this process wedged? Should the orchestrator RESTART it?
                  Deliberately shallow: a restart cannot fix an unreachable database,
                  and restarting every replica because PostgreSQL blipped turns a
                  30-second outage into a crash loop.

  /health/readyz  Should this instance receive TRAFFIC? Checks what a request needs:
                  database, schema revision, Redis (when configured), credential key.
                  A failure means "take me out of the load balancer", not "kill me".

READINESS CHECKS, AND WHY EACH ONE IS THERE
  database        A real `SELECT 1`, not a cached flag.
  migration       The database's alembic revision equals the code's head. Serving
                  traffic against a schema the code does not expect is undefined
                  behaviour, so it is a readiness failure rather than a warning.
  redis           Only when REDIS_URL is configured. No broker is not degraded; a
                  configured broker that is DOWN means the queue is dead.
  credential key  Stored integration credentials are Fernet-encrypted. An ephemeral
                  key makes every credential written this run unreadable on restart.
  worker          Advisory by default (an API can still serve reads), surfaced as a
                  degraded component and makeable fatal with COMPLIANCE_REQUIRE_WORKER.

NO SECRETS IN THE BODY, EVER. A health endpoint is usually unauthenticated and is
frequently scraped into a third-party monitor. It reports booleans, counts and a
revision id -- never a DSN, a key or a token. The database URL is reduced to its
dialect name for exactly that reason.
"""

from __future__ import annotations

import os
import time
from typing import Any, Dict

from sqlalchemy import text

from . import obs

# A dependency probe must never hang the probe endpoint itself.
_PROBE_BUDGET_S = float(os.environ.get("COMPLIANCE_PROBE_TIMEOUT", "3.0"))


def _truncate(value: str, limit: int = 240) -> str:
    return value if len(value) <= limit else value[:limit] + "..."


def _safe_error(exc: BaseException) -> str:
    """A one-line, credential-free description of a failed probe.

    Exception messages routinely embed a connection string, so the detail is passed
    through the same redactor the log pipeline uses rather than echoed verbatim.
    """
    detail = str(exc) or ""
    if detail:
        redacted = obs.redact(detail)
        detail = redacted if isinstance(redacted, str) else str(redacted)
        return _truncate("%s: %s" % (type(exc).__name__, detail))
    return type(exc).__name__


def check_database() -> Dict[str, Any]:
    """A real round-trip to the database."""
    started = time.perf_counter()
    try:
        from .db import engine

        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {
            "ok": True,
            "dialect": engine.dialect.name,
            "latency_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }
    except Exception as exc:  # noqa: BLE001 - a probe reports, it does not raise
        return {"ok": False, "error": _safe_error(exc)}


def check_migration() -> Dict[str, Any]:
    """Compare the database's alembic revision with the code's head."""
    try:
        from alembic.config import Config
        from alembic.runtime.migration import MigrationContext
        from alembic.script import ScriptDirectory

        from .db import engine

        backend_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        ini = os.path.join(backend_root, "alembic.ini")
        if not os.path.isfile(ini):
            return {"ok": True, "skipped": True,
                    "detail": "no alembic.ini; schema is managed by create_all"}

        cfg = Config(ini)
        cfg.set_main_option("script_location", os.path.join(backend_root, "migrations"))
        script = ScriptDirectory.from_config(cfg)
        heads = script.get_heads()

        with engine.connect() as conn:
            current = MigrationContext.configure(conn).get_current_revision()

        ok = bool(current) and current in heads
        out: Dict[str, Any] = {"ok": ok, "current": current or None,
                               "head": heads[0] if heads else None}
        if not ok:
            out["detail"] = (
                "database revision %r is not the code head %r; run `alembic upgrade head`"
                % (current, heads[0] if heads else None)
            )
        return out
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": _safe_error(exc)}


def check_redis() -> Dict[str, Any]:
    """Broker connectivity, only when a broker is configured."""
    url = os.environ.get("REDIS_URL", "").strip()
    if not url:
        return {"ok": True, "configured": False,
                "detail": "REDIS_URL is not set; background tasks are not enabled"}
    started = time.perf_counter()
    try:
        import redis  # imported lazily: an API-only install may not need it

        client = redis.Redis.from_url(url, socket_connect_timeout=_PROBE_BUDGET_S,
                                      socket_timeout=_PROBE_BUDGET_S)
        client.ping()
        return {"ok": True, "configured": True,
                "latency_ms": round((time.perf_counter() - started) * 1000.0, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "configured": True, "error": _safe_error(exc)}


def check_credential_key() -> Dict[str, Any]:
    """Is the credential cipher usable, and will it survive a restart?"""
    try:
        from .security import credential_key_status

        status = credential_key_status()
        return {
            "ok": bool(status.get("ok")),
            "source": status.get("source"),
            "portable": status.get("portable"),
            "detail": _truncate(str(status.get("detail", ""))),
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": _safe_error(exc)}


def check_mail() -> Dict[str, Any]:
    """Fail production readiness unless verification email is safely deliverable.

    This validates configuration only; a successful SMTP handshake/delivery to a real
    test recipient remains a deployment smoke test and is never implied by readiness.
    """
    try:
        from . import mailer

        production = (os.environ.get("COMPLIANCE_ENV") or "").strip().lower() in (
            "production", "prod"
        )
        transport = mailer.transport_name()
        errors = mailer.configuration_errors(production=production)
        if errors:
            return {
                "ok": False,
                "configured": transport == "smtp",
                "transport": transport,
                "invalid_configuration": errors,
                "detail": "SMTP configuration is incomplete or unsafe: " + ", ".join(errors),
            }
        if production and transport != "smtp":
            return {
                "ok": False,
                "configured": False,
                "transport": transport,
                "detail": "SMTP is required in production; account verification cannot be delivered",
            }
        return {
            "ok": True,
            "configured": transport == "smtp",
            "transport": transport,
            "detail": (
                "SMTP settings pass local validation; verify delivery to a real recipient before release"
                if transport == "smtp"
                else "development log transport is active; messages are not delivered"
            ),
        }
    except Exception as exc:  # noqa: BLE001 - readiness reports the failing component
        return {"ok": False, "error": _safe_error(exc)}


def check_worker() -> Dict[str, Any]:
    """Queue depth from the broker, when one is configured.

    Advisory: an API with an idle worker still serves reads. Whether a backlog should
    block readiness is an operator decision, expressed by COMPLIANCE_REQUIRE_WORKER.
    """
    url = os.environ.get("REDIS_URL", "").strip()
    if not url:
        return {"ok": True, "monitored": False, "detail": "no broker configured"}
    try:
        import redis

        client = redis.Redis.from_url(url, socket_connect_timeout=_PROBE_BUDGET_S,
                                      socket_timeout=_PROBE_BUDGET_S)
        depth = int(client.llen("celery"))
        require = (os.environ.get("COMPLIANCE_REQUIRE_WORKER", "") or "").lower() in (
            "1", "true", "yes", "on")
        result: Dict[str, Any] = {"ok": True, "monitored": True,
                                  "queue_depth": depth, "required": require}
        ceiling = int(os.environ.get("COMPLIANCE_MAX_QUEUE_DEPTH", "1000"))
        if require and depth > ceiling:
            result["ok"] = False
            result["detail"] = "queue depth %d exceeds the configured ceiling" % depth
        return result
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "monitored": True, "error": _safe_error(exc)}


def readiness() -> Dict[str, Any]:
    """Aggregate every readiness component into one honest verdict.

    Fatal: database, migration, credential key, mail in production, redis (when configured).
    Advisory: worker, unless COMPLIANCE_REQUIRE_WORKER is set.
    """
    started = time.perf_counter()
    components = {
        "database": check_database(),
        "migration": check_migration(),
        "redis": check_redis(),
        "credential_key": check_credential_key(),
        "mail": check_mail(),
        "worker": check_worker(),
    }

    failing = [
        name for name, state in components.items()
        if not state.get("ok") and not (name == "worker" and not state.get("required"))
    ]

    return {
        "ready": not failing,
        "failing": failing,
        "version": app_version(),
        "checked_in_ms": round((time.perf_counter() - started) * 1000.0, 2),
        "components": components,
    }


def app_version() -> str:
    """The single release string, read from the module that owns it."""
    try:
        from .main import APP_VERSION

        return APP_VERSION
    except Exception:  # noqa: BLE001
        return "unknown"


def liveness() -> Dict[str, Any]:
    """Is this process able to run? Intentionally shallow."""
    return {"live": True, "version": app_version()}

# --------------------------------------------------------------------- routes
#
# Under /api so they pass through the same reverse proxy as everything else, and
# Liveness remains unauthenticated for orchestrators. Dependency readiness is
# authenticated because it reveals the database dialect, schema revision and which
# infrastructure dependencies are configured; Compose uses livez for container health.

from fastapi import APIRouter, Depends  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from .deps import Principal, get_principal  # noqa: E402

router = APIRouter(prefix="/api/health", tags=["health"])


@router.get("/livez")
def livez():
    """Process liveness. 200 while the interpreter responds; never checks a dependency."""
    return liveness()


@router.get("/readyz")
def readyz(_principal: Principal = Depends(get_principal)):
    """Dependency readiness. 200 only when this instance can serve traffic.

    503 (not 200-with-a-false-flag) so a load balancer or `docker` healthcheck can act
    on it without parsing the body. The body still names the failing component, so an
    operator does not have to guess from a status code.
    """
    report = readiness()
    return JSONResponse(status_code=200 if report["ready"] else 503, content=report)
