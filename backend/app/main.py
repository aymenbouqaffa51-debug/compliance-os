"""FastAPI application.

Run: uvicorn app.main:app --reload --port 8000
Docs: http://localhost:8000/docs

Set COMPLIANCE_JWT_SECRET and COMPLIANCE_SECRET_KEY in production. If they are
unset the app generates them per process, which invalidates sessions and
encrypted credentials on restart -- acceptable for local development only.
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from . import auditor_access, health, obs
from .db import init_db
from .routers import (
    agent,
    audit_binder,
    audit_workspace,
    auditor_room,
    auth,
    billing,
    catalogue_api,
    clients,
    custom_frameworks,
    endpoints,
    engagements,
    enterprise,
    evidence,
    identity_api,
    ka3kou3,
    mery_api,
    monitoring,
    notifications_api,
    operator_api,
    policies_api,
    product,
    product_events_api,
    questionnaires_api,
    reconcile_api,
    review,
    regional,
    morocco,
    scanners,
    scim_api,
    security_center,
    sso_api,
    templates,
    trust,
    trust_center,
    trust_docs,
    trust_requests,
    users,
    workbench,
    workflows,
    workspace,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Create tables and warn about missing production secrets at startup.

    Using the lifespan context (rather than @app.on_event) means the schema is
    created both under uvicorn and under TestClient, so tests exercise the same
    startup path as production.
    """
    # SCHEMA MANAGEMENT IS EXPLICIT, NOT AUTOMATIC.
    #
    # This used to call _apply_schema() unconditionally, which meant every API worker
    # ran Alembic -- and, on failure, fell back to create_all() -- on every start. In
    # the production compose stack that is a DDL race: two workers plus the one-shot
    # `migrate` service all touching schema at once. Worse, the create_all() fallback
    # turned a FAILED migration into a silently-half-migrated database, because the
    # exception was swallowed and the process reported healthy.
    #
    # Now COMPLIANCE_AUTO_MIGRATE decides:
    #   unset        -> migrate, as before (dev convenience, bare checkout, TestClient)
    #   "true"       -> migrate (the one-shot `migrate` service)
    #   "false"      -> do NOT touch schema (backend/worker/beat in production)
    #
    # And in production a migration failure RAISES instead of falling back, so a bad
    # deploy fails loudly rather than serving traffic against a wrong schema.
    # SECRETS FIRST. If the Fernet key or the JWT secret is missing, a placeholder or
    # malformed, the process must die BEFORE it can store a credential under the wrong
    # key. Doing this after schema setup would allow a window where the app is reachable
    # with a broken cipher.
    from .security import validate_production_secrets

    validate_production_secrets()
    # Regional deployment claims become a hard startup gate when explicitly enabled.
    # The validator checks all persistence/processing boundary declarations; actual
    # provider location still requires infrastructure attestation and independent audit.
    from .regional_runtime import validate_data_residency_config
    residency = validate_data_residency_config()
    if residency.get("mode") == "required":
        print("NOTICE: regional residency declarations complete; cloud attestation is still required.")
    if _auto_migrate_enabled():
        _apply_schema()
    elif _is_production():
        # Nothing to do here by design: `migrate` has already run and completed, and
        # every service depends on it via service_completed_successfully.
        pass
    if not os.environ.get("COMPLIANCE_JWT_SECRET"):
        print("WARNING: COMPLIANCE_JWT_SECRET is not set. Sessions will not survive a restart.")
    if not os.environ.get("COMPLIANCE_SECRET_KEY"):
        # Report the ACTUAL key source rather than a generic warning. The previous
        # message said "derived key", which was true of the old JWT-secret derivation
        # and became false -- and a startup banner that misdescribes key handling is
        # worse than none, because operators trust it.
        from .security import credential_key_status

        status = credential_key_status()
        if status.get("ok"):
            print("NOTICE: COMPLIANCE_SECRET_KEY is not set. " + status["detail"])
        else:
            print("WARNING: " + status["detail"])
    yield


# Initialize optional error reporting before FastAPI constructs its middleware stack.
from .observability import configure_sentry as _configure_sentry
_configure_sentry()

# THE SINGLE RELEASE STRING for the API process. `health.app_version()` and the
# /api/health payload both read this, so a version bump is one edit in the backend
# and tests/test_version_metadata.py still holds the four surfaces together.
APP_VERSION = "20.0.0"

app = FastAPI(
    lifespan=lifespan,
    title="Compliance OS API",
    version=APP_VERSION,
    description=(
        "Compliance evidence automation with a Moroccan regulatory layer. "
        "This API exposes readiness assessment, continuous monitoring, and "
        "evidence management. It does not issue certifications or attestations."
    ),
)

# CORS: explicit origins only. Never wildcard with credentials.
_origins = os.environ.get("COMPLIANCE_CORS_ORIGINS", "http://localhost:3000")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in _origins.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-TOTP-Required"],
)


@app.middleware("http")
async def observability(request: Request, call_next):
    """Correlation id, structured access log, and an honest 500 body.

    ORDERING MATTERS: this is registered before `security_headers`, and Starlette
    applies middleware in reverse registration order, so security headers are set
    first and this wrapper sees the final response. The correlation id is therefore
    available to every downstream log line, including one emitted while building the
    headers.

    The id is echoed back as X-Request-ID so a customer can quote it in a support
    ticket and an operator can find the exact log lines. It is accepted from the
    client only when it matches a strict charset, so a crafted header cannot forge a
    log record.
    """
    rid = obs.incoming_request_id(request.headers.get("x-request-id"))
    token = obs.set_request_id(rid)
    started = obs.Timer()
    try:
        with started:
            response = await call_next(request)
    except Exception:
        # The unhandled-exception path. Log it WITH the correlation id and re-raise so
        # TestClient and the server's own handler still behave normally; the point is
        # that the traceback is now joinable to the request that caused it.
        import logging

        logging.getLogger("kratossec.error").exception(
            "unhandled_exception",
            extra={"http_method": request.method, "http_path": request.url.path},
        )
        obs.reset_request_id(token)
        raise
    else:
        response.headers["X-Request-ID"] = rid
        obs.log_request(request.method, request.url.path, response.status_code,
                        getattr(started, "ms", 0.0))
        obs.reset_request_id(token)
        return response


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Baseline response headers.

    A platform that sells security assessment must not ship a JSON API that a
    browser will happily render as HTML, frame, or sniff. Each header here earns
    its place:

    * X-Content-Type-Options: nosniff -- without it, a JSON response containing
      attacker-influenced text (a client legal name, a vendor note) can be sniffed
      as HTML and executed.
    * Content-Security-Policy -- for /api, default-src 'none' plus frame-ancestors
      'none'. frame-ancestors is the modern frame control; X-Frame-Options is kept
      only because some older corporate proxies still read it.
    * Referrer-Policy: strict-origin-when-cross-origin -- keep full API paths off
      cross-origin referrers while retaining useful same-origin diagnostics.
    * Permissions-Policy -- this API needs no camera, microphone, geolocation or
      payment access. Denying them removes a class of injected-script capability.
    * Cross-Origin-Resource-Policy: same-origin -- stops another site embedding our
      JSON responses as a resource.
    * Strict-Transport-Security -- only on TLS deployments. Sending HSTS over plain
      HTTP is ignored by browsers and would be misleading in local development, so
      it is conditional on the request arriving as https (directly or via a
      terminating proxy).
    """
    response = await call_next(request)

    is_api = request.url.path.startswith("/api")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    )
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        if is_api else "default-src 'self'",
    )

    forwarded_proto = request.headers.get("x-forwarded-proto", "").lower()
    if request.url.scheme == "https" or forwarded_proto == "https":
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )

    return response


app.include_router(auth.router)
app.include_router(clients.router)
app.include_router(evidence.router)
app.include_router(mery_api.router)
app.include_router(monitoring.router)
app.include_router(auditor_room.router)
app.include_router(trust.router)
app.include_router(auditor_access.router)

# policies_api and questionnaires_api are registered BEFORE workspace.router on
# purpose. Both modules own the same two list/detail paths that workspace.py uses
# for the older uploaded-file pipeline, and FastAPI resolves duplicate paths in
# registration order. First registration wins the route; each detail handler then
# falls through to the workspace handler when the id is not one of its own rows,
# so both pipelines stay reachable. See the module docstrings.
app.include_router(policies_api.router)
app.include_router(questionnaires_api.router)
app.include_router(trust_requests.router)
app.include_router(users.router)
app.include_router(trust_center.router)

app.include_router(workspace.router)
app.include_router(agent.router)
app.include_router(scanners.router)
app.include_router(ka3kou3.router)
app.include_router(engagements.router)
app.include_router(reconcile_api.router)
app.include_router(billing.router)
app.include_router(product.router)
app.include_router(operator_api.system_router)
app.include_router(endpoints.router)
app.include_router(review.router)
app.include_router(product_events_api.router)
app.include_router(notifications_api.router)
app.include_router(workflows.router)
app.include_router(trust_docs.router)
app.include_router(operator_api.router)
app.include_router(workbench.router)
app.include_router(audit_binder.router)
app.include_router(custom_frameworks.router)
app.include_router(templates.router)
app.include_router(audit_workspace.router)
app.include_router(enterprise.router)
app.include_router(security_center.router)
app.include_router(health.router)
app.include_router(regional.router)
app.include_router(morocco.router)
# SSO is registered before the feature routers because its /api/sso/* paths do not
# overlap any existing route, but the ACS and callback must be reachable without a
# session -- which they are, since the router itself decides auth per endpoint.
app.include_router(sso_api.router)
app.include_router(scim_api.router)
app.include_router(identity_api.router)
# Public, unauthenticated, aggregate-only: the marketing page renders real catalogue
# counts instead of hard-coded ones. Contains no tenant data.
app.include_router(catalogue_api.router)




def _is_production() -> bool:
    """True when this process is a production deployment.

    Delegates to `security.is_production` so schema handling and secret validation
    cannot disagree about what "production" means -- two definitions is how one path
    ends up refusing to start while the other happily migrates.
    """
    from .security import is_production

    return is_production()


def _auto_migrate_enabled() -> bool:
    """Whether this process may touch schema at startup.

    Unset keeps the historical dev/TestClient behaviour. An explicit "false" is
    honoured everywhere, including non-production, because a staging run that sets
    it is asking the same question as production.
    """
    raw = (os.environ.get("COMPLIANCE_AUTO_MIGRATE", "") or "").strip().lower()
    if raw in ("false", "0", "no", "off"):
        return False
    return True


def _apply_schema() -> None:
    """Run Alembic migrations if configured; otherwise create tables directly.

    The create_all() fallback exists ONLY for a bare checkout with no migrations
    directory -- it is a developer convenience. In production a migration failure is
    re-raised, because silently creating whatever tables happen to be declared gives
    you a database that is neither at the old schema nor the new one, and the process
    then reports itself healthy.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    backend_root = os.path.dirname(here)
    ini = os.path.join(backend_root, "alembic.ini")
    production = _is_production()

    if os.path.isfile(ini):
        try:
            from alembic import command
            from alembic.config import Config

            cfg = Config(ini)
            cfg.set_main_option("script_location", os.path.join(backend_root, "migrations"))
            command.upgrade(cfg, "head")
            return
        except Exception as exc:  # noqa: BLE001
            if production:
                # FAIL CLOSED. Serving traffic against an unknown schema is worse than
                # refusing to start: every query becomes an undefined behaviour.
                raise RuntimeError(
                    "Alembic upgrade failed in production (%s). Refusing to start, "
                    "because the create_all() fallback would leave the schema in an "
                    "indeterminate state. Fix the migration and redeploy."
                    % type(exc).__name__
                ) from exc
            print("WARNING: alembic upgrade failed (%s); falling back to create_all" % type(exc).__name__)
    elif production:
        raise RuntimeError(
            "alembic.ini is missing in a production deployment. Migrations are the "
            "only supported way to build this schema in production."
        )
    init_db()


@app.get("/api/health")
def health_root():
    """Backwards-compatible shallow probe.

    Kept because the release contract, the Compose healthcheck and every existing
    client already probe this path. It stays SHALLOW on purpose -- the deep checks
    live at /api/health/readyz and must not be made mandatory for a liveness probe.
    """
    return {"status": "ok", "version": APP_VERSION}
