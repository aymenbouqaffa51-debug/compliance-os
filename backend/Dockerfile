# Production image for the API, the Celery worker and Celery beat.
#
# LAYOUT CONTRACT -- READ THIS BEFORE CHANGING ANY `working_dir`
# ------------------------------------------------------------
# Everything the backend needs lives under /app:
#
#   /app/app/             the FastAPI package (`app.main:app`, `app.worker.celery`)
#   /app/compliance_os/   the engine (scoring, collectors, frameworks)
#   /app/alembic.ini      Alembic config -- MUST be beside the `migrations/` dir
#   /app/migrations/      the revisions
#
# That is why the image WORKDIR is /app and why `alembic`, `celery` and `uvicorn`
# all run from /app. docker-compose.prod.yml previously set `working_dir: /app/backend`
# for migrate/worker/beat, a path that DOES NOT EXIST in this image. Every one of
# those three services therefore failed at start -- `alembic.ini not found` for the
# migration and `ModuleNotFoundError: app` for the workers -- while the API (which
# inherited /app) came up fine. That asymmetry is why the bug survived review: the
# stack was "mostly up".
#
# Do not reintroduce /app/backend. If a layout change is ever needed, change it HERE
# and in the compose file together; tests/test_production_deploy.py asserts the two
# agree.

FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# libpq5 for psycopg; curl is used by the container HEALTHCHECK. tini gives us a
# correct PID 1 so SIGTERM reaches uvicorn/celery and a `docker stop` is a graceful
# shutdown rather than a 10-second wait followed by SIGKILL mid-request.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpq5 curl tini \
 && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt /app/requirements.txt
COPY backend/requirements-observability.txt /app/requirements-observability.txt
COPY backend/requirements-azure.txt /app/requirements-azure.txt
ARG INSTALL_AZURE_EXTRAS=0
RUN pip install -r /app/requirements.txt -r /app/requirements-observability.txt \
 && if [ "$INSTALL_AZURE_EXTRAS" = "1" ]; then pip install -r /app/requirements-azure.txt; fi

COPY compliance_os /app/compliance_os
COPY backend/app /app/app
COPY backend/alembic.ini /app/alembic.ini
COPY backend/migrations /app/migrations

# ------------------------------------------------------------------ non-root
#
# The uid is fixed at 10001 so a volume created by one image version is writable by
# the next, and so an operator can `chown 10001` a bind mount.
#
# THE STATE DIRECTORIES ARE CREATED **IN THE IMAGE**, and that is load-bearing. Docker
# initialises an empty named volume from the image's directory contents *including
# ownership*. Without these lines the `appstate`/`appdata` volumes were created as
# root:root, and appuser could not write the credential key there -- so the app fell
# back to an EPHEMERAL key and every stored integration credential became unreadable
# on the next restart. The container "started fine"; the damage only appeared days
# later when an integration token failed to decrypt.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser \
 && mkdir -p /var/lib/kratossec/data \
 && chown -R appuser:appuser /app /var/lib/kratossec

USER appuser

EXPOSE 8000

# Liveness only. Readiness is a *routing* decision made by Compose (`service_healthy`)
# and by the load balancer; baking a dependency check into the container healthcheck
# makes Docker restart a healthy pod every time the database blips.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8000/api/health/livez || exit 1

ENTRYPOINT ["/usr/bin/tini", "--"]

# The default command is the API. The worker and beat services override `command` in
# compose and share this exact image.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
