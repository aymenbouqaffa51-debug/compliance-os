#!/usr/bin/env bash
# Start Compliance OS locally, both services, in one command.
#
#   ./start-local.sh
#
# Then open http://localhost:3000
#
# The script generates the two secrets on first run and reuses them afterwards,
# so your data survives a restart. Delete .env.local to start fresh.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

ENV_FILE=".env.local"

# ---- 1. secrets ------------------------------------------------------------
if [ ! -f "$ENV_FILE" ]; then
  echo "Creating $ENV_FILE with fresh secrets..."
  PY=python3
  command -v python3 >/dev/null 2>&1 || PY=python
  [ -x ".venv/bin/python" ] && PY=".venv/bin/python"
  command -v python3 >/dev/null || PY=python
  JWT=$($PY -c "import secrets;print(secrets.token_urlsafe(48))")
  FER=$(
    $PY -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())" 2>/dev/null \
    || $PY -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
  )
  cat > "$ENV_FILE" <<EOF
COMPLIANCE_JWT_SECRET=$JWT
COMPLIANCE_SECRET_KEY=$FER
COMPLIANCE_DB="$ROOT/compliance.db"
EOF
  echo "  done."
fi

# Read the simple KEY=VALUE file as data, not shell code. This keeps paths containing
# spaces/parentheses (common on Linux desktops) from becoming shell syntax errors and
# prevents a stray character in a local env file from executing as a command.
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    ''|\#*) continue ;;
    *=*)
      key="${line%%=*}"
      value="${line#*=}"
      case "$key" in
        ''|*[!A-Za-z0-9_]*) continue ;;
      esac
      if [[ "$value" == \"*\" && "$value" == *\" ]]; then
        value="${value:1:${#value}-2}"
      fi
      export "$key=$value"
      ;;
  esac
done < "$ENV_FILE"

# ---- 2. python interpreter + deps ------------------------------------------
#
# PEP 668 "EXTERNALLY-MANAGED ENVIRONMENT"
# -----------------------------------------
# Debian/Ubuntu/Parrot now ship a system Python that REFUSES `pip install`:
#
#   error: externally-managed-environment
#
# That is deliberate OS policy -- a distro package manager owns those site-packages,
# and pip writing into them can break the system tools. The old script called
# `python3 -m pip install` unconditionally, so on every modern Linux box it died
# with that error and the stack never started.
#
# The fix is a virtualenv, which is what PEP 668 asks for. A venv inside the repo
# is used when the system interpreter lacks fastapi; a system interpreter that
# already has it (a developer's existing environment) is left alone so an existing
# setup keeps working.
#
# PY_BIN is the single interpreter every later step uses, so the API never starts on
# a different Python than the one the dependencies were installed into.
PY_BIN="python3"
command -v python3 >/dev/null 2>&1 || PY_BIN="python"

if ! PYTHONPATH="$ROOT:$ROOT/backend" "$PY_BIN" -c "import fastapi, alembic, compliance_os; import app.main" >/dev/null 2>&1; then
  if [ -x ".venv/bin/python" ] && PYTHONPATH="$ROOT:$ROOT/backend" .venv/bin/python -c "import fastapi, alembic, compliance_os; import app.main" >/dev/null 2>&1; then
    echo "Using existing .venv"
    PY_BIN=".venv/bin/python"
  else
    echo "The app runtime is incomplete under $PY_BIN; creating .venv (PEP 668 safe)..."
    "$PY_BIN" -m venv .venv 2>/dev/null || {
      echo "ERROR: could not create .venv." >&2
      echo "        Install the venv module (Debian/Ubuntu: apt install python3-venv)" >&2
      echo "        then run this script again." >&2
      exit 1
    }
    PY_BIN=".venv/bin/python"
    echo "Installing Python build and runtime dependencies into .venv ..."
    if ! "$PY_BIN" -m pip install -q --upgrade pip >/dev/null 2>&1; then
      echo "  (pip self-upgrade skipped)"
    fi
    # Install the PEP 517 build backend before editable install. Include the engine, API,
    # worker/payment runtime and test/dev packages so imports do not silently come from
    # an unrelated global Python environment.
    "$PY_BIN" -m pip install -q -r requirements.txt -r backend/requirements.txt -r backend/requirements-sso.txt -r backend/requirements-observability.txt -r requirements-dev.txt
    "$PY_BIN" -m pip install -q --no-build-isolation -e .
    echo "  done."
  fi
fi

# ---- 3. node deps ---------------------------------------------------------
if [ ! -d frontend/node_modules ]; then
  echo "Installing frontend dependencies (first run, takes a minute)..."
  (cd frontend && npm install --silent --no-fund --no-audit)
fi

# ---- 4. run both, stop together -------------------------------------------
cleanup() {
  echo
  echo "Stopping..."
  [ -n "${API_PID:-}" ] && kill "$API_PID" 2>/dev/null || true
  [ -n "${WEB_PID:-}" ] && kill "$WEB_PID" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo
echo "Starting API on http://localhost:8000 ..."
(
  cd backend
  COMPLIANCE_ENV=development PYTHONPATH="$ROOT:$ROOT/backend" "$PY_BIN" -m uvicorn app.main:app \
    --host 127.0.0.1 --port 8000 \
    --log-level warning \
    --timeout-keep-alive 75 \
    --timeout-graceful-shutdown 20 \
    --backlog 2048 \
    --limit-concurrency 256 \
    --proxy-headers --forwarded-allow-ips "127.0.0.1"
) &
API_PID=$!

# Why these flags (each one is a correctness fix, not tuning):
#
#   --timeout-keep-alive 75
#     uvicorn's default is 5s: it closes an idle keep-alive socket after five
#     seconds. Any client that reuses sockets therefore loses one mid-flight and
#     reports "socket hang up" / ECONNRESET. 75s is the nginx default and sits
#     comfortably above every client in play: the Next.js rewrite proxy (whose
#     http-proxy uses `agent: false`, i.e. a fresh upstream connection per request,
#     so it closes rather than reuses -- hence it is unaffected either way), the
#     browser's own connection reuse, and Caddy in compose.yaml, which DOES
#     keep-alive upstream. The backend must outlive its clients' keep-alive, and
#     this is the setting that makes it do so. Verified: with the 5s default, a
#     keep-alive client that idles 6s got RemoteDisconnected on reuse; with 75s it
#     does not.
#
#   --timeout-graceful-shutdown 20
#     Without an explicit value a shutdown can hang on an in-flight scan. 20s
#     bounds it so Ctrl-C always terminates.
#
#   --backlog 2048
#     The default listen backlog is small; a burst beyond it is refused at the
#     kernel, which the client sees as a connection reset. This is the other half
#     of "the proxy reported ECONNRESET while the backend was fine".
#
#   --limit-concurrency 256
#     A hard ceiling so a runaway client cannot create unbounded worker-thread
#     work. Above this uvicorn answers 503 instead of queueing, which is an honest
#     overload signal rather than a timeout.
#
#   --proxy-headers --forwarded-allow-ips 127.0.0.1
#     Local Next.js is the only trusted proxy and reaches this loopback listener.
#     Do not widen this to "*": that would let arbitrary clients forge X-Forwarded-For.
#
# NOTE: no --reload here. This script runs the local stack the way a user does;
# a reload watcher restarts the process on every file save, which drops in-flight
# requests (another source of resets) and doubles memory. Use `npm run dev` +
# `uvicorn --reload` directly when actively editing the backend.

# wait for the API to answer before starting the web app
echo -n "Waiting for the API"
API_READY=0
for _ in $(seq 1 40); do
  if curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1; then
    echo " ready."
    API_READY=1
    break
  fi
  if ! kill -0 "$API_PID" 2>/dev/null; then
    echo " stopped unexpectedly." >&2
    break
  fi
  echo -n "."
  sleep 0.5
done
if [ "$API_READY" != "1" ]; then
  echo "ERROR: backend did not become healthy within 20 seconds; frontend was not started." >&2
  exit 1
fi

echo "Starting web on http://localhost:3000 ..."
(
  cd frontend
  BACKEND_ORIGIN=http://127.0.0.1:8000 npm run dev
) &
WEB_PID=$!

cat <<EOF

  ────────────────────────────────────────────────────────
   Compliance OS is running

   Landing page   http://localhost:3000
   Sign in        http://localhost:3000/login
   Dashboard      http://localhost:3000/dashboard
   API docs       http://localhost:8000/docs

   First time? Create an account on the login page, then
   press "+ Client" in the header to add a company and scan
   its domain.

   Ctrl-C stops both services.
  ────────────────────────────────────────────────────────

EOF

wait
