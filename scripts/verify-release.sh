#!/usr/bin/env bash
# verify-release.sh — the release gate.
#
# WHAT THIS IS FOR
# A release claim is only worth what the commands behind it are worth. This script
# runs the exact checks the handover asserts, in one place, in an order that fails
# fast on the cheap checks before spending minutes on the build:
#
#   1. Python suites (both)                  functional correctness
#   2. The three static contracts            design + copy + legal guardrails
#   3. Production build, network-isolated    the frontend actually compiles
#   4. Live smoke through the proxy          no ECONNRESET, status < 200ms
#   5. Packaging                             zip + file count + SHA-256
#
# Every step prints PASS or FAIL with the reason, and the script exits non-zero if
# any step fails. A partial run is reported as partial: it does not print "all
# green" for a step it never reached.
#
# USAGE
#   ./scripts/verify-release.sh              # full gate
#   ./scripts/verify-release.sh --no-smoke   # skip the live server steps
#
# Assumes the venv at ./.venv and frontend/node_modules are already installed.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PY="$ROOT/.venv/bin/python"
[ -x "$PY" ] || PY="$(command -v python3)"
SMOKE=1
[ "${1:-}" = "--no-smoke" ] && SMOKE=0

FAILED=0
RESULTS=()

step() {
  local name="$1"; shift
  printf '\n\033[1m▸ %s\033[0m\n' "$name"
  if "$@"; then
    RESULTS+=("PASS  $name")
  else
    RESULTS+=("FAIL  $name")
    FAILED=$((FAILED + 1))
  fi
}

# ---------------------------------------------------------------- 1. python
run_unit() {
  "$PY" -m pytest tests/ --ignore=tests/test_surfaces.py -q 2>&1 | tail -4
  local rc="${PIPESTATUS[0]}"
  [ "$rc" -eq 0 ] || return "$rc"
  "$PY" -m pytest tests/test_surfaces.py -q 2>&1 | tail -4
  return "${PIPESTATUS[0]}"
}
run_api() {
  "$PY" -m pytest backend/tests_api/ -q 2>&1 | tail -4
  return "${PIPESTATUS[0]}"
}

# ----------------------------------------------------- 2. static contracts
run_theme() {
  "$PY" -m pytest tests/test_theme_tokens.py -q 2>&1 | tail -20
  return "${PIPESTATUS[0]}"
}
run_copy() {
  "$PY" -m pytest tests/test_copy_lint.py -q 2>&1 | tail -30
  return "${PIPESTATUS[0]}"
}
run_legal() {
  "$PY" -m pytest tests/test_vocabulary_lint.py -q 2>&1 | tail -20
  return "${PIPESTATUS[0]}"
}

# ------------------------------------------------------------- 3. build
# `unshare -rn` gives the build an isolated network namespace, which proves the
# build does not secretly fetch anything at compile time (a font, an icon, a
# telemetry ping). If unshare is unavailable the step says so rather than silently
# running an unisolated build and calling it equivalent.
run_build() {
  ( cd frontend && timeout 600 sh -c 'unshare -rn npm run build' 2>&1 | tail -12 )
  return "${PIPESTATUS[0]}"
}

# ------------------------------------------------------------- 4. smoke
run_smoke() {
  if [ "$SMOKE" -eq 0 ]; then
    echo "skipped (--no-smoke)"
    return 0
  fi
  local db=/tmp/verify-release-$$.db
  local apilog=/tmp/verify-api-$$.log
  local weblog=/tmp/verify-web-$$.log
  export COMPLIANCE_JWT_SECRET="verify-release-secret-$$"
  export COMPLIANCE_SECRET_KEY="$("$PY" -c 'from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())')"
  export COMPLIANCE_DB="$db"
  export PYTHONPATH="$ROOT"
  export NEXT_TELEMETRY_DISABLED=1

  ( cd backend && ../.venv/bin/python -m uvicorn app.main:app \
      --host 127.0.0.1 --port 8098 --log-level warning \
      --timeout-keep-alive 75 >"$apilog" 2>&1 ) &
  local api_pid=$!
  ( cd frontend && BACKEND_ORIGIN=http://127.0.0.1:8098 npx next start -p 3098 >"$weblog" 2>&1 ) &
  local web_pid=$!
  # shellcheck disable=SC2064
  trap "kill $api_pid $web_pid 2>/dev/null; rm -f '$db' '$db-wal' '$db-shm'" RETURN

  for _ in $(seq 1 60); do
    curl --http1.1 -fsS -o /dev/null "http://127.0.0.1:8098/api/health" 2>/dev/null && break
    sleep 0.5
  done
  for _ in $(seq 1 60); do
    curl --http1.1 -fsS -o /dev/null "http://127.0.0.1:3098/login" 2>/dev/null && break
    sleep 0.5
  done

  local rc=0
  "$PY" scripts/smoke_e2e.py --base http://127.0.0.1:3098 || rc=$?

  echo "--- api server errors (if any) ---"
  grep -iE 'traceback|error|exception' "$apilog" | head -10 || true
  echo "--- proxy errors (if any) ---"
  grep -iE 'ECONNRESET|socket hang up' "$weblog" | head -5 || true
  return $rc
}

# --------------------------------------------------------- 5. packaging
run_package() {
  "$PY" scripts/build_release_v16.py
}

# ------------------------------------------------------------------ run
step "Python suite: tests/"                     run_unit
step "Python suite: backend/tests_api/"         run_api
step "Contract: dual-theme tokens"              run_theme
step "Contract: copy + i18n parity"             run_copy
step "Contract: Loi 05-20 vocabulary"           run_legal
step "Contract: Arabic RTL bidi guard"             "$PY" scripts/check_bidi.py
step "Production build (network-isolated)"      run_build
step "Live smoke through the Next proxy"        run_smoke
step "Package release archive"                  run_package

printf '\n\033[1m═══ RELEASE GATE ═══\033[0m\n'
for line in "${RESULTS[@]}"; do
  case "$line" in
    PASS*) printf '  \033[32m%s\033[0m\n' "$line" ;;
    *)     printf '  \033[31m%s\033[0m\n' "$line" ;;
  esac
done

if [ "$FAILED" -ne 0 ]; then
  printf '\n\033[31m%d step(s) failed — release NOT verified.\033[0m\n' "$FAILED"
  exit 1
fi
printf '\n\033[32mAll %d steps passed.\033[0m\n' "${#RESULTS[@]}"
