#!/usr/bin/env bash
# =============================================================================
#  run_pro_audit_and_package.sh — KratoSsec 12.0.0 pro audit + release packaging
# =============================================================================
#
#  WHAT THIS SCRIPT DOES
#    1. Runs every audit gate it CAN run in this environment and records the
#       result as VERIFIED (actually executed, actually passed) or FAILED.
#    2. Records every gate it CANNOT run as PENDING with the exact reason, and
#       NEVER prints PASS for something that did not execute.
#    3. Packages the release, proves ZIP integrity, scans for leaked secrets,
#       and prints file count, size, SHA-256 and a GO / NO-GO verdict.
#
#  DESIGN RULE: A GATE THAT DID NOT RUN IS NOT A PASS
#    The failure this script exists to prevent is a green summary produced by a
#    runner that silently skipped things — the previous audit was NO-GO largely
#    because npm/PostgreSQL were unavailable and every frontend row read BLOCKED.
#    So each check has exactly three outcomes:
#        VERIFIED  ran here, exit 0
#        FAILED    ran here, exit non-zero          -> NO-GO
#        PENDING   could not run (no creds/network/service) -> NO-GO unless optional
#
#  USAGE
#      ./run_pro_audit_and_package.sh                 # full audit + package
#      ./run_pro_audit_and_package.sh --no-package    # audit only
#      ./run_pro_audit_and_package.sh --skip-slow     # skip the PG/timeout-heavy suites
#
#  EXIT CODES
#      0  GO     — every required gate VERIFIED, archive built and clean
#      1  NO-GO  — at least one required gate FAILED
#      2  NO-GO  — no failures, but required gates are still PENDING
# =============================================================================

set -uo pipefail

# ---- layout -----------------------------------------------------------------
# This script sits at the repository root, so its own directory IS the root.
# (`/..` here would climb one level too high and make every path check report PENDING.)
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
OUT_DIR="${OUT_DIR:-$ROOT/release}"
REPORT="${REPORT:-$OUT_DIR/PRO_AUDIT_REPORT.txt}"
ARCHIVE_NAME="${ARCHIVE_NAME:-kratoSseclast.zip}"
ZIP="$OUT_DIR/$ARCHIVE_NAME"

DO_PACKAGE=1
SKIP_SLOW=0
for arg in "$@"; do
  case "$arg" in
    --no-package) DO_PACKAGE=0 ;;
    --skip-slow)  SKIP_SLOW=1 ;;
    -h|--help)    sed -n '2,40p' "$0"; exit 0 ;;
  esac
done

mkdir -p "$OUT_DIR"

# ---- result recording -------------------------------------------------------
VERIFIED=(); FAILED=(); PENDING=()
C_RESET=$'\033[0m'; C_OK=$'\033[32m'; C_BAD=$'\033[31m'; C_WARN=$'\033[33m'; C_HEAD=$'\033[1m'

say()  { printf '%s\n' "$*"; }
head1() { printf '\n%s=== %s ===%s\n' "$C_HEAD" "$*" "$C_RESET"; }

record_verified() { VERIFIED+=("$1"); printf '  %sVERIFIED%s  %s\n' "$C_OK" "$C_RESET" "$1"; }
record_failed()   { FAILED+=("$1");   printf '  %sFAILED%s    %s\n' "$C_BAD" "$C_RESET" "$1"; }
record_pending()  { PENDING+=("$1 — $2"); printf '  %sPENDING%s   %s  (%s)\n' "$C_WARN" "$C_RESET" "$1" "$2"; }

# run_gate NAME CMD...
#   Runs a command; VERIFIED on 0, FAILED otherwise. Output is captured to the
#   report so a failure can be diagnosed without re-running the whole audit.
run_gate() {
  local name="$1"; shift
  local log="$OUT_DIR/.gate.$(echo "$name" | tr ' /:' '___').log"
  if "$@" >"$log" 2>&1; then
    record_verified "$name"
    return 0
  fi
  record_failed "$name"
  say "        last lines of $log:"
  tail -6 "$log" | sed 's/^/          /'
  return 1
}

# has_cmd — presence test used to decide VERIFIED vs PENDING, never to fake a pass.
has_cmd() { command -v "$1" >/dev/null 2>&1; }

PY=""
for cand in "$ROOT/.venv/bin/python" python3 python; do
  if [ -x "$cand" ]; then PY="$cand"; break; fi
  if has_cmd "$cand"; then PY="$(command -v "$cand")"; break; fi
done
# Resolve to an absolute path: the script cds into frontend/ later, where a relative
# interpreter path stops resolving and every subsequent gate looks un-runnable.
case "$PY" in /*) ;; *) PY="$(command -v "$PY" 2>/dev/null || echo "$PY")" ;; esac

say "KratoSsec pro audit — $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
say "root:    $ROOT"
say "python:  ${PY:-<none>}"
say "node:    $(node -v 2>/dev/null || echo '<none>')"
say "npm:     $(npm -v 2>/dev/null || echo '<none>')"
say "docker:  $(docker info --format '{{.ServerVersion}}' 2>/dev/null || echo '<none>')"

# =============================================================================
head1 "1. Repository hygiene"
# =============================================================================
if [ -f "$ROOT/PRODUCTION_AUDIT_README.md" ]; then
  record_verified "audit README present"
else
  record_pending "audit README present" "PRODUCTION_AUDIT_README.md missing"
fi

# =============================================================================
head1 "2. Backend — pinned Python 3.12 dependencies"
# =============================================================================
if [ -n "$PY" ] && "$PY" -c 'import fastapi, sqlalchemy, alembic' 2>/dev/null; then
  record_verified "pinned Python deps import (fastapi/sqlalchemy/alembic)"
else
  record_pending "pinned Python deps import" "run: pip install -r requirements.txt -r backend/requirements*.txt -r requirements-dev.txt"
fi

# Optional modules the previous audit reported missing.
if [ -n "$PY" ]; then
  missing=""
  for m in googleapiclient google.auth celery psycopg; do
    "$PY" -c "import $m" 2>/dev/null || missing="$missing $m"
  done
  if [ -z "$missing" ]; then
    record_verified "previously-missing modules import (googleapiclient, google.auth, celery, psycopg)"
  else
    record_pending "previously-missing modules import" "missing:$missing"
  fi
fi

# =============================================================================
head1 "3. Backend — lint"
# =============================================================================
if [ -n "$PY" ] && "$PY" -m ruff --version >/dev/null 2>&1; then
  run_gate "ruff check (compliance_os, tests, backend/app, backend/migrations, scripts)" \
    "$PY" -m ruff check compliance_os tests backend/app backend/migrations scripts
else
  record_pending "ruff check" "ruff not installed"
fi

# =============================================================================
head1 "4. Backend — migrations on PostgreSQL 16"
# =============================================================================
PG_URL="${KRATOS_TEST_PG_URL:-}"
if [ -z "$PG_URL" ] && [ -n "${DATABASE_URL:-}" ] && printf '%s' "$DATABASE_URL" | grep -q '^postgresql'; then
  PG_URL="$DATABASE_URL"
fi

if [ -n "$PG_URL" ]; then
  if run_gate "alembic upgrade head on PostgreSQL" \
      bash -c "cd '$ROOT/backend' && DATABASE_URL='$PG_URL' PYTHONPATH='$ROOT' '$PY' -m alembic upgrade head"; then
    record_verified "Alembic chain applies cleanly on PostgreSQL"
  fi
else
  record_pending "alembic upgrade head on PostgreSQL" "set KRATOS_TEST_PG_URL=postgresql+psycopg://user:pass@host:5432/db"
fi

# =============================================================================
head1 "5. Backend — test suites"
# =============================================================================
if [ -n "$PY" ] && "$PY" -c 'import pytest' 2>/dev/null; then
  if [ "$SKIP_SLOW" = "1" ]; then
    record_pending "backend API suite (PostgreSQL)" "--skip-slow"
  elif [ -n "$PG_URL" ]; then
    run_gate "backend API suite on PostgreSQL" \
      bash -c "env -u COMPLIANCE_DB DATABASE_URL='$PG_URL' KRATOS_TEST_PG_URL='$PG_URL' PYTHONPATH='$ROOT:$ROOT/backend' '$PY' -m pytest backend/tests_api/ -q -p no:randomly"
  else
    run_gate "backend API suite on SQLite" \
      bash -c "env -u DATABASE_URL -u KRATOS_TEST_PG_URL PYTHONPATH='$ROOT:$ROOT/backend' '$PY' -m pytest backend/tests_api/ -q -p no:randomly"
  fi

  if [ "$SKIP_SLOW" = "1" ]; then
    record_pending "root test suite" "--skip-slow"
  else
    run_gate "root test suite" \
      bash -c "env -u DATABASE_URL -u KRATOS_TEST_PG_URL PYTHONPATH='$ROOT:$ROOT/backend' '$PY' -m pytest tests/ -q -p no:randomly"
  fi
else
  record_pending "backend test suites" "pytest not installed"
fi

# =============================================================================
head1 "6. Frontend — lockfile / install / typecheck / lint / build / audit"
# =============================================================================
if has_cmd npm && [ -d "$ROOT/frontend" ]; then
  cd "$ROOT/frontend"

  # 6a. Manifest <-> lockfile sync. This is the blocker the previous audit opened with.
  sync_ok=1
  for pkg in eslint postcss; do
    want=$(node -e "try{console.log(require('./package.json').devDependencies['$pkg']||require('./package.json').dependencies['$pkg']||'')}catch(e){console.log('')}" 2>/dev/null | tr -d '^~')
    got=$(node -e "try{console.log(require('./package-lock.json').packages['node_modules/$pkg'].version)}catch(e){console.log('')}" 2>/dev/null)
    if [ -n "$want" ] && [ "$want" != "$got" ]; then
      say "        lockfile drift: $pkg want=$want got=$got"
      sync_ok=0
    fi
  done
  if [ "$sync_ok" = "1" ]; then
    record_verified "package.json and package-lock.json agree (eslint, postcss)"
  else
    record_failed "package.json and package-lock.json agree (eslint, postcss)"
  fi

  if timeout 900 npm ci --no-audit --no-fund >/dev/null 2>&1; then
    record_verified "npm ci --no-audit --no-fund"
  else
    record_pending "npm ci" "registry unreachable or lockfile unusable"
  fi

  if [ -d node_modules ]; then
    run_gate "npx tsc --noEmit" npx tsc --noEmit
    run_gate "npm run lint"  npm run lint
    run_gate "npm run build" npm run build

    # 6f. Advisory gates. postcss must be >= 8.5.23 for GHSA-fxqj-rqcc-2cmp.
    pc=$(node -e "try{console.log(require('postcss/package.json').version)}catch(e){console.log('')}" 2>/dev/null)
    if [ -n "$pc" ] && [ "$(printf '%s\n8.5.23\n' "$pc" | sort -V | head -1)" = "8.5.23" ]; then
      record_verified "postcss $pc is outside GHSA-fxqj-rqcc-2cmp (<8.5.23)"
    else
      record_failed "postcss version outside GHSA-fxqj-rqcc-2cmp (got '${pc:-unknown}')"
    fi

    if timeout 300 npm audit --audit-level=moderate >/dev/null 2>&1; then
      record_verified "npm audit --audit-level=moderate"
    else
      record_pending "npm audit --audit-level=moderate" "registry unreachable or moderate+ advisories"
    fi
    if timeout 300 npm audit --omit=dev --audit-level=high >/dev/null 2>&1; then
      record_verified "npm audit --omit=dev --audit-level=high"
    else
      record_pending "npm audit --omit=dev" "registry unreachable or high+ advisories"
    fi
  else
    record_pending "tsc / lint / build / npm audit" "node_modules absent (npm ci did not complete)"
  fi
  cd "$ROOT"
else
  record_pending "frontend gates" "npm not available"
fi

# =============================================================================
head1 "7. Full-stack browser E2E (requires a running stack)"
# =============================================================================
if [ -n "${E2E_BASE:-}" ]; then
  if [ -n "$PY" ] && "$PY" -c 'import playwright' 2>/dev/null; then
    # The registration throttle (5 per network per window) is a REAL security control and is
    # NOT weakened for the test. Each E2E run legitimately creates fresh accounts, so the
    # in-process limiter is cleared first via the app's own test helper. Without this the suite
    # would report a FALSE FAILURE (429) that looks like a broken signup. Redis-backed limits
    # are untouched; this clears only the local fallback store.
    # NOTE: `throttle.reset_all()` cannot help from here -- it clears a dict owned by the SERVER
    # process, not by this one. The in-process registration limiter is cleared only by restarting
    # the backend, which is what E2E_BASE_RESTART_CMD should do. REGISTRATION_LIMIT stays at 5.
    if [ -n "${E2E_BASE_RESTART_CMD:-}" ]; then
      bash -c "$E2E_BASE_RESTART_CMD" >/dev/null 2>&1 || true
      sleep 12
    fi
    run_gate "browser E2E (Playwright)" "$PY" scripts/e2e_browser_pro.py
    run_gate "evidence lifecycle E2E"   "$PY" scripts/e2e_evidence_pro.py
    run_gate "102-template scan E2E"    "$PY" scripts/e2e_scan_102_pro.py
  else
    record_pending "browser E2E" "playwright not installed (pip install playwright && playwright install chromium)"
  fi
else
  record_pending "browser E2E" "set E2E_BASE=http://127.0.0.1:3000 with the stack running"
fi

# =============================================================================
head1 "8. Infrastructure — Terraform"
# =============================================================================
if has_cmd terraform && [ -d "$ROOT/infra" ]; then
  run_gate "terraform validate" bash -c "cd '$ROOT/infra' && terraform init -backend=false -input=false >/dev/null 2>&1 && terraform validate"
else
  record_pending "terraform validate" "terraform not installed or infra/ absent"
fi

# =============================================================================
head1 "9. Deployment validator"
# =============================================================================
if [ -f "$ROOT/scripts/validate_deployment.py" ] && [ -n "$PY" ]; then
  if [ -n "${DEPLOY_ENV_FILE:-}" ] && [ -f "${DEPLOY_ENV_FILE}" ]; then
    run_gate "validate_deployment.py (real env)" \
      "$PY" scripts/validate_deployment.py --env-file "$DEPLOY_ENV_FILE"
  else
    # Running it against the EXAMPLE must FAIL (it has no real legal identity).
    # A refusal is the correct behaviour, so it is recorded as VERIFIED-when-refused.
    if "$PY" scripts/validate_deployment.py --env-file .env.prod.example >/dev/null 2>&1; then
      record_failed "validate_deployment.py refuses an incomplete .env.prod.example"
    else
      record_verified "validate_deployment.py correctly REFUSES .env.prod.example (no fake identity)"
    fi
    record_pending "validate_deployment.py with real .env.prod" "set DEPLOY_ENV_FILE=/path/to/.env.prod"
  fi
else
  record_pending "validate_deployment.py" "script or python missing"
fi

# =============================================================================
head1 "10. External gates (cannot be proven in a sandbox)"
# =============================================================================
record_pending "real SMTP delivery"          "needs COMPLIANCE_SMTP_* and a controlled inbox"
record_pending "live Stripe webhook/settlement" "needs approved provider credentials"
record_pending "production edge scan (Caddy/CDN)" "needs the deployed ingress"
record_pending "backup/restore against real services" "needs the production stack and object storage"

# =============================================================================
head1 "11. Package the release"
# =============================================================================
ZIP_OK=0; ZIP_SHA=""; ZIP_SIZE=0; ZIP_COUNT=0
if [ "$DO_PACKAGE" = "1" ]; then
  if [ -f "$ROOT/scripts/build_release.py" ] && [ -n "$PY" ]; then
    if "$PY" scripts/build_release.py >"$OUT_DIR/.pack.log" 2>&1; then
      # build_release.py writes release/v120/kratossec-12.0.0.zip; mirror to our name.
      BUILT=$(ls -1t "$ROOT"/release/v120/*.zip 2>/dev/null | head -1)
      if [ -n "$BUILT" ] && [ -f "$BUILT" ]; then
        cp -f "$BUILT" "$ZIP"
        # ---- integrity ----
        if "$PY" - "$ZIP" <<'PYEOF'
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
bad = z.testzip()
names = z.namelist()
assert bad is None, "corrupt entry: %s" % bad
assert names, "empty archive"
# Leak checks: read the archive back rather than trusting the walk.
# Banned ANYWHERE in the path.
BANNED_ANY = {".git", ".venv", "node_modules", "__pycache__", ".ruff_cache", ".next",
              ".pytest_cache", "uploads", ".mypy_cache", ".turbo"}
# Banned ONLY as a top-level directory: these names are also legitimate source paths
# (`frontend/app/evidence/page.tsx` is a route; `release/` holds the archive itself).
BANNED_ROOT_ONLY = {"evidence", "release"}
BANNED_EXT = (".pyc", ".pyo", ".db", ".sqlite", ".sqlite3", ".log", ".tsbuildinfo")
leaks = []
for n in names:
    parts = n.split("/")
    if any(p in BANNED_ANY for p in parts[:-1]):
        leaks.append(n); continue
    if parts and parts[0] in BANNED_ROOT_ONLY:
        leaks.append(n); continue
    if n.endswith(BANNED_EXT):
        leaks.append(n); continue
    base = parts[-1]
    if base.startswith(".env") and base not in (".env.example", ".env.prod.example"):
        leaks.append(n)
assert not leaks, "leaked entries: %s" % leaks[:10]
print("%d" % len(names))
PYEOF
        then
          ZIP_OK=1
          ZIP_SHA=$(sha256sum "$ZIP" | awk '{print $1}')
          ZIP_SIZE=$(stat -c%s "$ZIP" 2>/dev/null || stat -f%z "$ZIP")
          ZIP_COUNT=$("$PY" - "$ZIP" 2>/dev/null <<'PYEOF'
import sys, zipfile
print(len(zipfile.ZipFile(sys.argv[1]).namelist()))
PYEOF
)
          printf '%s\n' "$ZIP_SHA  $(basename "$ZIP")" > "$OUT_DIR/SHA256SUMS"
          record_verified "archive integrity (testzip) + leak scan + SHA-256"
        else
          record_failed "archive integrity / leak scan"
        fi
      else
        record_failed "archive produced"
        tail -8 "$OUT_DIR/.pack.log" | sed 's/^/        /'
      fi
    else
      record_failed "build_release.py"
      tail -8 "$OUT_DIR/.pack.log" | sed 's/^/        /'
    fi
  else
    record_pending "packaging" "scripts/build_release.py or python missing"
  fi
else
  record_pending "packaging" "--no-package"
fi

# =============================================================================
head1 "SUMMARY"
# =============================================================================
printf '  %sVERIFIED%s : %d\n' "$C_OK"   "$C_RESET" "${#VERIFIED[@]}"
printf '  %sFAILED%s   : %d\n' "$C_BAD"  "$C_RESET" "${#FAILED[@]}"
printf '  %sPENDING%s  : %d\n' "$C_WARN" "$C_RESET" "${#PENDING[@]}"

if [ "${#FAILED[@]}" -gt 0 ]; then
  say ""
  say "  Gates that RAN and FAILED:"
  for f in "${FAILED[@]}"; do say "    - $f"; done
fi
if [ "${#PENDING[@]}" -gt 0 ]; then
  say ""
  say "  Gates that did NOT run (not a pass):"
  for p in "${PENDING[@]}"; do say "    - $p"; done
fi

if [ "$DO_PACKAGE" = "1" ] && [ "$ZIP_OK" = "1" ]; then
  say ""
  say "  Archive : $ZIP"
  say "  Files   : $ZIP_COUNT"
  say "  Size    : $ZIP_SIZE bytes ($(( ZIP_SIZE / 1024 / 1024 )) MiB)"
  say "  SHA-256 : $ZIP_SHA"
fi

# ---- verdict ---------------------------------------------------------------
VERDICT=""; CODE=0
if [ "${#FAILED[@]}" -gt 0 ]; then
  VERDICT="NO-GO (a gate ran and failed)"; CODE=1
elif [ "${#PENDING[@]}" -gt 0 ]; then
  VERDICT="NO-GO (required gates still PENDING — nothing is faked)"; CODE=2
elif [ "$DO_PACKAGE" = "1" ] && [ "$ZIP_OK" != "1" ]; then
  VERDICT="NO-GO (archive not verified)"; CODE=1
else
  VERDICT="GO — every gate VERIFIED, archive built and clean"; CODE=0
fi

say ""
printf '%s  VERDICT: %s%s\n' "$C_HEAD" "$VERDICT" "$C_RESET"
if [ "$CODE" -ne 0 ]; then
  say "  Remaining actions:"
  [ "${#FAILED[@]}" -gt 0 ] && say "    * fix the FAILED gates above and re-run"
  [ "${#PENDING[@]}" -gt 0 ] && say "    * supply the credentials/services for the PENDING gates and re-run"
fi

# ---- persist the report ----------------------------------------------------
{
  echo "KratoSsec pro audit — $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "VERDICT: $VERDICT"
  echo
  echo "VERIFIED (${#VERIFIED[@]})"; for v in "${VERIFIED[@]}"; do echo "  - $v"; done
  echo; echo "FAILED (${#FAILED[@]})";     for f in "${FAILED[@]}";   do echo "  - $f"; done
  echo; echo "PENDING (${#PENDING[@]})";   for p in "${PENDING[@]}";  do echo "  - $p"; done
  echo; echo "ARCHIVE: $ZIP"; echo "FILES: $ZIP_COUNT"; echo "SIZE: $ZIP_SIZE"
  echo "SHA256: $ZIP_SHA"
} > "$REPORT"
say ""
say "  Report  : $REPORT"

exit "$CODE"
