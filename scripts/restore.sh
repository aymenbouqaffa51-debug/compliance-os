#!/usr/bin/env bash
# Restore PostgreSQL and the credential state volume from a backup.
#
# DESIGN NOTES
# ------------
# **This is destructive and says so before doing anything.** `dropdb`/`createdb` on the
# target is not reversible. The script prints exactly what it will destroy and requires
# an explicit confirmation flag, so a mistyped command cannot wipe a live environment.
#
# **The state volume is restored too, or the credentials are useless.** A database
# restore without the key that encrypted stored integration credentials produces rows
# that raise `InvalidToken` on every read. Restoring half a backup is worse than
# restoring none, because it looks like success. Before 7.3.6 the missing-state case
# emitted a warning and continued; it is now a refusal.
#
# **Every check runs before the first destructive command.** A preflight phase verifies
# presence, checksums, key identity, archive readability and gzip integrity, and returns
# without touching the database if any of them fails. Nothing below the preflight line
# may run on a backup that has not fully passed.
#
# **A corrupt archive discovered after dropping the live database is unrecoverable.**
# That is why `pg_restore --list`, `gzip -t` and the manifest re-hash all happen up front.
#
# Usage: ./scripts/restore.sh <backup-dir> <stamp> --yes
set -euo pipefail

BACKUP_DIR="${1:?usage: restore.sh <backup-dir> <stamp> --yes}"
STAMP="${2:?usage: restore.sh <backup-dir> <stamp> --yes}"
CONFIRM="${3:-}"
COMPOSE="${COMPOSE_FILE:-docker-compose.prod.yml}"
COMPOSE_ENV="${COMPOSE_ENV_FILE:-.env.prod}"
COMPOSE_ARGS=(--profile local-infra -f "$COMPOSE")
if [ -f "$COMPOSE_ENV" ]; then
  COMPOSE_ARGS=(--profile local-infra --env-file "$COMPOSE_ENV" -f "$COMPOSE")
fi

# ---------------------------------------------------------------- db access
# ONE place that knows HOW to reach PostgreSQL.
#
# backup.sh already supports external/managed PostgreSQL through BACKUP_DATABASE_URL /
# DATABASE_URL (the Azure path in infra/azure/modules/data/main.tf). restore.sh did not: it
# hardcoded `docker compose exec -T postgres`, which fails on an Azure deployment where the
# local-infra Postgres container does not exist -- exactly when a restore is needed. Both
# paths now go through these two helpers, so a managed deployment can be restored at all.
MANAGED_DB_URL="${BACKUP_DATABASE_URL:-${DATABASE_URL:-}}"

pg_restore_cmd() {
  if [ -n "$MANAGED_DB_URL" ]; then
    command -v pg_restore >/dev/null 2>&1 || fail "pg_restore is required on this host for managed PostgreSQL restores"
    echo "pg_restore"
  else
    echo "docker compose ${COMPOSE_ARGS[*]} exec -T postgres pg_restore"
  fi
}

psql_cmd() {
  if [ -n "$MANAGED_DB_URL" ]; then
    command -v psql >/dev/null 2>&1 || fail "psql is required on this host for managed PostgreSQL restores"
    echo "psql --dbname=${MANAGED_DB_URL}"
  else
    echo "docker compose ${COMPOSE_ARGS[*]} exec -T postgres psql -U ${POSTGRES_USER:?} --dbname=${POSTGRES_DB:?}"
  fi
}

# psql_admin targets the maintenance database, which is where DROP/CREATE DATABASE runs.
psql_admin_cmd() {
  if [ -n "$MANAGED_DB_URL" ]; then
    echo "psql --dbname=${MANAGED_DB_URL}"
  else
    echo "docker compose ${COMPOSE_ARGS[*]} exec -T postgres psql -U ${POSTGRES_USER:?} --dbname=postgres"
  fi
}

DUMP="$BACKUP_DIR/db-$STAMP.dump"
STATE_PLAIN="$BACKUP_DIR/state-$STAMP.tar.gz"
STATE_ENC="${STATE_PLAIN}.enc"
MANIFEST="$BACKUP_DIR/manifest-$STAMP.txt"

[ "$CONFIRM" = "--yes" ] || {
  cat >&2 <<EOF
[restore] REFUSING TO RUN WITHOUT CONFIRMATION

This will DESTROY the current contents of database "\${POSTGRES_DB}" and replace
the credential state volume with the archive below. Both are irreversible.

  database : $DUMP
  state    : $STATE_ENC   (or $STATE_PLAIN)

Re-run with --yes at the end of the command to proceed.
EOF
  exit 2
}

# fail() is the only exit path inside preflight. It never mutates anything.
fail() {
  echo "[restore] FATAL: $*" >&2
  echo "[restore] nothing was changed" >&2
  exit 1
}

echo "[restore] preflight"

# ------------------------------------------------------- presence and manifest
[ -f "$DUMP" ] || fail "missing database dump: $DUMP"
[ -f "$MANIFEST" ] || fail "missing manifest: $MANIFEST (a backup without a manifest is not a verified backup)"

# Resolve which state archive this backup actually used.
if [ -f "$STATE_ENC" ]; then
  STATE="$STATE_ENC"
  STATE_ENCRYPTED=1
elif [ -f "$STATE_PLAIN" ]; then
  STATE="$STATE_PLAIN"
  STATE_ENCRYPTED=0
else
  fail "no credential state archive for stamp $STAMP; restoring the database alone would leave every stored credential undecryptable"
fi

manifest_value() {
  sed -n "s/^$1=//p" "$MANIFEST" | head -1
}

DECLARED_KEY_ID="$(manifest_value key_id)"
DECLARED_ENCRYPTED="$(manifest_value state_encrypted)"

# --------------------------------------------------------- checksum verification
# Re-hash every artefact the manifest lists. A truncated download or a partially
# synced off-site copy is caught here, before the database is touched.
echo "[restore] verifying checksums"
while read -r digest name _bytes; do
  case "$digest" in \#*|"") continue ;; esac
  path="$BACKUP_DIR/$name"
  [ -f "$path" ] || fail "manifest lists $name but the file is absent"
  actual="$(sha256sum "$path" | cut -d' ' -f1)"
  [ "$digest" = "$actual" ] || fail "checksum mismatch for $name (expected ${digest:0:12}…, got ${actual:0:12}…)"
done < <(grep -E '^[0-9a-f]{64}  ' "$MANIFEST" || true)

# The manifest itself must list both mandatory artefacts, or this is a partial backup
# that should never have been written.
grep -q 'db-.*\.dump' "$MANIFEST" || fail "manifest does not list a database dump"
grep -q 'state-.*\.tar\.gz' "$MANIFEST" || fail "manifest does not list a state archive"

# ------------------------------------------------------------- dump readability
echo "[restore] verifying dump is readable"
if [ -n "$MANAGED_DB_URL" ]; then
  pg_restore --list "$DUMP" > /dev/null || fail "dump failed pg_restore verification"
else
  docker compose "${COMPOSE_ARGS[@]}" exec -T postgres \
    pg_restore --list < "$DUMP" > /dev/null || fail "dump failed pg_restore verification"
fi

# ------------------------------------------------------------ state archive checks
echo "[restore] verifying state archive"
if [ "$STATE_ENCRYPTED" = "1" ]; then
  [ "$DECLARED_ENCRYPTED" = "yes" ] || fail "state archive is encrypted but the manifest does not say so; refusing to guess"
  [ -n "${BACKUP_ENCRYPTION_KEY_FILE:-}" ] || fail "state archive is encrypted; set BACKUP_ENCRYPTION_KEY_FILE to the key used at backup time"
  [ -r "$BACKUP_ENCRYPTION_KEY_FILE" ] || fail "backup key file is not readable: $BACKUP_ENCRYPTION_KEY_FILE"

  # Prove the key is the right one BEFORE any destructive step. A wrong key here means
  # the restore would complete and every stored secret would be permanently unreadable.
  ACTUAL_KEY_ID="sha256:$(sha256sum "$BACKUP_ENCRYPTION_KEY_FILE" | cut -d' ' -f1 | cut -c1-16)"
  if [ -n "$DECLARED_KEY_ID" ] && [ "$DECLARED_KEY_ID" != "none-unencrypted" ] \
     && [ "$DECLARED_KEY_ID" != "$ACTUAL_KEY_ID" ]; then
    fail "key mismatch: manifest was written with ${DECLARED_KEY_ID}, supplied key is ${ACTUAL_KEY_ID}"
  fi

  TMP_TAR="$(mktemp)"
  trap 'rm -f "${TMP_TAR:-}"' EXIT
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
    -pass "file:$BACKUP_ENCRYPTION_KEY_FILE" -in "$STATE" > "$TMP_TAR" \
    || fail "state archive did not decrypt with the supplied key"
  tar -tzf "$TMP_TAR" > /dev/null || fail "decrypted state archive is not a readable tar"
  echo "[restore] state archive decrypts and is readable"
else
  [ "$DECLARED_ENCRYPTED" = "no" ] || fail "manifest claims an encrypted state archive but only an unencrypted one is present"
  gzip -t "$STATE" || fail "state archive is not a valid gzip stream"
  tar -tzf "$STATE" > /dev/null || fail "state archive is not a readable tar"
  echo "[restore] WARNING: this backup's state archive is UNENCRYPTED. It was produced with" >&2
  echo "[restore]          BACKUP_ALLOW_UNENCRYPTED_STATE=1, which is a development setting." >&2
fi

# -------------------------------------------------------- schema compatibility
# A dump from a different schema restored over a live database fails at the FIRST QUERY,
# after the database is already gone. This used to print a warning and continue -- meaning the
# one case the check exists for (a mismatched restore) proceeded to DROP DATABASE anyway.
#
# It now REFUSES, per the deployment contract. There is exactly one legitimate mismatch:
# restoring an OLDER backup into a NEWER image and then running `alembic upgrade head`. That
# path is real disaster recovery, so it is permitted -- but only when the operator states it
# explicitly, because the alternative is a script that silently destroys a database whenever
# someone restores the wrong file.
DECLARED_REV="$(manifest_value schema_revision)"
CURRENT_REV="$(docker compose "${COMPOSE_ARGS[@]}" exec -T backend alembic current 2>/dev/null \
  | grep -oE '^[0-9a-f]{6,}' | head -1 || true)"

if [ -n "$DECLARED_REV" ] && [ "$DECLARED_REV" != "unknown" ] \
   && [ -n "$CURRENT_REV" ] && [ "$DECLARED_REV" != "$CURRENT_REV" ]; then
  if [ "${RESTORE_ALLOW_SCHEMA_MISMATCH:-0}" != "1" ]; then
    fail "backup schema is $DECLARED_REV but the running image is at $CURRENT_REV.
[restore]          Refusing: a mismatched dump fails at first query, after the database is
[restore]          already gone. If this is an OLDER backup being restored into a NEWER image
[restore]          and you intend to run 'alembic upgrade head' afterwards, re-run with
[restore]          RESTORE_ALLOW_SCHEMA_MISMATCH=1. If the backup is NEWER than this image,
[restore]          restore it onto a matching image instead -- the data cannot be downgraded."
  fi
  echo "[restore] OVERRIDE: schema $DECLARED_REV -> image $CURRENT_REV, acknowledged by" >&2
  echo "[restore]           RESTORE_ALLOW_SCHEMA_MISMATCH=1. Run 'alembic upgrade head'" >&2
  echo "[restore]           immediately after this restore completes." >&2
fi

# APPLICATION VERSION. Same reasoning at a coarser grain: the manifest records the app version
# that produced the dump. A difference is not automatically fatal the way a schema mismatch is
# (revisions are the authoritative check), so this is a loud note rather than a refusal --
# but it is recorded, so a restore that behaves oddly has a documented starting point.
DECLARED_APP="$(manifest_value app_version)"
RUNNING_APP="$(docker compose "${COMPOSE_ARGS[@]}" exec -T backend python -c \
  "import app.main as m; print(getattr(m, 'APP_VERSION', 'unknown'))" 2>/dev/null | tr -d '\r' || true)"
if [ -n "$DECLARED_APP" ] && [ "$DECLARED_APP" != "unknown" ] \
   && [ -n "$RUNNING_APP" ] && [ "$DECLARED_APP" != "$RUNNING_APP" ]; then
  echo "[restore] NOTE: backup was produced by app $DECLARED_APP; running image is $RUNNING_APP." >&2
fi

echo "[restore] preflight passed — proceeding with DESTRUCTIVE restore in 3s"
sleep 3

# ============================ destructive section ============================
# Nothing above this line mutated state. Nothing below it is reversible.

echo "[restore] dropping and recreating \${POSTGRES_DB}"
if [ -n "$MANAGED_DB_URL" ]; then
  # Maintenance database of a managed server: the URL's own database is the app DB, so
  # connect to `postgres` explicitly for DDL.
  ADMIN_URL="${MANAGED_DB_URL%/*}/postgres"
  psql --dbname="$ADMIN_URL" -v ON_ERROR_STOP=1 \
    -c "DROP DATABASE IF EXISTS \"${POSTGRES_DB}\";" \
    -c "CREATE DATABASE \"${POSTGRES_DB}\" OWNER \"${POSTGRES_USER}\";"
else
  docker compose "${COMPOSE_ARGS[@]}" exec -T postgres \
    psql -U "${POSTGRES_USER:?}" -d postgres -v ON_ERROR_STOP=1 \
    -c "DROP DATABASE IF EXISTS \"${POSTGRES_DB}\";" \
    -c "CREATE DATABASE \"${POSTGRES_DB}\" OWNER \"${POSTGRES_USER}\";"
fi

echo "[restore] loading dump"
if [ -n "$MANAGED_DB_URL" ]; then
  pg_restore --dbname="$MANAGED_DB_URL" --no-owner --no-acl < "$DUMP"
else
  docker compose "${COMPOSE_ARGS[@]}" exec -T postgres \
    pg_restore -U "${POSTGRES_USER:?}" -d "${POSTGRES_DB:?}" --no-owner --role="${POSTGRES_USER}" \
    < "$DUMP"
fi

# The state volume must be restored or stored credentials cannot be decrypted. Both
# branches are guaranteed reachable only after the preflight proved the archive good.
echo "[restore] restoring credential state"
if [ "$STATE_ENCRYPTED" = "1" ]; then
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
    -pass "file:$BACKUP_ENCRYPTION_KEY_FILE" -in "$STATE" \
    | docker compose "${COMPOSE_ARGS[@]}" exec -T backend tar -xzf - -C /var/lib/kratossec
else
  docker compose "${COMPOSE_ARGS[@]}" exec -T backend tar -xzf - -C /var/lib/kratossec < "$STATE"
fi

# --------------------------------------------------------------- post-checks
echo "[restore] verifying restored state"
if [ -n "$MANAGED_DB_URL" ]; then
  psql --dbname="$MANAGED_DB_URL" -tAc \
    "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';" \
    | grep -qE '^[1-9][0-9]*$' || fail "restored database has no tables"
else
  docker compose "${COMPOSE_ARGS[@]}" exec -T postgres \
    psql -U "${POSTGRES_USER:?}" -d "${POSTGRES_DB:?}" -tAc \
    "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';" \
    | grep -qE '^[1-9][0-9]*$' || fail "restored database has no tables"
fi

echo "[restore] done. Restart the api/worker so they reconnect:"
echo "          docker compose --env-file $COMPOSE_ENV -f $COMPOSE restart backend worker beat"
echo "[restore] then run the non-destructive restore drill before promoting:"
echo "          ./scripts/restore-drill.sh $BACKUP_DIR $STAMP"
