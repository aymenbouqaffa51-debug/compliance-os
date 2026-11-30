#!/usr/bin/env bash
# Non-destructive verification of a paired PostgreSQL + credential-state backup.
# This proves the artefacts are readable; it does NOT prove that a restore to a
# different host succeeds or that the key survives loss of the operator's vault.
set -euo pipefail

BACKUP_DIR="${1:?usage: restore-drill.sh <backup-dir> <stamp>}"
STAMP="${2:?usage: restore-drill.sh <backup-dir> <stamp>}"
COMPOSE="${COMPOSE_FILE:-docker-compose.prod.yml}"
COMPOSE_ENV="${COMPOSE_ENV_FILE:-.env.prod}"
COMPOSE_ARGS=(--profile local-infra -f "$COMPOSE")
if [ -f "$COMPOSE_ENV" ]; then
  COMPOSE_ARGS=(--profile local-infra --env-file "$COMPOSE_ENV" -f "$COMPOSE")
fi

DUMP="$BACKUP_DIR/db-$STAMP.dump"
STATE_PLAIN="$BACKUP_DIR/state-$STAMP.tar.gz"
STATE_ENC="$STATE_PLAIN.enc"
MANIFEST="$BACKUP_DIR/manifest-$STAMP.txt"
TMP_TAR=""
cleanup() { [ -z "$TMP_TAR" ] || rm -f "$TMP_TAR"; }
trap cleanup EXIT

fail() { echo "[restore-drill] FAIL: $*" >&2; exit 1; }

[ -s "$DUMP" ] || fail "missing or empty database dump: $DUMP"
[ -s "$MANIFEST" ] || fail "missing manifest: $MANIFEST"
if [ -f "$STATE_ENC" ]; then
  STATE="$STATE_ENC"
  ENCRYPTED=yes
elif [ -f "$STATE_PLAIN" ]; then
  STATE="$STATE_PLAIN"
  ENCRYPTED=no
else
  fail "missing credential-state archive"
fi

manifest_value() { sed -n "s/^$1=//p" "$MANIFEST" | head -1; }
DECLARED_ENCRYPTED="$(manifest_value state_encrypted)"
[ "$DECLARED_ENCRYPTED" = "$ENCRYPTED" ] || fail "manifest encryption flag does not match the archive"

# Verify every manifest-listed file before opening either archive.
COUNT=0
while read -r digest name _bytes; do
  case "$digest" in \#*|"") continue ;; esac
  path="$BACKUP_DIR/$name"
  [ -f "$path" ] || fail "manifest lists missing file: $name"
  actual="$(sha256sum "$path" | cut -d' ' -f1)"
  [ "$digest" = "$actual" ] || fail "checksum mismatch for $name"
  COUNT=$((COUNT + 1))
done < <(grep -E '^[0-9a-f]{64}  ' "$MANIFEST" || true)
[ "$COUNT" -ge 2 ] || fail "manifest does not checksum both required artefacts"

# pg_restore --list reads the custom-format archive without connecting or mutating data.
# MANAGED PostgreSQL: backup.sh supports BACKUP_DATABASE_URL / DATABASE_URL, so the drill must
# too. Hardcoding `docker compose exec postgres` made the drill fail on an Azure deployment
# where no local postgres container exists -- a false alarm at exactly the wrong moment.
MANAGED_DB_URL="${BACKUP_DATABASE_URL:-${DATABASE_URL:-}}"
if [ -n "$MANAGED_DB_URL" ]; then
  command -v pg_restore >/dev/null 2>&1 || fail "pg_restore is required on this host for a managed-PostgreSQL drill"
  pg_restore --list "$DUMP" > /dev/null \
    || fail "database dump is not readable by pg_restore"
else
  docker compose "${COMPOSE_ARGS[@]}" exec -T postgres pg_restore --list < "$DUMP" > /dev/null \
    || fail "database dump is not readable by the PostgreSQL tools in the deployment image"
fi

if [ "$ENCRYPTED" = yes ]; then
  [ -n "${BACKUP_ENCRYPTION_KEY_FILE:-}" ] || fail "set BACKUP_ENCRYPTION_KEY_FILE"
  [ -r "$BACKUP_ENCRYPTION_KEY_FILE" ] || fail "backup encryption key file is not readable"
  [ -s "$BACKUP_ENCRYPTION_KEY_FILE" ] || fail "backup encryption key file is empty"
  DECLARED_KEY_ID="$(manifest_value key_id)"
  ACTUAL_KEY_ID="sha256:$(sha256sum "$BACKUP_ENCRYPTION_KEY_FILE" | cut -d' ' -f1 | cut -c1-16)"
  [ -z "$DECLARED_KEY_ID" ] || [ "$DECLARED_KEY_ID" = "$ACTUAL_KEY_ID" ] \
    || fail "backup key identity does not match the manifest"
  TMP_TAR="$(mktemp)"
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
    -pass "file:$BACKUP_ENCRYPTION_KEY_FILE" -in "$STATE" -out "$TMP_TAR" \
    || fail "credential-state archive failed decryption"
  tar -tzf "$TMP_TAR" > /dev/null || fail "decrypted credential-state archive is not readable"
else
  [ "${BACKUP_ALLOW_UNENCRYPTED_STATE:-0}" = 1 ] \
    || fail "unencrypted credential-state archive is not permitted by this drill"
  gzip -t "$STATE" || fail "credential-state archive is not a valid gzip stream"
  tar -tzf "$STATE" > /dev/null || fail "credential-state archive is not readable"
fi

echo "[restore-drill] PASS: checksums, database archive, credential-state archive, and key identity verified"
echo "[restore-drill] This is an artefact-readability check; perform a full isolated restore to prove recovery."
