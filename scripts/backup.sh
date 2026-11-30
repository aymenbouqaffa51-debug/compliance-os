#!/usr/bin/env bash
# Backup PostgreSQL and the credential state volume.
#
# DESIGN NOTES
# ------------
# **The credential key volume is part of the backup.** A database dump without the key
# that encrypted stored integration credentials is a restore that looks successful and
# then cannot use any of the secrets in it. Both must be captured together or the backup
# is incomplete in a way that only surfaces at restore time.
#
# **A partial backup is a failure, not a warning.** Until 7.3.6 this script echoed a
# warning when the state archive failed and then returned 0. The caller saw a green
# backup, the manifest listed only the dump, and the failure surfaced during a recovery.
# Every mandatory artefact is now verified before the manifest is written, and any failure
# exits non-zero with the diagnostic preserved.
#
# **The key archive is encrypted before it reaches disk.** It contains the key that
# decrypts every customer's stored integration credential and TOTP seed. Writing it
# beside the database dump means anyone who can read the backup bucket can decrypt
# all of them; bucket-level encryption does not help, because the bucket reader is the
# threat. A single mistake in the key handling path would compromise the platform's most
# sensitive stored secrets, so the safer default is to encrypt with an operator-supplied
# or KMS-provided key.
#
# **pg_dump uses the custom format.** A plain SQL dump cannot be restored selectively or
# in parallel; custom format (`-Fc`) can, which matters when a restore is urgent.
#
# **The dump is verified immediately.** An unreadable backup discovered during an outage
# is not a backup. `pg_restore --list` proves the archive is well-formed.
#
# **Retention is enforced.** An unbounded backup directory eventually fills the disk and
# breaks the database it was meant to protect.
#
# Environment:
#   BACKUP_DIR                     destination directory (default ./backups)
#   BACKUP_RETENTION_DAYS          prune older than N days (default 14)
#   BACKUP_ENCRYPTION_KEY_FILE     file containing the state-archive passphrase (REQUIRED)
#   BACKUP_KEY_ID                  identifier recorded in the manifest (default: derived)
#   BACKUP_ALLOW_UNENCRYPTED_STATE set to 1 ONLY for local development; never in production
#   COMPOSE_FILE                   compose file (default docker-compose.prod.yml)
#   COMPOSE_ENV_FILE               Compose interpolation file (default .env.prod)
#
# Usage: ./scripts/backup.sh [backup-dir]
set -euo pipefail

BACKUP_DIR="${1:-${BACKUP_DIR:-./backups}}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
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

mkdir -p "$BACKUP_DIR"

# Temp files are removed on any exit path, so a failed run never leaves a file that a
# later glob or a hurried operator could mistake for a valid artefact.
TMP_FILES=()
cleanup() {
  for f in "${TMP_FILES[@]:-}"; do
    [ -n "${f:-}" ] && rm -f "$f"
  done
}
trap cleanup EXIT

# fail() prints a reason a human can act on and stops the run. There is deliberately no
# path from here to exit 0.
fail() {
  echo "[backup] FATAL: $*" >&2
  echo "[backup] no manifest was written; this backup is NOT usable" >&2
  exit 1
}

echo "[backup] starting $STAMP"

# ---------------------------------------------------------------- key handling
# Resolve the state-archive passphrase BEFORE doing any work, so a misconfigured run
# fails in the first second rather than after a 20-minute dump.
ENCRYPT_STATE=1
if [ "${BACKUP_ALLOW_UNENCRYPTED_STATE:-0}" = "1" ]; then
  ENCRYPT_STATE=0
  echo "[backup] WARNING: BACKUP_ALLOW_UNENCRYPTED_STATE=1 — the key archive will be" >&2
  echo "[backup]          written in the clear. Permitted for local development only." >&2
elif [ -z "${BACKUP_ENCRYPTION_KEY_FILE:-}" ]; then
  fail "BACKUP_ENCRYPTION_KEY_FILE is not set. The credential-key archive contains the"
  fail "key that decrypts every stored integration credential. Refusing to write it"
  fail "unencrypted. Set BACKUP_ENCRYPTION_KEY_FILE, or set"
  fail "BACKUP_ALLOW_UNENCRYPTED_STATE=1 for a local development run."
elif [ ! -r "${BACKUP_ENCRYPTION_KEY_FILE}" ]; then
  fail "BACKUP_ENCRYPTION_KEY_FILE is set but not readable: $BACKUP_ENCRYPTION_KEY_FILE"
fi

if [ "$ENCRYPT_STATE" = "1" ] && [ ! -s "${BACKUP_ENCRYPTION_KEY_FILE:-/dev/null}" ]; then
  fail "the backup encryption key file is empty; an empty passphrase is not a key"
fi

# A stable identifier for the key, so restore can refuse a mismatched pair instead of
# producing a database that decrypts nothing. Hash the key, never record it.
KEY_ID="${BACKUP_KEY_ID:-}"
if [ -z "$KEY_ID" ] && [ "$ENCRYPT_STATE" = "1" ]; then
  KEY_ID="sha256:$(sha256sum "$BACKUP_ENCRYPTION_KEY_FILE" | cut -d' ' -f1 | cut -c1-16)"
fi
[ -n "$KEY_ID" ] || KEY_ID="none-unencrypted"

# -------------------------------------------------------------------- database
echo "[backup] dumping postgres"
TMP_DUMP="$(mktemp "$BACKUP_DIR/.db-$STAMP.XXXXXX")"
TMP_FILES+=("$TMP_DUMP")

if [ -n "${BACKUP_DATABASE_URL:-${DATABASE_URL:-}}" ]; then
  # Azure-managed PostgreSQL path: run pg_dump on the host/runner against the
  # private endpoint. The URL is never printed. Install the matching PostgreSQL
  # client package on the backup host and inject DATABASE_URL via Doppler.
  DB_URL="${BACKUP_DATABASE_URL:-${DATABASE_URL:-}}"
  command -v pg_dump >/dev/null 2>&1 || fail "pg_dump is required on this host for managed PostgreSQL backups"
  command -v pg_restore >/dev/null 2>&1 || fail "pg_restore is required on this host for managed PostgreSQL backups"
  if ! pg_dump --no-owner --no-acl --format=custom "$DB_URL" > "$TMP_DUMP"; then
    fail "managed PostgreSQL pg_dump failed"
  fi
else
  if ! docker compose "${COMPOSE_ARGS[@]}" exec -T postgres \
        pg_dump -U "${POSTGRES_USER:?}" -d "${POSTGRES_DB:?}" -Fc > "$TMP_DUMP"; then
    fail "pg_dump failed"
  fi
fi

# `|| true` is deliberately absent: a zero-byte dump is a failed backup, and pg_restore
# would reject it anyway.
if [ ! -s "$TMP_DUMP" ]; then
  fail "pg_dump produced an empty archive"
fi

# Verify the dump is readable NOW, not during an outage.
if [ -n "${BACKUP_DATABASE_URL:-${DATABASE_URL:-}}" ]; then
  if ! pg_restore --list "$TMP_DUMP" > /dev/null 2>&1; then
    fail "managed PostgreSQL dump failed pg_restore verification"
  fi
else
  if ! docker compose "${COMPOSE_ARGS[@]}" exec -T postgres \
        pg_restore --list < "$TMP_DUMP" > /dev/null 2>&1; then
    fail "dump failed pg_restore verification"
  fi
fi
mv "$TMP_DUMP" "$DUMP"
echo "[backup] dump verified readable"

# -------------------------------------------------------- credential key state
echo "[backup] archiving credential state"
TMP_STATE="$(mktemp "$BACKUP_DIR/.state-$STAMP.XXXXXX")"
TMP_FILES+=("$TMP_STATE")

# stderr is preserved to a log file rather than discarded, so a failure explains itself.
if ! docker compose "${COMPOSE_ARGS[@]}" exec -T backend \
      tar -czf - -C /var/lib/kratossec . \
      > "$TMP_STATE" 2> "$BACKUP_DIR/.state-$STAMP.err"; then
  echo "[backup] tar stderr:" >&2
  sed 's/^/[backup]   /' "$BACKUP_DIR/.state-$STAMP.err" >&2 || true
  rm -f "$BACKUP_DIR/.state-$STAMP.err"
  fail "credential state could not be archived; the database dump alone cannot decrypt stored credentials"
fi
rm -f "$BACKUP_DIR/.state-$STAMP.err"

if [ ! -s "$TMP_STATE" ]; then
  fail "credential state archive is empty"
fi

# A tar that runs to completion but produces a gzip without a valid stream is truncated.
# This catches a killed container mid-pipe, which the exit code does not.
if ! gzip -t "$TMP_STATE" 2>/dev/null; then
  fail "credential state archive is not a valid gzip stream (truncated?)"
fi
if ! tar -tzf "$TMP_STATE" > /dev/null 2>&1; then
  fail "credential state archive is not a readable tar"
fi

if [ "$ENCRYPT_STATE" = "1" ]; then
  echo "[backup] encrypting credential state"
  if ! openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt \
        -pass "file:$BACKUP_ENCRYPTION_KEY_FILE" \
        -in "$TMP_STATE" -out "$STATE_ENC" 2>/dev/null; then
    fail "state archive encryption failed"
  fi
  [ -s "$STATE_ENC" ] || fail "encrypted state archive is empty"

  # Prove the ciphertext decrypts with this key before discarding the plaintext. An
  # archive that cannot be decrypted is not a backup.
  if ! openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
        -pass "file:$BACKUP_ENCRYPTION_KEY_FILE" \
        -in "$STATE_ENC" 2>/dev/null | tar -tzf - > /dev/null 2>&1; then
    fail "encrypted state archive does not decrypt with the supplied key"
  fi
  rm -f "$TMP_STATE"
  STATE_FILE="$STATE_ENC"
  echo "[backup] state archive encrypted and round-trip verified"
else
  mv "$TMP_STATE" "$STATE_PLAIN"
  STATE_FILE="$STATE_PLAIN"
fi

# -------------------------------------------------------------------- manifest
# Written LAST and only after every artefact above has been verified. The existence of a
# manifest is therefore the single signal that this backup is complete.
echo "[backup] writing manifest"
{
  echo "timestamp=$STAMP"
  echo "retention_days=$RETENTION_DAYS"
  echo "key_id=$KEY_ID"
  echo "state_encrypted=$([ "$ENCRYPT_STATE" = "1" ] && echo yes || echo no)"
  echo "app_version=${KRATOSSEC_VERSION:-unknown}"
  echo "schema_revision=${SCHEMA_REVISION:-unknown}"
  echo "# sha256  filename  bytes"
  for f in "$DUMP" "$STATE_FILE"; do
    [ -f "$f" ] || fail "expected artefact missing at manifest time: $f"
    printf '%s  %s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(basename "$f")" "$(stat -c%s "$f")"
  done
} > "$MANIFEST"

# Re-read the manifest and re-hash every listed file. This catches a disk that accepted
# the writes but returned different bytes, and it proves the manifest is self-consistent.
echo "[backup] verifying manifest"
while read -r digest name _bytes; do
  case "$digest" in \#*|"") continue ;; esac
  actual="$(sha256sum "$BACKUP_DIR/$name" | cut -d' ' -f1)"
  [ "$digest" = "$actual" ] || fail "manifest checksum does not match $name"
done < <(grep -v '^#' "$MANIFEST" | grep -E '^[0-9a-f]{64}  ' || true)

# The manifest must list both mandatory artefacts, or the backup is incomplete by
# definition regardless of what else succeeded.
grep -q 'db-.*\.dump' "$MANIFEST" || fail "manifest does not list a database dump"
grep -q 'state-.*\.tar\.gz' "$MANIFEST" || fail "manifest does not list a state archive"

# A succeeded backup withholds nothing: report exactly what it wrote.
echo "[backup] verified: $(basename "$DUMP"), $(basename "$STATE_FILE"), $(basename "$MANIFEST")"

# ------------------------------------------------------------------- retention
echo "[backup] pruning older than ${RETENTION_DAYS}d"
find "$BACKUP_DIR" -maxdepth 1 -type f \
  \( -name 'db-*.dump' -o -name 'state-*.tar.gz' -o -name 'state-*.tar.gz.enc' \
     -o -name 'manifest-*.txt' \) \
  -mtime +"$RETENTION_DAYS" -print -delete | sed 's/^/[backup] removed /'

echo "[backup] done: $MANIFEST"
