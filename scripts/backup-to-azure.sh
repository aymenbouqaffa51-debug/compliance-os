#!/usr/bin/env bash
# Create a verified encrypted local backup, then upload its artifacts to private Azure Blob.
set -euo pipefail
BACKUP_DIR="${1:-./backups}"
: "${AZURE_STORAGE_ACCOUNT_URL:?set AZURE_STORAGE_ACCOUNT_URL to the private Blob endpoint}"
: "${AZURE_BACKUP_CONTAINER:?set AZURE_BACKUP_CONTAINER}"
command -v azcopy >/dev/null 2>&1 || { echo "azcopy is required" >&2; exit 127; }

./scripts/backup.sh "$BACKUP_DIR"
# Prefer the VM/Container Apps managed identity. No account key or SAS token is created.
azcopy login --identity
shopt -s nullglob
manifests=("$BACKUP_DIR"/manifest-*.txt)
((${#manifests[@]} >= 1)) || { echo "No completed backup manifest found" >&2; exit 1; }
manifest="$(ls -1t "${manifests[@]}" | head -n 1)"
stamp="${manifest##*/manifest-}"
stamp="${stamp%.txt}"
files=("$BACKUP_DIR/db-$stamp.dump" "$BACKUP_DIR/state-$stamp.tar.gz.enc" "$manifest")
for file in "${files[@]}"; do
  [ -s "$file" ] || { echo "Incomplete backup set: $file" >&2; exit 1; }
done
for file in "${files[@]}"; do
  azcopy copy "$file" "${AZURE_STORAGE_ACCOUNT_URL%/}/${AZURE_BACKUP_CONTAINER}/$(basename "$file")" \
    --overwrite=false --check-length=true
 done
printf '[backup] uploaded %s artifacts to private Azure Blob storage\n' "${#files[@]}"
