"""Evidence artifact storage: S3-compatible object storage, or local disk.

────────────────────────────────────────────────────────────────────────────────────
WHY THIS MODULE EXISTS
────────────────────────────────────────────────────────────────────────────────────
The product records evidence as METADATA: a control id, a summary, a hash of something the
customer pasted in. There was nowhere to put the actual document. For a GRC platform that
is the central gap -- an auditor does not accept "we have a policy", they want the PDF.

────────────────────────────────────────────────────────────────────────────────────
THREE BACKENDS, ONE INTERFACE, AND WHY EACH
────────────────────────────────────────────────────────────────────────────────────
* **Azure Blob Storage** uses the workload identity / DefaultAzureCredential when configured.
  **S3-compatible** (MinIO, AWS S3) is also supported. Both keep evidence off the app host.
* **Local disk** exists so a developer can run the suite and the app without standing up
  MinIO. It writes under `COMPLIANCE_EVIDENCE_DIR`.

The backend is chosen once, at first use, from configuration. It is NOT chosen per request:
a per-request choice means one upload can land in S3 and the next on disk, and the second
one is invisible to a backup taken of the first.

────────────────────────────────────────────────────────────────────────────────────
WHAT THIS MODULE DELIBERATELY DOES NOT DO
────────────────────────────────────────────────────────────────────────────────────
File extension allowlisting and byte-count limits are enforced before storage. Production
uploads also pass through a private ClamAV-compatible INSTREAM endpoint; production defaults
to fail-closed when that scanner is missing or unreachable. Development can explicitly run
with scanning off, but that mode is rejected by the production deployment validator. The
stored SHA-256 still proves which exact bytes were accepted and later downloaded.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Optional

# ───────────────────────────────────────────────────────────── policy

# Allowed content types, mapped from the extension we accept.
#
# An allowlist, not a denylist. Evidence documents are the one place a customer uploads a
# file that another party later opens, so the set is deliberately narrow: documents, images,
# and structured data. No archives (a ZIP is a delivery mechanism for anything, and
# extracting one safely is a separate problem), no executables, no HTML (which would be
# stored XSS if ever served inline).
ALLOWED_TYPES = {
    "pdf": "application/pdf",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "webp": "image/webp",
    "csv": "text/csv",
    "json": "application/json",
    "txt": "text/plain",
    "md": "text/markdown",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}

MAX_BYTES = 25 * 1024 * 1024   # 25 MB

# Read in 1 MB slices so a 25 MB upload never materialises in memory twice.
_CHUNK = 1024 * 1024
AV_MODE_ENV = "COMPLIANCE_AV_SCAN_MODE"
AV_HOST_ENV = "COMPLIANCE_AV_SCANNER_HOST"
AV_PORT_ENV = "COMPLIANCE_AV_SCANNER_PORT"


class StorageError(Exception):
    """A storage failure with a message safe to show a user."""


@dataclass
class StoredObject:
    key: str
    sha256: str
    size: int
    content_type: str


def _ext(filename: str) -> str:
    return (filename.rsplit(".", 1)[-1] if "." in filename else "").lower()


def scan_upload_bytes(data: bytes) -> None:
    """Scan uploaded bytes through a private ClamAV-compatible TCP service.

    The INSTREAM protocol frames each data chunk with a four-byte network-order length.
    `z` requests a NUL-terminated response. A malware hit, scanner error, timeout or
    unavailable scanner is a hard failure whenever mode is `required` (the production
    default). No object is written before this function returns successfully.
    """
    production = (os.environ.get("COMPLIANCE_ENV") or "").strip().lower() in {"prod", "production"}
    mode = (os.environ.get(AV_MODE_ENV) or ("required" if production else "off")).strip().lower()
    if mode not in {"off", "optional", "required"}:
        raise StorageError(f"{AV_MODE_ENV} must be off, optional or required")
    if production and mode != "required":
        raise StorageError("production uploads require COMPLIANCE_AV_SCAN_MODE=required")
    if mode == "off":
        return

    host = (os.environ.get(AV_HOST_ENV) or "").strip()
    if not host:
        if mode == "required":
            raise StorageError("antivirus scanner is required but COMPLIANCE_AV_SCANNER_HOST is not set")
        return
    try:
        port = int(os.environ.get(AV_PORT_ENV, "3310"))
    except ValueError as exc:
        raise StorageError("COMPLIANCE_AV_SCANNER_PORT must be an integer") from exc
    if not 1 <= port <= 65535:
        raise StorageError("COMPLIANCE_AV_SCANNER_PORT must be between 1 and 65535")

    try:
        with socket.create_connection((host, port), timeout=8.0) as conn:
            conn.settimeout(15.0)
            conn.sendall(b"zINSTREAM\0")
            for offset in range(0, len(data), 64 * 1024):
                chunk = data[offset:offset + 64 * 1024]
                conn.sendall(struct.pack("!I", len(chunk)))
                conn.sendall(chunk)
            conn.sendall(struct.pack("!I", 0))
            response = bytearray()
            while len(response) < 1024:
                part = conn.recv(256)
                if not part:
                    break
                response.extend(part)
                if b"\0" in response:
                    break
    except OSError as exc:
        if mode == "optional":
            return
        raise StorageError("antivirus scanner is unavailable; upload was not stored") from exc

    result = bytes(response).split(b"\0", 1)[0].decode("utf-8", "replace").strip()
    if result.endswith("FOUND"):
        raise StorageError("uploaded file was rejected by antivirus scanning")
    if result.endswith("OK"):
        return
    if mode == "optional":
        return
    raise StorageError("antivirus scanner returned an invalid response; upload was not stored")


def validate_upload(filename: str, size: int) -> str:
    """Check an upload against policy and return its canonical content type.

    Refusing here, before a single byte is written, means a rejected file never reaches
    storage -- so a customer cannot fill a bucket with files that were rejected on some
    later check.
    """
    ext = _ext(filename or "")
    if ext not in ALLOWED_TYPES:
        raise StorageError(
            "Unsupported file type %r. Allowed: %s."
            % (ext or "(none)", ", ".join(sorted(ALLOWED_TYPES)))
        )
    if size <= 0:
        raise StorageError("The uploaded file is empty.")
    if size > MAX_BYTES:
        raise StorageError(
            "The file is %.1f MB; the limit is %d MB."
            % (size / (1024 * 1024), MAX_BYTES // (1024 * 1024))
        )
    return ALLOWED_TYPES[ext]


# ───────────────────────────────────────────────────────────── backends

class _Backend:
    def put(self, key: str, data: bytes, content_type: str) -> None:  # pragma: no cover
        raise NotImplementedError

    def get(self, key: str) -> bytes:  # pragma: no cover
        raise NotImplementedError

    def delete(self, key: str) -> None:  # pragma: no cover
        raise NotImplementedError

    def name(self) -> str:  # pragma: no cover
        raise NotImplementedError


class LocalBackend(_Backend):
    """Filesystem storage rooted at a configured directory.

    Keys are treated as RELATIVE paths and are resolved against the root with a containment
    check. Without that check a crafted key such as ``../../etc/passwd`` would let a caller
    read outside the evidence directory -- path traversal through a storage key is the
    classic way an upload feature becomes a file-read primitive.
    """

    def __init__(self, root: str):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _resolve(self, key: str) -> Path:
        candidate = (self.root / key).resolve()
        if not str(candidate).startswith(str(self.root) + os.sep) and candidate != self.root:
            raise StorageError("invalid storage key")
        return candidate

    def put(self, key: str, data: bytes, content_type: str) -> None:
        path = self._resolve(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Write to a temp name then rename: a crash mid-write must not leave a truncated
        # file that looks like a complete artifact.
        tmp = path.with_suffix(path.suffix + ".part")
        tmp.write_bytes(data)
        tmp.replace(path)

    def get(self, key: str) -> bytes:
        path = self._resolve(key)
        if not path.exists():
            raise StorageError("the stored artifact is missing")
        return path.read_bytes()

    def delete(self, key: str) -> None:
        path = self._resolve(key)
        if path.exists():
            path.unlink()

    def name(self) -> str:
        return "local"


class S3Backend(_Backend):
    """S3-compatible object storage (AWS S3, MinIO, any S3 API)."""

    def __init__(self, bucket: str, endpoint_url: str = "", region: str = ""):
        try:
            import boto3
        except ImportError as exc:  # pragma: no cover
            raise StorageError(
                "S3 storage was configured but boto3 is not installed. Install it with "
                "`pip install boto3`, or unset S3_BUCKET to use local disk storage."
            ) from exc
        self.bucket = bucket
        self._client = boto3.client(
            "s3",
            endpoint_url=endpoint_url or None,
            region_name=region or None,
        )

    def put(self, key: str, data: bytes, content_type: str) -> None:
        try:
            self._client.put_object(
                Bucket=self.bucket, Key=key, Body=data, ContentType=content_type
            )
        except Exception as exc:  # noqa: BLE001
            raise StorageError("could not write the artifact to object storage: %s" % exc)

    def get(self, key: str) -> bytes:
        try:
            obj = self._client.get_object(Bucket=self.bucket, Key=key)
            return obj["Body"].read()
        except Exception as exc:  # noqa: BLE001
            raise StorageError("the stored artifact could not be read: %s" % exc)

    def delete(self, key: str) -> None:
        try:
            self._client.delete_object(Bucket=self.bucket, Key=key)
        except Exception:  # noqa: BLE001
            # Deleting a missing object is not an error worth surfacing: the caller wanted
            # it gone and it is gone.
            pass

    def name(self) -> str:
        return "s3"


class AzureBlobBackend(_Backend):
    """Private Azure Blob container accessed with managed identity / DefaultAzureCredential."""
    def __init__(self, account_url: str, container: str, client_id: str = ""):
        try:
            from azure.identity import DefaultAzureCredential
            from azure.storage.blob import BlobServiceClient, ContentSettings
        except ImportError as exc:  # pragma: no cover - optional Azure image extra
            raise StorageError("Azure Blob is configured but Azure SDK extras are missing; build with INSTALL_AZURE_EXTRAS=1") from exc
        try:
            credential = DefaultAzureCredential(managed_identity_client_id=client_id or None)
            self._service = BlobServiceClient(account_url=account_url, credential=credential)
            self._container = self._service.get_container_client(container)
            self._content_settings = ContentSettings
            if not self._container.exists():
                raise StorageError("configured Azure Blob container does not exist; provision it with Terraform")
        except StorageError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise StorageError("could not authenticate to Azure Blob Storage: %s" % str(exc)[:200]) from exc

    def put(self, key: str, data: bytes, content_type: str) -> None:
        try:
            self._container.get_blob_client(key).upload_blob(
                data, overwrite=True,
                content_settings=self._content_settings(content_type=content_type),
            )
        except Exception as exc:  # noqa: BLE001
            raise StorageError("could not write the Azure Blob artifact: %s" % str(exc)[:200]) from exc

    def get(self, key: str) -> bytes:
        try:
            return self._container.get_blob_client(key).download_blob().readall()
        except Exception as exc:  # noqa: BLE001
            raise StorageError("the Azure Blob artifact could not be read: %s" % str(exc)[:200]) from exc

    def delete(self, key: str) -> None:
        try:
            self._container.get_blob_client(key).delete_blob(delete_snapshots="include")
        except Exception as exc:  # noqa: BLE001
            # Missing blobs are idempotently deleted; other errors remain visible.
            if "BlobNotFound" not in str(exc):
                raise StorageError("could not delete the Azure Blob artifact: %s" % str(exc)[:200]) from exc

    def name(self) -> str:
        return "azure-blob"


_backend: Optional[_Backend] = None


def backend() -> _Backend:
    """The configured backend, built once.

    Order: Azure Blob when `AZURE_STORAGE_ACCOUNT_URL` is set, then S3 when `S3_BUCKET` is
    set, otherwise local disk. Azure uses DefaultAzureCredential / workload identity.
    """
    global _backend
    if _backend is not None:
        return _backend

    azure_url = (os.environ.get("AZURE_STORAGE_ACCOUNT_URL") or "").strip()
    azure_container = (os.environ.get("AZURE_STORAGE_CONTAINER") or "").strip()
    if azure_url:
        if not azure_url.startswith("https://") or not azure_container:
            raise StorageError("AZURE_STORAGE_ACCOUNT_URL must be HTTPS and AZURE_STORAGE_CONTAINER must be set")
        _backend = AzureBlobBackend(azure_url, azure_container, (os.environ.get("AZURE_CLIENT_ID") or "").strip())
    else:
        bucket = (os.environ.get("S3_BUCKET") or "").strip()
        if bucket:
            _backend = S3Backend(
                bucket,
                endpoint_url=(os.environ.get("S3_ENDPOINT_URL") or "").strip(),
                region=(os.environ.get("S3_REGION") or "").strip(),
            )
        else:
            root = (os.environ.get("COMPLIANCE_EVIDENCE_DIR") or "").strip()
            if not root:
                # Development default beside the state directory, so a local run persists
                # uploads across restarts instead of losing them to a temp dir.
                state = (os.environ.get("COMPLIANCE_STATE_DIR") or ".").strip()
                root = str(Path(state) / "evidence")
            _backend = LocalBackend(root)
    return _backend


def reset_backend() -> None:
    """Forget the cached backend. Used by tests and after a configuration change."""
    global _backend
    _backend = None


# ────────────────────────────────────────────────────────────── public API

def store_upload(
    tenant_id: str,
    client_id: str,
    filename: str,
    stream: BinaryIO,
    declared_size: int = 0,
) -> StoredObject:
    """Persist one uploaded artifact and return its identity.

    THE HASH IS COMPUTED FROM THE BYTES, NOT FROM THE CLAIM.
    `sha256` is derived while the bytes stream through, so it describes the file that was
    actually received. Hashing a client-supplied digest instead would let a caller upload
    one document and assert the hash of another, which defeats the tamper-evidence the
    whole record exists for.

    The key is namespaced `tenant/client/random.ext`. Random, not the filename: two
    customers can legitimately both upload `policy.pdf`, and a name collision would silently
    overwrite one customer's evidence with another's.
    """
    content_type = validate_upload(filename, declared_size)

    digest = hashlib.sha256()
    chunks: list[bytes] = []
    total = 0

    while True:
        chunk = stream.read(_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_BYTES:
            # Enforce during the read as well as from the declared size: a client can lie
            # about Content-Length, and a limit that trusts the header is not a limit.
            raise StorageError(
                "The file exceeds the %d MB limit." % (MAX_BYTES // (1024 * 1024))
            )
        digest.update(chunk)
        chunks.append(chunk)

    if total == 0:
        raise StorageError("The uploaded file is empty.")

    data = b"".join(chunks)
    scan_upload_bytes(data)
    ext = _ext(filename)
    key = "%s/%s/%s.%s" % (tenant_id, client_id, uuid.uuid4().hex, ext)
    backend().put(key, data, content_type)

    return StoredObject(
        key=key, sha256=digest.hexdigest(), size=total, content_type=content_type
    )


def fetch_artifact(key: str) -> bytes:
    return backend().get(key)


def verify_artifact(key: str, expected_sha256: str) -> bool:
    """Re-hash a stored artifact and compare against the recorded digest.

    A mismatch means the object changed after it was stored -- tampering, a bad restore, or
    silent corruption. The caller must treat that as a failure, not a warning.
    """
    data = backend().get(key)
    return hashlib.sha256(data).hexdigest() == (expected_sha256 or "")


def delete_artifact(key: str) -> None:
    backend().delete(key)


def storage_descriptor() -> dict:
    """Non-secret description of the active backend, for diagnostics.

    No bucket name, no credentials, no path: enough to answer "is this deployment using
    object storage?" without disclosing where the data lives.
    """
    try:
        b = backend()
    except StorageError as exc:
        return {"backend": "unavailable", "detail": str(exc)}
    return {"backend": b.name(), "max_bytes": MAX_BYTES,
            "allowed_types": sorted(ALLOWED_TYPES)}
