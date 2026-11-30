"""Evidence artifact upload and download.

WHAT PROBLEM THIS SOLVES
The product could record that evidence exists -- a control id, a summary, a hash of
something the customer typed -- but there was nowhere to put the document itself. An
auditor does not accept "we have a policy"; they want the PDF. This router is the missing
half: real bytes, stored, hashed, and served back with the hash re-verified.

SECURITY PROPERTIES, EACH ENFORCED HERE RATHER THAN ASSUMED
  * TENANT + CLIENT ISOLATION. Every handler resolves the client through
    `get_client_or_404`, which scopes by the caller's tenant. A client id from another
    tenant is a 404 -- not a 403, because 403 would confirm the id exists.
  * ROLE. Upload and delete require a write role; download requires read. An external
    auditor can read evidence and never write it, which is the whole point of the role.
  * UPLOAD POLICY. Type allowlist and a 25 MB cap, enforced before a byte is stored and
    again while streaming (a client can lie about Content-Length).
  * INTEGRITY. The SHA-256 is computed from the received bytes. Download re-hashes the
    stored object and refuses to serve it if the digest no longer matches.
  * CONTENT SNIFFING. Downloads are served with `Content-Disposition: attachment` and
    `X-Content-Type-Options: nosniff`. Without both, a stored HTML file would execute in
    the customer's session on the product's own origin -- stored XSS via an upload.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import io
import logging
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import registry

from .. import models, reconcile_service, storage
from ..deps import (
    Principal,
    audit,
    get_client_or_404,
    get_db,
    get_principal,
    require_write,
    workspace_assignments,
    workspace_role,
)

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["evidence"])


def _evidence_or_404(db: Session, principal: Principal, client_id: str,
                     evidence_id: str) -> models.EvidenceRecord:
    """Fetch one evidence row, scoped to the caller's tenant and the given client."""
    client = get_client_or_404(db, principal, client_id)
    row = db.execute(
        select(models.EvidenceRecord).where(
            models.EvidenceRecord.id == evidence_id,
            models.EvidenceRecord.client_id == client.id,
            models.EvidenceRecord.tenant_id == principal.tenant_id,
        )
    ).scalars().first()
    if row is None:
        # 404 for a row in another tenant, exactly as for one that never existed.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "evidence not found")
    return row


@router.post("/clients/{client_id}/evidence/upload", status_code=201)
async def upload_evidence(
    client_id: str,
    request: Request,
    file: UploadFile = File(...),
    control_id: str = Form(""),
    framework_id: str = Form(""),
    kind: str = Form("artifact"),
    summary: str = Form(""),
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Store one evidence document and record its integrity metadata.

    Multipart because a file upload has to be. The declared size is taken from the upload
    for the early policy check and then ignored in favour of the real byte count, so a
    client cannot exceed the limit by lying about Content-Length.
    """
    client = get_client_or_404(db, principal, client_id)

    # Multipart filenames are untrusted metadata. Remove client-supplied path parts
    # and control characters before storing or reflecting the name in response headers.
    raw_filename = (file.filename or "").replace("\\", "/").strip()
    filename = "".join(ch for ch in raw_filename.rsplit("/", 1)[-1] if ord(ch) >= 32 and ord(ch) != 127)
    if not filename:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "a filename is required")
    if len(filename) > 255:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "filename must be 255 characters or fewer")

    control_id = (control_id or "").strip()
    framework_id = (framework_id or "").strip()
    kind = (kind or "artifact").strip().lower()
    summary = (summary or filename).strip()
    if kind not in {"attestation", "policy", "procedure", "screenshot", "report", "certificate", "artifact"}:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "unsupported evidence type")
    if len(kind) > 40 or len(summary) > 2000:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "evidence metadata exceeds the allowed length")
    if bool(framework_id) != bool(control_id):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "framework_id and control_id must be provided together; omit both for unlinked evidence",
        )

    # Link only to a framework explicitly selected for this client, and only to a
    # real control in that framework. The general evidence library remains supported
    # when BOTH identifiers are omitted; such records are never counted as control proof.
    if framework_id and control_id:
        existing_ids = db.execute(
            select(models.ControlState.framework_id).where(
                models.ControlState.tenant_id == principal.tenant_id,
                models.ControlState.client_id == client.id,
            ).distinct()
        ).scalars().all()
        target_ids = reconcile_service.resolve_target_frameworks(client, db, existing_ids)
        if framework_id not in target_ids:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "framework is not in this workspace's assessment scope")
        try:
            framework = registry.load_framework(framework_id)
        except registry.ComplianceError as exc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "framework not found") from exc
        if framework.by_id(control_id) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "control is not part of the selected framework")
        if workspace_role(db, principal, client.id) == "employee":
            assigned = workspace_assignments(db, principal, client.id)["controls"]
            if control_id not in assigned:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "control not found")

    # `size` on UploadFile is populated for multipart bodies parsed by Starlette. It is a
    # CLAIM for the pre-check only; the streaming path enforces the limit independently.
    declared = int(getattr(file, "size", 0) or 0)
    if declared == 0:
        # Some clients omit it. Read a bounded amount to find the true size rather than
        # letting a zero through the policy check.
        probe = await file.read(storage.MAX_BYTES + 1)
        await file.seek(0)
        declared = len(probe)
        if declared == 0:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "the uploaded file is empty")

    try:
        stored = storage.store_upload(
            principal.tenant_id, client.id, filename, file.file, declared_size=declared
        )
    except storage.StorageError as exc:
        # 415 for a type we do not accept, 413 for size: the distinction lets the UI show
        # "unsupported file" instead of "too big", which are different user actions.
        error_text = str(exc).lower()
        code = (
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
            if "exceed" in error_text or "limit" in error_text
            else status.HTTP_422_UNPROCESSABLE_ENTITY
            if "rejected by antivirus" in error_text
            else status.HTTP_503_SERVICE_UNAVAILABLE
            if "antivirus" in error_text or "scanner" in error_text
            else status.HTTP_415_UNSUPPORTED_MEDIA_TYPE
        )
        raise HTTPException(code, str(exc))
    except Exception as exc:  # noqa: BLE001
        log.exception("evidence upload failed for client %s", client.id)
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "the evidence store is unavailable; nothing was saved",
        ) from exc

    # Version = 1 + how many artifacts already exist for the same client+control+filename.
    # A re-upload of the same document is a NEW ROW rather than an overwrite: an auditor
    # needs to see what was submitted previously and when.
    prior = db.execute(
        select(models.EvidenceRecord).where(
            models.EvidenceRecord.tenant_id == principal.tenant_id,
            models.EvidenceRecord.client_id == client.id,
            models.EvidenceRecord.framework_id == framework_id,
            models.EvidenceRecord.control_id == control_id,
            models.EvidenceRecord.artifact_filename == filename,
        )
    ).scalars().all()

    rec = models.EvidenceRecord(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        control_id=control_id,
        framework_id=framework_id,
        kind=kind,
        summary=summary,
        source="upload",
        # `sha256` mirrors the artifact digest so existing consumers that read it keep
        # working. `artifact_sha256` is the authoritative integrity value; see the model.
        sha256=stored.sha256,
        collector="manual_upload",
        artifact_key=stored.key,
        artifact_filename=filename[:255],
        artifact_bytes=stored.size,
        artifact_content_type=stored.content_type,
        artifact_sha256=stored.sha256,
        artifact_version=len(prior) + 1,
        artifact_uploaded_at=_dt.datetime.now(_dt.timezone.utc),
    )
    db.add(rec)
    try:
        db.flush()
        audit(db, principal, "evidence.upload", "evidence", rec.id,
              {
                  "client_id": client.id,
                  "framework_id": framework_id,
                  "control_id": control_id,
                  "filename": filename[:200],
                  "bytes": stored.size,
                  "content_type": stored.content_type,
                  "sha256": stored.sha256,
                  "version": rec.artifact_version,
                  "auth_channel": getattr(principal, "auth_channel", ""),
              }, request)
        db.commit()
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        try:
            storage.delete_artifact(stored.key)
        except Exception:  # noqa: BLE001
            log.exception("orphaned evidence object cleanup failed after database write error")
        log.exception("evidence metadata commit failed for client %s", client.id)
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "evidence metadata could not be committed; upload was rolled back",
        ) from exc

    return {
        "id": rec.id,
        "client_id": client.id,
        "framework_id": rec.framework_id or "",
        "control_id": rec.control_id or "",
        "filename": rec.artifact_filename,
        "bytes": rec.artifact_bytes,
        "content_type": rec.artifact_content_type,
        "sha256": rec.artifact_sha256,
        "version": rec.artifact_version,
        "storage_backend": storage.backend().name(),
    }


@router.get("/clients/{client_id}/evidence/{evidence_id}/download")
def download_evidence(
    client_id: str,
    evidence_id: str,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Serve a stored artifact, re-verifying its integrity first.

    THE RE-HASH IS THE POINT. Serving bytes without checking them means the product can
    hand an auditor a document that differs from the one recorded -- silently, and with a
    green tick next to it. If the digest no longer matches, the download is refused with
    409 and the discrepancy is logged, because a mismatch is either tampering or
    corruption and both need a human.
    """
    rec = _evidence_or_404(db, principal, client_id, evidence_id)

    if not rec.artifact_key:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "this evidence item has no attached file",
        )

    # An employee may only download evidence for controls assigned to them.
    if workspace_role(db, principal, rec.client_id) == "employee":
        assigned = workspace_assignments(db, principal, rec.client_id)["controls"]
        if rec.control_id and rec.control_id not in assigned:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "evidence not found")

    try:
        data = storage.fetch_artifact(rec.artifact_key)
    except storage.StorageError as exc:
        raise HTTPException(status.HTTP_410_GONE, str(exc))

    actual = hashlib.sha256(data).hexdigest()
    if actual != (rec.artifact_sha256 or ""):
        log.error(
            "evidence integrity failure: id=%s expected=%s actual=%s",
            rec.id, rec.artifact_sha256, actual,
        )
        audit(db, principal, "evidence.integrity_failure", "evidence", rec.id,
              {"expected": rec.artifact_sha256, "actual": actual}, request)
        db.commit()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "the stored file does not match its recorded checksum; refusing to serve it",
        )

    audit(db, principal, "evidence.download", "evidence", rec.id,
          {"filename": rec.artifact_filename[:200]}, request)
    db.commit()

    # `attachment` + `nosniff` prevent a stored HTML/SVG from executing on our origin.
    safe_name = (rec.artifact_filename or "evidence").replace('"', "_")
    ascii_name = "".join(ch if 32 <= ord(ch) < 127 else "_" for ch in safe_name) or "evidence"
    encoded_name = quote(safe_name, safe="")
    headers = {
        "Content-Disposition": 'attachment; filename="%s"; filename*=UTF-8\'\'%s' % (ascii_name, encoded_name),
        "X-Content-Type-Options": "nosniff",
        "Content-Length": str(len(data)),
        # The digest is exposed so a recipient can verify independently what they received.
        "X-Content-SHA256": actual,
    }
    return StreamingResponse(
        io.BytesIO(data),
        media_type=rec.artifact_content_type or "application/octet-stream",
        headers=headers,
    )


@router.delete("/clients/{client_id}/evidence/{evidence_id}")
def delete_evidence_artifact(
    client_id: str,
    evidence_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Remove an evidence row and its stored object.

    The object is deleted BEFORE the row is committed, and a storage failure aborts the
    delete. The reverse order would leave an orphaned file with no record that it exists --
    an unaccounted-for document in the customer's bucket, which is exactly what an audit
    is supposed to make impossible.
    """
    rec = _evidence_or_404(db, principal, client_id, evidence_id)

    if rec.artifact_key:
        try:
            storage.delete_artifact(rec.artifact_key)
        except storage.StorageError as exc:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "the stored file could not be removed; the record was kept: %s" % exc,
            )

    audit(db, principal, "evidence.delete", "evidence", rec.id,
          {"filename": rec.artifact_filename[:200], "had_artifact": bool(rec.artifact_key)},
          request)
    db.delete(rec)
    db.commit()
    return {"id": evidence_id, "deleted": True}


@router.get("/storage/status")
def storage_status(principal: Principal = Depends(get_principal)):
    """Which storage backend is active, and the upload policy.

    Non-secret by construction: it reports the backend KIND and the policy, never a bucket
    name, endpoint or path. An operator needs to answer "is this deployment writing to
    object storage?" without the answer disclosing where.
    """
    _ = principal
    return storage.storage_descriptor()
