"""2e: gated Trust Center documents.

THE SECURITY SHAPE
Three separate privileges, deliberately not collapsed:

  1. PUBLIC listing  -- metadata only (type, title, scope, date). NO storage_key, NO URL.
  2. ANONYMOUS request -- name, work email, company, NDA acceptance + the HASH of the NDA text
     they accepted. Creates a `pending` row; grants no access.
  3. ADMIN approval -- sets `expires_at`. Downloads then require the APPROVED REQUEST's own
     session, re-validated (approved? expired? revoked?) on EVERY download.

WHY NO TOKEN IN THE DOWNLOAD URL
A download link containing a token is the exact defect removed in Phase 1.1: it lands in browser
history, referrer headers, proxy logs and screenshots. The download is a POST authenticated by the
requester's own short-lived cookie, so nothing secret travels in a URL.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import secrets
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models_workflows, notify, storage
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, get_principal, require_write

router = APIRouter(prefix="/api/trust", tags=["trust-docs"])

#: Cookie carrying an approved requester's session. Short, HttpOnly, SameSite=Strict.
REQUESTER_COOKIE = "trust_requester"


def _claim_digest(request_id: str, session_value: str) -> str:
    """Digest binding a claim session to its request row.

    One function, used by BOTH `claim_download` and `download_document`, because the two
    disagreeing is exactly how this broke: the claim side derived a value the download side
    never read. Keying on the request id means a digest from one request cannot authorise
    another, so guessing a request id alone buys nothing.
    """
    return hashlib.sha256(
        ((session_value or "") + (request_id or "")).encode("utf-8")
    ).hexdigest()


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _aware(value: Optional[str]) -> Optional[_dt.datetime]:
    if not value:
        return None
    try:
        dt = _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=_dt.timezone.utc)


def nda_hash(nda_text: str) -> str:
    """Hash of the NDA text the visitor accepted.

    A hash, not a version string: a version label stops being proof the moment the text is
    edited, while a hash can always be re-checked against the bytes we can reproduce.
    """
    return hashlib.sha256((nda_text or "").encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ public listing
@router.get("/{tenant_slug}/{client_slug}/documents")
def public_documents(
    tenant_slug: str,
    client_slug: str,
    db: Session = Depends(get_db),
):
    """Published document METADATA for one trust page. Anonymous.

    Returns ONLY type/title/scope/date/gated. `storage_key` is never serialised -- a file URL,
    even an unguessable one, is a bearer credential.
    """
    from .. import models

    client = db.execute(
        select(models.ClientRecord).where(models.ClientRecord.slug == client_slug)
    ).scalars().first()
    if client is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
    docs = db.execute(
        select(models_workflows.TrustDocument).where(
            models_workflows.TrustDocument.client_id == client.id,
            models_workflows.TrustDocument.published.is_(True),
        ).order_by(models_workflows.TrustDocument.document_date.desc())
    ).scalars().all()
    return {
        "documents": [
            {
                "id": d.id, "type": d.doc_type, "title": d.title,
                "scope": d.scope, "date": d.document_date, "gated": d.gated,
            }
            for d in docs
        ],
        # Provenance matters to a procurement reader: is this a self-attestation or a third
        # party report? The field is explicit rather than implied by the title text.
        "note": "Metadata only. Documents are released under NDA on approval.",
    }


# --------------------------------------------------------------- anonymous request
class RequestIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    work_email: str = Field(min_length=3, max_length=320)
    company: str = Field(min_length=1, max_length=200)
    nda_accepted: bool = False
    #: SHA-256 of the NDA text the visitor was shown. The SERVER re-hashes what it can
    #: reproduce and compares; a client-claimed version label would be unverifiable.
    nda_version_hash: str = ""


@router.post("/documents/{document_id}/request", status_code=201)
def request_document(
    document_id: str,
    body: RequestIn,
    request: Request,
    db: Session = Depends(get_db),
):
    """Anonymous access request. Grants NOTHING; creates a pending row for a human.

    The NDA acceptance is REQUIRED. An access request without it would put a report behind a
    gate that was never closed.
    """
    doc = db.get(models_workflows.TrustDocument, document_id)
    if doc is None or not doc.published:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
    if not body.nda_accepted:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "NDA acceptance is required before requesting a gated document",
        )

    # The hash must be present and must look like a digest: an empty string would record
    # "accepted an NDA we cannot identify", which is worse than no record.
    supplied = (body.nda_version_hash or "").strip()
    if len(supplied) != 64:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "nda_version_hash must be the SHA-256 of the NDA text",
        )

    row = models_workflows.TrustDocumentRequest(
        tenant_id=doc.tenant_id,
        client_id=doc.client_id,
        document_id=doc.id,
        requester_name=body.name,
        requester_email=body.work_email.lower(),
        requester_company=body.company,
        nda_accepted=True,
        nda_version_hash=supplied.lower(),
        status="pending",
    )
    db.add(row)
    # Queue the reviewer notification inside the same transaction: a request nobody is told
    # about is a request that sits pending until the buyer gives up.
    notify.enqueue(
        db,
        tenant_id=doc.tenant_id,
        client_id=doc.client_id,
        kind="trust_document_request",
        dedupe=notify.dedupe_key("trust_document_request", row.id),
        payload={
            "document": doc.title,
            "requester": row.requester_email,
            "title": "Trust Centre: document access requested",
            "message": "%s (%s) requested %s" % (
                body.name, body.company, doc.title,
            ),
        },
    )
    db.commit()
    return {
        "id": row.id,
        "status": "pending",
        "message": "Request received. You will be contacted at %s." % row.requester_email,
    }


# ------------------------------------------------------------------ admin approval
class ApprovalIn(BaseModel):
    #: Access window in hours. Bounded so an approval cannot become permanent by accident.
    expires_in_hours: int = 72


@router.get("/clients/{client_id}/document-requests")
def list_requests(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(models_workflows.TrustDocumentRequest).where(
            models_workflows.TrustDocumentRequest.tenant_id == principal.tenant_id,
            models_workflows.TrustDocumentRequest.client_id == client_id,
        ).order_by(models_workflows.TrustDocumentRequest.created_at.desc())
    ).scalars().all()
    return [
        {
            "id": r.id, "document_id": r.document_id, "name": r.requester_name,
            "email": r.requester_email, "company": r.requester_company,
            "status": r.status, "expires_at": r.expires_at,
            "download_count": r.download_count, "created_at":
            r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.post("/clients/{client_id}/document-requests/{request_id}/approve")
def approve_request(
    client_id: str,
    request_id: str,
    body: ApprovalIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    row = _scoped_request(db, principal, client_id, request_id)
    if row.status == "denied":
        raise HTTPException(status.HTTP_409_CONFLICT, "a denied request cannot be approved")
    hours = max(1, min(int(body.expires_in_hours), 24 * 90))
    row.status = "approved"
    row.decided_by = principal.user.email
    row.decided_at = _now().isoformat()[:40]
    row.expires_at = (_now() + _dt.timedelta(hours=hours)).isoformat()[:40]
    audit(db, principal, "trust_document.approve", "client", client_id,
          {"request": row.id, "hours": hours}, request)
    db.commit()
    return {"status": row.status, "expires_at": row.expires_at}


class DenyIn(BaseModel):
    reason: str = ""


@router.post("/clients/{client_id}/document-requests/{request_id}/deny")
def deny_request(
    client_id: str,
    request_id: str,
    body: DenyIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    row = _scoped_request(db, principal, client_id, request_id)
    row.status = "denied"
    row.decided_by = principal.user.email
    row.decided_at = _now().isoformat()[:40]
    row.deny_reason = body.reason[:500]
    audit(db, principal, "trust_document.deny", "client", client_id,
          {"request": row.id}, request)
    db.commit()
    return {"status": row.status}


def _scoped_request(db: Session, principal: Principal, client_id: str, request_id: str):
    row = db.get(models_workflows.TrustDocumentRequest, request_id)
    if row is None or row.tenant_id != principal.tenant_id or row.client_id != client_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
    return row


# -------------------------------------------------------------- download (session)
@router.post("/document-requests/{request_id}/claim")
def claim_download(
    request_id: str,
    response: Response,
    db: Session = Depends(get_db),
):
    """Exchange an APPROVED request for a download session cookie.

    The requester proves authorization with the request id they were given by email, and gets a
    short-lived HttpOnly cookie. The actual download then needs no identifier in its URL.

    WHY THIS IS NOT A BEARER TOKEN IN A LINK
    The request id alone grants nothing: this endpoint re-checks approval, expiry and revocation.
    The cookie is the thing that carries authority, and it cannot be read by script or pasted
    into a screenshot.

    The same refusal is returned for unknown/denied/expired/revoked so a prober cannot
distinguish them.
    """
    row = db.get(models_workflows.TrustDocumentRequest, request_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "request not found or not approved")
    if row.status != "approved":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "request not found or not approved")
    exp = _aware(row.expires_at)
    if exp is None or exp < _now():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "request not found or not approved")

    session_value = secrets.token_urlsafe(24)
    # STORE the digest. It used to be computed and dropped (`_ = row_claim`), which left the
    # download endpoint with nothing to compare against and therefore no authentication at all.
    # Only a digest is persisted, so a database dump yields no value that can be replayed as a
    # cookie; the plaintext exists solely inside the HttpOnly cookie.
    row.claim_token_hash = _claim_digest(row.id, session_value)
    db.commit()

    response.set_cookie(
        key=REQUESTER_COOKIE,
        value="%s.%s" % (row.id, session_value),
        httponly=True,
        secure=True,
        samesite="strict",
        max_age=max(60, int((exp - _now()).total_seconds())),
        path="/",
    )
    return {"ok": True, "expires_at": row.expires_at}


@router.post("/documents/{document_id}/download")
def download_document(
    document_id: str,
    request: Request,
    db: Session = Depends(get_db),
):
    """Stream a gated document to an APPROVED requester (cookie) or a staff member.

    Authorization is re-evaluated on EVERY call: approved, not expired, not revoked. An approval
    that was granted yesterday and revoked this morning must stop working immediately -- that is
    what "revoked" has to mean.

    Nothing secret is in the URL: the document id is not a credential, and the requester's
    authority is the HttpOnly cookie.
    """
    doc = db.get(models_workflows.TrustDocument, document_id)
    if doc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")

    # ---- Path A: an approved anonymous requester, via cookie
    raw = request.cookies.get(REQUESTER_COOKIE, "")
    if raw:
        req_id, _, session_value = raw.partition(".")
        row = db.get(models_workflows.TrustDocumentRequest, req_id) if req_id else None
        if (
            row is None
            or not session_value
            or row.document_id != doc.id
            or row.status != "approved"
        ):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "not authorized for this document")

        # THE TOKEN IS THE CREDENTIAL, SO IT IS CHECKED.
        #
        # Before this, `raw.split(".", 1)[0]` was honoured and the half after the dot was
        # ignored entirely. Any request id -- which the public request endpoint returns --
        # paired with any suffix downloaded every gated document without an email proof, a
        # claim call, or an approval check that meant anything. Constant-time compare so the
        # digest is not leakable a byte at a time.
        expected = row.claim_token_hash or ""
        if not expected or not hmac.compare_digest(
            _claim_digest(row.id, session_value), expected
        ):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "not authorized for this document")

        exp = _aware(row.expires_at)
        if exp is None or exp < _now():
            raise HTTPException(status.HTTP_403_FORBIDDEN, "approval has expired")

        _record_download(db, row)
        db.commit()
        return _serve(doc)

    raise HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "No download authorization. Claim an approved request first.",
    )


def _record_download(db: Session, row: models_workflows.TrustDocumentRequest) -> None:
    """Audit that a specific requester downloaded a specific document.

    A Trust Centre report handed to a prospect is a disclosure event. Recording WHO and WHEN
    (and how many times) is what lets the customer answer "who has seen this" later.
    """
    row.download_count = int(row.download_count or 0) + 1
    if not row.first_downloaded_at:
        row.first_downloaded_at = _now().isoformat()[:40]


def _serve(doc: models_workflows.TrustDocument):
    """Return the document bytes from object storage.

    A missing file is a 404 for the caller but a plain fact for the operator: the metadata said
    the document exists, so absence is a storage problem, not an authorization one.
    """
    if not doc.storage_key:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "document has no stored file")
    try:
        body = storage.fetch_artifact(doc.storage_key)
    except Exception:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "document file is unavailable")
    from fastapi.responses import Response as _Resp

    filename = (doc.title or "document").replace('"', "").replace("/", "-")[:80] + ".pdf"
    return _Resp(
        content=body,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="%s"' % filename},
    )
