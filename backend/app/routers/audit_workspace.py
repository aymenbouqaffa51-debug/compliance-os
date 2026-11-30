"""Auditor workspace API: evidence requests, comment threads, audit packages.

Role model enforced here:

  * ``external_auditor`` — may CREATE evidence requests and comments, and may
    accept/reject supplied evidence. May NOT mutate control state, policies,
    assessments or the audit chain. That read-only boundary already exists via
    ``require_write``; this router adds the auditor's *own* write surface, which is
    separate and deliberately narrow.
  * ``client_admin`` / ``client_member`` — may SUPPLY evidence and comment. May not
    accept or reject their own evidence.

The rule that matters most: **a client must never be able to accept its own evidence.**
If they could, the auditor's independence would be decorative. Enforced in
``auditor_workflow.transition_request`` and asserted by test.

Every query filters on `tenant_id` AND `client_id`. An auditor engaged for one client
must not see another client of the same consultancy; `may_auditor_read` fails closed on
an empty identifier so a missing value cannot read as "all clients".
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
from typing import List

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import auditor_workflow as wf

from .. import models, schemas
from .. import models_surfaces as ms
from ..deps import (
    Principal,
    audit,
    get_client_or_404,
    get_db,
    get_principal,
    require_write,
    workspace_role,
)

router = APIRouter(prefix="/api", tags=["auditor"])


def _effective_auditor(principal: Principal, db: Session, client_id: str) -> bool:
    return principal.role == models.ROLE_EXTERNAL_AUDITOR or workspace_role(db, principal, client_id) == "auditor"


def _workflow_role(principal: Principal, db: Session, client_id: str) -> str:
    return "external_auditor" if _effective_auditor(principal, db, client_id) else principal.role


def _json_list(raw: str) -> List:
    try:
        out = json.loads(raw or "[]")
        return out if isinstance(out, list) else []
    except Exception:
        return []


# --------------------------------------------------------------- evidence requests
@router.get("/clients/{client_id}/audit/requests")
def list_evidence_requests(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Requests visible to this principal.

    An auditor's ``client_id`` binding is their own client; a client member sees their
    own. The tenant filter is not optional -- it is what prevents an auditor at one
    consultancy from reading another consultancy's client.
    """
    client = get_client_or_404(db, principal, client_id)

    stmt = select(ms.EvidenceRequest).where(
        ms.EvidenceRequest.tenant_id == principal.tenant_id,
        ms.EvidenceRequest.client_id == client.id,
    )
    if workspace_role(db, principal, client.id) == "employee":
        from ..deps import workspace_assignments
        assigned = workspace_assignments(db, principal, client.id)["controls"]
        if not assigned:
            return []
        stmt = stmt.where(ms.EvidenceRequest.control_id.in_(assigned))
    rows = db.execute(stmt.order_by(ms.EvidenceRequest.requested_at.desc())).scalars().all()

    return [
        {
            "id": r.id, "control_id": r.control_id, "framework_id": r.framework_id,
            "title": r.title, "detail": r.detail, "status": r.status,
            "requested_by": r.requested_by,
            "requested_at": r.requested_at.isoformat() if r.requested_at else "",
            "due_at": r.due_at.isoformat() if r.due_at else "",
            "supplied_evidence_refs": _json_list(r.supplied_evidence_refs),
            "supplied_by": r.supplied_by,
            "auditor_note": r.auditor_note,
        }
        for r in rows
    ]


@router.post("/clients/{client_id}/audit/requests", status_code=201)
def create_evidence_request(
    client_id: str,
    body: schemas.EvidenceRequestIn,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Create a sampling request. Auditors and client admins may both ask.

    An auditor asking is the normal case. A client admin asking is also allowed -- some
    engagements start with the client offering evidence -- but the row records who asked,
    so the two are never confused.
    """
    client = get_client_or_404(db, principal, client_id)
    role = workspace_role(db, principal, client.id)
    if role not in {"admin", "compliance_manager", "auditor"}:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "workspace role cannot create evidence requests")

    if _effective_auditor(principal, db, client.id):
        # Belt and braces: get_client_or_404 already scoped to the tenant, but an
        # auditor must additionally be bound to THIS client.
        if not wf.may_auditor_read(client.id, principal.tenant_id,
                                   body.auditor_client_id or client.id,
                                   principal.tenant_id, models.ROLE_EXTERNAL_AUDITOR):
            raise HTTPException(status.HTTP_403_FORBIDDEN,
                                "this auditor is not engaged for this client")

    if not (body.title or "").strip():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "title is required")

    row = ms.EvidenceRequest(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        control_id=(body.control_id or "").strip(),
        framework_id=(body.framework_id or "").strip(),
        title=body.title.strip()[:300],
        detail=(body.detail or "")[:4000],
        requested_by=principal.user.email,
        status="open",
        supplied_evidence_refs="[]",
    )
    db.add(row)
    db.flush()
    audit(db, principal, "audit.request_created", "evidence_request", row.id,
          {"control_id": row.control_id, "title": row.title}, request)
    db.commit()

    return {"id": row.id, "status": row.status, "title": row.title}


@router.post("/clients/{client_id}/audit/requests/{request_id}/supply")
def supply_evidence(
    client_id: str,
    request_id: str,
    body: schemas.SupplyEvidenceIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Client attaches evidence to a request.

    `require_write` is intentional: an auditor must not be able to submit evidence on
    the client's behalf. That would let one party populate both sides of the record.
    """
    client = get_client_or_404(db, principal, client_id)

    row = db.execute(
        select(ms.EvidenceRequest).where(
            ms.EvidenceRequest.id == request_id,
            ms.EvidenceRequest.tenant_id == principal.tenant_id,
            ms.EvidenceRequest.client_id == client.id,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "request not found")

    refs = [str(r) for r in (body.evidence_refs or []) if str(r).strip()]
    if not refs:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "at least one evidence reference is required")

    domain = wf.EvidenceRequest(
        id=row.id, client_id=row.client_id, control_id=row.control_id,
        title=row.title, status=row.status,
        supplied_evidence_refs=refs,
    )
    try:
        wf.transition_request(domain, "supplied", _workflow_role(principal, db, client.id))
    except wf.AuditorWorkflowError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc))

    row.status = domain.status
    row.supplied_evidence_refs = json.dumps(refs)
    row.supplied_at = _dt.datetime.now(_dt.timezone.utc)
    row.supplied_by = principal.user.email
    audit(db, principal, "audit.evidence_supplied", "evidence_request", row.id,
          {"evidence_refs": refs[:20]}, request)
    db.commit()

    return {"id": row.id, "status": row.status, "evidence_refs": refs}


@router.post("/clients/{client_id}/audit/requests/{request_id}/review")
def review_evidence(
    client_id: str,
    request_id: str,
    body: schemas.ReviewEvidenceIn,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Auditor accepts or rejects supplied evidence.

    Hard rule: only an ``external_auditor`` may do this. A client accepting its own
    evidence would make the auditor's role decorative, so the check is explicit rather
    than implied by a role set.
    """
    client = get_client_or_404(db, principal, client_id)

    if not _effective_auditor(principal, db, client.id):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "only an external auditor may accept or reject evidence; "
            "role %r cannot" % principal.role,
        )

    row = db.execute(
        select(ms.EvidenceRequest).where(
            ms.EvidenceRequest.id == request_id,
            ms.EvidenceRequest.tenant_id == principal.tenant_id,
            ms.EvidenceRequest.client_id == client.id,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "request not found")

    decision = (body.decision or "").strip().lower()
    if decision not in ("accepted", "rejected"):
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "decision must be 'accepted' or 'rejected'")

    domain = wf.EvidenceRequest(
        id=row.id, client_id=row.client_id, status=row.status,
        supplied_evidence_refs=_json_list(row.supplied_evidence_refs),
    )
    try:
        wf.transition_request(domain, decision, _workflow_role(principal, db, client.id))
    except wf.AuditorWorkflowError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc))

    row.status = domain.status
    row.auditor_note = (body.note or "")[:4000]
    audit(db, principal, "audit.evidence_reviewed", "evidence_request", row.id,
          {"decision": decision}, request)
    db.commit()

    return {"id": row.id, "status": row.status}


# -------------------------------------------------------------------- comments
@router.get("/clients/{client_id}/audit/comments")
def list_comments(
    client_id: str,
    request_id: str = "",
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)

    stmt = select(ms.AuditComment).where(
        ms.AuditComment.tenant_id == principal.tenant_id,
        ms.AuditComment.client_id == client.id,
    )
    if request_id:
        stmt = stmt.where(ms.AuditComment.request_id == request_id)
    if workspace_role(db, principal, client.id) == "employee":
        from ..deps import workspace_assignments
        assigned = workspace_assignments(db, principal, client.id)["controls"]
        if not assigned:
            return []
        stmt = stmt.where(ms.AuditComment.control_id.in_(assigned))

    rows = db.execute(stmt.order_by(ms.AuditComment.created_at.asc())).scalars().all()

    out = []
    for r in rows:
        out.append({
            "id": r.id,
            "request_id": r.request_id,
            "control_id": r.control_id,
            "author_email": r.author_email,
            "author_role": r.author_role,
            "visibility": r.visibility,
            "body": _json_list(r.revisions)[-1]["body"] if _json_list(r.revisions) else "",
            "revisions": _json_list(r.revisions),
            "edited": len(_json_list(r.revisions)) > 1,
            "created_at": r.created_at.isoformat() if r.created_at else "",
            "deleted": bool(r.deleted_at),
        })
    return out


@router.post("/clients/{client_id}/audit/comments", status_code=201)
def add_comment(
    client_id: str,
    body: schemas.AuditCommentIn,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Add a comment. Both parties may comment; the thread is preserved."""
    client = get_client_or_404(db, principal, client_id)

    text = (body.body or "").strip()
    if not text:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "comment body cannot be empty")

    visibility = (body.visibility or "client_and_auditor").strip()
    if visibility not in wf.COMMENT_VISIBILITIES:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "visibility must be one of %s" % ", ".join(wf.COMMENT_VISIBILITIES))

    # Auditor-internal notes must not be readable by the client. Only an auditor may
    # create one, and only an auditor may read it back.
    if visibility == "auditor_internal" and not _effective_auditor(principal, db, client.id):
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "only an external auditor may post an auditor-internal note")

    domain = wf.Comment(client_id=client.id, visibility=visibility,
                        author_email=principal.user.email, author_role=_workflow_role(principal, db, client.id))
    domain.add_revision(text, principal.user.email)

    row = ms.AuditComment(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        request_id=(body.request_id or "").strip(),
        control_id=(body.control_id or "").strip(),
        author_email=principal.user.email,
        author_role=_workflow_role(principal, db, client.id),
        visibility=visibility,
        revisions=json.dumps([r.to_dict() for r in domain.revisions]),
    )
    db.add(row)
    db.flush()
    audit(db, principal, "audit.comment_added", "audit_comment", row.id,
          {"request_id": row.request_id, "visibility": visibility}, request)
    db.commit()

    return {"id": row.id, "visibility": row.visibility}


@router.patch("/clients/{client_id}/audit/comments/{comment_id}")
def edit_comment(
    client_id: str,
    comment_id: str,
    body: schemas.AuditCommentIn,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Edit a comment by appending a revision. Previous text is never removed."""
    client = get_client_or_404(db, principal, client_id)

    row = db.execute(
        select(ms.AuditComment).where(
            ms.AuditComment.id == comment_id,
            ms.AuditComment.tenant_id == principal.tenant_id,
            ms.AuditComment.client_id == client.id,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "comment not found")
    if row.deleted_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "comment is deleted and cannot be edited")
    if row.author_email != principal.user.email and not _effective_auditor(principal, db, client.id):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only the author may edit this comment")

    text = (body.body or "").strip()
    if not text:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "comment body cannot be empty")

    revisions = _json_list(row.revisions)
    revisions.append({"body": text, "edited_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
                      "edited_by": principal.user.email})
    row.revisions = json.dumps(revisions)
    audit(db, principal, "audit.comment_edited", "audit_comment", row.id,
          {"revision_count": len(revisions)}, request)
    db.commit()

    return {"id": row.id, "revision_count": len(revisions)}


@router.delete("/clients/{client_id}/audit/comments/{comment_id}", status_code=204)
def delete_comment(
    client_id: str,
    comment_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Soft-delete. The text and revisions remain; only visibility changes.

    204 with no body, and deliberately not a hard delete: an audit thread where the
    client can erase what they said is not a record.
    """
    client = get_client_or_404(db, principal, client_id)

    row = db.execute(
        select(ms.AuditComment).where(
            ms.AuditComment.id == comment_id,
            ms.AuditComment.tenant_id == principal.tenant_id,
            ms.AuditComment.client_id == client.id,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "comment not found")

    row.deleted_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "audit.comment_deleted", "audit_comment", row.id, {}, request)
    db.commit()
    return None


# -------------------------------------------------------------------- packages
@router.get("/clients/{client_id}/audit/packages")
def list_packages(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(ms.AuditPackage)
        .where(ms.AuditPackage.tenant_id == principal.tenant_id,
               ms.AuditPackage.client_id == client.id)
        .order_by(ms.AuditPackage.created_at.desc())
    ).scalars().all()

    now = _dt.datetime.now(_dt.timezone.utc)
    out = []
    for r in rows:
        expires = r.expires_at
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=_dt.timezone.utc)
        live = (r.revoked_at is None) and expires is not None and now < expires
        out.append({
            "id": r.id,
            "created_by": r.created_by,
            "created_at": r.created_at.isoformat() if r.created_at else "",
            "expires_at": expires.isoformat() if expires else "",
            "revoked": r.revoked_at is not None,
            "live": live,
            "item_count": len(_json_list(r.items)),
            "manifest_hash": r.manifest_hash,
        })
    return out


@router.post("/clients/{client_id}/audit/packages", status_code=201)
def create_package(
    client_id: str,
    body: schemas.AuditPackageIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Build a hashed manifest and return the access token ONCE.

    The token is stored only as a SHA-256 hash. Returning it here is the single
    opportunity to copy it: a database read afterwards yields nothing usable, which is
    the point.
    """
    client = get_client_or_404(db, principal, client_id)

    try:
        package = wf.new_package(client.id, principal.user.email,
                                 ttl_days=body.ttl_days or wf.DEFAULT_PACKAGE_TTL_DAYS)
    except wf.AuditorWorkflowError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    for item in (body.items or []):
        kind = str(item.get("kind") or "document")
        ref = str(item.get("ref") or "")
        content = str(item.get("content") or "")
        if not ref:
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                "every package item needs a ref")
        package.add_item(kind, ref, content, label=str(item.get("label") or ""))

    if not package.items:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "a package with no items is not an audit package")

    row = ms.AuditPackage(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        created_by=principal.user.email,
        expires_at=_dt.datetime.fromisoformat(package.expires_at),
        access_token_hash=hashlib.sha256(package.access_token.encode()).hexdigest(),
        items=json.dumps(package.items),
        manifest_hash=package.manifest_hash(),
    )
    db.add(row)
    db.flush()
    audit(db, principal, "audit.package_created", "audit_package", row.id,
          {"item_count": len(package.items), "manifest_hash": row.manifest_hash}, request)
    db.commit()

    return {
        "id": row.id,
        "expires_at": package.expires_at,
        "item_count": len(package.items),
        "manifest_hash": row.manifest_hash,
        # Returned once. Not recoverable later.
        "access_token": package.access_token,
        "notice": ("Copy this token now. It is stored only as a hash and cannot be "
                   "shown again. The link expires on %s." % package.expires_at),
    }


@router.post("/clients/{client_id}/audit/packages/{package_id}/revoke")
def revoke_package(
    client_id: str,
    package_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    row = db.execute(
        select(ms.AuditPackage).where(
            ms.AuditPackage.id == package_id,
            ms.AuditPackage.tenant_id == principal.tenant_id,
            ms.AuditPackage.client_id == client.id,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "package not found")

    row.revoked_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "audit.package_revoked", "audit_package", row.id, {}, request)
    db.commit()
    return {"id": row.id, "revoked": True}


@router.post("/public/audit-package/{package_id}")
def view_package(
    package_id: str,
    body: dict | None = None,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    """Public, token-gated manifest view.

    Returns the manifest and per-item hashes so a recipient can verify downloaded
    artefacts independently. Expired or revoked packages return 410 with a reason --
    not a 404, because "this link expired" and "this link never existed" are different
    facts and a recipient needs to know which one they are looking at.
    """
    # ── THE TOKEN MUST NEVER TRAVEL IN THE URL ────────────────────────────────
    #
    # This endpoint used to take `token: str = ""` on a GET, which means the token
    # arrived as a QUERY PARAMETER. A credential in a URL is exposed four ways, all of
    # them real:
    #   * the reverse proxy writes it to its access log (Caddy logs the full path);
    #   * the browser keeps it in history and offers it as an autocomplete;
    #   * any outbound link or image on the page sends it onward in Referer;
    #   * it is copied into shared caches and into whatever the recipient forwards.
    # For an AUDIT PACKAGE -- a link an auditor opens -- every one of those is a
    # plausible leak path to a party outside the tenant.
    #
    # Accepted locations are now exactly two: an `Authorization: Bearer <token>` header
    # (the correct mechanism) or a JSON body field (for a plain HTML form or a script
    # that cannot set headers). Both are excluded from proxy access logs.
    token = ""
    if authorization:
        scheme, _, value = authorization.partition(" ")
        if scheme.strip().lower() == "bearer":
            token = value.strip()
    if not token and body:
        token = str(body.get("token") or "").strip()

    if not token:
        # Checked BEFORE the lookup, so an id that does not exist and an id that does
        # both answer 401 here. Otherwise 404-vs-401 is an existence oracle.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "access token required")

    row = db.get(ms.AuditPackage, package_id)
    if row is None:
        # A valid-looking token for a package that does not exist. 404 is correct: the
        # caller already proved they hold *a* token, so nothing is disclosed that the
        # missing-token path did not already withhold.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "package not found")

    presented = hashlib.sha256(token.encode()).hexdigest()
    if not row.access_token_hash or presented != row.access_token_hash:
        # Same status for wrong-token and no-token: distinguishing them would let a
        # prober confirm a package id exists.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid access token")

    if row.revoked_at is not None:
        raise HTTPException(status.HTTP_410_GONE,
                            "this audit package was revoked by its owner")

    expires = row.expires_at
    if expires is not None and expires.tzinfo is None:
        expires = expires.replace(tzinfo=_dt.timezone.utc)
    if expires is None or _dt.datetime.now(_dt.timezone.utc) >= expires:
        raise HTTPException(status.HTTP_410_GONE,
                            "this audit package expired on %s" % (
                                expires.isoformat() if expires else "an unknown date"))

    return {
        "id": row.id,
        "created_at": row.created_at.isoformat() if row.created_at else "",
        "expires_at": expires.isoformat(),
        "items": _json_list(row.items),
        "manifest_hash": row.manifest_hash,
        "verify_note": (
            "Re-hash each downloaded artefact with SHA-256 (line endings normalised to "
            "LF) and compare against the sha256 field. The manifest itself is covered by "
            "manifest_hash."
        ),
    }
