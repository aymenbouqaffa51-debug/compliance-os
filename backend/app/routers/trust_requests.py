"""Public Trust Center intake and the admin queue that answers it.

WHY THIS IS A SEPARATE ROUTER
-----------------------------
``routers/trust_center.py`` owns the published *page*: the projection a buyer
reads. It deliberately publishes nothing that identifies a visitor. This router
owns the other half of a real trust centre -- the visitor's request for the audit
package / NDA, and the queue an administrator works through to fulfil it.

The two are separate because their trust requirements are opposite. The page is
an allowlist built to leak nothing; the queue returns requester names and email
addresses, so it must never be reachable without an administrator of the *owning*
tenant. Keeping them in one module invites somebody to add a queue field to the
public projection.

TENANT SCOPE
------------
A ``TrustAccessRequest`` is tenant-scoped, not client-scoped, because the entity
that signs an NDA or hands over a SOC 2 report is the legal entity -- the tenant.
The slug it was submitted through is still recorded, so an operator can see which
workspace page produced it.

PUBLIC MEANS PUBLIC
-------------------
Neither public endpoint below depends on ``get_principal``. That absence is the
feature: a procurement manager evaluating a vendor has no account here. Safety
comes from resolving only *published* pages, from an input schema that caps what
can be stored, from a per-slug/per-IP throttle so the intake cannot be used to
flood a queue, and from never returning anything another visitor supplied.
"""

from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, schemas
from .. import models_surfaces as surf
from ..db import get_db
from ..deps import Principal, audit, require_admin
from .. import throttle
from .trust_center import _resolve_public

router = APIRouter(prefix="/api", tags=["trust-requests"])


# --------------------------------------------------------------------- helpers
# Buyer-facing labels for the three request kinds. Both languages are carried by
# the API rather than hardcoded in the UI, so the list of valid kinds has exactly
# one source of truth: ``models.TRUST_REQUEST_KINDS``.
_KIND_LABELS = {
    "audit_package": (
        "Audit package",
        "Dossier de preuves",
        "Certificates, policies and the evidence index, shared under NDA.",
        "Certificats, politiques et index des preuves, partages sous NDA.",
    ),
    "nda": (
        "Sign a confidentiality agreement",
        "Signer un accord de confidentialite",
        "Get the agreement first, then request the gated documents.",
        "Recevez l'accord, puis demandez les documents reserves.",
    ),
    "questionnaire": (
        "Security questionnaire",
        "Questionnaire de securite",
        "Send your own questionnaire and receive the completed answers.",
        "Envoyez votre questionnaire et recevez les reponses completees.",
    ),
}


def _config_by_slug(db: Session, slug: str) -> surf.TrustCenterConfig:
    """Resolve a trust page by public slug, published or not.

    Callers that must be public use :func:`_published_config`, which additionally
    refuses an unpublished page. Keeping the two separate means an unpublished
    page is indistinguishable from a missing one to the internet, while an
    administrator-facing call can still explain the difference.
    """
    cfg = db.execute(
        select(surf.TrustCenterConfig).where(surf.TrustCenterConfig.slug == slug)
    ).scalars().first()
    if cfg is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "trust page not found")
    return cfg


def _published_config(db: Session, slug: str) -> tuple[surf.TrustCenterConfig, models.ClientRecord, models.Tenant]:
    cfg = _config_by_slug(db, slug)
    # ``_resolve_public`` is trust_center's own gate: 404 unless the config is
    # published and the client and an active tenant both still exist. Reusing it
    # rather than re-implementing means the public page and the public intake can
    # never disagree about whether a slug is live.
    client, tenant = _resolve_public(db, cfg)
    return cfg, client, tenant


def _client_ip(request: Request) -> str:
    """Caller address for the public intake throttle.

    SHARED BUCKET BUG: this used to return `request.client.host`, which behind Caddy (or the
    Next proxy) is always the PROXY. Every external buyer therefore landed in one bucket
    (`<slug>|<proxy-ip>`), so twenty requests in fifteen minutes from any single visitor
    silently blocked procurement traffic for every other visitor to that page.

    `auth._client_ip` already solves this correctly -- it counts from the right by the
    documented trusted-proxy depth, so a client-supplied leftmost value cannot rotate the key
    and a proxied visitor is not collapsed into the proxy. Reusing it keeps the two throttles
    from drifting apart again.
    """
    from .auth import _client_ip as trusted_client_ip

    return trusted_client_ip(request)


# ---------------------------------------------------------------------- throttle
# A public write endpoint with no throttle is a queue-flooding primitive: one
# script can bury a real buyer's request under thousands of rows. Counting is
# per (slug, IP) and in-process, which matches the single-worker deployment this
# build supports; a multi-worker deployment multiplies the effective limit, so the
# limit is set low enough that even a handful of workers stays sane.
PUBLIC_REQUEST_LIMIT = 20
PUBLIC_REQUEST_WINDOW_SECONDS = 15 * 60


def reset_public_request_throttle() -> None:
    """Test helper: clear the shared throttle module's cached test counters."""
    throttle.reset_all()


def _check_throttle(key: str) -> None:
    try:
        retry_after = throttle.consume_trust_request(
            key, PUBLIC_REQUEST_LIMIT, PUBLIC_REQUEST_WINDOW_SECONDS
        )
    except throttle.ThrottleUnavailable:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Trust Center intake is temporarily unavailable; retry shortly",
            headers={"Retry-After": "30"},
        )
    if retry_after:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many requests from this address for this trust page; try again later",
            headers={"Retry-After": str(retry_after)},
        )


def _request_payload(row: models.TrustAccessRequest) -> dict:
    """Administrator view of one request. Never returned by a public endpoint."""
    return {
        "id": row.id,
        "slug": row.slug,
        "requester_name": row.requester_name,
        "requester_email": row.requester_email,
        "requester_company": row.requester_company,
        "request_kind": row.request_kind,
        "message": row.message or "",
        "status": row.status,
        "handled_by_user_id": row.handled_by_user_id or "",
        "created_at": row.created_at.isoformat() if row.created_at else "",
    }


# ---------------------------------------------------------------- public intake
@router.get("/public/trust/{slug}/request-kinds")
def public_request_kinds(slug: str, db: Session = Depends(get_db)):
    """The valid request kinds, so the page does not hardcode an enum.

    Public and unauthenticated, and deliberately tiny: it answers one question and
    confirms the slug is live at the same time.
    """
    cfg, _client, _tenant = _published_config(db, slug)
    return {
        "slug": cfg.slug,
        "kinds": [
            {
                "id": kind,
                "label": _KIND_LABELS.get(kind, (kind, kind, "", ""))[0],
                "label_fr": _KIND_LABELS.get(kind, (kind, kind, "", ""))[1],
                "description": _KIND_LABELS.get(kind, (kind, kind, "", ""))[2],
                "description_fr": _KIND_LABELS.get(kind, (kind, kind, "", ""))[3],
            }
            for kind in models.TRUST_REQUEST_KINDS
        ],
    }


@router.post("/public/trust/{slug}/requests", status_code=201)
def submit_public_request(
    slug: str,
    body: schemas.TrustRequestIn,
    request: Request,
    db: Session = Depends(get_db),
):
    """Accept a buyer's request. No authentication: the caller is a visitor.

    Only a published page accepts requests -- an unpublished draft that collected
    enquiries nobody reads would be worse than no page at all.
    """
    cfg, client, tenant = _published_config(db, slug)
    _check_throttle("%s|%s" % (cfg.slug, _client_ip(request)))

    message = (body.message or "").strip()
    row = models.TrustAccessRequest(
        tenant_id=tenant.id,
        slug=cfg.slug,
        requester_name=body.requester_name.strip(),
        requester_email=str(body.requester_email).strip().lower(),
        requester_company=(body.requester_company or "").strip(),
        request_kind=body.request_kind,
        message=message or None,
        status="pending",
    )
    db.add(row)
    db.flush()

    # No principal exists at this point in the request's life, so the tenant id is
    # passed explicitly. The detail records enough for the tenant to see what
    # arrived, and no more: the visitor's free-text message is not copied into the
    # permanent audit trail, where it would outlive the request itself.
    audit(db, None, "trust.request.received", "trust_access_request", row.id,
          {"client_id": client.id, "request_kind": row.request_kind,
           "slug": cfg.slug},
          request, tenant_id=tenant.id)
    db.commit()

    # Nothing here identifies another visitor, and the requester's own email is not
    # echoed: the response is a receipt, not a directory entry.
    return {
        "id": row.id,
        "status": row.status,
        "request_kind": row.request_kind,
        "slug": cfg.slug,
        "created_at": row.created_at.isoformat() if row.created_at else "",
        "notice": (
            "Your request has been recorded. The company's team sees it in their "
            "queue; replies go to the address you supplied."
        ),
    }


# ------------------------------------------------------------------ admin queue
@router.get("/security-center/trust-requests")
def list_trust_requests(
    status_filter: Optional[Literal["pending", "approved", "declined", "fulfilled"]] = Query(
        default=None, alias="status"),
    request_kind: Optional[Literal["audit_package", "nda", "questionnaire"]] = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """The tenant's own request queue, newest first.

    ``require_admin`` without a ``client_id`` path parameter checks the tenant-level
    role (platform_admin / client_admin), which is the right scope: these rows
    belong to the legal entity, not to one workspace.
    """
    stmt = select(models.TrustAccessRequest).where(
        models.TrustAccessRequest.tenant_id == principal.tenant_id
    )
    if status_filter:
        stmt = stmt.where(models.TrustAccessRequest.status == status_filter)
    if request_kind:
        stmt = stmt.where(models.TrustAccessRequest.request_kind == request_kind)

    rows = db.execute(
        stmt.order_by(models.TrustAccessRequest.created_at.desc(),
                      models.TrustAccessRequest.id.desc())
        .limit(limit).offset(offset)
    ).scalars().all()

    counts = {state: 0 for state in models.TRUST_REQUEST_STATUSES}
    for row in db.execute(
        select(models.TrustAccessRequest).where(
            models.TrustAccessRequest.tenant_id == principal.tenant_id
        )
    ).scalars().all():
        if row.status in counts:
            counts[row.status] += 1

    return {
        "count": len(rows),
        "total": sum(counts.values()),
        "counts_by_status": counts,
        "requests": [_request_payload(r) for r in rows],
    }


@router.patch("/security-center/trust-requests/{request_id}")
def update_trust_request(
    request_id: str,
    body: schemas.TrustRequestPatchIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Move a request through the queue and record who handled it.

    The tenant filter is in the WHERE clause, not a post-fetch check, so another
    tenant's request is indistinguishable from a missing one (404).
    """
    row = db.execute(
        select(models.TrustAccessRequest).where(
            models.TrustAccessRequest.id == request_id,
            models.TrustAccessRequest.tenant_id == principal.tenant_id,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "trust request not found")

    previous = row.status
    row.status = body.status
    row.handled_by_user_id = principal.user.id
    audit(db, principal, "trust.request.handled", "trust_access_request", row.id,
          {"from": previous, "to": row.status, "request_kind": row.request_kind},
          request)
    db.commit()
    return _request_payload(row)
