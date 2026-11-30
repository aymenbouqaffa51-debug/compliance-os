"""Public trust centre: owner configuration plus the public projection.

WHAT ALREADY EXISTED AND WHY THIS IS SEPARATE
---------------------------------------------
``routers/trust.py`` already publishes ``GET /api/trust/{tenant_slug}/{client_slug}``
and it returns, for every framework in the registry, a readiness *percentage*
plus monitor PASS/FAIL counts. Two problems with reusing it as the trust centre:

1. It iterates ``registry.framework_ids()`` -- all published framework catalogue entries -- so a client
   that has assessed two of them still publishes 42 rows reading "early stage",
   which is not a posture, it is noise.
2. A percentage next to "monitors failing: 3" tells a buyer how much is broken,
   and a percentage invites the question "which 21% failed?" which the page can
   never answer honestly. A band answers the question a buyer actually has
   ("is this vendor in reasonable shape?") without creating a follow-up the
   vendor cannot satisfy.

So this router is additive. ``trust.py`` is untouched: its auditor-share links
are a different feature and its public endpoint keeps working for anyone who
linked to it. The trust *centre* -- a page the vendor configures, brands and
publishes deliberately -- is what lives here.

THE PROJECTION RULE
-------------------
``_build_public_projection`` is the only thing that may produce a public
response, and it builds a dict field by field. It never serialises a model. That
is deliberate: a ``model.__dict__`` dump or a ``select *`` would start leaking
the moment somebody adds a column, and nobody would notice until a buyer did.
Anything that is not named inside that function does not reach the internet.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session


from .. import models, schemas, trust_nda, readiness_service
from .. import models_product as prod
from .. import models_surfaces as surf
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, get_principal, require_admin

router = APIRouter(prefix="/api", tags=["trust-center"])


# --------------------------------------------------------------------- helpers
# Readiness bands. Deliberately NOT reusing scoring.readiness_verdict, whose top
# band is called "audit-ready": on a public page that phrase reads as "we are
# audited", which is the misrepresentation the footer disclaimer exists to
# prevent. These labels describe posture and claim nothing.
_BANDS = [
    (90.0, "strong", "Strong"),
    (70.0, "established", "Established"),
    (40.0, "developing", "Developing"),
    (0.0, "early", "Early"),
]


def _band(pct: float) -> tuple[str, str]:
    for threshold, code, label in _BANDS:
        if pct >= threshold:
            return code, label
    return "early", "Early"


def _slugify(value: str) -> str:
    out = re.sub(r"[^a-z0-9-]+", "-", (value or "").lower()).strip("-")
    return out or "workspace"


def _config_or_create(db: Session, tenant_slug: str, client: models.ClientRecord) -> surf.TrustCenterConfig:
    """Return this client's config, creating a private draft if none exists.

    Created unpublished: a workspace must never become publicly reachable
    because somebody opened a settings page.
    """
    cfg = db.execute(
        select(surf.TrustCenterConfig).where(surf.TrustCenterConfig.client_id == client.id)
    ).scalars().first()
    if cfg is not None:
        return cfg

    base = _slugify("%s-%s" % (tenant_slug, client.slug))
    slug = base
    n = 1
    while db.execute(
        select(surf.TrustCenterConfig).where(surf.TrustCenterConfig.slug == slug)
    ).scalars().first():
        n += 1
        slug = "%s-%d" % (base, n)

    cfg = surf.TrustCenterConfig(
        tenant_id=client.tenant_id,
        client_id=client.id,
        slug=slug,
        headline="Security and compliance posture",
        summary="",
        contact_email="",
        published=False,
        verify_token=secrets.token_urlsafe(16),
    )
    db.add(cfg)
    db.flush()
    return cfg


def _public_readiness_principal(db: Session, client: models.ClientRecord) -> Principal | None:
    """Resolve an active tenant administrator for a public, read-only projection.

    Public trust pages use the same tenant and workspace-scope checks as the
    authenticated product. If no active owner/admin account exists, publish no
    readiness score rather than scoring legacy combined status fields.
    """
    tenant = db.get(models.Tenant, client.tenant_id)
    if tenant is None or not tenant.is_active:
        return None
    user = db.execute(
        select(models.User).where(
            models.User.tenant_id == client.tenant_id,
            models.User.is_active == True,  # noqa: E712
            models.User.role.in_([
                models.ROLE_CLIENT_ADMIN, models.ROLE_PLATFORM_ADMIN,
                models.ROLE_CONSULTANT,
            ]),
        ).order_by(models.User.created_at.asc())
    ).scalars().first()
    return Principal(user, tenant, auth_channel="public_projection") if user else None


def _published_frameworks(db: Session, client: models.ClientRecord) -> tuple[list[dict], float | None]:
    """Publish only selected scope and human-backed readiness using the core scorer."""
    principal = _public_readiness_principal(db, client)
    if principal is None:
        return [], None
    readiness = readiness_service.build_client_readiness(db, principal, client)
    out: list[dict] = []
    earned = 0.0
    weight_total = 0.0
    for item in readiness["frameworks"]:
        if item["applicable"] <= 0:
            continue
        score_available = bool(item["score_available"])
        if score_available:
            code, label = _band(float(item["score_pct"]))
            earned += float(item["score_numerator_weight"])
            weight_total += float(item["score_denominator_weight"])
        else:
            code, label = "unassessed", "Not assessed"
        out.append({
            "framework_id": item["framework_id"],
            "name": item["name"].split(" -- ")[0],
            "band": code,
            "band_label": label,
            "score_available": score_available,
            "controls_in_scope": item["applicable"],
            "assessed_controls": item["assessed"],
            "assessment_coverage_pct": item["assessment_coverage_pct"],
            "implemented": item["implemented"],
            "partial": item["partial"],
            "pending": item["not_assessed"],
        })
    overall = (100.0 * earned / weight_total) if weight_total > 0 else None
    return out, overall



def _published_policies(db: Session, client: models.ClientRecord) -> list[dict]:
    """Approved AND published policies -- title, category and version only.

    Both flags are required. ``published`` alone would let a draft whose author
    ticked a box appear on the internet; ``status == approved`` alone would put a
    document on a buyer's page before the owner published it.
    """
    rows = db.execute(
        select(surf.Policy).where(
            surf.Policy.client_id == client.id,
            surf.Policy.published == True,          # noqa: E712
            surf.Policy.status == "published",
        ).order_by(surf.Policy.title)
    ).scalars().all()
    return [
        {"title": r.title, "category": r.category, "version": r.version}
        for r in rows
    ]


def _subprocessors(db: Session, client: models.ClientRecord) -> list[dict]:
    rows = db.execute(
        select(surf.Subprocessor).where(
            surf.Subprocessor.client_id == client.id,
            surf.Subprocessor.active == True,        # noqa: E712
        ).order_by(surf.Subprocessor.name)
    ).scalars().all()
    return [
        {"name": r.name, "country": r.country, "category": r.category}
        for r in rows
    ]


def _evidence_categories(db: Session, client: models.ClientRecord) -> list[dict]:
    """Distinct evidence *kinds* and how many items of each exist.

    A kind is a category name such as "attestation" or "header_scan". The
    contents, sources and hashes are never included -- a hash of an internal
    document is still a handle on an internal document.
    """
    rows = db.execute(
        select(models.EvidenceRecord.kind).where(models.EvidenceRecord.client_id == client.id)
    ).scalars().all()
    counts: dict[str, int] = {}
    for kind in rows:
        key = (kind or "other").strip() or "other"
        counts[key] = counts.get(key, 0) + 1
    return [{"category": k, "items": v} for k, v in sorted(counts.items())]


# ------------------------------------------------------------ public projection
def _build_public_projection(db: Session, cfg: surf.TrustCenterConfig,
                             client: models.ClientRecord) -> dict:
    """THE public response. Every field is named here on purpose.

    ALLOWLIST. This function is the complete list of what the internet may learn
    about a tenant through a trust page. If you are adding a field, add it here
    and ask whether a competitor or a stranger should see it -- because that is
    who will read it. Do not return a model, a dict built from ``vars()``, or a
    ``select *`` row: those grow silently, and the next column somebody adds to
    ``Policy`` or ``Subprocessor`` becomes public without review.

    Explicitly NOT published, and must stay that way:
      * failing or partial control IDs, titles or notes
      * evidence file contents, sources, collectors or hashes
      * the risk register, findings, scans, engagements
      * personnel, tester profiles, internal contacts other than the one given
      * prices, plan, invoices, MRR
      * anything belonging to another tenant, including tenant name or slug
    """
    projection: dict = {
        "client": {
            # Legal name only: it is on the company's own letterhead already.
            "legal_name": client.legal_name,
            "sector": client.sector,
        },
        "headline": cfg.headline or "Security and compliance posture",
        "summary": cfg.summary or "",
        "contact_email": cfg.contact_email or "",
        "published_at": (cfg.updated_at or cfg.created_at).isoformat() if (cfg.updated_at or cfg.created_at) else "",
        "frameworks": [],
        "posture": None,
        "controls": None,
        "evidence_categories": [],
        "policies": [],
        "subprocessors": [],
        "uptime": None,
        "verification": None,
        "disclaimer": (
            "This page reports self-reported readiness evidence against published "
            "frameworks, as configured by the company named above. It is not a "
            "certification, not an attestation and not an audit, and no independent "
            "body has verified it. ISO 27001 certificates and SOC 2 reports are "
            "issued by accredited certification bodies and auditors; ask the company "
            "for those separately if you need them."
        ),
    }

    frameworks, overall_pct = ([], None)
    if cfg.show_frameworks:
        frameworks, overall_pct = _published_frameworks(db, client)

    if cfg.show_frameworks and frameworks:
        projection["frameworks"] = frameworks
        # One band for the page, computed from the same human-assessed weighted
        # scores as the rows beneath it. No score means no posture band.
        if overall_pct is None:
            code, label = "unassessed", "Not assessed"
        else:
            code, label = _band(overall_pct)
        projection["posture"] = {
            "band": code,
            "band_label": label,
            "score_available": overall_pct is not None,
            "frameworks_reported": len(frameworks),
            "note": "Bands are derived from human-assessed control states; automated observations do not approve controls.",
        }

    if cfg.show_controls_count:
        total_controls = sum(f["controls_in_scope"] for f in frameworks)
        projection["controls"] = {
            "in_scope": total_controls,
            "implemented": sum(f["implemented"] for f in frameworks),
            "partial": sum(f["partial"] for f in frameworks),
            "pending": sum(f["pending"] for f in frameworks),
            "score_available": overall_pct is not None,
            "note": "Counts only. Which controls are open is not published.",
        }

    if cfg.show_evidence_categories:
        projection["evidence_categories"] = _evidence_categories(db, client)

    if cfg.show_policies:
        projection["policies"] = _published_policies(db, client)

    if cfg.show_subprocessors:
        projection["subprocessors"] = _subprocessors(db, client)

    if cfg.show_uptime:
        # There is no uptime measurement source wired to this product. Publishing
        # a number here would be an invention, so the section says so instead.
        projection["uptime"] = {
            "available": False,
            "note": "No uptime measurement source is connected to this page.",
        }

    if cfg.verify_token:
        # A fingerprint of the projection itself. A buyer who fetches the page
        # twice and gets the same digest knows the page is the company's, and a
        # silent edit by anyone in the middle changes it.
        canonical = json.dumps(projection, sort_keys=True, separators=(",", ":"))
        projection["verification"] = {
            "token": cfg.verify_token,
            "fingerprint": hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32],
        }

    return projection


# ------------------------------------------------------------ owner endpoints
class TrustCenterIn(BaseModel):
    headline: str = Field(default="", max_length=200)
    summary: str = ""
    contact_email: str = Field(default="", max_length=320)
    show_frameworks: bool = True
    show_controls_count: bool = True
    show_evidence_categories: bool = True
    show_policies: bool = True
    show_subprocessors: bool = True
    show_uptime: bool = False
    published: bool = False


class SubprocessorIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    country: str = Field(default="", max_length=80)
    category: str = Field(default="", max_length=60)


def _owner_payload(cfg: surf.TrustCenterConfig) -> dict:
    return {
        "id": cfg.id,
        "slug": cfg.slug,
        "headline": cfg.headline,
        "summary": cfg.summary,
        "contact_email": cfg.contact_email,
        "show_frameworks": cfg.show_frameworks,
        "show_controls_count": cfg.show_controls_count,
        "show_evidence_categories": cfg.show_evidence_categories,
        "show_policies": cfg.show_policies,
        "show_subprocessors": cfg.show_subprocessors,
        "show_uptime": cfg.show_uptime,
        "published": cfg.published,
        "public_path": "/trust/%s/%s" % (_tenant_slug_of(cfg), _client_slug_of(cfg)),
        "verify_token": cfg.verify_token,
        "created_at": cfg.created_at.isoformat() if cfg.created_at else "",
        "updated_at": cfg.updated_at.isoformat() if cfg.updated_at else "",
    }


# Filled by the endpoints that already hold the rows; avoids a second query.
def _tenant_slug_of(cfg: surf.TrustCenterConfig) -> str:
    return getattr(cfg, "_tenant_slug", "") or ""


def _client_slug_of(cfg: surf.TrustCenterConfig) -> str:
    return getattr(cfg, "_client_slug", "") or ""


@router.get("/clients/{client_id}/trust-center")
def get_trust_center(client_id: str, principal: Principal = Depends(get_principal),
                     db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    cfg = _config_or_create(db, principal.tenant.slug, client)
    db.commit()
    cfg._tenant_slug = principal.tenant.slug          # type: ignore[attr-defined]
    cfg._client_slug = client.slug                    # type: ignore[attr-defined]
    return _owner_payload(cfg)


@router.put("/clients/{client_id}/trust-center")
def update_trust_center(
    client_id: str,
    body: TrustCenterIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Update the page configuration.

    Admin-only: every field here is a decision about publishing, and the last one
    (``published``) puts the page on the public internet.
    """
    client = get_client_or_404(db, principal, client_id)
    cfg = _config_or_create(db, principal.tenant.slug, client)

    for field in ("headline", "summary", "contact_email", "show_frameworks",
                  "show_controls_count", "show_evidence_categories", "show_policies",
                  "show_subprocessors", "show_uptime"):
        setattr(cfg, field, getattr(body, field))
    was_published = cfg.published
    cfg.published = body.published

    audit(db, principal, "trust_center.update", "trust_center", cfg.id,
          {"published": cfg.published, "was_published": was_published}, request)
    db.commit()
    cfg._tenant_slug = principal.tenant.slug          # type: ignore[attr-defined]
    cfg._client_slug = client.slug                    # type: ignore[attr-defined]
    return _owner_payload(cfg)


@router.post("/clients/{client_id}/trust-center/publish")
def publish_trust_center(
    client_id: str,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Make the page public and return the path to share.

    Refuses when the page would be empty: a published trust centre with nothing
    on it is worse than no page, because a buyer draws a conclusion from it.
    """
    client = get_client_or_404(db, principal, client_id)
    cfg = _config_or_create(db, principal.tenant.slug, client)

    if not (cfg.show_frameworks or cfg.show_policies or cfg.show_subprocessors
            or cfg.show_evidence_categories):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Nothing is enabled for this page, so publishing it would show an empty "
            "trust centre. Enable at least one section (frameworks, policies, "
            "subprocessors or evidence categories) first.",
        )
    if not cfg.contact_email.strip():
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "A public trust page needs a contact email: a buyer who cannot ask a "
            "follow-up question will treat the page as marketing.",
        )

    cfg.published = True
    audit(db, principal, "trust_center.publish", "trust_center", cfg.id,
          {"slug": cfg.slug}, request)
    db.commit()

    return {
        "published": True,
        "slug": cfg.slug,
        "public_path": "/trust/%s/%s" % (principal.tenant.slug, client.slug),
        "api_path": "/api/public/trust/%s" % cfg.slug,
        "verify_path": "/api/public/trust/%s/verify/%s" % (cfg.slug, cfg.verify_token),
        "note": "The page is public and requires no login. It publishes the sections "
                "enabled in this configuration.",
    }


# --------------------------------------------------- subprocessor management
# Needed by the trust centre itself: "show subprocessors" is only a meaningful
# toggle if there is somewhere to record them.
@router.get("/clients/{client_id}/trust-center/subprocessors")
def list_subprocessors(client_id: str, principal: Principal = Depends(get_principal),
                       db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(surf.Subprocessor)
        .where(surf.Subprocessor.client_id == client.id)
        .order_by(surf.Subprocessor.name)
    ).scalars().all()
    return [
        {"id": r.id, "name": r.name, "country": r.country,
         "category": r.category, "purpose": r.purpose, "active": r.active}
        for r in rows
    ]


@router.post("/clients/{client_id}/trust-center/subprocessors", status_code=201)
def add_subprocessor(client_id: str, body: SubprocessorIn, request: Request,
                     principal: Principal = Depends(require_admin),
                     db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    dup = db.execute(
        select(surf.Subprocessor).where(
            surf.Subprocessor.client_id == client.id,
            surf.Subprocessor.name == body.name,
        )
    ).scalars().first()
    if dup:
        raise HTTPException(status.HTTP_409_CONFLICT,
                            "%r is already listed as a subprocessor" % body.name)
    rec = surf.Subprocessor(
        tenant_id=principal.tenant_id, client_id=client.id,
        name=body.name, country=body.country, category=body.category,
    )
    db.add(rec)
    db.flush()
    audit(db, principal, "trust_center.subprocessor.add", "subprocessor", rec.id,
          {"name": body.name}, request)
    db.commit()
    return {"id": rec.id, "name": rec.name, "country": rec.country,
            "category": rec.category, "purpose": rec.purpose, "active": rec.active}


@router.delete("/clients/{client_id}/trust-center/subprocessors/{sub_id}", status_code=204)
def remove_subprocessor(client_id: str, sub_id: str, request: Request,
                        principal: Principal = Depends(require_admin),
                        db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    rec = db.get(surf.Subprocessor, sub_id)
    if rec is None or rec.client_id != client.id or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "subprocessor not found")
    db.delete(rec)
    audit(db, principal, "trust_center.subprocessor.remove", "subprocessor", sub_id,
          {"name": rec.name}, request)
    db.commit()
    return None


# --------------------------------------------------------- PUBLIC endpoints
# No Depends(get_principal) anywhere below. That absence is the feature, and it
# is why the projection above is an allowlist rather than a filter.
def _resolve_public(db: Session, cfg: surf.TrustCenterConfig) -> tuple[models.ClientRecord, models.Tenant]:
    if not cfg.published:
        # 404, not 403: an unpublished page should be indistinguishable from a
        # page that never existed.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "trust page not found")
    client = db.get(models.ClientRecord, cfg.client_id)
    tenant = db.get(models.Tenant, cfg.tenant_id)
    if client is None or tenant is None or not tenant.is_active:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "trust page not found")
    return client, tenant


@router.get("/public/trust/{slug}")
def public_trust_by_slug(slug: str, db: Session = Depends(get_db)):
    cfg = db.execute(
        select(surf.TrustCenterConfig).where(surf.TrustCenterConfig.slug == slug)
    ).scalars().first()
    if cfg is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "trust page not found")
    client, _tenant = _resolve_public(db, cfg)
    return _build_public_projection(db, cfg, client)


@router.get("/public/trust/{tenant_slug}/{client_slug}")
def public_trust_by_slugs(tenant_slug: str, client_slug: str, db: Session = Depends(get_db)):
    """Same projection, addressed by tenant and client slug.

    Exists because the shareable path is ``/trust/<tenant>/<client>`` (a buyer
    should see who the vendor is in the URL) and the page must resolve it without
    guessing how the unique public slug was de-duplicated at creation time.
    """
    tenant = db.execute(
        select(models.Tenant).where(models.Tenant.slug == tenant_slug)
    ).scalars().first()
    if tenant is None or not tenant.is_active:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "trust page not found")
    client = db.execute(
        select(models.ClientRecord).where(
            models.ClientRecord.tenant_id == tenant.id,
            models.ClientRecord.slug == client_slug,
        )
    ).scalars().first()
    if client is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "trust page not found")
    cfg = db.execute(
        select(surf.TrustCenterConfig).where(surf.TrustCenterConfig.client_id == client.id)
    ).scalars().first()
    if cfg is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "trust page not found")
    _resolve_public(db, cfg)
    return _build_public_projection(db, cfg, client)


@router.get("/public/trust/{slug}/verify/{token}")
def verify_public_trust(slug: str, token: str, db: Session = Depends(get_db)):
    """Confirm that a page at ``slug`` is the vendor's, and fingerprint it.

    Not a secret: the page it confirms is public. It exists so that a link pasted
    into a procurement email can be checked against the same page fetched
    independently -- a page that changed since it was sent produces a different
    fingerprint, which is the caller's signal to go back and ask why.
    """
    cfg = db.execute(
        select(surf.TrustCenterConfig).where(surf.TrustCenterConfig.slug == slug)
    ).scalars().first()
    if cfg is None or not cfg.verify_token or not secrets.compare_digest(cfg.verify_token, token):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
    client, _tenant = _resolve_public(db, cfg)
    projection = _build_public_projection(db, cfg, client)
    verification = projection.get("verification") or {}
    return {
        "verified": True,
        "slug": cfg.slug,
        "legal_name": client.legal_name,
        "fingerprint": verification.get("fingerprint", ""),
        "published": cfg.published,
        "checked_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "note": "The fingerprint is the SHA-256 of the published projection. Compare it "
                "with the one shown on the page you were sent; a mismatch means the "
                "page changed after the link was shared.",
    }


# =================================================== NDA clickwrap + gated reading


@router.get("/clients/{client_id}/trust-center/nda")
def get_nda_config(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Current NDA state and the acceptance log.

    The acceptance log is the point: a vendor must be able to answer "who has read our
    report". Without it, gating is a feeling rather than a record.
    """
    client = get_client_or_404(db, principal, client_id)

    rows = db.execute(
        select(surf.NdaAcceptance)
        .where(surf.NdaAcceptance.tenant_id == principal.tenant_id,
               surf.NdaAcceptance.client_id == client.id)
        .order_by(surf.NdaAcceptance.accepted_at.desc())
        .limit(200)
    ).scalars().all()

    now = _dt.datetime.now(_dt.timezone.utc)
    acceptances = []
    for r in rows:
        exp = r.expires_at
        if exp is not None and exp.tzinfo is None:
            exp = exp.replace(tzinfo=_dt.timezone.utc)
        acceptances.append({
            "id": r.id,
            "email": r.email,
            "full_name": r.full_name,
            "organisation": r.organisation,
            "agreement_title": r.agreement_title,
            "agreement_sha256": r.agreement_sha256,
            "accepted_at": r.accepted_at.isoformat() if r.accepted_at else "",
            "expires_at": exp.isoformat() if exp else "",
            "live": exp is not None and now < exp,
            "ip_address": r.ip_address,
        })

    return {"acceptance_count": len(acceptances), "acceptances": acceptances}


@router.post("/public/trust/{slug}/nda/accept")
def accept_nda(
    slug: str,
    body: schemas.NdaAcceptIn,
    request: Request,
    db: Session = Depends(get_db),
):
    """Record a clickwrap acceptance and return a gated-reading token once.

    Public by necessity -- the reader is a buyer, not a user. Safety comes from the
    token being unguessable, scoped to one client, and time-bounded, and from the record
    capturing what was agreed rather than merely that someone clicked.
    """
    cfg = db.execute(
        select(surf.TrustCenterConfig).where(surf.TrustCenterConfig.slug == slug)
    ).scalars().first()
    if cfg is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "trust page not found")

    client, _tenant = _resolve_public(db, cfg)

    if not getattr(cfg, "require_nda", False):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "this trust page does not require an NDA; no acceptance is needed",
        )

    agreement_text = (getattr(cfg, "nda_text", "") or "")
    try:
        record = trust_nda.record_acceptance(
            tenant_id=client.tenant_id,
            client_id=client.id,
            email=body.email,
            agreement_text=agreement_text,
            agreement_title=getattr(cfg, "nda_title", "") or "Confidentiality agreement",
            full_name=body.full_name,
            organisation=body.organisation,
            ip_address=(request.client.host if request.client else ""),
            user_agent=request.headers.get("user-agent", ""),
            checkbox_label=body.checkbox_label,
        )
    except trust_nda.NdaError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    token = trust_nda.mint_access_token()

    row = surf.NdaAcceptance(
        tenant_id=client.tenant_id,
        client_id=client.id,
        email=record.email,
        full_name=record.full_name,
        organisation=record.organisation,
        agreement_sha256=record.agreement_sha256,
        agreement_title=record.agreement_title,
        ip_address=record.ip_address,
        user_agent=record.user_agent,
        checkbox_label=record.checkbox_label,
        access_token_hash=trust_nda.token_hash(token),
        expires_at=_dt.datetime.fromisoformat(record.expires_at),
    )
    db.add(row)
    db.flush()
    audit(db, None, "trust.nda_accepted", "nda_acceptance", row.id,
          {"client_id": client.id, "email": record.email}, request,
          tenant_id=client.tenant_id)
    db.commit()

    return {
        "accepted": True,
        "access_token": token,
        "expires_at": record.expires_at,
        "agreement_sha256": record.agreement_sha256,
        "notice": ("Keep this token. It grants read access to the gated sections until "
                   "%s and cannot be recovered afterwards." % record.expires_at),
    }


@router.get("/public/trust/{slug}/gated")
def read_gated(
    slug: str,
    token: str = "",
    db: Session = Depends(get_db),
):
    """Gated sections, readable only with a live acceptance token.

    Returns ``visible_sections`` so the client renders exactly what this reader may see
    rather than filtering a full payload in the browser, where the hidden fields would
    still arrive over the wire.
    """
    cfg = db.execute(
        select(surf.TrustCenterConfig).where(surf.TrustCenterConfig.slug == slug)
    ).scalars().first()
    if cfg is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "trust page not found")
    client, _tenant = _resolve_public(db, cfg)

    nda_required = bool(getattr(cfg, "require_nda", False))

    if not nda_required:
        return {
            "nda_required": False,
            "visible_sections": trust_nda.visible_sections(False, False),
            "sections": _gated_sections(db, cfg, client),
        }

    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "access token required")

    presented = trust_nda.token_hash(token)
    row = db.execute(
        select(surf.NdaAcceptance).where(
            surf.NdaAcceptance.client_id == client.id,
            surf.NdaAcceptance.access_token_hash == presented,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid access token")

    exp = row.expires_at
    if exp is not None and exp.tzinfo is None:
        exp = exp.replace(tzinfo=_dt.timezone.utc)
    if exp is None or _dt.datetime.now(_dt.timezone.utc) >= exp:
        raise HTTPException(status.HTTP_410_GONE,
                            "this acceptance expired on %s; please accept again" % (
                                exp.isoformat() if exp else "an unknown date"))

    # The agreement may have changed since acceptance. If so the old acceptance does not
    # cover the current text and re-acceptance is required -- reporting this honestly is
    # what separates a clickwrap from a checkbox.
    current_text = getattr(cfg, "nda_text", "") or ""
    if not trust_nda.acceptance_matches_agreement(
        trust_nda.NdaAcceptance(agreement_sha256=row.agreement_sha256), current_text
    ):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "the confidentiality agreement has changed since you accepted it; "
            "please review and accept the current version",
        )

    return {
        "nda_required": True,
        "reader": {"email": row.email, "organisation": row.organisation},
        "accepted_at": row.accepted_at.isoformat() if row.accepted_at else "",
        "expires_at": exp.isoformat(),
        "visible_sections": trust_nda.visible_sections(True, True),
        "sections": _gated_sections(db, cfg, client),
    }


@router.get("/clients/{client_id}/trust-center/subprocessors/sync")
def preview_subprocessor_sync(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Projected subprocessors from the vendor register, with the diff.

    Derived, not duplicated: a subprocessor list maintained separately from the vendor
    register drifts, and a stale subprocessor list is a misrepresentation to every buyer
    who reads it. The diff is shown so the vendor sees the change before it becomes
    public.
    """
    client = get_client_or_404(db, principal, client_id)

    # Vendors are TENANT-scoped (`Vendor` has `tenant_id` and no `client_id`). The
    # previous query filtered on `Vendor.client_id`, an attribute that does not exist, so
    # this endpoint raised AttributeError and returned 500 for every caller. Subprocessor
    # lists are the first thing a buyer checks on a Trust Center, so a 500 here is a
    # buyer-visible outage.
    #
    # The correct model: a vendor is a tenant-level record, and a subprocessor list is a
    # CLIENT-level projection of those vendors. Filtering by tenant and then excluding
    # retired entries is what `sync_subprocessors` already does. A client's public list is
    # therefore every non-retired vendor the tenant has recorded, which is the honest
    # reading of "who processes our data".
    #
    # If a future requirement is that some clients share a subset of vendors, that needs
    # an explicit link table and a migration -- not a column that silently does not exist.
    vendors = db.execute(
        select(prod.Vendor).where(
            prod.Vendor.tenant_id == principal.tenant_id,
        )
    ).scalars().all()

    projected = trust_nda.sync_subprocessors(vendors)

    existing = db.execute(
        select(surf.Subprocessor).where(surf.Subprocessor.client_id == client.id)
    ).scalars().all()
    published = [
        {"name": s.name, "purpose": s.purpose or "", "location": s.location or "",
         "data_categories": s.data_categories or ""}
        for s in existing
    ]

    return {
        "projected": projected,
        "published": published,
        "diff": trust_nda.diff_subprocessors(published, projected),
        "note": ("Publishing replaces the public list with the projection above. "
                 "Vendors marked retired/terminated are excluded; any other status is "
                 "included, because omitting a live subprocessor is worse than listing "
                 "one that was just retired."),
    }


def _gated_sections(db: Session, cfg, client) -> dict:
    """The gated payload. Only ever called after the gate has passed."""
    subs = db.execute(
        select(surf.Subprocessor).where(surf.Subprocessor.client_id == client.id)
    ).scalars().all()

    return {
        "subprocessors": [
            {"name": s.name, "purpose": s.purpose or "",
             "data_categories": s.data_categories or "",
             "location": s.location or ""}
            for s in subs
        ],
        "frameworks_in_scope": [
            fw for fw in (getattr(cfg, "frameworks", "") or "").split(",") if fw.strip()
        ],
    }
