"""Public trust centre and time-boxed auditor portal.

The trust centre is deliberately unauthenticated: it exists to be shared with a
buyer's procurement team. It exposes only aggregated posture -- never evidence
content, never a control's internal notes.
"""

from __future__ import annotations

import datetime as _dt
import json
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import cndp, registry, scoring

from .. import auditor_access, models, schemas, readiness_service
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, require_admin, require_write

router = APIRouter(prefix="/api", tags=["trust"])


# ------------------------------------------------------------------ public
@router.get("/trust/{tenant_slug}/{client_slug}")
def public_trust(tenant_slug: str, client_slug: str, db: Session = Depends(get_db)):
    """Aggregated posture for a public trust page. No authentication.

    Exposes: per-framework readiness percentages, counts of passing automated
    checks, hosting region, and whether a CNDP receipt reference is on file.
    Exposes NOTHING that identifies an individual control's weakness.
    """
    tenant = db.execute(select(models.Tenant).where(models.Tenant.slug == tenant_slug)).scalars().first()
    if tenant is None or not tenant.is_active:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
    client = db.execute(
        select(models.ClientRecord).where(
            models.ClientRecord.tenant_id == tenant.id,
            models.ClientRecord.slug == client_slug,
        )
    ).scalars().first()
    if client is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")

    try:
        facts = json.loads(client.footprint or "{}")
        if not isinstance(facts, dict):
            facts = {}
    except (TypeError, ValueError):
        facts = {}

    # Public links use the same scope-aware, human-assessed readiness engine as
    # the authenticated dashboard. No all-catalogue fallback and no legacy raw
    # ControlState.state percentages.
    owner = db.execute(
        select(models.User).where(
            models.User.tenant_id == tenant.id,
            models.User.is_active == True,  # noqa: E712
            models.User.role.in_([
                models.ROLE_CLIENT_ADMIN, models.ROLE_PLATFORM_ADMIN,
                models.ROLE_CONSULTANT,
            ]),
        ).order_by(models.User.created_at.asc())
    ).scalars().first()
    readiness = None
    if owner is not None:
        readiness = readiness_service.build_client_readiness(
            db, Principal(owner, tenant, auth_channel="public_projection"), client
        )
    summary = []
    if readiness is not None:
        for item in readiness["frameworks"]:
            summary.append({
                "framework": item["name"].split(" -- ")[0],
                "framework_id": item["framework_id"],
                "readiness_pct": item["score_pct"] if item["score_available"] else None,
                "score_available": item["score_available"],
                "verdict": item["verdict"],
                "applicable_controls": item["applicable"],
                "assessed_controls": item["assessed"],
                "assessment_coverage_pct": item["assessment_coverage_pct"],
            })

    run = db.execute(
        select(models.MonitorRunRecord)
        .where(models.MonitorRunRecord.tenant_id == tenant.id,
               models.MonitorRunRecord.client_id == client.id)
        .order_by(models.MonitorRunRecord.started_at.desc())
        .limit(1)
    ).scalars().first()
    # Absence of a scan is unknown, not a zero score or a clean result. Public
    # trust pages must never manufacture monitoring telemetry.
    monitors = {
        "score_available": False, "score": None, "passing": None,
        "failing": None, "last_run": None, "status": "not_run",
    }
    if run:
        try:
            counts = json.loads(run.counts or "{}")
            if not isinstance(counts, dict):
                counts = {}
        except (TypeError, ValueError):
            counts = {}
        monitors = {
            "score_available": run.score is not None,
            "score": round(float(run.score), 1) if run.score is not None else None,
            "passing": int(counts.get("PASS", 0) or 0),
            "failing": int(counts.get("FAIL", 0) or 0),
            "last_run": run.started_at.isoformat() if run.started_at else None,
            "status": "completed" if run.finished_at else "running",
        }

    # HOSTING IS REPORTED, NOT ASSUMED. The country used to default to "France" and
    # the note then hard-coded "on the CNDP adequacy list, so no transfer
    # authorisation is required". A client whose hosting country was simply never
    # recorded therefore published a public trust page asserting an adequacy
    # position nobody had established. The note is now derived from the recorded
    # country; when there is none, it says so.
    hosting_country = str(facts.get("hosting_country") or "").strip()
    hosting_position = cndp.transfer_position(hosting_country)
    if not hosting_country:
        hosting_note = (
            "Hosting country has not been recorded for this client, so no transfer "
            "position is asserted here. Ask them to confirm it."
        )
    elif hosting_position["on_list"]:
        hosting_note = (
            "Hosted in %s, which is on the CNDP adequacy list (deliberation "
            "236-2015), so no transfer authorisation is required." % hosting_country
        )
    elif hosting_position["known"]:
        hosting_note = (
            "Hosted in %s, which is NOT on the CNDP adequacy list; a transfer "
            "authorisation (form F118) or a documented derogation is required."
            % hosting_country
        )
    else:
        hosting_note = (
            "Hosted in %s; its position on the CNDP adequacy list is unconfirmed "
            "and must be verified before it is relied on." % hosting_country
        )

    return {
        "client": {"name": client.legal_name, "slug": client.slug, "sector": client.sector},
        "frameworks": summary,
        "readiness": ({
            "score_available": readiness["score_available"],
            "overall_pct": readiness["overall_pct"] if readiness["score_available"] else None,
            "verdict": readiness["verdict"],
            "score_basis": readiness["score_basis"],
            "applicable_controls": readiness["applicable_controls"],
            "assessed_controls": readiness["assessed"],
            "assessment_coverage_pct": readiness["assessment_coverage_pct"],
            "calculated_at": readiness["calculated_at"],
        } if readiness is not None else {
            "score_available": False, "overall_pct": None,
            "verdict": "unassessed", "score_basis": "weighted_controls_v1",
            "applicable_controls": 0, "assessed_controls": 0,
            "assessment_coverage_pct": 0.0, "calculated_at": None,
        }),
        "monitors": monitors,
        "hosting": {
            "region": facts.get("hosting_region") or None,
            "country": hosting_country,
            "on_cndp_list": hosting_position["on_list"],
            "note": hosting_note,
        },
        "cndp_receipt_on_file": bool(facts.get("cndp_receipt", "")),
        "disclaimer": (
            "This page reports readiness against published frameworks. It is not a "
            "certification, not an attestation, and not an audit. Certification is "
            "issued by an independent accredited body."
        ),
    }


# ----------------------------------------------------- auditor share links
@router.post(
    "/clients/{client_id}/auditor-shares",
    response_model=schemas.AuditorShareOut,
    status_code=201,
)
def create_auditor_share(
    client_id: str,
    body: schemas.AuditorShareIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Mint a one-use auditor token.

    THE TOKEN IS RETURNED ONCE AND NEVER STORED
    Only `sha256(token)` reaches the database, so a dump of it yields nothing usable. The
    response carries the plaintext exactly once because this is the only moment it can be
    delivered to the operator -- after this call nobody, including us, can recover it.

    NO URL IS RETURNED. The previous version answered with `url=/api/auditor/<token>`, which
    invited the caller to paste a bearer secret into a link, a chat message, or a support
    ticket. The auditor instead POSTs the token to `/api/auditor/exchange` and receives a
    scoped session cookie.
    """
    client = get_client_or_404(db, principal, client_id)

    if body.hours < 1 or body.hours > 24 * 30:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "hours must be between 1 and 720 (30 days)",
        )

    token = secrets.token_urlsafe(32)
    share = models.AuditorShare(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        token_hash=auditor_access._hash(token),
        label=body.label,
        expires_at=_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(hours=body.hours),
    )
    db.add(share)
    audit(db, principal, "auditor.share.create", "client", client.id,
          {"hours": body.hours}, request)
    db.commit()

    return schemas.AuditorShareOut(
        token=token,
        # Kept for wire compatibility with the existing schema, but it points at the
        # EXCHANGE endpoint and carries no token.
        url="/api/auditor/exchange",
        expires_at=share.expires_at.isoformat(),
        exchange_hint=(
            'POST {"token": "<token>"} to /api/auditor/exchange, or send the '
            "X-Auditor-Token header. The response sets an HttpOnly auditor_session cookie."
        ),
    )


def _auditor_view_payload(db: Session, client_id: str, expires_iso: str) -> dict:
    """The read-only auditor payload for one client. No write path exists."""
    client = db.get(models.ClientRecord, client_id)
    if client is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")

    rows = db.execute(
        select(models.ControlState).where(models.ControlState.client_id == client.id)
    ).scalars().all()
    evidence = db.execute(
        select(models.EvidenceRecord).where(models.EvidenceRecord.client_id == client.id)
    ).scalars().all()

    return {
        "client": client.legal_name,
        "expires_at": expires_iso,
        "controls": [
            {"framework": r.framework_id, "control": r.control_id, "state": r.state,
             "signed_off_by": r.signed_off_by,
             "signed_off_at": r.signed_off_at.isoformat() if r.signed_off_at else ""}
            for r in rows
        ],
        "evidence_hashes": [
            {"control": e.control_id, "kind": e.kind, "sha256": e.sha256,
             "collected_at": e.collected_at.isoformat()}
            for e in evidence
        ],
        "note": (
            "Read-only. Evidence bodies are not exposed to an external auditor; only "
            "hashes are shown, so integrity can be verified without disclosing content."
        ),
    }


@router.get("/auditor/view")
def auditor_view_session(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """Read the auditor payload using the SESSION COOKIE, never a URL token.

    Replaces `GET /api/auditor/{token}`. The old route put a bearer secret in a path segment;
    this one reads an opaque session cookie and re-validates revocation and expiry on every
    call, because an auditor link is precisely the credential an operator will need to kill
    mid-engagement.
    """
    raw = request.cookies.get(auditor_access.COOKIE_NAME, "")
    sess = auditor_access.resolve_session(db, raw)
    if sess is None:
        db.commit()  # persist any last_seen_at touch; harmless if nothing changed
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            'No live auditor session. POST {"token": "..."} to /api/auditor/exchange first.',
        )
    db.commit()
    exp = auditor_access._aware(sess.expires_at)
    return _auditor_view_payload(
        db, sess.client_id, exp.isoformat() if exp else ""
    )


@router.get("/auditor/{token}")
def auditor_view_url_token_removed(token: str):
    """Explicit refusal, NOT a 404.

    A 404 would look like a typo and send the caller hunting for the right path. The whole point
    of this release is that a token must never travel in a URL, so the route exists solely to
    say so -- and it deliberately does not read `token`, so nothing is logged or compared.
    """
    _ = token
    raise HTTPException(
        status.HTTP_410_GONE,
        "Auditor tokens are no longer accepted in the URL. POST the token to "
        "/api/auditor/exchange and use the returned auditor_session cookie.",
    )


@router.delete("/auditor-shares/{share_id}", status_code=204)
def revoke_share(share_id: str, request: Request,
                 principal: Principal = Depends(require_admin),
                 db: Session = Depends(get_db)):
    share = db.get(models.AuditorShare, share_id)
    if share is None or share.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
    share.revoked = True
    audit(db, principal, "auditor.share.revoke", "share", share_id, {}, request)
    db.commit()
    return None
