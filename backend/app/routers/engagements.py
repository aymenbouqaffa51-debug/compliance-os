"""Engagement and tester API: the paid human-assessment layer.

The rule this router enforces above all others: an engagement cannot be
started without a recorded, signed, scoped authorisation. The gate lives in
compliance_os.engagement.can_start and this router refuses to bypass it.
"""

from __future__ import annotations

import datetime as _dt
import json
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import engagement as E

from .. import models, schemas
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, get_principal, require_admin, require_write

router = APIRouter(prefix="/api", tags=["engagements"])


# --------------------------------------------------------------- helpers
def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _to_engine(rec: models.EngagementRecord) -> E.Engagement:
    return E.Engagement(
        id=rec.id, client_id=rec.client_id, type_id=rec.type_id,
        status=rec.status, title=rec.title,
        scope_hosts=json.loads(rec.scope_hosts or "[]"),
        scope_notes=rec.scope_notes,
        out_of_scope=json.loads(rec.out_of_scope or "[]"),
        scope_signed=rec.scope_signed,
        authorisation_ref=rec.authorisation_ref,
        authorisation_contact=rec.authorisation_contact,
        emergency_contact=rec.emergency_contact,
        window_start=rec.window_start, window_end=rec.window_end,
        tester=rec.tester, price_mad=rec.price_mad, price_eur=rec.price_eur,
        days=rec.days, report_ref=rec.report_ref,
        findings_count=rec.findings_count, notes=rec.notes,
    )


def _payload(rec: models.EngagementRecord) -> Dict[str, Any]:
    e = _to_engine(rec)
    body = e.to_dict()
    body["id"] = rec.id
    body["created_at"] = rec.created_at.isoformat() if rec.created_at else ""
    body["started_at"] = rec.started_at.isoformat() if rec.started_at else ""
    body["delivered_at"] = rec.delivered_at.isoformat() if rec.delivered_at else ""
    body["retest_at"] = rec.retest_at.isoformat() if rec.retest_at else ""
    body["checklist"] = E.deliverable_checklist(e)
    return body


def _tester_payload(rec: models.TesterProfile) -> Dict[str, Any]:
    return {
        "id": rec.id,
        "name": rec.name,
        "contact_email": rec.contact_email,
        "phone": rec.phone,
        "location": rec.location,
        "specialisms": json.loads(rec.specialisms or "[]"),
        "certifications": json.loads(rec.certifications or "[]"),
        "years_experience": rec.years_experience,
        "day_rate_mad": rec.day_rate_mad,
        "day_rate_eur": rec.day_rate_eur,
        "nda_signed": rec.nda_signed,
        "nda_ref": rec.nda_ref,
        "terms_ref": rec.terms_ref,
        "active": rec.active,
        "notes": rec.notes,
        "deployable": bool(rec.active and rec.nda_signed and (rec.terms_ref or "").strip()),
    }


# --------------------------------------------------------------- catalogue
@router.get("/engagements/catalogue")
def engagement_catalogue(principal: Principal = Depends(get_principal)):
    """The productised offers, with prices and deliverable counts.

    Productised because a fixed scope is what lets a small team sell repeatably:
    the client knows what they get, and the founder knows the margin before
    saying yes.
    """
    out = []
    for _k, et in E.ENGAGEMENT_TYPES.items():
        out.append({
            "id": et.id,
            "name": et.name,
            "days": et.days,
            "price_mad": et.price_mad,
            "price_eur": et.price_eur,
            "scope_summary": et.scope_summary,
            "deliverables": list(et.deliverables),
            "ideal_for": et.ideal_for,
        })
    return {"types": out, "pricing_ladder": E.PRICING}


# ------------------------------------------------------------- engagements
@router.post("/clients/{client_id}/engagements", status_code=201)
def create_engagement(
    client_id: str,
    body: schemas.EngagementIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Create an engagement in draft. It cannot start until it is authorised."""
    client = get_client_or_404(db, principal, client_id)

    if body.type_id and body.type_id not in E.ENGAGEMENT_TYPES:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "unknown engagement type %r; available: %s"
            % (body.type_id, ", ".join(sorted(E.ENGAGEMENT_TYPES))),
        )

    scope = E.validate_scope(body.scope_hosts or [])
    if not scope["valid"]:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            {"message": "scope is not acceptable", "problems": scope["problems"]},
        )

    eng = E.Engagement(
        client_id=client.id, type_id=body.type_id,
        title=body.title or "",
        scope_hosts=scope["hosts"],
        scope_notes=body.scope_notes or "",
        out_of_scope=body.out_of_scope or [],
        scope_signed=bool(body.scope_signed),
        authorisation_ref=body.authorisation_ref or "",
        authorisation_contact=body.authorisation_contact or "",
        emergency_contact=body.emergency_contact or "",
        window_start=body.window_start or "",
        window_end=body.window_end or "",
        tester=body.tester or "",
    )

    fp = eng.fingerprint
    dup = db.execute(
        select(models.EngagementRecord).where(
            models.EngagementRecord.client_id == client.id,
            models.EngagementRecord.fingerprint == fp,
        )
    ).scalars().first()
    if dup is not None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "an engagement of this type already exists for this client: %s" % dup.id,
        )

    rec = models.EngagementRecord(
        tenant_id=principal.tenant_id, client_id=client.id, fingerprint=fp,
        type_id=eng.type_id, status="draft", title=eng.title,
        scope_hosts=json.dumps(eng.scope_hosts), scope_notes=eng.scope_notes,
        out_of_scope=json.dumps(eng.out_of_scope),
        scope_signed=eng.scope_signed, authorisation_ref=eng.authorisation_ref,
        authorisation_contact=eng.authorisation_contact,
        emergency_contact=eng.emergency_contact,
        window_start=eng.window_start, window_end=eng.window_end,
        tester=eng.tester, price_mad=eng.price_mad, price_eur=eng.price_eur,
        days=eng.days,
    )
    db.add(rec)
    db.flush()

    audit(db, principal, "engagement.create", "client", client.id,
          {"engagement": rec.id, "type": eng.type_id}, request)
    db.commit()

    body_out = _payload(rec)
    body_out["can_start"] = E.can_start(_to_engine(rec))
    return body_out


@router.get("/clients/{client_id}/engagements")
def list_engagements(
    client_id: str,
    eng_status: str = Query(default="", alias="status"),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    stmt = select(models.EngagementRecord).where(
        models.EngagementRecord.client_id == client.id)
    if eng_status:
        stmt = stmt.where(models.EngagementRecord.status == eng_status.lower())
    rows = db.execute(stmt).scalars().all()
    rows = sorted(rows, key=lambda r: (r.status != "draft", r.created_at or _now()))
    return [_payload(r) for r in rows]


@router.patch("/clients/{client_id}/engagements/{engagement_id}")
def update_engagement(
    client_id: str,
    engagement_id: str,
    body: schemas.EngagementPatch,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Update scope, authorisation or status.

    The status transition is gated: moving to authorised/in_progress with an
    incomplete authorisation record is rejected with the exact missing items, so
    the operator can finish the paperwork rather than guess.
    """
    client = get_client_or_404(db, principal, client_id)
    rec = db.get(models.EngagementRecord, engagement_id)
    if rec is None or rec.client_id != client.id or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")

    if body.scope_hosts is not None:
        scope = E.validate_scope(body.scope_hosts)
        if not scope["valid"]:
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                {"message": "scope is not acceptable",
                                 "problems": scope["problems"]})
        rec.scope_hosts = json.dumps(scope["hosts"])

    if body.scope_signed is not None:
        rec.scope_signed = bool(body.scope_signed)
    if body.authorisation_ref is not None:
        rec.authorisation_ref = body.authorisation_ref
    if body.authorisation_contact is not None:
        rec.authorisation_contact = body.authorisation_contact
    if body.emergency_contact is not None:
        rec.emergency_contact = body.emergency_contact
    if body.window_start is not None:
        rec.window_start = body.window_start
    if body.window_end is not None:
        rec.window_end = body.window_end
    if body.tester is not None:
        rec.tester = body.tester
    if body.report_ref is not None:
        rec.report_ref = body.report_ref
    if body.notes is not None:
        rec.notes = body.notes
    if body.scope_notes is not None:
        rec.scope_notes = body.scope_notes

    if body.status is not None:
        new_status = body.status.lower()
        if new_status not in E.STATUSES:
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                "status must be one of: %s" % ", ".join(E.STATUSES))

        if new_status in ("authorised", "in_progress"):
            gate = E.can_start(_to_engine(rec))
            if not gate["allowed"]:
                raise HTTPException(
                    status.HTTP_400_BAD_REQUEST,
                    {"message": "cannot authorise: the recorded authorisation is incomplete",
                     "blocking": gate["blocking"]},
                )

        rec.status = new_status
        if new_status == "in_progress" and rec.started_at is None:
            rec.started_at = _now()
        elif new_status == "delivered":
            rec.delivered_at = _now()
        elif new_status == "retest":
            rec.retest_at = _now()

    audit(db, principal, "engagement.update", "client", client.id,
          {"engagement": rec.id, "status": rec.status}, request)
    db.commit()
    return _payload(rec)


@router.post("/clients/{client_id}/engagements/{engagement_id}/scope-check")
def scope_check(
    client_id: str,
    engagement_id: str,
    body: schemas.ScopeCheckIn,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Ask whether a host is within the signed scope.

    Exposed as an endpoint because the scanner and any human tester share the
    same question, and both must get the same answer from the same code.
    """
    client = get_client_or_404(db, principal, client_id)
    rec = db.get(models.EngagementRecord, engagement_id)
    if rec is None or rec.client_id != client.id or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")

    hosts = json.loads(rec.scope_hosts or "[]")
    allowed = E.in_scope(body.host, hosts)
    reason = ""
    if not allowed:
        reason = (
            "%r is not covered by the signed scope (%s). Testing it would be "
            "unauthorised access regardless of intent."
            % (body.host, ", ".join(hosts) or "no hosts recorded")
        )
    return {"host": body.host, "in_scope": allowed, "reason": reason, "scope": hosts}


# ----------------------------------------------------------------- testers
@router.post("/testers", status_code=201)
def create_tester(
    body: schemas.TesterIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Register a human assessor you can deploy on engagements."""
    email = (body.contact_email or "").strip().lower()
    if not email:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "contact_email is required")

    dup = db.execute(
        select(models.TesterProfile).where(
            models.TesterProfile.tenant_id == principal.tenant_id,
            models.TesterProfile.contact_email == email,
        )
    ).scalars().first()
    if dup is not None:
        raise HTTPException(status.HTTP_409_CONFLICT,
                            "a tester with that email already exists: %s" % dup.id)

    rec = models.TesterProfile(
        tenant_id=principal.tenant_id,
        name=body.name, contact_email=email, phone=body.phone or "",
        location=body.location or "",
        specialisms=json.dumps(body.specialisms or []),
        certifications=json.dumps(body.certifications or []),
        years_experience=int(body.years_experience or 0),
        day_rate_mad=int(body.day_rate_mad or 0),
        day_rate_eur=int(body.day_rate_eur or 0),
        nda_signed=bool(body.nda_signed),
        nda_ref=body.nda_ref or "",
        terms_ref=body.terms_ref or "",
        notes=body.notes or "",
    )
    db.add(rec)
    db.flush()
    audit(db, principal, "tester.create", "tester", rec.id, {"name": rec.name}, request)
    db.commit()
    return _tester_payload(rec)


@router.get("/testers")
def list_testers(
    active_only: bool = False,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    stmt = select(models.TesterProfile).where(
        models.TesterProfile.tenant_id == principal.tenant_id)
    if active_only:
        stmt = stmt.where(models.TesterProfile.active == True)  # noqa: E712
    rows = db.execute(stmt).scalars().all()
    return [_tester_payload(r) for r in rows]


@router.patch("/testers/{tester_id}")
def update_tester(
    tester_id: str,
    body: schemas.TesterPatch,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rec = db.get(models.TesterProfile, tester_id)
    if rec is None or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "tester not found")

    for f in ("name", "phone", "location", "nda_ref", "terms_ref", "notes"):
        v = getattr(body, f, None)
        if v is not None:
            setattr(rec, f, v)
    for f in ("nda_signed", "active"):
        v = getattr(body, f, None)
        if v is not None:
            setattr(rec, f, bool(v))
    for f in ("years_experience", "day_rate_mad", "day_rate_eur"):
        v = getattr(body, f, None)
        if v is not None:
            setattr(rec, f, int(v))
    if body.specialisms is not None:
        rec.specialisms = json.dumps(body.specialisms)
    if body.certifications is not None:
        rec.certifications = json.dumps(body.certifications)

    audit(db, principal, "tester.update", "tester", rec.id, {}, request)
    db.commit()
    return _tester_payload(rec)


@router.get("/engagements/summary")
def engagements_summary(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Pipeline, delivered revenue, and work blocked on paperwork.

    The founder's dashboard: how much authorised work is in flight right now.
    """
    rows = db.execute(
        select(models.EngagementRecord).where(
            models.EngagementRecord.tenant_id == principal.tenant_id)
    ).scalars().all()

    engines = [_to_engine(r) for r in rows]
    summary = E.engagement_summary(engines)

    testers = db.execute(
        select(models.TesterProfile).where(
            models.TesterProfile.tenant_id == principal.tenant_id)
    ).scalars().all()
    deployable = [t for t in testers if t.active and t.nda_signed and (t.terms_ref or "").strip()]

    avg_rate = 0
    if testers:
        avg_rate = int(sum(t.day_rate_mad for t in testers) / len(testers))

    # Margin on delivered work, using the average tester day rate.
    delivered_days = sum(e.days for e in engines if e.status in ("delivered", "retest"))
    cost = int(delivered_days * avg_rate)
    revenue = summary["revenue_delivered_mad"]

    return {
        **summary,
        "testers": {
            "total": len(testers),
            "deployable": len(deployable),
            "average_day_rate_mad": avg_rate,
            "not_deployable": [
                {"name": t.name,
                 "reason": ("NDA not signed" if not t.nda_signed
                            else "terms not on file" if not (t.terms_ref or "").strip()
                            else "inactive")}
                for t in testers if t not in deployable
            ],
        },
        "margin": {
            "delivered_revenue_mad": revenue,
            "estimated_cost_mad": cost,
            "estimated_margin_mad": revenue - cost,
        },
    }
