"""GRC workflow routers: access reviews, incidents, BCP, training records (2a + 2b).

TENANT ISOLATION IS THE SHAPE OF THIS FILE
Every route resolves its workspace through `get_client_or_404(db, principal, client_id)`, which
scopes by `principal.tenant_id`. That single call is why a cross-tenant id returns 404 rather
than 403: a 403 would confirm the object exists in someone else's tenant.

The engine in `grc_workflows.py` stays pure. These routers persist its decisions, because
`can_close_campaign` and `close_incident` need durable state to enforce against -- a pure
function cannot remember that a campaign is closed.
"""

from __future__ import annotations

import csv
import datetime as _dt
import io
import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import grc_workflows, models_workflows, notify
from ..db import get_db
from ..deps import (
    Principal,
    audit,
    get_client_or_404,
    get_principal,
    require_write,
)

router = APIRouter(prefix="/api", tags=["workflows"])


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()[:40]


def _scoped(db: Session, model, principal: Principal, client_id: str, obj_id: str):
    """Fetch one row that must belong to this tenant AND this workspace.

    Filters BOTH ids rather than relying on the FK: a row with a correct client_id but a
    foreign tenant_id would pass a client-only check, and that is exactly the isolation bug
    this helper exists to make impossible.
    """
    row = db.get(model, obj_id)
    if row is None or row.tenant_id != principal.tenant_id or row.client_id != client_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
    return row


# =========================================================== 2a access reviews
class CampaignIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    due_at: str = ""


class DecisionIn(BaseModel):
    person_email: str = ""
    person_name: str = ""
    system: str = ""
    entitlement: str = ""
    privileged: bool = False


class DecideIn(BaseModel):
    decision: str
    note: str = ""


@router.get("/clients/{client_id}/access-reviews")
def list_campaigns(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(models_workflows.AccessReviewCampaign)
        .where(
            models_workflows.AccessReviewCampaign.tenant_id == principal.tenant_id,
            models_workflows.AccessReviewCampaign.client_id == client_id,
        )
        .order_by(models_workflows.AccessReviewCampaign.created_at.desc())
    ).scalars().all()
    return [
        {
            "id": r.id, "name": r.name, "status": r.status, "due_at": r.due_at,
            "closed_at": r.closed_at, "closed_by": r.closed_by,
            **campaign_counts(db, r.id),
        }
        for r in rows
    ]


def campaign_counts(db: Session, campaign_id: str) -> Dict[str, int]:
    items = db.execute(
        select(models_workflows.AccessReviewDecision).where(
            models_workflows.AccessReviewDecision.campaign_id == campaign_id
        )
    ).scalars().all()
    decided = sum(1 for i in items if i.decision)
    return {"total": len(items), "decided": decided, "unreviewed": len(items) - decided}


@router.post("/clients/{client_id}/access-reviews", status_code=201)
def create_campaign(
    client_id: str,
    body: CampaignIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    row = models_workflows.AccessReviewCampaign(
        tenant_id=principal.tenant_id,
        client_id=client_id,
        name=body.name,
        status="open",
        due_at=body.due_at,
        created_by=principal.user.email,
    )
    db.add(row)
    audit(db, principal, "access_review.create", "client", client_id,
          {"campaign": body.name}, request)
    db.commit()
    return {"id": row.id, "name": row.name, "status": row.status}


@router.get("/clients/{client_id}/access-reviews/{campaign_id}")
def get_campaign(
    client_id: str,
    campaign_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    row = _scoped(db, models_workflows.AccessReviewCampaign, principal, client_id, campaign_id)
    items = db.execute(
        select(models_workflows.AccessReviewDecision)
        .where(models_workflows.AccessReviewDecision.campaign_id == row.id)
        .order_by(models_workflows.AccessReviewDecision.person_email.asc())
    ).scalars().all()
    return {
        "id": row.id, "name": row.name, "status": row.status, "due_at": row.due_at,
        **campaign_counts(db, row.id),
        "items": [
            {
                "id": i.id, "person_email": i.person_email, "person_name": i.person_name,
                "system": i.system, "entitlement": i.entitlement,
                "privileged": i.privileged, "decision": i.decision or "unreviewed",
                "decided_by": i.decided_by, "decided_at": i.decided_at, "note": i.note,
            }
            for i in items
        ],
    }


@router.post("/clients/{client_id}/access-reviews/{campaign_id}/items", status_code=201)
def add_item(
    client_id: str,
    campaign_id: str,
    body: DecisionIn,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    camp = _scoped(db, models_workflows.AccessReviewCampaign, principal, client_id, campaign_id)
    if camp.status == "closed":
        raise HTTPException(status.HTTP_409_CONFLICT, "campaign is closed")
    row = models_workflows.AccessReviewDecision(
        tenant_id=principal.tenant_id,
        client_id=client_id,
        campaign_id=camp.id,
        person_email=body.person_email,
        person_name=body.person_name,
        system=body.system,
        entitlement=body.entitlement,
        privileged=body.privileged,
    )
    db.add(row)
    db.commit()
    return {"id": row.id}


@router.post("/clients/{client_id}/access-reviews/{campaign_id}/items/{item_id}/decide")
def decide(
    client_id: str,
    campaign_id: str,
    item_id: str,
    body: DecideIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Record a reviewer decision, enforcing separation of duties.

    `decide_item` refuses a self-review; that refusal is surfaced as 409 with the engine's own
    message so the operator learns WHY, rather than a generic "invalid".
    """
    get_client_or_404(db, principal, client_id)
    camp = _scoped(db, models_workflows.AccessReviewCampaign, principal, client_id, campaign_id)
    if camp.status == "closed":
        raise HTTPException(status.HTTP_409_CONFLICT, "campaign is closed")
    row = _scoped(db, models_workflows.AccessReviewDecision, principal, client_id, item_id)
    if row.campaign_id != camp.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")

    engine_item = grc_workflows.ReviewItem(
        id=row.id, person_email=row.person_email, person_name=row.person_name,
        system=row.system, entitlement=row.entitlement, privileged=row.privileged,
        decision=row.decision, decided_by=row.decided_by, decided_at=row.decided_at,
        note=row.note,
    )
    try:
        grc_workflows.decide_item(
            engine_item, body.decision, principal.user.email, body.note,
            # Tenant-level switch would live here; default is the secure one.
            allow_self_review=False,
        )
    except grc_workflows.WorkflowError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc))

    row.decision = engine_item.decision
    row.decided_by = engine_item.decided_by
    row.decided_at = engine_item.decided_at
    row.note = engine_item.note
    audit(db, principal, "access_review.decide", "client", client_id,
          {"campaign": camp.id, "item": row.id, "decision": row.decision}, request)
    db.commit()
    return {"decision": row.decision, "decided_by": row.decided_by}


@router.post("/clients/{client_id}/access-reviews/{campaign_id}/close")
def close_campaign(
    client_id: str,
    campaign_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Close a campaign -- refused while any entitlement is unreviewed.

    WHY REFUSING IS THE CORRECT BEHAVIOUR
    A campaign closed with half the entitlements unexamined produces evidence that a control
    operated when it did not. That is worse than no review, because it will be shown to an
    auditor as proof.
    """
    get_client_or_404(db, principal, client_id)
    camp = _scoped(db, models_workflows.AccessReviewCampaign, principal, client_id, campaign_id)
    rows = db.execute(
        select(models_workflows.AccessReviewDecision).where(
            models_workflows.AccessReviewDecision.campaign_id == camp.id
        )
    ).scalars().all()
    engine_items = [
        grc_workflows.ReviewItem(
            id=r.id, person_email=r.person_email, decision=r.decision,
            decided_by=r.decided_by, decided_at=r.decided_at,
        )
        for r in rows
    ]
    allowed, reason = grc_workflows.can_close_campaign(engine_items, camp.status)
    if not allowed:
        raise HTTPException(status.HTTP_409_CONFLICT, reason)
    camp.status = "closed"
    camp.closed_at = _now_iso()
    camp.closed_by = principal.user.email
    audit(db, principal, "access_review.close", "client", client_id,
          {"campaign": camp.id}, request)
    db.commit()
    return {"status": camp.status, "closed_at": camp.closed_at}


# ================================================================= 2a incidents
class IncidentIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    severity: str = "medium"
    #: The engine calls the free-text body `narrative`; kept identical so no translation
    #: layer has to guess which field is which.
    narrative: str = ""
    detected_at: str = ""
    #: Recorded EXPLICITLY. Law 09-08 obligations hinge on personal-data involvement, and
    #: inferring it from prose would make the determination unreviewable.
    involves_personal_data: bool = False
    data_subjects_affected_estimate: int = 0
    #: Hours from detection to the regulatory notification deadline. Stored as a frozen
    #: instant on the row so a later policy change cannot retroactively rewrite history.
    notification_window_hours: int = 72


class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    severity: Optional[str] = None
    narrative: Optional[str] = None
    involves_personal_data: Optional[bool] = None
    data_subjects_affected_estimate: Optional[int] = None
    #: Tri-state on purpose: None = leave undetermined, True/False = a human decided.
    notification_required: Optional[bool] = None
    regulator_notified_at: Optional[str] = None
    subjects_notified_at: Optional[str] = None
    review_owner: Optional[str] = None
    review_due_at: Optional[str] = None
    review_completed_at: Optional[str] = None
    status: Optional[str] = None
    corrective_actions: Optional[List[str]] = None


@router.get("/clients/{client_id}/incidents")
def list_incidents(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(models_workflows.Incident)
        .where(
            models_workflows.Incident.tenant_id == principal.tenant_id,
            models_workflows.Incident.client_id == client_id,
        )
        .order_by(models_workflows.Incident.created_at.desc())
    ).scalars().all()
    return [_incident_out(r) for r in rows]


def _incident_out(r: models_workflows.Incident) -> Dict[str, Any]:
    """Incident shape with the derived deadline state.

    `hours_remaining` is computed, never stored: it changes every minute. The DEADLINE itself is
    stored, so what it is computed FROM cannot drift.
    """
    hours_remaining: Optional[float] = None
    overdue = False
    if r.notification_due_at and not r.regulator_notified_at:
        try:
            due = _dt.datetime.fromisoformat(r.notification_due_at.replace("Z", "+00:00"))
            if due.tzinfo is None:
                due = due.replace(tzinfo=_dt.timezone.utc)
            delta = (due - _dt.datetime.now(_dt.timezone.utc)).total_seconds() / 3600.0
            hours_remaining = round(delta, 2)
            overdue = delta < 0
        except ValueError:
            pass
    return {
        "id": r.id, "title": r.title, "severity": r.severity,
        "narrative": r.narrative, "detected_at": r.detected_at,
        "contained_at": r.contained_at,
        "notification_due_at": r.notification_due_at,
        "notification_determined_by": r.notification_determined_by,
        "notification_determined_at": r.notification_determined_at,
        "notification_required": r.notification_required,
        "involves_personal_data": r.involves_personal_data,
        "data_subjects_affected_estimate": r.data_subjects_affected_estimate,
        "regulator_notified_at": r.regulator_notified_at,
        "subjects_notified_at": r.subjects_notified_at,
        "review_owner": r.review_owner, "review_due_at": r.review_due_at,
        "review_completed_at": r.review_completed_at,
        "status": r.status,
        "hours_remaining": hours_remaining, "notification_overdue": overdue,
        "corrective_actions": _js(r.corrective_actions),
        "closed_at": r.closed_at,
    }


def _js(raw: str) -> List[Any]:
    try:
        val = json.loads(raw or "[]")
        return val if isinstance(val, list) else []
    except Exception:  # noqa: BLE001
        return []


@router.post("/clients/{client_id}/incidents", status_code=201)
def create_incident(
    client_id: str,
    body: IncidentIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    detected = body.detected_at or _now_iso()
    try:
        base = _dt.datetime.fromisoformat(detected.replace("Z", "+00:00"))
        if base.tzinfo is None:
            base = base.replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "detected_at must be ISO 8601")
    window = max(1, min(int(body.notification_window_hours), 24 * 30))
    due = base + _dt.timedelta(hours=window)

    row = models_workflows.Incident(
        tenant_id=principal.tenant_id,
        client_id=client_id,
        title=body.title,
        severity=body.severity,
        narrative=body.narrative,
        involves_personal_data=body.involves_personal_data,
        data_subjects_affected_estimate=max(0, body.data_subjects_affected_estimate),
        detected_at=detected,
        notification_due_at=due.isoformat()[:40],
        status="open",
        created_by=principal.user.email,
    )
    db.add(row)
    # The deadline is a business fact the moment it exists: queue the reminder in the SAME
    # transaction so it cannot be lost if the process dies after the commit.
    notify.enqueue(
        db,
        tenant_id=principal.tenant_id,
        client_id=client_id,
        kind="incident_deadline",
        dedupe=notify.dedupe_key("incident_deadline", "", client_id),
        payload={"incident_id": row.id, "due": row.notification_due_at, "title": row.title},
    )
    audit(db, principal, "incident.create", "client", client_id,
          {"incident": row.id, "severity": row.severity}, request)
    db.commit()
    return _incident_out(row)


@router.patch("/clients/{client_id}/incidents/{incident_id}")
def update_incident(
    client_id: str,
    incident_id: str,
    body: IncidentUpdate,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    row = _scoped(db, models_workflows.Incident, principal, client_id, incident_id)
    if row.status == "closed":
        raise HTTPException(status.HTTP_409_CONFLICT, "incident is closed")
    for field in (
        "title", "severity", "narrative", "status",
        "involves_personal_data", "data_subjects_affected_estimate",
        "regulator_notified_at", "subjects_notified_at",
        "review_owner", "review_due_at", "review_completed_at",
    ):
        val = getattr(body, field)
        if val is not None:
            setattr(row, field, val)
    if body.notification_required is not None:
        row.notification_required = body.notification_required
        # The DETERMINATION is a SIGNED act: record who made it and when. A determination
        # with no author is a determination nobody can be held to.
        row.notification_determined_by = principal.user.email
        row.notification_determined_at = _now_iso()
    if body.corrective_actions is not None:
        row.corrective_actions = json.dumps(body.corrective_actions)
    audit(db, principal, "incident.update", "client", client_id,
          {"incident": row.id}, request)
    db.commit()
    return _incident_out(row)


@router.post("/clients/{client_id}/incidents/{incident_id}/close")
def close_incident(
    client_id: str,
    incident_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Close an incident, refusing while corrective actions are outstanding.

    `grc_workflows.close_incident` already encodes the rule (an incident closed with no
    corrective action is a recurrence waiting to happen); this wraps it so the rule is
    enforced at the API rather than only in a pure function nothing calls.
    """
    get_client_or_404(db, principal, client_id)
    row = _scoped(db, models_workflows.Incident, principal, client_id, incident_id)
    engine = grc_workflows.Incident(
        id=row.id, title=row.title, severity=row.severity,
        status=row.status, detected_at=row.detected_at,
        contained_at=row.contained_at, closed_at=row.closed_at,
        involves_personal_data=row.involves_personal_data,
        data_subjects_affected_estimate=row.data_subjects_affected_estimate,
        notification_required=row.notification_required,
        notification_determined_by=row.notification_determined_by,
        notification_determined_at=row.notification_determined_at,
        regulator_notified_at=row.regulator_notified_at,
        subjects_notified_at=row.subjects_notified_at,
        review_owner=row.review_owner, review_due_at=row.review_due_at,
        review_completed_at=row.review_completed_at,
        corrective_actions=_js(row.corrective_actions),
        narrative=row.narrative,
    )
    try:
        grc_workflows.close_incident(engine)
    except grc_workflows.WorkflowError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc))
    row.status = engine.status
    row.closed_at = _now_iso()
    audit(db, principal, "incident.close", "client", client_id,
          {"incident": row.id}, request)
    db.commit()
    return _incident_out(row)


# ====================================================================== 2a BCP
class BcpIn(BaseModel):
    name: str = Field(min_length=1, max_length=300)
    scope: str = ""
    owner: str = ""
    rto_hours: int = 0
    test_interval_days: int = 365


class BcpUpdate(BaseModel):
    name: Optional[str] = None
    scope: Optional[str] = None
    owner: Optional[str] = None
    rto_hours: Optional[int] = None
    test_interval_days: Optional[int] = None
    last_tested_at: Optional[str] = None
    status: Optional[str] = None


@router.get("/clients/{client_id}/bcp-plans")
def list_bcp(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(models_workflows.BcpPlan)
        .where(
            models_workflows.BcpPlan.tenant_id == principal.tenant_id,
            models_workflows.BcpPlan.client_id == client_id,
        )
        .order_by(models_workflows.BcpPlan.created_at.desc())
    ).scalars().all()
    return [_bcp_out(r) for r in rows]


def _bcp_out(r: models_workflows.BcpPlan) -> Dict[str, Any]:
    """Plan shape with test state.

    `never_tested` is DISTINCT from `overdue`. A plan nobody has ever exercised is a materially
    different finding from one tested last year, and an auditor asks about the difference.
    """
    today = _dt.datetime.now(_dt.timezone.utc).date().isoformat()
    if not r.last_tested_at:
        test_state = "never_tested"
    elif r.test_due_at and r.test_due_at[:10] <= today:
        test_state = "overdue"
    else:
        test_state = "current"
    return {
        "id": r.id, "name": r.name, "scope": r.scope, "owner": r.owner,
        "rto_hours": r.rto_hours, "test_interval_days": r.test_interval_days,
        "last_tested_at": r.last_tested_at, "test_due_at": r.test_due_at,
        "status": r.status, "test_state": test_state,
    }


@router.post("/clients/{client_id}/bcp-plans", status_code=201)
def create_bcp(
    client_id: str,
    body: BcpIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    row = models_workflows.BcpPlan(
        tenant_id=principal.tenant_id,
        client_id=client_id,
        name=body.name,
        scope=body.scope,
        owner=body.owner,
        rto_hours=max(0, body.rto_hours),
        test_interval_days=max(1, body.test_interval_days),
        created_by=principal.user.email,
    )
    db.add(row)
    audit(db, principal, "bcp.create", "client", client_id, {"plan": body.name}, request)
    db.commit()
    return _bcp_out(row)


@router.patch("/clients/{client_id}/bcp-plans/{plan_id}")
def update_bcp(
    client_id: str,
    plan_id: str,
    body: BcpUpdate,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    row = _scoped(db, models_workflows.BcpPlan, principal, client_id, plan_id)
    for field in ("name", "scope", "owner", "rto_hours", "test_interval_days", "status"):
        val = getattr(body, field)
        if val is not None:
            setattr(row, field, val)
    if body.last_tested_at is not None:
        row.last_tested_at = body.last_tested_at
        # Recompute the due date from the recorded test, so the two never disagree.
        try:
            base = _dt.datetime.fromisoformat(body.last_tested_at.replace("Z", "+00:00"))
            if base.tzinfo is None:
                base = base.replace(tzinfo=_dt.timezone.utc)
            row.test_due_at = (base + _dt.timedelta(days=row.test_interval_days)).isoformat()[:40]
        except ValueError:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "last_tested_at must be ISO 8601")
    audit(db, principal, "bcp.update", "client", client_id, {"plan": row.id}, request)
    db.commit()
    return _bcp_out(row)


# ========================================================== 2b training records
class TrainingIn(BaseModel):
    person_email: str = ""
    user_or_personnel_id: str = ""
    course_name: str = Field(min_length=1, max_length=300)
    campaign_id: str = ""
    status: str = "assigned"
    completed_at: str = ""
    renewal_due_at: str = ""
    certificate_key: str = ""


TRAINING_STATUSES = ("assigned", "in_progress", "completed", "overdue", "waived")


@router.get("/clients/{client_id}/training-records")
def list_training(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(models_workflows.TrainingRecord)
        .where(
            models_workflows.TrainingRecord.tenant_id == principal.tenant_id,
            models_workflows.TrainingRecord.client_id == client_id,
        )
        .order_by(models_workflows.TrainingRecord.created_at.desc())
    ).scalars().all()
    return [_training_out(r) for r in rows]


def _training_out(r: models_workflows.TrainingRecord) -> Dict[str, Any]:
    today = _dt.datetime.now(_dt.timezone.utc).date().isoformat()
    expired = bool(
        r.renewal_due_at and r.renewal_due_at[:10] <= today and r.status == "completed"
    )
    return {
        "id": r.id, "person_email": r.person_email,
        "user_or_personnel_id": r.user_or_personnel_id,
        "course_name": r.course_name, "campaign_id": r.campaign_id,
        "status": r.status, "completed_at": r.completed_at,
        "renewal_due_at": r.renewal_due_at, "renewal_expired": expired,
        "has_certificate": bool(r.certificate_key),
    }


@router.post("/clients/{client_id}/training-records", status_code=201)
def create_training(
    client_id: str,
    body: TrainingIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    get_client_or_404(db, principal, client_id)
    if body.status not in TRAINING_STATUSES:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "status must be one of %s" % ", ".join(TRAINING_STATUSES),
        )
    row = models_workflows.TrainingRecord(
        tenant_id=principal.tenant_id,
        client_id=client_id,
        person_email=body.person_email.lower(),
        user_or_personnel_id=body.user_or_personnel_id,
        course_name=body.course_name,
        campaign_id=body.campaign_id,
        status=body.status,
        completed_at=body.completed_at,
        renewal_due_at=body.renewal_due_at,
        certificate_key=body.certificate_key,
        created_by=principal.user.email,
    )
    db.add(row)
    audit(db, principal, "training.create", "client", client_id,
          {"course": body.course_name}, request)
    db.commit()
    return _training_out(row)


@router.post("/clients/{client_id}/training-records/import", status_code=201)
def import_training(
    client_id: str,
    request: Request,
    file: UploadFile = File(...),
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """CSV import: `email,course,status,completed_at,renewal_due_at[,campaign]`.

    PARTIAL SUCCESS IS THE POINT
    A 500-row import must not fail entirely because row 312 has a typo. Rows that parse are
    inserted; the response reports per-row errors with their line numbers so the operator can
    fix and re-import just those. Returning only "failed" would force a manual reconstruction
    of which rows landed.

    Idempotent per (person, course, campaign): re-importing the same file updates rather than
    duplicating, because the unique index would otherwise reject the whole second import.
    """
    get_client_or_404(db, principal, client_id)
    raw = file.file.read()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "file must be UTF-8 CSV")

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "CSV has no header row")
    required = {"email", "course"}
    missing = required - {(f or "").strip().lower() for f in reader.fieldnames}
    if missing:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "CSV is missing required column(s): %s" % ", ".join(sorted(missing)),
        )

    created = 0
    updated = 0
    errors: List[Dict[str, Any]] = []
    for lineno, raw_row in enumerate(reader, start=2):
        row_map = {(k or "").strip().lower(): (v or "").strip() for k, v in raw_row.items()}
        email = row_map.get("email", "").lower()
        course = row_map.get("course", "")
        if not email or not course:
            errors.append({"line": lineno, "error": "email and course are required"})
            continue
        st = (row_map.get("status") or "assigned").lower()
        if st not in TRAINING_STATUSES:
            errors.append({"line": lineno, "error": "invalid status %r" % st})
            continue
        camp = row_map.get("campaign", "")

        existing = db.execute(
            select(models_workflows.TrainingRecord).where(
                models_workflows.TrainingRecord.tenant_id == principal.tenant_id,
                models_workflows.TrainingRecord.client_id == client_id,
                models_workflows.TrainingRecord.person_email == email,
                models_workflows.TrainingRecord.course_name == course,
                models_workflows.TrainingRecord.campaign_id == camp,
            )
        ).scalars().first()
        if existing is None:
            db.add(
                models_workflows.TrainingRecord(
                    tenant_id=principal.tenant_id,
                    client_id=client_id,
                    person_email=email,
                    course_name=course,
                    campaign_id=camp,
                    status=st,
                    completed_at=row_map.get("completed_at", ""),
                    renewal_due_at=row_map.get("renewal_due_at", ""),
                    created_by=principal.user.email,
                )
            )
            created += 1
        else:
            existing.status = st
            if row_map.get("completed_at"):
                existing.completed_at = row_map["completed_at"]
            if row_map.get("renewal_due_at"):
                existing.renewal_due_at = row_map["renewal_due_at"]
            updated += 1
    audit(db, principal, "training.import", "client", client_id,
          {"created": created, "updated": updated, "errors": len(errors)}, request)
    db.commit()
    return {"created": created, "updated": updated, "errors": errors}

# ==================================== 2g: scan authorization confirmation
class AuthorizationIn(BaseModel):
    #: One entry per line, or comma separated. A leading `.` covers subdomains.
    scope: str = Field(min_length=1, max_length=4000)


@router.post("/clients/{client_id}/scan-authorization")
def confirm_scan_authorization(
    client_id: str,
    body: AuthorizationIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Record that a human with authority authorized scanning the given scope.

    WHY THE SCOPE IS REQUIRED AND NOT OPTIONAL
    A bare "confirmed" flag cannot answer "was THIS host authorized?", which is the question
    that matters when a scan trips the customer's IDS at 2am. Requiring the scope makes the
    confirmation specific, and `scan_authorization.authorizes` matches every future target
    against it.
    """
    from .. import scan_authorization

    client = get_client_or_404(db, principal, client_id)
    scan_authorization.confirm_authorization(client, principal.user.email, body.scope)
    audit(db, principal, "scan.authorization.confirm", "client", client_id,
          {"scope": body.scope[:200]}, request)
    db.commit()
    return {
        "authorization_confirmed": client.authorization_confirmed,
        "confirmed_at": client.authorization_confirmed_at,
        "confirmed_by": client.confirmed_by_user_id,
        "scope": client.authorized_scope,
    }


@router.get("/clients/{client_id}/scan-authorization")
def get_scan_authorization(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Current authorization state, so the UI can disable the scan button honestly."""
    client = get_client_or_404(db, principal, client_id)
    return {
        "authorization_confirmed": bool(client.authorization_confirmed),
        "confirmed_at": client.authorization_confirmed_at or "",
        "confirmed_by": client.confirmed_by_user_id or "",
        "scope": client.authorized_scope or "",
    }


@router.delete("/clients/{client_id}/scan-authorization", status_code=200)
def revoke_scan_authorization(
    client_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Withdraw authorization. The history of WHO granted it is retained."""
    from .. import scan_authorization

    client = get_client_or_404(db, principal, client_id)
    scan_authorization.revoke_authorization(client)
    audit(db, principal, "scan.authorization.revoke", "client", client_id, {}, request)
    db.commit()
    return {"authorization_confirmed": False}
