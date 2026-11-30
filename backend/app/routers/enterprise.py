from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import registry
from compliance_os.models import STATES

from .. import entitlements, models, models_product, models_surfaces, readiness_service
from ..audit_chain import verify_tenant_chain
from ..db import get_db
from ..deps import (
    Principal,
    audit,
    get_client_or_404,
    get_principal,
    require_admin,
    require_write,
    workspace_assignments,
    workspace_membership,
    workspace_role,
)

router = APIRouter(prefix="/api", tags=["enterprise operations"])


class MembershipCreate(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    role: Literal["admin", "compliance_manager", "auditor", "employee"]
    assigned_controls: list[str] = Field(default_factory=list, max_length=1000)
    assigned_policies: list[str] = Field(default_factory=list, max_length=500)
    assigned_tasks: list[str] = Field(default_factory=list, max_length=500)


class MembershipPatch(BaseModel):
    role: Literal["admin", "compliance_manager", "auditor", "employee"] | None = None
    assigned_controls: list[str] | None = Field(default=None, max_length=1000)
    assigned_policies: list[str] | None = Field(default=None, max_length=500)
    assigned_tasks: list[str] | None = Field(default=None, max_length=500)
    is_active: bool | None = None


class ApprovalIn(BaseModel):
    object_type: Literal["policy", "control_assessment", "risk_acceptance"]
    object_id: str = Field(min_length=1, max_length=120)
    state: Literal["draft", "in_review", "approved", "needs_renewal"]
    comment: str = Field(default="", max_length=4000)


class EvidenceReviewIn(BaseModel):
    review_cadence_days: Literal[30, 90, 180, 365] = 90
    expires_at: dt.datetime | None = None


class RemediationIn(BaseModel):
    kind: Literal["commitment", "risk"]
    title: str = Field(min_length=5, max_length=255)
    detail: str = Field(default="", max_length=4000)
    source_ref: str = Field(min_length=1, max_length=160)
    severity: Literal["critical", "high", "medium", "low", "info"] = "high"
    owner: str = Field(default="Security owner", max_length=160)
    due_in_days: int = Field(default=30, ge=1, le=365)
    framework_refs: list[str] = Field(default_factory=list, max_length=100)


def _as_utc(value: dt.datetime | None) -> dt.datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=dt.timezone.utc)
    return value


def _membership_payload(row: models.WorkspaceMembership, user: models.User) -> dict:
    return {
        "id": row.id,
        "user_id": user.id,
        "email": user.email,
        "role": row.role,
        "assigned_controls": json.loads(row.assigned_controls or "[]"),
        "assigned_policies": json.loads(row.assigned_policies or "[]"),
        "assigned_tasks": json.loads(row.assigned_tasks or "[]"),
        "is_active": row.is_active,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.get("/clients/{client_id}/membership")
def current_membership(client_id: str, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    row = workspace_membership(db, principal, client.id)
    if row is None:
        role = workspace_role(db, principal, client.id)
        return {
            "role": role,
            "assigned_controls": [],
            "assigned_policies": [],
            "assigned_tasks": [],
            "is_active": role != "unassigned",
        }
    return {
        "role": row.role if row.is_active else "disabled",
        "assigned_controls": json.loads(row.assigned_controls or "[]"),
        "assigned_policies": json.loads(row.assigned_policies or "[]"),
        "assigned_tasks": json.loads(row.assigned_tasks or "[]"),
        "is_active": row.is_active,
    }


@router.get("/clients/{client_id}/members")
def list_members(client_id: str, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    if workspace_role(db, principal, client.id) not in {"admin", "compliance_manager"}:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "workspace management permission required")
    rows = db.execute(
        select(models.WorkspaceMembership, models.User)
        .join(models.User, models.User.id == models.WorkspaceMembership.user_id)
        .where(
            models.WorkspaceMembership.tenant_id == principal.tenant_id,
            models.WorkspaceMembership.client_id == client.id,
        )
        .order_by(models.User.email)
    ).all()
    return [_membership_payload(membership, user) for membership, user in rows]


@router.post("/clients/{client_id}/members", status_code=201)
def add_member(client_id: str, body: MembershipCreate, request: Request,
               principal: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    user = db.execute(
        select(models.User).where(
            models.User.tenant_id == principal.tenant_id,
            models.User.email == body.email.strip().lower(),
        )
    ).scalars().first()
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user must exist in this tenant before workspace assignment")
    current = db.execute(select(models.WorkspaceMembership).where(
        models.WorkspaceMembership.client_id == client.id,
        models.WorkspaceMembership.user_id == user.id,
    )).scalars().first()
    if current is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "user is already assigned to this workspace")
    row = models.WorkspaceMembership(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        user_id=user.id,
        role=body.role,
        assigned_controls=json.dumps(sorted(set(body.assigned_controls))),
        assigned_policies=json.dumps(sorted(set(body.assigned_policies))),
        assigned_tasks=json.dumps(sorted(set(body.assigned_tasks))),
    )
    db.add(row)
    audit(db, principal, "workspace.member.add", "workspace_membership", row.id,
          {"user_id": user.id, "role": row.role}, request)
    db.commit()
    return _membership_payload(row, user)


@router.patch("/clients/{client_id}/members/{user_id}")
def update_member(client_id: str, user_id: str, body: MembershipPatch, request: Request,
                  principal: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    row = db.execute(select(models.WorkspaceMembership).where(
        models.WorkspaceMembership.tenant_id == principal.tenant_id,
        models.WorkspaceMembership.client_id == client.id,
        models.WorkspaceMembership.user_id == user_id,
    )).scalars().first()
    user = db.get(models.User, user_id)
    if row is None or user is None or user.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "workspace member not found")
    data = body.model_dump(exclude_unset=True)
    for name in ("role", "is_active"):
        if name in data:
            setattr(row, name, data[name])
    for name in ("assigned_controls", "assigned_policies", "assigned_tasks"):
        if name in data:
            setattr(row, name, json.dumps(sorted(set(data[name] or []))))
    row.updated_at = dt.datetime.now(dt.timezone.utc)
    audit(db, principal, "workspace.member.update", "workspace_membership", row.id,
          {"fields": sorted(data), "role": row.role}, request)
    db.commit()
    return _membership_payload(row, user)


@router.post("/clients/{client_id}/approvals", status_code=201)
def create_approval(client_id: str, body: ApprovalIn, request: Request,
                    principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    role = workspace_role(db, principal, client.id)
    if role not in {"admin", "compliance_manager"}:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "workspace role cannot submit approval changes")
    if body.object_type == "policy":
        item = db.get(models_surfaces.Policy, body.object_id)
        if item is None or item.client_id != client.id or item.tenant_id != principal.tenant_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "policy not found")
    elif body.object_type == "control_assessment":
        parts = body.object_id.split("/", 1)
        if len(parts) != 2:
            raise HTTPException(422, "control assessment object_id must be framework_id/control_id")
        item = db.execute(select(models.ControlState).where(
            models.ControlState.tenant_id == principal.tenant_id,
            models.ControlState.client_id == client.id,
            models.ControlState.framework_id == parts[0],
            models.ControlState.control_id == parts[1],
        )).scalars().first()
        if item is None:
            try:
                framework = registry.load_framework(parts[0])
            except Exception:
                framework = None
            control = next((c for c in framework.controls if c.id == parts[1]), None) if framework else None
            if control is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "control assessment not found")
            allowed, reason = entitlements.frameworks_gate(db, principal.tenant_id, [parts[0]])
            if not allowed:
                raise HTTPException(status.HTTP_409_CONFLICT, reason)
            item = models.ControlState(
                tenant_id=principal.tenant_id,
                client_id=client.id,
                framework_id=parts[0],
                control_id=parts[1],
                state="not_assessed",
                notes="",
                owner="",
                due="",
            )
            db.add(item)
            db.flush()
    else:
        item = db.get(models_product.Risk, body.object_id)
        if item is None or item.tenant_id != principal.tenant_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "risk acceptance not found")

    # Lock the workspace row so concurrent approvals for one workspace cannot fork the event chain.
    db.execute(select(models.ClientRecord).where(models.ClientRecord.id == client.id).with_for_update()).scalar_one()
    previous = db.execute(select(models.EnterpriseApproval).where(
        models.EnterpriseApproval.tenant_id == principal.tenant_id,
        models.EnterpriseApproval.client_id == client.id,
    ).order_by(models.EnterpriseApproval.created_at.desc(), models.EnterpriseApproval.id.desc()).limit(1)).scalars().first()
    current_state = "draft"
    latest = db.execute(select(models.EnterpriseApproval).where(
        models.EnterpriseApproval.tenant_id == principal.tenant_id,
        models.EnterpriseApproval.client_id == client.id,
        models.EnterpriseApproval.object_type == body.object_type,
        models.EnterpriseApproval.object_id == body.object_id,
    ).order_by(models.EnterpriseApproval.created_at.desc(), models.EnterpriseApproval.id.desc()).limit(1)).scalars().first()
    if latest is not None:
        current_state = latest.state
    transitions = {
        "draft": {"in_review"},
        "in_review": {"draft", "approved"},
        "approved": {"needs_renewal"},
        "needs_renewal": {"in_review"},
    }
    if body.state == "draft" and latest is None:
        pass
    elif body.state not in transitions.get(current_state, set()):
        raise HTTPException(status.HTTP_409_CONFLICT, f"invalid approval transition: {current_state} -> {body.state}")
    if body.state == "approved" and role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "workspace admin approval is required for sign-off")
    now = dt.datetime.now(dt.timezone.utc)
    previous_hash = previous.event_hash if previous else ""
    canonical = {
        "tenant_id": principal.tenant_id,
        "client_id": client.id,
        "object_type": body.object_type,
        "object_id": body.object_id,
        "state": body.state,
        "reviewer_id": principal.user.id,
        "reviewer_email": principal.user.email,
        "comment": body.comment.strip(),
        "previous_hash": previous_hash,
        "created_at": now.isoformat(),
    }
    event_hash = hashlib.sha256((previous_hash + json.dumps(canonical, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()
    row = models.EnterpriseApproval(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        object_type=body.object_type,
        object_id=body.object_id,
        state=body.state,
        reviewer_id=principal.user.id,
        reviewer_email=principal.user.email,
        comment=body.comment.strip(),
        previous_hash=previous_hash,
        event_hash=event_hash,
        created_at=now,
    )
    db.add(row)
    audit(db, principal, "approval.transition", body.object_type, body.object_id,
          {"state": body.state, "event_hash": event_hash}, request)
    db.commit()
    return {
        "id": row.id, "object_type": row.object_type, "object_id": row.object_id,
        "state": row.state, "reviewer_email": row.reviewer_email,
        "comment": row.comment, "previous_hash": row.previous_hash,
        "event_hash": row.event_hash, "created_at": row.created_at.isoformat(),
    }


@router.get("/clients/{client_id}/approvals")
def list_approvals(client_id: str, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    rows = db.execute(select(models.EnterpriseApproval).where(
        models.EnterpriseApproval.tenant_id == principal.tenant_id,
        models.EnterpriseApproval.client_id == client.id,
    ).order_by(models.EnterpriseApproval.created_at.desc(), models.EnterpriseApproval.id.desc()).limit(500)).scalars().all()
    return [{
        "id": row.id, "object_type": row.object_type, "object_id": row.object_id,
        "state": row.state, "reviewer_email": row.reviewer_email,
        "comment": row.comment, "previous_hash": row.previous_hash,
        "event_hash": row.event_hash, "created_at": row.created_at.isoformat(),
    } for row in rows]


@router.patch("/clients/{client_id}/evidence/{evidence_id}/review")
def schedule_evidence_review(client_id: str, evidence_id: str, body: EvidenceReviewIn, request: Request,
                             principal: Principal = Depends(require_write), db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    row = db.get(models.EvidenceRecord, evidence_id)
    if row is None or row.tenant_id != principal.tenant_id or row.client_id != client.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "evidence item not found")
    now = dt.datetime.now(dt.timezone.utc)
    row.review_cadence_days = body.review_cadence_days
    row.last_reviewed_at = now
    row.next_review_at = now + dt.timedelta(days=body.review_cadence_days)
    row.expires_at = body.expires_at
    row.review_state = "current"
    row.review_flagged_at = None
    audit(db, principal, "evidence.review_schedule", "evidence", row.id,
          {"cadence_days": row.review_cadence_days, "expires_at": row.expires_at.isoformat() if row.expires_at else None}, request)
    db.commit()
    return {
        "id": row.id, "review_cadence_days": row.review_cadence_days,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "next_review_at": row.next_review_at.isoformat() if row.next_review_at else None,
        "review_state": row.review_state,
    }


@router.get("/clients/{client_id}/evidence/alerts")
def evidence_alerts(client_id: str, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    now = dt.datetime.now(dt.timezone.utc)
    stmt = select(models.EvidenceRecord).where(
        models.EvidenceRecord.tenant_id == principal.tenant_id,
        models.EvidenceRecord.client_id == client.id,
    )
    if workspace_role(db, principal, client.id) == "employee":
        assigned = workspace_assignments(db, principal, client.id)["controls"]
        if not assigned:
            return {"count": 0, "alerts": []}
        stmt = stmt.where(models.EvidenceRecord.control_id.in_(assigned))
    rows = db.execute(stmt.order_by(models.EvidenceRecord.next_review_at.asc())).scalars().all()
    alerts = []
    for row in rows:
        next_review_at = _as_utc(row.next_review_at)
        expires_at = _as_utc(row.expires_at)
        review_due = next_review_at is not None and next_review_at <= now
        expired = expires_at is not None and expires_at <= now
        expiring = expires_at is not None and now < expires_at <= now + dt.timedelta(days=30)
        if review_due or expired or expiring or row.review_state in {"review_due", "expired"}:
            alerts.append({
                "id": row.id, "control_id": row.control_id, "framework_id": row.framework_id,
                "summary": row.summary, "review_state": "expired" if expired else "review_due" if review_due else "expiring_soon",
                "review_cadence_days": row.review_cadence_days,
                "next_review_at": row.next_review_at.isoformat() if row.next_review_at else None,
                "expires_at": row.expires_at.isoformat() if row.expires_at else None,
            })
    return {"count": len(alerts), "alerts": alerts}


@router.post("/clients/{client_id}/remediations", status_code=201)
def create_remediation(client_id: str, body: RemediationIn, request: Request,
                       principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    role = workspace_role(db, principal, client.id)
    if role not in {"admin", "compliance_manager"}:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "workspace manager role is required to create remediation records")
    due = (dt.date.today() + dt.timedelta(days=body.due_in_days)).isoformat()
    reference = f"Workspace {client.slug} · {body.source_ref}"
    if body.kind == "commitment":
        row = models_product.Commitment(
            tenant_id=principal.tenant_id,
            customer_name=client.legal_name,
            commitment=f"{body.title.strip()} — {body.detail.strip()}".strip(" —"),
            source="sla",
            due_date=due,
            status="at_risk",
            framework_refs=json.dumps(body.framework_refs),
            evidence_note=reference,
        )
        db.add(row)
        db.flush()
        record = {"kind": "commitment", "id": row.id, "title": body.title.strip(), "due_date": due}
    else:
        score = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}[body.severity]
        row = models_product.Risk(
            tenant_id=principal.tenant_id,
            title=body.title.strip(),
            description=f"{body.detail.strip()}\n\n{reference}".strip(),
            category="technical",
            likelihood=score,
            impact=score,
            inherent_score=score * score,
            controls=reference,
            residual_likelihood=score,
            residual_impact=score,
            residual_score=score * score,
            owner=body.owner.strip(),
            status="open",
            due=due,
            framework_refs=json.dumps(body.framework_refs),
        )
        db.add(row)
        db.flush()
        record = {"kind": "risk", "id": row.id, "title": row.title, "due": due, "residual_score": row.residual_score}
    audit(db, principal, "remediation.create", record["kind"], str(record["id"]),
          {"client_id": client.id, "source_ref": body.source_ref, "severity": body.severity}, request)
    db.commit()
    return record


@router.get("/clients/{client_id}/reports/executive", response_class=HTMLResponse)
def executive_report(client_id: str, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    if workspace_role(db, principal, client.id) == "employee":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "executive reports require an auditor or workspace manager role")
    readiness = readiness_service.build_client_readiness(db, principal, client)
    framework_rows = [
        {
            "id": item["framework_id"],
            "name": item["name"],
            "controls": item["total"],
            "readiness_pct": item["score_pct"] if item["score_available"] else None,
            "score_available": item["score_available"],
            "implemented": item["implemented"],
            "partial": item["partial"],
            "gap": item["gap"],
            "not_assessed": item["not_assessed"],
            "not_applicable": item["not_applicable"],
            "assessed": item["assessed"],
            "assessment_coverage_pct": item["assessment_coverage_pct"],
            "score_numerator_weight": item["score_numerator_weight"],
            "score_denominator_weight": item["score_denominator_weight"],
            "evidence_count": item["evidence_count"],
            "automated_overrides": item["automated_overrides"],
        }
        for item in readiness["frameworks"]
    ]
    totals = readiness["totals"]

    assets = db.execute(select(models.VerifiedAsset).where(
        models.VerifiedAsset.tenant_id == principal.tenant_id,
        models.VerifiedAsset.client_id == client.id,
    ).order_by(models.VerifiedAsset.hostname)).scalars().all()
    cves = db.execute(select(models.CveExposureRecord).where(
        models.CveExposureRecord.tenant_id == principal.tenant_id,
        models.CveExposureRecord.client_id == client.id,
        models.CveExposureRecord.resolved.is_(False),
    )).scalars().all()
    findings = db.execute(select(models.ScanFinding).where(
        models.ScanFinding.tenant_id == principal.tenant_id,
        models.ScanFinding.client_id == client.id,
        models.ScanFinding.status == "open",
    )).scalars().all()
    approvals = db.execute(select(models.EnterpriseApproval).where(
        models.EnterpriseApproval.tenant_id == principal.tenant_id,
        models.EnterpriseApproval.client_id == client.id,
    ).order_by(models.EnterpriseApproval.created_at.desc(), models.EnterpriseApproval.id.desc())).scalars().all()
    latest_approval: dict[tuple[str, str], models.EnterpriseApproval] = {}
    approval_counts = {"draft": 0, "in_review": 0, "approved": 0, "needs_renewal": 0}
    for row in approvals:
        latest_approval.setdefault((row.object_type, row.object_id), row)
    for row in latest_approval.values():
        approval_counts[row.state] = approval_counts.get(row.state, 0) + 1
    chain = verify_tenant_chain(db, models, principal.tenant_id)
    severity_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "other": 0}
    for item in [*cves, *findings]:
        severity = str(item.severity or "other").lower()
        severity_counts[severity if severity in severity_counts else "other"] += 1

    report = {
        "report": "KratoSsec Executive Compliance & Security Posture",
        "version": "20.0.0",
        "client": {"id": client.id, "name": client.legal_name, "sector": client.sector},
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "framework_readiness": framework_rows,
        "control_status": totals,
        "readiness": {
            "score_available": readiness["score_available"],
            "overall_pct": readiness["overall_pct"] if readiness["score_available"] else None,
            "verdict": readiness["verdict"],
            "score_basis": readiness["score_basis"],
            "score_numerator_weight": readiness["score_numerator_weight"],
            "score_denominator_weight": readiness["score_denominator_weight"],
            "assessment_coverage_pct": readiness["assessment_coverage_pct"],
            "scope_source": readiness["scope_source"],
            "scope_is_legacy": readiness["scope_is_legacy"],
            "calculated_at": readiness["calculated_at"],
        },
        "verified_assets": [{"hostname": a.hostname, "verified": a.verified, "verified_at": a.verified_at.isoformat() if a.verified_at else None, "verified_until": a.verified_until.isoformat() if a.verified_until else None} for a in assets],
        "vulnerability_posture": {"unresolved_cve_exposures": len(cves), "open_scan_findings": len(findings), "severity_counts": severity_counts},
        "approvals": {"latest_object_counts": approval_counts, "events": len(approvals)},
        "audit_chain": chain,
        "limitations": ["This is a readiness and posture report, not a certification or independent audit.", "Audit-chain verification cannot detect tail truncation without an independently stored head-hash anchor."],
    }
    esc = html.escape
    framework_table = "".join(
        "<tr><td>%s</td><td>%d</td><td>%s</td><td>%d</td><td>%d</td><td>%d</td></tr>" % (
            esc(row["name"]), row["controls"],
            ("%.1f%%" % row["readiness_pct"]) if row["score_available"] and row["readiness_pct"] is not None else "Not assessed",
            row["implemented"], row["gap"], row["not_assessed"]
        ) for row in framework_rows
    ) or '<tr><td colspan="6">No framework scope has been selected.</td></tr>'
    asset_rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (esc(a.hostname), "Verified" if a.verified else "Unverified", esc(a.verified_until.isoformat() if a.verified_until else "Not set"))
        for a in assets
    ) or '<tr><td colspan="3">No assets recorded.</td></tr>'
    chain_status = "VERIFIED" if chain["ok"] else "BROKEN"
    page = f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>KratoSsec Executive Report</title><style>body{{font:14px/1.5 Arial,sans-serif;color:#18212c;max-width:1100px;margin:40px auto;padding:0 24px}}h1{{font-size:28px;margin-bottom:4px}}h2{{margin-top:32px;border-bottom:1px solid #d6dce4;padding-bottom:8px}}.meta,.muted{{color:#5f6b7a}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}}.metric{{border:1px solid #d6dce4;padding:14px;border-radius:8px}}.metric b{{display:block;font-size:24px}}table{{width:100%;border-collapse:collapse;margin-top:12px}}td,th{{text-align:left;padding:9px;border-bottom:1px solid #e4e8ed}}th{{background:#f4f6f8}}.status{{font-weight:bold;color:{'#16794b' if chain['ok'] else '#b42318'}}}.notice{{background:#f4f6f8;padding:12px 14px;border-radius:8px;margin-top:24px}}@media print{{body{{margin:12mm auto}}}}</style></head><body><h1>KratoSsec Executive Compliance &amp; Security Posture</h1><p class="meta">{esc(client.legal_name)} · Generated {esc(report['generated_at'])} · Release 20.0.0</p><div class="grid"><div class="metric"><span>Frameworks in scope</span><b>{len(framework_rows)}</b></div><div class="metric"><span>Implemented controls</span><b>{totals['implemented']}</b></div><div class="metric"><span>Open control gaps</span><b>{totals['gap']}</b></div><div class="metric"><span>Unresolved CVEs</span><b>{len(cves)}</b></div><div class="metric"><span>Open scan findings</span><b>{len(findings)}</b></div><div class="metric"><span>Verified assets</span><b>{sum(1 for a in assets if a.verified)}</b></div></div><h2>Framework readiness (human-assessed, weighted)</h2><table><thead><tr><th>Framework</th><th>Controls</th><th>Weighted readiness</th><th>Implemented</th><th>Gaps</th><th>Not assessed</th></tr></thead><tbody>{framework_table}</tbody></table><h2>Control status</h2><table><tbody>{''.join(f'<tr><th>{esc(k.replace("_", " ").title())}</th><td>{v}</td></tr>' for k, v in totals.items())}</tbody></table><h2>Verified assets</h2><table><thead><tr><th>Hostname</th><th>Ownership</th><th>Verification expiry</th></tr></thead><tbody>{asset_rows}</tbody></table><h2>Vulnerability posture</h2><p>Readiness scores come from the same human-assessed weighted control projection as the Controls page. Automated observations contribute only when no signed human assessment exists. Conflicts with signed assessments remain visible for review and never rewrite the human decision. Severity totals include unresolved CVE exposures and open native scan findings.</p><table><tbody>{''.join(f'<tr><th>{esc(k.title())}</th><td>{v}</td></tr>' for k, v in severity_counts.items())}</tbody></table><h2>Approval status</h2><table><tbody>{''.join(f'<tr><th>{esc(k.replace("_", " ").title())}</th><td>{v}</td></tr>' for k, v in approval_counts.items())}</tbody></table><h2>SHA-256 audit chain</h2><p class="status">{chain_status}</p><p>{chain['records']} events verified. {esc(chain['reason'] or 'No integrity mismatches found.')}</p><div class="notice"><b>Scope and limitations</b><p>This report is generated from records currently stored in this KratoSsec workspace. It is a readiness and security-posture summary, not a certification, legal opinion, or independent audit. The audit chain detects edits and internal deletions; tail truncation requires an independently retained hash anchor.</p></div><script type="application/json" id="report-data">{html.escape(json.dumps(report, ensure_ascii=False))}</script></body></html>'''
    filename = f"kratossec-executive-{client.slug}-{dt.datetime.now(dt.timezone.utc).date().isoformat()}.html"
    return HTMLResponse(page, headers={"Content-Disposition": f'attachment; filename="{filename}"'})
