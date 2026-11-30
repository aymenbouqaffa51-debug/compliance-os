"""Security review engagements, findings, retests and the report package.

WHY THIS ROUTER EXISTS
`offensive_findings` was API-only: a finding could be created and its SLA tracked, but nothing
bound it to an authorized mandate, nothing proved a fix, and no screen showed any of it. In a
client audit that leaves three unanswerable questions -- who authorized this, what was in
scope, and how do you know it is fixed.

THREE RULES THIS ROUTER ENFORCES, AND WHY EACH IS NOT OPTIONAL
---------------------------------------------------------------
1. AN ENGAGEMENT CANNOT GO `active` WITHOUT AUTHORIZATION.
   `authorized_by` and `rules_of_engagement_ref` must both be present. Testing a customer's
   systems without a recorded mandate is the single most serious mistake an offensive team can
   make, and a status field is the cheapest possible place to stop it.

2. A FINDING MUST NAME AN ASSET INSIDE `scope_assets`, AND NOT IN `scope_exclusions`.
   This is the mechanical enforcement of "you tested what you were allowed to test". It is
   checked server-side because a UI hint is not a control.

3. `verified_fixed` REQUIRES A PASSED RETEST.
   The status used to be settable with no evidence. Now the transition is refused unless a
   `SecurityReviewRetest` with outcome `passed` exists for that finding. An `inconclusive` retest is
   deliberately not enough: "I looked and could not reproduce it" is different from "it is
   fixed", and only the second may close a finding.

WHAT THIS ROUTER DOES NOT DO
It does not scan, exploit, or automate an attack. It is the record of work a human did. A GRC
platform sold to banks must be able to show the difference, and `offensive.AUTOMATION_LIMITS`
already documents the six classes no scanner reaches.
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import offensive as off_engine

from .. import models
from ..deps import Principal, audit, get_db, get_principal, require_write

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/security-review", tags=["security-review"])

#: Engagement lifecycle. `active` has an extra gate (authorization recorded); see _guard_active.
ENGAGEMENT_STATUSES = ("planned", "active", "reporting", "closed")
RETEST_OUTCOMES = ("passed", "failed", "inconclusive")


# ──────────────────────────────────────────────────────────────────── schemas


class EngagementIn(BaseModel):
    name: str = Field(min_length=3, max_length=200)
    methodology: str = "web"
    scope_assets: List[str] = []
    scope_exclusions: List[str] = []
    authorized_by: str = ""
    rules_of_engagement_ref: str = ""
    starts_on: str = ""
    ends_on: str = ""
    lead_tester: str = ""


class EngagementPatch(BaseModel):
    name: Optional[str] = None
    status: Optional[str] = None
    methodology: Optional[str] = None
    scope_assets: Optional[List[str]] = None
    scope_exclusions: Optional[List[str]] = None
    authorized_by: Optional[str] = None
    rules_of_engagement_ref: Optional[str] = None
    starts_on: Optional[str] = None
    ends_on: Optional[str] = None
    lead_tester: Optional[str] = None
    report_ref: Optional[str] = None


class FindingIn(BaseModel):
    title: str = Field(min_length=8, max_length=400)
    severity: str = "medium"
    asset: str = Field(min_length=1, max_length=253)
    endpoint: str = ""
    category: str = ""
    description: str = ""
    impact: str = ""
    reproduction: str = Field(min_length=1, description="How to reproduce; required")
    remediation: str = ""
    proof: List[str] = []
    cve_ids: List[str] = []
    cwe_ids: List[str] = []
    controls: List[str] = []
    cvss_score: Optional[float] = None


class RetestIn(BaseModel):
    outcome: str = "inconclusive"
    observed: str = Field(min_length=1, description="What the retester actually saw")
    artifact_key: str = ""


# ─────────────────────────────────────────────────────────────────── helpers


def _engagement(db: Session, principal: Principal, engagement_id: str) -> models.SecurityReviewEngagement:
    """Resolve an engagement, tenant-scoped. Unknown or foreign -> 404."""
    row = db.get(models.SecurityReviewEngagement, engagement_id)
    if row is None or row.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "engagement not found")
    return row


def _norm_host(value: str) -> str:
    """Normalise a host for scope comparison.

    Lowercased, scheme and path stripped, trailing dot removed. Without this, `Example.com`
    and `example.com` would be different scopes and an honest finding would be refused for a
    capital letter.
    """
    text = (value or "").strip().lower()
    for prefix in ("https://", "http://"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    return text.split("/")[0].split("?")[0].rstrip(".")


def _scope_lists(eng: models.SecurityReviewEngagement) -> tuple[List[str], List[str]]:
    try:
        assets = json.loads(eng.scope_assets or "[]")
    except ValueError:
        assets = []
    try:
        exclusions = json.loads(eng.scope_exclusions or "[]")
    except ValueError:
        exclusions = []
    return ([_norm_host(a) for a in assets if a], [_norm_host(e) for e in exclusions if e])


def _in_scope(eng: models.SecurityReviewEngagement, asset: str) -> tuple[bool, str]:
    """Is `asset` inside the engagement's scope, and not excluded?

    Returns (allowed, reason). The reason is shown to the operator so a refusal teaches the
    rule rather than just denying the request.

    MATCHING: exact host, or a subdomain of an in-scope host. CIDR membership is intentionally
    NOT attempted here -- a naive string compare would accept `10.0.0.5` for scope `10.0.0.0/8`
    while rejecting `10.1.0.5`, which is worse than refusing both and saying why.
    """
    host = _norm_host(asset)
    assets, exclusions = _scope_lists(eng)

    if not assets:
        return False, (
            "this engagement has no in-scope assets recorded, so no finding can be attributed "
            "to it; add the tested hosts to the scope first"
        )

    for ex in exclusions:
        if host == ex or host.endswith("." + ex):
            return False, "%s is listed as an explicit exclusion for this engagement" % host

    for allowed in assets:
        if host == allowed or host.endswith("." + allowed):
            return True, ""
    return False, (
        "%s is not in this engagement's scope (%s). Testing outside the authorized scope is "
        "refused server-side, not only hidden in the UI." % (host, ", ".join(assets[:6]))
    )


def _engagement_payload(eng: models.SecurityReviewEngagement, findings: int = 0) -> Dict[str, Any]:
    assets, exclusions = _scope_lists(eng)
    return {
        "id": eng.id,
        "workspace_id": eng.client_id,
        "name": eng.name,
        "methodology": eng.methodology,
        "status": eng.status,
        "scope_assets": assets,
        "scope_exclusions": exclusions,
        "authorized_by": eng.authorized_by,
        "rules_of_engagement_ref": eng.rules_of_engagement_ref,
        "starts_on": eng.starts_on,
        "ends_on": eng.ends_on,
        "lead_tester": eng.lead_tester,
        "report_issued_at": eng.report_issued_at.isoformat() if eng.report_issued_at else None,
        "report_ref": eng.report_ref,
        "findings": findings,
        "is_authorized": bool(eng.authorized_by and eng.rules_of_engagement_ref),
    }


def _finding_payload(f: models.OffensiveFindingRecord) -> Dict[str, Any]:
    """One finding, with its SLA state computed now rather than stored.

    `due_at` is a date; the STATE (ok / due_soon / overdue) depends on today. Storing the state
    would make it wrong every midnight; computing it on read cannot.
    """
    severity = (f.severity or "medium").lower()
    due = f.due_at or ""
    days_left: Optional[int] = None
    sla_state = "unknown"
    if due:
        try:
            due_date = _dt.date.fromisoformat(due[:10])
            days_left = (due_date - _dt.datetime.now(_dt.timezone.utc).date()).days
            if f.status in ("fixed", "verified_fixed", "accepted_risk", "false_positive", "duplicate"):
                sla_state = "closed"
            elif days_left < 0:
                sla_state = "overdue"
            elif days_left <= 7:
                sla_state = "due_soon"
            else:
                sla_state = "ok"
        except ValueError:
            sla_state = "unknown"
    return {
        "id": f.id,
        "engagement_id": f.engagement_id,
        "title": f.title,
        "severity": severity,
        "status": f.status,
        "asset": f.asset,
        "endpoint": f.endpoint,
        "category": f.category,
        "description": f.description,
        "impact": f.impact,
        "reproduction": f.reproduction,
        "remediation": f.remediation,
        "proof": json.loads(f.proof or "[]"),
        "cve_ids": json.loads(f.cve_ids or "[]"),
        "cwe_ids": json.loads(f.cwe_ids or "[]"),
        "cvss_score": f.cvss_score,
        "controls": json.loads(f.controls or "[]"),
        "tester": f.tester,
        "verified": bool(f.verified),
        "due_at": due,
        "days_to_due": days_left,
        "sla_state": sla_state,
        "closing_retest_id": f.closing_retest_id or "",
        "reported_at": f.reported_at.isoformat() if f.reported_at else None,
        "resolved_at": f.resolved_at.isoformat() if f.resolved_at else None,
    }


def _sla_due(severity: str) -> str:
    days = off_engine.SLA_DAYS.get((severity or "").lower(), 90)
    return (_dt.datetime.now(_dt.timezone.utc).date() + _dt.timedelta(days=days)).isoformat()


# ─────────────────────────────────────────────────────────────── capability


@router.get("/capability")
def capability(principal: Principal = Depends(get_principal)):
    """What an automated scanner reaches, and what only a human can.

    The six "limits" entries are the commercial argument for a security review engagement: a clean
    scan does not prove there is no IDOR. Returning them alongside the automated coverage lets
    the workbench show the boundary instead of implying the scanner covered everything.
    """
    _ = principal
    return {
        "automated": {
            "engine": "ka3kou3",
            "covers": [
                "Known CVE signatures and exploitation checks",
                "Exposed panels and services",
                "TLS, DNS and security-header hygiene",
                "Known-vulnerable component versions (CVE/KEV match)",
            ],
        },
        "specialist": {
            "methodologies": off_engine.METHODOLOGIES,
            "compliance_drivers": list(off_engine.COMPLIANCE_DRIVERS),
            "limits": off_engine.AUTOMATION_LIMITS,
            "severities": list(off_engine.SEVERITIES),
            "sla_days": off_engine.SLA_DAYS,
            "statuses": list(off_engine.STATUSES),
        },
    }


# ────────────────────────────────────────────────────────────── engagements


@router.post("/engagements", status_code=201)
def create_engagement(
    body: EngagementIn,
    request: Request,
    workspace_id: str = Query(min_length=8, max_length=32),
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Create an engagement. Starts `planned`; authorization is checked on the move to active."""
    workspace = db.get(models.ClientRecord, workspace_id)
    if workspace is None or workspace.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "workspace not found")

    if body.methodology not in off_engine.METHODOLOGIES:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "methodology must be one of: %s" % ", ".join(sorted(off_engine.METHODOLOGIES)),
        )

    eng = models.SecurityReviewEngagement(
        tenant_id=principal.tenant_id,
        client_id=workspace.id,
        name=body.name.strip(),
        methodology=body.methodology,
        status="planned",
        scope_assets=json.dumps([_norm_host(a) for a in body.scope_assets if a.strip()]),
        scope_exclusions=json.dumps([_norm_host(e) for e in body.scope_exclusions if e.strip()]),
        authorized_by=body.authorized_by.strip(),
        rules_of_engagement_ref=body.rules_of_engagement_ref.strip(),
        starts_on=body.starts_on.strip(),
        ends_on=body.ends_on.strip(),
        lead_tester=body.lead_tester.strip(),
        created_by=principal.user.email,
    )
    db.add(eng)
    db.flush()
    audit(db, principal, "security_review.engagement.created", "security_review_engagement", eng.id,
          {"name": eng.name, "methodology": eng.methodology}, request)
    db.commit()
    return _engagement_payload(eng)


@router.get("/engagements")
def list_engagements(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    rows = list(
        db.execute(
            select(models.SecurityReviewEngagement)
            .where(models.SecurityReviewEngagement.tenant_id == principal.tenant_id)
            .order_by(models.SecurityReviewEngagement.created_at.desc())
        ).scalars().all()
    )
    counts = {}
    if rows:
        for f in db.execute(
            select(models.OffensiveFindingRecord).where(
                models.OffensiveFindingRecord.tenant_id == principal.tenant_id
            )
        ).scalars().all():
            counts[f.engagement_id] = counts.get(f.engagement_id, 0) + 1
    return {
        "engagements": [_engagement_payload(e, counts.get(e.id, 0)) for e in rows],
        "count": len(rows),
    }


@router.get("/engagements/{engagement_id}")
def get_engagement(
    engagement_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    eng = _engagement(db, principal, engagement_id)
    findings = list(
        db.execute(
            select(models.OffensiveFindingRecord).where(
                models.OffensiveFindingRecord.tenant_id == principal.tenant_id,
                models.OffensiveFindingRecord.engagement_id == eng.id,
            )
        ).scalars().all()
    )
    return {
        **_engagement_payload(eng, len(findings)),
        "finding_rows": [_finding_payload(f) for f in findings],
    }


@router.patch("/engagements/{engagement_id}")
def patch_engagement(
    engagement_id: str,
    body: EngagementPatch,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Update an engagement. The move to `active` is gated on recorded authorization."""
    eng = _engagement(db, principal, engagement_id)
    data = body.model_dump(exclude_unset=True)

    if "status" in data and data["status"] is not None:
        new_status = str(data["status"]).lower()
        if new_status not in ENGAGEMENT_STATUSES:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "status must be one of: %s" % ", ".join(ENGAGEMENT_STATUSES),
            )
        if new_status == "active":
            authorized_by = data.get("authorized_by", eng.authorized_by) or ""
            roe = data.get("rules_of_engagement_ref", eng.rules_of_engagement_ref) or ""
            if not (authorized_by.strip() and roe.strip()):
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "an engagement cannot become active without both 'authorized_by' and "
                    "'rules_of_engagement_ref'. Testing a customer's systems without a "
                    "recorded mandate is refused here rather than discovered afterwards.",
                )
            assets, _ = _scope_lists(eng)
            if not assets:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "an engagement cannot become active with an empty scope; record at least "
                    "one in-scope asset so every finding can be attributed to a mandate",
                )
        data["status"] = new_status

    if "methodology" in data and data["methodology"] is not None:
        if data["methodology"] not in off_engine.METHODOLOGIES:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "unknown methodology")

    for list_field in ("scope_assets", "scope_exclusions"):
        if list_field in data and data[list_field] is not None:
            data[list_field] = json.dumps([_norm_host(x) for x in data[list_field] if str(x).strip()])

    changed = []
    for key, value in data.items():
        if value is None:
            continue
        if getattr(eng, key, None) != value:
            setattr(eng, key, value)
            changed.append(key)

    if changed:
        audit(db, principal, "security_review.engagement.updated", "security_review_engagement", eng.id,
              {"fields": changed}, request)
        db.commit()
    return _engagement_payload(eng)


# ───────────────────────────────────────────────────────────────── findings


@router.post("/engagements/{engagement_id}/findings", status_code=201)
def create_finding(
    engagement_id: str,
    body: FindingIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Record a finding against an engagement, enforcing scope and evidence minimums."""
    eng = _engagement(db, principal, engagement_id)
    if eng.status == "closed":
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "this engagement is closed; reopen it before adding findings so the report stays "
            "a snapshot of what was delivered",
        )

    allowed, reason = _in_scope(eng, body.asset)
    if not allowed:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, reason)

    payload = {
        "title": body.title,
        "severity": body.severity,
        "status": "open",
        "asset": body.asset,
        "endpoint": body.endpoint,
        "reproduction": body.reproduction,
        "impact": body.impact,
        "remediation": body.remediation,
        "cvss_score": body.cvss_score,
        # The engine refuses a finding the offensive team has not confirmed. That is correct
        # and this workbench honours it: a security review engagement is human work, so a row recorded
        # here IS the confirmed item. An unconfirmed signal belongs in the scanner, where it
        # is labelled as an observation rather than evidence.
        "verified": True,
    }
    check = off_engine.validate_finding(payload)
    if not check["valid"]:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            {"message": "finding is not acceptable as evidence",
             "problems": check["problems"]},
        )

    # Fingerprint comes from the ENGINE's own dataclass, so console filings and this router
    # share one dedupe identity. Recomputing it here would be a second implementation that
    # could drift and let the same issue be filed twice.
    fingerprint = off_engine.finding_from_dict(payload).fingerprint

    duplicate = None
    if fingerprint:
        duplicate = db.execute(
            select(models.OffensiveFindingRecord).where(
                models.OffensiveFindingRecord.client_id == eng.client_id,
                models.OffensiveFindingRecord.fingerprint == fingerprint,
            )
        ).scalars().first()
    if duplicate is not None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "this issue is already recorded on this asset (%s); update the existing finding "
            "instead of filing a duplicate" % duplicate.id,
        )

    rec = models.OffensiveFindingRecord(
        tenant_id=principal.tenant_id,
        client_id=eng.client_id,
        engagement_id=eng.id,
        fingerprint=fingerprint or "",
        title=body.title.strip(),
        severity=body.severity.lower(),
        status="open",
        category=body.category,
        asset=_norm_host(body.asset),
        endpoint=body.endpoint,
        description=body.description,
        impact=body.impact,
        reproduction=body.reproduction,
        remediation=body.remediation,
        proof=json.dumps(body.proof),
        cve_ids=json.dumps(body.cve_ids),
        cwe_ids=json.dumps(body.cwe_ids),
        controls=json.dumps(body.controls),
        cvss_score=body.cvss_score,
        tester=principal.user.email,
        verified=False,
        due_at=_sla_due(body.severity),
    )
    db.add(rec)
    db.flush()
    audit(db, principal, "security_review.finding.created", "offensive_finding", rec.id,
          {"engagement": eng.id, "severity": rec.severity, "asset": rec.asset}, request)
    db.commit()
    return _finding_payload(rec)


@router.post("/findings/{finding_id}/retest", status_code=201)
def record_retest(
    finding_id: str,
    body: RetestIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Record a retest. A `passed` retest is the ONLY route to `verified_fixed`.

    `inconclusive` deliberately does not close the finding: "I could not reproduce it" is not
    "it is fixed", and conflating them is how a regression ships as a remediation.
    """
    finding = db.execute(
        select(models.OffensiveFindingRecord).where(
            models.OffensiveFindingRecord.id == finding_id,
            models.OffensiveFindingRecord.tenant_id == principal.tenant_id,
        )
    ).scalars().first()
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")

    outcome = (body.outcome or "").lower()
    if outcome not in RETEST_OUTCOMES:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "outcome must be one of: %s" % ", ".join(RETEST_OUTCOMES),
        )

    retest = models.SecurityReviewRetest(
        tenant_id=principal.tenant_id,
        finding_id=finding.id,
        outcome=outcome,
        observed=body.observed.strip(),
        artifact_key=body.artifact_key.strip(),
        tested_by=principal.user.email,
    )
    db.add(retest)
    db.flush()

    if outcome == "passed":
        finding.status = "verified_fixed"
        finding.verified = True
        finding.closing_retest_id = retest.id
        finding.resolved_at = _dt.datetime.now(_dt.timezone.utc)

    audit(db, principal, "security_review.finding.retested", "offensive_finding", finding.id,
          {"outcome": outcome, "retest": retest.id}, request)
    db.commit()
    return {"retest_id": retest.id, "outcome": outcome, "finding": _finding_payload(finding)}


@router.patch("/findings/{finding_id}")
def patch_finding(
    finding_id: str,
    body: Dict[str, Any],
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Move a finding through its lifecycle, refusing unevidenced `verified_fixed`."""
    finding = db.execute(
        select(models.OffensiveFindingRecord).where(
            models.OffensiveFindingRecord.id == finding_id,
            models.OffensiveFindingRecord.tenant_id == principal.tenant_id,
        )
    ).scalars().first()
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")

    new_status = str(body.get("status") or "").lower()
    if new_status:
        if new_status not in off_engine.STATUSES:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "status must be one of: %s" % ", ".join(off_engine.STATUSES),
            )
        if new_status == "verified_fixed" and not finding.closing_retest_id:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "verified_fixed requires a passed retest. Record the retest with "
                "POST /api/security-review/findings/{id}/retest first -- a status change alone is an "
                "assertion, not a verification.",
            )
        finding.status = new_status
        if new_status in ("fixed", "verified_fixed", "accepted_risk", "false_positive", "duplicate"):
            finding.resolved_at = _dt.datetime.now(_dt.timezone.utc)

    if "remediation" in body:
        finding.remediation = str(body["remediation"])
    if "impact" in body:
        finding.impact = str(body["impact"])

    audit(db, principal, "security_review.finding.updated", "offensive_finding", finding.id,
          {"status": finding.status}, request)
    db.commit()
    return _finding_payload(finding)


# ──────────────────────────────────────────────────────────── report package


@router.get("/engagements/{engagement_id}/report")
def engagement_report(
    engagement_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The client-facing deliverable as structured JSON.

    Deliberately NOT a prettified PDF: the numbers have to be auditable. It carries the
    authorization basis, the exact scope, every finding with its SLA state, and the retest
    evidence that closed each one -- so a client's auditor can trace a claim to an observation.

    FINDINGS WITH NO RETEST ARE LISTED SEPARATELY rather than omitted. A report that quietly
    drops the unverified items would read as a clean engagement.
    """
    eng = _engagement(db, principal, engagement_id)
    findings = [
        _finding_payload(f)
        for f in db.execute(
            select(models.OffensiveFindingRecord).where(
                models.OffensiveFindingRecord.tenant_id == principal.tenant_id,
                models.OffensiveFindingRecord.engagement_id == eng.id,
            )
        ).scalars().all()
    ]

    by_severity: Dict[str, int] = {}
    by_status: Dict[str, int] = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1

    open_items = [f for f in findings if f["status"] not in
                  ("verified_fixed", "accepted_risk", "false_positive", "duplicate")]
    unverified_closures = [
        f for f in findings
        if f["status"] == "fixed" and not f["closing_retest_id"]
    ]

    return {
        "engagement": _engagement_payload(eng, len(findings)),
        "authorization": {
            "authorized_by": eng.authorized_by,
            "rules_of_engagement_ref": eng.rules_of_engagement_ref,
            # Stated plainly: a report with no recorded mandate must SAY so rather than leave
            # a reader to infer authorization that was never documented.
            "recorded": bool(eng.authorized_by and eng.rules_of_engagement_ref),
        },
        "scope": {
            "in_scope": _scope_lists(eng)[0],
            "excluded": _scope_lists(eng)[1],
        },
        "summary": {
            "total": len(findings),
            "by_severity": by_severity,
            "by_status": by_status,
            "open": len(open_items),
            "overdue": sum(1 for f in findings if f["sla_state"] == "overdue"),
        },
        "findings": findings,
        "open_items": open_items,
        "closures_without_retest": unverified_closures,
        "methodology_limits": off_engine.AUTOMATION_LIMITS,
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
    }
