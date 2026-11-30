"""Phase 3 (2/4): Workbench endpoints the UI needs - retest, control mapping, posterity.

WHY THESE ARE BACKEND ENDPOINTS AND NOT UI LOGIC
Each one is an OPERATION with a side effect that must be recorded: a retest re-runs a check
against a live host, a control mapping changes what a finding evidences, and posterity decides
which numbers a client sees. None of that belongs in a browser.
"""

from __future__ import annotations

import datetime as _dt
from typing import Dict

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import ka3kou3

from .. import models, scan_authorization, readiness_service
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, get_principal, require_write

router = APIRouter(prefix="/api", tags=["workbench"])


# ===================================================================== retest
@router.post("/clients/{client_id}/scan/findings/{finding_id}/retest")
def retest_finding(
    client_id: str,
    finding_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Re-run ONLY the template that produced this finding.

    WHY ONE TEMPLATE AND NOT A FULL SCAN
    A retest answers "is THIS still there". Running the corpus to answer it would take minutes,
    produce findings the operator did not ask about, and -- on a customer's production host --
    amount to an unrequested scan. That is a safety problem, not an efficiency one.

    THE AUTHORIZATION GATE APPLIES HERE TOO. A retest sends live traffic, so it is an active scan
    and requires the same recorded authorization as a launch. Skipping it because "it is only one
    request" is exactly how an unauthorized scan happens.
    """
    from compliance_os import ka3kou3_engine as k3e

    client = get_client_or_404(db, principal, client_id)
    rec = db.get(models.ScanFinding, finding_id)
    if rec is None or rec.client_id != client.id or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")

    permitted, why = scan_authorization.authorizes(client, rec.host or "")
    if not permitted:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "retest refused: %s. A retest sends live traffic, so it needs the same "
            "authorization as a scan." % why,
        )

    # Run the single template. `ka3kou3.scan` returns a RunResult whose findings we compare by
    # fingerprint -- the same identity the diff uses, so a retest and a diff can never disagree.
    try:
        templates = ka3kou3.select_templates([rec.template_id], None)
    except ka3kou3.Ka3kou3Error as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc

    try:
        result = ka3kou3.scan(rec.host or "", templates)
        still = any(
            k3e.fingerprint(f) == k3e.fingerprint(rec) for f in result.findings
        )
    except Exception as exc:  # noqa: BLE001 - an unreachable host is NOT "fixed"
        # THE MOST IMPORTANT BRANCH IN THIS FUNCTION. "We could not reach the host" is not
        # "fixed": collapsing the two would let a network blip close a real finding.
        audit(db, principal, "scan_finding.retest", "client", client.id,
              {"finding": finding_id, "verdict": "unverified", "error": str(exc)[:200]}, request)
        db.commit()
        return {
            "verdict": "unverified",
            "detail": "the target could not be reached, so this finding is neither confirmed "
                      "nor cleared",
        }

    verdict = k3e.retest_verdict(rec, rec if still else None)
    now = _dt.datetime.now(_dt.timezone.utc).isoformat()[:40]
    rec.last_retest_at = now
    rec.last_retest_verdict = verdict
    if verdict == "fixed":
        rec.status = "fixed"
    audit(db, principal, "scan_finding.retest", "client", client.id,
          {"finding": finding_id, "verdict": verdict}, request)
    db.commit()
    return {"verdict": verdict, "at": now}


# ============================================================= control mapping
@router.get("/clients/{client_id}/scan/findings/{finding_id}/controls")
def finding_controls(
    client_id: str,
    finding_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The control mappings this finding evidences, each still `suggested`.

    Deliberately read-only and deliberately labelled: a machine proposing that an exposed
    actuator evidences ISO A.8.9 is a HYPOTHESIS. It becomes fact only when a human confirms it.
    """
    from compliance_os import ka3kou3_controls

    client = get_client_or_404(db, principal, client_id)
    rec = db.get(models.ScanFinding, finding_id)
    if rec is None or rec.client_id != client.id or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    return {"mappings": ka3kou3_controls.controls_for(rec)}


class ConfirmMappingIn(BaseModel):
    framework: str
    control: str


@router.post("/clients/{client_id}/scan/findings/{finding_id}/controls/confirm")
def confirm_finding_control(
    client_id: str,
    finding_id: str,
    body: ConfirmMappingIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """A HUMAN confirms one mapping. This is the act that turns a suggestion into evidence.

    Stored as a per-finding confirmation rather than by editing the YAML: the corpus mapping is a
    product default, while a confirmation is a customer's specific assertion about their own
    implementation. Overwriting the default would silently change it for every other tenant.
    """
    client = get_client_or_404(db, principal, client_id)
    rec = db.get(models.ScanFinding, finding_id)
    if rec is None or rec.client_id != client.id or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    if not (body.framework and body.control):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "framework and control are required")

    import json as _json

    try:
        existing = _json.loads(rec.confirmed_controls or "[]")
    except Exception:  # noqa: BLE001
        existing = []
    entry = {
        "framework": body.framework,
        "control": body.control,
        "by": principal.user.email,
        "at": _dt.datetime.now(_dt.timezone.utc).isoformat()[:40],
    }
    if not any(
        e.get("framework") == entry["framework"] and e.get("control") == entry["control"]
        for e in existing
    ):
        existing.append(entry)
    rec.confirmed_controls = _json.dumps(existing)
    audit(db, principal, "scan_finding.control.confirm", "client", client.id,
          {"finding": finding_id, "framework": body.framework, "control": body.control}, request)
    db.commit()
    return {"confirmed": existing}


# ================================================================ posture
@router.get("/clients/{client_id}/posture")
def client_posture(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """GRC readiness AND pentest posture side by side.

    WHY `None` AND NOT `0`
    A workspace with no scan has UNKNOWN security-assessment posture, not a posture of zero.
    This is a display of assessment activity, not a regulated service (Law 05-20 art. 49).
    Rendering 0 makes
    a never-tested client look identical to a fully-tested clean one, and it is the same class of
    error as a missing control reading as "failed". Every figure here is either a real number or
    `null`, and the UI renders null as "Unknown".
    """
    from compliance_os import ka3kou3_engine as k3e

    client = get_client_or_404(db, principal, client_id)

    findings = db.execute(
        select(models.ScanFinding).where(
            models.ScanFinding.tenant_id == principal.tenant_id,
            models.ScanFinding.client_id == client.id)
    ).scalars().all()
    scored = k3e.scored_findings(findings)

    by_severity: Dict[str, int] = {}
    for f in scored:
        by_severity[(f.severity or "unknown").lower()] = (
            by_severity.get((f.severity or "unknown").lower(), 0) + 1
        )

    # A run is the evidence that a scan HAPPENED. With no run, posture is unknown.
    last_run = db.execute(
        select(models.ScanRun)
        .where(models.ScanRun.tenant_id == principal.tenant_id,
               models.ScanRun.client_id == client.id)
        .order_by(models.ScanRun.started_at.desc())
    ).scalars().first()

    # GRC readiness is not a count of rows carrying a legacy green state. Reuse
    # the canonical scope-aware, weighted and human-assessed score projection.
    readiness = readiness_service.build_client_readiness(db, principal, client)

    return {
        "grc": {
            "readiness_pct": readiness["overall_pct"],
            "score_available": readiness["score_available"],
            "score_basis": readiness["score_basis"],
            "score_numerator_weight": readiness["score_numerator_weight"],
            "score_denominator_weight": readiness["score_denominator_weight"],
            "controls_total": readiness["applicable_controls"],
            "scope_controls": readiness["scope_controls"],
            "controls_implemented": readiness["totals"]["implemented"],
            "controls_partial": readiness["totals"]["partial"],
            "controls_gap": readiness["totals"]["gap"],
            "controls_unassessed": readiness["totals"]["not_assessed"],
            "controls_excluded": readiness["totals"]["not_applicable"],
            "assessed": readiness["assessed"],
            "assessment_coverage_pct": readiness["assessment_coverage_pct"],
            "human_signed_off": readiness["human_signed_off"],
            "awaiting_human_review": readiness["awaiting_human_review"],
            "evidence_count": readiness["evidence_count"],
            "automated_overrides": readiness["automated_overrides"],
            "signals_available": readiness["signals_available"],
            "calculated_at": readiness["calculated_at"],
        },
        "pentest": {  # Law 05-20 art. 49: stable internal API key, not a service claim.
            # None, not 0: no run means never tested, which is not the same as clean.
            "scanned": last_run is not None,
            "last_scan_at": last_run.started_at.isoformat() if last_run and last_run.started_at else None,
            "open_findings": len(scored) if last_run else None,
            "by_severity": by_severity if last_run else None,
            "authorization_confirmed": bool(client.authorization_confirmed),
            "authorized_scope": client.authorized_scope or "",
        },
    }
