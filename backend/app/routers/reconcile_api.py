"""Reconciliation and control-inspection API.

Two endpoints carry the whole "why is this control what it is" story:

  POST /clients/{id}/reconcile          recompute every state from all evidence
  GET  /clients/{id}/controls           per-control state + the deciding evidence
  PATCH /clients/{id}/frameworks/{f}/controls/{c}   human verdict override

The GET is what makes the dashboard honest. Returning the state alone forces
the UI to guess why; returning the deciding claim means the row can say
"gap: Active check engine reports an open high issue (CVE-2021-41773)" without any
client-side inference.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from compliance_os import reconcile as R
from compliance_os import registry, scoring
from compliance_os.models import Assessment, Client as CoreClient
from compliance_os.models import STATES, STATE_SCORE

from .. import entitlements, models, reconcile_service, readiness_service, schemas
from ..db import get_db
from ..deps import (
    Principal,
    audit,
    get_client_or_404,
    get_principal,
    require_write,
    workspace_assignments,
    workspace_role,
)

router = APIRouter(prefix="/api", tags=["reconcile"])


def _payload(result: R.ReconcileResult) -> Dict[str, Any]:
    return result.to_dict()


@router.post("/clients/{client_id}/reconcile")
def reconcile_client(
    client_id: str,
    request: Request,
    dry_run: bool = Query(default=False),
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Recompute control states from every recorded evidence source.

    This is the backfill path: a client whose scans and findings predate the
    reconciler can populate their gaps and readiness in one call. Idempotent, so
    running it repeatedly is safe.
    """
    client = get_client_or_404(db, principal, client_id)

    try:
        result = reconcile_service.sync_control_states_from_evidence(
            client.id, db, principal.tenant_id, dry_run=dry_run)
    except entitlements.EntitlementError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except entitlements.UsageCountUnavailable as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "framework usage could not be verified; retry shortly",
            headers={"Retry-After": "60"},
        ) from exc

    if not dry_run:
        audit(db, principal, "control.reconcile", "client", client.id,
              {"gaps": result.gaps, "implemented": result.implemented,
               "not_assessed": result.not_assessed}, request)
        db.commit()

    payload = _payload(result)
    payload["observation_counts"] = {
        "gap": result.gaps,
        "partial": result.partial,
        "implemented_observations": result.implemented,
        "not_assessed": result.not_assessed,
        "not_applicable": result.not_applicable,
        "conflicts": result.conflicts,
        "by_source": result.by_source,
    }
    payload["observation_frameworks"] = payload.get("frameworks", [])
    if dry_run:
        payload["readiness"] = {
            "score_available": False,
            "overall_pct": None,
            "verdict": "not_calculated",
            "reason": "dry_run_does_not_persist_observations_or_change_the_human_assessment",
            "score_basis": "weighted_controls_v1",
        }
        payload["frameworks"] = []
    else:
        payload["readiness"] = readiness_service.build_client_readiness(db, principal, client)
        payload["frameworks"] = [
            {
                "framework_id": item["framework_id"],
                "framework_name": item["name"],
                "total": item["total"],
                "applicable": item["applicable"],
                "assessed": item["assessed"],
                "score_available": item["score_available"],
                "score_pct": item["score_pct"],
                "score_basis": "weighted_controls_v1",
                "score_numerator_weight": item["score_numerator_weight"],
                "score_denominator_weight": item["score_denominator_weight"],
                "gap": item["gap"],
                "partial": item["partial"],
                "implemented": item["implemented"],
                "not_assessed": item["not_assessed"],
                "not_applicable": item["not_applicable"],
                "automated_overrides": item["automated_overrides"],
                "signals_available": item["signals_available"],
            }
            for item in payload["readiness"]["frameworks"]
        ]
    return payload


@router.get("/clients/{client_id}/controls")
def list_controls(
    client_id: str,
    framework_id: str = "",
    state: str = "",
    observed_state_filter: str = Query(default="", alias="observed_state"),
    only_problems: bool = False,
    limit: int = Query(default=2000, ge=1, le=2000),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Return the live control register for this client's declared framework scope.

    The catalogue is intentionally NOT the assessment scope. A customer pursuing
    ISO 27001 and Morocco's Law 09-08 must not see every other framework's controls
    as thousands of unassessed obligations. Scope is resolved by the same function
    used by reconciliation and readiness, so all three views agree.

    Evidence counts are aggregated from tenant- and client-scoped evidence records;
    the prior payload omitted this field even though the UI consumed it, causing
    every row to display "No evidence". Applicability is also resolved by the same
    deterministic engine used for scoring.
    """
    client = get_client_or_404(db, principal, client_id)

    if state and state not in STATES:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "state must be one of: %s" % ", ".join(STATES),
        )
    if observed_state_filter and observed_state_filter not in STATES:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "observed_state must be one of: %s" % ", ".join(STATES),
        )

    state_rows = db.execute(
        select(models.ControlState.framework_id).where(
            models.ControlState.tenant_id == principal.tenant_id,
            models.ControlState.client_id == client.id,
        ).distinct()
    ).scalars().all()
    target_frameworks = reconcile_service.resolve_target_frameworks(
        client, db, state_rows
    )
    if framework_id and framework_id not in target_frameworks:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "framework is not in this workspace's assessment scope",
        )

    projection = readiness_service.build_control_register(
        db, principal, client,
        framework_ids=[framework_id] if framework_id else target_frameworks,
        limit=limit,
    )
    out = projection["rows"]
    if state:
        out = [item for item in out if item["state"] == state]
    if observed_state_filter:
        out = [item for item in out if item["observed_state"] == observed_state_filter]
    if only_problems:
        out = [
            item for item in out
            if item["state"] in ("gap", "partial", "not_assessed")
            or item["observed_state"] in ("gap", "partial")
            or item["score_state"] in ("gap", "partial")
        ]

    # Deterministic priority ordering. Known gaps lead, critical/high source
    # observations precede lower-severity work, and untouched controls remain
    # visible without being painted as failed.
    rank = {"gap": 0, "partial": 1, "not_assessed": 2,
            "implemented": 3, "not_applicable": 4}
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}
    out.sort(key=lambda item: (
        rank.get(item["score_state"], 9),
        severity_rank.get(item.get("severity") or "", 4),
        item["framework_id"],
        item["control_id"],
    ))
    return out


@router.patch("/clients/{client_id}/frameworks/{fid}/controls/{control_id}")
def set_control_verdict(
    client_id: str,
    fid: str,
    control_id: str,
    body: schemas.ControlVerdictIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Record a human verdict on one control.

    The human decision and rationale are stored independently from reconciler
    diagnostics. Automated observations never rewrite a signed assessment.
    Conflicting technical findings remain visible as review conflicts; a human
    reviewer must explicitly reassess the control to change the signed decision.
    """
    client = get_client_or_404(db, principal, client_id)

    if body.state not in STATES:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "state must be one of: %s" % ", ".join(STATES))
    if body.state == "not_applicable" and not (body.notes or "").strip():
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "a reason is required when a control is marked not applicable",
        )

    existing_ids = db.execute(
        select(models.ControlState.framework_id).where(
            models.ControlState.tenant_id == principal.tenant_id,
            models.ControlState.client_id == client.id,
        ).distinct()
    ).scalars().all()
    target_ids = reconcile_service.resolve_target_frameworks(client, db, existing_ids)
    if fid not in target_ids:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "framework is not in this workspace's assessment scope")

    try:
        fw = registry.load_framework(fid)
    except Exception:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown framework %r" % fid)

    control = next((c for c in fw.controls if c.id == control_id), None)
    if control is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            "control %r is not part of %s" % (control_id, fid))
    from compliance_os.models import Client as CoreClient
    try:
        client_facts = json.loads(client.footprint or "{}")
        if not isinstance(client_facts, dict):
            client_facts = {}
    except (TypeError, ValueError):
        client_facts = {}
    core_client = CoreClient.from_dict({
        **client_facts, "slug": client.slug, "legal_name": client.legal_name,
        "sector": client.sector, "headcount": client.headcount,
        "rc": client.rc, "ice": client.ice,
    })
    applicable, applicability_reason = scoring.applicability(fw, control, core_client)
    if not applicable:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "control is not applicable to this client: %s" % applicability_reason,
        )

    row = db.execute(
        select(models.ControlState).where(
            models.ControlState.tenant_id == principal.tenant_id,
            models.ControlState.client_id == client.id,
            models.ControlState.framework_id == fid,
            models.ControlState.control_id == control_id,
        )
    ).scalars().first()

    if row is None:
        allowed, reason = entitlements.frameworks_gate(db, principal.tenant_id, [fid])
        if not allowed:
            raise HTTPException(status.HTTP_409_CONFLICT, reason)
        row = models.ControlState(
            tenant_id=principal.tenant_id, client_id=client.id,
            framework_id=fid, control_id=control_id, state=body.state)
        db.add(row)
    else:
        row.state = body.state

    if body.notes is not None:
        row.assessment_notes = body.notes[:2000]
        # `notes` remains the latest reconciler diagnostic; human rationale lives
        # in assessment_notes and cannot be overwritten by an automated sync.
    if body.owner is not None:
        row.owner = body.owner[:120]
    if body.due is not None:
        row.due = body.due[:40]

    if body.signed_off:
        import datetime as _dt
        row.assessment_state = body.state
        row.signed_off_by = principal.user.email
        row.signed_off_at = _dt.datetime.now(_dt.timezone.utc)
    else:
        # A draft is not an assessment. Clearing sign-off returns the control
        # to the human review queue and removes its score credit.
        row.assessment_state = None
        row.signed_off_by = ""
        row.signed_off_at = None

    audit(db, principal, "control.verdict", "client", client.id,
          {"framework": fid, "control": control_id, "state": body.state}, request)
    db.commit()

    db.refresh(row)
    try:
        from compliance_os import reconcile as reconcile_engine
        claims = reconcile_service.gather_claims(client, db, principal.tenant_id).get((fid, control_id), [])
        observed_state = reconcile_engine.resolve_state(claims, "not_assessed", False)[0]
        signals_available = True
    except Exception:
        observed_state = "not_assessed"
        signals_available = False
    human_state, human_assessed = reconcile_service.human_assessment_state(True, row)
    score_state = reconcile_service.scored_control_state(
        True, row, claims if signals_available else [], signals_available
    )
    return {
        "framework_id": fid,
        "control_id": control_id,
        "state": human_state,
        "observed_state": observed_state,
        "score_state": score_state,
        "human_assessed": human_assessed,
        "signals_available": signals_available,
        "notes": (row.assessment_notes or "") if human_assessed else "",
        "reconciliation_notes": (row.notes or ""),
        "owner": row.owner,
        "due": row.due,
        "signed_off_by": row.signed_off_by if human_assessed else "",
        "signed_off_at": row.signed_off_at.isoformat() if row.signed_off_at and human_assessed else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


@router.get("/clients/{client_id}/readiness")
def readiness(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Canonical weighted readiness with scope, coverage and reproducible weights."""
    client = get_client_or_404(db, principal, client_id)
    return readiness_service.build_client_readiness(db, principal, client)


@router.get("/clients/{client_id}/frameworks/coverage")
def framework_coverage(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Return mapped control overlap and evidence reuse for assessed frameworks."""
    client = get_client_or_404(db, principal, client_id)
    states = db.execute(
        select(models.ControlState).where(
            models.ControlState.tenant_id == principal.tenant_id,
            models.ControlState.client_id == client.id,
        )
    ).scalars().all()
    role = workspace_role(db, principal, client.id)
    assigned = workspace_assignments(db, principal, client.id)["controls"] if role == "employee" else None
    evidence = db.execute(
        select(models.EvidenceRecord).where(
            models.EvidenceRecord.tenant_id == principal.tenant_id,
            models.EvidenceRecord.client_id == client.id,
        )
    ).scalars().all()

    if assigned is not None:
        states = [row for row in states if row.control_id in assigned]
        evidence = [row for row in evidence if row.control_id in assigned]
    states_by_key = {(row.framework_id, row.control_id): row for row in states}
    evidence_by_key: Dict[tuple[str, str], list[models.EvidenceRecord]] = {}
    for item in evidence:
        evidence_by_key.setdefault((item.framework_id, item.control_id), []).append(item)

    active_ids = sorted({row.framework_id for row in states} | {row.framework_id for row in evidence})
    active = {}
    mapped = {}
    for fid in active_ids:
        try:
            fw = registry.load_framework(fid)
        except Exception:
            continue
        if not fw.controls:
            continue
        controls = []
        for control in fw.controls:
            state_row = states_by_key.get((fid, control.id))
            control_evidence = evidence_by_key.get((fid, control.id), [])
            controls.append({
                "framework_id": fid,
                "control_id": control.id,
                "title": control.title,
                "ref": control.ref,
                "state": state_row.state if state_row else "not_assessed",
                "evidence_count": len(control_evidence),
                "maps_to": list(control.maps_to),
            })
            for target in control.maps_to:
                token = " ".join(str(target).strip().upper().split())
                if token:
                    mapped.setdefault(token, []).append(controls[-1])
        active[fid] = {
            "name": fw.name,
            "control_count": len(fw.controls),
            "assessed": sum(1 for control in controls if control["state"] != "not_assessed"),
            "implemented": sum(1 for control in controls if control["state"] == "implemented"),
            "partial": sum(1 for control in controls if control["state"] == "partial"),
            "gaps": sum(1 for control in controls if control["state"] == "gap"),
            "not_assessed": sum(1 for control in controls if control["state"] == "not_assessed"),
        }

    groups = []
    pair_counts: Dict[tuple[str, str], Dict[str, int]] = {}
    for token, entries in sorted(mapped.items()):
        framework_ids = sorted({entry["framework_id"] for entry in entries})
        if len(framework_ids) < 2:
            continue
        members = []
        hashes_by_framework: Dict[str, set[str]] = {}
        for entry in entries:
            if entry["framework_id"] not in active:
                continue
            key = (entry["framework_id"], entry["control_id"])
            hashes = {
                item.sha256.lower()
                for item in evidence_by_key.get(key, [])
                if item.sha256 and len(item.sha256) == 64
            }
            hashes_by_framework.setdefault(entry["framework_id"], set()).update(hashes)
            members.append({
                "framework_id": entry["framework_id"],
                "framework_name": active[entry["framework_id"]]["name"],
                "control_id": entry["control_id"],
                "title": entry["title"],
                "ref": entry["ref"],
                "state": entry["state"],
                "evidence_count": entry["evidence_count"],
            })
        member_frameworks = sorted({item["framework_id"] for item in members})
        if len(member_frameworks) < 2:
            continue
        shared_hashes = set.intersection(*(hashes_by_framework.get(fid, set()) for fid in member_frameworks)) if member_frameworks else set()
        for index, left in enumerate(member_frameworks):
            for right in member_frameworks[index + 1:]:
                pair = tuple(sorted((left, right)))
                aggregate = pair_counts.setdefault(pair, {"shared_controls": 0, "shared_evidence": 0})
                aggregate["shared_controls"] += 1
                aggregate["shared_evidence"] += len(shared_hashes)
        groups.append({
            "mapping_reference": token,
            "framework_count": len(member_frameworks),
            "framework_ids": member_frameworks,
            "members": members,
            "shared_evidence_hashes": len(shared_hashes),
        })

    gaps = []
    for fid in active:
        try:
            fw = registry.load_framework(fid)
        except Exception:
            continue
        for control in fw.controls:
            row = states_by_key.get((fid, control.id))
            state_value = row.state if row else "not_assessed"
            if state_value in {"gap", "partial", "not_assessed"}:
                gaps.append({
                    "framework_id": fid,
                    "framework_name": active[fid]["name"],
                    "control_id": control.id,
                    "title": control.title,
                    "state": state_value,
                })
    gaps.sort(key=lambda item: ({"gap": 0, "partial": 1, "not_assessed": 2}[item["state"]], item["framework_id"], item["control_id"]))

    matrix = [
        {
            "source_framework_id": left,
            "target_framework_id": right,
            **counts,
        }
        for (left, right), counts in sorted(pair_counts.items())
    ]
    return {
        "client_id": client.id,
        "frameworks": [
            {"framework_id": fid, **active[fid]}
            for fid in sorted(active)
        ],
        "matrix": matrix,
        "shared_control_groups": groups,
        "summary": {
            "active_frameworks": len(active),
            "shared_mapping_groups": len(groups),
            "mapped_control_members": sum(len(group["members"]) for group in groups),
            "remaining_gaps": sum(1 for gap in gaps if gap["state"] == "gap"),
            "partial_controls": sum(1 for gap in gaps if gap["state"] == "partial"),
            "unassessed_controls": sum(1 for gap in gaps if gap["state"] == "not_assessed"),
            "evidence_reuse_groups": sum(1 for group in groups if group["shared_evidence_hashes"]),
        },
        "remaining_gaps": gaps[:500],
        "mapping_method": "Shared published control references from the shipped framework crosswalks; reference-only catalogue entries are excluded.",
    }


@router.get("/readiness")
def workspace_readiness(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Tenant portfolio readiness, aggregated from the same per-client scorer.

    A pooled weighted score is reported with its denominator and coverage. Active
    workspace membership is enforced before any client data is loaded, so a member
    assigned to one workspace cannot infer another workspace's posture.
    """
    statement = select(models.ClientRecord).where(
        models.ClientRecord.tenant_id == principal.tenant_id
    )
    memberships_exist = db.execute(
        select(models.WorkspaceMembership.id).where(
            models.WorkspaceMembership.tenant_id == principal.tenant_id
        ).limit(1)
    ).scalar_one_or_none() is not None
    if memberships_exist:
        visible_ids = db.execute(
            select(models.WorkspaceMembership.client_id).where(
                models.WorkspaceMembership.tenant_id == principal.tenant_id,
                models.WorkspaceMembership.user_id == principal.user.id,
                models.WorkspaceMembership.is_active.is_(True),
            )
        ).scalars().all()
        if not visible_ids:
            clients = []
        else:
            clients = db.execute(
                statement.where(models.ClientRecord.id.in_(visible_ids))
                .order_by(models.ClientRecord.legal_name)
            ).scalars().all()
    else:
        clients = db.execute(
            statement.order_by(models.ClientRecord.legal_name)
        ).scalars().all()

    totals = {key: 0 for key in ("gap", "partial", "implemented", "not_assessed", "not_applicable")}
    per_client: List[Dict[str, Any]] = []
    framework_ids = set()
    denominator = assessed = assessed_clients = 0
    weight_applicable = weight_earned = assessed_weight = 0.0
    weight_by_state = {key: 0.0 for key in totals}
    weight_excluded_by_source = {"client_facts": 0.0, "human_justified": 0.0}
    not_applicable_by_source = {"client_facts": 0, "human_justified": 0}
    evidence_count = controls_with_evidence = 0

    for client in clients:
        projection = readiness_service.build_client_readiness(db, principal, client)
        for key in totals:
            totals[key] += int(projection["totals"].get(key, 0))
        denominator += int(projection["denominator"])
        assessed += int(projection["assessed"])
        if projection["assessed"] > 0:
            assessed_clients += 1
        weight_applicable += float(projection["weight_applicable"])
        weight_earned += float(projection["weight_earned"])
        assessed_weight += float(projection["assessed_weight"])
        for state_key in weight_by_state:
            weight_by_state[state_key] += float(projection["weight_by_state"].get(state_key, 0.0))
        for source_key in weight_excluded_by_source:
            weight_excluded_by_source[source_key] += float(projection["weight_excluded_by_source"].get(source_key, 0.0))
            not_applicable_by_source[source_key] += int(projection["not_applicable_by_source"].get(source_key, 0))
        evidence_count += int(projection["evidence_count"])
        controls_with_evidence += int(projection["controls_with_evidence"])
        framework_ids.update(item["framework_id"] for item in projection["frameworks"])
        per_client.append({
            "client_id": client.id,
            "legal_name": client.legal_name,
            "slug": client.slug,
            "sector": client.sector,
            "overall_pct": projection["overall_pct"] if projection["score_available"] else None,
            "score_available": projection["score_available"],
            "verdict": projection["verdict"],
            "assessment_coverage_pct": projection["assessment_coverage_pct"],
            "open_gaps": projection["open_gaps"],
            "implemented": projection["totals"]["implemented"],
            "partial": projection["totals"]["partial"],
            "not_assessed": projection["totals"]["not_assessed"],
            "denominator": projection["denominator"],
            "applicable_controls": projection["applicable_controls"],
            "scope_controls": projection["scope_controls"],
            "weight_applicable": projection["weight_applicable"],
            "weight_earned": projection["weight_earned"],
            "score_numerator_weight": projection["score_numerator_weight"],
            "score_denominator_weight": projection["score_denominator_weight"],
            "scope_total_weight": projection["scope_total_weight"],
            "weight_by_state": projection["weight_by_state"],
            "weight_excluded": projection["weight_excluded"],
            "weight_excluded_by_source": projection["weight_excluded_by_source"],
            "not_applicable_by_source": projection["not_applicable_by_source"],
            "score_methodology": projection["score_methodology"],
            "assessed_weight": projection["assessed_weight"],
            "assessment_weight_coverage_pct": projection["assessment_weight_coverage_pct"],
            "assessment_coverage_pct": projection["assessment_coverage_pct"],
            "evidence_count": projection["evidence_count"],
            "controls_with_evidence": projection["controls_with_evidence"],
            "frameworks_in_scope": len(projection["frameworks"]),
            "scope_source": projection["scope_source"],
        })

    overall = 100.0 * weight_earned / weight_applicable if weight_applicable > 0 else 0.0
    coverage = 100.0 * assessed / denominator if denominator > 0 else 0.0
    per_client.sort(key=lambda row: (row["overall_pct"] is None, row["overall_pct"] if row["overall_pct"] is not None else -1.0, -row["open_gaps"], row["legal_name"].lower()))
    return {
        "overall_pct": round(overall, 1) if assessed > 0 and weight_applicable > 0 else None,
        # A scope with applicable controls is not yet a measured score. Keep the
        # scope denominator visible, but do not publish a readiness verdict until
        # at least one applicable control has a human or automated assessment.
        "score_available": assessed > 0 and weight_applicable > 0,
        "verdict": scoring.readiness_verdict(overall) if assessed > 0 and weight_applicable > 0 else "unassessed",
        "score_basis": "weighted_controls_v1",
        "weight_applicable": round(weight_applicable, 4),
        "weight_earned": round(weight_earned, 4),
        "score_numerator_weight": round(weight_earned, 4),
        "score_denominator_weight": round(weight_applicable, 4),
        "scope_total_weight": round(sum(weight_by_state.values()), 4),
        "weight_by_state": {key: round(value, 4) for key, value in weight_by_state.items()},
        "weight_excluded": round(weight_excluded_by_source["client_facts"] + weight_excluded_by_source["human_justified"], 4),
        "weight_excluded_by_source": {key: round(value, 4) for key, value in weight_excluded_by_source.items()},
        "not_applicable_by_source": not_applicable_by_source,
        "score_methodology": {
            "version": "weighted_controls_v1",
            "formula": "100 * sum(control.weight * state_credit) / sum(control.weight for applicable non-excluded controls)",
            "state_credit": {key: value for key, value in STATE_SCORE.items()},
            "not_applicable": "excluded_from_denominator_with_reason_and_human_signoff_or_client_fact",
            "unassessed": "included_in_denominator_with_zero_credit",
        },
        "assessed_weight": round(assessed_weight, 4),
        "assessment_weight_coverage_pct": round(
            100.0 * assessed_weight / weight_applicable, 1
        ) if weight_applicable > 0 else 0.0,
        "applicable_controls": denominator,
        "scope_controls": sum(totals.values()),
        "assessment_coverage_pct": round(coverage, 1),
        "totals": totals,
        "open_gaps": totals["gap"],
        "assessed": assessed,
        "denominator": denominator,
        "evidence_count": evidence_count,
        "controls_with_evidence": controls_with_evidence,
        "clients": len(clients),
        "assessed_clients": assessed_clients,
        "frameworks": len(framework_ids),
        "framework_ids": sorted(framework_ids),
        "per_client": per_client,
    }

