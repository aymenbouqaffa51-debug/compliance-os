"""Canonical, tenant-scoped readiness calculations shared by every API surface.

This module is intentionally the only place that turns framework controls and stored
human/automated states into compliance readiness numbers. The control register,
per-framework score endpoint, client summary and portfolio summary all consume this
projection so they cannot quietly use different denominators or partial-credit rules.
"""
from __future__ import annotations

import json
import datetime as _dt
from dataclasses import replace
from typing import Any, Dict, Iterable, List, Mapping, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from compliance_os import reconcile as reconcile_engine
from compliance_os import registry, scoring
from compliance_os.models import Assessment, Client as CoreClient, STATE_SCORE

from . import models, reconcile_service
from .deps import Principal, workspace_assignments, workspace_role

_STATE_KEYS = ("implemented", "partial", "gap", "not_assessed", "not_applicable")


def _core_client(client: models.ClientRecord) -> CoreClient:
    try:
        facts = json.loads(client.footprint or "{}")
        if not isinstance(facts, dict):
            facts = {}
    except (TypeError, ValueError):
        facts = {}
    return CoreClient.from_dict({
        **facts,
        "slug": client.slug,
        "legal_name": client.legal_name,
        "sector": client.sector,
        "headcount": client.headcount,
        "rc": client.rc,
        "ice": client.ice,
    })


def _framework_projection(
    db: Session,
    principal: Principal,
    client: models.ClientRecord,
    framework_id: str,
    control_states: Mapping[tuple[str, str], models.ControlState],
    core: CoreClient,
    assigned_controls: Optional[set[str]],
    claims_by_control: Mapping[tuple[str, str], list],
    signals_available: bool,
) -> Optional[Dict[str, Any]]:
    try:
        framework = registry.load_framework(framework_id)
    except Exception:
        return None

    if assigned_controls is not None:
        framework = replace(
            framework,
            controls=[control for control in framework.controls if control.id in assigned_controls],
        )
        if not framework.controls:
            return None

    assessment = Assessment(client_slug=client.slug, framework_id=framework_id)
    signed_off = 0
    awaiting_human_review = 0
    observed_counts = {key: 0 for key in _STATE_KEYS}
    automated_observations = 0
    automated_signal_count = 0
    human_exclusions = 0
    automated_overrides = 0
    assessment_conflicts = 0
    for control in framework.controls:
        saved = control_states.get((framework_id, control.id))
        applies, _reason = scoring.applicability(framework, control, core)
        claims = claims_by_control.get((framework_id, control.id), []) if signals_available else []
        if not applies:
            observed_state = "not_applicable"
        elif signals_available:
            observed_state = reconcile_engine.resolve_state(
                claims, "not_assessed", False
            )[0]
        else:
            observed_state = "not_assessed"
        human_state, human_assessed = reconcile_service.human_assessment_state(applies, saved)
        state = reconcile_service.scored_control_state(
            applies, saved, claims, signals_available
        )
        if human_assessed and signals_available:
            _resolved, _deciding, conflict_notes = reconcile_engine.resolve_state(
                claims, human_state, True
            )
            if conflict_notes:
                assessment_conflicts += 1
            # `automated_overrides` is the subset of conflicts where automation actually
            # changed the DERIVED score state (decisive critical/high adverse evidence
            # against a signed implemented/not-applicable). It is reported separately from
            # `assessment_conflicts`, which counts every disagreement including ones that
            # did not move the number. The human record is never rewritten by either.
            if state != human_state:
                automated_overrides += 1
        observed_counts[observed_state] += 1
        if applies and signals_available and claims:
            automated_observations += 1
            automated_signal_count += len(claims)
        if human_assessed and human_state == "not_applicable" and state == "not_applicable":
            human_exclusions += 1
        assessment.row(control.id).state = state
        if human_assessed:
            signed_off += 1
        if applies and not human_assessed:
            awaiting_human_review += 1

    result = scoring.score(framework, core, assessment)
    counts = {key: int(result.by_state.get(key, 0)) for key in _STATE_KEYS}
    assessed = max(0, result.applicable - counts["not_assessed"])

    # These weights are the exact score denominator and credit. They are returned
    # to clients so an auditor can reproduce the headline instead of trusting a
    # single percentage without its arithmetic.
    weight_by_state = {key: 0.0 for key in _STATE_KEYS}
    # Fail-closed credit. Identical to weight_by_state except where a signal-collection
    # failure would let a previously adverse control improve. See the loop below.
    weight_for_score = {key: 0.0 for key in _STATE_KEYS}
    not_applicable_by_source = {"client_facts": 0, "human_justified": 0}
    weight_excluded_by_source = {"client_facts": 0.0, "human_justified": 0.0}
    for control in framework.controls:
        applies, _reason = scoring.applicability(framework, control, core)
        saved = control_states.get((framework_id, control.id))
        control_claims = claims_by_control.get((framework_id, control.id), []) if signals_available else []
        state, human_assessed = reconcile_service.human_assessment_state(applies, saved)
        state = reconcile_service.scored_control_state(
            applies, saved, control_claims, signals_available
        )
        control_weight = float(control.weight)
        weight_by_state[state] += control_weight

        # FAIL CLOSED ON A COLLECTION OUTAGE.
        #
        # `scored_control_state` already refuses to upgrade a last-known adverse state
        # while signals are unavailable -- but it does that only for a control that has a
        # signed assessment. A control whose adverse state came from automation and has no
        # human sign-off falls back to `not_assessed` (0 credit) the moment the collector
        # fails, which is safe, or to the signed `implemented` when one exists, which is
        # not: the score would RISE because a collector broke. The evidence for that rise
        # is missing, not negative, so the score must not move.
        state_for_score = state
        if human_assessed and not signals_available:
            # On an outage `scored_control_state` returns the signed human state, which
            # for a vetoed control is an IMPROVEMENT over the gap the evidence had proven.
            # The oracle for "did this control have an adverse state before the outage"
            # is the raw reconciled column (`row.state`), which the veto path never
            # rewrites -- the human record lives in `assessment_state`. If it says the
            # control was adverse, keep the adverse state for scoring; nothing observed
            # since can justify crediting it.
            last_known = str(getattr(saved, "state", "") or "")
            if last_known in ("gap", "partial"):
                state_for_score = last_known
        weight_for_score[state_for_score] += control_weight

        if state == "not_applicable":
            exclusion_source = "client_facts" if not applies else "human_justified"
            not_applicable_by_source[exclusion_source] += 1
            weight_excluded_by_source[exclusion_source] += control_weight

    evidence_rows = db.execute(
        select(models.EvidenceRecord).where(
            models.EvidenceRecord.tenant_id == principal.tenant_id,
            models.EvidenceRecord.client_id == client.id,
            models.EvidenceRecord.framework_id == framework_id,
        )
    ).scalars().all()
    valid_control_ids = {control.id for control in framework.controls}
    evidence_by_control: Dict[str, int] = {}
    evidence_by_review_state = {"current": 0, "due_soon": 0, "overdue": 0, "expired": 0, "flagged": 0}
    evidence_with_files = 0
    for evidence in evidence_rows:
        control_key = str(evidence.control_id or "")
        if control_key not in valid_control_ids:
            continue
        evidence_by_control[control_key] = evidence_by_control.get(control_key, 0) + 1
        state_key = str(evidence.review_state or "current")
        evidence_by_review_state[state_key] = evidence_by_review_state.get(state_key, 0) + 1
        if evidence.artifact_key:
            evidence_with_files += 1
    evidence_total = sum(evidence_by_control.values())

    score_available = assessed > 0 and result.weight_applicable > 0

    coverage = round(100.0 * assessed / result.applicable, 1) if result.applicable else 0.0
    # The headline percentage is derived from `weight_for_score`, which is
    # `weight_by_state` except during a collection outage where the difference is
    # precisely the credit nobody could prove.
    score_earned = weight_for_score["implemented"] + 0.5 * weight_for_score["partial"]
    score_denominator = (
        weight_for_score["implemented"] + weight_for_score["partial"]
        + weight_for_score["gap"] + weight_for_score["not_assessed"]
    )
    pct = round(100.0 * score_earned / score_denominator, 1) if (score_available and score_denominator > 0) else None
    assessed_weight = (
        weight_for_score["implemented"] + weight_for_score["partial"] + weight_for_score["gap"]
    )
    assessment_weight_coverage = (
        round(100.0 * assessed_weight / result.weight_applicable, 1)
        if result.weight_applicable > 0 else 0.0
    )
    return {
        "framework_id": framework_id,
        "name": framework.name,
        "total": len(framework.controls),
        "applicable": int(result.applicable),
        "observed_by_state": observed_counts,
        "automated_observations": automated_observations,
        "automated_signal_count": automated_signal_count,
        "signals_available": signals_available,
        "automated_overrides": automated_overrides,
        "assessment_conflicts": assessment_conflicts,
        "human_justified_exclusions": human_exclusions,
        "score_pct": pct,
        "score_available": score_available,
        "verdict": scoring.readiness_verdict(pct) if score_available else "unassessed",
        **counts,
        "assessed": assessed,
        "assessment_coverage_pct": coverage,
        "human_assessment_coverage_pct": (round(100.0 * signed_off / result.applicable, 1) if result.applicable else 0.0),
        "human_signed_off": signed_off,
        "awaiting_human_review": awaiting_human_review,
        "weight_applicable": round(float(result.weight_applicable), 4),
        "weight_earned": round(float(result.weight_earned), 4),
        "score_numerator_weight": round(score_earned, 4),
        "score_denominator_weight": round(score_denominator, 4),
        "scope_total_weight": round(sum(weight_by_state.values()), 4),
        "score_methodology": {
            "version": "weighted_controls_v2_automated_evidence",
            "formula": "100 * sum(control.weight * state_credit) / sum(control.weight for applicable non-excluded controls)",
            "state_credit": {key: value for key, value in STATE_SCORE.items()},
            "not_applicable": "excluded_from_denominator_with_reason_and_human_signoff_actor_timestamp_or_client_fact",
            "unassessed": "included_with_zero_credit_when_no_decisive_directly_mapped_monitor_claim_or_signed_human_assessment_exists",
            "automated_evidence": "exact check mappings within declared frameworks; PASS=implemented, FAIL=gap; unknown sources do not score",
            "human_override": "signed human assessments are never overwritten by automation; conflicting automated signals remain separately visible for review",
        },
        "weight_by_state": {key: round(value, 4) for key, value in weight_by_state.items()},
        "weight_for_score": {key: round(value, 4) for key, value in weight_for_score.items()},
        "score_totals": {key: int(round(value)) for key, value in weight_for_score.items()},
        "weight_excluded": round(weight_excluded_by_source["client_facts"] + weight_excluded_by_source["human_justified"], 4),
        "weight_excluded_by_source": {key: round(value, 4) for key, value in weight_excluded_by_source.items()},
        "not_applicable_by_source": not_applicable_by_source,
        "assessed_weight": round(assessed_weight, 4),
        "assessment_weight_coverage_pct": assessment_weight_coverage,
        "evidence_count": evidence_total,
        "controls_with_evidence": len(evidence_by_control),
        "evidence_with_files": evidence_with_files,
        "evidence_by_review_state": evidence_by_review_state,
    }


def build_client_readiness(
    db: Session,
    principal: Principal,
    client: models.ClientRecord,
) -> Dict[str, Any]:
    """Return the complete canonical readiness projection for one client."""
    state_rows = db.execute(
        select(models.ControlState).where(
            models.ControlState.tenant_id == principal.tenant_id,
            models.ControlState.client_id == client.id,
        )
    ).scalars().all()
    states = {(row.framework_id, row.control_id): row for row in state_rows}
    scope = reconcile_service.resolve_framework_scope(
        client, db, {row.framework_id for row in state_rows}
    )

    role = workspace_role(db, principal, client.id)
    assigned_controls = (
        workspace_assignments(db, principal, client.id)["controls"]
        if role == "employee" else None
    )
    core = _core_client(client)

    signals_available = True
    try:
        claims_by_control = reconcile_service.gather_claims(client, db, principal.tenant_id)
    except Exception:
        # A broken collector must not be converted into a clean or empty scan.
        claims_by_control = {}
        signals_available = False

    totals = {key: 0 for key in _STATE_KEYS}
    score_totals = {key: 0 for key in _STATE_KEYS}
    frameworks: List[Dict[str, Any]] = []
    denominator = assessed = human_signed_off = awaiting_human_review = 0
    total_weight_applicable = total_weight_earned = 0.0
    assessed_weight = 0.0
    total_weight_by_state = {key: 0.0 for key in _STATE_KEYS}
    observed_totals = {key: 0 for key in _STATE_KEYS}
    automated_observations = automated_signal_count = human_justified_exclusions = 0
    automated_overrides = assessment_conflicts = 0
    evidence_count = controls_with_evidence = evidence_with_files = 0
    evidence_by_review_state = {"current": 0, "due_soon": 0, "overdue": 0, "expired": 0, "flagged": 0}

    for framework_id in scope["framework_ids"]:
        item = _framework_projection(
            db, principal, client, framework_id, states, core, assigned_controls,
            claims_by_control, signals_available,
        )
        if item is None:
            continue
        frameworks.append(item)
        denominator += item["applicable"]
        assessed += item["assessed"]
        human_signed_off += item["human_signed_off"]
        awaiting_human_review += item["awaiting_human_review"]
        automated_observations += item["automated_observations"]
        automated_signal_count += item["automated_signal_count"]
        automated_overrides += item["automated_overrides"]
        assessment_conflicts += item["assessment_conflicts"]
        human_justified_exclusions += item["human_justified_exclusions"]
        for state_key in _STATE_KEYS:
            observed_totals[state_key] += item["observed_by_state"][state_key]
        total_weight_applicable += item["weight_applicable"]
        total_weight_earned += item["weight_earned"]
        assessed_weight += (
            item["weight_by_state"]["implemented"]
            + item["weight_by_state"]["partial"]
            + item["weight_by_state"]["gap"]
        )
        for state_key in _STATE_KEYS:
            total_weight_by_state[state_key] += item["weight_by_state"][state_key]
        evidence_count += item["evidence_count"]
        controls_with_evidence += item["controls_with_evidence"]
        evidence_with_files += item["evidence_with_files"]
        for review_state, count in item["evidence_by_review_state"].items():
            evidence_by_review_state[review_state] = evidence_by_review_state.get(review_state, 0) + count
        for key in _STATE_KEYS:
            totals[key] += item[key]
            score_totals[key] += item["score_totals"][key]

    overall = (100.0 * total_weight_earned / total_weight_applicable
               if total_weight_applicable > 0 else 0.0)
    coverage = (100.0 * assessed / denominator if denominator > 0 else 0.0)
    frameworks.sort(key=lambda item: (-item["gap"], -item["partial"], (item["score_pct"] if item["score_pct"] is not None else -1.0), item["framework_id"]))
    score_available = assessed > 0 and total_weight_applicable > 0
    calculated_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
    return {
        "client_id": client.id,
        "calculated_at": calculated_at,
        "overall_pct": round(overall, 1) if score_available else None,
        "score_available": score_available,
        "verdict": scoring.readiness_verdict(overall) if score_available else "unassessed",
        "score_basis": "weighted_controls_v2_automated_evidence",
        "score_methodology": {
            "version": "weighted_controls_v2_automated_evidence",
            "formula": "100 * sum(control.weight * state_credit) / sum(control.weight for applicable non-excluded controls)",
            "state_credit": {key: value for key, value in STATE_SCORE.items()},
            "not_applicable": "excluded_from_denominator_with_reason_and_human_signoff_actor_timestamp_or_client_fact",
            "unassessed": "included_with_zero_credit_when_no_decisive_directly_mapped_monitor_claim_or_signed_human_assessment_exists",
            "automated_evidence": "exact check mappings within declared frameworks; PASS=implemented, FAIL=gap; unknown sources do not score",
            "human_override": "signed human assessments are never overwritten by automation; conflicting automated signals remain separately visible for review",
        },
        "weight_applicable": round(total_weight_applicable, 4),
        "weight_earned": round(total_weight_earned, 4),
        "score_numerator_weight": round(total_weight_earned, 4),
        "score_denominator_weight": round(total_weight_applicable, 4),
        "scope_total_weight": round(sum(total_weight_by_state.values()), 4),
        "weight_excluded": round(total_weight_by_state["not_applicable"], 4),
        "weight_excluded_by_source": {
            "client_facts": round(sum(item["weight_excluded_by_source"]["client_facts"] for item in frameworks), 4),
            "human_justified": round(sum(item["weight_excluded_by_source"]["human_justified"] for item in frameworks), 4),
        },
        "not_applicable_by_source": {
            "client_facts": sum(item["not_applicable_by_source"]["client_facts"] for item in frameworks),
            "human_justified": sum(item["not_applicable_by_source"]["human_justified"] for item in frameworks),
        },
        "weight_by_state": {key: round(value, 4) for key, value in total_weight_by_state.items()},
        "assessed_weight": round(assessed_weight, 4),
        "assessment_weight_coverage_pct": round(
            100.0 * assessed_weight / total_weight_applicable, 1
        ) if total_weight_applicable > 0 else 0.0,
        "applicable_controls": denominator,
        "scope_controls": sum(totals.values()),
        "assessment_coverage_pct": round(coverage, 1),
        "human_assessment_coverage_pct": (round(100.0 * human_signed_off / denominator, 1) if denominator else 0.0),
        "totals": totals,
        "score_totals": score_totals,
        "observed_totals": observed_totals,
        "automated_observations": automated_observations,
        "automated_signal_count": automated_signal_count,
        "signals_available": signals_available,
        "automated_overrides": automated_overrides,
        "assessment_conflicts": assessment_conflicts,
        "human_justified_exclusions": human_justified_exclusions,
        "open_gaps": totals["gap"],
        "assessed": assessed,
        "denominator": denominator,
        "human_signed_off": human_signed_off,
        "awaiting_human_review": awaiting_human_review,
        "evidence_count": evidence_count,
        "controls_with_evidence": controls_with_evidence,
        "evidence_with_files": evidence_with_files,
        "evidence_by_review_state": evidence_by_review_state,
        "scope_source": scope["source"],
        "scope_is_legacy": scope["is_legacy"],
        "catalogue_framework_count": scope["catalogue_framework_count"],
        "frameworks": frameworks,
    }


def build_control_register(
    db: Session,
    principal: Principal,
    client: models.ClientRecord,
    framework_ids: Optional[Iterable[str]] = None,
    limit: Optional[int] = None,
) -> Dict[str, Any]:
    """Return the canonical per-control projection used by the register and exports.

    This is the row-level counterpart to :func:`build_client_readiness`. It keeps
    human assessment, machine observation and effective score state separate, and
    applies tenant, client, framework and employee assignment boundaries before
    producing any rows. Exporters must use this projection instead of reading the
    legacy combined ``ControlState.state`` column directly.
    """
    from compliance_os import reconcile as reconcile_engine

    state_rows = db.execute(
        select(models.ControlState).where(
            models.ControlState.tenant_id == principal.tenant_id,
            models.ControlState.client_id == client.id,
        )
    ).scalars().all()
    states = {(row.framework_id, row.control_id): row for row in state_rows}
    scope = reconcile_service.resolve_framework_scope(
        client, db, {row.framework_id for row in state_rows}
    )
    scoped_ids = list(scope["framework_ids"])
    if framework_ids is not None:
        requested = set(str(value) for value in framework_ids)
        scoped_ids = [fid for fid in scoped_ids if fid in requested]

    role = workspace_role(db, principal, client.id)
    assigned = (
        workspace_assignments(db, principal, client.id)["controls"]
        if role == "employee" else None
    )
    core = _core_client(client)

    signals_available = True
    try:
        claims_by_control = reconcile_service.gather_claims(
            client, db, principal.tenant_id
        )
    except Exception:
        # A source read failure is represented explicitly. Never turn it into an
        # empty successful observation set or a cleaner score.
        claims_by_control = {}
        signals_available = False

    evidence_counts: Dict[tuple[str, str], int] = {}
    if scoped_ids:
        evidence_rows = db.execute(
            select(
                models.EvidenceRecord.framework_id,
                models.EvidenceRecord.control_id,
                func.count(models.EvidenceRecord.id),
            ).where(
                models.EvidenceRecord.tenant_id == principal.tenant_id,
                models.EvidenceRecord.client_id == client.id,
                models.EvidenceRecord.framework_id.in_(scoped_ids),
            ).group_by(
                models.EvidenceRecord.framework_id,
                models.EvidenceRecord.control_id,
            )
        ).all()
        evidence_counts = {
            (str(fid), str(control_id)): int(count)
            for fid, control_id, count in evidence_rows
        }

    output: List[Dict[str, Any]] = []
    for fid in scoped_ids:
        try:
            framework = registry.load_framework(fid)
        except Exception:
            continue
        for control in framework.controls:
            if assigned is not None and control.id not in assigned:
                continue
            row = states.get((fid, control.id))
            applies, reason = scoring.applicability(framework, control, core)
            control_claims = (
                claims_by_control.get((fid, control.id), [])
                if signals_available else []
            )
            if not applies:
                observed_state = "not_applicable"
            elif signals_available:
                observed_state = reconcile_engine.resolve_state(
                    control_claims, "not_assessed", False
                )[0]
            else:
                observed_state = "not_assessed"

            human_state, human_assessed = reconcile_service.human_assessment_state(
                applies, row
            )
            score_state = reconcile_service.scored_control_state(
                applies, row, control_claims, signals_available
            )
            open_claims = [claim for claim in control_claims if claim.direction == "open"]
            open_claims.sort(key=lambda claim: claim.rank, reverse=True)
            deciding = open_claims[0] if open_claims else (
                control_claims[0] if control_claims else None
            )
            output.append({
                "framework_id": fid,
                "control_id": control.id,
                "title": control.title,
                "ref": control.ref,
                "theme": control.theme,
                "objective": control.objective,
                "guidance": control.guidance,
                "evidence_expected": list(control.evidence or []),
                "maps_to": list(control.maps_to or []),
                "weight": float(control.weight),
                # `state` is the SIGNED HUMAN ASSESSMENT when one exists; `score_state`
                # is the derived state that feeds the percentage. They differ exactly
                # when decisive adverse evidence has vetoed score credit, and collapsing
                # them here made the register show the veto as if the assessor had signed
                # it -- the one thing the product promises never happens. With no human
                # sign-off there is nothing to preserve, so the derived state is used.
                "state": human_state if human_assessed else score_state,
                "state_source": ("human" if human_assessed else ("automated" if score_state not in {"not_assessed", "not_applicable"} else "unassessed")),
                "human_assessment_state": human_state,
                "observed_state": observed_state,
                "score_state": score_state,
                "human_assessed": human_assessed,
                "signals_available": signals_available,
                "notes": (
                    (getattr(row, "assessment_notes", None) or "")
                    if row and human_assessed else ""
                ),
                "reconciliation_notes": (getattr(row, "notes", None) or "") if row else "",
                "owner": row.owner if row else "",
                "due": row.due if row else "",
                "signed_off_by": (
                    row.signed_off_by if row and human_assessed else ""
                ),
                "signed_off_at": (
                    row.signed_off_at.isoformat()
                    if row and row.signed_off_at and human_assessed else None
                ),
                "updated_at": (
                    row.updated_at.isoformat()
                    if row and row.updated_at else None
                ),
                "evidence_count": evidence_counts.get((fid, control.id), 0),
                "applies": bool(applies),
                "reason": str(reason),
                "not_applicable": human_state == "not_applicable",
                "why": (
                    reconcile_engine.explain(
                        deciding, observed_state if control_claims else human_state
                    )
                    if signals_available else
                    "Technical observations are unavailable. Do not interpret missing signals as a clean scan."
                ),
                "source": (
                    (deciding.source if deciding else "manual")
                    if signals_available else "unavailable"
                ),
                "source_ref": deciding.ref if deciding else "",
                "severity": deciding.severity if deciding else "",
                "signals": [claim.to_dict() for claim in control_claims[:6]],
                "signals_count": len(control_claims),
                "signals_truncated": len(control_claims) > 6,
            })
            if limit is not None and len(output) >= limit:
                return {
                    "rows": output,
                    "signals_available": signals_available,
                    "scope": scope,
                }
    return {
        "rows": output,
        "signals_available": signals_available,
        "scope": scope,
    }
