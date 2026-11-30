"""Database-side control reconciliation.

This is the bridge between evidence tables and `control_states`. Every write
path that produces evidence calls `sync_control_states_from_evidence` so the
dashboards cannot drift from reality.

The pure decision logic lives in `compliance_os.reconcile`; this module only
reads rows, builds claims, and writes states. Keeping them separate is why the
resolver has 7 unit tests that need no database at all.
"""

from __future__ import annotations

import json
import time
import hashlib
import datetime as _dt
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import reconcile as R
from compliance_os import checks as check_engine, crossmap, ka3kou3_controls, registry, scoring
from compliance_os.models import STATE_NOT_ASSESSED

from . import entitlements, models, models_product, models_surfaces

# Generic vulnerability/scanner signals have no defensible framework graph.
# Keep them on exact ISO control references only; never traverse `maps_to`.
_PRIMARY_FRAMEWORKS = ("iso-27001-2022",)


def _extract_ids(blob: str) -> List[str]:
    try:
        v = json.loads(blob or "[]")
        return [str(x) for x in v] if isinstance(v, list) else []
    except Exception:
        return []


def _exact_targets(
    refs: Set[str] | List[str],
    framework_ids: Optional[List[str] | Tuple[str, ...]] = None,
) -> Set[Tuple[str, str]]:
    """Resolve identifiers only by exact id/ref inside an explicit scope.

    This deliberately does NOT inspect `control.maps_to`. Cross-framework mapping
    is useful for human navigation, but it is not proof that a technical check
    exercises every related control. Automated claims must be direct and auditable.
    """
    candidates = {str(value).strip() for value in refs or set() if str(value).strip()}
    if not candidates:
        return set()
    scope = list(framework_ids or _PRIMARY_FRAMEWORKS)
    targets: Set[Tuple[str, str]] = set()
    for fid in scope:
        try:
            framework = registry.load_framework(fid)
        except Exception:
            continue
        for control in framework.controls:
            if control.id in candidates or control.ref in candidates:
                targets.add((fid, control.id))
    return targets


def _check_frameworks(check_id: str) -> List[str]:
    """Fallback for monitor runs written before frameworks were persisted."""
    for check in check_engine.load_checks():
        if check.id == check_id:
            return list(check.frameworks or [])
    return []


def _targets_for_monitor_result(
    result: Dict[str, Any],
    scope: Optional[List[str]] = None,
) -> Set[Tuple[str, str]]:
    """Resolve a check result to (framework, control) targets.

    `scope` narrows to the workspace's active frameworks when supplied; without it the
    check's own declared frameworks are used, which is what the integrity test asserts.
    Intersecting the two is deliberate: a check may declare a framework the workspace has
    not selected, and scoring that control would inflate a denominator nobody asked for.
    """
    check_id = str(result.get("check_id") or "")
    declared = [str(fid) for fid in (result.get("frameworks") or _check_frameworks(check_id))]
    if scope:
        allowed = [fid for fid in declared if fid in set(scope)]
        # Fall back to the declared set when the two do not intersect at all, so a
        # workspace whose scope predates a check never loses evidence silently.
        declared = allowed or declared
    refs = set(result.get("controls") or []) | set(result.get("maps_to") or [])
    return _exact_targets(refs, declared)


def create_monitor_evidence(
    db: Session, client, tenant_id: str, run_record,
) -> Dict[str, Any]:
    """Persist per-control, redacted monitor snapshots and return an audit manifest.

    Only decisive PASS/FAIL outcomes and collector ERRORs are recorded. A missing
    source/field (NOT_APPLICABLE) is not evidence that a control passed or failed.
    Each snapshot is SHA-256'd after deterministic redaction and the generated
    manifest is subsequently committed to the append-only audit hash chain by the
    calling route. Repeating a run record is idempotent.
    """
    from compliance_os.redaction import redact

    try:
        results = json.loads(run_record.results or "[]")
    except Exception:
        results = []
    created: List[Dict[str, str]] = []
    now = _dt.datetime.now(_dt.timezone.utc)

    for result in results:
        outcome = str(result.get("outcome") or "").upper()
        if outcome not in {"PASS", "FAIL", "ERROR"}:
            continue
        targets = _targets_for_monitor_result(result)
        if not targets:
            continue

        snapshot = {
            "schema": "kratossec.monitor-evidence.v1",
            "tenant_id": tenant_id,
            "client_id": client.id,
            "run_fingerprint": run_record.fingerprint,
            "check_id": str(result.get("check_id") or ""),
            "source": str(result.get("source") or ""),
            "title": str(result.get("title") or "")[:240],
            "outcome": outcome,
            "severity": str(result.get("severity") or "unknown").lower(),
            "observed": result.get("observed"),
            "expected": result.get("expected"),
            "operator": str(result.get("operator") or ""),
            "message": str(result.get("message") or "")[:1000],
            "collected_at": str(result.get("collected_at") or now.isoformat()),
            "drift": str(result.get("drift") or ""),
            "remediation": str(result.get("remediation") or "")[:1000],
        }
        raw = json.dumps(snapshot, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
        redacted = redact(raw, redact_ips=False)
        safe_snapshot = json.loads(redacted.text)
        canonical = json.dumps(safe_snapshot, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        check_id = snapshot["check_id"]
        source = snapshot["source"] or "unknown"

        for framework_id, control_id in sorted(targets):
            exists = db.execute(
                select(models.EvidenceRecord.id).where(
                    models.EvidenceRecord.tenant_id == tenant_id,
                    models.EvidenceRecord.client_id == client.id,
                    models.EvidenceRecord.framework_id == framework_id,
                    models.EvidenceRecord.control_id == control_id,
                    models.EvidenceRecord.sha256 == digest,
                    models.EvidenceRecord.collector == source,
                ).limit(1)
            ).scalar_one_or_none()
            if exists:
                continue
            db.add(models.EvidenceRecord(
                tenant_id=tenant_id,
                client_id=client.id,
                framework_id=framework_id,
                control_id=control_id,
                kind="report",
                summary=("Automated %s: %s" % (outcome, snapshot["title"]))[:500],
                source="monitor:%s" % source,
                sha256=digest,
                collector=source,
                collected_at=now,
                meta=json.dumps({
                    "schema": "kratossec.monitor-evidence.v1",
                    "run_fingerprint": run_record.fingerprint,
                    "check_id": check_id,
                    "outcome": outcome,
                    "snapshot_sha256": digest,
                    "snapshot": safe_snapshot,
                    "redaction": redacted.to_dict(),
                }, sort_keys=True, ensure_ascii=False, default=str),
                review_cadence_days=30,
                next_review_at=now + _dt.timedelta(days=30),
                review_state="flagged" if outcome == "ERROR" else "current",
            ))
            created.append({
                "framework_id": framework_id,
                "control_id": control_id,
                "check_id": check_id,
                "sha256": digest,
            })

    db.flush()
    manifest_payload = json.dumps(created, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return {
        "created": len(created),
        "manifest_sha256": hashlib.sha256(manifest_payload.encode("utf-8")).hexdigest(),
        "items": created,
    }


def _active_scope(db: Session, client) -> List[str]:
    """The workspace's active framework ids, for every claim builder.

    Resolved through the ONE documented precedence rule in `resolve_framework_scope`
    (workspace selection -> tenant onboarding -> assessment history -> ISO baseline), so a
    claim can never be evaluated against a different scope than the score it feeds.
    """
    try:
        existing = [
            row for row in db.execute(
                select(models.ControlState.framework_id).where(
                    models.ControlState.tenant_id == getattr(client, "tenant_id", ""),
                    models.ControlState.client_id == client.id,
                ).distinct()
            ).scalars().all()
            if row
        ]
    except Exception:  # noqa: BLE001 - a scope lookup must never break reconciliation
        existing = []
    try:
        scope = resolve_target_frameworks(client, db, existing)
    except Exception:  # noqa: BLE001
        scope = []
    return list(scope) or list(_PRIMARY_FRAMEWORKS)


def _stale_downgrade(direction: str, collected_at: str, cadence_days: int) -> str:
    """Downgrade a clear claim to `unknown` when its evidence is older than its cadence.

    A PASS collected 40 days ago against a 30-day cadence proves nothing today. Calling it
    "clear" is how a stale dashboard reads as continuous compliance; "unknown" is the honest
    answer and the UI already renders that state distinctly.
    """
    if direction != "clear":
        return direction
    try:
        state, _age = crossmap.freshness_state(collected_at, cadence_days)
    except Exception:  # noqa: BLE001
        # No usable freshness verdict means no verdict: never leave it "clear".
        return "unknown"
    # `freshness_state` answers in three states. Only `fresh` may keep a clear claim:
    # `stale` is old evidence and `unknown` is evidence we cannot date at all. Treating
    # `unknown` as clear is how a missing timestamp reads as continuous compliance.
    return direction if state == "fresh" else "unknown"


def _claims_from_monitor(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:
    """Use only the newest full cycle; stale PASS claims must not survive disconnects."""
    scope = _active_scope(db, client)
    run = db.execute(
        select(models.MonitorRunRecord)
        .where(
            models.MonitorRunRecord.tenant_id == tenant_id,
            models.MonitorRunRecord.client_id == client.id,
        )
        .order_by(models.MonitorRunRecord.started_at.desc())
        .limit(1)
    ).scalars().first()
    if run is None:
        return []
    try:
        results = json.loads(run.results or "[]")
    except Exception:
        return []

    claims: List[R.EvidenceClaim] = []
    for result in results:
        outcome = str(result.get("outcome") or "").upper()
        if outcome not in ("PASS", "FAIL", "ERROR"):
            continue
        check_id = str(result.get("check_id") or "")
        severity = str(result.get("severity") or "medium").lower()
        direction = ("clear" if outcome == "PASS" else "open" if outcome == "FAIL" else "unknown")
        # A PASS older than the control's cadence is unknown, not clear.
        collected_at = str(result.get("collected_at") or result.get("observed_at")
                           or getattr(run, "started_at", "") or "")
        cadence = int(result.get("cadence_days") or crossmap.DEFAULT_CADENCE_DAYS)
        direction = _stale_downgrade(direction, str(collected_at), cadence)
        for framework_id, control_id in _targets_for_monitor_result(result, scope):
            claims.append(R.EvidenceClaim(
                framework_id=framework_id,
                control_id=control_id,
                source="monitor",
                direction=direction,
                severity=severity,
                # FAIL is a gap regardless of check severity. ERROR is unavailable
                # telemetry, never a pass or a fabricated gap.
                state=("implemented" if outcome == "PASS" else "gap" if outcome == "FAIL" else "not_assessed"),
                detail=(result.get("title") or "")[:200],
                ref=check_id,
            ))
    return claims

def _claims_from_active_checks(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:
    scope = _active_scope(db, client)
    rows = db.execute(
        select(models.ScanFinding).where(
            models.ScanFinding.tenant_id == tenant_id,
            models.ScanFinding.client_id == client.id,
            models.ScanFinding.status.in_(["open", "triaged"]),
        )
    ).scalars().all()

    claims: List[R.EvidenceClaim] = []
    for f in rows:
        sev = (f.severity or "unknown").lower()
        if sev not in ("critical", "high", "medium"):
            continue

        # CURATED KA3KOU3 MAPPINGS, COUNTED WHEN CONFIRMED.
        #
        # `ka3kou3_controls` is the reviewed table saying "this detection evidences this
        # control". `controls_for()` always stamps the result `suggested` -- by design, so a
        # machine never claims a human confirmed anything. A suggested mapping is therefore a
        # PROPOSAL for the Control Drawer and must not move `score_state`; only a mapping a
        # reviewer promoted to `confirmed` produces an automated claim here.
        curated_claims = 0
        try:
            curated = ka3kou3_controls.controls_for(f)
        except Exception:  # noqa: BLE001 - a bad mapping file must not break reconciliation
            curated = []
        for entry in curated:
            if str(entry.get("status") or "").lower() != "confirmed":
                continue
            cfw = str(entry.get("framework") or "")
            cctl = str(entry.get("control") or "")
            if not cfw or not cctl or cfw not in scope:
                continue
            claims.append(R.EvidenceClaim(
                framework_id=cfw, control_id=cctl, source="active_check",
                direction="open", severity=sev,
                state="gap" if sev in ("critical", "high") else "partial",
                detail=(f.name or "")[:200], ref=f.template_id or f.id,
            ))
            curated_claims += 1

        mapped = R.controls_for_cwe(_extract_ids(f.cwe_ids)) | R.controls_for_tags(_extract_ids(f.tags))
        if not mapped:
            # A CVE id alone still implies vulnerability management.
            if _extract_ids(f.cve_ids):
                mapped = {"A.8.8"}
            elif curated_claims:
                # The curated table already produced this finding's claims.
                continue
            else:
                continue
        for fid, control_id in _exact_targets(mapped, scope):
            claims.append(R.EvidenceClaim(
                framework_id=fid, control_id=control_id, source="active_check",
                direction="open", severity=sev,
                state="gap" if sev in ("critical", "high") else "partial",
                detail=(f.name or "")[:200], ref=f.template_id or f.id,
            ))
    return claims


def _claims_from_cve(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:
    scope = _active_scope(db, client)
    rows = db.execute(
        select(models.CveExposureRecord).where(
            models.CveExposureRecord.tenant_id == tenant_id,
            models.CveExposureRecord.client_id == client.id,
            models.CveExposureRecord.resolved == False,  # noqa: E712
        )
    ).scalars().all()

    claims: List[R.EvidenceClaim] = []
    for e in rows:
        sev = (e.severity or "unknown").lower()
        if sev not in ("critical", "high", "medium"):
            continue
        # Every matched CVE is a vulnerability-management failure at minimum.
        mapped = {"A.8.8"}
        if e.kev:
            # An actively exploited CVE also bears on threat intelligence;
            # keep the mapping defensible rather than sprawling.
            mapped = {"A.8.8", "A.8.16"}
        for fid, control_id in _exact_targets(mapped, scope):
            claims.append(R.EvidenceClaim(
                framework_id=fid, control_id=control_id, source="cve",
                direction="open", severity=sev,
                state="gap" if (e.kev or sev in ("critical", "high")) else "partial",
                detail="%s%s on %s" % (e.cve_id, " (CISA KEV)" if e.kev else "", e.asset or ""),
                ref=e.cve_id,
            ))
    return claims


def _claims_from_offensive(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:
    scope = _active_scope(db, client)
    rows = db.execute(
        select(models.OffensiveFindingRecord).where(
            models.OffensiveFindingRecord.tenant_id == tenant_id,
            models.OffensiveFindingRecord.client_id == client.id,
        )
    ).scalars().all()

    _open = {"open", "triaged", "in_progress"}
    _clear = {"fixed", "verified_fixed"}

    claims: List[R.EvidenceClaim] = []
    for f in rows:
        sev = (f.severity or "medium").lower()
        explicit = [str(c) for c in _extract_ids(f.controls)]
        mapped = set(explicit) | R.controls_for_cwe(_extract_ids(f.cwe_ids))
        if not mapped:
            continue

        status = (f.status or "open").lower()
        if status in _open:
            direction, state = "open", ("gap" if sev in ("critical", "high") else "partial")
        elif status in _clear:
            direction, state = "clear", "implemented"
        else:
            continue

        for fid, control_id in _exact_targets(mapped, scope):
            claims.append(R.EvidenceClaim(
                framework_id=fid, control_id=control_id, source="offensive",
                direction=direction, severity=sev, state=state,
                detail=(f.title or "")[:200], ref=f.id,
            ))
    return claims


def _claims_from_policies(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:
    """An acknowledged policy satisfies the controls it declares.

    Acknowledgment matters: an unread policy proves only that the company wrote
the words. A signed acknowledgment is evidence a human accepted the obligation.
    """
    scope = _active_scope(db, client)
    acked = db.execute(
        select(models.PolicyAcknowledgement).where(
            models.PolicyAcknowledgement.tenant_id == tenant_id,
            models.PolicyAcknowledgement.client_id == client.id,
        )
    ).scalars().all()
    if not acked:
        return []

    doc_ids = {a.policy_document_id for a in acked}
    docs = db.execute(
        select(models.PolicyDocument).where(
            models.PolicyDocument.id.in_(list(doc_ids)),
            models.PolicyDocument.client_id == client.id,
            models.PolicyDocument.tenant_id == tenant_id,
        )
    ).scalars().all()

    claims: List[R.EvidenceClaim] = []
    for d in docs:
        satisfied = _extract_ids(d.controls)
        for fid, control_id in _exact_targets(set(satisfied), scope):
            claims.append(R.EvidenceClaim(
                framework_id=fid, control_id=control_id, source="policy",
                direction="clear", severity="low", state="implemented",
                detail=(d.title or "")[:200], ref=d.id,
            ))
    return claims


# ===================================================================== GRC surfaces
#
# Claims built from the records the customer already keeps: policies, people, vendors,
# risks and AI systems. Each builder states ONE auditable rule, and each emits BOTH
# directions -- a satisfied record is `clear`, an incomplete one is `open` -- so a
# register that is merely present cannot read as compliant.

#: Workforce controls that personnel hygiene evidences.
_PEOPLE_CONTROLS = ("A.5.17", "A.6.3", "MA05-20-11", "CC1.4", "CC6.1")
#: Supplier/supply-chain controls that vendor due diligence evidences.
_VENDOR_CONTROLS = ("A.5.19", "A.5.20", "MA09-08-06", "CC9.2")
#: Risk-management controls that a reviewed register evidences.
_RISK_CONTROLS = ("A.5.7", "MA05-20-02", "ISO23894-6.5", "CC3.2")
#: AI governance controls that oversight of high-risk systems evidences.
_AI_CONTROLS = ("ISO23894-6.5", "ISO42001-8.8", "ISO42001-8.8")

_TRAINING_MAX_DAYS = 365
_ACCESS_REVIEW_MAX_DAYS = 90
_RISK_REVIEW_MAX_DAYS = 365


def _days_since(when) -> Optional[float]:
    """Age in days of a date/datetime, or None when absent. Never returns 0 for a gap."""
    if when is None:
        return None
    now = _dt.datetime.now(_dt.timezone.utc)
    if isinstance(when, _dt.datetime):
        ts = when if when.tzinfo else when.replace(tzinfo=_dt.timezone.utc)
    elif isinstance(when, _dt.date):
        ts = _dt.datetime(when.year, when.month, when.day, tzinfo=_dt.timezone.utc)
    else:
        return None
    return (now - ts).total_seconds() / 86400.0


def _emit(claims, controls, direction, severity, state, detail, ref, scope) -> int:
    """Append one claim per in-scope control that the id actually resolves to."""
    added = 0
    for fid, control_id in _exact_targets(set(controls), scope):
        claims.append(R.EvidenceClaim(
            framework_id=fid, control_id=control_id, source=ref.split(":", 1)[0],
            direction=direction, severity=severity, state=state,
            detail=detail[:200], ref=ref,
        ))
        added += 1
    return added


def _claims_from_personnel(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:
    """Active workforce: MFA coverage, training recency and access reviews.

    `clear` only when EVERY active person meets all three. One privileged person without
    MFA is a real gap nobody should have to notice by hand, so the open claim names the
    count rather than saying "some issues".
    """
    scope = _active_scope(db, client)
    people = db.execute(
        select(models_product.Personnel).where(
            models_product.Personnel.tenant_id == tenant_id,
            models_product.Personnel.status == "active",
        )
    ).scalars().all()
    if not people:
        return []

    claims: List[R.EvidenceClaim] = []
    no_mfa = [p for p in people if not p.mfa_enabled]
    stale_training = [p for p in people
                      if (_days_since(p.security_training_at) is None
                          or _days_since(p.security_training_at) > _TRAINING_MAX_DAYS)]
    stale_review = [p for p in people if p.privileged and
                    (_days_since(p.access_review_at) is None
                     or _days_since(p.access_review_at) > _ACCESS_REVIEW_MAX_DAYS)]

    total = len(people)
    if not no_mfa and not stale_training and not stale_review:
        _emit(claims, _PEOPLE_CONTROLS, "clear", "low", "implemented",
              "%d active personnel: all MFA-enrolled, trained within 12 months, "
              "privileged access reviewed within 90 days" % total,
              "personnel:workforce", scope)
        return claims

    if no_mfa:
        _emit(claims, _PEOPLE_CONTROLS, "open", "high", "gap",
              "%d of %d active personnel have no MFA enrolled" % (len(no_mfa), total),
              "personnel:mfa", scope)
    if stale_training:
        _emit(claims, _PEOPLE_CONTROLS, "open", "medium", "partial",
              "%d of %d active personnel have no security training in the last 12 months"
              % (len(stale_training), total),
              "personnel:training", scope)
    if stale_review:
        _emit(claims, _PEOPLE_CONTROLS, "open", "high", "gap",
              "%d privileged accounts have no access review in the last 90 days"
              % len(stale_review),
              "personnel:access-review", scope)
    return claims


def _claims_from_vendors(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:
    """Supplier due diligence: a signed DPA and a review that is not overdue.

    Only vendors that actually touch data create the obligation; a vendor with
    `data_access == "none"` has nothing to process and is not a supplier-risk gap.
    """
    scope = _active_scope(db, client)
    vendors = db.execute(
        select(models_product.Vendor).where(
            models_product.Vendor.tenant_id == tenant_id,
            models_product.Vendor.status == "active",
        )
    ).scalars().all()
    touching = [v for v in vendors
                if str(v.data_access or "none").lower() not in ("", "none")]
    if not touching:
        return []

    claims: List[R.EvidenceClaim] = []
    no_dpa = [v for v in touching if not v.dpa_signed]
    overdue = [v for v in touching if v.review_due is not None
               and (_days_since(v.review_due) or 0) < 0]

    if not no_dpa and not overdue:
        _emit(claims, _VENDOR_CONTROLS, "clear", "low", "implemented",
              "%d data-touching suppliers: DPA signed and review current" % len(touching),
              "vendor:supplier", scope)
        return claims
    if no_dpa:
        _emit(claims, _VENDOR_CONTROLS, "open", "high", "gap",
              "%d of %d data-touching suppliers have no signed DPA"
              % (len(no_dpa), len(touching)),
              "vendor:dpa", scope)
    if overdue:
        _emit(claims, _VENDOR_CONTROLS, "open", "medium", "partial",
              "%d suppliers are past their security review date" % len(overdue),
              "vendor:review", scope)
    return claims


def _claims_from_risks(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:
    """A risk register is evidence only when its entries were actually reviewed."""
    scope = _active_scope(db, client)
    risks = db.execute(
        select(models_product.Risk).where(
            models_product.Risk.tenant_id == tenant_id,
        )
    ).scalars().all()
    if not risks:
        return []

    claims: List[R.EvidenceClaim] = []
    stale = [r for r in risks if (_days_since(r.updated_at) is None
                                  or _days_since(r.updated_at) > _RISK_REVIEW_MAX_DAYS)]
    if not stale:
        _emit(claims, _RISK_CONTROLS, "clear", "low", "implemented",
              "%d risks reviewed within the last 12 months" % len(risks),
              "risk:register", scope)
        return claims
    _emit(claims, _RISK_CONTROLS, "open", "medium", "partial",
          "%d of %d risks have not been reviewed in 12 months" % (len(stale), len(risks)),
          "risk:stale", scope)
    return claims


def _claims_from_ai_systems(db: Session, client, tenant_id: str) -> List[R.EvidenceClaim]:
    """Deployed high-risk AI without human oversight is a critical governance gap.

    `annex_iii` is the EU AI Act high-risk list; an oversized system with no named
    human oversight cannot be defended in a procurement review.
    """
    scope = _active_scope(db, client)
    systems = db.execute(
        select(models_product.AISystem).where(
            models_product.AISystem.tenant_id == tenant_id,
        )
    ).scalars().all()
    if not systems:
        return []

    high_risk = [s for s in systems
                 if bool(s.deployed) and (s.annex_iii or
                    str(s.risk_class or "").lower() in ("high", "high_risk"))]
    if not high_risk:
        return []

    claims: List[R.EvidenceClaim] = []
    ungoverned = [s for s in high_risk if not s.human_oversight]
    if not ungoverned:
        _emit(claims, _AI_CONTROLS, "clear", "low", "implemented",
              "%d deployed high-risk AI systems have named human oversight" % len(high_risk),
              "ai:oversight", scope)
        return claims
    _emit(claims, _AI_CONTROLS, "open", "critical", "gap",
          "%d deployed high-risk AI system(s) have no human oversight: %s"
          % (len(ungoverned), ", ".join((s.name or "unnamed")[:40] for s in ungoverned[:3])),
          "ai:no-oversight", scope)
    return claims


def gather_claims(client_rec, db: Session, tenant_id: str = "") -> Dict[Tuple[str, str], List[R.EvidenceClaim]]:
    """All evidence claims for a client, grouped by (framework, control).

    Shared by the reconciler and the control-inspection endpoint so the state a
    control shows and the reason offered for it are always derived the same way.
    """
    claims: List[R.EvidenceClaim] = []
    claims += _claims_from_monitor(db, client_rec, tenant_id)
    claims += _claims_from_active_checks(db, client_rec, tenant_id)
    claims += _claims_from_cve(db, client_rec, tenant_id)
    claims += _claims_from_offensive(db, client_rec, tenant_id)
    claims += _claims_from_policies(db, client_rec, tenant_id)
    claims += _claims_from_personnel(db, client_rec, tenant_id)
    claims += _claims_from_vendors(db, client_rec, tenant_id)
    claims += _claims_from_risks(db, client_rec, tenant_id)
    claims += _claims_from_ai_systems(db, client_rec, tenant_id)

    grouped: Dict[Tuple[str, str], List[R.EvidenceClaim]] = {}
    for c in claims:
        grouped.setdefault((c.framework_id, c.control_id), []).append(c)
    return grouped


def resolve_framework_scope(client_rec, db: Session, existing_framework_ids) -> Dict[str, Any]:
    """Resolve a customer's assessment scope and explain where it came from.

    The catalogue is not an assessment plan. Only curated frameworks with actual
    controls may enter the score denominator. An explicit workspace selection wins,
    followed by the tenant's onboarding selection, then legacy assessment history.
    The ISO baseline is used only for a genuinely unconfigured legacy workspace.
    """
    declared: List[str] = []
    source = "default_baseline"
    try:
        footprint = json.loads(client_rec.footprint or "{}")
        onboarding = footprint.get("onboarding") if isinstance(footprint, dict) else {}
        if isinstance(onboarding, dict):
            candidate = onboarding.get("declared_frameworks")
            if isinstance(candidate, list) and candidate:
                declared = [str(value).strip() for value in candidate if str(value).strip()]
                source = "workspace_selection"
    except (TypeError, ValueError):
        declared = []

    if not declared:
        tenant_rec = db.get(models.Tenant, client_rec.tenant_id) if db is not None and hasattr(db, "get") else None
        try:
            tenant_targets = json.loads(tenant_rec.target_frameworks or "[]") if tenant_rec else []
            if isinstance(tenant_targets, list) and tenant_targets:
                declared = [str(value).strip() for value in tenant_targets if str(value).strip()]
                source = "tenant_onboarding"
        except (TypeError, ValueError):
            declared = []

    available: Set[str] = set()
    for fid in registry.healthy_framework_ids():
        try:
            if registry.load_framework(fid).controls:
                available.add(str(fid))
        except Exception:
            continue

    if declared:
        selected = list(dict.fromkeys(fid for fid in declared if fid in available))
    else:
        existing = sorted({str(fid) for fid in existing_framework_ids if str(fid) in available})
        if existing:
            selected = existing
            source = "legacy_assessment_history"
        else:
            selected = [fid for fid in _PRIMARY_FRAMEWORKS if fid in available]
            source = "default_baseline"

    return {
        "framework_ids": selected,
        "source": source,
        "is_legacy": source == "legacy_assessment_history",
        "catalogue_framework_count": len(available),
    }


def resolve_target_frameworks(client_rec, db: Session, existing_framework_ids) -> List[str]:
    """Compatibility wrapper returning the canonical framework ids only."""
    return resolve_framework_scope(client_rec, db, existing_framework_ids)["framework_ids"]


def effective_control_state(applicable: bool, row) -> str:
    """Return the only control state that may be used by lists and score APIs.

    A fact-based exclusion is always not-applicable. A human exclusion is only
    accepted when it has both an accountable sign-off and a non-empty rationale;
    legacy or malformed exclusions are surfaced as not-assessed, never silently
    removed from the denominator.
    """
    if not applicable:
        return "not_applicable"
    # Prefer the independent human assessment field. The `state` column remains
    # the legacy reconciled status consumed by older integrations.
    state = (getattr(row, "assessment_state", None) or "") if row is not None else ""
    if state not in {"implemented", "partial", "gap", "not_assessed", "not_applicable"}:
        return "not_assessed"
    if state == "not_applicable":
        reason = (getattr(row, "assessment_notes", None) or "").strip()
        signoff = (getattr(row, "signed_off_by", "") or "").strip()
        signed_at = getattr(row, "signed_off_at", None)
        if not reason or not signoff or not signed_at:
            return "not_assessed"
    return state


def human_assessment_state(applicable: bool, row) -> tuple[str, bool]:
    """Separate a human assessment from an automated observation.

    Reconciliation may store ``implemented`` or ``gap`` after an integration check.
    That is useful operational evidence, but it is not an accountable control assessment.
    Only a state with a human sign-off actor and timestamp is scored. Fact-based applicability exclusions
    remain excluded; human ``not_applicable`` requires both sign-off and rationale.

    Returns ``(scored_state, human_assessed)``. The raw reconciled state remains
    available separately as ``observed_state`` in control-register API responses.
    """
    if not applicable:
        return "not_applicable", False
    if row is None:
        return "not_assessed", False
    signed_off_by = (getattr(row, "signed_off_by", "") or "").strip()
    signed_at = getattr(row, "signed_off_at", None)
    if not signed_off_by or not signed_at:
        return "not_assessed", False
    # Only the new independent assessment field is authoritative. Legacy `state`
    # may have been rewritten by automated reconciliation and is not a safe fallback.
    assessment = getattr(row, "assessment_state", None) or ""
    if assessment == "not_applicable":
        rationale = (getattr(row, "assessment_notes", None) or "").strip()
        return "not_applicable", bool(rationale)
    if assessment in {"implemented", "partial", "gap"}:
        return assessment, True
    return "not_assessed", False


def scored_control_state(
    applicable: bool,
    row,
    claims: Optional[List[R.EvidenceClaim]] = None,
    signals_available: bool = True,
) -> str:
    """Return the state used by the compliance score.

    Direct, decisive monitor claims may produce an automated implementation/gap
    state when no human sign-off exists. A human assessment remains separately
    persisted and is never overwritten; only the canonical critical/high/KEV conflict
    rule may affect the derived score state.
    """
    if not applicable:
        return "not_applicable"
    human_state, human_assessed = human_assessment_state(True, row)
    if not human_assessed:
        if not signals_available:
            return "not_assessed"
        # With no human sign-off, decisive exact mapped claims are allowed to
        # populate the automated weighted posture. No claim means no assessment.
        resolved, _deciding, _notes = R.resolve_state(
            list(claims or []), "not_assessed", False
        )
        return resolved
    if not signals_available:
        # Fail closed against an improving score during a collector/database
        # outage. The legacy reconciled state is the last persisted combined
        # observation; retain its adverse signal until a fresh collection can
        # prove it has cleared. A new human assessment write resets this value.
        last_known = getattr(row, "state", "") if row is not None else ""
        if last_known == "gap":
            return "gap"
        if last_known == "partial" and human_state == "implemented":
            return "partial"
        return human_state
    # DECISIVE ADVERSE EVIDENCE VETOES SCORE CREDIT -- IT DOES NOT REWRITE THE RECORD.
    #
    # A signed "implemented" (or "not_applicable") assessment earns full credit only
    # while no decisive adverse observation contradicts it. When an exact mapped check
    # reports an open critical/high finding, crediting the control would make the
    # headline percentage disagree with the evidence sitting right beside it -- and the
    # product's whole claim is that the number is reproducible from its own inputs.
    #
    # The human assessment is untouched: `state` and `notes` remain exactly what the
    # assessor signed, so the conflict is visible and reviewable. Only the derived score
    # state changes, and `automated_overrides` counts it.
    deciding_open = [
        c for c in (claims or [])
        if c.direction == "open" and str(c.severity or "").lower() in ("critical", "high")
    ]
    if human_state in ("implemented", "not_applicable") and deciding_open:
        return "gap"

    resolved, _deciding, _notes = R.resolve_state(
        list(claims or []), human_state, True
    )
    return resolved


def sync_control_states_from_evidence(
    client_id: str,
    db: Session,
    tenant_id: str = "",
    frameworks: Optional[List[str]] = None,
    dry_run: bool = False,
) -> R.ReconcileResult:
    """Recompute every applicable control state for one client.

    Safe to call repeatedly: it is idempotent, and a control with no evidence and
    no human judgement stays `not_assessed` rather than being invented.
    """
    t0 = time.time()

    client_rec = db.get(models.ClientRecord, client_id)
    if client_rec is None or (tenant_id and client_rec.tenant_id != tenant_id):
        return R.ReconcileResult(client_id=client_id)
    tenant_id = tenant_id or client_rec.tenant_id

    client = client_rec.to_engine() if hasattr(client_rec, "to_engine") else None
    if client is None:
        # Fall back to a minimal engine client so conditions still evaluate.
        from compliance_os.models import Client
        client = Client(
            slug=client_rec.slug, legal_name=client_rec.legal_name,
            sector=client_rec.sector or "", headcount=client_rec.headcount or "",
            rc=client_rec.rc or "", ice=client_rec.ice or "",
        )

    by_control = gather_claims(client_rec, db, tenant_id)

    existing = db.execute(
        select(models.ControlState).where(
            models.ControlState.tenant_id == tenant_id,
            models.ControlState.client_id == client_rec.id,
        )
    ).scalars().all()
    human: Dict[Tuple[str, str], models.ControlState] = {
        (s.framework_id, s.control_id): s for s in existing
    }

    human_assessed = {
        k for k, s in human.items()
        if (getattr(s, "assessment_state", None) or "") not in ("", STATE_NOT_ASSESSED)
        and (s.signed_off_by or "").strip()
        and getattr(s, "signed_off_at", None) is not None
        and (s.assessment_state != "not_applicable" or (getattr(s, "assessment_notes", None) or "").strip())
    }

    result = R.ReconcileResult(client_id=client_rec.id)
    fw_stats: Dict[str, Dict[str, int]] = {}

    if frameworks:
        available = set(registry.healthy_framework_ids())
        target_frameworks = list(dict.fromkeys(
            fid for fid in frameworks if fid in available
        ))
    else:
        # Reconcile declared/previously assessed scope, never the whole catalogue.
        target_frameworks = resolve_target_frameworks(
            client_rec, db, (fid for fid, _control in human)
        )

    if not dry_run:
        allowed, reason = entitlements.frameworks_gate(db, tenant_id, target_frameworks)
        if not allowed:
            raise entitlements.EntitlementError(
                "frameworks", len(human), 0, reason
            )

    for fid in target_frameworks:
        try:
            fw = registry.load_framework(fid)
        except Exception:
            continue

        stats = fw_stats.setdefault(fid, {
            "gap": 0, "partial": 0, "implemented": 0,
            "not_assessed": 0, "not_applicable": 0,
        })

        for control in fw.controls:
            applicable, _reason = scoring.applicability(fw, control, client)
            key = (fid, control.id)
            row = human.get(key)
            manual_state = (
                (getattr(row, "assessment_state", None) or STATE_NOT_ASSESSED)
                if row is not None else STATE_NOT_ASSESSED
            )
            is_human = key in human_assessed

            if not applicable:
                # Out-of-scope controls are explicitly excluded from the
                # denominator rather than scored as failures.
                state = "not_applicable"
                deciding, notes = None, []
            else:
                # ONE resolved state, produced by the same function the readiness
                # projection scores. This used to call R.resolve_state directly, which
                # bypassed scored_control_state and therefore bypassed the decisive
                # adverse-evidence veto: the persisted `state` column kept the signed
                # human assessment, so the next readiness read had no record that the
                # control had ever been vetoed, and a collector outage then credited it
                # back. `state` is the reconciled status (see human_assessment_state);
                # the assessor's own words live in `assessment_state` and are untouched.
                state = scored_control_state(
                    True, row, by_control.get(key, []), True)
                _, deciding, notes = R.resolve_state(
                    by_control.get(key, []), manual_state, is_human)

            if deciding is not None:
                src = deciding.source
                result.by_source[src] = result.by_source.get(src, 0) + 1

            stats[state] = stats.get(state, 0) + 1

            # Track signed-assessment conflicts for visibility. A conflict is
            # a review task, never an automated rewrite of the human decision.
            if notes and any("review conflict" in n for n in notes):
                result.conflicts += 1

            if not dry_run:
                if row is None:
                    row = models.ControlState(
                        tenant_id=tenant_id, client_id=client_rec.id,
                        framework_id=fid, control_id=control.id,
                        state=state, notes="; ".join(notes)[:2000],
                    )
                    db.add(row)
                    human[key] = row
                    result.created += 1
                else:
                    changed = False
                    if row.state != state:
                        row.state = state
                        changed = True
                    # `notes` is the system reconciliation explanation; human
                    # rationale lives in `assessment_notes` and is never touched.
                    explanation = "; ".join(notes)[:2000]
                    if (row.notes or "") != explanation:
                        row.notes = explanation
                        changed = True
                    if changed:
                        result.updated += 1
                    else:
                        result.unchanged += 1

            if state == "gap":
                result.gaps += 1
            elif state == "partial":
                result.partial += 1
            elif state == "implemented":
                result.implemented += 1
            elif state == "not_applicable":
                result.not_applicable += 1
            else:
                result.not_assessed += 1

    for fid, stats in fw_stats.items():
        total = sum(stats.values())
        # This is an automated reconciliation observation summary, not a human
        # compliance score. Do not publish a score-like percentage here; the
        # canonical readiness_service is the only source of compliance percentages.
        result.frameworks.append({
            "framework_id": fid,
            "total": total,
            "observations_by_state": dict(stats),
            **stats,
        })

    result.duration_ms = (time.time() - t0) * 1000.0
    return result
