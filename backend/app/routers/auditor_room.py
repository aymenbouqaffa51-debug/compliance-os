"""Auditor Room: PBC evidence requests, evidence freshness SLAs, remediation.

WHAT THIS IS FOR
----------------
An external auditor's job is to ask "show me", and a compliance platform that
cannot answer that with a row, a hash and a timestamp is a dashboard, not a
system of record. This router gives the auditor a place to:

* raise Provided-By-Client requests against a *real* catalogue control,
* see the evidence rows actually attached to that control,
* track the request through a closed status set with review notes,
* download a binder whose every file hash is recorded in a manifest,
* see which evidence has aged out of its review cadence, and
* turn a failing monitor check or a known-exploited CVE into a dated task.

TWO RULES WORTH STATING
-----------------------
1. ``control_id`` is validated against ``compliance_os.registry`` at write time.
   A PBC request pointing at a control that does not exist in the shipped
   catalogue is a request nobody can ever satisfy, and it would sit in the queue
   looking like client non-performance.
2. Freshness labels are computed, not stored. When a record has no explicit
   ``expires_at`` the expiry is *derived* from the review cadence, and every row
   says which basis produced its label (``expires_at`` / ``next_review_at`` /
   ``review_cadence``). An auditor reading "Expired" is entitled to know whether
   the vendor declared a date or whether we inferred one.

WHY THE BINDER REUSES ``compliance_os.dossier``
----------------------------------------------
``dossier.build_dossier`` already writes a SHA-256 manifest and validates every
member name through ``export_safety.writestr_checked`` before writing it. A
second archiver here would be a second place for a path-traversal regression to
hide. The PBC and freshness payloads ride along through the dossier's existing
``observations`` extension point (one JSON document per key, under
``observations/``), so the manifest covers them for free and no member name is
built here.
"""

from __future__ import annotations

import datetime as _dt
import io
import json
import zipfile
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import dossier, export_safety, registry
from compliance_os.models import Client as CoreClient

from .. import models, schemas, storage, readiness_service
from .. import models_product as prod
from ..db import get_db
from ..deps import (
    Principal,
    audit,
    get_client_or_404,
    get_principal,
    workspace_assignments,
    workspace_role,
)

router = APIRouter(prefix="/api/auditor", tags=["auditor-room"])

# Roles that may change auditor-room records. An auditor is included because
# reviewing evidence is the auditor's own work; the client's own members are not,
# apart from seeing what was asked of them.
MANAGER_ROLES = {"admin", "compliance_manager"}
REVIEW_ROLES = {"admin", "compliance_manager", "auditor"}

# Window inside which evidence is called "Expiring Soon". 30 days is the number
# the evidence-alerts endpoint already uses, so the two screens cannot disagree.
EXPIRING_SOON_DAYS = 30

# Marker written into ``Commitment.evidence_note`` for tasks created here. It is
# how the task list can find its own rows in a table that other features also
# write to, without inventing a second table.
REMEDIATION_MARKER = "Auditor room remediation"


# --------------------------------------------------------------------- helpers
def _as_utc(value: Optional[_dt.datetime]) -> Optional[_dt.datetime]:
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=_dt.timezone.utc)


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _client_role(db: Session, principal: Principal, client: models.ClientRecord) -> str:
    """The principal's role in this workspace (admin/compliance_manager/auditor/employee)."""
    return workspace_role(db, principal, client.id)


def _require_review_role(db: Session, principal: Principal, client: models.ClientRecord) -> str:
    role = _client_role(db, principal, client)
    if role not in REVIEW_ROLES:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "workspace role %r cannot act in the auditor room" % role,
        )
    return role


def _require_manager_role(db: Session, principal: Principal, client: models.ClientRecord) -> str:
    role = _client_role(db, principal, client)
    if role not in MANAGER_ROLES:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "workspace role %r cannot create auditor-room records" % role,
        )
    return role


def _to_core(client: models.ClientRecord) -> CoreClient:
    try:
        facts = json.loads(client.footprint or "{}")
    except Exception:
        facts = {}
    facts.setdefault("slug", client.slug)
    facts.setdefault("legal_name", client.legal_name)
    facts.setdefault("sector", client.sector)
    facts.setdefault("headcount", client.headcount)
    facts.setdefault("rc", client.rc)
    facts.setdefault("ice", client.ice)
    return CoreClient.from_dict(facts)


def _resolve_catalogue_control(framework_id: str, control_id: str) -> tuple[str, Any]:
    """Find the control in the shipped catalogue, or refuse.

    Returns ``(framework_id, control)``. When the caller did not name a framework,
    the control id is looked up across the catalogue: if exactly one framework has
    it, that framework is recorded so the request is unambiguous; if several do,
    the caller must say which -- guessing would attach the request to the wrong
    standard and the evidence would look missing forever.
    """
    control_id = (control_id or "").strip()
    if not control_id:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "control_id is required")

    if framework_id:
        try:
            fw = registry.load_framework(framework_id)
        except registry.ComplianceError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
        control = fw.by_id(control_id)
        if control is None:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "control %r is not part of framework %r" % (control_id, framework_id),
            )
        return framework_id, control

    matches: list[tuple[str, Any]] = []
    for fid in registry.framework_ids():
        try:
            fw = registry.load_framework(fid)
        except registry.ComplianceError:
            # A framework that fails to load cannot vouch for the control id.
            continue
        found = fw.by_id(control_id)
        if found is not None:
            matches.append((fid, found))
    if not matches:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "control %r is not in any shipped framework; a request for it could "
            "never be satisfied" % control_id,
        )
    if len(matches) > 1:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "control %r exists in several frameworks (%s); send framework_id to "
            "choose one" % (control_id, ", ".join(sorted(fid for fid, _ in matches))),
        )
    return matches[0]


def _pbc_payload(db: Session, row: models.PbcRequest) -> dict:
    """One PBC request as the room shows it, with the evidence count it can prove."""
    evidence_count = db.execute(
        select(models.EvidenceRecord).where(
            models.EvidenceRecord.tenant_id == row.tenant_id,
            models.EvidenceRecord.client_id == row.client_id,
            models.EvidenceRecord.control_id == row.control_id,
        )
    ).scalars().all()
    assignee_email = ""
    if row.assignee_user_id:
        user = db.get(models.User, row.assignee_user_id)
        if user is not None:
            assignee_email = user.email
    return {
        "id": row.id,
        "client_id": row.client_id,
        "framework_id": row.framework_id,
        "control_id": row.control_id,
        "title": row.title,
        "description": row.description or "",
        "assignee_user_id": row.assignee_user_id or "",
        "assignee_email": assignee_email,
        "created_by_user_id": row.created_by_user_id,
        "status": row.status,
        "review_notes": row.review_notes or "",
        "due_at": row.due_at.isoformat() if row.due_at else "",
        "evidence_count": len(evidence_count),
        "created_at": row.created_at.isoformat() if row.created_at else "",
        "updated_at": row.updated_at.isoformat() if row.updated_at else "",
    }


def _pbc_or_404(db: Session, principal: Principal, request_id: str) -> models.PbcRequest:
    """Tenant-scoped fetch: another tenant's row is reported as missing."""
    row = db.execute(
        select(models.PbcRequest).where(
            models.PbcRequest.id == request_id,
            models.PbcRequest.tenant_id == principal.tenant_id,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "PBC request not found")
    return row




# ================================================ 1b. Type II observation window
@router.get("/observation-window")
def observation_window(
    client_id: str,
    window_days: int = Query(default=90),
    framework_id: Optional[str] = None,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """SOC 2 Type II metrics across an observation window.

    Read-only and deliberately honest about gaps: a day with no completed monitor cycle is
    reported as UNMONITORED and is excluded from the pass rate rather than counted as a pass.
    The audit hash-chain continuity is included because a window is only defensible if the
    evidence behind it can be shown to be unaltered.
    """
    from compliance_os import observation_window as OW
    from .. import audit_chain

    client = get_client_or_404(db, principal, client_id)

    try:
        window = OW.validate_window(window_days)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))

    runs = db.execute(
        select(models.MonitorRunRecord).where(
            models.MonitorRunRecord.tenant_id == principal.tenant_id,
            models.MonitorRunRecord.client_id == client.id,
        ).order_by(models.MonitorRunRecord.started_at.desc())
    ).scalars().all()

    states_query = select(models.ControlState).where(
        models.ControlState.tenant_id == principal.tenant_id,
        models.ControlState.client_id == client.id,
    )
    if framework_id:
        states_query = states_query.where(models.ControlState.framework_id == framework_id)
    states = db.execute(states_query).scalars().all()

    chain = audit_chain.verify_tenant_chain(db, models, principal.tenant_id)

    return OW.build_observation_window(
        runs,
        window_days=window,
        framework_id=framework_id or "",
        audit_chain=chain,
        control_states=states,
    )

# =========================================================== 1. PBC requests
@router.get("/pbc-requests")
def list_pbc_requests(
    client_id: str,
    status_filter: Optional[Literal["open", "evidence_submitted", "in_review",
                                    "accepted", "needs_revision"]] = Query(
        default=None, alias="status"),
    framework_id: Optional[str] = None,
    control_id: Optional[str] = None,
    limit: int = Query(default=200, ge=1, le=500),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The workspace's PBC queue, newest first.

    An employee sees only the requests assigned to them: an evidence request is a
    work item for a named person, not general workspace reading.
    """
    client = get_client_or_404(db, principal, client_id)
    role = _client_role(db, principal, client)

    stmt = select(models.PbcRequest).where(
        models.PbcRequest.tenant_id == principal.tenant_id,
        models.PbcRequest.client_id == client.id,
    )
    if status_filter:
        stmt = stmt.where(models.PbcRequest.status == status_filter)
    if framework_id:
        stmt = stmt.where(models.PbcRequest.framework_id == framework_id)
    if control_id:
        stmt = stmt.where(models.PbcRequest.control_id == control_id)
    if role == "employee":
        stmt = stmt.where(models.PbcRequest.assignee_user_id == principal.user.id)

    rows = db.execute(
        stmt.order_by(models.PbcRequest.created_at.desc(), models.PbcRequest.id.desc())
        .limit(limit)
    ).scalars().all()

    return {
        "client_id": client.id,
        "viewer_role": role,
        "count": len(rows),
        "requests": [_pbc_payload(db, r) for r in rows],
    }


@router.post("/pbc-requests", status_code=201)
def create_pbc_request(
    body: schemas.PbcRequestIn,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Raise an evidence request against a control that really exists."""
    client = get_client_or_404(db, principal, body.client_id)
    _require_manager_role(db, principal, client)

    framework_id, control = _resolve_catalogue_control(
        (body.framework_id or "").strip(), body.control_id)

    assignee_user_id = (body.assignee_user_id or "").strip()
    if assignee_user_id:
        assignee = db.get(models.User, assignee_user_id)
        if assignee is None or assignee.tenant_id != principal.tenant_id:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                "assignee must be a user of this tenant")

    row = models.PbcRequest(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        framework_id=framework_id,
        control_id=control.id,
        title=(body.title or "").strip()[:400] or ("Evidence for %s" % control.id),
        description=(body.description or "").strip() or None,
        assignee_user_id=assignee_user_id or None,
        created_by_user_id=principal.user.id,
        status="open",
        due_at=body.due_at,
    )
    db.add(row)
    db.flush()
    audit(db, principal, "auditor.pbc.create", "pbc_request", row.id,
          {"client_id": client.id, "framework_id": framework_id,
           "control_id": control.id, "assignee_user_id": row.assignee_user_id or ""},
          request)
    db.commit()
    return _pbc_payload(db, row)


@router.patch("/pbc-requests/{request_id}")
def update_pbc_request(
    request_id: str,
    body: schemas.PbcRequestPatchIn,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Move a request through the review states, or record review notes.

    A compliance manager may reassign and reschedule; an auditor may change the
    review status and leave notes -- which is exactly what an auditor does. An
    auditor cannot reassign the client's work to a different person, because that
    is a decision about the client's staffing.
    """
    row = _pbc_or_404(db, principal, request_id)
    client = get_client_or_404(db, principal, row.client_id)
    role = _require_review_role(db, principal, client)

    data = body.model_dump(exclude_unset=True)
    if role == "auditor":
        forbidden = sorted(set(data) - {"status", "review_notes"})
        if forbidden:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "an auditor may change status and review notes only; %s require a "
                "workspace manager" % ", ".join(forbidden),
            )

    if "assignee_user_id" in data and data["assignee_user_id"]:
        assignee = db.get(models.User, data["assignee_user_id"])
        if assignee is None or assignee.tenant_id != principal.tenant_id:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                "assignee must be a user of this tenant")

    previous = row.status
    for field in ("status", "review_notes", "assignee_user_id", "due_at"):
        if field in data:
            value = data[field]
            if field == "assignee_user_id" and not value:
                value = None
            if field == "review_notes" and value is not None:
                value = value[:8000]
            setattr(row, field, value)
    # ``updated_at`` is maintained by the column's onupdate, but SQLAlchemy only
    # fires it when the row is actually dirty; assigning a fresh value keeps the
    # timestamp honest for a no-op patch too.
    row.updated_at = _now()

    audit(db, principal, "auditor.pbc.status", "pbc_request", row.id,
          {"client_id": client.id, "from": previous, "to": row.status,
           "fields": sorted(data)}, request)
    db.commit()
    return _pbc_payload(db, row)


@router.get("/pbc-requests/{request_id}/evidence")
def pbc_evidence(
    request_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The evidence rows really attached to the requested control.

    This is what makes a PBC workflow worth having: the auditor reads the actual
    stored evidence (kind, hash, collector, collection time, cadence) instead of a
    claim that evidence exists. Contents are not included -- the index is enough
    to sample, and the source document is requested from the client.
    """
    row = _pbc_or_404(db, principal, request_id)
    client = get_client_or_404(db, principal, row.client_id)
    role = _client_role(db, principal, client)
    if role == "employee" and row.assignee_user_id != principal.user.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "this request is not assigned to you")

    stmt = select(models.EvidenceRecord).where(
        models.EvidenceRecord.tenant_id == principal.tenant_id,
        models.EvidenceRecord.client_id == client.id,
        models.EvidenceRecord.control_id == row.control_id,
    )
    if row.framework_id:
        stmt = stmt.where(models.EvidenceRecord.framework_id == row.framework_id)
    records = db.execute(
        stmt.order_by(models.EvidenceRecord.collected_at.desc())
    ).scalars().all()

    freshness_by_id = {
        item["evidence_id"]: item for item in _freshness_rows(records, _now())
    }

    return {
        "request_id": row.id,
        "client_id": client.id,
        "framework_id": row.framework_id,
        "control_id": row.control_id,
        "status": row.status,
        "count": len(records),
        "evidence": [
            {
                "id": r.id,
                "kind": r.kind,
                "summary": r.summary,
                "source": r.source,
                "sha256": r.sha256,
                "collector": r.collector,
                "collected_at": r.collected_at.isoformat() if r.collected_at else "",
                "expires_at": r.expires_at.isoformat() if r.expires_at else "",
                "next_review_at": r.next_review_at.isoformat() if r.next_review_at else "",
                "review_cadence_days": r.review_cadence_days,
                "review_state": (freshness_by_id.get(r.id) or {}).get("state", ""),
            }
            for r in records
        ],
        "note": ("Evidence content is not included. Each row carries the SHA-256 of "
                 "the stored item so a specific document can be requested and then "
                 "checked against this list."),
    }


# ================================================== 2. SHA-256 manifest binder
def _dossier_inputs(db: Session, client: models.ClientRecord, principal: Principal) -> dict:
    """Assemble the payloads ``dossier.build_dossier`` expects.

    Mirrors the audit-dossier endpoint in ``workspace.py``: the binder must report
    the same readiness numbers as the rest of the product, so it is built from the
    same scoring call rather than a parallel calculation.
    """
    core = _to_core(client)
    readiness = readiness_service.build_client_readiness(db, principal, client)
    register = readiness_service.build_control_register(db, principal, client)

    scores: list[dict] = []
    for item in readiness["frameworks"]:
        framework_rows = [
            row for row in register["rows"]
            if row["framework_id"] == item["framework_id"]
        ]
        gap_list = [
            {
                "id": row["control_id"],
                "title": row["title"],
                "weight": row["weight"],
                "owner": row["owner"],
                "due": row["due"],
            }
            for row in framework_rows if row["score_state"] == "gap"
        ]
        scores.append({
            "framework_id": item["framework_id"],
            "framework_name": item["name"],
            "pct": item["score_pct"] if item["score_available"] else None,
            "score_available": item["score_available"],
            "verdict": item["verdict"],
            "applicable": item["applicable"],
            "assessed": item["assessed"],
            "gaps": item["gap"],
            "partials": item["partial"],
            "unassessed": item["not_assessed"],
            "excluded": item["not_applicable"],
            "score_basis": "weighted_controls_v1",
            "score_numerator_weight": item["score_numerator_weight"],
            "score_denominator_weight": item["score_denominator_weight"],
            "assessment_coverage_pct": item["assessment_coverage_pct"],
            "evidence_count": item["evidence_count"],
            "automated_overrides": item["automated_overrides"],
            "assessment_conflicts": item["assessment_conflicts"],
            "signals_available": item["signals_available"],
            "gap_list": gap_list,
        })

    control_rows = [
        {
            "id": row["control_id"],
            "framework": row["framework_id"],
            "title": row["title"],
            "state": row["score_state"],
            "score_state": row["score_state"],
            "human_state": row["state"],
            "observed_state": row["observed_state"],
            "human_assessed": row["human_assessed"],
            "signed_off_by": row["signed_off_by"],
            "signed_off_at": row["signed_off_at"],
            "assessment_notes": row["notes"],
            "signals_available": row["signals_available"],
            "severity": row["severity"],
            "source": row["source"],
            "source_ref": row["source_ref"],
            "signals_count": row["signals_count"],
            "weight": row["weight"],
            "owner": row["owner"],
            "due": row["due"],
            "evidence_count": row["evidence_count"],
            "applies": row["applies"],
            "applicability_reason": row["reason"],
        }
        for row in register["rows"]
    ]

    evidence_records = db.execute(
        select(models.EvidenceRecord)
        .where(models.EvidenceRecord.tenant_id == client.tenant_id,
               models.EvidenceRecord.client_id == client.id)
        .order_by(models.EvidenceRecord.collected_at.desc())
    ).scalars().all()
    evidence_rows = [
        {"id": e.id, "control_id": e.control_id, "framework": e.framework_id,
         "kind": e.kind, "sha256": e.sha256,
         "collected_at": e.collected_at.isoformat() if e.collected_at else "",
         "summary": e.summary}
        for e in evidence_records
    ]

    runs = db.execute(
        select(models.MonitorRunRecord)
        .where(models.MonitorRunRecord.tenant_id == client.tenant_id,
               models.MonitorRunRecord.client_id == client.id)
        .order_by(models.MonitorRunRecord.started_at.desc())
        .limit(30)
    ).scalars().all()
    monitor_payload = [
        {"fingerprint": r.fingerprint, "score": r.score,
         "previous_fingerprint": r.previous_fingerprint,
         "counts": json.loads(r.counts or "{}"),
         "sources": json.loads(r.sources or "[]"),
         "started_at": r.started_at.isoformat() if r.started_at else "",
         "drift": [
             {"check_id": x.get("check_id"), "drift": x.get("drift"),
              "severity": x.get("severity")}
             for x in json.loads(r.results or "[]")
             if isinstance(x, dict) and x.get("drift")
         ]}
        for r in runs
    ]

    policy_rows: list[dict] = []
    for d in db.execute(
        select(models.PolicyDocument).where(
            models.PolicyDocument.client_id == client.id)
    ).scalars().all():
        for ack in db.execute(
            select(models.PolicyAcknowledgement).where(
                models.PolicyAcknowledgement.policy_document_id == d.id)
        ).scalars().all():
            policy_rows.append({
                "policy_id": d.policy_id, "title": d.title, "version": d.version,
                "person_email": ack.person_email, "person_name": ack.person_name,
                "acknowledged_at": ack.acknowledged_at.isoformat() if ack.acknowledged_at else "",
            })

    return {
        "client": core,
        "scores": scores,
        "control_rows": control_rows,
        "evidence_rows": evidence_rows,
        "observations": _type2_observation(db, client, principal),
        "monitor_runs": monitor_payload,
        "policy_acceptance": policy_rows,
    }




def _type2_observation(db: Session, client: models.ClientRecord, principal: Principal) -> dict:
    """The Type II window that rides inside the binder.

    Returned under the dossier's existing `observations` extension point, so
    `dossier.build_dossier` writes it to `observations/type2_observation_window.json` and the
    SHA-256 manifest covers it for free -- no second hashing path, no member the manifest does
    not know about.

    Defaults to 90 days. A failure here must never break the binder export, so it degrades to a
    documented empty payload rather than raising.
    """
    from compliance_os import observation_window as OW
    from .. import audit_chain

    try:
        runs = db.execute(
            select(models.MonitorRunRecord).where(
                models.MonitorRunRecord.tenant_id == principal.tenant_id,
                models.MonitorRunRecord.client_id == client.id,
            ).order_by(models.MonitorRunRecord.started_at.desc())
        ).scalars().all()
        states = db.execute(
            select(models.ControlState).where(
                models.ControlState.tenant_id == principal.tenant_id,
                models.ControlState.client_id == client.id,
            )
        ).scalars().all()
        chain = audit_chain.verify_tenant_chain(db, models, principal.tenant_id)
        window = OW.build_observation_window(
            runs, window_days=OW.DEFAULT_WINDOW, audit_chain=chain, control_states=states)
        # The dossier extension point is keyed by SOURCE, and writes each key to
        # `observations/<key>.json`. Returning the bare payload would have written it to
        # `observations/<first-key>.json` -- a member name no reviewer expects.
        return {"type2_observation_window": window}
    except Exception:  # noqa: BLE001 - the binder must still export
        return {"type2_observation_window": {"error": "observation window unavailable"}}


def _verify_manifest(data: bytes) -> dict:
    """Re-check every member of the archive against its own manifest.

    The write path already hashes what it writes; this is the read-side check that
    the bytes we are about to hand an auditor are the bytes the manifest describes.
    """
    import hashlib

    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = zf.namelist()
        export_safety.validate_archive_members(names)
        if "manifest.json" not in names:
            return {"ok": False, "members": len(names), "reason": "no manifest.json"}
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        mismatches = []
        for entry in manifest.get("files", []):
            path = entry.get("path", "")
            if path not in names:
                mismatches.append({"path": path, "reason": "listed but absent"})
                continue
            digest = hashlib.sha256(zf.read(path)).hexdigest()
            if digest != entry.get("sha256"):
                mismatches.append({"path": path, "reason": "hash mismatch"})
        return {
            "ok": not mismatches,
            "members": len(names),
            "manifest_files": len(manifest.get("files", [])),
            "mismatches": mismatches,
            "reason": "" if not mismatches else "manifest does not match archive",
        }


@router.get("/audit-binder")
def audit_binder(
    client_id: str,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Download the workspace binder as a ZIP with a SHA-256 manifest.

    Restricted to the review roles: the binder indexes every control, every piece
    of evidence and every policy acknowledgement in the workspace, which is not an
    employee-scoped read.
    """
    client = get_client_or_404(db, principal, client_id)
    role = _require_review_role(db, principal, client)

    payloads = _dossier_inputs(db, client, principal)

    pbc_rows = db.execute(
        select(models.PbcRequest).where(
            models.PbcRequest.tenant_id == principal.tenant_id,
            models.PbcRequest.client_id == client.id,
        ).order_by(models.PbcRequest.created_at.asc())
    ).scalars().all()

    evidence_records = db.execute(
        select(models.EvidenceRecord)
        .where(models.EvidenceRecord.tenant_id == principal.tenant_id,
               models.EvidenceRecord.client_id == client.id)
        .order_by(models.EvidenceRecord.collected_at.desc())
    ).scalars().all()
    freshness = _freshness_rows(evidence_records, _now())

    # The dossier's ``observations`` channel writes one JSON document per key under
    # ``observations/``; using it keeps every member name generated and validated by
    # dossier itself instead of by this router.
    payloads["observations"] = {
        "auditor-room-pbc-requests": {
            "generated_at": _now().isoformat(),
            "client_id": client.id,
            "count": len(pbc_rows),
            "requests": [
                {
                    "id": r.id, "framework_id": r.framework_id,
                    "control_id": r.control_id, "title": r.title,
                    "description": r.description or "", "status": r.status,
                    "assignee_user_id": r.assignee_user_id or "",
                    "created_by_user_id": r.created_by_user_id,
                    "review_notes": r.review_notes or "",
                    "due_at": r.due_at.isoformat() if r.due_at else "",
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                    "updated_at": r.updated_at.isoformat() if r.updated_at else "",
                }
                for r in pbc_rows
            ],
        },
        "auditor-room-evidence-freshness": {
            "generated_at": _now().isoformat(),
            "client_id": client.id,
            "basis_note": (
                "state is derived from expires_at when present, otherwise from "
                "next_review_at, otherwise from collected_at + review_cadence_days; "
                "'basis' names the field used for each row."
            ),
            "counts": _freshness_counts(freshness),
            "rows": freshness,
        },
    }

    # ── the evidence FILES themselves ──────────────────────────────────────────
    # The index above lists ids and hashes; an auditor cannot read a hash. Pull the stored
    # bytes through the storage layer (S3/MinIO in production, local disk in dev) so the
    # binder contains the documents it claims to contain.
    #
    # FAILURE IS PER-FILE AND RECORDED, NOT FATAL: one object missing from the store must not
    # abort an audit delivery. It is listed in evidence/INTEGRITY-WARNINGS.json instead, so a
    # missing artifact is a visible gap rather than a silent omission.
    attachments: list[dict] = []
    fetch_failures: list[dict] = []
    for rec in evidence_records:
        if not getattr(rec, "artifact_key", ""):
            continue
        try:
            blob = storage.fetch_artifact(rec.artifact_key)
        except Exception as exc:  # noqa: BLE001 - a store outage must not break the binder
            fetch_failures.append({
                "evidence_id": rec.id,
                "artifact_key": rec.artifact_key,
                "error": type(exc).__name__,
            })
            continue
        attachments.append({
            "evidence_id": rec.id,
            "name": getattr(rec, "filename", "") or (rec.artifact_key.rsplit("/", 1)[-1]),
            "sha256": getattr(rec, "artifact_sha256", "") or "",
            "data": blob,
        })

    if fetch_failures:
        payloads.setdefault("observations", {})["evidence-fetch-failures"] = {
            "generated_at": _now().isoformat(),
            "note": ("These evidence records reference artifacts that could not be read "
                     "from object storage. They are listed here rather than omitted."),
            "count": len(fetch_failures),
            "rows": fetch_failures,
        }

    data = dossier.build_dossier_bytes(attachments=attachments, **payloads)

    verification = _verify_manifest(data)
    if not verification.get("ok"):
        # Fail loudly rather than hand an auditor a bundle whose manifest does not
        # describe it: a manifest nobody checks is decoration.
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "binder manifest self-check failed: %s" % verification.get("reason"),
        )

    audit(db, principal, "auditor.binder.export", "client", client.id,
          {"bytes": len(data), "pbc_requests": len(pbc_rows),
           "evidence_rows": len(freshness), "viewer_role": role,
           "manifest": verification}, request)
    db.commit()

    stamp = _dt.date.today().isoformat()
    return Response(
        content=data,
        media_type="application/zip",
        headers={
            "Content-Disposition":
                'attachment; filename="%s-audit-binder-%s.zip"' % (client.slug, stamp),
            "X-Manifest-Members": str(verification["members"]),
            "X-Manifest-Verified": "true",
        },
    )


# ================================================ 3. Evidence freshness (SLAs)
# The vocabulary the UI shows, mapped onto the integer cadence the column stores.
# Kept as data so the label and the day count cannot drift apart.
CADENCE_DAYS = {"monthly": 30, "quarterly": 90, "annual": 365}


def _cadence_days(record: models.EvidenceRecord) -> int:
    """The review cadence in days, from the stored column.

    ``EvidenceRecord.review_cadence_days`` is an integer (default 90), so the
    Monthly/Quarterly/Annual vocabulary the product shows is a projection of it.
    A nonsense value (0 or negative) is clamped to the default rather than treated
    as "expires immediately", which would mark every such row Expired.
    """
    try:
        days = int(record.review_cadence_days or 0)
    except (TypeError, ValueError):
        days = 0
    return days if days > 0 else 90


def _cadence_label(days: int) -> str:
    """Bucket a stored day count onto the product's Monthly/Quarterly/Annual words."""
    for label in ("monthly", "quarterly"):          # nearest bucket at or below
        if days <= CADENCE_DAYS[label] + 1:
            return label
    return "annual"


def _freshness_rows(records, now: _dt.datetime) -> list[dict]:
    """Classify each evidence record and say which timestamp produced the answer."""
    rows: list[dict] = []
    for r in records:
        expires_at = _as_utc(r.expires_at)
        next_review_at = _as_utc(r.next_review_at)
        collected_at = _as_utc(r.collected_at)

        if expires_at is not None:
            basis = "expires_at"
            deadline = expires_at
            derived = False
        elif next_review_at is not None:
            basis = "next_review_at"
            deadline = next_review_at
            derived = False
        else:
            basis = "review_cadence"
            cadence = _cadence_days(r)
            deadline = (collected_at or now) + _dt.timedelta(days=cadence)
            derived = True

        seconds_left = (deadline - now).total_seconds()
        if seconds_left <= 0:
            state = "expired"
        elif seconds_left <= EXPIRING_SOON_DAYS * 86400:
            state = "expiring_soon"
        else:
            state = "fresh"

        rows.append({
            "evidence_id": r.id,
            "control_id": r.control_id,
            "framework_id": r.framework_id,
            "kind": r.kind,
            "summary": r.summary,
            "sha256": r.sha256,
            "collected_at": collected_at.isoformat() if collected_at else "",
            "last_reviewed_at": (_as_utc(r.last_reviewed_at).isoformat()
                                 if _as_utc(r.last_reviewed_at) else ""),
            "expires_at": expires_at.isoformat() if expires_at else "",
            "next_review_at": next_review_at.isoformat() if next_review_at else "",
            "review_cadence_days": _cadence_days(r),
            "cadence": _cadence_label(_cadence_days(r)),
            "state": state,
            # ``derived`` is the honest flag: True means no stored date said this,
            # the cadence did. An auditor must be able to tell the difference
            # between a declared expiry and an inferred one.
            "basis": basis,
            "derived": derived,
            "effective_deadline": deadline.isoformat(),
            "days_remaining": round(seconds_left / 86400.0, 1),
        })
    rows.sort(key=lambda item: item["days_remaining"])
    return rows


def _freshness_counts(rows: list[dict]) -> dict:
    counts = {"fresh": 0, "expiring_soon": 0, "expired": 0}
    for row in rows:
        counts[row["state"]] = counts.get(row["state"], 0) + 1
    return counts


@router.get("/evidence-freshness")
def evidence_freshness(
    client_id: str,
    state_filter: Optional[Literal["fresh", "expiring_soon", "expired"]] = Query(
        default=None, alias="state"),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Freshness SLAs over the real evidence rows.

    ``counts`` covers everything in scope; ``rows`` honours the filter, so a UI can
    show the totals while displaying one bucket.
    """
    client = get_client_or_404(db, principal, client_id)
    role = _client_role(db, principal, client)

    stmt = select(models.EvidenceRecord).where(
        models.EvidenceRecord.tenant_id == principal.tenant_id,
        models.EvidenceRecord.client_id == client.id,
    )
    if role == "employee":
        assigned = workspace_assignments(db, principal, client.id)["controls"]
        if not assigned:
            return {"client_id": client.id, "counts": _freshness_counts([]),
                    "count": 0, "rows": [], "expiring_soon_days": EXPIRING_SOON_DAYS,
                    "viewer_role": role,
                    "note": "No control is assigned to this member, so no evidence is in scope."}
        stmt = stmt.where(models.EvidenceRecord.control_id.in_(assigned))

    records = db.execute(stmt).scalars().all()
    rows = _freshness_rows(records, _now())
    counts = _freshness_counts(rows)
    if state_filter:
        rows = [r for r in rows if r["state"] == state_filter]

    return {
        "client_id": client.id,
        "viewer_role": role,
        "expiring_soon_days": EXPIRING_SOON_DAYS,
        "counts": counts,
        "total": sum(counts.values()),
        "count": len(rows),
        "rows": rows,
        "basis_note": (
            "state is computed, not stored. basis='expires_at' or 'next_review_at' "
            "means a stored date decided it; basis='review_cadence' means the "
            "expiry was derived from collected_at + review_cadence_days and is an "
            "inference, not a declared fact."
        ),
    }


# ================================================= 4. Remediation candidates
def _failing_checks(db: Session, client: models.ClientRecord) -> list[dict]:
    """FAIL results from the most recent monitor run, with their remediation hints.

    Only the latest run: a check that failed last month and passes now is a fix,
    and re-raising it as a remediation candidate teaches users to ignore the list.
    """
    run = db.execute(
        select(models.MonitorRunRecord)
        .where(models.MonitorRunRecord.tenant_id == client.tenant_id,
               models.MonitorRunRecord.client_id == client.id)
        .order_by(models.MonitorRunRecord.started_at.desc())
        .limit(1)
    ).scalars().first()
    if run is None:
        return []

    try:
        results = json.loads(run.results or "[]")
    except Exception:
        return []

    out: list[dict] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        if item.get("outcome") != "FAIL":
            continue
        check_id = str(item.get("check_id") or "")
        if not check_id:
            continue
        out.append({
            "candidate_id": "monitor:%s" % check_id,
            "kind": "monitor_check",
            "source": item.get("source", ""),
            "source_ref": check_id,
            "title": item.get("title") or check_id,
            "detail": item.get("message") or "",
            "remediation": item.get("remediation") or "",
            "severity": (item.get("severity") or "medium").lower(),
            "controls": item.get("controls") or [],
            "observed_at": run.started_at.isoformat() if run.started_at else "",
            "suggested_due_in_days": 14 if (item.get("severity") or "").lower() in
                                     {"critical", "high"} else 30,
        })
    return out


def _kev_exposures(db: Session, client: models.ClientRecord) -> list[dict]:
    """Unresolved critical/high exposures that CISA lists as known-exploited."""
    rows = db.execute(
        select(models.CveExposureRecord).where(
            models.CveExposureRecord.tenant_id == client.tenant_id,
            models.CveExposureRecord.client_id == client.id,
            models.CveExposureRecord.kev == True,          # noqa: E712
            models.CveExposureRecord.resolved == False,    # noqa: E712
        ).order_by(models.CveExposureRecord.cvss_score.desc())
    ).scalars().all()

    out: list[dict] = []
    for r in rows:
        severity = (r.severity or "unknown").lower()
        if severity not in {"critical", "high"}:
            continue
        out.append({
            "candidate_id": "cve:%s@%s" % (r.cve_id, r.asset or ""),
            "kind": "cve_exposure",
            "source": "cisa_kev",
            "source_ref": r.cve_id,
            "title": "Remediate %s on %s" % (r.cve_id, r.asset or "unassigned asset"),
            "detail": r.description or "",
            "remediation": "",
            "severity": severity,
            "cvss_score": r.cvss_score,
            "asset": r.asset,
            "matched_on": r.matched_on,
            "last_seen": r.last_seen.isoformat() if r.last_seen else "",
            "controls": [],
            "suggested_due_in_days": 7 if severity == "critical" else 14,
        })
    return out


def _candidate_list(db: Session, client: models.ClientRecord) -> list[dict]:
    return _failing_checks(db, client) + _kev_exposures(db, client)


@router.get("/remediation-candidates")
def remediation_candidates(
    client_id: str,
    kind: Optional[Literal["monitor_check", "cve_exposure"]] = None,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Real failing checks and known-exploited exposures that could become tasks."""
    client = get_client_or_404(db, principal, client_id)
    _require_review_role(db, principal, client)

    candidates = _candidate_list(db, client)
    if kind:
        candidates = [c for c in candidates if c["kind"] == kind]

    by_severity: dict[str, int] = {}
    for c in candidates:
        by_severity[c["severity"]] = by_severity.get(c["severity"], 0) + 1

    return {
        "client_id": client.id,
        "count": len(candidates),
        "by_severity": by_severity,
        "sources": {
            "monitor_check": "latest monitor run results with outcome FAIL",
            "cve_exposure": ("unresolved cve_exposures rows with kev=true and "
                             "severity critical/high"),
        },
        "candidates": candidates,
    }


def _task_payload(row: prod.Commitment) -> dict:
    """One remediation task. ``client_slug`` is parsed back out of the marker.

    The marker is written by this module and has a fixed shape, so parsing it is
    safe; it is also the only durable link between the task and its workspace,
    because ``Commitment`` has no ``client_id`` column.
    """
    tail = (row.evidence_note or "").split("client=", 1)
    client_slug = tail[1].split(" ", 1)[0] if len(tail) == 2 else ""
    return {
        "id": row.id,
        "client_slug": client_slug,
        "title": row.commitment,
        "due_date": row.due_date,
        "status": row.status,
        "source": row.source,
        "framework_refs": json.loads(row.framework_refs or "[]"),
        "evidence_note": row.evidence_note,
        "created_at": row.created_at.isoformat() if row.created_at else "",
    }


@router.get("/remediation-tasks")
def list_remediation_tasks(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Tasks created from remediation candidates for this workspace."""
    client = get_client_or_404(db, principal, client_id)
    _require_review_role(db, principal, client)

    marker = "%s · client=%s" % (REMEDIATION_MARKER, client.slug)
    rows = db.execute(
        select(prod.Commitment).where(
            prod.Commitment.tenant_id == principal.tenant_id,
            prod.Commitment.evidence_note.like(marker + "%")
        ).order_by(prod.Commitment.created_at.desc())
    ).scalars().all()
    return {"client_id": client.id, "count": len(rows),
            "tasks": [_task_payload(r) for r in rows]}


@router.post("/remediation-tasks", status_code=201)
def create_remediation_task(
    body: schemas.RemediationTaskIn,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """One-click creation of a dated task from a real candidate.

    WHICH TABLE AND WHY
    -------------------
    The schema has no task table; ``WorkspaceMembership.assigned_tasks`` is a JSON
    list of task *identifiers*, not tasks. The product's existing persisted unit of
    remediation work is ``Commitment`` -- ``POST /clients/{id}/remediations`` writes
    exactly that, with a due date, an owner-facing text, framework references and a
    status. Inventing a ``tasks`` table here would mean a second, unreviewed
    migration and a second meaning of "task" in the same product, so this endpoint
    writes a ``Commitment`` with ``source='sla'`` (the same value the remediation
    endpoint uses) and a stable marker in ``evidence_note`` that ties it to the
    client and the candidate it came from.

    The candidate is re-computed before the write: a task cannot be created for a
    check that is not currently failing or a CVE that is not currently exposed.
    """
    client = get_client_or_404(db, principal, body.client_id)
    _require_manager_role(db, principal, client)

    candidates = {c["candidate_id"]: c for c in _candidate_list(db, client)}
    candidate = candidates.get(body.source_ref)
    if candidate is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "%r is not a current remediation candidate for this workspace; the "
            "list is computed from the latest monitor run and unresolved KEV "
            "exposures, so a stale reference cannot become a task" % body.source_ref,
        )

    marker = "%s · client=%s · source=%s" % (
        REMEDIATION_MARKER, client.slug, body.source_ref)
    existing = db.execute(
        select(prod.Commitment).where(
            prod.Commitment.tenant_id == principal.tenant_id,
            prod.Commitment.evidence_note.like(marker + "%"),
        )
    ).scalars().first()
    if existing is not None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "a remediation task already exists for %r (id %s)"
            % (body.source_ref, existing.id),
        )

    title = (body.title or "").strip() or ("Remediate %s" % candidate["title"])
    detail = (body.detail or "").strip() or candidate.get("detail", "")
    due_in_days = body.due_in_days or candidate.get("suggested_due_in_days", 30)
    due_date = (_dt.date.today() + _dt.timedelta(days=due_in_days)).isoformat()

    refs = sorted(set(body.framework_refs or candidate.get("controls") or []))
    row = prod.Commitment(
        tenant_id=principal.tenant_id,
        customer_name=client.legal_name,
        commitment=("%s — %s" % (title, detail)).strip(" —"),
        source="sla",
        due_date=due_date,
        status="at_risk",
        framework_refs=json.dumps(refs),
        evidence_note=marker + " · severity=%s" % candidate["severity"],
    )
    db.add(row)
    db.flush()
    audit(db, principal, "auditor.remediation.create", "commitment", row.id,
          {"client_id": client.id, "source_ref": body.source_ref,
           "kind": candidate["kind"], "severity": candidate["severity"],
           "due_date": due_date}, request)
    db.commit()

    return {
        "id": row.id,
        "client_id": client.id,
        "title": title,
        "detail": detail,
        "source_ref": body.source_ref,
        "candidate_kind": candidate["kind"],
        "severity": candidate["severity"],
        "due_date": due_date,
        "status": row.status,
        "framework_refs": refs,
        "record": "commitment",
        "note": ("Stored as a Commitment, the product's existing persisted unit of "
                 "remediation work, so it appears in the commitments register with a "
                 "due date rather than living in a second task table."),
    }
