"""Ka3kou3 API — the scanner the product ships.

WHY A SEPARATE ROUTER FROM `/scanners/*`
`/api/scanners/*` is the historical surface: it grew around asset verification, CVE matching
and the removed adapter, and its names are baked into existing integrations. It stays, and it
now runs Ka3kou3 underneath.

This router is the PRODUCT surface for the scanner feature: templates, scans, runs, and the
one-click escalation of a detection into the Risk Register. Clean names, clean shapes, and no
compatibility aliases.

TENANCY, EVERYWHERE
Every query is scoped by `principal.tenant_id`, and a workspace id is resolved through the
same tenant-scoped helper the rest of the API uses. A finding id from another tenant is a 404,
never a 403 -- a 403 would confirm the id exists.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import ka3kou3, ka3kou3_engine, ssrf

from .. import billing_service, entitlements, models
from ..deps import Principal, audit, get_db, get_principal, require_write

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/ka3kou3", tags=["ka3kou3"])


# ─────────────────────────────────────────────────────────────────── schemas


class TemplateIn(BaseModel):
    body: str = Field(min_length=10, max_length=20000)


class ScanIn(BaseModel):
    workspace_id: str = Field(min_length=8, max_length=32)
    #: A bare host or a URL. The scheme is ignored: the engine always validates and pins.
    target: str = Field(min_length=3, max_length=253)
    template_ids: List[str] = []
    tags: List[str] = []
    # Profile membership is server-resolved; clients cannot expand a profile by naming ids.
    profile_id: str = Field(default=ka3kou3_engine.DEFAULT_PROFILE_ID, min_length=1, max_length=80)
    rate_limit_rps: float = Field(default=2.0, ge=0.1, le=5.0)
    wall_clock_budget_s: int = Field(default=120, ge=1, le=600)
    request_timeout_s: float = Field(default=8.0, ge=0.1, le=10.0)


class PromoteIn(BaseModel):
    #: The risk register entry to create. `title` is the only mandatory field.
    title: Optional[str] = Field(default=None, max_length=255)
    owner: str = ""
    likelihood: int = Field(default=3, ge=1, le=5)
    impact: int = Field(default=3, ge=1, le=5)


# ────────────────────────────────────────────────────────────────── helpers


def _workspace(db: Session, principal: Principal, workspace_id: str) -> models.ClientRecord:
    """Resolve a workspace, tenant-scoped. Unknown -> 404."""
    row = db.get(models.ClientRecord, workspace_id)
    if row is None or row.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "workspace not found")
    return row


def _split_host(target: str) -> str:
    """Normalise a target to a bare host.

    A user pastes `https://acme.com/path?x=1`; the engine needs `acme.com`. Stripping here
    (rather than in the engine) means the same normalisation applies to the scope check and to
    the stored run target, so what is recorded is what was scanned.
    """
    text = (target or "").strip()
    for prefix in ("https://", "http://"):
        if text.lower().startswith(prefix):
            text = text[len(prefix):]
    return text.split("/")[0].split("?")[0].split("#")[0].strip().rstrip(".")


def _finding_payload(f: models.ScanFinding) -> Dict[str, Any]:
    def _json_field(name: str, fallback: Any) -> Any:
        raw = getattr(f, name, None)
        if raw in (None, ""):
            return fallback
        try:
            return json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            return fallback

    return {
        "id": f.id,
        "template_id": f.template_id,
        "name": f.name,
        "severity": f.severity,
        "matched_at": f.matched_at,
        "host": f.host,
        "description": f.description,
        "cve_ids": json.loads(f.cve_ids or "[]"),
        "cwe_ids": json.loads(f.cwe_ids or "[]"),
        "cvss_score": f.cvss_score,
        "extracted": json.loads(getattr(f, "extracted", "[]") or "[]"),
        "tags": json.loads(getattr(f, "tags", "[]") or "[]"),
        "evidence": _json_field("evidence", {}),
        "remediation": getattr(f, "remediation", "") or "",
        "promoted_risk_id": getattr(f, "promoted_risk_id", "") or "",
        "first_seen": f.first_seen.isoformat() if getattr(f, "first_seen", None) else None,
        "last_seen": f.last_seen.isoformat() if getattr(f, "last_seen", None) else None,
        "status": getattr(f, "status", "open"),
    }


def _run_payload(run: models.ScanRun, findings: List[models.ScanFinding]) -> Dict[str, Any]:
    return {
        "id": run.id,
        "workspace_id": run.client_id,
        "target": run.target,
        "engine": ka3kou3.ENGINE_NAME,
        "engine_version": run.engine_version,
        "profile_id": getattr(run, "profile_id", "full-web-api") or "full-web-api",
        "available": run.available,
        "duration_seconds": run.duration_seconds,
        "templates_executed": run.templates_executed,
        "requests_made": run.requests_made,
        "counts": json.loads(run.counts or "{}"),
        "errors": json.loads(run.errors or "[]"),
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "findings": [_finding_payload(f) for f in findings],
    }


def _run_findings(db: Session, principal: Principal, run_id: str) -> List[models.ScanFinding]:
    return list(
        db.execute(
            select(models.ScanFinding).where(
                models.ScanFinding.scan_run_id == run_id,
                models.ScanFinding.tenant_id == principal.tenant_id,
            )
        ).scalars().all()
    )


# ─────────────────────────────────────────────────────────────── accounting
#
# One finding is upserted on (client_id, fingerprint). `first_seen` is preserved so a
# reappearing issue is a REGRESSION rather than a new item, and `last_seen` moves so the
# register shows what is still live. Without the split, every scan either duplicates rows or
# hides the fact that a fixed issue came back.


def _upsert_finding(db: Session, principal: Principal, client_id: str, run_id: str,
                    finding: Any, engine: str) -> bool:
    fingerprint = getattr(finding, "fingerprint", "") or ""
    if not fingerprint:
        return False

    existing = db.execute(
        select(models.ScanFinding).where(
            models.ScanFinding.client_id == client_id,
            models.ScanFinding.fingerprint == fingerprint,
        )
    ).scalars().first()

    now = models._now()
    tags = list(getattr(finding, "tags", ()) or ())
    tags = [t for t in tags if not str(t).startswith("engine:")] + ["engine:" + engine]
    evidence_json = json.dumps(getattr(finding, "evidence", {}) or {})
    remediation = str(getattr(finding, "remediation", "") or "")

    if existing is not None:
        existing.last_seen = now
        existing.severity = getattr(finding, "severity", existing.severity)
        existing.scan_run_id = run_id
        existing.tags = json.dumps(tags)
        existing.evidence = evidence_json
        existing.remediation = remediation
        return False

    db.add(models.ScanFinding(
        tenant_id=principal.tenant_id,
        client_id=client_id,
        scan_run_id=run_id,
        fingerprint=fingerprint,
        template_id=getattr(finding, "template_id", "") or "",
        name=getattr(finding, "name", "") or "",
        severity=getattr(finding, "severity", "unknown") or "unknown",
        matched_at=getattr(finding, "matched_at", "") or "",
        host=getattr(finding, "host", "") or "",
        description=getattr(finding, "description", "") or "",
        cve_ids=json.dumps(list(getattr(finding, "cve_ids", ()) or ())),
        cwe_ids=json.dumps(list(getattr(finding, "cwe_ids", ()) or ())),
        cvss_score=getattr(finding, "cvss", None),
        evidence=evidence_json,
        remediation=remediation,
        tags=json.dumps(tags),
        first_seen=now,
        last_seen=now,
    ))
    return True


# ────────────────────────────────────────────────────────────── endpoints


@router.get("/status")
def scanner_status(principal: Principal = Depends(get_principal)):
    """Engine identity and corpus counts. Always available: the engine ships with us."""
    _ = principal
    stats = ka3kou3.corpus_stats()
    return {
        **ka3kou3.engine_status(),
        "corpus": {
            "count": stats.get("count", 0),
            "by_severity": stats.get("by_severity", {}),
            "by_category": stats.get("by_category", {}),
            "problems": stats.get("problems", []),
            "integrity": stats.get("corpus_integrity", ""),
        },
    }


@router.get("/templates")
def list_templates(
    severity: str = "",
    tags: str = "",
    q: str = "",
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Built-in corpus plus this tenant's custom templates.

    The two are returned separately as well as combined: a customer must be able to tell
    which checks are ours and which are theirs, because a custom check that fails is their
    problem to debug and ours to explain.
    """
    builtin = ka3kou3.list_templates(
        tags=[t for t in tags.split(",") if t.strip()] or None,
        severity=severity or None,
        search=q,
    )
    custom = list(
        db.execute(
            select(models.CustomTemplate).where(
                models.CustomTemplate.tenant_id == principal.tenant_id
            )
        ).scalars().all()
    )
    custom_rows = [
        {
            "id": c.template_id,
            "name": c.name,
            "severity": c.severity,
            "tags": json.loads(c.tags or "[]"),
            "enabled": c.enabled,
            "source": "custom",
            "safety": "read_only",
        }
        for c in custom
    ]
    if severity:
        custom_rows = [c for c in custom_rows if c["severity"] == severity.lower()]
    if q:
        needle = q.lower()
        custom_rows = [
            c for c in custom_rows if needle in (c["id"] + " " + c["name"]).lower()
        ]

    return {
        "templates": builtin + custom_rows,
        "builtin_count": len(builtin),
        "custom_count": len(custom_rows),
        "total_count": len(builtin) + len(custom_rows),
    }


@router.post("/templates", status_code=201)
def create_template(
    body: TemplateIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Create or update a custom detection template.

    Validation happens HERE, before the row exists. A template that cannot run must never
    reach the corpus: it would be listed in the picker, selected for a scan, and silently
    match nothing -- which reads as a clean target.
    """
    try:
        compiled = ka3kou3.validate_template(body.body)
    except ka3kou3.Ka3kou3TemplateError as exc:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            {"message": "template is not valid", "problems": [str(exc)]},
        ) from exc

    existing = db.execute(
        select(models.CustomTemplate).where(
            models.CustomTemplate.tenant_id == principal.tenant_id,
            models.CustomTemplate.template_id == compiled.id,
        )
    ).scalars().first()

    if existing is not None:
        existing.body = body.body
        existing.name = compiled.name
        existing.severity = compiled.severity
        existing.tags = json.dumps(list(getattr(compiled, "tags", ()) or ()))
        rec, created = existing, False
    else:
        rec = models.CustomTemplate(
            tenant_id=principal.tenant_id,
            template_id=compiled.id,
            name=compiled.name,
            severity=compiled.severity,
            tags=json.dumps(list(getattr(compiled, "tags", ()) or ())),
            body=body.body,
            enabled=True,
            created_by=principal.user.email,
        )
        db.add(rec)
        db.flush()
        created = True

    audit(db, principal, "ka3kou3.template.saved", "custom_template", rec.id,
          {"template_id": compiled.id, "created": created}, request)
    db.commit()

    return {
        "id": rec.template_id,
        "name": rec.name,
        "severity": rec.severity,
        "created": created,
        "source": "custom",
    }


def _resolve_scan_templates(body: ScanIn) -> List[Any]:
    """Resolve the requested profile and optional custom filters against the safe corpus.

    The profile is always intersected with explicit template IDs/tags. Unknown profiles and
    empty results are errors, never silent fallbacks to the full corpus or a clean scan.
    """
    templates = ka3kou3.select_templates(body.template_ids or None, body.tags or None)
    selected = ka3kou3_engine.select_by_profile(templates, body.profile_id)
    ka3kou3_engine.assert_selection_non_empty(selected, body.profile_id)
    return selected


@router.post("/scan", status_code=201)
def run_scan(
    body: ScanIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Run Ka3kou3 against one target.

    SCOPE IS CHECKED BEFORE ANY TEMPLATE RUNS. `ssrf.validate_hostname` refuses loopback,
    link-local and private ranges, and the engine pins the resolved address so a rebind
    between check and connect cannot move the scan. A refused target is a 400, not an empty
    finding list -- "clean" and "never ran" must never look the same in a security product.
    """
    client = _workspace(db, principal, body.workspace_id)
    host = _split_host(body.target)
    if not host:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "a target host is required")

    try:
        ssrf.validate_hostname(host)
    except ssrf.SSRFBlocked as exc:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "target refused: %s" % exc,
        ) from exc

    try:
        templates = _resolve_scan_templates(body)
    except ka3kou3.Ka3kou3Error as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc

    # ---- 2g: AUTHORIZATION GATE ----------------------------------------------------
    # ORDERING: LAST, after SSRF and after template selection.
    #
    # This was originally placed before the SSRF check, which made an internal target answer
    # "authorization not confirmed" (403) instead of "target refused" (400) -- telling the
    # operator the wrong thing about the wrong problem, and inviting them to go and confirm
    # authorization for a loopback address. Authorization is the LEAST specific gate (it applies
    # to every target), so it must answer last. The two tests that caught this are
    # test_scanning_an_internal_target_is_refused and test_scan_with_an_unknown_template_id_is_refused.
    #
    # WHAT IT ADDS: sending attack traffic at a host nobody authorized is unauthorized access, so
    # this is a REFUSAL. Scope is MATCHED against the recorded authorization, not merely checked
    # for a boolean: authorizing staging.acme.ma does not authorize acme.ma.
    from ..scan_authorization import authorizes

    permitted, why = authorizes(client, host)
    if not permitted:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "active scanning refused: %s. Record the authorization on this workspace "
            "before launching a scan." % why,
        )

    from ..throttle import ThrottleUnavailable, check_scan_start
    try:
        retry_after = check_scan_start(principal.tenant_id)
    except ThrottleUnavailable as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "scan rate-limit storage is unavailable",
            headers={"Retry-After": "60"},
        ) from exc
    if retry_after is not None:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "scan launch limit reached; retry after the advertised delay",
            headers={"Retry-After": str(retry_after)},
        )

    from ..routers import billing as billing_router
    plan_id, _plan_source = billing_service.plan_for_tenant(db, principal.tenant_id)
    plan = billing_router.PLANS_BY_ID.get(
        plan_id, billing_router.PLANS_BY_ID[billing_router.DEFAULT_PLAN_ID]
    )
    try:
        scans_used = entitlements.monthly_scan_usage(db, models, principal.tenant_id)
    except entitlements.UsageCountUnavailable as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "scan quota usage could not be verified",
            headers={"Retry-After": "60"},
        ) from exc
    scan_entitlement = entitlements.build_entitlements(
        plan, {"scans_per_month": scans_used}
    )["scans_per_month"]
    _quota_allowed, quota_message = scan_entitlement.check_can_add(1)

    started = time.monotonic()
    try:
        result = ka3kou3.scan(
            host,
            templates,
            rate_limit_rps=body.rate_limit_rps,
            wall_clock_budget_s=body.wall_clock_budget_s,
            request_timeout_s=body.request_timeout_s,
        )
    except ka3kou3.Ka3kou3TargetError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except ka3kou3.Ka3kou3Error as exc:            # pragma: no cover - defensive
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    elapsed = time.monotonic() - started

    run = models.ScanRun(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        target=getattr(result, "asset", host) or host,
        engine_version="%s %s" % (ka3kou3.ENGINE_NAME, ka3kou3.ENGINE_VERSION),
        profile_id=body.profile_id,
        available=True,
        exit_code=0,
        duration_seconds=elapsed,
        templates_executed=len(getattr(result, "checked", []) or []),
        requests_made=getattr(result, "requests_made", 0),
        counts=json.dumps(getattr(result, "counts", lambda: {})()),
        errors=json.dumps(getattr(result, "errors", []) or []),
        created_by=principal.user.email,
    )
    db.add(run)
    db.flush()

    new_count = 0
    for finding in getattr(result, "findings", []) or []:
        if _upsert_finding(db, principal, client.id, run.id, finding, ka3kou3.ENGINE_NAME):
            new_count += 1

    audit(db, principal, "ka3kou3.scan.completed", "scan_run", run.id,
          {"target": run.target, "findings": len(getattr(result, "findings", []) or []),
           "new": new_count}, request)
    db.commit()

    rows = _run_findings(db, principal, run.id)
    return {
        **_run_payload(run, rows),
        "new_findings": new_count,
        "quota_warning": quota_message or None,
    }


@router.get("/runs")
def list_runs(
    workspace_id: str = Query(default=""),
    limit: int = Query(default=25, ge=1, le=100),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Recent runs for this tenant, newest first."""
    stmt = select(models.ScanRun).where(models.ScanRun.tenant_id == principal.tenant_id)
    if workspace_id:
        client = _workspace(db, principal, workspace_id)
        stmt = stmt.where(models.ScanRun.client_id == client.id)
    rows = list(
        db.execute(stmt.order_by(models.ScanRun.started_at.desc()).limit(limit)).scalars().all()
    )
    return {
        "runs": [
            {
                "id": r.id,
                "workspace_id": r.client_id,
                "target": r.target,
                "engine_version": r.engine_version,
                "templates_executed": r.templates_executed,
                "counts": json.loads(r.counts or "{}"),
                "errors": json.loads(r.errors or "[]"),
                "duration_seconds": r.duration_seconds,
                "started_at": r.started_at.isoformat() if r.started_at else None,
            }
            for r in rows
        ],
        "count": len(rows),
    }


@router.get("/runs/{run_id}")
def get_run(
    run_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    run = db.execute(
        select(models.ScanRun).where(
            models.ScanRun.id == run_id,
            models.ScanRun.tenant_id == principal.tenant_id,
        )
    ).scalars().first()
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    return _run_payload(run, _run_findings(db, principal, run.id))


@router.post("/findings/{finding_id}/promote-risk", status_code=201)
def promote_to_risk(
    finding_id: str,
    body: PromoteIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Turn a detection into a Risk Register entry, carrying its evidence.

    WHY THIS IS ONE CLICK AND NOT AUTOMATIC
    A scan result is an OBSERVATION; a risk is a JUDGEMENT about consequence and likelihood.
    Promoting automatically would let a scanner fill the register with rows no one assessed,
    which is exactly the "silent compliance" this product forbids. This endpoint does the
    paperwork, not the thinking: it seeds likelihood/impact and copies the evidence, and a
    human adjusts them.

    IDEMPOTENT BY CONSTRUCTION: the created risk id is recorded on the finding, so a second
    click returns the existing risk rather than filing a duplicate.
    """
    finding = db.execute(
        select(models.ScanFinding).where(
            models.ScanFinding.id == finding_id,
            models.ScanFinding.tenant_id == principal.tenant_id,
        )
    ).scalars().first()
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")

    already = getattr(finding, "promoted_risk_id", "") or ""
    if already:
        return {"risk_id": already, "created": False, "detail": "already in the risk register"}

    from .product import RiskIn, create_risk

    severity_to_impact = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    payload = RiskIn(
        title=(body.title or finding.name or finding.template_id or "Scanner finding")[:255],
        description=(
            "%s\n\nDetected by Ka3kou3 template %s at %s."
            % (finding.description or "", finding.template_id, finding.matched_at or finding.host)
        ),
        category="technical",
        likelihood=body.likelihood,
        impact=body.impact or severity_to_impact.get((finding.severity or "").lower(), 3),
        owner=body.owner,
        status="open",
    )

    class _Synth:
        """Minimum the risk handler touches on `request` (it reads .client for the IP)."""
        headers = {"x-ka3kou3-promote": "1"}
        method = "POST"

        class client:                      # noqa: N801 - mirrors Starlette's attribute
            host = "ka3kou3"

        class url:                         # noqa: N801
            path = "/ka3kou3/promote"

    created = create_risk(payload, _Synth(), principal, db)
    risk_id = str(getattr(created, "id", "") or (created or {}).get("id", ""))

    finding.promoted_risk_id = risk_id
    audit(db, principal, "ka3kou3.finding.promoted", "scan_finding", finding.id,
          {"risk_id": risk_id, "severity": finding.severity}, request)
    db.commit()

    return {"risk_id": risk_id, "created": True, "severity": finding.severity}
