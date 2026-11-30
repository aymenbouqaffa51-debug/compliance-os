"""Client workspaces, frameworks, control state, scoring and evidence."""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
from dataclasses import replace

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from compliance_os import registry, scoring
from compliance_os.models import Client as CoreClient, STATES

from .. import billing_service, entitlements, models, schemas, reconcile_service, readiness_service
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
from . import billing


def _count_rows(db: Session, model, tenant_id: str) -> int:
    """Count rows for one tenant. Used by the plan gate on create."""
    from sqlalchemy import func as _func

    return int(
        db.execute(
            select(_func.count()).select_from(model).where(model.tenant_id == tenant_id)
        ).scalar()
        or 0
    )


router = APIRouter(prefix="/api", tags=["clients"])


def _domain_of(rec) -> str:
    """Read the scan target out of the footprint JSON blob."""
    try:
        return (json.loads(rec.footprint or "{}") or {}).get("domain", "") or ""
    except Exception:
        return ""


_FOOTPRINT_STR = (
    "domain", "if_number", "address", "contact_name", "contact_email",
    "hosting_region", "hosting_country", "engagement", "signatory_title", "notes",
)
_FOOTPRINT_BOOL = (
    "handles_personal_data", "handles_sensitive_data", "handles_cin",
    "is_public_entity", "is_iiv", "hosts_within_morocco", "has_cloud",
    "has_source_code", "has_employees", "transfers_abroad",
    "offers_to_eu_without_establishment", "processes_children_data",
    "is_joint_controller", "is_group_with_binding_corporate_rules",
)


def _bounded_snapshot_value(value, depth: int = 0):
    """Bound collector values before they are returned to an interactive client."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:2000]
    if depth >= 4:
        return "[nested value omitted]"
    if isinstance(value, list):
        bounded = [_bounded_snapshot_value(item, depth + 1) for item in value[:25]]
        if len(value) > 25:
            bounded.append("[%d additional items omitted]" % (len(value) - 25))
        return bounded
    if isinstance(value, dict):
        items = list(value.items())
        bounded = {
            str(key)[:80]: _bounded_snapshot_value(item, depth + 1)
            for key, item in items[:30]
        }
        if len(items) > 30:
            bounded["_truncated"] = "%d additional fields omitted" % (len(items) - 30)
        return bounded
    return str(value)[:1000]


def _monitor_evidence_projection(record: models.EvidenceRecord) -> dict:
    """Return only a redacted, hash-verified monitor snapshot to the evidence UI.

    Evidence metadata is deliberately not a general-purpose JSON export. Only rows
    created by the collector evidence pipeline qualify; the snapshot digest is
    re-computed before returning any observed values. A tampered/malformed snapshot
    is signalled but never displayed as trusted evidence.
    """
    if not str(record.source or "").startswith("monitor:"):
        return {}
    try:
        envelope = json.loads(record.meta or "{}")
        snapshot = envelope.get("snapshot") if isinstance(envelope, dict) else None
        if not isinstance(snapshot, dict) or snapshot.get("schema") != "kratossec.monitor-evidence.v1":
            return {"snapshot_verified": False}
        canonical = json.dumps(
            snapshot, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str
        )
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        expected = str(envelope.get("snapshot_sha256") or "")
        verified = bool(expected and digest == expected and digest == str(record.sha256 or ""))
        if not verified:
            return {"snapshot_sha256": expected or None, "snapshot_verified": False}

        # Tenant/client identifiers and redaction internals are not needed by the UI.
        allowed = (
            "check_id", "source", "title", "outcome", "severity", "observed",
            "expected", "operator", "message", "collected_at", "drift", "remediation",
        )
        projected = {
            key: _bounded_snapshot_value(snapshot.get(key))
            for key in allowed if key in snapshot
        }
        return {
            "monitor_snapshot": projected,
            "snapshot_sha256": digest,
            "snapshot_verified": True,
        }
    except (TypeError, ValueError, AttributeError):
        return {"snapshot_verified": False}


def _client_out(rec: models.ClientRecord) -> schemas.ClientOut:
    """Project a ClientRecord into ClientOut, columns *and* footprint.

    Gate facts are stored in the footprint JSON blob rather than as columns, so a
    serializer that only reads columns silently drops every fact the assessment
    engine depends on. Defaults mirror compliance_os.models.Client exactly, so a
    client created before a field existed reads back the same value the engine
    would use.
    """
    try:
        facts = json.loads(rec.footprint or "{}") or {}
    except Exception:
        facts = {}

    core = CoreClient.from_dict({**facts, "slug": rec.slug,
                                 "legal_name": rec.legal_name})

    kwargs: dict = {
        "id": rec.id,
        "slug": rec.slug,
        "legal_name": rec.legal_name,
        "sector": rec.sector,
        "headcount": rec.headcount,
        "rc": rec.rc,
        "ice": rec.ice,
        "domain": facts.get("domain", "") or "",
        "created_at": rec.created_at.isoformat(),
    }
    for name in _FOOTPRINT_STR:
        if name == "domain":
            continue
        kwargs[name] = str(facts.get(name, ""))
    for name in _FOOTPRINT_BOOL:
        # Read through the resolved core client so an absent key reports the same
        # default the assessment engine would apply, never a hard-coded one here.
        kwargs[name] = bool(getattr(core, name))
    kwargs["export_markets"] = list(getattr(core, "export_markets", []) or [])
    return schemas.ClientOut(**kwargs)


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


def _load_core_assessment(db: Session, client: models.ClientRecord, framework_id: str):
    from compliance_os.models import Assessment
    a = Assessment(client_slug=client.slug, framework_id=framework_id)
    rows = db.execute(
        select(models.ControlState).where(
            models.ControlState.tenant_id == client.tenant_id,
            models.ControlState.client_id == client.id,
            models.ControlState.framework_id == framework_id,
        )
    ).scalars().all()
    for r in rows:
        row = a.row(r.control_id)
        row.state = r.state
        row.notes = r.notes
        row.owner = r.owner
        row.due = r.due
        evs = db.execute(
            select(models.EvidenceRecord).where(
                models.EvidenceRecord.tenant_id == client.tenant_id,
                models.EvidenceRecord.client_id == client.id,
                models.EvidenceRecord.framework_id == framework_id,
                models.EvidenceRecord.control_id == r.control_id,
            )
        ).scalars().all()
        from compliance_os.models import EvidenceItem
        for e in evs:
            row.evidence.append(EvidenceItem(
                kind=e.kind, summary=e.summary, source=e.source,
                sha256=e.sha256, collector=e.collector,
                collected_at=e.collected_at.isoformat() if e.collected_at else "",
            ))
    return a


# ------------------------------------------------------------------ frameworks
def _framework_meta(fid: str, fw) -> dict:
    """Read the catalogue metadata straight off the framework's YAML.

    ``registry.load_framework`` returns a typed Framework that only models the
    assessment fields. The catalogue fields (category, granularity, ...) are
    authoring metadata, so they are read from the same file the registry parsed
    rather than being guessed or hard-coded in the API layer.
    """
    import pathlib as _pathlib

    import yaml as _yaml

    raw: dict = {}
    path = _pathlib.Path(registry.FRAMEWORK_DIR) / f"{fid}.yaml"
    try:
        raw = _yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:
        raw = {}

    authority = str(raw.get("authority") or "")
    region = str(raw.get("region") or "").strip().lower()
    if not region:
        signal = f"{authority} {fid}".lower()
        if any(token in signal for token in ("dgssi", "cndp", "morocco", "maroc", "loi-0")):
            region = "morocco"
        elif any(token in signal for token in ("european union", "union européenne", "parlement et conseil", "enisa")):
            region = "eu"
        elif any(token in signal for token in ("nist", "aicpa", "fedramp", "new york", "fbi", "u.s.", "cisa", "ftc", "sec ")):
            region = "us"
        elif any(token in signal for token in ("apra", "acsc", "ncsc", "mas ", "uae", "saudi", "singapore", "australia")):
            region = "regional"
        else:
            region = "global"
    controls = raw.get("controls") or []
    catalogue_type = str(raw.get("catalogue_type") or ("curated" if controls else "reference"))
    if catalogue_type not in {"curated", "reference"}:
        catalogue_type = "reference"

    return {
        "category": str(raw.get("category") or ""),
        "description": str(raw.get("description") or ""),
        "authority": authority,
        "granularity": str(raw.get("granularity") or ""),
        "coverage_note": str(raw.get("coverage_note") or ""),
        "custom": bool(raw.get("custom") or False),
        "disclaimer": str(raw.get("disclaimer") or ""),
        "region": region,
        "catalogue_type": catalogue_type,
        "sector": str(raw.get("sector") or raw.get("category") or ""),
        "source_url": str(raw.get("source_url") or ""),
    }


@router.get("/frameworks", response_model=list[schemas.FrameworkOut])
def list_frameworks(principal: Principal = Depends(get_principal)):
    out = []
    for fid in registry.healthy_framework_ids():
        fw = registry.load_framework(fid)
        out.append(schemas.FrameworkOut(
            id=fw.id, name=fw.name, version=fw.version, locale=fw.locale,
            control_count=len(fw.controls),
            **_framework_meta(fid, fw),
        ))
    # Stable, buyer-facing order: category first, then name.
    order = {"security": 0, "privacy": 1, "ai": 2, "government": 3,
             "financial": 4, "other": 5, "": 6}
    out.sort(key=lambda f: (order.get(f.category, 6), f.name))
    return out


@router.get("/frameworks/{fid}", response_model=schemas.FrameworkDetailOut)
def get_framework(fid: str, principal: Principal = Depends(get_principal)):
    """One framework with its metadata and full control list.

    Kept separate from ``/frameworks`` because the catalogue drawer needs the
    controls inline; making the list endpoint return every control of all catalogue
    entries would move every control row on every page load.
    """
    try:
        fw = registry.load_framework(fid)
    except registry.ComplianceError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc))
    controls = [
        schemas.ControlOut(
            id=c.id, title=c.title, ref=c.ref, theme=c.theme,
            objective=c.objective, weight=c.weight,
            applicability=c.applicability, condition=c.condition,
            evidence=c.evidence, maps_to=c.maps_to,
        )
        for c in fw.controls
    ]
    return schemas.FrameworkDetailOut(
        id=fw.id, name=fw.name, version=fw.version, locale=fw.locale,
        control_count=len(fw.controls), controls=controls,
        **_framework_meta(fid, fw),
    )


@router.get("/frameworks/{fid}/controls", response_model=list[schemas.ControlOut])
def list_controls(fid: str, principal: Principal = Depends(get_principal)):
    try:
        fw = registry.load_framework(fid)
    except registry.ComplianceError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc))
    return [
        schemas.ControlOut(
            id=c.id, title=c.title, ref=c.ref, theme=c.theme,
            objective=c.objective, weight=c.weight,
            applicability=c.applicability, condition=c.condition,
            evidence=c.evidence, maps_to=c.maps_to,
        ) for c in fw.controls
    ]


# --------------------------------------------------------------------- clients
@router.post("/clients", response_model=schemas.ClientOut, status_code=201)
def create_client(
    body: schemas.ClientIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    slug = registry.slugify(body.slug or body.legal_name)
    try:
        registry.validate_slug(slug)
    except registry.ComplianceError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    # PLAN ENFORCEMENT, at last.
    #
    # The billing router has always reported used/limit for client workspaces, but
    # nothing read those numbers before writing, so a plan's client count was
    # decorative: a tenant on a 20-client plan could create 200 and the only visible
    # effect was a progress bar at 100%. A limit that is only rendered is a pricing
    # suggestion, not a control.
    #
    # Enforced here rather than in a decorator so it is visible in the handler and
    # cannot be lost by refactoring.
    # The plan is the SUBSCRIPTION's, not a constant. Before Phase 1 this read
    # `billing.DEFAULT_PLAN_ID` unconditionally, which made every tenant's client limit
    # whatever the default tier allowed -- so a tenant who paid for Scale could not
    # create an 11th workspace, and a tenant who paid for nothing could create 3.
    _plan_id, _plan_source = billing_service.plan_for_tenant(db, principal.tenant_id)
    _plan = billing.PLANS_BY_ID.get(_plan_id, billing.PLANS_BY_ID[billing.DEFAULT_PLAN_ID])
    _usage = {
        "clients": _count_rows(db, models.ClientRecord, principal.tenant_id),
    }
    _ents = entitlements.build_entitlements(_plan, _usage)
    _allowed, _reason = entitlements.require_capacity(_ents, "clients", 1)
    if not _allowed:
        raise HTTPException(status.HTTP_409_CONFLICT, _reason)

    dup = db.execute(
        select(models.ClientRecord).where(
            models.ClientRecord.tenant_id == principal.tenant_id,
            models.ClientRecord.slug == slug,
        )
    ).scalars().first()
    if dup:
        raise HTTPException(status.HTTP_409_CONFLICT, "client slug already exists")

    facts = body.model_dump()
    facts.pop("slug", None)

    # Normalise the scan target: a pasted URL becomes a bare hostname.
    raw_domain = str(facts.get("domain") or "").strip().lower()
    if raw_domain.startswith(("http://", "https://")):
        raw_domain = raw_domain.split("://", 1)[1]
    raw_domain = raw_domain.split("/", 1)[0].split("?", 1)[0]
    facts["domain"] = raw_domain
    rec = models.ClientRecord(
        tenant_id=principal.tenant_id,
        slug=slug,
        legal_name=body.legal_name,
        sector=body.sector,
        headcount=body.headcount,
        rc=body.rc,
        ice=body.ice,
        footprint=json.dumps(facts),
    )
    db.add(rec)
    db.flush()
    db.add(models.WorkspaceMembership(
        tenant_id=principal.tenant_id,
        client_id=rec.id,
        user_id=principal.user.id,
        role="admin" if principal.role in {models.ROLE_PLATFORM_ADMIN, models.ROLE_CLIENT_ADMIN} else "compliance_manager",
    ))
    audit(db, principal, "client.create", "client", rec.id, {"slug": slug}, request)
    db.commit()
    return _client_out(rec)


@router.get("/clients", response_model=list[schemas.ClientOut])
def list_clients(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    membership_client_ids = db.execute(
        select(models.WorkspaceMembership.client_id).where(
            models.WorkspaceMembership.tenant_id == principal.tenant_id,
            models.WorkspaceMembership.user_id == principal.user.id,
            models.WorkspaceMembership.is_active.is_(True),
        )
    ).scalars().all()
    statement = select(models.ClientRecord).where(
        models.ClientRecord.tenant_id == principal.tenant_id
    )
    if membership_client_ids:
        statement = statement.where(models.ClientRecord.id.in_(membership_client_ids))
    else:
        has_memberships = db.execute(
            select(models.WorkspaceMembership.id).where(
                models.WorkspaceMembership.tenant_id == principal.tenant_id
            ).limit(1)
        ).scalar_one_or_none()
        if has_memberships is not None:
            return []
    rows = db.execute(statement.order_by(models.ClientRecord.created_at.desc())).scalars().all()
    return [_client_out(r) for r in rows]


@router.patch("/clients/{client_id}", response_model=schemas.ClientOut)
def update_client(
    client_id: str,
    body: schemas.ClientUpdateIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Partial update. Lets the UI attach a scan domain after creation."""
    rec = get_client_or_404(db, principal, client_id)

    facts = {}
    try:
        facts = json.loads(rec.footprint or "{}")
    except Exception:
        facts = {}

    data = body.model_dump(exclude_unset=True)

    # Column-backed fields
    for field in ("legal_name", "sector", "headcount", "rc", "ice"):
        if field in data and data[field] is not None:
            setattr(rec, field, data[field])

    # Footprint-backed fields
    for field, value in data.items():
        if field in ("legal_name", "sector", "headcount", "rc", "ice"):
            continue
        if value is None:
            continue
        facts[field] = value

    # Normalise the domain: strip a scheme/path the user may have pasted.
    if "domain" in data and data["domain"] is not None:
        raw = str(data["domain"]).strip().lower()
        if raw.startswith(("http://", "https://")):
            raw = raw.split("://", 1)[1]
        raw = raw.split("/", 1)[0].split("?", 1)[0]
        facts["domain"] = raw

    rec.footprint = json.dumps(facts)
    audit(db, principal, "client.update", "client", rec.id,
          {"fields": sorted(data.keys())}, request)
    db.commit()

    return _client_out(rec)


@router.get("/clients/{client_id}/framework-selection")
def get_framework_selection(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Read the client's declared assessment scope without changing control state."""
    client = get_client_or_404(db, principal, client_id)
    existing = db.execute(
        select(models.ControlState.framework_id)
        .where(
            models.ControlState.tenant_id == principal.tenant_id,
            models.ControlState.client_id == client.id,
        )
        .distinct()
    ).scalars().all()
    scope = reconcile_service.resolve_framework_scope(client, db, existing)
    return {
        "client_id": client.id,
        "framework_ids": scope["framework_ids"],
        "scope_source": scope["source"],
        "scope_is_legacy": scope["is_legacy"],
        "catalogue_framework_count": scope["catalogue_framework_count"],
    }


@router.put("/clients/{client_id}/framework-selection")
def update_framework_selection(
    client_id: str,
    body: schemas.FrameworkSelectionIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Declare the curated framework scope for future reconciliation runs.

    This writes onboarding metadata only. It does not create ControlState rows or
    change readiness; the explicit reconcile action remains the commit boundary.
    """
    client = get_client_or_404(db, principal, client_id)
    # The catalogue includes reference-only publications with zero controls. They
    # remain discoverable in the catalogue but cannot be activated for scoring.
    available = {
        fid for fid in registry.healthy_framework_ids()
        if registry.load_framework(fid).controls
    }
    unknown = [fid for fid in body.framework_ids if fid not in available]
    if unknown:
        raise HTTPException(
            # starlette 0.38.6 (the pinned version) has no HTTP_422_UNPROCESSABLE_CONTENT;
            # that alias arrived later. Referencing it raised AttributeError at REQUEST
            # time, so selecting an unsupported framework answered 500 with a stack trace
            # instead of a 422 naming the offending ids.
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            {"message": "Only supported assessment frameworks can be selected", "unknown": unknown},
        )

    try:
        allowed, reason = entitlements.frameworks_gate(db, principal.tenant_id, body.framework_ids)
    except entitlements.UsageCountUnavailable as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "framework usage could not be verified; retry shortly",
            headers={"Retry-After": "60"},
        ) from exc
    if not allowed:
        raise HTTPException(status.HTTP_409_CONFLICT, reason)

    try:
        facts = json.loads(client.footprint or "{}")
        if not isinstance(facts, dict):
            facts = {}
    except (TypeError, ValueError):
        facts = {}
    onboarding = facts.get("onboarding")
    if not isinstance(onboarding, dict):
        onboarding = {}
    onboarding["declared_frameworks"] = list(body.framework_ids)
    onboarding["updated_by"] = principal.user.email
    onboarding["updated_at"] = _dt.datetime.now(_dt.timezone.utc).isoformat()
    facts["onboarding"] = onboarding
    client.footprint = json.dumps(facts)

    audit(db, principal, "client.framework_scope.update", "client", client.id,
          {"framework_ids": list(body.framework_ids)}, request)
    db.commit()
    return {"client_id": client.id, "framework_ids": list(body.framework_ids)}


@router.get("/clients/{client_id}", response_model=schemas.ClientOut)
def get_client(client_id: str, principal: Principal = Depends(get_principal),
               db: Session = Depends(get_db)):
    r = get_client_or_404(db, principal, client_id)
    return _client_out(r)


# ------------------------------------------------------------------ controls
@router.get("/clients/{client_id}/frameworks/{fid}/state", response_model=list[schemas.ControlStateOut])
def get_states(client_id: str, fid: str, principal: Principal = Depends(get_principal),
               db: Session = Depends(get_db)):
    """Every control in the framework, resolved against this client's facts.

    Returns one row per control in the framework, not only the rows that already
    have stored state. A freshly created client has no stored state at all; if we
    returned only what exists, the framework would render empty and the dashboard
    would show zero work when the truth is "all of it is outstanding".

    Each row carries `applies` and `reason` from the same engine that computes the
    score, so the UI can show a justified exclusion differently from a gap.
    """
    client = get_client_or_404(db, principal, client_id)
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
    except registry.ComplianceError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc))

    if workspace_role(db, principal, client.id) == "employee":
        assigned = workspace_assignments(db, principal, client.id)["controls"]
        fw = replace(fw, controls=[control for control in fw.controls if control.id in assigned])

    core = _to_core(client)
    signals_available = True
    try:
        claims_by_control = reconcile_service.gather_claims(client, db, principal.tenant_id)
    except Exception:
        claims_by_control = {}
        signals_available = False

    stored = {
        r.control_id: r
        for r in db.execute(
            select(models.ControlState).where(
                models.ControlState.tenant_id == principal.tenant_id,
                models.ControlState.client_id == client.id,
                models.ControlState.framework_id == fid,
            )
        ).scalars().all()
    }

    evidence_counts: dict[str, int] = {}
    for ev in db.execute(
        select(models.EvidenceRecord).where(
            models.EvidenceRecord.tenant_id == principal.tenant_id,
            models.EvidenceRecord.client_id == client.id,
            models.EvidenceRecord.framework_id == fid,
        )
    ).scalars().all():
        evidence_counts[ev.control_id] = evidence_counts.get(ev.control_id, 0) + 1

    out: list[schemas.ControlStateOut] = []
    for resolved in scoring.resolve(fw, core):
        c = resolved["control"]
        row = stored.get(c.id)
        applies = bool(resolved["applies"])
        if not applies:
            observed_state = "not_applicable"
        elif signals_available:
            from compliance_os import reconcile as reconcile_engine
            observed_state = reconcile_engine.resolve_state(
                claims_by_control.get((fid, c.id), []), "not_assessed", False
            )[0]
        else:
            observed_state = "not_assessed"
        effective_state, human_assessed = reconcile_service.human_assessment_state(applies, row)
        control_claims = claims_by_control.get((fid, c.id), []) if signals_available else []
        score_state = reconcile_service.scored_control_state(applies, row, control_claims, signals_available)
        out.append(schemas.ControlStateOut(
            control_id=c.id,
            framework_id=fid,
            # `state` is the effective posture displayed to customers. Provenance
            # remains explicit: an automated state is never presented as a human sign-off.
            state=score_state,
            state_source=("human" if human_assessed else ("automated" if score_state not in {"not_assessed", "not_applicable"} else "unassessed")),
            observed_state=observed_state,
            score_state=score_state,
            human_assessed=human_assessed,
            signals_available=signals_available,
            notes=((getattr(row, "assessment_notes", None) or "") if row and human_assessed else ""),
            reconciliation_notes=((getattr(row, "notes", None) or "") if row else ""),
            owner=(row.owner if row else ""),
            due=(row.due if row else ""),
            signed_off_by=(row.signed_off_by if row and human_assessed else ""),
            signed_off_at=(row.signed_off_at.isoformat() if row and row.signed_off_at and human_assessed else None),
            updated_at=(row.updated_at.isoformat() if row and row.updated_at else None),
            evidence_count=evidence_counts.get(c.id, 0),
            applies=applies,
            reason=str(resolved["reason"]),
            not_applicable=(effective_state == "not_applicable"),
            ref=c.ref,
            title=c.title,
            theme=c.theme,
            objective=c.objective,
            weight=float(c.weight),
            evidence_expected=list(c.evidence or []),
            maps_to=list(c.maps_to or []),
        ))
    return out


@router.put("/clients/{client_id}/frameworks/{fid}/controls/{control_id}",
            response_model=schemas.ControlStateOut)
def set_state(
    client_id: str, fid: str, control_id: str,
    body: schemas.ControlStateIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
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
    except registry.ComplianceError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc))
    control = fw.by_id(control_id)
    if control is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown control %r" % control_id)
    applicable, applicability_reason = scoring.applicability(fw, control, _to_core(client))
    if not applicable:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "control is not applicable to this client: %s" % applicability_reason,
        )
    from compliance_os.models import STATES
    if body.state not in STATES:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "state must be one of %s" % ", ".join(STATES))
    if body.state == "not_applicable" and not (body.notes or "").strip():
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "a reason is required when a control is marked not applicable",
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
            framework_id=fid, control_id=control_id,
        )
        db.add(row)
    row.state = body.state
    row.assessment_state = body.state
    row.assessment_notes = body.notes
    row.notes = body.notes
    row.owner = body.owner
    row.due = body.due
    row.signed_off_by = principal.user.email
    row.signed_off_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "control.set", "control", "%s/%s" % (fid, control_id),
          {"state": body.state}, request)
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
    score_state = reconcile_service.scored_control_state(
        True, row, claims if signals_available else [], signals_available
    )
    evidence_count = int(db.execute(
        select(func.count(models.EvidenceRecord.id)).where(
            models.EvidenceRecord.tenant_id == principal.tenant_id,
            models.EvidenceRecord.client_id == client.id,
            models.EvidenceRecord.framework_id == fid,
            models.EvidenceRecord.control_id == control_id,
        )
    ).scalar() or 0)
    return schemas.ControlStateOut(
        control_id=row.control_id, framework_id=row.framework_id, state=(row.assessment_state or "not_assessed"),
        observed_state=observed_state, score_state=score_state,
        human_assessed=True, signals_available=signals_available,
        notes=(row.assessment_notes or ""), reconciliation_notes=(row.notes or ""),
        owner=row.owner, due=row.due, signed_off_by=row.signed_off_by,
        signed_off_at=row.signed_off_at.isoformat() if row.signed_off_at else None,
        updated_at=row.updated_at.isoformat() if row.updated_at else None,
        evidence_count=evidence_count, applies=True, reason=applicability_reason,
        not_applicable=(row.assessment_state == "not_applicable"),
    )


# --------------------------------------------------------------------- score
@router.get("/clients/{client_id}/score", response_model=list[schemas.ScoreOut])
def get_score(client_id: str, principal: Principal = Depends(get_principal),
              db: Session = Depends(get_db)):
    """Per-framework scores projected from the same canonical scorer as readiness."""
    client = get_client_or_404(db, principal, client_id)
    summary = readiness_service.build_client_readiness(db, principal, client)
    out = []
    for item in summary["frameworks"]:
        out.append(schemas.ScoreOut(
            framework_id=item["framework_id"],
            framework_name=item["name"],
            pct=item["score_pct"] if item["score_available"] else None,
            verdict=item["verdict"],
            applicable=item["applicable"],
            gaps=item["gap"],
            partials=item["partial"],
            unassessed=item["not_assessed"],
            excluded=item["not_applicable"],
            total=item["total"],
            implemented=item["implemented"],
            score_available=item["score_available"],
            assessed=item["assessed"],
            assessment_coverage_pct=item["assessment_coverage_pct"],
            weight_applicable=item["weight_applicable"],
            weight_earned=item["weight_earned"],
            score_numerator_weight=item["score_numerator_weight"],
            score_denominator_weight=item["score_denominator_weight"],
            scope_total_weight=item["scope_total_weight"],
            score_basis=summary["score_basis"],
            evidence_count=item["evidence_count"],
            controls_with_evidence=item["controls_with_evidence"],
            weight_by_state=item["weight_by_state"],
            assessed_weight=item["assessed_weight"],
            assessment_weight_coverage_pct=item["assessment_weight_coverage_pct"],
            weight_excluded=item["weight_excluded"],
            weight_excluded_by_source=item["weight_excluded_by_source"],
            not_applicable_by_source=item["not_applicable_by_source"],
            score_methodology=item["score_methodology"],
            human_signed_off=item["human_signed_off"],
            awaiting_human_review=item["awaiting_human_review"],
            scope_controls=item["total"],
            scope_source=summary["scope_source"],
            scope_is_legacy=summary["scope_is_legacy"],
            catalogue_framework_count=summary["catalogue_framework_count"],
            automated_observations=item["automated_observations"],
            automated_signal_count=item["automated_signal_count"],
            signals_available=item["signals_available"],
            automated_overrides=item["automated_overrides"],
            assessment_conflicts=item["assessment_conflicts"],
            human_justified_exclusions=item["human_justified_exclusions"],
            observed_by_state=item["observed_by_state"],
            evidence_with_files=item["evidence_with_files"],
            evidence_by_review_state=item["evidence_by_review_state"],
            calculated_at=summary["calculated_at"],
        ))
    return out


# ------------------------------------------------------------------ evidence
@router.post("/clients/{client_id}/frameworks/{fid}/controls/{control_id}/evidence",
             response_model=schemas.EvidenceOut, status_code=201)
def add_evidence(
    client_id: str, fid: str, control_id: str,
    body: schemas.EvidenceIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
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
        framework = registry.load_framework(fid)
    except registry.ComplianceError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc))
    if framework.by_id(control_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown control %r" % control_id)
    digest = hashlib.sha256(
        json.dumps({"summary": body.summary, "source": body.source}, sort_keys=True).encode()
    ).hexdigest()
    now = _dt.datetime.now(_dt.timezone.utc)
    rec = models.EvidenceRecord(
        tenant_id=principal.tenant_id, client_id=client.id,
        control_id=control_id, framework_id=fid, kind=body.kind,
        summary=body.summary, source=body.source, sha256=digest, collector="api",
        meta=json.dumps({"contents_stored": False}),
        review_cadence_days=body.review_cadence_days,
        next_review_at=now + _dt.timedelta(days=body.review_cadence_days),
        expires_at=body.expires_at,
    )
    db.add(rec)
    db.flush()
    audit(db, principal, "evidence.add", "evidence", rec.id,
          {"control": control_id}, request)
    db.commit()
    return schemas.EvidenceOut(
        id=rec.id, framework_id=rec.framework_id or "", control_id=rec.control_id or "",
        kind=rec.kind, summary=rec.summary,
        source=rec.source, sha256=rec.sha256,
        collected_at=rec.collected_at.isoformat(),
        review_cadence_days=rec.review_cadence_days,
        next_review_at=rec.next_review_at.isoformat() if rec.next_review_at else None,
        expires_at=rec.expires_at.isoformat() if rec.expires_at else None,
        review_state=rec.review_state,
    )


@router.get("/clients/{client_id}/evidence", response_model=list[schemas.EvidenceOut])
def list_evidence(client_id: str, principal: Principal = Depends(get_principal),
                  db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    stmt = select(models.EvidenceRecord).where(
        models.EvidenceRecord.tenant_id == principal.tenant_id,
        models.EvidenceRecord.client_id == client.id,
    )
    if workspace_role(db, principal, client.id) == "employee":
        assigned = workspace_assignments(db, principal, client.id)["controls"]
        if not assigned:
            return []
        stmt = stmt.where(models.EvidenceRecord.control_id.in_(assigned))
    rows = db.execute(stmt.order_by(models.EvidenceRecord.collected_at.desc())).scalars().all()
    return [
        schemas.EvidenceOut(
            id=r.id, framework_id=r.framework_id or "", control_id=r.control_id or "",
            kind=r.kind, summary=r.summary,
            source=r.source, sha256=r.sha256,
            collected_at=r.collected_at.isoformat(),
            review_cadence_days=r.review_cadence_days,
            next_review_at=r.next_review_at.isoformat() if r.next_review_at else None,
            expires_at=r.expires_at.isoformat() if r.expires_at else None,
            review_state=r.review_state,
            artifact_filename=r.artifact_filename or None,
            artifact_bytes=r.artifact_bytes or None,
            artifact_content_type=r.artifact_content_type or None,
            artifact_sha256=r.artifact_sha256 or None,
            artifact_version=r.artifact_version or None,
            artifact_uploaded_at=(
                r.artifact_uploaded_at.isoformat() if r.artifact_uploaded_at else None
            ),
            **_monitor_evidence_projection(r),
        ) for r in rows
    ]
