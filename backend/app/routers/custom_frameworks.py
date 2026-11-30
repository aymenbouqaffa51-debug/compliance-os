from __future__ import annotations

import datetime as _dt
import json
import re
from functools import lru_cache
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os.models import STATE_SCORE, STATES

from .. import models_surfaces as surf
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, get_principal, require_write

router = APIRouter(prefix="/api", tags=["custom frameworks"])


class ControlSpec(BaseModel):
    id: str = Field(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
    title: str = Field(min_length=3, max_length=255)
    objective: str = Field(default="", max_length=3000)
    guidance: str = Field(default="", max_length=5000)
    evidence: list[str] = Field(default_factory=list, max_length=20)
    maps_to: list[str] = Field(default_factory=list, max_length=30)
    weight: float = Field(default=1.0, ge=0.1, le=10.0)


class CustomFrameworkCreate(BaseModel):
    name: str = Field(min_length=3, max_length=200)
    slug: str = Field(default="", max_length=80)
    version: str = Field(default="1.0", max_length=40)
    category: Literal["security", "privacy", "ai", "governance", "financial", "operational", "other"] = "security"
    authority: str = Field(default="Internal", max_length=200)
    description: str = Field(default="", max_length=3000)
    controls: list[ControlSpec] = Field(min_length=1, max_length=250)


class CustomFrameworkPatch(BaseModel):
    name: str | None = Field(default=None, min_length=3, max_length=200)
    version: str | None = Field(default=None, max_length=40)
    category: Literal["security", "privacy", "ai", "governance", "financial", "operational", "other"] | None = None
    authority: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=3000)
    status: Literal["draft", "active", "archived"] | None = None


class CustomFrameworkClone(BaseModel):
    name: str | None = Field(default=None, min_length=3, max_length=200)
    version: str | None = Field(default=None, min_length=1, max_length=40)


class ControlStateUpdate(BaseModel):
    state: str = Field(min_length=1, max_length=30)
    notes: str = Field(default="", max_length=5000)
    owner: str = Field(default="", max_length=200)
    due: str = Field(default="", max_length=20)

    @field_validator("notes", "owner", "due")
    @classmethod
    def _trim_state_text(cls, value: str) -> str:
        return value.strip()

    @field_validator("due")
    @classmethod
    def _validate_due_date(cls, value: str) -> str:
        if value:
            try:
                _dt.date.fromisoformat(value)
            except ValueError as exc:
                raise ValueError("due must be an ISO date (YYYY-MM-DD)") from exc
        return value


class ControlPatch(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=255)
    objective: str | None = Field(default=None, max_length=3000)
    guidance: str | None = Field(default=None, max_length=5000)
    evidence: list[str] | None = Field(default=None, max_length=20)
    maps_to: list[str] | None = Field(default=None, max_length=30)
    weight: float | None = Field(default=None, ge=0.1, le=10.0)


def _slug(value: str) -> str:
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", value.strip().lower())).strip("-")[:80]


def _controls(row: surf.CustomFramework) -> list[dict]:
    try:
        values = json.loads(row.controls_json or "[]")
    except (TypeError, ValueError):
        values = []
    return values if isinstance(values, list) else []


def _states(db: Session, row: surf.CustomFramework) -> dict[str, surf.CustomFrameworkControlState]:
    rows = db.execute(
        select(surf.CustomFrameworkControlState).where(
            surf.CustomFrameworkControlState.custom_framework_id == row.id,
            surf.CustomFrameworkControlState.tenant_id == row.tenant_id,
            surf.CustomFrameworkControlState.client_id == row.client_id,
        )
    ).scalars().all()
    return {item.control_id: item for item in rows}


def _summary(controls: list[dict], states: dict[str, surf.CustomFrameworkControlState]) -> dict:
    # A legacy state is not a scoreable human assessment until it has an explicit
    # reviewer and timestamp. This mirrors the built-in-control assessment contract.
    signed: dict[str, str] = {}
    for control in controls:
        row = states.get(control["id"])
        valid_signoff = bool(row and row.signed_off_by and row.signed_off_at)
        signed[control["id"]] = row.state if valid_signoff else "not_assessed"

    counts = {key: 0 for key in STATES}
    for value in signed.values():
        counts[value] = counts.get(value, 0) + 1

    applicable_weight = sum(
        float(control.get("weight", 1.0))
        for control in controls
        if signed.get(control["id"]) != "not_applicable"
    )
    achieved_weight = sum(
        float(control.get("weight", 1.0)) * float(STATE_SCORE.get(signed.get(control["id"], "not_assessed"), 0.0) or 0.0)
        for control in controls
        if signed.get(control["id"]) != "not_applicable"
    )
    denominator = len(controls) - counts.get("not_applicable", 0)
    assessed = counts.get("implemented", 0) + counts.get("partial", 0) + counts.get("gap", 0)
    score_available = assessed > 0 and applicable_weight > 0
    pct = round(100.0 * achieved_weight / applicable_weight, 1) if score_available else None
    return {
        "total": len(controls),
        "applicable": denominator,
        "assessed": assessed,
        "score_available": score_available,
        "score_basis": "weighted_custom_controls_v1",
        "score_numerator_weight": round(achieved_weight, 4),
        "score_denominator_weight": round(applicable_weight, 4),
        "assessment_coverage_pct": round(100.0 * assessed / denominator, 1) if denominator else 0.0,
        "implemented": counts.get("implemented", 0),
        "partial": counts.get("partial", 0),
        "gap": counts.get("gap", 0),
        "not_assessed": counts.get("not_assessed", 0),
        "not_applicable": counts.get("not_applicable", 0),
        "readiness_pct": pct,
    }


def _payload(db: Session, row: surf.CustomFramework, include_controls: bool = True) -> dict:
    controls = _controls(row)
    states = _states(db, row)
    decorated = []
    if include_controls:
        for control in controls:
            state = states.get(control["id"])
            decorated.append({
                **control,
                "state": state.state if state and state.signed_off_by and state.signed_off_at else "not_assessed",
                "legacy_state": state.state if state and not (state.signed_off_by and state.signed_off_at) else None,
                "human_assessed": bool(state and state.signed_off_by and state.signed_off_at),
                "signed_off_by": state.signed_off_by if state and state.signed_off_by else None,
                "signed_off_at": state.signed_off_at.isoformat() if state and state.signed_off_at else None,
                "notes": state.notes if state and state.signed_off_by and state.signed_off_at else "",
                "owner": state.owner if state else "",
                "due": state.due if state else "",
                "updated_at": state.updated_at.isoformat() if state and state.updated_at else "",
            })
    summary = _summary(controls, states)
    return {
        "id": row.id,
        "slug": row.slug,
        "name": row.name,
        "version": row.version,
        "category": row.category,
        "authority": row.authority,
        "description": row.description,
        "status": row.status,
        "created_by": row.created_by,
        "control_count": len(controls),
        "summary": summary,
        "controls": decorated if include_controls else [],
        "created_at": row.created_at.isoformat() if row.created_at else "",
        "updated_at": row.updated_at.isoformat() if row.updated_at else "",
    }


def _get_framework(db: Session, principal: Principal, client_id: str, framework_id: str) -> tuple[object, surf.CustomFramework]:
    client = get_client_or_404(db, principal, client_id)
    row = db.get(surf.CustomFramework, framework_id)
    if row is None or row.tenant_id != principal.tenant_id or row.client_id != client.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "custom framework not found")
    return client, row


@lru_cache(maxsize=1)
def _known_control_ids() -> frozenset[str]:
    from compliance_os import registry

    known: set[str] = set()
    for framework_id in registry.healthy_framework_ids():
        try:
            known.update(control.id for control in registry.load_framework(framework_id).controls)
        except Exception:
            continue
    return frozenset(known)


def _validate_mappings(mappings: list[str]) -> None:
    unknown = sorted({value for value in mappings if value not in _known_control_ids()})
    if unknown:
        raise HTTPException(
            422,
            "mapped control identifiers are not in the built-in framework catalogue: " + ", ".join(unknown[:10]),
        )


def _normalise_controls(items: list[ControlSpec]) -> list[dict]:
    ids = [item.id.strip() for item in items]
    if len(ids) != len(set(ids)):
        raise HTTPException(422, "control identifiers must be unique")
    for item in items:
        _validate_mappings(item.maps_to)
    return [item.model_dump() for item in items]


@router.get("/clients/{client_id}/custom-frameworks")
def list_custom_frameworks(client_id: str, include_archived: bool = False,
                          principal: Principal = Depends(get_principal),
                          db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    query = select(surf.CustomFramework).where(
        surf.CustomFramework.tenant_id == principal.tenant_id,
        surf.CustomFramework.client_id == client.id,
    )
    if not include_archived:
        query = query.where(surf.CustomFramework.status != "archived")
    rows = db.execute(query.order_by(surf.CustomFramework.updated_at.desc())).scalars().all()
    return [_payload(db, row, include_controls=False) for row in rows]


@router.post("/clients/{client_id}/custom-frameworks", status_code=201)
def create_custom_framework(client_id: str, body: CustomFrameworkCreate, request: Request,
                            principal: Principal = Depends(require_write),
                            db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    controls = _normalise_controls(body.controls)
    slug = _slug(body.slug or body.name)
    if not slug:
        raise HTTPException(422, "framework slug is required")
    duplicate = db.execute(select(surf.CustomFramework).where(
        surf.CustomFramework.client_id == client.id,
        surf.CustomFramework.slug == slug,
    )).scalars().first()
    if duplicate:
        raise HTTPException(status.HTTP_409_CONFLICT, "a custom framework with that slug already exists")
    row = surf.CustomFramework(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        slug=slug,
        name=body.name.strip(),
        version=body.version.strip() or "1.0",
        category=body.category,
        authority=body.authority.strip() or "Internal",
        description=body.description.strip(),
        status="draft",
        controls_json=json.dumps(controls, ensure_ascii=False),
        created_by=principal.user.email,
    )
    db.add(row)
    db.flush()
    audit(db, principal, "custom_framework.create", "custom_framework", row.id,
          {"name": row.name, "slug": row.slug, "control_count": len(controls)}, request)
    db.commit()
    return _payload(db, row)


@router.get("/clients/{client_id}/custom-frameworks/{framework_id}")
def get_custom_framework(client_id: str, framework_id: str,
                         principal: Principal = Depends(get_principal),
                         db: Session = Depends(get_db)):
    _, row = _get_framework(db, principal, client_id, framework_id)
    return _payload(db, row)


@router.post("/clients/{client_id}/custom-frameworks/{framework_id}/clone", status_code=201)
def clone_custom_framework(client_id: str, framework_id: str, body: CustomFrameworkClone,
                           request: Request, principal: Principal = Depends(require_write),
                           db: Session = Depends(get_db)):
    client, source = _get_framework(db, principal, client_id, framework_id)
    version = (body.version or "").strip()
    if not version:
        match = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?", source.version or "")
        if match:
            version = "%s.%s" % (match.group(1), int(match.group(2)) + 1)
            if match.group(3) is not None:
                version += ".0"
        else:
            version = (source.version or "1.0") + "-copy"
    name = (body.name or source.name).strip()
    slug = _slug("%s-v%s" % (source.slug, version))
    duplicate = db.execute(select(surf.CustomFramework).where(
        surf.CustomFramework.tenant_id == principal.tenant_id,
        surf.CustomFramework.client_id == client.id,
        surf.CustomFramework.slug == slug,
    )).scalars().first()
    if duplicate:
        raise HTTPException(status.HTTP_409_CONFLICT, "a framework version with that identifier already exists")
    row = surf.CustomFramework(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        slug=slug,
        name=name,
        version=version,
        category=source.category,
        authority=source.authority,
        description=source.description,
        status="draft",
        controls_json=json.dumps(_controls(source), ensure_ascii=False),
        created_by=principal.user.email,
    )
    db.add(row)
    db.flush()
    audit(db, principal, "custom_framework.clone", "custom_framework", row.id,
          {"source_framework_id": source.id, "source_version": source.version, "version": version}, request)
    db.commit()
    return _payload(db, row)


@router.patch("/clients/{client_id}/custom-frameworks/{framework_id}")
def patch_custom_framework(client_id: str, framework_id: str, body: CustomFrameworkPatch,
                           request: Request, principal: Principal = Depends(require_write),
                           db: Session = Depends(get_db)):
    _, row = _get_framework(db, principal, client_id, framework_id)
    data = body.model_dump(exclude_unset=True)
    if data.get("status") == "active" and not _controls(row):
        raise HTTPException(status.HTTP_409_CONFLICT, "add at least one control before activating this framework")
    for key in ("name", "version", "category", "authority", "description", "status"):
        if key in data and data[key] is not None:
            setattr(row, key, data[key].strip() if isinstance(data[key], str) else data[key])
    row.updated_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "custom_framework.update", "custom_framework", row.id,
          {"fields": sorted(data.keys()), "status": row.status}, request)
    db.commit()
    return _payload(db, row)


@router.post("/clients/{client_id}/custom-frameworks/{framework_id}/controls", status_code=201)
def add_custom_control(client_id: str, framework_id: str, body: ControlSpec,
                       request: Request, principal: Principal = Depends(require_write),
                       db: Session = Depends(get_db)):
    _, row = _get_framework(db, principal, client_id, framework_id)
    if row.status != "draft":
        raise HTTPException(status.HTTP_409_CONFLICT, "control definitions are locked after activation; create a new framework version")
    controls = _controls(row)
    if any(item["id"] == body.id for item in controls):
        raise HTTPException(status.HTTP_409_CONFLICT, "control identifier already exists")
    if len(controls) >= 250:
        raise HTTPException(status.HTTP_409_CONFLICT, "a custom framework can contain at most 250 controls")
    _validate_mappings(body.maps_to)
    controls.append(body.model_dump())
    row.controls_json = json.dumps(controls, ensure_ascii=False)
    row.updated_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "custom_framework.control_add", "custom_framework", row.id,
          {"control_id": body.id}, request)
    db.commit()
    return _payload(db, row)


@router.patch("/clients/{client_id}/custom-frameworks/{framework_id}/controls/{control_id}")
def patch_custom_control(client_id: str, framework_id: str, control_id: str,
                         body: ControlPatch, request: Request,
                         principal: Principal = Depends(require_write),
                         db: Session = Depends(get_db)):
    _, row = _get_framework(db, principal, client_id, framework_id)
    if row.status != "draft":
        raise HTTPException(status.HTTP_409_CONFLICT, "control definitions are locked after activation")
    controls = _controls(row)
    found = next((item for item in controls if item["id"] == control_id), None)
    if found is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "control not found")
    if body.maps_to is not None:
        _validate_mappings(body.maps_to)
    for key, value in body.model_dump(exclude_unset=True).items():
        if value is not None:
            found[key] = value
    row.controls_json = json.dumps(controls, ensure_ascii=False)
    row.updated_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "custom_framework.control_update", "custom_framework", row.id,
          {"control_id": control_id, "fields": sorted(body.model_fields_set)}, request)
    db.commit()
    return _payload(db, row)


@router.delete("/clients/{client_id}/custom-frameworks/{framework_id}/controls/{control_id}", status_code=204)
def delete_custom_control(client_id: str, framework_id: str, control_id: str,
                          request: Request, principal: Principal = Depends(require_write),
                          db: Session = Depends(get_db)):
    _, row = _get_framework(db, principal, client_id, framework_id)
    if row.status != "draft":
        raise HTTPException(status.HTTP_409_CONFLICT, "control definitions are locked after activation")
    state = db.execute(select(surf.CustomFrameworkControlState).where(
        surf.CustomFrameworkControlState.custom_framework_id == row.id,
        surf.CustomFrameworkControlState.control_id == control_id,
    )).scalars().first()
    if state:
        raise HTTPException(status.HTTP_409_CONFLICT, "this control has assessment history and cannot be deleted")
    controls = _controls(row)
    kept = [item for item in controls if item["id"] != control_id]
    if len(kept) == len(controls):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "control not found")
    row.controls_json = json.dumps(kept, ensure_ascii=False)
    row.updated_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "custom_framework.control_delete", "custom_framework", row.id,
          {"control_id": control_id}, request)
    db.commit()
    return Response(status_code=204)


@router.put("/clients/{client_id}/custom-frameworks/{framework_id}/controls/{control_id}/state")
def set_custom_control_state(client_id: str, framework_id: str, control_id: str,
                             body: ControlStateUpdate, request: Request,
                             principal: Principal = Depends(require_write),
                             db: Session = Depends(get_db)):
    client, row = _get_framework(db, principal, client_id, framework_id)
    if body.state not in STATES:
        raise HTTPException(422,
                            "state must be one of: %s" % ", ".join(STATES))
    if body.state == "not_applicable" and not (body.notes or "").strip():
        raise HTTPException(422, "a reason is required when a control is marked not applicable")
    if not any(item["id"] == control_id for item in _controls(row)):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "control not found")
    state = db.execute(select(surf.CustomFrameworkControlState).where(
        surf.CustomFrameworkControlState.custom_framework_id == row.id,
        surf.CustomFrameworkControlState.control_id == control_id,
    )).scalars().first()
    if state is None:
        state = surf.CustomFrameworkControlState(
            tenant_id=principal.tenant_id,
            client_id=client.id,
            custom_framework_id=row.id,
            control_id=control_id,
        )
        db.add(state)
    state.state = body.state
    state.notes = body.notes.strip()
    state.owner = body.owner.strip()
    state.due = body.due.strip()
    state.updated_at = _dt.datetime.now(_dt.timezone.utc)
    state.signed_off_by = principal.user.email
    state.signed_off_at = state.updated_at
    audit(db, principal, "custom_framework.control_state", "custom_framework", row.id,
          {"control_id": control_id, "state": body.state, "owner": body.owner}, request)
    db.commit()
    return _payload(db, row)


@router.get("/clients/{client_id}/custom-frameworks/{framework_id}/readiness")
def custom_framework_readiness(client_id: str, framework_id: str,
                               principal: Principal = Depends(get_principal),
                               db: Session = Depends(get_db)):
    _, row = _get_framework(db, principal, client_id, framework_id)
    controls = _controls(row)
    states = _states(db, row)
    details = []
    for control in controls:
        state = states.get(control["id"])
        details.append({
            "control_id": control["id"],
            "title": control["title"],
            "state": state.state if state and state.signed_off_by and state.signed_off_at else "not_assessed",
            "legacy_state": state.state if state and not (state.signed_off_by and state.signed_off_at) else None,
            "human_assessed": bool(state and state.signed_off_by and state.signed_off_at),
            "signed_off_by": state.signed_off_by if state and state.signed_off_by else None,
            "signed_off_at": state.signed_off_at.isoformat() if state and state.signed_off_at else None,
            "owner": state.owner if state else "",
            "due": state.due if state else "",
            "notes": state.notes if state and state.signed_off_by and state.signed_off_at else "",
        })
    return {"framework": _payload(db, row, include_controls=False), "controls": details}
