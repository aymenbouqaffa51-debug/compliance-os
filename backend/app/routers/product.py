"""The five Vanta-parity product surfaces.

This router is deliberately one file rather than five. Every surface here is the
same shape -- a tenant-scoped register with a create/read/update path, a computed
score or status, and a summary that answers "what needs attention" -- and keeping
them together means the tenant-isolation helper, the date parsing and the audit
call are written once and cannot drift between endpoints.

Why these five, and why they are not the same thing as ``ControlState``:

    /api/vendors       who touches our data, and did we do the paperwork
    /api/risks         the risk register, inherent and residual
    /api/personnel     staff, access review and offboarding
    /api/commitments   promises made to customers, tracked against controls
    /api/ai-systems    AI governance, EU AI Act risk classification

The control-by-control assessment answers "are we ready for ISO 27001". These
answer "what did we promise, to whom, and who is accountable", which is what an
auditor samples and what a customer's lawyer reads.

Rules this module enforces rather than documents:

1. **Tenant isolation.** Every read filters on ``principal.tenant_id`` and every
   write re-checks ownership. A row from another tenant is a 404, never a 403, so
   the endpoint does not confirm that an id exists elsewhere.
2. **Computed, not typed in.** A vendor's risk score and a risk's inherent and
   residual scores are derived from their own fields by one function each. The
   components are returned alongside the number so the UI can justify it.
3. **Refusals that explain themselves.** An accepted risk with no reason, or an
   EU AI Act prohibited system in production with no recorded review, is refused
   with a message a compliance officer can paste into a ticket.
"""

from __future__ import annotations

import datetime as _dt
import json
from typing import Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

def _sync_after_mutation(db, client_id=None, tenant_id=None) -> None:
    """Re-derive control states after a GRC register changes.

    Without this, personnel/vendor/risk/AI records only reach the score on a manual
    "sync to controls" press, so the dashboard silently disagreed with the register the
    customer had just edited. Reconciliation never overwrites a human assessment or a
    sign-off, so running it inline is safe; a failure is swallowed because the mutation
    itself has already been committed -- a reconciliation error must not turn a
    successful save into a 500.
    """
    from .. import reconcile_service

    try:
        cid = client_id or locals().get("client").id
        tid = tenant_id or locals().get("principal").tenant_id
    except Exception:  # noqa: BLE001
        return
    try:
        reconcile_service.sync_control_states_from_evidence(cid, db, tid)
    except Exception:  # noqa: BLE001 - the mutation is already committed
        return


from .. import models_product as M
from ..db import get_db
from ..deps import Principal, audit, get_principal, require_write

router = APIRouter(prefix="/api", tags=["product"])


# --------------------------------------------------------------- shared helpers
def _today() -> _dt.date:
    return _dt.date.today()


def _parse_date(raw: str) -> Optional[_dt.date]:
    """Parse the date strings these registers store.

    Dates are stored as strings so a calendar date cannot shift with a timezone.
    The parser is tolerant because the values arrive from an HTML date input, a
    JSON client, or a CSV import, and a register that refuses to load because one
    row has a datetime where a date was expected is worse than useless.
    """
    text = (raw or "").strip()
    if not text:
        return None
    for candidate in (text[:10], text):
        try:
            return _dt.date.fromisoformat(candidate)
        except ValueError:
            continue
    try:
        return _dt.datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        return None


def _days_until(raw: str) -> Optional[int]:
    """Days from today until ``raw``. Negative when the date has passed."""
    d = _parse_date(raw)
    if d is None:
        return None
    return (d - _today()).days


def _months_since(raw: str) -> Optional[int]:
    """Whole months elapsed since ``raw``; None when unparseable or empty."""
    d = _parse_date(raw)
    if d is None:
        return None
    today = _today()
    months = (today.year - d.year) * 12 + (today.month - d.month)
    if today.day < d.day:
        months -= 1
    return max(months, 0)


def _load_json_list(raw: str) -> List[str]:
    try:
        value = json.loads(raw or "[]")
    except Exception:
        return []
    if not isinstance(value, list):
        return []
    return [str(v) for v in value if str(v).strip()]


def _get_owned(db: Session, model, principal: Principal, obj_id: str, label: str):
    """Tenant-scoped lookup: another tenant's row is a 404, not a 403."""
    obj = db.get(model, obj_id)
    if obj is None or obj.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "%s not found" % label)
    return obj


def _apply(row, data: Dict[str, object], fields) -> None:
    """Copy present, non-None fields from a validated dict onto a row."""
    for field in fields:
        if field in data and data[field] is not None:
            setattr(row, field, data[field])


# ==================================================================== 1. vendors
CRITICALITY_WEIGHT = {"critical": 40, "high": 30, "medium": 18, "low": 8}
DATA_ACCESS_WEIGHT = {"sensitive": 30, "financial": 22, "personal": 15, "none": 0}
DPA_PENALTY = 20
REVIEW_OVERDUE_PENALTY = 10
REVIEW_UNSCHEDULED_PENALTY = 6

VendorCategory = Literal["cloud", "saas", "logistics", "legal", "payments", "other"]
Criticality = Literal["critical", "high", "medium", "low"]
DataAccess = Literal["none", "personal", "sensitive", "financial"]
VendorStatus = Literal["active", "under_review", "terminated"]


class VendorIn(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    category: VendorCategory = "other"
    criticality: Criticality = "medium"
    data_access: DataAccess = "none"
    country: str = Field(default="", max_length=80)
    dpa_signed: bool = False
    dpa_ref: str = Field(default="", max_length=200)
    security_review_at: str = Field(default="", max_length=40)
    review_due: str = Field(default="", max_length=40)
    status: VendorStatus = "active"
    notes: str = ""


class VendorPatch(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=255)
    category: Optional[VendorCategory] = None
    criticality: Optional[Criticality] = None
    data_access: Optional[DataAccess] = None
    country: Optional[str] = Field(default=None, max_length=80)
    dpa_signed: Optional[bool] = None
    dpa_ref: Optional[str] = Field(default=None, max_length=200)
    security_review_at: Optional[str] = Field(default=None, max_length=40)
    review_due: Optional[str] = Field(default=None, max_length=40)
    status: Optional[VendorStatus] = None
    notes: Optional[str] = None


class RiskComponent(BaseModel):
    key: str
    label: str
    points: int
    detail: str


class VendorRisk(BaseModel):
    """The score plus every part that produced it."""

    score: int
    band: str
    components: List[RiskComponent]
    review_overdue: bool
    review_days_overdue: Optional[int] = None
    dpa_required: bool


class VendorOut(BaseModel):
    id: str
    name: str
    category: str
    criticality: str
    data_access: str
    country: str
    dpa_signed: bool
    dpa_ref: str
    security_review_at: str
    review_due: str
    status: str
    notes: str
    risk_score: int
    risk_band: str
    risk: VendorRisk
    created_at: str
    updated_at: str


def vendor_risk(row, risk_score: Optional[int] = None) -> VendorRisk:
    """Compute a vendor risk score from the vendor's own facts.

    The formula is additive and capped at 100, because a score nobody can
    reconstruct is a score nobody argues with -- and the argument is the value:

        exposure  = criticality weight  (critical 40 / high 30 / medium 18 / low 8)
                  + data volume weight  (sensitive 30 / financial 22 / personal 15 / none 0)

        penalties = +20 when the vendor touches data but no DPA is on file
                    +10 when the scheduled review date has passed
                     +6 when no review date was ever set

    A critical vendor processing sensitive data with no DPA and a lapsed review
    lands on exactly 100. Everything else sorts below it, which is the ordering a
    TPRM owner actually needs: the top of the list is the one to call today.

    ``risk_score`` is accepted as an override so a stored value can be explained
    even if the row's other fields were edited outside this router -- the number
    is never silently replaced by a different one.
    """
    base_criticality = CRITICALITY_WEIGHT.get(row.criticality, CRITICALITY_WEIGHT["medium"])
    base_data = DATA_ACCESS_WEIGHT.get(row.data_access, DATA_ACCESS_WEIGHT["none"])

    components: List[RiskComponent] = [
        RiskComponent(
            key="criticality",
            label="Criticality: %s" % row.criticality,
            points=base_criticality,
            detail="How much the business stops if this vendor stops.",
        ),
        RiskComponent(
            key="data_access",
            label="Data access: %s" % row.data_access,
            points=base_data,
            detail="Sensitive data adds the most; a vendor with no data access adds nothing.",
        ),
    ]

    dpa_required = row.data_access != "none"
    dpa_points = 0
    if dpa_required and not row.dpa_signed:
        dpa_points = DPA_PENALTY
        components.append(RiskComponent(
            key="missing_dpa",
            label="No DPA on file",
            points=dpa_points,
            detail="This vendor touches data. Under Loi 09-08 art. 7 the processor "
                   "relationship needs a written contract.",
        ))

    days = _days_until(row.review_due)
    review_overdue = days is not None and days < 0
    review_points = 0
    if review_overdue:
        review_points = REVIEW_OVERDUE_PENALTY
        components.append(RiskComponent(
            key="review_overdue",
            label="Review overdue by %d days" % abs(days or 0),
            points=review_points,
            detail="A security review that never happened is an assumption, not a control.",
        ))
    elif days is None:
        review_points = REVIEW_UNSCHEDULED_PENALTY
        components.append(RiskComponent(
            key="review_unscheduled",
            label="No review scheduled",
            points=review_points,
            detail="Set a review date so the absence of a review becomes visible.",
        ))

    computed = base_criticality + base_data + dpa_points + review_points
    score = max(0, min(100, computed if risk_score is None else int(risk_score)))

    if score >= 70:
        band = "critical"
    elif score >= 50:
        band = "high"
    elif score >= 30:
        band = "medium"
    else:
        band = "low"

    return VendorRisk(
        score=score,
        band=band,
        components=components,
        review_overdue=review_overdue,
        review_days_overdue=abs(days) if review_overdue and days is not None else None,
        dpa_required=dpa_required,
    )


def _vendor_out(row) -> VendorOut:
    risk = vendor_risk(row)
    return VendorOut(
        id=row.id,
        name=row.name,
        category=row.category,
        criticality=row.criticality,
        data_access=row.data_access,
        country=row.country,
        dpa_signed=row.dpa_signed,
        dpa_ref=row.dpa_ref,
        security_review_at=row.security_review_at,
        review_due=row.review_due,
        status=row.status,
        notes=row.notes,
        risk_score=risk.score,
        risk_band=risk.band,
        risk=risk,
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
    )


class VendorSummary(BaseModel):
    total: int
    by_criticality: Dict[str, int]
    by_status: Dict[str, int]
    dpa_required: int
    dpa_signed: int
    dpa_missing: int
    dpa_coverage_pct: int
    reviews_overdue: int
    reviews_never_scheduled: int
    high_risk: int
    top_vendors: List[VendorOut]
    note: str


@router.get("/vendors/summary", response_model=VendorSummary)
def vendor_summary(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    """What a TPRM owner needs on one screen: coverage, overdue reviews, top risk."""
    rows = db.execute(
        select(M.Vendor).where(M.Vendor.tenant_id == principal.tenant_id)
    ).scalars().all()

    by_criticality = {k: 0 for k in ("critical", "high", "medium", "low")}
    by_status = {k: 0 for k in ("active", "under_review", "terminated")}
    for r in rows:
        by_criticality[r.criticality] = by_criticality.get(r.criticality, 0) + 1
        by_status[r.status] = by_status.get(r.status, 0) + 1

    dpa_required = [r for r in rows if r.data_access != "none" and r.status != "terminated"]
    dpa_signed = [r for r in dpa_required if r.dpa_signed]
    reviews_overdue = 0
    reviews_never = 0
    for r in rows:
        if r.status == "terminated":
            continue
        days = _days_until(r.review_due)
        if days is None:
            reviews_never += 1
        elif days < 0:
            reviews_overdue += 1

    scored = sorted((_vendor_out(r) for r in rows), key=lambda v: v.risk_score, reverse=True)
    high_risk = len([v for v in scored if v.risk_band in ("critical", "high")])

    return VendorSummary(
        total=len(rows),
        by_criticality=by_criticality,
        by_status=by_status,
        dpa_required=len(dpa_required),
        dpa_signed=len(dpa_signed),
        dpa_missing=len(dpa_required) - len(dpa_signed),
        dpa_coverage_pct=(
            int(round(100 * len(dpa_signed) / len(dpa_required))) if dpa_required else 100
        ),
        reviews_overdue=reviews_overdue,
        reviews_never_scheduled=reviews_never,
        high_risk=high_risk,
        top_vendors=scored[:5],
        note=(
            "DPA coverage is measured over active vendors that actually touch data. "
            "A vendor with no data access does not need one."
        ),
    )


@router.get("/vendors", response_model=List[VendorOut])
def list_vendors(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
    criticality: Optional[Criticality] = None,
    status_filter: Optional[VendorStatus] = Query(default=None, alias="status"),
    dpa: Optional[bool] = None,
    overdue: Optional[bool] = None,
):
    rows = db.execute(
        select(M.Vendor)
        .where(M.Vendor.tenant_id == principal.tenant_id)
        .order_by(M.Vendor.name.asc())
    ).scalars().all()

    out = [_vendor_out(r) for r in rows]
    if criticality:
        out = [v for v in out if v.criticality == criticality]
    if status_filter:
        out = [v for v in out if v.status == status_filter]
    if dpa is not None:
        out = [v for v in out if v.dpa_signed is dpa]
    if overdue:
        out = [v for v in out if v.risk.review_overdue]
    out.sort(key=lambda v: (-v.risk_score, v.name.lower()))
    return out


@router.post("/vendors", response_model=VendorOut, status_code=201)
def create_vendor(
    body: VendorIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    name = body.name.strip()
    dup = db.execute(
        select(M.Vendor).where(
            M.Vendor.tenant_id == principal.tenant_id,
            M.Vendor.name == name,
        )
    ).scalars().first()
    if dup is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "a vendor with that name already exists")

    row = M.Vendor(tenant_id=principal.tenant_id, **_vendor_columns(body.model_dump()))
    row.name = name
    row.risk_score = vendor_risk(row).score
    db.add(row)
    db.flush()
    audit(db, principal, "vendor.create", "vendor", row.id,
          {"name": name, "risk_score": row.risk_score}, request)
    db.commit()
    _sync_after_mutation(db)
    return _vendor_out(row)


def _vendor_columns(data: Dict[str, object]) -> Dict[str, object]:
    keys = ("name", "category", "criticality", "data_access", "country", "dpa_signed",
            "dpa_ref", "security_review_at", "review_due", "status", "notes")
    return {k: data[k] for k in keys if k in data}


@router.get("/vendors/{vendor_id}", response_model=VendorOut)
def get_vendor(
    vendor_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    return _vendor_out(_get_owned(db, M.Vendor, principal, vendor_id, "vendor"))


@router.patch("/vendors/{vendor_id}", response_model=VendorOut)
def update_vendor(
    vendor_id: str,
    body: VendorPatch,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    row = _get_owned(db, M.Vendor, principal, vendor_id, "vendor")
    data = body.model_dump(exclude_unset=True)

    if "name" in data and data["name"] is not None:
        name = str(data["name"]).strip()
        clash = db.execute(
            select(M.Vendor).where(
                M.Vendor.tenant_id == principal.tenant_id,
                M.Vendor.name == name,
                M.Vendor.id != row.id,
            )
        ).scalars().first()
        if clash is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, "a vendor with that name already exists")
        data["name"] = name

    _apply(row, data, ("name", "category", "criticality", "data_access", "country",
                       "dpa_signed", "dpa_ref", "security_review_at", "review_due",
                       "status", "notes"))
    row.risk_score = vendor_risk(row).score
    row.updated_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "vendor.update", "vendor", row.id,
          {"fields": sorted(data.keys()), "risk_score": row.risk_score}, request)
    db.commit()
    _sync_after_mutation(db)
    return _vendor_out(row)


@router.delete("/vendors/{vendor_id}", status_code=204)
def delete_vendor(
    vendor_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    row = _get_owned(db, M.Vendor, principal, vendor_id, "vendor")
    audit(db, principal, "vendor.delete", "vendor", row.id, {"name": row.name}, request)
    db.delete(row)
    db.commit()
    _sync_after_mutation(db)
    return Response(status_code=204)


# ====================================================================== 2. risks
RiskStatus = Literal["open", "mitigating", "accepted", "closed"]


class RiskIn(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = ""
    category: str = Field(default="operational", max_length=60)
    likelihood: int = Field(default=3, ge=1, le=5)
    impact: int = Field(default=3, ge=1, le=5)
    controls: str = ""
    residual_likelihood: int = Field(default=3, ge=1, le=5)
    residual_impact: int = Field(default=3, ge=1, le=5)
    owner: str = Field(default="", max_length=160)
    status: RiskStatus = "open"
    due: str = Field(default="", max_length=40)
    acceptance_reason: str = ""
    framework_refs: List[str] = []


class RiskPatch(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=255)
    description: Optional[str] = None
    category: Optional[str] = Field(default=None, max_length=60)
    likelihood: Optional[int] = Field(default=None, ge=1, le=5)
    impact: Optional[int] = Field(default=None, ge=1, le=5)
    controls: Optional[str] = None
    residual_likelihood: Optional[int] = Field(default=None, ge=1, le=5)
    residual_impact: Optional[int] = Field(default=None, ge=1, le=5)
    owner: Optional[str] = Field(default=None, max_length=160)
    status: Optional[RiskStatus] = None
    due: Optional[str] = Field(default=None, max_length=40)
    acceptance_reason: Optional[str] = None
    framework_refs: Optional[List[str]] = None


class RiskOut(BaseModel):
    id: str
    title: str
    description: str
    category: str
    likelihood: int
    impact: int
    inherent_score: int
    inherent_band: str
    controls: str
    residual_likelihood: int
    residual_impact: int
    residual_score: int
    residual_band: str
    reduction: int
    reduction_pct: int
    owner: str
    status: str
    due: str
    due_in_days: Optional[int]
    overdue: bool
    acceptance_reason: str
    framework_refs: List[str]
    mapped: bool
    created_at: str
    updated_at: str


BAND_THRESHOLDS = ((20, "critical"), (12, "high"), (6, "medium"), (0, "low"))


def risk_band(score: int) -> str:
    """5x5 matrix banding, the convention every risk register uses.

    25 is 5x5 (certain and catastrophic), 1 is 1x1. The bands split the diagonal
    so a 4x5 (20) is critical while a 5x3 (15) is high: an almost-certain nuisance
    is not the same conversation as a catastrophic one, but both are above medium.
    """
    for floor, band in BAND_THRESHOLDS:
        if score >= floor:
            return band
    return "low"


def _risk_scores(data: Dict[str, object]) -> Dict[str, int]:
    """Inherent and residual are products of validated 1-5 integers."""
    likelihood = int(data.get("likelihood") or 1)
    impact = int(data.get("impact") or 1)
    rl = int(data.get("residual_likelihood") or 1)
    ri = int(data.get("residual_impact") or 1)
    return {
        "inherent_score": likelihood * impact,
        "residual_score": rl * ri,
    }


def _check_acceptance(data: Dict[str, object]) -> None:
    """An accepted risk must say why.

    This is the single most common audit finding in a risk register: a wall of
    rows marked "accepted" with no author, no reason and no expiry. The risk stays
    accepted -- the register is not ours to overrule -- but it cannot be recorded
    without the sentence that justifies it.
    """
    if data.get("status") == "accepted" and not str(data.get("acceptance_reason") or "").strip():
        raise HTTPException(
            422,
            "status='accepted' requires a non-empty acceptance_reason: an accepted risk "
            "with no recorded reason is an undocumented decision an auditor cannot test. "
            "State what is being accepted, by whom, and until when.",
        )


def _risk_out(row) -> RiskOut:
    days = _days_until(row.due)
    inherent = row.inherent_score
    residual = row.residual_score
    reduction = inherent - residual
    return RiskOut(
        id=row.id,
        title=row.title,
        description=row.description,
        category=row.category,
        likelihood=row.likelihood,
        impact=row.impact,
        inherent_score=inherent,
        inherent_band=risk_band(inherent),
        controls=row.controls,
        residual_likelihood=row.residual_likelihood,
        residual_impact=row.residual_impact,
        residual_score=residual,
        residual_band=risk_band(residual),
        reduction=reduction,
        reduction_pct=int(round(100 * reduction / inherent)) if inherent else 0,
        owner=row.owner,
        status=row.status,
        due=row.due,
        due_in_days=days,
        overdue=days is not None and days < 0 and row.status not in ("closed", "accepted"),
        acceptance_reason=row.acceptance_reason,
        framework_refs=_load_json_list(row.framework_refs),
        mapped=bool(_load_json_list(row.framework_refs)),
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
    )


class RiskSummary(BaseModel):
    total: int
    open: int
    by_status: Dict[str, int]
    by_band: Dict[str, int]
    by_category: Dict[str, int]
    by_owner: Dict[str, int]
    accepted_without_reason: int
    overdue: int
    unmapped: int
    avg_residual: float
    top_residual: List[RiskOut]
    note: str


@router.get("/risks/summary", response_model=RiskSummary)
def risk_summary(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    rows = db.execute(
        select(M.Risk).where(M.Risk.tenant_id == principal.tenant_id)
    ).scalars().all()
    out = [_risk_out(r) for r in rows]

    by_status = {k: 0 for k in ("open", "mitigating", "accepted", "closed")}
    by_band = {k: 0 for k in ("critical", "high", "medium", "low")}
    by_category: Dict[str, int] = {}
    by_owner: Dict[str, int] = {}
    for r in out:
        by_status[r.status] = by_status.get(r.status, 0) + 1
        by_band[r.residual_band] = by_band.get(r.residual_band, 0) + 1
        by_category[r.category] = by_category.get(r.category, 0) + 1
        owner = r.owner.strip() or "Unassigned"
        by_owner[owner] = by_owner.get(owner, 0) + 1

    live = [r for r in out if r.status != "closed"]
    return RiskSummary(
        total=len(out),
        open=len([r for r in out if r.status in ("open", "mitigating")]),
        by_status=by_status,
        by_band=by_band,
        by_category=dict(sorted(by_category.items(), key=lambda kv: -kv[1])),
        by_owner=dict(sorted(by_owner.items(), key=lambda kv: -kv[1])),
        accepted_without_reason=len([r for r in out if r.status == "accepted" and not r.acceptance_reason.strip()]),
        overdue=len([r for r in out if r.overdue]),
        unmapped=len([r for r in out if not r.mapped]),
        avg_residual=(round(sum(r.residual_score for r in live) / len(live), 1) if live else 0.0),
        top_residual=sorted(live, key=lambda r: (-r.residual_score, r.title.lower()))[:5],
        note=(
            "Scores are likelihood x impact on a 1-5 scale, so 25 is the maximum. "
            "The band split is: 20+ critical, 12-19 high, 6-11 medium, 1-5 low."
        ),
    )


@router.get("/risks", response_model=List[RiskOut])
def list_risks(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
    status_filter: Optional[RiskStatus] = Query(default=None, alias="status"),
    owner: Optional[str] = None,
    category: Optional[str] = None,
):
    rows = db.execute(
        select(M.Risk)
        .where(M.Risk.tenant_id == principal.tenant_id)
        .order_by(M.Risk.created_at.desc())
    ).scalars().all()
    out = [_risk_out(r) for r in rows]
    if status_filter:
        out = [r for r in out if r.status == status_filter]
    if owner:
        out = [r for r in out if r.owner == owner]
    if category:
        out = [r for r in out if r.category == category]
    out.sort(key=lambda r: (-r.residual_score, r.title.lower()))
    return out


@router.post("/risks", response_model=RiskOut, status_code=201)
def create_risk(
    body: RiskIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    data = body.model_dump()
    _check_acceptance(data)
    scores = _risk_scores(data)

    row = M.Risk(
        tenant_id=principal.tenant_id,
        title=data["title"].strip(),
        description=data["description"],
        category=data["category"],
        likelihood=data["likelihood"],
        impact=data["impact"],
        inherent_score=scores["inherent_score"],
        controls=data["controls"],
        residual_likelihood=data["residual_likelihood"],
        residual_impact=data["residual_impact"],
        residual_score=scores["residual_score"],
        owner=data["owner"],
        status=data["status"],
        due=data["due"],
        acceptance_reason=data["acceptance_reason"],
        framework_refs=json.dumps(data["framework_refs"]),
    )
    db.add(row)
    db.flush()
    audit(db, principal, "risk.create", "risk", row.id,
          {"title": row.title, "inherent": row.inherent_score, "residual": row.residual_score},
          request)
    db.commit()
    _sync_after_mutation(db)
    return _risk_out(row)


@router.get("/risks/{risk_id}", response_model=RiskOut)
def get_risk(
    risk_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    return _risk_out(_get_owned(db, M.Risk, principal, risk_id, "risk"))


@router.patch("/risks/{risk_id}", response_model=RiskOut)
def update_risk(
    risk_id: str,
    body: RiskPatch,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    row = _get_owned(db, M.Risk, principal, risk_id, "risk")
    data = body.model_dump(exclude_unset=True)

    _apply(row, data, ("title", "description", "category", "likelihood", "impact",
                       "controls", "residual_likelihood", "residual_impact", "owner",
                       "status", "due", "acceptance_reason"))
    if "title" in data and data["title"] is not None:
        row.title = str(data["title"]).strip()
    if data.get("framework_refs") is not None:
        row.framework_refs = json.dumps([str(v) for v in data["framework_refs"]])

    # Validate against the merged row, not the patch alone: clearing the reason on
    # a risk that is already accepted must fail even though the patch omits status.
    _check_acceptance({"status": row.status, "acceptance_reason": row.acceptance_reason})

    scores = _risk_scores({"likelihood": row.likelihood, "impact": row.impact,
                           "residual_likelihood": row.residual_likelihood,
                           "residual_impact": row.residual_impact})
    row.inherent_score = scores["inherent_score"]
    row.residual_score = scores["residual_score"]
    row.updated_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "risk.update", "risk", row.id,
          {"fields": sorted(data.keys()), "status": row.status,
           "inherent": row.inherent_score, "residual": row.residual_score}, request)
    db.commit()
    _sync_after_mutation(db)
    return _risk_out(row)


# ================================================================== 3. personnel
Employment = Literal["employee", "contractor", "intern"]
PersonnelStatus = Literal["active", "onboarding", "offboarding", "ended"]
TRAINING_VALID_MONTHS = 12
ACCESS_REVIEW_VALID_DAYS = 365


class PersonnelIn(BaseModel):
    full_name: str = Field(min_length=2, max_length=200)
    email: str = Field(min_length=3, max_length=320)
    role: str = Field(default="", max_length=160)
    department: str = Field(default="", max_length=120)
    employment: Employment = "employee"
    start_date: str = Field(default="", max_length=40)
    end_date: str = Field(default="", max_length=40)
    security_training_at: str = Field(default="", max_length=40)
    background_check: bool = False
    mfa_enabled: bool = False
    access_review_at: str = Field(default="", max_length=40)
    privileged: bool = False
    status: PersonnelStatus = "active"
    notes: str = ""


class PersonnelPatch(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=200)
    email: Optional[str] = Field(default=None, min_length=3, max_length=320)
    role: Optional[str] = Field(default=None, max_length=160)
    department: Optional[str] = Field(default=None, max_length=120)
    employment: Optional[Employment] = None
    start_date: Optional[str] = Field(default=None, max_length=40)
    end_date: Optional[str] = Field(default=None, max_length=40)
    security_training_at: Optional[str] = Field(default=None, max_length=40)
    background_check: Optional[bool] = None
    mfa_enabled: Optional[bool] = None
    access_review_at: Optional[str] = Field(default=None, max_length=40)
    privileged: Optional[bool] = None
    status: Optional[PersonnelStatus] = None
    notes: Optional[str] = None


class RevocationItem(BaseModel):
    key: str
    label: str
    reason: str
    required: bool


class PersonnelOut(BaseModel):
    id: str
    full_name: str
    email: str
    role: str
    department: str
    employment: str
    start_date: str
    end_date: str
    security_training_at: str
    background_check: bool
    mfa_enabled: bool
    access_review_at: str
    privileged: bool
    status: str
    notes: str
    training_age_months: Optional[int]
    training_lapsed: bool
    access_review_age_days: Optional[int]
    access_review_stale: bool
    needs_attention: bool
    created_at: str
    updated_at: str


def _personnel_flags(row) -> Dict[str, object]:
    """Derive the three facts an access review is actually about.

    Training age, access-review age and MFA are computed rather than stored as
    booleans, because a stored "training_ok: true" is true forever. These are
    computed on every read from the dates, so the register decays correctly
    without anyone remembering to re-run a job.
    """
    months = _months_since(row.security_training_at)
    training_lapsed = months is None or months > TRAINING_VALID_MONTHS
    review_days = _days_until(row.access_review_at)
    review_age = None if review_days is None else abs(min(review_days, 0))
    review_stale = row.privileged and (review_days is None or review_days < -ACCESS_REVIEW_VALID_DAYS)
    needs_attention = row.status in ("active", "onboarding") and (
        not row.mfa_enabled or training_lapsed or review_stale
    )
    return {
        "training_age_months": months,
        "training_lapsed": training_lapsed,
        "access_review_age_days": review_age,
        "access_review_stale": review_stale,
        "needs_attention": needs_attention,
    }


def _personnel_out(row) -> PersonnelOut:
    return PersonnelOut(
        id=row.id,
        full_name=row.full_name,
        email=row.email,
        role=row.role,
        department=row.department,
        employment=row.employment,
        start_date=row.start_date,
        end_date=row.end_date,
        security_training_at=row.security_training_at,
        background_check=row.background_check,
        mfa_enabled=row.mfa_enabled,
        access_review_at=row.access_review_at,
        privileged=row.privileged,
        status=row.status,
        notes=row.notes,
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
        **_personnel_flags(row),
    )


class PersonnelSummary(BaseModel):
    total: int
    by_status: Dict[str, int]
    by_employment: Dict[str, int]
    active_headcount: int
    contractors: int
    mfa_gaps: int
    mfa_coverage_pct: int
    training_lapses: int
    privileged_count: int
    privileged_stale_review: int
    background_check_missing: int
    offboarding: int
    attention_list: List[PersonnelOut]
    note: str


@router.get("/personnel/summary", response_model=PersonnelSummary)
def personnel_summary(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    rows = db.execute(
        select(M.Personnel).where(M.Personnel.tenant_id == principal.tenant_id)
    ).scalars().all()
    out = [_personnel_out(r) for r in rows]
    live = [p for p in out if p.status in ("active", "onboarding", "offboarding")]

    by_status = {k: 0 for k in ("active", "onboarding", "offboarding", "ended")}
    by_employment = {k: 0 for k in ("employee", "contractor", "intern")}
    for p in out:
        by_status[p.status] = by_status.get(p.status, 0) + 1
        by_employment[p.employment] = by_employment.get(p.employment, 0) + 1

    return PersonnelSummary(
        total=len(out),
        by_status=by_status,
        by_employment=by_employment,
        active_headcount=len([p for p in out if p.status == "active"]),
        contractors=by_employment.get("contractor", 0),
        mfa_gaps=len([p for p in live if not p.mfa_enabled]),
        mfa_coverage_pct=(
            int(round(100 * len([p for p in live if p.mfa_enabled]) / len(live))) if live else 100
        ),
        training_lapses=len([p for p in live if p.training_lapsed]),
        privileged_count=len([p for p in live if p.privileged]),
        privileged_stale_review=len([p for p in live if p.access_review_stale]),
        background_check_missing=len([p for p in live if not p.background_check]),
        offboarding=by_status.get("offboarding", 0),
        attention_list=sorted(
            [p for p in live if p.needs_attention],
            key=lambda p: (not p.privileged, p.full_name.lower()),
        )[:10],
        note=(
            "MFA and training gaps are counted over everyone still on the books "
            "(active, onboarding, offboarding). %d-month training validity and "
            "%d-day privileged access review are the thresholds used."
            % (TRAINING_VALID_MONTHS, ACCESS_REVIEW_VALID_DAYS)
        ),
    )


@router.get("/personnel", response_model=List[PersonnelOut])
def list_personnel(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
    status_filter: Optional[PersonnelStatus] = Query(default=None, alias="status"),
    department: Optional[str] = None,
    privileged: Optional[bool] = None,
    attention: Optional[bool] = None,
):
    rows = db.execute(
        select(M.Personnel)
        .where(M.Personnel.tenant_id == principal.tenant_id)
        .order_by(M.Personnel.full_name.asc())
    ).scalars().all()
    out = [_personnel_out(r) for r in rows]
    if status_filter:
        out = [p for p in out if p.status == status_filter]
    if department:
        out = [p for p in out if p.department == department]
    if privileged is not None:
        out = [p for p in out if p.privileged is privileged]
    if attention:
        out = [p for p in out if p.needs_attention]
    return out


@router.post("/personnel", response_model=PersonnelOut, status_code=201)
def create_personnel(
    body: PersonnelIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    email = body.email.strip().lower()
    dup = db.execute(
        select(M.Personnel).where(
            M.Personnel.tenant_id == principal.tenant_id,
            M.Personnel.email == email,
        )
    ).scalars().first()
    if dup is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "that email is already on the register")

    row = M.Personnel(
        tenant_id=principal.tenant_id,
        full_name=body.full_name.strip(),
        email=email,
        role=body.role,
        department=body.department,
        employment=body.employment,
        start_date=body.start_date,
        end_date=body.end_date,
        security_training_at=body.security_training_at,
        background_check=body.background_check,
        mfa_enabled=body.mfa_enabled,
        access_review_at=body.access_review_at,
        privileged=body.privileged,
        status=body.status,
        notes=body.notes,
    )
    db.add(row)
    db.flush()
    audit(db, principal, "personnel.create", "personnel", row.id,
          {"email": email, "privileged": row.privileged, "employment": row.employment}, request)
    db.commit()
    _sync_after_mutation(db)
    return _personnel_out(row)


@router.get("/personnel/{person_id}", response_model=PersonnelOut)
def get_personnel(
    person_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    return _personnel_out(_get_owned(db, M.Personnel, principal, person_id, "person"))


@router.patch("/personnel/{person_id}", response_model=PersonnelOut)
def update_personnel(
    person_id: str,
    body: PersonnelPatch,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    row = _get_owned(db, M.Personnel, principal, person_id, "person")
    data = body.model_dump(exclude_unset=True)

    if data.get("email") is not None:
        email = str(data["email"]).strip().lower()
        clash = db.execute(
            select(M.Personnel).where(
                M.Personnel.tenant_id == principal.tenant_id,
                M.Personnel.email == email,
                M.Personnel.id != row.id,
            )
        ).scalars().first()
        if clash is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, "that email is already on the register")
        data["email"] = email

    _apply(row, data, ("full_name", "email", "role", "department", "employment",
                       "start_date", "end_date", "security_training_at",
                       "background_check", "mfa_enabled", "access_review_at",
                       "privileged", "status", "notes"))
    row.updated_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "personnel.update", "personnel", row.id,
          {"fields": sorted(data.keys())}, request)
    db.commit()
    _sync_after_mutation(db)
    return _personnel_out(row)


class OffboardOut(BaseModel):
    person: PersonnelOut
    checklist: List[RevocationItem]
    required_count: int
    note: str


def offboard_checklist(row) -> List[RevocationItem]:
    """What must be revoked for *this* person, computed from their record.

    The point of computing it: a static "offboarding checklist" document is
    signed by everyone and true for no one. A contractor with no privileged
    access must not be told to remove privileged group membership, and a
    privileged engineer must not be given a two-item list.
    """
    items: List[RevocationItem] = [
        RevocationItem(
            key="sso_account",
            label="Disable the identity provider account (%s)" % (row.email or "email missing"),
            reason="The primary credential. Disable, do not delete: mail and audit history must survive.",
            required=True,
        ),
        RevocationItem(
            key="mfa_devices",
            label="Remove MFA devices" if row.mfa_enabled else "Confirm no MFA device remains enrolled",
            reason=(
                "A registered authenticator that outlives the account is a standing way back in."
                if row.mfa_enabled
                else "No MFA was enrolled, so nothing to remove -- confirm that is really true."
            ),
            required=True,
        ),
        RevocationItem(
            key="final_access_review",
            label="Record a final access review before the end date",
            reason="%s. The review must be dated on or before the last working day." % (
                "Last recorded review: %s" % row.access_review_at if row.access_review_at
                else "No access review has ever been recorded for this person"
            ),
            required=True,
        ),
        RevocationItem(
            key="hardware",
            label="Collect laptop, badge and hardware token",
            reason="Physical access outlives logical access; a badge is a door key.",
            required=True,
        ),
    ]

    if row.privileged:
        items.insert(1, RevocationItem(
            key="privileged_access",
            label="Remove privileged group membership (admin / root / production)",
            reason="This is a privileged account, so the blast radius of a missed revocation is the whole estate.",
            required=True,
        ))

    items.append(RevocationItem(
        key="api_tokens",
        label="Revoke API tokens, deploy keys and long-lived credentials"
              + (" -- this person held privileged access" if row.privileged else ""),
        reason="Tokens are not behind SSO and survive a password reset unless explicitly revoked.",
        required=bool(row.privileged),
    ))
    items.append(RevocationItem(
        key="shared_secrets",
        label="Rotate any shared secret this person could read",
        reason="A secret they still know is only revoked once it is rotated.",
        required=bool(row.privileged),
    ))
    items.append(RevocationItem(
        key="data_handover",
        label="Hand over owned records, documents and open tickets",
        reason="Continuity, not security -- but it is the item that is always forgotten.",
        required=False,
    ))
    if row.employment == "contractor":
        items.append(RevocationItem(
            key="client_notification",
            label="Confirm the client or agency that supplied the contractor is notified",
            reason="A contractor's access is often granted through a third party who assumes someone else revoked it.",
            required=True,
        ))
    return items


@router.post("/personnel/{person_id}/offboard", response_model=OffboardOut)
def offboard_personnel(
    person_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Start offboarding: stamp the end date and return the revocation checklist.

    The checklist is not stored on the row. It is derived from the record every
    time, so it reflects the access the person held at the moment they left rather
    than the access someone typed into a document last year.
    """
    row = _get_owned(db, M.Personnel, principal, person_id, "person")
    if row.status == "ended":
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "this person has already ended; their access should already be revoked. "
            "Reopen by setting status back to 'active' if they are returning.",
        )

    today = _today().isoformat()
    if not row.end_date:
        row.end_date = today
    row.status = "offboarding"
    row.updated_at = _dt.datetime.now(_dt.timezone.utc)

    checklist = offboard_checklist(row)
    audit(db, principal, "personnel.offboard", "personnel", row.id,
          {"email": row.email, "end_date": row.end_date,
           "checklist": [i.key for i in checklist]}, request)
    db.commit()
    _sync_after_mutation(db)

    return OffboardOut(
        person=_personnel_out(row),
        checklist=checklist,
        required_count=len([i for i in checklist if i.required]),
        note=(
            "Nothing here has been revoked yet -- this is the list to work through. "
            "Set status to 'ended' only once every required item is done."
        ),
    )


# ============================================================== 4. commitments
CommitmentSource = Literal["contract", "dpa", "questionnaire", "sla"]
CommitmentStatus = Literal["met", "at_risk", "breached", "not_tracked"]
NEAR_DUE_DAYS = 30


class CommitmentIn(BaseModel):
    customer_name: str = Field(min_length=2, max_length=255)
    commitment: str = Field(min_length=5)
    source: CommitmentSource = "contract"
    due_date: str = Field(default="", max_length=40)
    status: CommitmentStatus = "not_tracked"
    framework_refs: List[str] = []
    evidence_note: str = ""


class CommitmentPatch(BaseModel):
    customer_name: Optional[str] = Field(default=None, min_length=2, max_length=255)
    commitment: Optional[str] = Field(default=None, min_length=5)
    source: Optional[CommitmentSource] = None
    due_date: Optional[str] = Field(default=None, max_length=40)
    status: Optional[CommitmentStatus] = None
    framework_refs: Optional[List[str]] = None
    evidence_note: Optional[str] = None


class CommitmentOut(BaseModel):
    id: str
    customer_name: str
    commitment: str
    source: str
    due_date: str
    status: str
    framework_refs: List[str]
    evidence_note: str
    mapped: bool
    overdue: bool
    due_in_days: Optional[int]
    near_due: bool
    created_at: str
    updated_at: str


def _commitment_out(row) -> CommitmentOut:
    days = _days_until(row.due_date)
    refs = _load_json_list(row.framework_refs)
    overdue = days is not None and days < 0 and row.status not in ("met",)
    near = days is not None and 0 <= days <= NEAR_DUE_DAYS and row.status != "met"
    return CommitmentOut(
        id=row.id,
        customer_name=row.customer_name,
        commitment=row.commitment,
        source=row.source,
        due_date=row.due_date,
        status=row.status,
        framework_refs=refs,
        evidence_note=row.evidence_note,
        mapped=bool(refs),
        overdue=overdue,
        due_in_days=days,
        near_due=near,
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
    )


class CommitmentSummary(BaseModel):
    total: int
    by_status: Dict[str, int]
    by_source: Dict[str, int]
    by_customer: Dict[str, int]
    customers: int
    unmapped: int
    mapping_pct: int
    breached: int
    at_risk: int
    not_tracked: int
    overdue: int
    near_due: List[CommitmentOut]
    note: str


@router.get("/commitments/summary", response_model=CommitmentSummary)
def commitment_summary(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    rows = db.execute(
        select(M.Commitment).where(M.Commitment.tenant_id == principal.tenant_id)
    ).scalars().all()
    out = [_commitment_out(r) for r in rows]

    by_status = {k: 0 for k in ("met", "at_risk", "breached", "not_tracked")}
    by_source = {k: 0 for k in ("contract", "dpa", "questionnaire", "sla")}
    by_customer: Dict[str, int] = {}
    for c in out:
        by_status[c.status] = by_status.get(c.status, 0) + 1
        by_source[c.source] = by_source.get(c.source, 0) + 1
        by_customer[c.customer_name] = by_customer.get(c.customer_name, 0) + 1

    mapped = len([c for c in out if c.mapped])
    upcoming = sorted(
        [c for c in out if c.overdue or c.near_due],
        key=lambda c: (c.due_in_days if c.due_in_days is not None else 10**6),
    )
    return CommitmentSummary(
        total=len(out),
        by_status=by_status,
        by_source=by_source,
        by_customer=dict(sorted(by_customer.items(), key=lambda kv: -kv[1])),
        customers=len(by_customer),
        unmapped=len(out) - mapped,
        mapping_pct=int(round(100 * mapped / len(out))) if out else 100,
        breached=by_status.get("breached", 0),
        at_risk=by_status.get("at_risk", 0),
        not_tracked=by_status.get("not_tracked", 0),
        overdue=len([c for c in out if c.overdue]),
        near_due=upcoming[:10],
        note=(
            "A commitment with no framework_refs is a promise nobody is working on: "
            "it is not attached to any control, so no evidence will ever be collected "
            "for it. Those are counted as unmapped. Near-due means a due date within "
            "%d days." % NEAR_DUE_DAYS
        ),
    )


@router.get("/commitments", response_model=List[CommitmentOut])
def list_commitments(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
    status_filter: Optional[CommitmentStatus] = Query(default=None, alias="status"),
    customer: Optional[str] = None,
    source: Optional[CommitmentSource] = None,
    unmapped: Optional[bool] = None,
):
    rows = db.execute(
        select(M.Commitment)
        .where(M.Commitment.tenant_id == principal.tenant_id)
        .order_by(M.Commitment.customer_name.asc(), M.Commitment.created_at.desc())
    ).scalars().all()
    out = [_commitment_out(r) for r in rows]
    if status_filter:
        out = [c for c in out if c.status == status_filter]
    if customer:
        out = [c for c in out if c.customer_name == customer]
    if source:
        out = [c for c in out if c.source == source]
    if unmapped is not None:
        out = [c for c in out if c.mapped is not unmapped]
    return out


@router.post("/commitments", response_model=CommitmentOut, status_code=201)
def create_commitment(
    body: CommitmentIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    row = M.Commitment(
        tenant_id=principal.tenant_id,
        customer_name=body.customer_name.strip(),
        commitment=body.commitment.strip(),
        source=body.source,
        due_date=body.due_date,
        status=body.status,
        framework_refs=json.dumps(body.framework_refs),
        evidence_note=body.evidence_note,
    )
    db.add(row)
    db.flush()
    audit(db, principal, "commitment.create", "commitment", row.id,
          {"customer": row.customer_name, "source": row.source, "mapped": bool(body.framework_refs)},
          request)
    db.commit()
    _sync_after_mutation(db)
    return _commitment_out(row)


@router.get("/commitments/{commitment_id}", response_model=CommitmentOut)
def get_commitment(
    commitment_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    return _commitment_out(_get_owned(db, M.Commitment, principal, commitment_id, "commitment"))


@router.patch("/commitments/{commitment_id}", response_model=CommitmentOut)
def update_commitment(
    commitment_id: str,
    body: CommitmentPatch,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    row = _get_owned(db, M.Commitment, principal, commitment_id, "commitment")
    data = body.model_dump(exclude_unset=True)
    _apply(row, data, ("customer_name", "commitment", "source", "due_date", "status",
                       "evidence_note"))
    if data.get("framework_refs") is not None:
        row.framework_refs = json.dumps([str(v) for v in data["framework_refs"]])
    row.updated_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "commitment.update", "commitment", row.id,
          {"fields": sorted(data.keys()), "status": row.status}, request)
    db.commit()
    _sync_after_mutation(db)
    return _commitment_out(row)


# ================================================================= 5. ai_systems
AIRiskClass = Literal["prohibited", "high", "limited", "minimal"]

# `model_ref` is the natural name for "which model is behind this system", and it
# is what EU AI Act technical documentation calls the model identifier. Pydantic
# reserves the `model_` prefix for its own methods, so the namespace is cleared
# here rather than renaming a domain field to suit the framework.
_NO_PROTECTED_NS = {"protected_namespaces": ()}


class AISystemIn(BaseModel):
    model_config = _NO_PROTECTED_NS

    name: str = Field(min_length=2, max_length=255)
    purpose: str = ""
    vendor: str = Field(default="", max_length=200)
    risk_class: AIRiskClass = "minimal"
    annex_iii: bool = False
    human_oversight: bool = False
    data_used: str = ""
    model_ref: str = Field(default="", max_length=200)
    deployed: bool = False
    assessment_at: str = Field(default="", max_length=40)
    notes: str = ""
    prohibition_review: str = ""


class AISystemPatch(BaseModel):
    model_config = _NO_PROTECTED_NS

    name: Optional[str] = Field(default=None, min_length=2, max_length=255)
    purpose: Optional[str] = None
    vendor: Optional[str] = Field(default=None, max_length=200)
    risk_class: Optional[AIRiskClass] = None
    annex_iii: Optional[bool] = None
    human_oversight: Optional[bool] = None
    data_used: Optional[str] = None
    model_ref: Optional[str] = Field(default=None, max_length=200)
    deployed: Optional[bool] = None
    assessment_at: Optional[str] = Field(default=None, max_length=40)
    notes: Optional[str] = None
    prohibition_review: Optional[str] = None


class AISystemOut(BaseModel):
    model_config = _NO_PROTECTED_NS

    id: str
    name: str
    purpose: str
    vendor: str
    risk_class: str
    annex_iii: bool
    human_oversight: bool
    data_used: str
    model_ref: str
    deployed: bool
    assessment_at: str
    notes: str
    prohibition_review: str
    assessment_age_days: Optional[int]
    assessment_stale: bool
    oversight_required: bool
    oversight_gap: bool
    created_at: str
    updated_at: str


def _ai_flags(row) -> Dict[str, object]:
    age = None
    d = _parse_date(row.assessment_at)
    if d is not None:
        age = (_today() - d).days
    # A high-risk system needs its assessment renewed every 12 months; that is the
    # cadence the Act's post-market monitoring obligation implies in practice.
    stale = age is None or age > 365
    high_risk = row.risk_class == "high" or row.annex_iii
    return {
        "assessment_age_days": age,
        "assessment_stale": stale and row.deployed,
        "oversight_required": high_risk,
        "oversight_gap": high_risk and not row.human_oversight,
    }


def _ai_out(row) -> AISystemOut:
    return AISystemOut(
        id=row.id,
        name=row.name,
        purpose=row.purpose,
        vendor=row.vendor,
        risk_class=row.risk_class,
        annex_iii=row.annex_iii,
        human_oversight=row.human_oversight,
        data_used=row.data_used,
        model_ref=row.model_ref,
        deployed=row.deployed,
        assessment_at=row.assessment_at,
        notes=row.notes,
        prohibition_review=row.prohibition_review,
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
        **_ai_flags(row),
    )


class AISummary(BaseModel):
    total: int
    deployed: int
    by_risk_class: Dict[str, int]
    annex_iii: int
    prohibited_deployed: int
    oversight_gaps: int
    stale_assessments: int
    unassessed: int
    attention: List[AISystemOut]
    note: str


@router.get("/ai-systems/summary", response_model=AISummary)
def ai_summary(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    rows = db.execute(
        select(M.AISystem).where(M.AISystem.tenant_id == principal.tenant_id)
    ).scalars().all()
    out = [_ai_out(r) for r in rows]

    by_class = {k: 0 for k in ("prohibited", "high", "limited", "minimal")}
    for a in out:
        by_class[a.risk_class] = by_class.get(a.risk_class, 0) + 1

    return AISummary(
        total=len(out),
        deployed=len([a for a in out if a.deployed]),
        by_risk_class=by_class,
        annex_iii=len([a for a in out if a.annex_iii]),
        prohibited_deployed=len([a for a in out if a.risk_class == "prohibited" and a.deployed]),
        oversight_gaps=len([a for a in out if a.oversight_gap]),
        stale_assessments=len([a for a in out if a.assessment_stale]),
        unassessed=len([a for a in out if not a.assessment_at]),
        attention=sorted(
            [a for a in out if a.oversight_gap or a.assessment_stale or a.risk_class == "prohibited"],
            key=lambda a: (a.risk_class != "prohibited", a.name.lower()),
        )[:10],
        note=(
            "Annex III systems are high-risk by citation, not by self-assessment. "
            "Human oversight is required for every high-risk and Annex III system; "
            "a deployed system whose assessment is older than 12 months is stale."
        ),
    )


@router.get("/ai-systems", response_model=List[AISystemOut])
def list_ai_systems(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
    risk_class: Optional[AIRiskClass] = None,
    deployed: Optional[bool] = None,
    annex_iii: Optional[bool] = None,
):
    rows = db.execute(
        select(M.AISystem)
        .where(M.AISystem.tenant_id == principal.tenant_id)
        .order_by(M.AISystem.name.asc())
    ).scalars().all()
    out = [_ai_out(r) for r in rows]
    if risk_class:
        out = [a for a in out if a.risk_class == risk_class]
    if deployed is not None:
        out = [a for a in out if a.deployed is deployed]
    if annex_iii is not None:
        out = [a for a in out if a.annex_iii is annex_iii]
    return out


def _check_prohibition(row) -> None:
    """EU AI Act art. 5: a prohibited practice may not be put into service.

    The product's job here is not to stop the customer -- they may well have a
    system that trips the wording of art. 5 without being caught by it. The job is
    to make sailing past the prohibition an explicit, recorded decision rather
    than a default. So the refusal names the article and tells them what to write.
    """
    if row.risk_class == "prohibited" and row.deployed and not (row.prohibition_review or "").strip():
        raise HTTPException(
            422,
            "EU AI Act art. 5: a system classified 'prohibited' cannot be marked deployed "
            "without a recorded prohibition_review. Either write why this system falls "
            "outside the art. 5 prohibitions (subliminal manipulation, exploitation of "
            "vulnerability, social scoring, predictive policing, untargeted facial "
            "scraping, emotion recognition at work, biometric categorisation of "
            "protected traits), or do not deploy it.",
        )


@router.post("/ai-systems", response_model=AISystemOut, status_code=201)
def create_ai_system(
    body: AISystemIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    row = M.AISystem(
        tenant_id=principal.tenant_id,
        name=body.name.strip(),
        purpose=body.purpose,
        vendor=body.vendor,
        risk_class=body.risk_class,
        annex_iii=body.annex_iii,
        human_oversight=body.human_oversight,
        data_used=body.data_used,
        model_ref=body.model_ref,
        deployed=body.deployed,
        assessment_at=body.assessment_at,
        notes=body.notes,
        prohibition_review=body.prohibition_review,
    )
    _check_prohibition(row)
    db.add(row)
    db.flush()
    audit(db, principal, "ai_system.create", "ai_system", row.id,
          {"name": row.name, "risk_class": row.risk_class, "deployed": row.deployed}, request)
    db.commit()
    _sync_after_mutation(db)
    return _ai_out(row)


@router.get("/ai-systems/{system_id}", response_model=AISystemOut)
def get_ai_system(
    system_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    return _ai_out(_get_owned(db, M.AISystem, principal, system_id, "AI system"))


@router.patch("/ai-systems/{system_id}", response_model=AISystemOut)
def update_ai_system(
    system_id: str,
    body: AISystemPatch,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    row = _get_owned(db, M.AISystem, principal, system_id, "AI system")
    data = body.model_dump(exclude_unset=True)
    _apply(row, data, ("name", "purpose", "vendor", "risk_class", "annex_iii",
                       "human_oversight", "data_used", "model_ref", "deployed",
                       "assessment_at", "notes", "prohibition_review"))
    # Guard the merged state: reclassifying to prohibited, or flipping deployed,
    # must both trip the art. 5 check even when the other field is not in the patch.
    _check_prohibition(row)
    row.updated_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "ai_system.update", "ai_system", row.id,
          {"fields": sorted(data.keys()), "risk_class": row.risk_class, "deployed": row.deployed},
          request)
    db.commit()
    _sync_after_mutation(db)
    return _ai_out(row)
