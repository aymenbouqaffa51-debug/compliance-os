"""2j: superadmin tenant-entitlement override (manual B2B activation).

WHY THIS EXISTS AS AN ENDPOINT AND NOT JUST A CLI
The CLI needs shell access on the host. The operator who sold a bank-transfer deal is often not
the person with SSH -- they are in the app, looking at the tenant. Requiring a shell for a routine
commercial act is how operators end up hand-editing rows over someone's shoulder.

WHY IT IS SEPARATE FROM THE CUSTOMER BILLING ROUTER
Customer-facing billing endpoints are scoped to one tenant and require only `admin`. This one
reaches EVERY tenant, so it requires `superadmin` and lives in its own router: keeping it apart
means a mistake in the tenant-scoped router cannot expose cross-tenant plan changes.

WHAT IT REFUSES TO DO
It will not fabricate a Stripe subscription id. `provider` becomes `manual`, so a later
reconciliation ("why is this tenant not paying Stripe?") has a truthful answer in the data.
"""

from __future__ import annotations

import datetime as _dt

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, models_billing
from ..db import get_db
from ..deps import Principal, audit, get_principal, require_superadmin
from .billing import PLANS_BY_ID

router = APIRouter(prefix="/api/operator", tags=["operator"])


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


class EntitlementIn(BaseModel):
    plan_id: str = Field(min_length=1, max_length=40)
    interval: str = "month"
    #: 0 = no end date. >0 is how a comped period lapses on its own.
    expires_days: int = 0
    note: str = "manual activation"


@router.get("/tenants")
def list_tenants(
    principal: Principal = Depends(require_superadmin),
    db: Session = Depends(get_db),
):
    """Every tenant with its current plan, for the operator console."""
    tenants = db.execute(
        select(models.Tenant).order_by(models.Tenant.created_at.desc())
    ).scalars().all()
    subs = {
        s.tenant_id: s
        for s in db.execute(select(models_billing.TenantSubscription)).scalars().all()
    }
    return [
        {
            "id": t.id, "name": t.name, "slug": t.slug,
            "plan_id": getattr(subs.get(t.id), "plan_id", "") or "",
            "status": getattr(subs.get(t.id), "status", "") or "",
            "provider": getattr(subs.get(t.id), "provider", "") or "",
            "current_period_end": (
                subs[t.id].current_period_end.isoformat()
                if subs.get(t.id) and subs[t.id].current_period_end else None
            ),
        }
        for t in tenants
    ]


@router.put("/tenants/{tenant_id}/entitlement")
def set_entitlement(
    tenant_id: str,
    body: EntitlementIn,
    request: Request,
    principal: Principal = Depends(require_superadmin),
    db: Session = Depends(get_db),
):
    """Set a tenant's plan without a payment provider.

    Recorded as `provider=manual` with an empty `subscription_id`: a fabricated Stripe id would
    corrupt any future reconciliation, and hiding the fact that no payment was taken would make
    the revenue report wrong.
    """
    if body.plan_id not in PLANS_BY_ID:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "unknown plan; choose one of %s" % ", ".join(sorted(PLANS_BY_ID)),
        )
    if body.interval not in ("month", "year"):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "interval must be month or year")

    tenant = db.get(models.Tenant, tenant_id)
    if tenant is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "tenant not found")

    sub = db.execute(
        select(models_billing.TenantSubscription).where(
            models_billing.TenantSubscription.tenant_id == tenant_id
        )
    ).scalars().first()
    if sub is None:
        sub = models_billing.TenantSubscription(tenant_id=tenant_id)
        db.add(sub)

    plan = PLANS_BY_ID[body.plan_id]
    sub.provider = "manual"
    sub.plan_id = body.plan_id
    sub.interval = body.interval
    sub.currency = "MAD"
    sub.unit_amount = int(
        plan.get("price_mad_annual") if body.interval == "year" else plan.get("price_mad", 0)
    ) or 0
    # Same status string Stripe uses, so entitlement checks need no special case.
    sub.status = "active"
    sub.current_period_end = (
        _now() + _dt.timedelta(days=body.expires_days) if body.expires_days else None
    )
    sub.updated_at = _now()

    audit(
        db, principal, "operator.entitlement.set", "tenant", tenant_id,
        {"plan": body.plan_id, "interval": body.interval, "note": body.note},
        request,
    )
    db.commit()
    return {
        "tenant_id": tenant_id,
        "plan_id": sub.plan_id,
        "status": sub.status,
        "provider": sub.provider,
        "current_period_end": (
            sub.current_period_end.isoformat() if sub.current_period_end else None
        ),
    }


@router.get("/plans")
def list_plans(principal: Principal = Depends(require_superadmin)):
    """The plan catalogue as the operator console needs it (id, name, seats, clients)."""
    return [
        {
            "id": p["id"], "name": p["name"], "price_mad": p.get("price_mad", 0),
            "seats": p.get("seats", 0), "clients_included": p.get("clients_included", 0),
        }
        for p in PLANS_BY_ID.values()
    ]


# Dedicated router: the brief pins this path at /api/system/sovereignty-posture, and the
# operator router is mounted under /api/operator for the admin console.
system_router = APIRouter(prefix="/api/system", tags=["system"])


@system_router.get("/sovereignty-posture")
def sovereignty_posture(principal: Principal = Depends(get_principal),
                        db: Session = Depends(get_db)):
    """Live platform trust packet for Banking (BAM) and Government (DGSSI/CNDP) review.

    Every field is computed from live state. A value that cannot be read is null with a
    reason rather than a comfortable default, because an unverifiable claim in a procurement
    file is worse than a documented gap.
    """
    from compliance_os import sovereignty
    from .. import audit_chain

    chain = audit_chain.verify_tenant_chain(db, models, principal.tenant_id)
    return sovereignty.build_sovereignty_posture(
        db=db, models=models, tenant_id=principal.tenant_id, audit_chain=chain)
