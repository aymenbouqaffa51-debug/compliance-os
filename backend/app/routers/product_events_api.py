"""Funnel API: the tenant records its own steps, an operator reads the aggregate.

TWO AUDIENCES, DELIBERATELY SEPARATED
* `POST /api/product-events` — any authenticated member records a step for their OWN tenant.
  The tenant id comes from the session and is never accepted from the body, so one tenant
  cannot write funnel data into another's.
* `GET /api/product-events/funnel` — platform operators only (`require_admin`). A customer
  admin reading the cross-tenant aggregate would leak the existence and size of other
  customers, which is commercially sensitive even without names attached.

Why not just log lines: a funnel computed by grepping logs cannot answer "how many tenants
connected an integration within 24h of signup", and cannot be reproduced later.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import models, product_events
from ..deps import Principal, get_db, get_principal, require_admin

router = APIRouter(prefix="/api/product-events", tags=["product-events"])


class EventIn(BaseModel):
    event: str = Field(min_length=3, max_length=60)
    client_id: str = ""
    properties: Dict[str, Any] = {}


@router.get("/steps")
def list_steps(principal: Principal = Depends(get_principal)):
    """The closed step set. The UI renders progress from this, not from a hardcoded list."""
    _ = principal
    return {"steps": list(product_events.STEPS),
            "activation": list(product_events.ACTIVATION_STEPS)}


@router.post("", status_code=201)
def record_event(
    body: EventIn,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Record one step for the caller's own tenant."""
    if body.client_id:
        # A client_id in the body must belong to the caller's tenant, or the event would
        # attribute one customer's progress to another.
        client = db.get(models.ClientRecord, body.client_id)
        if client is None or client.tenant_id != principal.tenant_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "workspace not found")

    ok = product_events.record(
        db, models,
        tenant_id=principal.tenant_id,
        event=body.event,
        client_id=body.client_id,
        user_id=getattr(principal.user, "id", ""),
        properties=body.properties,
    )
    if not ok:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "unknown event. Valid steps are: %s" % ", ".join(product_events.STEPS),
        )
    db.commit()
    return {"recorded": True, "event": body.event}


@router.get("/funnel")
def funnel(
    days: int = Query(30, ge=1, le=365),
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Cross-tenant funnel for platform operators only."""
    _ = principal
    since = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=days)
    return {
        **product_events.funnel(db, models, since=since),
        "activation": product_events.activation_summary(db, models),
    }


@router.get("/funnel/me")
def my_funnel(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The caller's own progress. Used by the onboarding checklist, scoped to one tenant."""
    since = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=365)
    data = product_events.funnel(
        db, models, since=since, tenant_id=principal.tenant_id
    )
    reached = {s["step"] for s in data["steps"] if s["tenants"] > 0}
    return {
        "steps": data["steps"],
        "reached": sorted(reached),
        "next_step": next(
            (s for s in product_events.STEPS if s not in reached), None
        ),
    }
