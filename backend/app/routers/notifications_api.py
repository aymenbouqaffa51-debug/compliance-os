"""In-app notifications (2c).

SCOPING: every query filters by `principal.tenant_id` AND the caller's own user id. A
notification is addressed to a person, so a colleague reading it would leak the existence of a
workspace they may not be a member of. Cross-tenant access is a 404, not a 403.
"""

from __future__ import annotations

import datetime as _dt

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import models_workflows, notify
from ..db import get_db
from ..deps import Principal, get_principal

router = APIRouter(prefix="/api/notifications", tags=["notifications"])


def _user_id(principal: Principal) -> str:
    return getattr(principal.user, "id", "") or ""


@router.get("")
def list_notifications(
    unread_only: bool = Query(False),
    limit: int = Query(50, ge=1, le=200),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    q = select(models_workflows.Notification).where(
        models_workflows.Notification.tenant_id == principal.tenant_id,
        models_workflows.Notification.user_id == _user_id(principal),
    )
    if unread_only:
        q = q.where(models_workflows.Notification.read_at.is_(None))
    rows = db.execute(
        q.order_by(models_workflows.Notification.created_at.desc()).limit(limit)
    ).scalars().all()
    return {
        "unread": notify.unread_count(db, principal.tenant_id, _user_id(principal)),
        "items": [
            {
                "id": r.id, "kind": r.kind, "title": r.title, "body": r.body,
                "link": r.link,
                "read_at": r.read_at.isoformat() if r.read_at else None,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
    }


@router.post("/{notification_id}/read")
def mark_read(
    notification_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    row = db.get(models_workflows.Notification, notification_id)
    # A notification belonging to another user in the SAME tenant is still a 404: the row is
    # addressed to one person, so its existence is not the caller's business.
    if (
        row is None
        or row.tenant_id != principal.tenant_id
        or row.user_id != _user_id(principal)
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
    if row.read_at is None:
        row.read_at = _dt.datetime.now(_dt.timezone.utc)
        db.commit()
    return {"ok": True, "unread": notify.unread_count(db, principal.tenant_id, _user_id(principal))}


@router.post("/read-all")
def mark_all_read(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Mark every unread notification for this user read.

    A single UPDATE rather than a loop: the caller may have hundreds, and the count is what
    the bell shows, so this must be atomic from the UI's point of view.
    """
    db.execute(
        update(models_workflows.Notification)
        .where(
            models_workflows.Notification.tenant_id == principal.tenant_id,
            models_workflows.Notification.user_id == _user_id(principal),
            models_workflows.Notification.read_at.is_(None),
        )
        .values(read_at=_dt.datetime.now(_dt.timezone.utc))
    )
    db.commit()
    return {"ok": True, "unread": 0}


@router.get("/due")
def due_items(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Overdue training, access reviews, BCP tests and incident deadlines for this tenant.

    Exposed because the dashboard needs it and the reminder producer uses the same function --
    one definition of "overdue", so the badge and the reminder can never disagree.
    """
    return notify.due_workflows(db, principal.tenant_id)
