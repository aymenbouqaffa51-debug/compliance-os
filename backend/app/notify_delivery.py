"""External and in-app fan-out for durable notification outbox rows."""
from __future__ import annotations

import os
from typing import Any, Dict

from sqlalchemy import select

from compliance_os import webhook_delivery

from . import mailer, models
from .notify import notify_user


def deliver_outbox(db, row, payload: Dict[str, Any]) -> None:
    """Deliver one tenant-scoped event; raise on configured sink failure for outbox retry."""
    admins = db.execute(
        select(models.User).where(
            models.User.tenant_id == row.tenant_id,
            models.User.role.in_(("admin", "owner", "client_admin", "platform_admin")),
        )
    ).scalars().all()
    title = str(payload.get("title") or row.kind.replace("_", " "))[:300]
    message = str(payload.get("message") or "")
    link = str(payload.get("link") or "")

    # No SMTP means email is unconfigured, not delivered. In-app notifications remain
    # available; the integrations API exposes the missing SMTP state to administrators.
    if mailer.is_configured():
        subject = "KratoSsec: " + title
        text_body = message + (("\n\n" + link) if link else "")
        for user in admins:
            if user.email:
                mailer.send(user.email, subject, text_body)

    if row.client_id:
        channels = db.execute(
            select(models.DriftAlertChannel).where(
                models.DriftAlertChannel.tenant_id == row.tenant_id,
                models.DriftAlertChannel.client_id == row.client_id,
                models.DriftAlertChannel.enabled.is_(True),
            )
        ).scalars().all()
        webhook_secret = os.environ.get("COMPLIANCE_OUTBOUND_WEBHOOK_SECRET", "")
        for channel in channels:
            if channel.channel not in ("webhook", "slack"):
                continue
            if len(webhook_secret) < 32:
                raise RuntimeError("outbound webhook signing secret is not configured")
            event = {
                "id": row.id,
                "type": row.kind,
                "tenant_id": row.tenant_id,
                "client_id": row.client_id,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "data": payload,
            }
            if channel.channel == "slack":
                event = {"text": "*%s*\n%s" % (title, message)}
            result = webhook_delivery.deliver(
                channel.target, event, timeout=15,
                signing_secret=webhook_secret, tenant_id=row.tenant_id,
            )
            if not result.get("ok"):
                raise RuntimeError("outbound webhook delivery failed: %s" %
                                   (result.get("error") or "unknown error"))

    # The receiver must deduplicate remote webhook retries by event.id: a process can die
    # after a remote 2xx and before the outbox row is marked sent (at-least-once delivery).
    for user in admins:
        notify_user(
            db,
            tenant_id=row.tenant_id,
            user_id=getattr(user, "id", ""),
            kind=row.kind,
            title=title,
            body=message,
            link=link,
        )
