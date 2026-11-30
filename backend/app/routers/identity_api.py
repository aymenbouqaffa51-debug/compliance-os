"""SCIM administration: token lifecycle, group-to-role mapping, provisioning history.

WHY THIS IS A SEPARATE ROUTER FROM THE SCIM ENDPOINT
----------------------------------------------------
/scim/v2 is authenticated by a BEARER TOKEN an IdP holds. These endpoints are
authenticated by a HUMAN ADMIN's session and are how that token is created and revoked.
Putting them in one router would mean one mis-ordered dependency makes a machine token
sufficient to mint another machine token -- a privilege a SCIM client must never have.

THE GROUP-MAPPING RULE, ENFORCED HERE
The only place a role can be granted from an IdP group is `PUT /groups/{id}/role`. That
requires an administrator session, writes an audit record naming that administrator, and
validates the role against the workspace vocabulary. There is no wildcard and no implicit
grant, which is what stops "the IdP has a group called Admins" from becoming admin here.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, models_identity, schemas
from ..db import get_db
from ..deps import Principal, audit, require_admin

router = APIRouter(prefix="/api/identity", tags=["identity"])

# Roles a group mapping may grant. Deliberately the WORKSPACE vocabulary, so a mapping
# cannot grant a tenant-level role that bypasses workspace isolation.
GRANTABLE_ROLES = ("admin", "compliance_manager", "auditor", "employee")


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _token_payload(row: models_identity.ScimToken) -> dict:
    """Serialise a SCIM token WITHOUT its digest.

    `token_prefix` is the first characters of the raw token, so an administrator can tell
    two tokens apart in a list. The digest itself is never returned: it is the value that
    would let somebody authenticate.
    """
    return {
        "id": row.id,
        "label": row.label or "",
        "token_prefix": row.token_prefix or "",
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
        "is_active": row.revoked_at is None and (
            row.expires_at is None or
            (row.expires_at if row.expires_at.tzinfo else
             row.expires_at.replace(tzinfo=_dt.timezone.utc)) > _now()
        ),
    }


@router.get("/scim/tokens")
def list_scim_tokens(principal: Principal = Depends(require_admin),
                     db: Session = Depends(get_db)):
    rows = db.execute(
        select(models_identity.ScimToken)
        .where(models_identity.ScimToken.tenant_id == principal.tenant_id)
        .order_by(models_identity.ScimToken.created_at.desc())
    ).scalars().all()
    return {
        "tokens": [_token_payload(row) for row in rows],
        "scim_base_url": "/scim/v2",
        "hint": "Create one token per identity provider, then paste it into the SCIM "
                "connector. It is shown once.",
    }


@router.post("/scim/tokens", status_code=201)
def create_scim_token(body: schemas.ScimTokenIn, request: Request,
                      principal: Principal = Depends(require_admin),
                      db: Session = Depends(get_db)):
    """Mint a SCIM token. The raw value is returned ONCE.

    Only its SHA-256 is stored, so a database dump cannot be replayed against the
    provisioning endpoint. That is also why the response cannot be re-read: an operator
    who loses the value rotates rather than recovering it.
    """
    raw = secrets.token_urlsafe(32)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()

    expires_at = None
    if body.expires_in_days:
        expires_at = _now() + _dt.timedelta(days=int(body.expires_in_days))

    row = models_identity.ScimToken(
        tenant_id=principal.tenant_id,
        label=(body.label or "")[:120],
        token_sha256=digest,
        token_prefix=raw[:8],
        created_by=principal.user.id,
        expires_at=expires_at,
    )
    db.add(row)
    db.flush()

    audit(db, principal, "identity.scim_token.create", "scim_token", row.id,
          {"label": row.label, "token_prefix": row.token_prefix,
           "expires_at": expires_at.isoformat() if expires_at else None},
          request)
    db.commit()
    db.refresh(row)

    payload = _token_payload(row)
    payload["token"] = raw
    payload["token_note"] = (
        "Shown once. Only its SHA-256 digest is stored, so this value cannot be retrieved "
        "again -- paste it into the connector now, or rotate."
    )
    return payload


@router.post("/scim/tokens/{token_id}/rotate", status_code=201)
def rotate_scim_token(token_id: str, request: Request,
                      principal: Principal = Depends(require_admin),
                      db: Session = Depends(get_db)):
    """Issue a replacement token and revoke the old one in ONE transaction.

    Rotation is the recovery path for a lost token AND the response to a suspected leak.
    Both happen together so there is never a window where two live tokens exist for one
    connector and nobody knows which is in use.
    """
    old = db.get(models_identity.ScimToken, token_id)
    if old is None or old.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "token not found")
    if old.revoked_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "this token is already revoked")

    old.revoked_at = _now()
    old.revoked_by = principal.user.id

    raw = secrets.token_urlsafe(32)
    replacement = models_identity.ScimToken(
        tenant_id=principal.tenant_id,
        label=old.label,
        token_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        token_prefix=raw[:8],
        created_by=principal.user.id,
        expires_at=old.expires_at,
    )
    db.add(replacement)
    db.flush()

    audit(db, principal, "identity.scim_token.rotate", "scim_token", replacement.id,
          {"replaced": old.id, "revoked": True}, request)
    db.commit()
    db.refresh(replacement)

    payload = _token_payload(replacement)
    payload["token"] = raw
    payload["replaces"] = old.id
    return payload


@router.delete("/scim/tokens/{token_id}", status_code=204)
def revoke_scim_token(token_id: str, request: Request,
                      principal: Principal = Depends(require_admin),
                      db: Session = Depends(get_db)):
    """Revoke immediately. The guard checks `revoked_at` on every request."""
    row = db.get(models_identity.ScimToken, token_id)
    if row is None or row.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "token not found")
    if row.revoked_at is None:
        row.revoked_at = _now()
        row.revoked_by = principal.user.id
        audit(db, principal, "identity.scim_token.revoke", "scim_token", row.id, {}, request)
        db.commit()
    return None


# ------------------------------------------------------------- group mapping

@router.get("/scim/groups")
def list_group_mappings(principal: Principal = Depends(require_admin),
                        db: Session = Depends(get_db)):
    rows = db.execute(
        select(models_identity.ScimGroupMapping)
        .where(models_identity.ScimGroupMapping.tenant_id == principal.tenant_id)
        .order_by(models_identity.ScimGroupMapping.group_key)
    ).scalars().all()
    return {
        "groups": [
            {
                "id": row.id,
                "group_key": row.group_key,
                "display_name": row.display_name or "",
                "role": row.role,
                "client_id": row.client_id or "",
                "is_active": bool(row.is_active),
                "updated_at": row.updated_at.isoformat() if row.updated_at else None,
            }
            for row in rows
        ],
        "grantable_roles": list(GRANTABLE_ROLES),
        "rule": "A group grants nothing until an administrator sets a role here. "
                "SCIM itself can never assign a role.",
    }


@router.post("/scim/groups", status_code=201)
def create_group_mapping(body: schemas.ScimGroupMappingIn, request: Request,
                         principal: Principal = Depends(require_admin),
                         db: Session = Depends(get_db)):
    """Create an explicit group-to-role mapping.

    This is the ONLY path by which an IdP group can grant privilege, and it requires an
    administrator session, a validated role, and an audit record naming that administrator.
    """
    if body.role not in GRANTABLE_ROLES:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "role must be one of %s" % ", ".join(GRANTABLE_ROLES))

    key = body.group_key.strip().lower()
    if not key:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "group_key is required")

    client_id = (body.client_id or "").strip()
    if client_id:
        client = db.get(models.ClientRecord, client_id)
        if client is None or client.tenant_id != principal.tenant_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "workspace not found")

    existing = db.execute(
        select(models_identity.ScimGroupMapping).where(
            models_identity.ScimGroupMapping.tenant_id == principal.tenant_id,
            models_identity.ScimGroupMapping.group_key == key,
        )
    ).scalars().first()
    if existing is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "this group is already mapped")

    row = models_identity.ScimGroupMapping(
        tenant_id=principal.tenant_id,
        group_key=key[:200],
        display_name=(body.display_name or key)[:200],
        role=body.role,
        client_id=client_id[:32],
        is_active=bool(body.is_active),
        created_by=principal.user.id,
    )
    db.add(row)
    db.flush()
    audit(db, principal, "identity.scim_group.create", "scim_group", row.id,
          {"group_key": key, "role": body.role, "client_id": client_id}, request)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "group_key": row.group_key, "role": row.role,
            "is_active": bool(row.is_active)}


@router.put("/scim/groups/{group_id}/role")
def set_group_role(group_id: str, request: Request, body: dict,
                   principal: Principal = Depends(require_admin),
                   db: Session = Depends(get_db)):
    """Grant or change a group's role. Administrator-only, audited, role-validated."""
    row = db.get(models_identity.ScimGroupMapping, group_id)
    if row is None or row.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "group mapping not found")

    role = str(body.get("role") or "").strip()
    if role not in GRANTABLE_ROLES:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "role must be one of %s" % ", ".join(GRANTABLE_ROLES))

    previous = row.role
    row.role = role
    row.updated_at = _now()

    audit(db, principal, "identity.scim_group.role", "scim_group", row.id,
          {"group_key": row.group_key, "from": previous, "to": role}, request)
    db.commit()
    return {"id": row.id, "group_key": row.group_key, "role": row.role,
            "previous_role": previous}


@router.delete("/scim/groups/{group_id}", status_code=204)
def delete_group_mapping(group_id: str, request: Request,
                         principal: Principal = Depends(require_admin),
                         db: Session = Depends(get_db)):
    row = db.get(models_identity.ScimGroupMapping, group_id)
    if row is None or row.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "group mapping not found")
    audit(db, principal, "identity.scim_group.delete", "scim_group", row.id,
          {"group_key": row.group_key, "role": row.role}, request)
    db.delete(row)
    db.commit()
    return None


@router.get("/scim/events")
def list_scim_events(limit: int = 100, principal: Principal = Depends(require_admin),
                     db: Session = Depends(get_db)):
    """Provisioning history: what the IdP did, in order, with outcomes.

    The first thing a customer asks during onboarding is "why did my user not appear".
    Without this, the answer is a log grep across a container.
    """
    capped = max(1, min(int(limit), 500))
    rows = db.execute(
        select(models_identity.ScimEvent)
        .where(models_identity.ScimEvent.tenant_id == principal.tenant_id)
        .order_by(models_identity.ScimEvent.created_at.desc())
        .limit(capped)
    ).scalars().all()
    return {
        "events": [
            {
                "id": row.id,
                "operation": row.operation,
                "resource_type": row.resource_type,
                "resource_id": row.resource_id,
                "outcome": row.outcome,
                "detail": json.loads(row.detail) if row.detail else {},
                "created_at": row.created_at.isoformat() if row.created_at else None,
            }
            for row in rows
        ],
        "count": len(rows),
    }


# ------------------------------------------------------------------ overview

@router.get("/status")
def identity_status(principal: Principal = Depends(require_admin),
                    db: Session = Depends(get_db)):
    """One honest summary of identity state for the Security Center overview."""
    configurations = db.execute(
        select(models_identity.SsoConfiguration).where(
            models_identity.SsoConfiguration.tenant_id == principal.tenant_id
        )
    ).scalars().all()
    tokens = db.execute(
        select(models_identity.ScimToken).where(
            models_identity.ScimToken.tenant_id == principal.tenant_id
        )
    ).scalars().all()
    groups = db.execute(
        select(models_identity.ScimGroupMapping).where(
            models_identity.ScimGroupMapping.tenant_id == principal.tenant_id
        )
    ).scalars().all()

    active_tokens = [t for t in tokens if t.revoked_at is None]
    return {
        "sso": [
            {"protocol": row.protocol,
             "enabled": bool(row.is_enabled),
             "preset": row.preset,
             "display_name": row.display_name}
            for row in configurations
        ],
        "sso_enabled_count": sum(1 for row in configurations if row.is_enabled),
        "scim": {
            "total_tokens": len(tokens),
            "active_tokens": len(active_tokens),
            "group_mappings": len(groups),
            "active_group_mappings": sum(1 for g in groups if g.is_active),
        },
        "enforced_mfa": bool(principal.tenant.enforce_mfa),
    }
