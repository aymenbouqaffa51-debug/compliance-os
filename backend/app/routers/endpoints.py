"""Endpoint posture agent: enrollment, check-in and fleet posture.

WHY A SEPARATE AUTH PATH
------------------------
The agent is a machine, not a user. It cannot hold a session, and it must not be able to do
anything except post posture for ONE client. So it authenticates with a scoped enrollment
token, and the token grants exactly that one route.

THE RLS PROBLEM THIS SOLVES
---------------------------
`deps.get_principal` binds `app.current_tenant_id` for every logged-in request. A token
request never runs it, so without an explicit bind the PostgreSQL policy would see no tenant
and reject the insert. `checkin` therefore calls `set_tenant_context` itself, after the token
has proved which tenant it belongs to -- the token is the only source of that fact, so it must
be verified BEFORE the bind.

TOKEN HANDLING
--------------
Only the SHA-256 of the token is stored; the plaintext is returned once at creation. The
comparison uses `hmac.compare_digest` so it does not leak the hash prefix by timing. A token
is bound to exactly one client: a valid token presented for another client's id is refused,
so a leaked agent credential cannot enumerate or poison a sibling workspace.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import secrets
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models_product as P
from ..db import get_db, set_tenant_context
from ..deps import Principal, get_principal

router = APIRouter(prefix="/api", tags=["endpoints"])

#: A device that has not reported in this many days is stale. The MDM checks treat a stale
#: check-in as UNKNOWN rather than as its last observed value: an agent that stopped talking
#: a week ago proves nothing about the machine today.
STALE_AFTER_DAYS = 7

_OS_FAMILIES = {"macos", "windows", "linux"}


# --------------------------------------------------------------------- schemas
class PostureIn(BaseModel):
    hostname: str = Field(default="", max_length=255)
    os_family: str = Field(default="", max_length=20)
    os_version: str = Field(default="", max_length=120)
    disk_encrypted: Optional[bool] = None
    firewall_enabled: Optional[bool] = None
    edr_running: Optional[bool] = None
    screen_lock_seconds: Optional[int] = None
    serial: str = Field(default="", max_length=255)
    agent_version: str = Field(default="", max_length=40)


class CheckinOut(BaseModel):
    device_id: str
    hostname: str
    stale_after_days: int


class TokenCreatedOut(BaseModel):
    id: str
    token: str          # returned ONCE; only the hash is stored
    client_id: str
    label: str


class TokenOut(BaseModel):
    id: str
    client_id: str
    label: str
    created_by: str
    revoked: bool
    last_used_at: Optional[str] = None
    checkin_count: int
    created_at: Optional[str] = None


class DeviceOut(BaseModel):
    id: str
    hostname: str
    os_family: str
    os_version: str
    disk_encrypted: Optional[bool]
    firewall_enabled: Optional[bool]
    edr_running: Optional[bool]
    screen_lock_seconds: Optional[int]
    agent_version: str
    last_checkin_at: Optional[str]
    stale: bool
    days_since_checkin: Optional[float]


# --------------------------------------------------------------------- helpers
def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _auth_error(detail: str = "invalid enrollment token") -> HTTPException:
    """One message for every failure, so a probe cannot distinguish the reason."""
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail)


def _device_out(row: P.EndpointDevice) -> DeviceOut:
    now = _dt.datetime.now(_dt.timezone.utc)
    last = row.last_checkin_at
    days: Optional[float] = None
    if last is not None:
        if last.tzinfo is None:
            last = last.replace(tzinfo=_dt.timezone.utc)
        days = (now - last).total_seconds() / 86400.0
    return DeviceOut(
        id=row.id,
        hostname=row.hostname or "",
        os_family=row.os_family or "",
        os_version=row.os_version or "",
        disk_encrypted=row.disk_encrypted,
        firewall_enabled=row.firewall_enabled,
        edr_running=row.edr_running,
        screen_lock_seconds=row.screen_lock_seconds,
        agent_version=row.agent_version or "",
        last_checkin_at=(last.isoformat() if last is not None else None),
        stale=(days is None or days > STALE_AFTER_DAYS),
        days_since_checkin=(round(days, 2) if days is not None else None),
    )


# --------------------------------------------------------------------- check-in
@router.post("/clients/{client_id}/endpoints/checkin", response_model=CheckinOut)
def checkin(
    client_id: str,
    body: PostureIn,
    db: Session = Depends(get_db),
    x_enrollment_token: str = Header(default=""),
) -> CheckinOut:
    """Record one device's posture. Authenticated by enrollment token, not a session."""
    if not x_enrollment_token:
        raise _auth_error()

    presented = _hash_token(x_enrollment_token.strip())

    # Resolve by hash prefix is not enough: compare in constant time against every candidate
    # for this client. The client_id is checked AFTER the digest match, and both failures
    # return the same message.
    candidates = db.execute(
        select(P.EndpointEnrollmentToken).where(
            P.EndpointEnrollmentToken.client_id == client_id,
        )
    ).scalars().all()

    token_row = None
    for row in candidates:
        if hmac.compare_digest(str(row.token_hash or ""), presented):
            token_row = row
            break
    if token_row is None:
        raise _auth_error()
    if token_row.revoked:
        raise _auth_error()
    # The token is scoped to one client. A valid token presented for a different client's id
    # must not work, or a leaked agent credential could write into a sibling workspace.
    if str(token_row.client_id) != str(client_id):
        raise _auth_error()
    now = _dt.datetime.now(_dt.timezone.utc)
    if token_row.expires_at is not None:
        expires = token_row.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=_dt.timezone.utc)
        if now > expires:
            raise _auth_error()

    # BIND THE TENANT. This is the whole point: a token request has no Principal, so without
    # this the PostgreSQL RLS policy would reject the row for lack of `app.current_tenant_id`.
    set_tenant_context(db, token_row.tenant_id)

    os_family = (body.os_family or "").strip().lower()
    if os_family and os_family not in _OS_FAMILIES:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            "os_family must be one of: macos, windows, linux")

    serial_hash = hashlib.sha256((body.serial or body.hostname or "").encode("utf-8")).hexdigest()
    raw_sha = hashlib.sha256(
        body.model_dump_json(exclude_none=False).encode("utf-8")).hexdigest()

    existing = db.execute(
        select(P.EndpointDevice).where(
            P.EndpointDevice.client_id == client_id,
            P.EndpointDevice.serial_hash == serial_hash,
        )
    ).scalars().first()

    if existing is None:
        existing = P.EndpointDevice(
            tenant_id=token_row.tenant_id,
            client_id=client_id,
            hostname=body.hostname,
            os_family=os_family,
            os_version=body.os_version,
            disk_encrypted=body.disk_encrypted,
            firewall_enabled=body.firewall_enabled,
            edr_running=body.edr_running,
            screen_lock_seconds=body.screen_lock_seconds,
            serial_hash=serial_hash,
            agent_version=body.agent_version,
            last_checkin_at=now,
            raw_posture_sha256=raw_sha,
        )
        db.add(existing)
    else:
        existing.tenant_id = token_row.tenant_id
        existing.hostname = body.hostname
        existing.os_family = os_family
        existing.os_version = body.os_version
        # A NULL stays NULL: the agent could not read it, which is not the same as "false".
        existing.disk_encrypted = body.disk_encrypted
        existing.firewall_enabled = body.firewall_enabled
        existing.edr_running = body.edr_running
        existing.screen_lock_seconds = body.screen_lock_seconds
        existing.agent_version = body.agent_version
        existing.last_checkin_at = now
        existing.raw_posture_sha256 = raw_sha
        existing.updated_at = now

    token_row.last_used_at = now
    token_row.checkin_count = int(token_row.checkin_count or 0) + 1

    db.commit()
    db.refresh(existing)
    return CheckinOut(device_id=existing.id, hostname=existing.hostname or "",
                      stale_after_days=STALE_AFTER_DAYS)


# --------------------------------------------------------------------- management
@router.post("/clients/{client_id}/endpoints/tokens", response_model=TokenCreatedOut,
             status_code=201)
def create_token(
    client_id: str,
    label: str = "",
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> TokenCreatedOut:
    """Mint a scoped enrollment token. The plaintext is returned exactly once."""
    plaintext = "kre_" + secrets.token_urlsafe(32)
    row = P.EndpointEnrollmentToken(
        tenant_id=principal.tenant_id,
        client_id=client_id,
        token_hash=_hash_token(plaintext),
        label=label,
        created_by=str(getattr(principal.user, "email", "") or ""),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return TokenCreatedOut(id=row.id, token=plaintext, client_id=client_id, label=label)


@router.get("/clients/{client_id}/endpoints/tokens", response_model=List[TokenOut])
def list_tokens(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> List[TokenOut]:
    rows = db.execute(
        select(P.EndpointEnrollmentToken).where(
            P.EndpointEnrollmentToken.tenant_id == principal.tenant_id,
            P.EndpointEnrollmentToken.client_id == client_id,
        )
    ).scalars().all()
    return [TokenOut(
        id=r.id, client_id=r.client_id, label=r.label or "", created_by=r.created_by or "",
        revoked=bool(r.revoked),
        last_used_at=(r.last_used_at.isoformat() if r.last_used_at else None),
        checkin_count=int(r.checkin_count or 0),
        created_at=(r.created_at.isoformat() if r.created_at else None),
    ) for r in rows]


@router.post("/clients/{client_id}/endpoints/tokens/{token_id}/revoke", response_model=TokenOut)
def revoke_token(
    client_id: str,
    token_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> TokenOut:
    row = db.execute(
        select(P.EndpointEnrollmentToken).where(
            P.EndpointEnrollmentToken.tenant_id == principal.tenant_id,
            P.EndpointEnrollmentToken.client_id == client_id,
            P.EndpointEnrollmentToken.id == token_id,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "token not found")
    row.revoked = True
    row.revoked_at = _dt.datetime.now(_dt.timezone.utc)
    db.commit()
    db.refresh(row)
    return TokenOut(
        id=row.id, client_id=row.client_id, label=row.label or "", created_by=row.created_by or "",
        revoked=True,
        last_used_at=(row.last_used_at.isoformat() if row.last_used_at else None),
        checkin_count=int(row.checkin_count or 0),
        created_at=(row.created_at.isoformat() if row.created_at else None),
    )


@router.get("/clients/{client_id}/endpoints", response_model=List[DeviceOut])
def list_devices(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> List[DeviceOut]:
    rows = db.execute(
        select(P.EndpointDevice).where(
            P.EndpointDevice.tenant_id == principal.tenant_id,
            P.EndpointDevice.client_id == client_id,
        ).order_by(P.EndpointDevice.hostname)
    ).scalars().all()
    return [_device_out(r) for r in rows]
