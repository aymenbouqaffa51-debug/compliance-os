"""Security & Access Control Centre: people, factors, sessions, keys, audit.

WHAT THIS ROUTER IS FOR
-----------------------
A compliance product asks a customer to trust it with their evidence. That trust is
only defensible if the customer can answer five questions about their own account
without a support ticket:

  1. Who has access to this workspace, and with what role?          -> /members
  2. Is everyone's second factor actually on, by policy?            -> /mfa/*
  3. Which sessions are live right now, and can I kill one?         -> /sessions*
  4. What credentials can push data into this tenant from CI/CD?     -> /api-keys*
  5. What happened, in an order that cannot be quietly rewritten?   -> /audit*

Before this module the platform could not answer any of them: sessions were never
recorded, API keys did not exist, and the hash-chained audit log had no reader. So
every endpoint here is backed by a real row, and every mutation appends to the
chain.

RBAC DISCIPLINE (the property the tests exist to prove)
-------------------------------------------------------
Configuration is an ADMIN surface. `require_admin` is reused rather than
re-implemented, so the definition of "admin" stays in one place (`app/deps.py`).
`auditor` and `employee` may READ the security centre -- an auditor has to be able
to see that MFA is enforced -- but every mutation answers 403 for them. The only
self-service exceptions are the ones that concern the caller's own account and
cannot hurt anyone else: their own factor, and their own sessions.

TENANT ISOLATION
----------------
Every query filters on `principal.tenant_id`. A user id from another tenant answers
404, never 403: "you may not" vs "it does not exist" is itself information, and the
existence of a user in someone else's tenant is not ours to confirm.

ON THE ROLE VOCABULARY
----------------------
`User.role` is the tenant-wide role (platform_admin / consultant / client_admin /
client_member / external_auditor); `WorkspaceMembership.role` is per-workspace
(admin / compliance_manager / auditor / employee). The security centre speaks the
WORKSPACE vocabulary, because that is the vocabulary the rest of the product shows,
and `PATCH /members/{user_id}` keeps both in step: it writes the mapped tenant role
AND every existing membership. That is what makes the role a member screen displays
the same role the admin endpoints enforce -- a screen that says "admin" while
`require_admin` says 403 would be a lie.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import secrets
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from compliance_os import export_safety

from .. import audit_chain, entitlements, models, schemas, security
from ..db import get_db
from ..deps import Principal, audit, get_principal, require_admin
from . import auth as auth_router

router = APIRouter(prefix="/api/security-center", tags=["security-center"])


# --------------------------------------------------------------------- vocabulary
# Workspace role <-> tenant role. The identity of these two maps is what lets an
# admin screen speak one vocabulary while `deps.require_admin` (which reads
# `User.role`) enforces the other.
_WORKSPACE_TO_TENANT = {
    "admin": models.ROLE_CLIENT_ADMIN,
    "compliance_manager": models.ROLE_CONSULTANT,
    "auditor": models.ROLE_EXTERNAL_AUDITOR,
    "employee": models.ROLE_CLIENT_MEMBER,
}
_TENANT_TO_WORKSPACE = {
    models.ROLE_PLATFORM_ADMIN: "admin",
    models.ROLE_CLIENT_ADMIN: "admin",
    models.ROLE_CONSULTANT: "compliance_manager",
    models.ROLE_EXTERNAL_AUDITOR: "auditor",
    models.ROLE_CLIENT_MEMBER: "employee",
}
_ADMIN_ROLES = {"admin"}


class MfaEnrollIn(BaseModel):
    """Body for enrolling a factor.

    Empty for FIRST enrolment -- there is no factor to prove yet. When a factor is
    already enabled, the current password plus a code (or a recovery code) are
    required, so a stolen session cannot silently swap the victim's authenticator.
    These fields live here rather than in `schemas.py` for the same reason auth.py
    keeps its own: they are factor-proof internals, not part of the product's
    public request vocabulary.
    """

    password: Optional[str] = Field(default=None, max_length=200)
    code: Optional[str] = Field(default=None, max_length=40)
    recovery_code: Optional[str] = Field(default=None, max_length=64)


# ------------------------------------------------------------------------ helpers
def workspace_role_of(user: models.User) -> str:
    """The workspace-vocabulary role a member row displays and RBAC enforces."""
    return _TENANT_TO_WORKSPACE.get(user.role, "employee")


def _json_list(raw: Any) -> List[str]:
    """Parse one of the JSON assignment columns, tolerating junk.

    A malformed column must never 500 the members screen: an admin needs to see the
    roster in order to fix the member whose column is broken.
    """
    try:
        values = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    if not isinstance(values, list):
        return []
    return sorted({str(value) for value in values if str(value).strip()})


def _current_sid(request: Request) -> str:
    """The ``sid`` of the caller's own token.

    `get_principal` has already verified this token, so a decode failure here is not
    a security event; it just means a token minted by a path that does not track
    sessions (CLI, seed) and therefore has nothing marked "current".
    """
    header = request.headers.get("authorization") or ""
    if not header.lower().startswith("bearer "):
        return ""
    try:
        payload = security.decode_token(header[7:].strip())
    except security.AuthError:
        return ""
    return str(payload.get("sid") or "")


def _tenant_user(db: Session, tenant_id: str, user_id: str) -> models.User:
    """Resolve a user INSIDE the tenant, or 404.

    Deliberately not 403: confirming that an id exists in another tenant would leak
    the existence of someone else's people.
    """
    user = db.get(models.User, user_id)
    if user is None or user.tenant_id != tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "member not found")
    return user


def _active_admins(db: Session, tenant_id: str) -> List[models.User]:
    rows = db.execute(
        select(models.User).where(
            models.User.tenant_id == tenant_id,
            models.User.is_active.is_(True),
        )
    ).scalars().all()
    return [user for user in rows if workspace_role_of(user) in _ADMIN_ROLES]


def _membership_rows(db: Session, tenant_id: str, user_id: str) -> List[models.WorkspaceMembership]:
    return list(
        db.execute(
            select(models.WorkspaceMembership).where(
                models.WorkspaceMembership.tenant_id == tenant_id,
                models.WorkspaceMembership.user_id == user_id,
            )
        ).scalars().all()
    )


def _member_payload(db: Session, user: models.User, tenant_id: str,
                    totp_enabled: Optional[bool] = None) -> Dict[str, Any]:
    """One member row, with assignment scopes unioned across their workspaces.

    The union is the honest answer for a tenant-level roster: "what is this person
    responsible for?", not "what is their first workspace's first column". The
    per-workspace scopes remain authoritative on the workspace screens, which read
    `WorkspaceMembership` directly.
    """
    memberships = _membership_rows(db, tenant_id, user.id)
    controls: set[str] = set()
    policies: set[str] = set()
    tasks: set[str] = set()
    for membership in memberships:
        controls.update(_json_list(membership.assigned_controls))
        policies.update(_json_list(membership.assigned_policies))
        tasks.update(_json_list(membership.assigned_tasks))
    return {
        "user_id": user.id,
        "email": user.email,
        "role": workspace_role_of(user),
        "tenant_role": user.role,
        "is_active": bool(user.is_active),
        "totp_enabled": bool(user.totp_enabled if totp_enabled is None else totp_enabled),
        "membership_count": len(memberships),
        "assigned_controls": sorted(controls),
        "assigned_policies": sorted(policies),
        "assigned_tasks": sorted(tasks),
        "created_at": user.created_at,
        "last_login_at": user.last_login_at,
    }


def _session_payload(session: models.UserSession, sid: str, email: str = "") -> Dict[str, Any]:
    return {
        "id": session.id,
        "user_id": session.user_id,
        "email": email,
        "user_agent": session.user_agent or "",
        "ip_address": session.ip_address or "",
        "created_at": session.created_at,
        "last_seen_at": session.last_seen_at,
        "revoked_at": session.revoked_at,
        "current": bool(sid) and session.id == sid,
    }


def _api_key_payload(row: models.ApiKey) -> Dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "key_prefix": row.key_prefix,
        "scopes": _json_list(row.scopes),
        "created_by_user_id": row.created_by_user_id,
        "created_at": row.created_at,
        "last_used_at": row.last_used_at,
        "revoked_at": row.revoked_at,
        "active": row.revoked_at is None,
    }


def _detail_dict(raw: str) -> Optional[Dict[str, Any]]:
    try:
        value = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


# The payload keys a human actually reads, in order of usefulness. Used only by the
# CSV export to give an auditor a flat, readable column instead of raw JSON -- and
# that column is exactly the one most likely to hold operator-supplied text, which
# is why it goes through `csv_cell` like every other cell.
_NOTE_KEYS = ("name", "message", "note", "reason", "email", "role", "action")


def _detail_note(detail: Optional[Dict[str, Any]]) -> str:
    if not detail:
        return ""
    for key in _NOTE_KEYS:
        value = detail.get(key)
        if isinstance(value, str) and value.strip():
            return value
    for value in detail.values():
        if isinstance(value, str) and value.strip():
            return value
    return ""


# =============================================================== 1. TEAM & RBAC
@router.get("/members", response_model=List[schemas.SecurityMemberOut])
def list_members(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Every real user of the caller's tenant, including pending invitations.

    Readable by any authenticated member (including `auditor`): an auditor has to be
    able to see the access roster, that is half of what they audit. Only MUTATION is
    admin-gated.
    """
    users = db.execute(
        select(models.User)
        .where(models.User.tenant_id == principal.tenant_id)
        .order_by(models.User.email)
    ).scalars().all()
    return [_member_payload(db, user, principal.tenant_id) for user in users]


@router.post("/members/invite", response_model=schemas.SecurityMemberInviteOut, status_code=201)
def invite_member(
    body: schemas.SecurityMemberInviteIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Invite an email into the tenant.

    HOW THE INVITE TOKEN IS HANDLED (and why there is no invites table)
    -------------------------------------------------------------------
    A real invites table would need a migration, and the single Alembic head for this
    release is already fixed. More importantly a token at rest is a credential at
    rest: the second a database dump contains it, an attacker can accept other
    people's invitations.

    So: the raw token is generated with `secrets.token_urlsafe(32)` (256 bits),
    returned in this response ONCE, and **only its SHA-256 is persisted** -- in the
    audit detail of `security_center.member.invite`. An admin can therefore send the
    link from the API response, and later prove which invite was issued (the hash
    matches the link they hold) without the database ever being replayable.

    The invited user row is real and visible in `/members` from now on:
      * `is_active = False` -- "invited, not yet accepted". `get_principal` rejects
        inactive users, so an invite genuinely cannot authenticate before it is
        accepted/reactivated, even though the row exists.
      * `password_hash` is a random secret nobody holds, so the row is not a
        passwordless account either. Reactivation must set a real password.
    """

    # SEAT LIMIT, ENFORCED. `seats` was advertised on every plan and checked nowhere, so a
    # tenant on a 3-seat plan could invite a fourth member. This is the same gate SCIM
    # provisioning uses, so the two doors into the tenant agree.
    _seat_ok, _seat_reason = entitlements.seat_gate(db, principal.tenant_id)
    if not _seat_ok:
        raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED, _seat_reason)
    email = body.email.strip().lower()
    existing = db.execute(
        select(models.User).where(models.User.email == email)
    ).scalars().first()
    if existing is not None:
        # Emails are globally unique in this schema, so an invite to an address that
        # already exists anywhere is a conflict rather than a silent cross-tenant
        # takeover.
        raise HTTPException(status.HTTP_409_CONFLICT, "email already registered")

    token = secrets.token_urlsafe(32)
    token_sha256 = hashlib.sha256(token.encode("utf-8")).hexdigest()

    user = models.User(
        tenant_id=principal.tenant_id,
        email=email,
        # Random, unusable, unlogged. Length > 10 so it also satisfies hash_password's
        # own policy should anybody ever re-hash it.
        password_hash=security.hash_password(secrets.token_urlsafe(24)),
        role=_WORKSPACE_TO_TENANT[body.role],
        is_active=False,
    )
    db.add(user)
    db.flush()

    audit(db, principal, "security_center.member.invite", "user", user.id,
          {
              "email": email,
              "role": body.role,
              "invite_token_sha256": token_sha256,
              "pending": True,
          },
          request)
    db.commit()

    return {
        "user_id": user.id,
        "email": user.email,
        "role": body.role,
        "is_active": bool(user.is_active),
        "invite_token": token,
        "invite_token_sha256": token_sha256,
        "invite_note": (
            "Shown once. Only its SHA-256 is stored, so this value cannot be "
            "retrieved again -- send it now."
        ),
    }


@router.patch("/members/{user_id}", response_model=schemas.SecurityMemberOut)
def update_member(
    user_id: str,
    body: schemas.SecurityMemberPatchIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Change a member's role and/or assignment scopes.

    An unknown role is rejected by the `Literal` in the schema, which FastAPI turns
    into a 422 -- the same shape as any other validation failure, so a client needs
    no special case.

    LAST-ADMIN GUARD: demoting the only active admin locks the tenant out of its own
    configuration with no in-product way back in. That is a 409, not a 400: the
    request is well-formed, it just conflicts with the state of the tenant.
    """
    user = _tenant_user(db, principal.tenant_id, user_id)
    data = body.model_dump(exclude_unset=True)

    new_role = data.get("role")
    if new_role is not None and new_role != workspace_role_of(user):
        if workspace_role_of(user) in _ADMIN_ROLES and new_role not in _ADMIN_ROLES:
            if len(_active_admins(db, principal.tenant_id)) <= 1:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "cannot demote the last active admin of this workspace",
                )
        tenant_role = _WORKSPACE_TO_TENANT[new_role]
        # platform_admin is the tenant owner; "admin" is not a demotion for them, so
        # their tenant-level role is preserved rather than narrowed.
        if not (user.role == models.ROLE_PLATFORM_ADMIN and new_role == "admin"):
            user.role = tenant_role
        # Keep every existing workspace membership in step with the tenant role, so
        # the role shown on the workspace screens never contradicts this one.
        for membership in _membership_rows(db, principal.tenant_id, user.id):
            membership.role = new_role
            membership.updated_at = _dt.datetime.now(_dt.timezone.utc)

    # Scopes are workspace columns; with no membership yet there is nowhere to put
    # them, which is stated rather than silently dropped.
    memberships = _membership_rows(db, principal.tenant_id, user.id)
    for field, column in (
        ("assigned_controls", "assigned_controls"),
        ("assigned_policies", "assigned_policies"),
        ("assigned_tasks", "assigned_tasks"),
    ):
        if field in data:
            values = sorted({str(value) for value in (data[field] or []) if str(value).strip()})
            for membership in memberships:
                setattr(membership, column, json.dumps(values))
                membership.updated_at = _dt.datetime.now(_dt.timezone.utc)

    audit(db, principal, "security_center.member.update", "user", user.id,
          {
              "fields": sorted(data),
              "role": workspace_role_of(user),
              "memberships_updated": len(memberships),
          },
          request)
    db.commit()
    db.refresh(user)
    return _member_payload(db, user, principal.tenant_id)


@router.post("/members/{user_id}/suspend", response_model=schemas.SecurityMemberOut)
def suspend_member(
    user_id: str,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Suspend a member: both their membership rows and the login itself.

    Flipping only `WorkspaceMembership.is_active` would leave the person able to
    authenticate, and the security centre would claim they were suspended while their
    token kept working. So the user row is deactivated too, which is what
    `get_principal` checks -- suspension takes effect on the NEXT request, not at
    token expiry.

    The last-admin guard applies here for the same reason it applies to demotion.
    """
    user = _tenant_user(db, principal.tenant_id, user_id)
    if workspace_role_of(user) in _ADMIN_ROLES and user.is_active:
        if len(_active_admins(db, principal.tenant_id)) <= 1:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "cannot suspend the last active admin of this workspace",
            )
    memberships = _membership_rows(db, principal.tenant_id, user.id)
    for membership in memberships:
        membership.is_active = False
        membership.updated_at = _dt.datetime.now(_dt.timezone.utc)
    user.is_active = False

    audit(db, principal, "security_center.member.suspend", "user", user.id,
          {"email": user.email, "memberships": len(memberships)}, request)
    db.commit()
    db.refresh(user)
    return _member_payload(db, user, principal.tenant_id)


@router.post("/members/{user_id}/reactivate", response_model=schemas.SecurityMemberOut)
def reactivate_member(
    user_id: str,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Reverse a suspension (or accept a pending invitation)."""
    user = _tenant_user(db, principal.tenant_id, user_id)
    memberships = _membership_rows(db, principal.tenant_id, user.id)
    for membership in memberships:
        membership.is_active = True
        membership.updated_at = _dt.datetime.now(_dt.timezone.utc)
    user.is_active = True

    audit(db, principal, "security_center.member.reactivate", "user", user.id,
          {"email": user.email, "memberships": len(memberships)}, request)
    db.commit()
    db.refresh(user)
    return _member_payload(db, user, principal.tenant_id)


# ====================================================================== 2. MFA
@router.get("/mfa/status", response_model=schemas.SecurityMfaStatusOut)
def mfa_status(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The caller's own factor status plus the workspace policy that binds them."""
    user = principal.user
    return {
        "totp_enabled": bool(user.totp_enabled),
        "enforce_mfa": bool(principal.tenant.enforce_mfa),
        "recovery_codes_remaining": security.count_recovery_codes(
            user.totp_recovery_hashes or ""
        ),
    }


@router.post("/mfa/enroll", response_model=schemas.SecurityMfaEnrollOut)
def mfa_enroll(
    body: Optional[MfaEnrollIn] = None,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Issue a pending TOTP secret. Does NOT enable the factor.

    Enrolment and verification are two steps on purpose: issuing a secret and calling
    it "enrolled" is how products end up with MFA that has never proved a single code.
    `POST /mfa/verify` is the only path that sets `totp_enabled`.

    Re-enrolling an EXISTING factor requires the current password plus a code or
    recovery code (the same rule, and the same helper, as `auth.totp/setup`): a stolen
    session must not be able to install the attacker's authenticator. The factor stays
    ENABLED during re-enrolment here -- downgrading it would let a session holder drop
    the account to password-only by simply starting an enrolment they never finish.
    """
    user = principal.user
    proof = body or MfaEnrollIn()
    re_enrolment = bool(user.totp_enabled)

    if re_enrolment:
        # Reuses the auth router's proof helper rather than a second, subtly
        # different implementation: password AND factor, one 401 for every failure so
        # the response does not say which half was wrong.
        user.totp_recovery_hashes = auth_router._require_existing_factor(
            principal, proof.password, proof.code, proof.recovery_code
        )

    secret = security.generate_totp_secret()
    user.totp_secret = security.encrypt_totp_secret(secret)

    audit(db, principal, "security_center.mfa.enroll", "user", user.id,
          {"re_enrolment": re_enrolment}, None)
    db.commit()

    return {
        "secret": secret,
        "uri": security.totp_uri(secret, user.email),
        "totp_enabled": bool(user.totp_enabled),
        "note": (
            "Scan the URI and confirm a code with POST /mfa/verify; MFA is not active "
            "until that code is accepted."
        ),
    }


@router.post("/mfa/verify", response_model=schemas.SecurityMfaVerifyOut)
def mfa_verify(
    body: schemas.SecurityMfaVerifyIn,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Confirm the pending secret, enable the factor, and issue recovery codes.

    The plaintext recovery codes are returned exactly once; only salted hashes are
    stored, so this response is the user's only chance to save them. A recoverable set
    would be a stored second-factor bypass.
    """
    user = principal.user
    secret = security.decrypt_totp_secret(user.totp_secret or "")
    if not secret:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "enrol first")
    if not security.verify_totp(secret, body.code):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid code")

    codes = security.generate_recovery_codes()
    user.totp_enabled = True
    user.totp_recovery_hashes = security.hash_recovery_code_set(codes)

    audit(db, principal, "security_center.mfa.verify", "user", user.id,
          {"recovery_codes_issued": len(codes)}, None)
    db.commit()

    return {
        "totp_enabled": True,
        "recovery_codes": codes,
        "recovery_codes_note": (
            "Store these now. Only salted hashes are kept, so they cannot be shown "
            "again. Each code works exactly once."
        ),
    }


@router.post("/mfa/disable")
def mfa_disable(
    body: schemas.SecurityMfaDisableIn,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Turn the caller's factor off -- unless the workspace mandates it.

    Two independent gates:

    * Password AND code (or recovery code) -- a session is not the factor, so stealing
      one must not be as good as stealing the phone.
    * `Tenant.enforce_mfa` -- an admin must not be able to opt out of a policy they
      set for everyone else, and an ordinary member must not be able to silently
      become the one account protected by a password alone. The refusal is 403
      because the credential proof was fine; it is the POLICY that forbids it.
    """
    user = principal.user
    if not user.totp_enabled:
        return {"totp_enabled": False, "detail": "MFA was not enabled"}

    if principal.tenant.enforce_mfa:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "workspace policy requires MFA; an admin must relax the policy first",
        )

    user.totp_recovery_hashes = auth_router._require_existing_factor(
        principal, body.password, body.code, body.recovery_code
    )
    user.totp_enabled = False
    user.totp_secret = ""
    user.totp_recovery_hashes = ""

    audit(db, principal, "security_center.mfa.disable", "user", user.id, {}, None)
    db.commit()
    return {"totp_enabled": False, "detail": "MFA disabled"}


@router.patch("/mfa/policy", response_model=schemas.SecurityMfaPolicyOut)
def set_mfa_policy(
    body: schemas.SecurityMfaPolicyIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Admin-only: mandate (or stop mandating) MFA for the whole tenant.

    Enabling computes how many current members have no factor yet. That number is
    returned, not hidden: switching the policy on does not retroactively enrol
    anybody, and an operator who expects a green board should learn now rather than
    from a support ticket.
    """
    tenant = principal.tenant
    tenant.enforce_mfa = bool(body.enforce_mfa)

    users = db.execute(
        select(models.User).where(
            models.User.tenant_id == principal.tenant_id,
            models.User.is_active.is_(True),
        )
    ).scalars().all()
    without_mfa = [user for user in users if not user.totp_enabled]

    audit(db, principal, "security_center.mfa.policy", "tenant", tenant.id,
          {
              "enforce_mfa": bool(body.enforce_mfa),
              "members_total": len(users),
              "members_without_mfa": len(without_mfa),
          },
          request)
    db.commit()

    if body.enforce_mfa:
        note = (
            "%d of %d active members have no authenticator yet and will be asked to "
            "enrol." % (len(without_mfa), len(users))
        )
    else:
        note = "MFA is no longer required by workspace policy."
    return {
        "enforce_mfa": bool(tenant.enforce_mfa),
        "members_total": len(users),
        "members_without_mfa": len(without_mfa),
        "note": note,
    }


# ================================================================== 3. SESSIONS
@router.get("/sessions", response_model=List[schemas.SecuritySessionOut])
def list_sessions(
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The caller's own sessions, newest first, with the current one flagged."""
    sid = _current_sid(request)
    rows = db.execute(
        select(models.UserSession)
        .where(
            models.UserSession.tenant_id == principal.tenant_id,
            models.UserSession.user_id == principal.user.id,
        )
        .order_by(models.UserSession.created_at.desc())
    ).scalars().all()
    return [_session_payload(row, sid, principal.user.email) for row in rows]


@router.post("/sessions/{session_id}/revoke", response_model=schemas.SecuritySessionRevokeOut)
def revoke_session(
    session_id: str,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Revoke one of the CALLER'S sessions.

    Someone else's session id answers 404, not 403, so this endpoint cannot be used to
    probe which session ids exist. Revocation is a timestamp: `get_principal` checks
    the row on every request, so the token stops working on its next use.
    """
    row = db.get(models.UserSession, session_id)
    if (
        row is None
        or row.tenant_id != principal.tenant_id
        or row.user_id != principal.user.id
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "session not found")

    already = row.revoked_at is not None
    if not already:
        row.revoked_at = _dt.datetime.now(_dt.timezone.utc)
        audit(db, principal, "security_center.session.revoke", "user_session", row.id,
              {"user_agent": (row.user_agent or "")[:120]}, request)
        db.commit()

    return {
        "revoked": 0 if already else 1,
        "session_id": row.id,
        "already_revoked": already,
    }


@router.post("/sessions/revoke-others", response_model=schemas.SecuritySessionRevokeOut)
def revoke_other_sessions(
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """"Revoke all other sessions" -- the panic button after a lost laptop.

    The current session is deliberately kept: revoking it too would be a logout,
    which is a different (and much more annoying) action, and the browser would
    discover it on the next click.
    """
    sid = _current_sid(request)
    now = _dt.datetime.now(_dt.timezone.utc)
    rows = db.execute(
        select(models.UserSession).where(
            models.UserSession.tenant_id == principal.tenant_id,
            models.UserSession.user_id == principal.user.id,
            models.UserSession.revoked_at.is_(None),
        )
    ).scalars().all()
    revoked = 0
    for row in rows:
        if sid and row.id == sid:
            continue
        row.revoked_at = now
        revoked += 1

    if revoked:
        audit(db, principal, "security_center.session.revoke_others", "user", principal.user.id,
              {"revoked": revoked}, request)
        db.commit()
    return {"revoked": revoked, "session_id": sid}


@router.get("/members/{user_id}/sessions", response_model=List[schemas.SecuritySessionOut])
def list_member_sessions(
    user_id: str,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Admin view of one member's sessions (e.g. an offboarded employee's laptop)."""
    user = _tenant_user(db, principal.tenant_id, user_id)
    sid = _current_sid(request)
    rows = db.execute(
        select(models.UserSession)
        .where(
            models.UserSession.tenant_id == principal.tenant_id,
            models.UserSession.user_id == user.id,
        )
        .order_by(models.UserSession.created_at.desc())
    ).scalars().all()
    return [_session_payload(row, sid, user.email) for row in rows]


@router.post("/members/{user_id}/sessions/revoke-all", response_model=schemas.SecuritySessionRevokeOut)
def revoke_all_member_sessions(
    user_id: str,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Admin-only: kill every live session of one member.

    All of them, including any the admin is currently using as that member -- the
    point of the endpoint is offboarding, so leaving one alive would defeat it.
    """
    user = _tenant_user(db, principal.tenant_id, user_id)
    now = _dt.datetime.now(_dt.timezone.utc)
    rows = db.execute(
        select(models.UserSession).where(
            models.UserSession.tenant_id == principal.tenant_id,
            models.UserSession.user_id == user.id,
            models.UserSession.revoked_at.is_(None),
        )
    ).scalars().all()
    for row in rows:
        row.revoked_at = now

    audit(db, principal, "security_center.session.revoke_all", "user", user.id,
          {"revoked": len(rows), "email": user.email}, request)
    db.commit()
    return {"revoked": len(rows), "session_id": ""}


# ================================================================== 4. API KEYS
@router.get("/api-keys", response_model=List[schemas.SecurityApiKeyOut])
def list_api_keys(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """List keys showing `key_prefix` only.

    Neither the hash nor the secret is ever returned here: the hash is what a database
    dump already holds, and the secret exists in exactly one response (the 201).
    """
    rows = db.execute(
        select(models.ApiKey)
        .where(models.ApiKey.tenant_id == principal.tenant_id)
        .order_by(models.ApiKey.created_at.desc())
    ).scalars().all()
    return [_api_key_payload(row) for row in rows]


@router.post("/api-keys", response_model=schemas.SecurityApiKeyCreatedOut, status_code=201)
def create_api_key(
    body: schemas.SecurityApiKeyIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Mint a scoped CI/CD key. The raw value is returned exactly once.

    WHAT IS STORED, AND WHAT THAT BUYS
    ----------------------------------
    `secrets.token_urlsafe(32)` is 256 bits of entropy prefixed with `ks_live_` so a
    leaked key is recognisable in a log. Only `sha256(raw)` and the first characters
    (`key_prefix`) are persisted:
      * the hash lets a future verifier compare without storing the secret,
      * the prefix lets an operator tell eight keys apart in a list,
    and neither can be turned back into the key. A database dump is therefore not a
    set of usable credentials -- which is the entire reason for hashing it.

    Scopes are validated against `models.API_KEY_SCOPES`: an unknown scope is 422 (not
    silently dropped) and an empty list is 422 (a key that can do nothing is a bug
    waiting to be reported as an outage).
    """
    unknown = [scope for scope in body.scopes if scope not in models.API_KEY_SCOPES]
    if unknown:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "unknown scope(s): %s; allowed: %s"
            % (", ".join(sorted(unknown)), ", ".join(models.API_KEY_SCOPES)),
        )
    scopes = sorted({scope for scope in body.scopes})
    if not scopes:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "at least one scope is required"
        )

    raw = "ks_live_" + secrets.token_urlsafe(32)
    row = models.ApiKey(
        tenant_id=principal.tenant_id,
        created_by_user_id=principal.user.id,
        name=body.name.strip(),
        key_hash=models.ApiKey.hash_secret(raw),
        key_prefix=raw[:16],
        scopes=json.dumps(scopes),
    )
    db.add(row)
    db.flush()

    # The audit detail carries the prefix and the scopes -- never the key, and not the
    # hash either (the hash is a credential-verifier and the row already holds it).
    audit(db, principal, "security_center.apikey.create", "api_key", row.id,
          {"name": row.name, "key_prefix": row.key_prefix, "scopes": scopes}, request)
    db.commit()
    db.refresh(row)

    payload = _api_key_payload(row)
    payload.update({
        "key": raw,
        "shown_once": True,
        "note": (
            "Copy this key now: only its SHA-256 is stored, so it can never be shown "
            "again."
        ),
    })
    return payload


@router.post("/api-keys/{key_id}/revoke", response_model=schemas.SecurityApiKeyOut)
def revoke_api_key(
    key_id: str,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Revoke a key. Idempotent: revoking twice is a 200, not a 409.

    An operator retrying after a dropped response must not be told their revoke
    failed -- the state they asked for is the state that holds.
    """
    row = db.get(models.ApiKey, key_id)
    if row is None or row.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "api key not found")

    if row.revoked_at is None:
        row.revoked_at = _dt.datetime.now(_dt.timezone.utc)
        audit(db, principal, "security_center.apikey.revoke", "api_key", row.id,
              {"name": row.name, "key_prefix": row.key_prefix}, request)
        db.commit()
        db.refresh(row)
    return _api_key_payload(row)


# ============================================================== 5. AUDIT EXPLORER
def _audit_query(db: Session, tenant_id: str,
                 actor: str = "", action: str = "", object_type: str = "",
                 date_from: Optional[_dt.datetime] = None,
                 date_to: Optional[_dt.datetime] = None):
    stmt = select(models.AuditLog).where(models.AuditLog.tenant_id == tenant_id)
    if actor:
        stmt = stmt.where(models.AuditLog.actor_email.icontains(actor))
    if action:
        stmt = stmt.where(models.AuditLog.action.icontains(action))
    if object_type:
        stmt = stmt.where(models.AuditLog.object_type == object_type)
    if date_from is not None:
        stmt = stmt.where(models.AuditLog.created_at >= date_from)
    if date_to is not None:
        stmt = stmt.where(models.AuditLog.created_at <= date_to)
    return stmt


def _parse_iso(value: Optional[str], *, end_of_day: bool = False) -> Optional[_dt.datetime]:
    """Parse a filter date. A bare date is widened to the whole day.

    An auditor who types 2026-01-31 into "to" means "including the 31st"; truncating
    to midnight would silently drop that day's records, which is exactly the day they
    were looking at.
    """
    if not value:
        return None
    text = value.strip()
    try:
        if len(text) == 10:
            day = _dt.date.fromisoformat(text)
            if end_of_day:
                return _dt.datetime.combine(day, _dt.time(23, 59, 59, 999999),
                                            tzinfo=_dt.timezone.utc)
            return _dt.datetime.combine(day, _dt.time.min, tzinfo=_dt.timezone.utc)
        parsed = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=_dt.timezone.utc)
        return parsed
    except ValueError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid date %r: expected YYYY-MM-DD or ISO 8601" % value,
        )


def _audit_row(row: models.AuditLog) -> Dict[str, Any]:
    detail = _detail_dict(row.detail or "")
    return {
        "id": row.id,
        "seq": int(row.seq or 0),
        "actor_id": row.actor_id or "",
        "actor_email": row.actor_email or "",
        "action": row.action or "",
        "object_type": row.object_type or "",
        "object_id": row.object_id or "",
        "ip": row.ip or "",
        "created_at": row.created_at,
        "detail": row.detail or "{}",
        "detail_json": detail,
        "hash": row.hash or "",
        "previous_hash": row.previous_hash or "",
    }


@router.get("/audit", response_model=schemas.SecurityAuditPageOut)
def audit_log(
    actor: str = Query(default="", max_length=320),
    action: str = Query(default="", max_length=80),
    object_type: str = Query(default="", max_length=60),
    date_from: Optional[str] = Query(default=None, alias="from", max_length=40),
    date_to: Optional[str] = Query(default=None, alias="to", max_length=40),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Paginated, filterable read of the real hash chain.

    Ordered by `seq` descending -- the chain's own append order, not `created_at`.
    Timestamps collide within a millisecond and would make a page boundary
    non-deterministic (the same row appearing on two pages, or none).
    """
    parsed_from = _parse_iso(date_from)
    parsed_to = _parse_iso(date_to, end_of_day=True)
    base = _audit_query(db, principal.tenant_id, actor.strip(), action.strip(),
                        object_type.strip(), parsed_from, parsed_to)

    total = db.execute(
        select(func.count()).select_from(base.subquery())
    ).scalar_one()
    rows = db.execute(
        base.order_by(models.AuditLog.seq.desc()).limit(limit).offset(offset)
    ).scalars().all()
    return {
        "total": int(total),
        "limit": limit,
        "offset": offset,
        "rows": [_audit_row(row) for row in rows],
    }


@router.post("/audit/verify", response_model=schemas.SecurityAuditVerifyOut)
def verify_audit_chain(
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Recompute the whole chain and report the real answer.

    This is the endpoint that turns "tamper-evident" from a claim into a fact: it calls
    the verifier that walks every row, checks the previous-hash link, recomputes each
    hash from the stored payload, and checks that sequence numbers are dense (which is
    what makes a DELETED row detectable). A failure is returned as `ok: false` with the
    row index and reason -- not raised, because "the chain is broken at row 41" is the
    answer the auditor came for.
    """
    result = audit_chain.verify_tenant_chain(db, models, principal.tenant_id)
    audit(db, principal, "security_center.audit.verify", "tenant", principal.tenant_id,
          {"ok": bool(result.get("ok")), "records": int(result.get("records") or 0)},
          request)
    db.commit()
    return {
        "ok": bool(result.get("ok")),
        "records": int(result.get("records") or 0),
        "broken_at": result.get("broken_at"),
        "reason": result.get("reason") or "",
        "checked_at": _dt.datetime.now(_dt.timezone.utc),
    }


@router.get("/audit/export")
def export_audit(
    request: Request,
    fmt: str = Query(default="csv"),
    actor: str = Query(default="", max_length=320),
    action: str = Query(default="", max_length=80),
    object_type: str = Query(default="", max_length=60),
    date_from: Optional[str] = Query(default=None, alias="from", max_length=40),
    date_to: Optional[str] = Query(default=None, alias="to", max_length=40),
    limit: int = Query(default=5000, ge=1, le=50000),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Export the filtered chain as CSV or JSON.

    FORMULA INJECTION is the reason this cannot be a naive `",".join(...)`: the export
    contains operator-supplied text (a key name, a member's email, a detail note), and
    a cell beginning `=` is executed by Excel/DDE on the machine of whoever opens the
    file -- typically the external auditor. Every cell goes through
    `compliance_os.export_safety.csv_cell`, which prefixes a leading apostrophe, so the
    value stays readable and becomes inert. No second sanitiser is written here.
    """
    fmt = (fmt or "csv").strip().lower()
    if fmt not in ("csv", "json"):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "fmt must be 'csv' or 'json'"
        )

    parsed_from = _parse_iso(date_from)
    parsed_to = _parse_iso(date_to, end_of_day=True)
    base = _audit_query(db, principal.tenant_id, actor.strip(), action.strip(),
                        object_type.strip(), parsed_from, parsed_to)
    rows = db.execute(
        base.order_by(models.AuditLog.seq.asc()).limit(limit)
    ).scalars().all()

    audit(db, principal, "security_center.audit.export", "tenant", principal.tenant_id,
          {"fmt": fmt, "rows": len(rows)}, request)
    db.commit()

    if fmt == "json":
        payload = [_audit_row(row) for row in rows]
        return Response(
            content=json.dumps(
                {"tenant_id": principal.tenant_id, "rows": payload},
                default=str,
                indent=2,
            ),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="audit-log.json"'},
        )

    header = [
        "seq", "created_at", "actor_email", "action", "object_type", "object_id",
        "ip", "detail_note", "detail", "hash", "previous_hash",
    ]
    table: List[List[Any]] = [header]
    for row in rows:
        detail = _detail_dict(row.detail or "")
        table.append([
            int(row.seq or 0),
            models.AuditLog.canonical_timestamp(row.created_at) if row.created_at else "",
            row.actor_email or "",
            row.action or "",
            row.object_type or "",
            row.object_id or "",
            row.ip or "",
            _detail_note(detail),
            row.detail or "{}",
            row.hash or "",
            row.previous_hash or "",
        ])
    return Response(
        content=export_safety.csv_document(table),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="audit-log.csv"'},
    )
