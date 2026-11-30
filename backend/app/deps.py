"""Shared FastAPI dependencies: authentication, RBAC, audit logging."""

from __future__ import annotations

import datetime as _dt
import json
from typing import Optional
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import models, security
from .db import get_db

bearer = HTTPBearer(auto_error=False)


class Principal:
    """The authenticated caller.

    ``auth_channel`` records HOW the request proved identity: ``"bearer"`` or
    ``"cookie"``. This matters during incident response -- a leaked Bearer token and a
    hijacked browser cookie are the same user but different containment steps -- and it
    costs nothing to carry.
    """

    def __init__(self, user: models.User, tenant: models.Tenant,
                 auth_channel: str = "bearer"):
        self.user = user
        self.tenant = tenant
        self.auth_channel = auth_channel

    @property
    def role(self) -> str:
        return self.user.role

    @property
    def tenant_id(self) -> str:
        return self.user.tenant_id


def _csrf_ok(request: Request) -> bool:
    """Is a cookie-authenticated state-changing request legitimate?

    WHY THIS IS NEEDED
    The moment the session lives in an httpOnly cookie, the browser attaches it to any
    request aimed at this origin -- including one triggered by a hostile page the user
    happens to have open. That is CSRF, and the cookie itself provides no defence because
    the attacker never needs to read it.

    WHAT IS CHECKED, AND WHY EITHER IS ENOUGH
      * `X-Requested-With: XMLHttpRequest` cannot be set cross-origin by a plain HTML form
        and is blocked by CORS preflight for anything else, so its presence proves the
        request came from our own script.
      * A matching `Origin` proves the browser itself labelled the request as same-origin.
        Mobile clients and curl send no Origin, which is why it is not required alone.

    SAFE METHODS ARE EXEMPT: GET/HEAD/OPTIONS must not change state, so requiring a token
    on them would break ordinary navigation and links for no security benefit.

    Bearer clients skip this entirely: a token in an Authorization header is not attached
    automatically by any browser, so it is not CSRF-able.
    """
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return True
    if (request.headers.get("x-requested-with") or "").strip().lower() == "xmlhttprequest":
        return True
    origin = (request.headers.get("origin") or "").strip()
    if origin:
        # Compare a parsed, same-scheme origin against the authority the client used.
        # Splitting on `://` accepted arbitrary schemes (for example, `custom://host`)
        # and treated malformed origins as if they were browser same-origin signals.
        host = (request.headers.get("host") or "").strip()
        try:
            parsed = urlsplit(origin)
            valid_origin = (
                parsed.scheme.lower() in {"http", "https"}
                and bool(parsed.netloc)
                and not parsed.username
                and not parsed.password
                and parsed.path in ("", "/")
                and not parsed.query
                and not parsed.fragment
                and parsed.scheme.lower() == request.url.scheme.lower()
            )
            if valid_origin and host and parsed.netloc.casefold() == host.casefold():
                return True
        except ValueError:
            # Invalid IPv6 authorities and malformed ports are not CSRF proofs.
            pass
    return False


def get_principal(
    request: Request,
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    db: Session = Depends(get_db),
) -> Principal:
    """Resolve the caller from a Bearer header OR the httpOnly session cookie.

    BOTH ARE ACCEPTED, DELIBERATELY.
    Browser sessions use the cookie so that an XSS payload cannot read the token. API
    clients, CI and the existing test-suite use `Authorization: Bearer`, which no browser
    attaches automatically. Supporting both means the security improvement does not break
    a single integration, and it means the bearer path keeps working in environments where
    cookies are awkward.

    The cookie path additionally requires a CSRF signal on state-changing methods.
    """
    token = ""
    from_cookie = False

    if creds is not None and creds.credentials:
        token = creds.credentials
    else:
        raw = request.cookies.get(security.SESSION_COOKIE_NAME) or ""
        if raw:
            token = raw
            from_cookie = True
            if not _csrf_ok(request):
                # Distinct message: a developer debugging a 403 needs to know the
                # problem is the CSRF header, not an expired session.
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN,
                    "cookie-authenticated request is missing the CSRF header "
                    "(X-Requested-With: XMLHttpRequest)",
                )

    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")
    auth_channel = "cookie" if from_cookie else "bearer"
    try:
        payload = security.decode_token(token)
    except security.AuthError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc))

    # A SCOPED TOKEN IS NOT A SESSION.
    #
    # When a workspace enforces MFA and a member has not enrolled, login issues a token
    # whose only purpose is to let them enrol. It must not open anything else, or the
    # enforcement would be a UI prompt rather than a control -- exactly the failure the
    # brief names. Enforced here, at the single point every authenticated route already
    # passes through, so no router can forget it.
    scope = payload.get("scope")
    if scope:
        if scope != security.MFA_ENROL_SCOPE:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown token scope")
        # Even the enrolment scope may only reach the MFA enrolment endpoints. The
        # dependency cannot see the path, so it refuses to build a Principal and the
        # enrolment routes use `get_enrolment_principal` instead. Any other route that
        # depended on get_principal therefore fails closed here.
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "this token may only be used to enrol a second factor",
        )

    user = db.get(models.User, payload.get("sub", ""))
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user not available")
    tenant = db.get(models.Tenant, user.tenant_id)
    if tenant is None or not tenant.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "tenant inactive")

    # SESSION REVOCATION IS ENFORCED HERE, not merely displayed.
    #
    # "Revoke session" would be theatre if the token stayed valid until it expired:
    # the screen would say the session was killed while the stolen token kept
    # working for the rest of its TTL. The token carries the session id (``sid``),
    # so every authenticated request can check the row. A token with no ``sid`` was
    # minted by a path that does not track sessions (CLI, seed, tests); it is
    # grandfathered rather than rejected, which keeps those callers working without
    # weakening revocation for tokens the login endpoint issues.
    sid = payload.get("sid")
    if sid:
        session = db.get(models.UserSession, sid)
        if session is None or session.revoked_at is not None or session.user_id != user.id:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session revoked")
        # Touch last_seen at most once a minute. Writing on every request turns a
        # read-only GET into a write transaction and serialises concurrent traffic
        # behind the same row; once a minute is enough to answer "is this still
        # active?" on the sessions screen.
        now = _dt.datetime.now(_dt.timezone.utc)
        last = session.last_seen_at
        if last is None or (now - _as_utc(last)).total_seconds() > 60:
            session.last_seen_at = now
            db.commit()

    # BIND THE RLS TENANT BEFORE ANY SCOPED READ HAPPENS.
    #
    # Migration b7c8d9e0f1a2 puts a tenant policy on all 69 tenant-scoped tables. Without
    # setting the GUC the policy compares against NULL and the request would see nothing, so
    # this is the other half of the database-level isolation. It is a no-op on SQLite and is
    # transaction-scoped (`set_config(..., true)`), so a pooled connection cannot carry one
    # request's tenant into the next.
    from .db import set_tenant_context

    set_tenant_context(db, tenant.id)

    return Principal(user, tenant, auth_channel)


def _as_utc(value: _dt.datetime) -> _dt.datetime:
    """SQLite hands back naive datetimes; compare them as UTC."""
    return value if value.tzinfo is not None else value.replace(tzinfo=_dt.timezone.utc)


def workspace_membership(db: Session, principal: Principal, client_id: str):
    return db.execute(
        select(models.WorkspaceMembership).where(
            models.WorkspaceMembership.tenant_id == principal.tenant_id,
            models.WorkspaceMembership.client_id == client_id,
            models.WorkspaceMembership.user_id == principal.user.id,
        )
    ).scalars().first()


def workspace_assignments(db: Session, principal: Principal, client_id: str) -> dict[str, set[str]]:
    membership = workspace_membership(db, principal, client_id)
    if membership is None or not membership.is_active:
        return {"controls": set(), "policies": set(), "tasks": set()}
    assignments = {}
    for key, column in (("controls", "assigned_controls"), ("policies", "assigned_policies"), ("tasks", "assigned_tasks")):
        try:
            values = json.loads(getattr(membership, column) or "[]")
        except (TypeError, ValueError):
            values = []
        assignments[key] = {str(value) for value in values if str(value).strip()} if isinstance(values, list) else set()
    return assignments


def workspace_role(db: Session, principal: Principal, client_id: str) -> str:
    membership = workspace_membership(db, principal, client_id)
    if membership is not None:
        return membership.role if membership.is_active else "disabled"
    assigned_elsewhere = db.execute(
        select(models.WorkspaceMembership.id).where(
            models.WorkspaceMembership.tenant_id == principal.tenant_id,
            models.WorkspaceMembership.client_id == client_id,
        ).limit(1)
    ).scalar_one_or_none()
    if assigned_elsewhere is not None:
        return "unassigned"
    legacy = {
        models.ROLE_PLATFORM_ADMIN: "admin",
        models.ROLE_CONSULTANT: "compliance_manager",
        models.ROLE_CLIENT_ADMIN: "admin",
        models.ROLE_EXTERNAL_AUDITOR: "auditor",
        models.ROLE_CLIENT_MEMBER: "employee",
    }
    return legacy.get(principal.role, "employee")


def get_principal_or_enrolment(
    request: Request,
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    db: Session = Depends(get_db),
) -> Principal:
    """Accept a normal session OR an MFA-enrolment token.

    Used by exactly the two TOTP routes. Those routes legitimately serve two callers:
    an already-logged-in user re-enrolling a lost phone, and a user in an enforcing
    tenant who has no session yet and must enrol to get one. Any other route uses
    `get_principal` (session only) or `get_enrolment_principal` (enrolment only), so the
    union exists in exactly one place and cannot be reused by accident.

    THE SESSION COOKIE IS READ HERE TOO, and it was not before. This dependency used to
    read only the Authorization header, so the browser's cookie-authenticated session was
    rejected with `not authenticated` and "Add two-factor" in the account panel could
    never work -- the one caller the docstring above describes first. The cookie path
    follows `get_principal` exactly, including the CSRF signal, because it is the same
    credential travelling the same way.
    """
    token = ""
    if creds is not None and creds.credentials:
        token = creds.credentials
    else:
        raw = request.cookies.get(security.SESSION_COOKIE_NAME) or ""
        if raw:
            if not _csrf_ok(request):
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN,
                    "cookie-authenticated request is missing the CSRF header "
                    "(X-Requested-With: XMLHttpRequest)",
                )
            token = raw

    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")
    try:
        payload = security.decode_token(token)
    except security.AuthError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc))

    scope = payload.get("scope")
    if scope and scope != security.MFA_ENROL_SCOPE:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "unknown token scope")

    user = db.get(models.User, payload.get("sub", ""))
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user not available")
    tenant = db.get(models.Tenant, user.tenant_id)
    if tenant is None or not tenant.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "tenant inactive")

    # A session token still has to satisfy revocation, exactly as get_principal does.
    sid = payload.get("sid")
    if sid and not scope:
        session = db.get(models.UserSession, sid)
        if session is None or session.revoked_at is not None or session.user_id != user.id:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session revoked")

    return Principal(user, tenant)


def get_enrolment_principal(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    db: Session = Depends(get_db),
) -> Principal:
    """Resolve a principal from an MFA-enrolment token ONLY.

    Separate from `get_principal` on purpose, and deliberately narrower: it accepts a
    token that `get_principal` rejects. That inversion is the point -- the enrolment
    credential can reach exactly the two routes that use this dependency and no other
    route in the application can be reached with it.
    """
    if creds is None or not creds.credentials:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")
    try:
        payload = security.decode_token(creds.credentials)
    except security.AuthError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc))

    if payload.get("scope") != security.MFA_ENROL_SCOPE:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "a session token cannot be used here; this endpoint requires an enrolment token",
        )

    user = db.get(models.User, payload.get("sub", ""))
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user not available")
    tenant = db.get(models.Tenant, user.tenant_id)
    if tenant is None or not tenant.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "tenant inactive")
    return Principal(user, tenant)


def require_write(
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> Principal:
    """Allow workspace administrators and compliance managers to mutate records."""
    client_id = request.path_params.get("client_id")
    if client_id:
        client = db.get(models.ClientRecord, client_id)
        if client is None or client.tenant_id != principal.tenant_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "client not found")
        role = workspace_role(db, principal, client_id)
        if role in {"admin", "compliance_manager"}:
            return principal
        if role == "employee":
            membership = workspace_membership(db, principal, client_id)
            allowed = False
            if membership is not None:
                for path_key, column in (
                    ("control_id", "assigned_controls"),
                    ("policy_id", "assigned_policies"),
                    ("task_id", "assigned_tasks"),
                ):
                    object_id = request.path_params.get(path_key)
                    if not object_id:
                        continue
                    try:
                        assigned = json.loads(getattr(membership, column) or "[]")
                    except (TypeError, ValueError):
                        assigned = []
                    if object_id in assigned:
                        allowed = True
                        break
            if allowed:
                return principal
        raise HTTPException(status.HTTP_403_FORBIDDEN, "workspace role cannot perform this operation")
    if principal.role not in models.WRITE_ROLES:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "role %r is read-only" % principal.role,
        )
    return principal


def require_admin(
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> Principal:
    client_id = request.path_params.get("client_id")
    if client_id:
        client = db.get(models.ClientRecord, client_id)
        if client is None or client.tenant_id != principal.tenant_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "client not found")
        if workspace_role(db, principal, client_id) != "admin":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "workspace admin role required")
        return principal
    if principal.role not in (models.ROLE_PLATFORM_ADMIN, models.ROLE_CLIENT_ADMIN):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "admin role required")
    return principal


def require_superadmin(
    principal: Principal = Depends(get_principal),
) -> Principal:
    """Platform-operator gate: reaches EVERY tenant.

    Deliberately a SEPARATE dependency from `require_admin`. `require_admin` also accepts a
    tenant admin, which is correct for tenant-scoped routes and catastrophic for a cross-tenant
    one -- a customer admin who satisfied `require_admin` would be able to change another
    customer's plan. Using distinct dependencies makes that mistake a wrong-function-call that is
    visible in review, not a subtle role check.

    `ROLE_PLATFORM_ADMIN` is accepted alongside `superadmin` because that is the existing name
    for the same capability; rejecting it would lock out any operator account created before this
    release.
    """
    allowed = {"superadmin", getattr(models, "ROLE_PLATFORM_ADMIN", "platform_admin")}
    if (principal.role or "") not in allowed:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "platform operator role required"
        )
    return principal


def require_assigned_control(
    db: Session, principal: Principal, client_id: str, control_id: str
) -> None:
    membership = workspace_membership(db, principal, client_id)
    role = membership.role if membership and membership.is_active else workspace_role(db, principal, client_id)
    if role == "disabled":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "client not found")
    if role != "employee":
        return
    assigned = set()
    if membership:
        try:
            assigned = set(json.loads(membership.assigned_controls or "[]"))
        except (TypeError, ValueError):
            assigned = set()
    if control_id not in assigned:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "control is not assigned to this employee")


def get_client_or_404(db: Session, principal: Principal, client_id: str) -> models.ClientRecord:
    """Resolve a workspace only when it belongs to the tenant and is assigned."""
    obj = db.get(models.ClientRecord, client_id)
    if obj is None or obj.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "client not found")
    membership = workspace_membership(db, principal, client_id)
    if membership is not None and not membership.is_active:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "client not found")
    if membership is None:
        assigned_elsewhere = db.execute(
            select(models.WorkspaceMembership.id).where(
                models.WorkspaceMembership.tenant_id == principal.tenant_id,
                models.WorkspaceMembership.client_id == client_id,
            ).limit(1)
        ).scalar_one_or_none()
        if assigned_elsewhere is not None or principal.role not in {
            # Tenant-level administrators and platform operators may manage legacy
            # workspaces before membership backfill. Regular members and external
            # auditors must have an explicit, active workspace assignment; otherwise
            # an old client with no membership rows becomes a tenant-wide read hole.
            models.ROLE_PLATFORM_ADMIN,
            models.ROLE_CONSULTANT,
            models.ROLE_CLIENT_ADMIN,
        }:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "client not found")
    return obj


def audit(
    db: Session,
    principal: Optional[Principal],
    action: str,
    object_type: str = "",
    object_id: str = "",
    detail: Optional[dict] = None,
    request: Optional[Request] = None,
    tenant_id: str = "",
) -> None:
    """Append a hash-chained audit record.

    `tenant_id` may be passed explicitly for events that happen before a
    Principal exists -- registration is the important case, because the tenant
    row is created in the same transaction and the audit row must reference it.
    """
    if principal is not None:
        tenant_id = principal.tenant_id
    if not tenant_id:
        raise ValueError(
            "audit() needs a tenant_id: pre-authentication events must pass it explicitly"
        )
    # Ordering by created_at is not safe under concurrency: two requests in the
    # same millisecond produce identical timestamps, and on SQLite the order is
    # undefined, so both could read the same predecessor and FORK the chain.
    #
    # Fix: order by the monotonic primary key instead. Where the backend supports
    # row locking (PostgreSQL) take a FOR UPDATE lock on the tail row so two
    # concurrent appends serialise; SQLite serialises writers at the database
    # level already, so the lock is skipped there (FOR UPDATE is a syntax error
    # in SQLite).
    stmt = (
        select(models.AuditLog)
        .where(models.AuditLog.tenant_id == tenant_id)
        .order_by(models.AuditLog.seq.desc())
        .limit(1)
    )
    dialect = db.bind.dialect.name if db.bind is not None else ""
    if dialect == "postgresql":
        stmt = stmt.with_for_update()
    last = db.execute(stmt).scalars().first()
    prev = last.hash if last else ""
    # Monotonic append position. `id` is a random uuid4, so it cannot order the
    # chain; MAX(seq)+1 is taken in the same transaction as the FOR UPDATE tail
    # read above, which is what makes the ordering safe under concurrency.
    next_seq = db.execute(
        select(func.coalesce(func.max(models.AuditLog.seq), 0))
        .where(models.AuditLog.tenant_id == tenant_id)
    ).scalar_one() + 1

    ip = ""
    if request is not None and request.client:
        ip = request.client.host or ""

    # The timestamp is hashed, so it MUST be the same value that is persisted.
    #
    # The original code hashed `datetime.now()` created here but never passed it to
    # the row, so the column fell back to its `default=_now` -- a *second*, slightly
    # later value, truncated differently by the driver. The stored hash therefore
    # covered a payload that the database never held, which made the chain
    # unverifiable by construction. That is almost certainly why no verifier was
    # ever written: the first attempt would have failed on every row.
    #
    # Pinning one value and writing it to the column fixes the chain so it can
    # actually be checked. Rows written before this change remain unverifiable; the
    # verifier reports them rather than pretending they are clean.
    created_at = _dt.datetime.now(_dt.timezone.utc)

    payload = {
        "tenant_id": tenant_id,
        "actor_id": principal.user.id if principal else "",
        "actor_email": principal.user.email if principal else "",
        "action": action,
        "object_type": object_type,
        "object_id": object_id,
        "detail": json.dumps(detail or {}, sort_keys=True, default=str),
        "ip": ip,
        "created_at": models.AuditLog.canonical_timestamp(created_at),
    }
    row = models.AuditLog(
        tenant_id=tenant_id,
        actor_id=payload["actor_id"],
        actor_email=payload["actor_email"],
        action=action,
        object_type=object_type,
        object_id=object_id,
        detail=payload["detail"],
        ip=ip,
        previous_hash=prev,
        created_at=created_at,
        seq=next_seq,
    )
    row.hash = models.AuditLog.compute_hash(prev, payload)
    db.add(row)
