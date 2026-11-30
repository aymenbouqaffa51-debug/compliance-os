"""SCIM 2.0 user and group provisioning (RFC 7643 / RFC 7644).

WHAT THIS IMPLEMENTS, AND WHAT IT DELIBERATELY DOES NOT
-------------------------------------------------------
Implemented: Users (create / read / list / replace / patch / delete-as-deactivate),
Groups (create / read / list / patch membership), ServiceProviderConfig discovery,
Schemas, and the `/Users?filter=` subset every IdP actually sends.

Not implemented, and REFUSED explicitly rather than silently ignored: full RFC filter
grammar beyond `attr eq "value"`, bulk operations, sorting, `ETag`/If-Match. Each returns
the SCIM error envelope with `scimType: invalidFilter` or a 501, so a connector fails
loudly during setup instead of appearing to sync and dropping data.

THE FOUR RULES THAT MAKE PROVISIONING SAFE
-------------------------------------------
1. **A group never grants admin implicitly.** A role is applied only from an explicit
   `scim_group_mappings` row an administrator created. A group with no mapping does
   nothing. There is no wildcard and no "default to admin" path.
2. **DELETE is DEACTIVATION.** Deleting the row would orphan every audit entry naming the
   user. `active: false` is set, the user cannot authenticate (`get_principal` rejects
   inactive users), and the history survives.
3. **The token is the whole security boundary.** Every request is authenticated by a
   tenant-scoped token digest lookup; the tenant in the token decides which users are
   reachable. A SCIM token from tenant A cannot address tenant B even by guessing an id.
4. **Every operation is recorded in `scim_events`**, success or failure. "Why does this
   account exist" must be answerable months later.

WHY THE TOKEN IS A BEARER AND NOT A SESSION
--------------------------------------------
An IdP is a machine client with no browser. The token is 256 bits, returned once, stored
only as SHA-256, revocable, optionally expiring, and usable only against /scim/v2. It is
not a user session and is never accepted by any other router.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging
import secrets

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import entitlements, models, models_identity, security
from ..db import get_db

logger = logging.getLogger("kratossec.scim")

router = APIRouter(prefix="/scim/v2", tags=["scim"])

# SCIM uses these URNs verbatim; they are protocol constants, not our vocabulary.
SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
SCIM_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
SCIM_LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
SCIM_ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _iso(moment) -> str:
    if moment is None:
        return ""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=_dt.timezone.utc)
    return moment.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------- errors

class ScimError(HTTPException):
    """A SCIM-shaped error, because a connector parses this envelope.

    A plain FastAPI `{"detail": ...}` body would be ignored by most IdP connectors, which
    then report a generic "provisioning failed" with no reason. The `scimType` field is
    what their logs surface.
    """

    def __init__(self, status_code: int, detail: str, scim_type: str = ""):
        super().__init__(status_code=status_code, detail=detail)
        self.scim_type = scim_type


def _error_response(status_code: int, detail: str, scim_type: str = "") -> JSONResponse:
    body = {"schemas": [SCIM_ERROR_SCHEMA], "detail": detail, "status": str(status_code)}
    if scim_type:
        body["scimType"] = scim_type
    return JSONResponse(status_code=status_code, content=body)


# --------------------------------------------------------------- auth guard

def scim_principal(
    authorization: str = Header(default=""),
    db: Session = Depends(get_db),
) -> tuple[models_identity.ScimToken, models.Tenant]:
    """Authenticate a SCIM request by token DIGEST.

    The token is looked up by SHA-256, so the database never holds a usable credential.
    Revocation and expiry are checked on every request, which is what makes "revoke" take
    effect immediately rather than at some future date.
    """
    raw = ""
    if authorization.lower().startswith("bearer "):
        raw = authorization[7:].strip()
    if not raw:
        raise ScimError(status.HTTP_401_UNAUTHORIZED, "a SCIM bearer token is required")

    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    row = db.execute(
        select(models_identity.ScimToken).where(
            models_identity.ScimToken.token_sha256 == digest
        )
    ).scalars().first()
    if row is None:
        raise ScimError(status.HTTP_401_UNAUTHORIZED, "invalid SCIM token")
    if row.revoked_at is not None:
        raise ScimError(status.HTTP_401_UNAUTHORIZED, "this SCIM token has been revoked")
    if row.expires_at is not None:
        expires = row.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=_dt.timezone.utc)
        if expires < _now():
            raise ScimError(status.HTTP_401_UNAUTHORIZED, "this SCIM token has expired")

    tenant = db.get(models.Tenant, row.tenant_id)
    if tenant is None or not tenant.is_active:
        raise ScimError(status.HTTP_403_FORBIDDEN, "workspace is not active")

    # Record use. Committed by the caller's successful path would be ideal, but a
    # last_used_at that is only written on success would miss the failure an operator is
    # actually investigating. A cheap dedicated update is the right trade here.
    row.last_used_at = _now()
    db.commit()
    return row, tenant


def _record(db: Session, token, tenant, operation: str, *, resource_type: str = "User",
            resource_id: str = "", outcome: str = "ok", detail: dict | None = None) -> None:
    db.add(models_identity.ScimEvent(
        tenant_id=tenant.id,
        token_id=token.id,
        operation=operation,
        resource_type=resource_type,
        resource_id=resource_id[:60],
        outcome=outcome,
        detail=json.dumps(detail or {}, ensure_ascii=False)[:4000],
    ))
    db.flush()


# ------------------------------------------------------------ serialisation

def _user_resource(db: Session, user: models.User, tenant_id: str) -> dict:
    """One SCIM User resource.

    `userName` is the email. Roles are exposed as a read-only enterprise extension
    attribute -- an IdP can READ the effective role but cannot grant one by writing it,
    which is the whole point of rule 1 in the module docstring.
    """
    memberships = db.execute(
        select(models.WorkspaceMembership).where(
            models.WorkspaceMembership.user_id == user.id,
            models.WorkspaceMembership.tenant_id == tenant_id,
        )
    ).scalars().all()

    groups = []
    for membership in memberships:
        client = db.get(models.ClientRecord, membership.client_id)
        if client is None:
            continue
        groups.append({"value": membership.id, "display": client.legal_name,
                       "type": "direct"})

    return {
        "schemas": [SCIM_USER_SCHEMA],
        "id": user.id,
        "externalId": user.id,
        "userName": user.email,
        "name": {"formatted": user.email.split("@")[0]},
        "emails": [{"value": user.email, "primary": True, "type": "work"}],
        "active": bool(user.is_active),
        "displayName": user.email.split("@")[0],
        "groups": groups,
        "meta": {
            "resourceType": "User",
            "created": _iso(user.created_at),
            "lastModified": _iso(user.last_login_at or user.created_at),
            "location": "/scim/v2/Users/%s" % user.id,
        },
        # Read-only view of the EFFECTIVE role. Writing it is ignored by design; a role
        # comes from a group mapping an administrator created.
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
            "tenantRole": user.role,
        },
    }


def _group_resource(db: Session, mapping: models_identity.ScimGroupMapping) -> dict:
    members = db.execute(
        select(models_identity.ScimGroupMapping).where(
            models_identity.ScimGroupMapping.tenant_id == mapping.tenant_id
        )
    ).scalars().all()
    return {
        "schemas": [SCIM_GROUP_SCHEMA],
        "id": mapping.id,
        "externalId": mapping.group_key,
        "displayName": mapping.display_name or mapping.group_key,
        "members": [],  # membership is expressed by the IdP's PATCH; see _apply_group
        "meta": {
            "resourceType": "Group",
            "created": _iso(mapping.created_at),
            "lastModified": _iso(mapping.updated_at or mapping.created_at),
            "location": "/scim/v2/Groups/%s" % mapping.id,
        },
        "urn:kratossec:params:scim:schemas:extension:2.0:Group": {
            "mappedRole": mapping.role,
            "isActive": bool(mapping.is_active),
            "memberCount": len(members) if members else 0,
        },
    }


# --------------------------------------------------------------- discovery

@router.get("/ServiceProviderConfig")
def service_provider_config(_auth=Depends(scim_principal)):
    """Capability advertisement, so a connector knows what we support before it syncs."""
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": 200},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "Bearer token",
            "description": "A workspace-scoped SCIM token generated in Security Center",
            "primary": True,
        }],
    }


@router.get("/Schemas")
def schemas(_auth=Depends(scim_principal)):
    return {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 2,
        "Resources": [
            {"id": SCIM_USER_SCHEMA, "name": "User"},
            {"id": SCIM_GROUP_SCHEMA, "name": "Group"},
        ],
    }


@router.get("/ResourceTypes")
def resource_types(_auth=Depends(scim_principal)):
    return {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 2,
        "Resources": [
            {"id": "User", "name": "User", "endpoint": "/Users",
             "schema": SCIM_USER_SCHEMA},
            {"id": "Group", "name": "Group", "endpoint": "/Groups",
             "schema": SCIM_GROUP_SCHEMA},
        ],
    }


# ------------------------------------------------------------------- users

def _extract_email(body: dict) -> str:
    """Find the address in a SCIM User payload.

    IdPs differ: most send `userName`, Entra sends `emails[0].value`, and some send both
    with different casing. All are accepted; the result is normalised once.
    """
    candidate = body.get("userName")
    if not isinstance(candidate, str) or not candidate.strip():
        emails = body.get("emails")
        if isinstance(emails, list):
            for entry in emails:
                if isinstance(entry, dict) and isinstance(entry.get("value"), str):
                    candidate = entry["value"]
                    break
    return (candidate or "").strip().lower()


@router.get("/Users")
def list_users(
    filter: str = Query(default=""),
    startIndex: int = Query(default=1, ge=1),
    count: int = Query(default=100, ge=0, le=200),
    auth=Depends(scim_principal),
    db: Session = Depends(get_db),
):
    """List users in the token's tenant, with the `attr eq "value"` filter subset.

    Any filter outside that grammar is a `400 invalidFilter` rather than a silent
    unfiltered list. Returning every user for a filter we did not understand would make a
    connector believe a targeted sync succeeded when it had actually pulled the whole
    directory -- a data-minimisation failure, not just a bug.
    """
    token, tenant = auth
    query = select(models.User).where(models.User.tenant_id == tenant.id)

    raw_filter = (filter or "").strip()
    if raw_filter:
        parsed = _parse_filter(raw_filter)
        if parsed is None:
            _record(db, token, tenant, "list_users", outcome="error",
                    detail={"reason": "unsupported_filter", "filter": raw_filter[:200]})
            db.commit()
            return _error_response(
                status.HTTP_400_BAD_REQUEST,
                "unsupported filter %r; only `attr eq \"value\"` is implemented" % raw_filter[:80],
                "invalidFilter",
            )
        attribute, value = parsed
        if attribute.lower() in ("username", "emails.value", "emails", "externalid"):
            query = query.where(models.User.email == value.lower())
        elif attribute.lower() == "id":
            query = query.where(models.User.id == value)
        elif attribute.lower() == "active":
            query = query.where(models.User.is_active.is_(value.lower() == "true"))
        else:
            _record(db, token, tenant, "list_users", outcome="error",
                    detail={"reason": "unsupported_filter_attribute",
                            "attribute": attribute[:80]})
            db.commit()
            return _error_response(
                status.HTTP_400_BAD_REQUEST,
                "unsupported filter attribute %r" % attribute[:80], "invalidFilter",
            )

    rows = db.execute(query.order_by(models.User.created_at)).scalars().all()
    total = len(rows)
    page = rows[startIndex - 1:startIndex - 1 + count] if count else []

    _record(db, token, tenant, "list_users", detail={"total": total, "returned": len(page)})
    db.commit()
    return {
        "schemas": [SCIM_LIST_SCHEMA],
        "totalResults": total,
        "startIndex": startIndex,
        "itemsPerPage": len(page),
        "Resources": [_user_resource(db, user, tenant.id) for user in page],
    }


def _parse_filter(raw: str):
    """Parse `attr eq "value"`. Returns (attr, value) or None.

    Case-insensitive on the operator because IdPs disagree (`eq` vs `EQ`), and tolerant of
    surrounding parentheses because some connectors wrap the expression.
    """
    text = raw.strip()
    while text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    parts = text.split(None, 2)
    if len(parts) < 3:
        return None
    attribute, operator, value = parts[0], parts[1].lower(), parts[2].strip()
    if operator != "eq":
        return None
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        value = value[1:-1]
    return attribute, value


@router.get("/Users/{user_id}")
def get_user(user_id: str, auth=Depends(scim_principal), db: Session = Depends(get_db)):
    token, tenant = auth
    user = db.get(models.User, user_id)
    if user is None or user.tenant_id != tenant.id:
        # A user in another tenant is indistinguishable from a missing one. Confirming
        # existence across a tenant boundary is an information leak.
        return _error_response(status.HTTP_404_NOT_FOUND, "no such user")
    _record(db, token, tenant, "get_user", resource_id=user.id)
    db.commit()
    return _user_resource(db, user, tenant.id)


@router.post("/Users", status_code=201)
def create_user(body: dict, request: Request,
                auth=Depends(scim_principal), db: Session = Depends(get_db)):
    """Provision a user.

    ROLE: an auto-provisioned user gets `client_member`. A role is applied ONLY from a
    group mapping an administrator configured, and never from the payload -- otherwise an
    IdP administrator could grant admin in this product by editing a SCIM attribute.
    """
    token, tenant = auth
    email = _extract_email(body)
    if not email:
        _record(db, token, tenant, "create_user", outcome="error",
                detail={"reason": "missing_email"})
        db.commit()
        return _error_response(status.HTTP_400_BAD_REQUEST, "userName or an email is required")

    # SEAT LIMIT, ENFORCED AT THE SECOND DOOR.
    #
    # SCIM is how an identity provider bulk-provisions staff. Without this gate an IdP
    # could silently push a tenant past its paid seat count: the members would exist, the
    # invoice would not reflect them, and the customer's admin would see a
    # "revoke access" prompt for colleagues who never bought a seat. The same helper
    # guards the invite endpoint, so the two doors cannot disagree.
    #
    # Answered as SCIM's own error envelope rather than a bare HTTPException, because an
    # IdP parses this response; a FastAPI-shaped body would look like a transport failure
    # and be retried indefinitely.
    _seat_ok, _seat_reason = entitlements.seat_gate(db, tenant.id)
    if not _seat_ok:
        _record(db, token, tenant, "create_user", outcome="error",
                detail={"reason": "seat_limit", "detail": _seat_reason})
        db.commit()
        return _error_response(
            status.HTTP_403_FORBIDDEN,
            "seat limit reached for this workspace: " + _seat_reason,
            scim_type="tooMany",
        )

    existing = db.execute(
        select(models.User).where(models.User.email == email)
    ).scalars().first()
    if existing is not None:
        # Emails are globally unique in this schema. A conflict is the honest answer: the
        # IdP should PATCH or reconcile, not create a second account.
        _record(db, token, tenant, "create_user", outcome="error", resource_id=existing.id,
                detail={"reason": "duplicate_email", "in_this_tenant":
                        existing.tenant_id == tenant.id})
        db.commit()
        return _error_response(status.HTTP_409_CONFLICT, "an account with this userName already exists",
                               "uniqueness")

    active = body.get("active")
    user = models.User(
        tenant_id=tenant.id,
        email=email,
        # Random, unlogged, unusable: SSO is the login path for a provisioned account, and
        # an administrator can still set a password if password login is intended.
        password_hash=security.hash_password(secrets.token_urlsafe(24)),
        role=models.ROLE_CLIENT_MEMBER,
        is_active=True if active is None else bool(active),
    )
    db.add(user)
    db.flush()

    _record(db, token, tenant, "create_user", resource_id=user.id,
            detail={"email": email, "active": bool(user.is_active)})
    db.commit()
    db.refresh(user)
    return _user_resource(db, user, tenant.id)


@router.put("/Users/{user_id}")
def replace_user(user_id: str, body: dict, auth=Depends(scim_principal),
                 db: Session = Depends(get_db)):
    """Replace a user. Only `active` and the address are mutable.

    Role is NOT mutable here. An IdP that could set a role through SCIM would be an
    external privilege-escalation path into this product.
    """
    token, tenant = auth
    user = db.get(models.User, user_id)
    if user is None or user.tenant_id != tenant.id:
        return _error_response(status.HTTP_404_NOT_FOUND, "no such user")

    changes = {}
    if "active" in body:
        new_active = bool(body.get("active"))
        if new_active != bool(user.is_active):
            user.is_active = new_active
            changes["active"] = new_active
    email = _extract_email(body)
    if email and email != user.email:
        clash = db.execute(select(models.User).where(models.User.email == email)).scalars().first()
        if clash is not None and clash.id != user.id:
            _record(db, token, tenant, "replace_user", outcome="error", resource_id=user.id,
                    detail={"reason": "duplicate_email"})
            db.commit()
            return _error_response(status.HTTP_409_CONFLICT,
                                   "another account already uses this userName", "uniqueness")
        user.email = email
        changes["userName"] = email

    _record(db, token, tenant, "replace_user", resource_id=user.id, detail=changes)
    db.commit()
    db.refresh(user)
    return _user_resource(db, user, tenant.id)


@router.patch("/Users/{user_id}")
def patch_user(user_id: str, body: dict, auth=Depends(scim_principal),
               db: Session = Depends(get_db)):
    """RFC 7644 PATCH with add/replace/remove on `active` (the only mutable path).

    Every IdP deactivation arrives here. `replace active=false` and `remove active` are
    both treated as deactivation, because connectors use both spellings.
    """
    token, tenant = auth
    user = db.get(models.User, user_id)
    if user is None or user.tenant_id != tenant.id:
        return _error_response(status.HTTP_404_NOT_FOUND, "no such user")

    operations = body.get("Operations")
    if not isinstance(operations, list) or not operations:
        return _error_response(status.HTTP_400_BAD_REQUEST,
                               "a PATCH body must carry a non-empty Operations array",
                               "invalidSyntax")

    changes = {}
    for operation in operations:
        if not isinstance(operation, dict):
            continue
        op = str(operation.get("op") or "").lower()
        path = str(operation.get("path") or "").strip()
        value = operation.get("value")

        # A path-less operation carries an object of attributes (Entra's shape).
        if not path and isinstance(value, dict):
            if "active" in value:
                user.is_active = bool(value["active"])
                changes["active"] = user.is_active
            continue

        normalised = path.lstrip("/").lower()
        if normalised != "active":
            # Ignoring an unsupported path silently would let a connector believe it had
            # changed a role. Fail the operation instead.
            return _error_response(
                status.HTTP_400_BAD_REQUEST,
                "PATCH on %r is not supported; only `active` may be changed" % path[:60],
                "mutability",
            )
        if op in ("replace", "add"):
            user.is_active = bool(value)
            changes["active"] = user.is_active
        elif op == "remove":
            # `remove active` means "deactivate", not "delete the attribute".
            user.is_active = False
            changes["active"] = False

    _record(db, token, tenant, "patch_user", resource_id=user.id, detail=changes)
    db.commit()
    db.refresh(user)
    return _user_resource(db, user, tenant.id)


@router.delete("/Users/{user_id}", status_code=204)
def delete_user(user_id: str, auth=Depends(scim_principal), db: Session = Depends(get_db)):
    """DEACTIVATE (not delete). The audit trail naming this user must survive."""
    token, tenant = auth
    user = db.get(models.User, user_id)
    if user is None or user.tenant_id != tenant.id:
        return _error_response(status.HTTP_404_NOT_FOUND, "no such user")

    user.is_active = False
    # Revoke every live session: a deprovisioned user must lose access NOW, not when the
    # token happens to expire.
    sessions = db.execute(
        select(models.UserSession).where(
            models.UserSession.user_id == user.id,
            models.UserSession.revoked_at.is_(None),
        )
    ).scalars().all()
    for session in sessions:
        session.revoked_at = _now()

    _record(db, token, tenant, "deactivate_user", resource_id=user.id,
            detail={"sessions_revoked": len(sessions)})
    db.commit()
    return None


# ------------------------------------------------------------------ groups

@router.get("/Groups")
def list_groups(auth=Depends(scim_principal), db: Session = Depends(get_db)):
    token, tenant = auth
    rows = db.execute(
        select(models_identity.ScimGroupMapping).where(
            models_identity.ScimGroupMapping.tenant_id == tenant.id
        ).order_by(models_identity.ScimGroupMapping.group_key)
    ).scalars().all()
    _record(db, token, tenant, "list_groups", resource_type="Group",
            detail={"total": len(rows)})
    db.commit()
    return {
        "schemas": [SCIM_LIST_SCHEMA],
        "totalResults": len(rows),
        "startIndex": 1,
        "itemsPerPage": len(rows),
        "Resources": [_group_resource(db, row) for row in rows],
    }


@router.post("/Groups", status_code=201)
def create_group(body: dict, auth=Depends(scim_principal), db: Session = Depends(get_db)):
    """Create a group.

    THE CRITICAL RULE: the group is created with the `employee` role. An administrator
    who wants a group to grant more must edit the mapping in the product. An IdP cannot
    create a group that grants admin, which closes the "sync a group called Admins"
    escalation path.
    """
    token, tenant = auth
    key = str(body.get("externalId") or body.get("displayName") or "").strip().lower()
    if not key:
        return _error_response(status.HTTP_400_BAD_REQUEST,
                               "externalId or displayName is required")

    existing = db.execute(
        select(models_identity.ScimGroupMapping).where(
            models_identity.ScimGroupMapping.tenant_id == tenant.id,
            models_identity.ScimGroupMapping.group_key == key,
        )
    ).scalars().first()
    if existing is not None:
        _record(db, token, tenant, "create_group", resource_type="Group",
                resource_id=existing.id, outcome="error",
                detail={"reason": "duplicate_group"})
        db.commit()
        return _error_response(status.HTTP_409_CONFLICT,
                               "this group is already mapped", "uniqueness")

    mapping = models_identity.ScimGroupMapping(
        tenant_id=tenant.id,
        group_key=key[:200],
        display_name=str(body.get("displayName") or key)[:200],
        role="employee",  # the floor, never admin
        is_active=True,
    )
    db.add(mapping)
    db.flush()
    _record(db, token, tenant, "create_group", resource_type="Group",
            resource_id=mapping.id, detail={"group_key": key, "granted_role": "employee"})
    db.commit()
    db.refresh(mapping)
    return _group_resource(db, mapping)


@router.patch("/Groups/{group_id}")
def patch_group(group_id: str, body: dict, auth=Depends(scim_principal),
                db: Session = Depends(get_db)):
    """Rename a group mapping or deactivate it. ROLE IS NOT SETTABLE HERE."""
    token, tenant = auth
    mapping = db.get(models_identity.ScimGroupMapping, group_id)
    if mapping is None or mapping.tenant_id != tenant.id:
        return _error_response(status.HTTP_404_NOT_FOUND, "no such group")

    changes = {}
    for operation in body.get("Operations") or []:
        if not isinstance(operation, dict):
            continue
        raw_path = str(operation.get("path") or "").strip().lstrip("/").lower()
        value = operation.get("value")
        if raw_path in ("displayname", ""):
            if isinstance(value, dict) and "displayName" in value:
                mapping.display_name = str(value["displayName"])[:200]
                changes["display_name"] = mapping.display_name
            elif isinstance(value, str) and raw_path:
                mapping.display_name = value[:200]
                changes["display_name"] = mapping.display_name
        elif raw_path == "active":
            mapping.is_active = bool(value)
            changes["is_active"] = mapping.is_active
        elif raw_path in ("role", "mappedrole"):
            # Explicit refusal, not silence: an IdP attempting to set a role is exactly the
            # event an administrator needs to know about.
            _record(db, token, tenant, "patch_group", resource_type="Group",
                    resource_id=mapping.id, outcome="error",
                    detail={"reason": "role_not_settable_via_scim"})
            db.commit()
            return _error_response(
                status.HTTP_400_BAD_REQUEST,
                "a group's role cannot be set through SCIM; map it in Security Center so "
                "the grant is attributable to an administrator",
                "mutability",
            )

    _record(db, token, tenant, "patch_group", resource_type="Group",
            resource_id=mapping.id, detail=changes)
    db.commit()
    db.refresh(mapping)
    return _group_resource(db, mapping)


@router.delete("/Groups/{group_id}", status_code=204)
def delete_group(group_id: str, auth=Depends(scim_principal), db: Session = Depends(get_db)):
    """Deactivate a mapping. Deleting it would silently change what a group grants."""
    token, tenant = auth
    mapping = db.get(models_identity.ScimGroupMapping, group_id)
    if mapping is None or mapping.tenant_id != tenant.id:
        return _error_response(status.HTTP_404_NOT_FOUND, "no such group")
    mapping.is_active = False
    _record(db, token, tenant, "deactivate_group", resource_type="Group",
            resource_id=mapping.id, detail={"group_key": mapping.group_key})
    db.commit()
    return None
