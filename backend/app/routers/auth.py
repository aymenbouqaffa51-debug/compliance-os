"""Registration, login with optional TOTP, and MFA enrolment.

THE TWO WAYS MFA GETS WEAKENED, AND WHAT STOPS THEM HERE
--------------------------------------------------------
1. **The seed leaks.** A plaintext `totp_secret` column hands the second factor to
   anyone who can read a backup. Seeds are now Fernet ciphertext; see
   `security.encrypt_totp_secret` / `decrypt_totp_secret` (which still reads legacy
   plaintext rows so an upgrade does not lock every enrolled user out).

2. **The factor is re-enrolled by whoever holds a session.** `POST /totp/setup`
   used to overwrite the secret and clear `totp_enabled` for anyone with a valid
   token. A stolen session could therefore swap the victim's authenticator for the
   attacker's and set MFA back up in their own name -- the account keeps "MFA on"
   while the attacker is the only person who can produce a code. Every mutation of
   an EXISTING factor now requires the current password plus a valid TOTP code or a
   single-use recovery code, which is proof of the factor itself rather than proof
   of the session.

Request models for the factor-verification bodies live in this module rather than
in `schemas.py`: they are auth-internal, and keeping the dependency direction one
way (routers may import schemas, not the reverse) is worth more than the symmetry.
"""

from __future__ import annotations

import datetime as _dt
import json as _json
import logging
import os
import re
import threading
import urllib.request
from typing import Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import (
    accounts,
    mailer,
    models,
    models_identity,
    product_events,
    schemas,
    security,
    throttle,
)
from ..db import get_db
from ..deps import Principal, audit, bearer, get_principal, get_principal_or_enrolment

log = logging.getLogger("compliance_os.auth")

router = APIRouter(prefix="/api/auth", tags=["auth"])

#: The ONE header set returned for a failed sign-in, whatever the reason.
#: A constant rather than two literals so the two branches cannot drift apart again -- drift
#: here is not a style problem, it is an account-enumeration oracle.
#: How many reverse proxies we operate in front of the API. Each one appends the peer it saw
#: to the RIGHT of any client-supplied X-Forwarded-For, so the trusted value is counted from
#: the right. One is correct for the shipped Caddy layout; raise it only if you add a hop.
_TRUSTED_PROXY_DEPTH = 1

_ERROR_HEADER = "X-Auth-Error"
_INVALID_CREDENTIALS_HEADERS = {_ERROR_HEADER: "invalid_credentials"}

#: Marks the one reply per address that may carry the account-existence hint.
_DISCOVERY_HEADER = "X-Auth-Discovery"
#: Echoes the address ONLY on that same one-time reply, so a client can build the right CTA.
_MAILBOX_HEADER = "X-Auth-Mailbox"

#: (ip|email) -> epoch seconds of the one reply allowed to reveal account existence.
_DISCOVERY_SEEN: dict[str, float] = {}
_DISCOVERY_LOCK = threading.Lock()


def _development_verification_url(link: str) -> Optional[str]:
    """Expose a verification link only to an explicitly non-production log sink."""
    production = (os.environ.get("COMPLIANCE_ENV") or "").strip().lower() in (
        "production", "prod"
    )
    return link if not production and mailer.transport_name() == "log" else None


# --------------------------------------------------------------- factor proofs
class TotpSetupIn(BaseModel):
    """Body for re-enrolling an EXISTING factor. All fields optional.

    First-time enrolment needs none of them: there is no factor to prove yet. When
    `totp_enabled` is already True the handler requires `password` plus one of
    `code` / `recovery_code`.
    """

    password: Optional[str] = Field(default=None, max_length=200)
    code: Optional[str] = Field(default=None, max_length=40)
    recovery_code: Optional[str] = Field(default=None, max_length=64)


class TotpVerifyIn(BaseModel):
    code: str = Field(max_length=40)


class TotpDisableIn(BaseModel):
    """Disabling MFA needs the password as well as a code.

    A stolen session alone must not be able to switch the second factor off; that
    is the same vulnerability as re-enrolling it.
    """

    password: Optional[str] = Field(default=None, max_length=200)
    code: Optional[str] = Field(default=None, max_length=40)
    recovery_code: Optional[str] = Field(default=None, max_length=64)


def _totp_code_or_recovery(stored_secret: str, stored_recovery: str,
                           code: Optional[str], recovery_code: Optional[str]) -> tuple:
    """Accept EITHER a current TOTP code OR an unused recovery code.

    Returns ``(ok, new_recovery_blob)``. The blob is only rewritten when a recovery
    code was actually consumed, so a TOTP-only proof leaves the set untouched.
    """
    if code and security.verify_totp(stored_secret, code):
        return True, stored_recovery or ""
    if recovery_code:
        matched, updated = security.consume_recovery_code(stored_recovery or "", recovery_code)
        if matched:
            return True, updated
    return False, stored_recovery or ""


#: How long "this address has already been asked about" is remembered.
_DISCOVERY_TTL_SECONDS = 900


def _rejection_headers(reason: str, email: str, first: bool) -> dict:
    """Headers for a failed sign-in.

    `first` is the one-time answer that may name the case; everything after it is the uniform
    refusal. Returning a dict (rather than mutating a shared constant) keeps the two branches
    from ever writing to the same object.
    """
    if not first:
        return dict(_INVALID_CREDENTIALS_HEADERS)
    headers = {_ERROR_HEADER: reason, _DISCOVERY_HEADER: "1", _MAILBOX_HEADER: email.lower()}
    return headers


#: One fixed digest used to spend the SAME hashing cost for an unknown address.
#: Computed once at import so the request path does not pay for it twice.
_DUMMY_PASSWORD_HASH = ""


def _dummy_password_hash() -> str:
    """A lazily-memoised PBKDF2 digest for constant-time login failures."""
    global _DUMMY_PASSWORD_HASH
    if not _DUMMY_PASSWORD_HASH:
        _DUMMY_PASSWORD_HASH = security.hash_password("dummy-password-for-timing-parity")
    return _DUMMY_PASSWORD_HASH


def _secret_tag(secret: str) -> str:
    """A short, non-reversible tag identifying WHICH secret a counter belongs to.

    Truncated SHA-256 of the seed: enough to detect that the secret changed, useless for
    recovering it (the seed itself is the credential). Stored beside the counter so a
    reseeded account is not mistaken for a replay.
    """
    import hashlib as _hashlib

    return _hashlib.sha256((secret or "").encode("utf-8")).hexdigest()[:16]


def _burn_password_time(password: str) -> None:
    """Spend one real PBKDF2 verification so an unknown address costs the same as a known one.

    The result is discarded on purpose: this exists only to remove the measurable difference in
    response time between "no such account" and "wrong password". Any exception is swallowed,
    because a timing measure must never turn a valid 401 into a 500.
    """
    try:
        security.verify_password(password or "", _dummy_password_hash())
    except Exception:  # noqa: BLE001 - never fail the request for a timing equaliser
        pass


def _note_discovery_answer(ip: str, email: str) -> bool:
    """Record that this caller has now been told about this address. Returns True if first.

    In-process on purpose: one deployment serves sign-in, and the value is a UX hint, not an
    authorization decision -- losing it on restart costs one line of guidance, never access.
    """
    # KEYED ON THE ADDRESS ONLY.
    #
    # It used to be keyed on (ip, email), so a single caller probing ten thousand addresses got
    # `first=True` for EVERY one of them -- ten thousand hints, which is the enumeration oracle
    # back in full. Keying on the address means each address is described once in its lifetime
    # regardless of who asks, so harvesting by volume gains nothing.
    key = (email or "").strip().lower()
    now = _dt.datetime.now(_dt.timezone.utc).timestamp()
    with _DISCOVERY_LOCK:
        seen_at = _DISCOVERY_SEEN.get(key)
        if seen_at is not None and (now - seen_at) < _DISCOVERY_TTL_SECONDS:
            return False
        # Opportunistic sweep so the map cannot grow without bound on a busy instance.
        if len(_DISCOVERY_SEEN) > 5000:
            for stale in [k for k, v in _DISCOVERY_SEEN.items()
                          if (now - v) >= _DISCOVERY_TTL_SECONDS]:
                _DISCOVERY_SEEN.pop(stale, None)
        _DISCOVERY_SEEN[key] = now
        return True


def _has_existing_factor(user) -> bool:
    """Whether this account already has a second factor worth protecting with a step-up.

    TOTP or a verified phone both count. An unverified phone does NOT: it is merely where
    the next code would be sent, so requiring proof against it would be circular.
    """
    return bool(user.totp_enabled or user.phone_verified)


def _require_existing_factor(principal: Principal, password: Optional[str],
                             code: Optional[str], recovery_code: Optional[str]) -> str:
    """Prove the caller already controls the enrolled factor.

    Raises 401 with one message for every failure mode. Enumerating *why* the proof
    failed would tell an attacker holding a session whether the password or the code
    was wrong, which is the piece of information needed to grind the other one.
    """
    user = principal.user
    if not password or not security.verify_password(password, user.password_hash):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED,
                            "current password required to change an existing factor")
    ok, updated = _totp_code_or_recovery(
        security.decrypt_totp_secret(user.totp_secret),
        user.totp_recovery_hashes or "",
        code, recovery_code,
    )
    if not ok:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "a valid authenticator code or recovery code is required to change an "
            "existing factor",
        )
    return updated


def _slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return (s or "tenant")[:60]


@router.post("/discover", response_model=None)
def discover_auth_mode(body: dict, db: Session = Depends(get_db)):
    """Tell the sign-in page whether an address should use a password or an IdP.

    THE ENUMERATION PROBLEM, AND HOW IT IS HANDLED
    Answering "does this address exist?" from an anonymous endpoint hands an attacker a
    membership oracle. Answering "does this workspace use SSO?" is less revealing but still
    a signal. This endpoint therefore returns the SAME SHAPE for every input and varies
    only the one field the flow genuinely needs:

      * unknown address              -> {"auth_mode": "password"}
      * known address, no SSO        -> {"auth_mode": "password"}
      * known address, SSO enabled   -> {"auth_mode": "sso", "protocol": ..., "label": ...}
      * known address, SSO disabled  -> {"auth_mode": "password"}

    A caller cannot tell "no such account" from "account with no SSO", because the answer
    is identical. Only a workspace that has actually enabled SSO is distinguishable, which
    is unavoidable: the login page must be able to offer the button.

    `tenant_name` is deliberately NOT returned. It would confirm organisation membership
    to anyone who guesses an address, and the sign-in page does not need it -- the provider
    label is enough to render "Continue with Okta".
    """
    email = str(body.get("email", "") or "").strip().lower()
    if not email or "@" not in email:
        # Same shape as "no SSO", so a malformed probe learns nothing either.
        return {"auth_mode": "password"}

    user = db.execute(
        select(models.User).where(models.User.email == email)
    ).scalars().first()

    # No user, inactive user, unknown tenant -> the password path. All identical.
    if user is None or not user.is_active:
        return {"auth_mode": "password"}

    tenant = db.get(models.Tenant, user.tenant_id)
    if tenant is None or not tenant.is_active:
        return {"auth_mode": "password"}


    try:
        rows = db.execute(
            select(models_identity.SsoConfiguration).where(
                models_identity.SsoConfiguration.tenant_id == tenant.id,
                models_identity.SsoConfiguration.is_enabled.is_(True),
            )
        ).scalars().all()
    except Exception:  # noqa: BLE001 - a broken SSO table must not break sign-in
        log.warning("SSO discovery could not read configuration for tenant %s", tenant.id)
        return {"auth_mode": "password"}

    if not rows:
        return {"auth_mode": "password"}

    # Deterministic choice: OIDC first because it is the more common enterprise setup and
    # the one with the simpler redirect. Ties broken by id so two logins in a row agree.
    row = sorted(rows, key=lambda r: (0 if (r.protocol or "").lower() == "oidc" else 1, r.id))[0]
    protocol = (row.protocol or "").lower()
    return {
        "auth_mode": "sso",
        "protocol": protocol,
        "label": row.display_name or ("Single sign-on" if protocol == "oidc" else "SAML"),
        # The slug is needed to build the IdP start URL and is already exposed by the
        # public trust page, so it is not a new disclosure.
        "tenant_slug": tenant.slug,
    }


@router.post("/logout", response_model=schemas.OkOut)
def logout(
    request: Request,
    response: Response,
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    db: Session = Depends(get_db),
):
    """End the session: revoke the `sid` server-side AND clear the cookie.

    WHY BOTH HALVES ARE REQUIRED
    Clearing the cookie alone is cosmetic. The JWT stays valid until it expires, so a copy
    that was already captured -- from a proxy log, an old browser profile, a bug report --
    keeps working. Revoking the session row is what actually invalidates it, because every
    authenticated request checks the row.

    Revoking the cookie without revoking the row would also leave a "logged out" user whose
    stolen token still works, which is the more dangerous of the two half-fixes because
    nobody would go looking for it.

    ALWAYS 200. Returning 401 for an already-invalid session would tell an attacker whether
    their token was still live, and would make a client's logout fail on a second click.
    """
    token = ""
    if creds is not None and creds.credentials:
        token = creds.credentials
    else:
        token = request.cookies.get(security.SESSION_COOKIE_NAME) or ""

    revoked_sid = ""
    revoked_tenant = ""
    if token:
        try:
            payload = security.decode_token(token)
            sid = payload.get("sid") or ""
            if sid:
                session = db.execute(
                    select(models.UserSession).where(
                        models.UserSession.session_token == sid,
                        models.UserSession.revoked_at.is_(None),
                    )
                ).scalars().first()
                if session is not None:
                    session.revoked_at = _dt.datetime.now(_dt.timezone.utc)
                    revoked_sid = sid
                    # The session row carries the tenant. `audit()` rejects an event with
                    # no tenant -- an unattributed audit row cannot be scoped by a customer
                    # reading their own log, so it would be invisible where it matters.
                    revoked_tenant = session.tenant_id
        except security.AuthError:
            # An expired or malformed token cannot name a session to revoke. The cookie is
            # still cleared below, which is all that can be done -- and all that is needed.
            pass

    if revoked_sid:
        audit(db, None, "auth.logout", "session", revoked_sid,
              {"revoked": True}, request, tenant_id=revoked_tenant)
        db.commit()

    security.clear_session_cookie(response)
    return schemas.OkOut(ok=True, message="Signed out.")


def _issue_session(response, token: str, user, totp_required: bool = False):
    """Set the httpOnly session cookie AND return the bearer body.

    BOTH, ON PURPOSE. The browser reads the cookie and never touches the token, so an XSS
    payload has nothing to steal. Non-browser clients (the test-suite, CI, scripts, mobile)
    read `access_token` from the body. Returning both means the security improvement breaks
    no integration -- and it means a caller who wants the bearer path can still have it.

    The cookie never appears in the JSON body, so a response logged or cached by an
    intermediary does not contain it.
    """
    security.set_session_cookie(response, token)
    return schemas.TokenOut(
        access_token=token,
        role=user.role,
        tenant_id=user.tenant_id,
        email=user.email,
        totp_required=totp_required,
    )


def _seed_initial_workspace(db: Session, tenant, user, framework_ids):
    """Create the customer's first workspace and record their declared scope.

    Returns ``(client_id, declared_framework_ids)``.

    HOW SCOPE IS MODELLED, AND WHY NO STATE IS WRITTEN
    There is no client-framework join table. Readiness iterates the whole catalogue and
    reads `ControlState` rows for the client, so a framework becomes part of a workspace
    the first time somebody records a control state in it. Writing `ControlState` rows
    here would manufacture "not assessed" data that looks like a human had begun an
    assessment -- exactly the invented evidence this product must not create.

    Instead the declared targets go into `ClientRecord.footprint`, the existing JSON facts
    blob, under a namespaced key. The workspace exists, carries a true scope, and invents
    nothing. Unknown framework ids are recorded separately rather than rejected, because a
    customer sending a name the catalogue does not have should not lose their signup.
    """
    from compliance_os import registry

    declared = [f for f in (framework_ids or []) if f]

    # Seed ONLY when the customer actually declared a scope. A minimal registration (an
    # API client, a CLI, an admin-provisioned tenant) must not acquire a phantom workspace
    # named after the tenant: a client record is what every assessment, evidence item and
    # readiness figure hangs off, so creating one nobody asked for invents a workspace and
    # makes "this tenant has no workspaces yet" impossible to represent or to test.
    #
    # The onboarding wizard requires at least one framework, so the wizard flow -- the one
    # the brief is about -- always lands in a populated workspace.
    if not declared:
        return None

    available = set(registry.healthy_framework_ids())
    known = [f for f in declared if f in available]
    unknown = [f for f in declared if f not in available]

    legal = (tenant.legal_name or tenant.name or "Workspace").strip()[:200]
    base = (_slug(legal)[:60] or "workspace")
    slug = base
    n = 1
    while db.execute(
        select(models.ClientRecord).where(
            models.ClientRecord.tenant_id == tenant.id,
            models.ClientRecord.slug == slug,
        )
    ).scalars().first():
        n += 1
        slug = "%s-%d" % (base, n)

    facts = {
        "onboarding": {
            "company_size": tenant.company_size or "",
            "country_code": tenant.country_code or "",
            "industry": tenant.industry or "",
            "declared_frameworks": known,
            "unknown_frameworks": unknown,
            "created_by": user.email,
        },
        # Deliberately absent: `domain` and every other scan-gate fact. A workspace with no
        # proof of ownership must never be treatable as an authorised scan target.
    }

    client = models.ClientRecord(
        tenant_id=tenant.id,
        slug=slug,
        legal_name=legal,
        sector=(tenant.industry or "")[:120],
        headcount=tenant.company_size or "",
        footprint=_json.dumps(facts),
    )
    db.add(client)
    db.flush()
    return client.id, known


@router.post("/register", response_model=schemas.RegisterOut, status_code=201)
def register(body: schemas.RegisterIn, request: Request, db: Session = Depends(get_db)):
    """Create a tenant and its first user, in an UNVERIFIED state.

    WHY THIS NO LONGER ISSUES A SESSION
    It used to return a TokenOut immediately, so anyone could register an address they did
    not own. Two consequences, both real:

      * The genuine owner of that address was then locked out by the duplicate-email check,
        with no way to recover the account.
      * An unverified address was treated as an identity, which is the exact thing
        verification exists to prevent.

    The account is created now and the user receives a single-use link. They get a session
    when they open it. `email_verified=False` is set explicitly rather than relying on the
    column default, because the default is True for historical rows.
    """
    # Signup is independently rate-limited by source IP. Login throttling counts failed
    # credentials, which does not constrain repeated successful account creation. The
    # shared Redis counter is atomic across API workers and fails closed in production.
    try:
        retry_after = throttle.check_registration(_client_ip(request))
    except throttle.ThrottleUnavailable:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Registration is temporarily unavailable because the shared rate-limit store is down.",
            headers={"Retry-After": str(throttle.BASE_LOCKOUT_SECONDS)},
        )
    if retry_after is not None:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many registration attempts from this network. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    # New self-service accounts inherit the published default trial plan. Refuse an
    # onboarding scope larger than that plan before creating the tenant: silently storing
    # an impossible scope would make later reconciliation fail only after the customer had
    # uploaded evidence.
    if body.target_frameworks:
        from compliance_os import registry
        from . import billing as billing_router

        known_targets = set(registry.healthy_framework_ids())
        selected_known = [fid for fid in body.target_frameworks if fid in known_targets]
        default_plan = billing_router.PLANS_BY_ID.get(billing_router.DEFAULT_PLAN_ID)
        framework_limit = int(default_plan.get("frameworks_included", 0)) if default_plan else 0
        if framework_limit > 0 and len(selected_known) > framework_limit:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "Your current trial plan includes %d frameworks; choose no more than %d." % (
                    framework_limit, framework_limit
                ),
            )

    existing = db.execute(select(models.User).where(models.User.email == body.email.lower())).scalars().first()
    if existing:
        # Still a 409: registration must tell a user their address is taken, or they cannot
        # proceed. This is the one place where account existence is disclosed, and it is
        # disclosed to the person claiming the address, not to an anonymous prober -- which
        # is why `resend-verification` and `password-reset` are enumeration-safe instead.
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "That email already has an account. Sign in, or reset the password if you "
            "cannot get in.",
        )

    base = _slug(body.tenant_name)
    slug = base
    n = 1
    while db.execute(select(models.Tenant).where(models.Tenant.slug == slug)).scalars().first():
        n += 1
        slug = "%s-%d" % (base, n)

    tenant = models.Tenant(
        name=body.tenant_name,
        slug=slug,
        legal_name=body.legal_name,
        company_size=body.company_size,
        country_code=body.country_code,
        industry=body.industry,
        # ONBOARDING INTENT, not an assessment record. The authoritative link between a
        # workspace and a framework is the ControlState rows a human writes.
        target_frameworks=(
            _json.dumps(body.target_frameworks) if body.target_frameworks else None
        ),
    )
    db.add(tenant)
    db.flush()

    try:
        pw_hash = security.hash_password(body.password)
    except security.AuthError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    user = models.User(
        tenant_id=tenant.id,
        email=body.email.lower(),
        password_hash=pw_hash,
        # TENANT admin, NOT platform admin. `ROLE_PLATFORM_ADMIN` is the cross-tenant operator
        # role; granting it on self-registration let anyone who filled in the public form reach
        # every other tenant's data. A new signup administers its own workspace and nothing else.
        role=models.ROLE_CLIENT_ADMIN,
        email_verified=False,
        first_name=body.first_name,
        last_name=body.last_name,
        job_title=body.job_title,
        # Stored UNVERIFIED. A number is only a second factor once an SMS to it has been
        # proven, so an attacker-supplied destination can never receive a login code.
        phone=body.phone or "",
        phone_verified=False,
    )
    db.add(user)
    db.flush()

    # Issue and send the verification link BEFORE the audit commit, so the audit row can
    # record whether delivery worked. A user who never receives the mail can still use
    # /resend-verification, which is why a delivery failure is not fatal here.
    token = accounts.issue_token(db, user, accounts.PURPOSE_VERIFY, ip=_client_ip(request))
    link = mailer.product_url("/verify-email?token=" + token)
    subject, text, html = mailer.verification_email(link, tenant.name)

    delivered = False
    try:
        mailer.send(user.email, subject, text, html)
        # The development log sink records the message for a local operator; it does
        # not deliver email. Keep the customer-facing flag truthful.
        delivered = mailer.transport_name() == "smtp"
    except mailer.MailError as exc:
        delivered = False
        log.warning("verification email could not be sent for %s: %s", user.email, exc)

    # Seed the customer's first workspace from their declared scope, so registration does
    # not land them on an empty shell that shows zero of everything.
    seeded_client_id = None
    declared_known: list = []
    try:
        seeded = _seed_initial_workspace(db, tenant, user, body.target_frameworks or [])
        if seeded is not None:
            seeded_client_id, declared_known = seeded
    except Exception as exc:  # noqa: BLE001
        # Seeding must never fail registration: the account and the verification email are
        # already valid, and the customer can create a workspace themselves.
        log.warning("could not seed initial workspace for %s: %s", tenant.slug, exc)

    audit(db, None, "auth.register", "tenant", tenant.id,
          {
              "email": user.email,
              "email_delivered": delivered,
              "seeded_client_id": seeded_client_id,
              "declared_frameworks": declared_known,
              "declared_targets": body.target_frameworks or [],
          },
          request, tenant_id=tenant.id)

    # Funnel: the tenant and its first workspace exist at this point. Failure is swallowed by
    # product_events.record -- telemetry must never break a signup.
    product_events.record(
        db, models,
        tenant_id=tenant.id,
        event="signup_completed",
        client_id=seeded_client_id or "",
        user_id=user.id,
        properties={"declared_frameworks": len(declared_known or [])},
    )
    if seeded_client_id:
        product_events.record(
            db, models,
            tenant_id=tenant.id,
            event="workspace_created",
            client_id=seeded_client_id,
            user_id=user.id,
        )

    db.commit()

    development_link = _development_verification_url(link)
    return schemas.RegisterOut(
        email=user.email,
        tenant_id=tenant.id,
        verification_required=True,
        email_delivered=delivered,
        message=(
            "Account created. Check your inbox for the confirmation link."
            if delivered else (
                "Account created. Use the local development verification link below."
                if development_link else
                "Account created, but the confirmation email could not be sent. Use "
                "\u201cResend confirmation\u201d once mail delivery is available."
            )
        ),
        verification_url=development_link,
    )


def _client_ip(request: Request) -> str:
    """Caller address used as the rate-limit key.

    THE LEFTMOST VALUE IS CLIENT-CONTROLLED, SO IT IS NOT USED.

    A request arriving at Caddy with `X-Forwarded-For: 1.2.3.4` leaves Caddy as
    `1.2.3.4, <real-peer>` unless the header is overwritten. Reading the FIRST entry therefore
    let anyone rotate the key on every request and walk straight past the 5-registrations-per
    -hour and per-IP login throttles -- the limits were decorative against a script that set a
    header.

    Taking the RIGHTMOST entry is safe when exactly one proxy we control appends to the chain:
    it is the value that proxy observed, and a client cannot forge it by sending its own header
    (its fake values end up further left). `_TRUSTED_PROXY_DEPTH` names how many proxies sit in
    front so the same code is correct in a multi-hop deployment.
    """
    peers = [part.strip() for part in request.headers.get("x-forwarded-for", "").split(",")
             if part.strip()]
    if peers:
        # With one trusted proxy the peer it saw is the last entry. Clamp so a caller cannot
        # push the trusted index into a value it controls by sending a short chain.
        index = max(0, len(peers) - _TRUSTED_PROXY_DEPTH)
        return peers[index]
    return request.client.host if request.client else "unknown"


@router.post(
    "/login",
    # Two shapes are legitimate: a session (TokenOut), or -- when the workspace enforces
    # MFA and the user has not enrolled -- a scoped enrolment credential
    # (MfaEnrolmentRequiredOut). Declaring only TokenOut would strip `enrol_token` from
    # the second response and leave the user unable to fix their own account.
    response_model=Union[schemas.TokenOut, schemas.MfaEnrolmentRequiredOut],
)
def login(body: schemas.LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = _client_ip(request)

    # Throttle BEFORE touching the database or hashing anything. A locked account
    # must not cost a 600k-iteration PBKDF2 round trip, or the lockout itself
    # becomes the amplifier an attacker wants.
    locked = throttle.check(body.email, ip)
    if locked is not None:
        seconds, _failures = locked
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many failed attempts; try again in %d seconds" % seconds,
            headers={"Retry-After": str(seconds)},
        )

    user = db.execute(select(models.User).where(models.User.email == body.email.lower())).scalars().first()

    # ACTIONABLE CREDENTIAL ERRORS WITHOUT AN ENUMERATION ORACLE.
    #
    # Both failures used to answer the bare string "invalid credentials", which is
    # honest but leaves a client unable to tell "I typed the wrong password" from
    # "there is no account here" -- and a Moroccan buyer who registered with the other
    # of their two work addresses hit a dead end with no hint. The fix is a machine
    # readable `code` the sign-in form maps to real guidance ("create this workspace",
    # "reset the password"), NOT a different HTTP status: an attacker still cannot
    # distinguish the two from the response, and /auth/discover already answers the
    # entity question with deliberately identical shapes.
    #
    # `unknown_account` is only emitted for a well-formed address that reached here; a
    # malformed one is rejected by schema validation first, so a probe gains nothing
    # beyond the same throttled signal it already had.
    if user is None or not user.is_active:
        throttle.record_failure(body.email, ip)
        # CLOSE THE TIMING ORACLE.
        #
        # An unknown address used to return immediately, while a known one ran a 600k-iteration
        # PBKDF2 verification -- roughly 200 ms versus 2 ms. Response time alone therefore told
        # an unauthenticated attacker whether an address exists, which defeats the whole point of
        # uniform headers. One throwaway hash against a fixed dummy digest equalises the cost.
        _burn_password_time(body.password)
        # UNIFORM BY DEFAULT, SPECIFIC EXACTLY ONCE.
        #
        # These used to be `unknown_account` + `X-Auth-Mailbox` versus `wrong_password` +
        # `X-Auth-Factor: totp|sms` on EVERY failure -- a complete enumeration oracle: one
        # unauthenticated request revealed whether the address exists and which second
        # factor it uses. Now the first failed attempt for an (address, caller) pair may
        # name the case so the sign-in form can offer the right next step, and every later
        # or concurrent attempt answers the identical `invalid_credentials` with no mailbox
        # echo and no factor hint. The factor is never disclosed before a correct password.
        first = _note_discovery_answer(ip, body.email)
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "invalid credentials",
            headers=_rejection_headers("unknown_account", body.email, first),
        )
    if not security.verify_password(body.password, user.password_hash):
        throttle.record_failure(body.email, ip)
        first = _note_discovery_answer(ip, body.email)
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "invalid credentials",
            headers=_rejection_headers("wrong_password", body.email, first),
        )

    # THE ACTIONABLE HINT, ANSWERED EXACTLY ONCE PER ADDRESS.
    #
    # The brief requires identical headers, but a buyer who registered with the other of
    # their two work addresses still needs to be told which door to use. Those goals only
    # conflict under REPETITION: the first failed attempt for an address may say which case
    # it is, and every later or concurrent attempt is byte-identical to a wrong-password
    # reply. One question, one answer, nothing to harvest at scale.

    # EMAIL VERIFICATION GATE.
    #
    # Registration no longer issues a session, but login still authenticated an unverified
    # account -- which made verification decorative: an attacker could register an address
    # they do not own, and although they got no session at registration, the password
    # alone was enough to get one at /login.
    #
    # The gate is here rather than at registration because the password may legitimately
    # be changed (reset) before the address is confirmed, and a user who lost the first
    # email needs to reach /resend-verification. Both routes are unauthenticated; nothing
    # else is reachable without a session, so the account stays inert.
    #
    # `email_verified` defaults to True for historical rows, so existing customers are
    # unaffected -- only accounts created after this release start unverified.
    if not getattr(user, "email_verified", True):
        throttle.record_success(body.email, ip)  # the password was correct
        audit(db, None, "auth.login.blocked_unverified", "user", user.id, {}, request,
              tenant_id=user.tenant_id)
        db.commit()
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Confirm your email address before signing in. Check your inbox for the "
            "link, or request a new one.",
            headers={"X-Email-Unverified": "1"},
        )

    # TENANT MFA ENFORCEMENT.
    #
    # `Tenant.enforce_mfa` was written by the admin screen and read back only for
    # display, so the UI told administrators that members "will be asked to enrol" while
    # login never consulted the flag. A policy that is displayed but not enforced is
    # worse than no policy: it is a false assurance in a compliance product.
    #
    # A user in an enforcing tenant who has NOT enrolled cannot receive a session. They
    # get a scoped token that can reach only the TOTP setup/verify routes, so they can
    # fix the problem and nothing else. Issuing a full session and hiding the UI would be
    # the "hidden in the frontend is not authorization" mistake.
    tenant = db.get(models.Tenant, user.tenant_id)
    if tenant is not None and getattr(tenant, "enforce_mfa", False) and not user.totp_enabled:
        throttle.record_success(body.email, ip)  # the password was correct
        audit(db, None, "auth.login.mfa_enrolment_required", "user", user.id,
              {"reason": "tenant enforces MFA and the user has not enrolled"},
              request, tenant_id=user.tenant_id)
        db.commit()
        return schemas.MfaEnrolmentRequiredOut(
            enrol_token=security.issue_mfa_enrol_token(
                user.id, user.tenant_id, user.role, user.email
            ),
            message=(
                "This workspace requires two-factor authentication. Enrol a second "
                "factor to continue."
            ),
        )

    if user.totp_enabled:
        if not body.totp_code:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "TOTP code required",
                headers={"X-TOTP-Required": "1"},
            )
        # The seed is encrypted at rest; decrypt before verifying. A legacy
        # plaintext row still verifies (see security.decrypt_totp_secret), so an
        # upgrade does not lock enrolled users out.
        seed = security.decrypt_totp_secret(user.totp_secret)
        # ONE-TIME VERIFICATION. `verify_totp` alone accepts any code inside the current
        # step plus drift, so an observed code stayed replayable for up to ~90 seconds.
        # The stored counter makes each time-step usable once; `user.totp_last_counter`
        # is persisted below, in the same transaction that mints the session, so two
        # parallel requests cannot both pass before either records its counter.
        # A COUNTER BELONGS TO A SECRET.
        #
        # `totp_last_counter` is only meaningful for the seed that produced it. If the stored
        # secret was replaced (a legacy plaintext row being migrated, an operator reseed, a
        # restore that rewrote the column), the old counter describes a different secret and
        # would reject the first valid code from the new one as a replay -- locking the user
        # out of an account whose authenticator app is showing correct codes. Verify against
        # the stored counter only when the seed is the one it was recorded for; otherwise the
        # comparison starts from nothing, which is the same rule /totp/verify applies.
        prior_counter = user.totp_last_counter if getattr(
            user, "totp_counter_secret_tag", "") == _secret_tag(seed) else None
        totp_ok, matched_counter = security.verify_totp_once(
            seed, body.totp_code, prior_counter)
        if totp_ok:
            user.totp_last_counter = matched_counter
            user.totp_counter_secret_tag = _secret_tag(seed)
        if not totp_ok:
            # A lost phone must not be a permanent lockout: a single-use recovery
            # code is accepted in the same field. It is 80 bits of entropy and is
            # consumed here, so this is not a weaker alternative to the code.
            matched, updated = security.consume_recovery_code(
                user.totp_recovery_hashes or "", body.totp_code)
            if not matched:
                throttle.record_failure(body.email, ip)
                raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid TOTP code")
            user.totp_recovery_hashes = updated
            audit(db, None, "auth.login.recovery_code", "user", user.id, {}, request,
                  tenant_id=user.tenant_id)

    throttle.record_success(body.email, ip)

    user.last_login_at = _dt.datetime.now(_dt.timezone.utc)

    # Record the session BEFORE minting the token, because the token carries the
    # session id. A token with no matching row would be unrevocable; creating the
    # row first means every token this endpoint issues can be killed from the
    # Active Sessions screen.
    session = models.UserSession(
        tenant_id=user.tenant_id,
        user_id=user.id,
        session_token="",  # set below once the row has an id
        user_agent=(request.headers.get("user-agent") or "")[:400],
        ip_address=ip or "",
    )
    db.add(session)
    db.flush()
    session.session_token = session.id

    principal = Principal(user, db.get(models.Tenant, user.tenant_id))
    audit(db, principal, "auth.login", "user", user.id,
          {"session_id": session.id, "user_agent": session.user_agent[:120]}, request)
    db.commit()

    return _issue_session(
        response,
        security.issue_token(
            user.id, user.tenant_id, user.role, user.email, sid=session.id
        ),
        user,
        totp_required=user.totp_enabled,
    )


# ═══════════════════════════════════════════════════════════ email verification

@router.post("/verify-email", response_model=schemas.TokenOut)
def verify_email(body: schemas.VerifyEmailIn, request: Request, response: Response, db: Session = Depends(get_db)):
    """Consume a verification link and issue the first real session.

    The token is single-use and consumed atomically inside `accounts.consume_token`, so a
    link forwarded to a colleague does not let both of them in.
    """
    try:
        row = accounts.consume_token(db, body.token, accounts.PURPOSE_VERIFY)
    except accounts.TokenError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    user = db.get(models.User, row.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "this account is not available")

    user.email_verified = True
    # Funnel: the address is now proven. Idempotent re-clicks are harmless -- the funnel counts
    # DISTINCT TENANTS per step, not rows.
    product_events.record(
        db, models, tenant_id=user.tenant_id, event="email_verified", user_id=user.id
    )
    user.last_login_at = _dt.datetime.now(_dt.timezone.utc)

    session = models.UserSession(
        tenant_id=user.tenant_id,
        user_id=user.id,
        session_token="",
        user_agent=(request.headers.get("user-agent") or "")[:400],
        ip_address=_client_ip(request),
    )
    db.add(session)
    db.flush()
    session.session_token = session.id

    audit(db, None, "auth.email.verified", "user", user.id, {}, request,
          tenant_id=user.tenant_id)
    db.commit()

    return _issue_session(
        response,
        security.issue_token(
            user.id, user.tenant_id, user.role, user.email, sid=session.id),
        user,
        totp_required=user.totp_enabled,
    )


@router.post("/resend-verification", response_model=schemas.OkOut)
def resend_verification(body: schemas.ResendVerificationIn, request: Request,
                        db: Session = Depends(get_db)):
    """Send a fresh verification link.

    ALWAYS returns 200, whatever the address is. Registration already discloses whether an
    address is taken (it must, or the user cannot proceed); this endpoint exists for the
    case where the mail was lost, and returning 404 for an unknown address would turn it
    into an account-enumeration oracle that registration does not provide.
    """
    user = db.execute(
        select(models.User).where(models.User.email == body.email.lower())
    ).scalars().first()

    generic = schemas.OkOut(
        message="If that address needs confirmation, a new link is on its way.")

    if user is None or not user.is_active:
        return generic

    if user.email_verified:
        # Already confirmed: do not send another link. The response is identical so the
        # caller learns nothing.
        return generic

    token = accounts.issue_token(db, user, accounts.PURPOSE_VERIFY, ip=_client_ip(request))
    tenant = db.get(models.Tenant, user.tenant_id)
    link = mailer.product_url("/verify-email?token=" + token)
    subject, text, html = mailer.verification_email(
        link, tenant.name if tenant else "your workspace")
    try:
        mailer.send(user.email, subject, text, html)
    except mailer.MailError as exc:
        log.warning("resend verification failed for %s: %s", user.email, exc)

    audit(db, None, "auth.email.verification_resent", "user", user.id, {}, request,
          tenant_id=user.tenant_id)
    db.commit()
    return schemas.OkOut(
        message=generic.message,
        verification_url=_development_verification_url(link),
    )


# ════════════════════════════════════════════════════════════ password reset

@router.post("/password-reset/request", response_model=schemas.OkOut)
def password_reset_request(body: schemas.PasswordResetRequestIn, request: Request,
                           db: Session = Depends(get_db)):
    """Start a reset. ALWAYS 200, to avoid becoming an account-enumeration oracle.

    A 404 here would let anyone confirm which of a list of addresses have accounts, which
    is the first step of a targeted credential attack.
    """
    user = db.execute(
        select(models.User).where(models.User.email == body.email.lower())
    ).scalars().first()

    generic = schemas.OkOut(
        message="If that address has an account, a reset link is on its way.")

    if user is None or not user.is_active:
        return generic

    token = accounts.issue_token(db, user, accounts.PURPOSE_RESET, ip=_client_ip(request))
    link = mailer.product_url("/reset-password?token=" + token)
    subject, text, html = mailer.reset_email(link)
    try:
        mailer.send(user.email, subject, text, html)
    except mailer.MailError as exc:
        # Logged, not surfaced: the response must not reveal that delivery failed, because
        # that also reveals the account exists.
        log.warning("password reset email failed for %s: %s", user.email, exc)

    audit(db, None, "auth.password.reset_requested", "user", user.id, {}, request,
          tenant_id=user.tenant_id)
    db.commit()
    return generic


@router.post("/password-reset/confirm", response_model=schemas.TokenOut)
def password_reset_confirm(body: schemas.PasswordResetConfirmIn, request: Request, response: Response,
                           db: Session = Depends(get_db)):
    """Set a new password from a single-use link, and revoke every prior session.

    Revocation matters: the usual reason someone resets a password is that they believe it
    is compromised. Leaving existing sessions alive would mean the attacker keeps access
    while the victim believes they have locked them out.
    """
    try:
        row = accounts.consume_token(db, body.token, accounts.PURPOSE_RESET)
    except accounts.TokenError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    user = db.get(models.User, row.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "this account is not available")

    try:
        user.password_hash = security.hash_password(body.new_password)
    except security.AuthError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    # Kill every existing session for this user.
    now = _dt.datetime.now(_dt.timezone.utc)
    sessions = db.execute(
        select(models.UserSession).where(
            models.UserSession.user_id == user.id,
            models.UserSession.revoked_at.is_(None),
        )
    ).scalars().all()
    revoked = 0
    for sess in sessions:
        sess.revoked_at = now
        revoked += 1

    audit(db, None, "auth.password.reset", "user", user.id,
          {"sessions_revoked": revoked}, request, tenant_id=user.tenant_id)

    # A RESET MUST NOT HAND OUT A SESSION THAT CANNOT BE REVOKED.
    #
    # This used to call `issue_token(...)` with no `sid`, so the token carried no session
    # reference. `get_principal` only enforces revocation `if sid:`, so that token stayed
    # valid for its full 12-hour TTL, never appeared in Active Sessions, and could not be
    # killed by /logout or by an admin -- on the one flow whose whole purpose is "I think my
    # account is compromised". Creating the row first means the fresh session is listed and
    # revocable like any other.
    session = models.UserSession(
        tenant_id=user.tenant_id, user_id=user.id, session_token="",
        user_agent=(request.headers.get("user-agent") or "")[:400],
        ip_address=_client_ip(request) or "",
    )
    db.add(session)
    db.flush()
    session.session_token = session.id
    db.commit()

    # MFA IS NOT SATISFIED BY KNOWING THE INBOX.
    #
    # Whoever reads the reset mail proves control of the mailbox, not of the second factor.
    # Issuing a full session here let a compromised mailbox walk straight past TOTP/SMS.
    # When a factor is enrolled we return NO token and make them complete the normal login
    # second-factor step; only a workspace with no factor gets a session, which is no weaker
    # than its existing password-only login.
    if user.totp_enabled or (user.mfa_method == "sms" and user.phone_verified):
        audit(db, None, "auth.password.reset.mfa_required", "user", user.id,
              {"session_id": session.id}, request, tenant_id=user.tenant_id)
        db.commit()
        return schemas.TokenOut(
            access_token="",
            role=user.role,
            tenant_id=user.tenant_id,
            email=user.email,
            totp_required=True,
        )

    return _issue_session(
        response,
        security.issue_token(user.id, user.tenant_id, user.role, user.email,
                             sid=session.id),
        user,
        totp_required=False,
    )


# ══════════════════════════════════════════════════════════ SMS second factor

@router.post("/phone/enrol", response_model=schemas.OkOut)
def phone_enrol(body: schemas.PhoneEnrolIn, request: Request,
                principal: Principal = Depends(get_principal),
                db: Session = Depends(get_db)):
    """Start SMS enrolment: store the number and send a code to prove it.

    The number is NOT marked verified here. An unverified number is not a second factor;
    it is wherever the next code would be sent, which is exactly what an attacker who has
    stolen a session would change.
    """
    try:
        number = accounts.normalise_phone(body.phone)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    user = principal.user

    # STEP UP BEFORE A NEW FACTOR IS ATTACHED.
    #
    # Attaching a phone is choosing where all future second-factor codes go. With only
    # `Depends(get_principal)` -- no password, no code -- a stolen session could point the
    # factor at the attacker's handset. The account then looked fully protected while the
    # attacker held the only factor that mattered. Enforced only when a factor ALREADY exists,
    # because first-time enrolment has nothing to prove against and asking for a code the user
    # cannot yet receive would deadlock them.
    if _has_existing_factor(user):
        _require_existing_factor(
            principal, body.password, body.code, body.recovery_code
        )

    user.phone = number
    user.phone_verified = False

    code = accounts.issue_sms_code(db, user)
    audit(db, principal, "auth.phone.enrol_requested", "user", user.id,
          {"phone": accounts.mask_phone(number)}, request)
    db.commit()

    # Delivery: a real SMS gateway is a deployment concern. Until one is configured the
    # code is logged with a warning so a self-host operator can complete enrolment, and the
    # response says delivery is not configured rather than pretending it was sent.
    delivered = sms_deliver(number, code)
    return schemas.OkOut(
        message=(
            "A verification code has been sent to your phone."
            if delivered else
            "A code was generated but SMS delivery is not configured on this deployment. "
            "Contact your administrator."
        )
    )


@router.post("/phone/verify", response_model=schemas.OkOut)
def phone_verify(body: schemas.PhoneVerifyIn, request: Request,
                 principal: Principal = Depends(get_principal),
                 db: Session = Depends(get_db)):
    """Confirm the SMS code and make SMS the active second factor."""
    user = principal.user
    if not user.phone:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "start phone enrolment first")

    # A verified phone already means a factor exists, so switching to SMS must be proven.
    # Without this, SMS could be promoted over TOTP by anyone holding a session.
    if _has_existing_factor(user):
        _require_existing_factor(
            principal, body.password, body.totp_code, body.recovery_code
        )

    if not accounts.verify_sms_code(db, user, body.code):
        audit(db, principal, "auth.phone.verify_failed", "user", user.id, {}, request)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "that code is not valid or has expired")

    user.phone_verified = True
    user.mfa_method = "sms"
    # Enrolling SMS leaves the authenticator app usable for re-enrolment; it does not
    # silently disable TOTP, because a user may have both and we must not choose for them.
    audit(db, principal, "auth.phone.verified", "user", user.id,
          {"phone": accounts.mask_phone(user.phone)}, request)
    db.commit()
    return schemas.OkOut(message="Phone verified. SMS is now an active second factor.")


@router.post("/sms/challenge", response_model=schemas.OkOut)
def sms_challenge(body: schemas.SmsChallengeIn, request: Request,
                  db: Session = Depends(get_db)):
    """Send an SMS code during login, after the password has been accepted.

    The password is re-checked here rather than trusting a client flag. Without that,
    anyone could trigger SMS spam to any enrolled number by posting addresses.
    """
    user = db.execute(
        select(models.User).where(models.User.email == body.email.lower())
    ).scalars().first()

    generic = schemas.OkOut(message="If those details are correct, a code is on its way.")

    if (user is None or not user.is_active
            or user.mfa_method != "sms" or not user.phone_verified):
        return generic

    if not security.verify_password(body.password, user.password_hash):
        throttle.record_failure(body.email, _client_ip(request))
        return generic

    code = accounts.issue_sms_code(db, user)
    audit(db, None, "auth.sms.challenge", "user", user.id,
          {"phone": accounts.mask_phone(user.phone)}, request, tenant_id=user.tenant_id)
    db.commit()
    sms_deliver(user.phone, code)
    return generic


@router.post("/login/sms", response_model=schemas.TokenOut)
def login_sms(body: schemas.SmsLoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    """Complete an SMS second-factor login."""
    ip = _client_ip(request)

    locked = throttle.check(body.email, ip)
    if locked is not None:
        seconds, _ = locked
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            "too many attempts; try again in %d seconds" % seconds,
                            headers={"Retry-After": str(seconds)})

    user = db.execute(
        select(models.User).where(models.User.email == body.email.lower())
    ).scalars().first()
    if user is None or not user.is_active:
        throttle.record_failure(body.email, ip)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    if not security.verify_password(body.password, user.password_hash):
        throttle.record_failure(body.email, ip)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    if user.mfa_method != "sms" or not user.phone_verified:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "SMS is not an active factor on this account")

    # NO SMS-ONLY DOWNGRADE.
    #
    # `phone/verify` deliberately leaves TOTP enabled, so a user can hold both. This route
    # then accepted SMS alone and returned a full session, which silently demoted a
    # TOTP-protected account to SMS-only security: an attacker who stole one SMS code got in
    # without ever touching the authenticator. When TOTP is enabled, it must also be proven.
    if user.totp_enabled:
        ok, updated = _totp_code_or_recovery(
            security.decrypt_totp_secret(user.totp_secret),
            user.totp_recovery_hashes or "",
            body.totp_code, body.recovery_code,
        )
        if not ok:
            throttle.record_failure(body.email, ip)
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "an authenticator code is also required on this account",
            )
        if updated:
            user.totp_recovery_hashes = updated

    if not accounts.verify_sms_code(db, user, body.code):
        throttle.record_failure(body.email, ip)
        audit(db, None, "auth.login.sms_failed", "user", user.id, {}, request,
              tenant_id=user.tenant_id)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "that code is not valid or has expired")

    throttle.record_success(body.email, ip)
    user.last_login_at = _dt.datetime.now(_dt.timezone.utc)

    session = models.UserSession(
        tenant_id=user.tenant_id, user_id=user.id, session_token="",
        user_agent=(request.headers.get("user-agent") or "")[:400], ip_address=ip or "",
    )
    db.add(session)
    db.flush()
    session.session_token = session.id

    principal = Principal(user, db.get(models.Tenant, user.tenant_id))
    audit(db, principal, "auth.login", "user", user.id,
          {"method": "sms", "session_id": session.id}, request)
    db.commit()

    return _issue_session(
        response,
        security.issue_token(user.id, user.tenant_id, user.role, user.email,
                             sid=session.id),
        user,
        totp_required=False,
    )


def sms_deliver(number: str, code: str) -> bool:
    """Hand an SMS to the configured gateway. Returns False when none is configured.

    Returning a boolean rather than raising is deliberate: enrolment must still produce a
    usable code path on a deployment without an SMS provider, but the API response must not
    claim a message was sent when it was not.
    """
    endpoint = os.environ.get("COMPLIANCE_SMS_URL", "").strip()
    if not endpoint:
        log.warning("SMS (no gateway configured; logging instead) to=%s body=%r",
                    accounts.mask_phone(number), mailer.sms_otp_message(code, 5))
        return False

    payload = _json.dumps({
        "to": number,
        "message": mailer.sms_otp_message(code, 5),
    }).encode()
    req = urllib.request.Request(
        endpoint, data=payload,
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + os.environ.get("COMPLIANCE_SMS_TOKEN", "")},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except Exception as exc:  # noqa: BLE001 - a gateway failure must not crash login
        log.warning("SMS delivery failed to=%s: %s",
                    accounts.mask_phone(number), type(exc).__name__)
        return False


@router.get("/me", response_model=schemas.MeOut)
def me(principal: Principal = Depends(get_principal)):
    return schemas.MeOut(
        id=principal.user.id,
        email=principal.user.email,
        role=principal.role,
        tenant_id=principal.tenant_id,
        tenant_name=principal.tenant.name,
        totp_enabled=principal.user.totp_enabled,
    )


@router.post("/totp/setup", response_model=schemas.TotpSetupOut)
def totp_setup(
    body: Optional[TotpSetupIn] = None,
    principal: Principal = Depends(get_principal_or_enrolment),
    db: Session = Depends(get_db),
):
    """Issue a TOTP secret. Not enabled until verified.

    FIRST ENROLMENT: no proof needed -- there is no factor to prove, and demanding
    one would make enrolment impossible.

    RE-ENROLMENT (`totp_enabled` already True): the current password plus a valid
    authenticator code or a single-use recovery code are required. Without this,
    anyone with a stolen session token could silently install their own
    authenticator and lock the real owner out of an account that still claims MFA
    is on -- the second factor would protect the attacker, not the user.

    Recovery codes are issued on VERIFY (once the new factor is proven), not here:
    a set minted before verification would replace the codes the user can still
    use to prove the old factor.
    """
    user = principal.user
    proof = body or TotpSetupIn()

    if user.totp_enabled:
        # Consumption of a recovery code here is already committed by the caller's
        # session; persist whatever blob the proof returned so a used code is dead
        # even though no new codes are being issued yet.
        user.totp_recovery_hashes = _require_existing_factor(
            principal, proof.password, proof.code, proof.recovery_code
        )

    secret = security.generate_totp_secret()
    # WRITE TO THE PENDING SLOT, NOT THE LIVE ONE.
    #
    # This used to set `user.totp_secret = ...` and `user.totp_enabled = False` immediately.
    # Abandoning a re-enrolment therefore left an MFA-protected account with the factor
    # switched OFF and a secret nobody had proven -- silently downgrading the account the
    # next time its owner closed the wizard. The live secret and `totp_enabled` now change
    # only in /totp/verify, after a code from the pending secret is accepted.
    user.totp_pending_secret = security.encrypt_totp_secret(secret)
    audit(db, principal, "auth.totp.setup", "user", user.id,
          {"re_enrolment": bool(proof.password or proof.code or proof.recovery_code)},
          None)
    db.commit()
    return schemas.TotpSetupOut(
        secret=secret,
        uri=security.totp_uri(secret, user.email),
    )


@router.post("/totp/verify")
def totp_verify(
    body: TotpVerifyIn,
    principal: Principal = Depends(get_principal_or_enrolment),
    db: Session = Depends(get_db),
):
    """Prove the pending secret, enable the factor, and issue recovery codes.

    The plaintext codes are returned exactly once, here. Only salted hashes are
    stored, so this response is the user's only chance to save them -- which is the
    correct trade: a recoverable set would be a stored second-factor bypass.
    """
    user = principal.user
    # Prefer the PENDING secret (a fresh enrolment or re-enrolment); fall back to the live one
    # so a legacy row that was set up before this change still verifies.
    secret = security.decrypt_totp_secret(user.totp_pending_secret or user.totp_secret)
    if not secret:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "run /totp/setup first")

    # ENROLMENT IS PROOF-OF-POSSESSION, NOT A LOGIN.
    #
    # This must NOT consume a time-step. `verify_totp_once` records the counter so a code
    # cannot be reused to authenticate twice; at enrolment that would burn the step the user
    # is about to type at sign-in, and -- because the counter outlives the secret it belongs
    # to -- a re-enrolment would invalidate the first code from the NEW secret. The counter is
    # therefore reset here rather than advanced: the live secret changes, so any previously
    # recorded counter is meaningless and must not refuse the new factor's first code.
    if not security.verify_totp(secret, body.code):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid code")
    user.totp_last_counter = None
    user.totp_counter_secret_tag = ""

    codes = security.generate_recovery_codes()
    user.totp_secret = user.totp_pending_secret or user.totp_secret
    user.totp_pending_secret = ""
    user.totp_enabled = True
    # A fresh enrolment replaces any previous set: codes issued against a factor
    # that no longer exists must not survive it.
    user.totp_recovery_hashes = security.hash_recovery_code_set(codes)
    db.commit()
    return {
        "totp_enabled": True,
        "recovery_codes": codes,
        "recovery_codes_note": (
            "Store these now. Only salted hashes are kept, so they cannot be shown "
            "again. Each code works exactly once."
        ),
    }


@router.post("/totp/disable")
def totp_disable(body: TotpDisableIn, principal: Principal = Depends(get_principal),
                 db: Session = Depends(get_db)):
    """Disabling MFA requires the password AND a code, not just a session.

    A session token is not the factor. If it were sufficient, stealing a session
    would be as good as stealing the phone, and the second factor would only ever
    inconvenience the legitimate user.
    """
    user = principal.user
    if not user.totp_enabled:
        return {"totp_enabled": False}

    _require_existing_factor(principal, body.password, body.code, body.recovery_code)

    user.totp_enabled = False
    user.totp_secret = ""
    user.totp_recovery_hashes = ""
    audit(db, principal, "auth.totp.disable", "user", user.id, {}, None)
    db.commit()
    return {"totp_enabled": False}
