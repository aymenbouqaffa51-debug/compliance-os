"""Enterprise SSO: configuration management, OIDC code+PKCE flow, SAML 2.0 ACS.

ARCHITECTURE: THIS ROUTER ORCHESTRATES, `app.sso` DECIDES
---------------------------------------------------------
Every security primitive -- signature verification, claim validation, PKCE, replay
protection -- lives in `app.sso` as a pure function with its own attack tests. This
module only does the parts that need HTTP or a database: load the tenant's
configuration, call the verifier, and record the outcome. That separation is what makes
the security properties testable without a browser.

THE TENANCY RULE, STATED ONCE AND OBEYED EVERYWHERE
--------------------------------------------------
A login attempt resolves to exactly ONE tenant, and that tenant is the one that
INITIATED the flow:

  * OIDC: the `state` row records `tenant_id` at /start. The callback looks the state up
    and uses ITS tenant -- never a tenant taken from the request body, a query
    parameter, or the token's `iss`.
  * SAML: the assertion's Audience must equal the configured audience of the
    configuration we selected. A response is only ever evaluated against one config.

`issuer` and `saml_entity_id` are globally unique in the schema, so two tenants cannot
register the same IdP. Without that, an assertion could validate against whichever row
was read first -- cross-tenant authentication.

WHY THE CALLBACK ISSUES A NORMAL SESSION
----------------------------------------
SSO does not get a parallel auth path. It mints the same `UserSession` row and the same
HS256 bearer token as password login (`security.issue_token(..., sid=...)`), so every
existing authorisation check, session-revocation check and audit path applies unchanged.
A second, weaker path is how SSO becomes the way in.
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
import secrets
import urllib.parse
import urllib.request

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, models_identity, schemas, security, sso
from ..db import get_db
from ..deps import Principal, audit, require_admin

logger = logging.getLogger("kratossec.sso")

router = APIRouter(prefix="/api/sso", tags=["sso"])

# A login attempt must complete quickly; the state row expires because an abandoned
# authorization request is a dangling CSRF token.
STATE_TTL_SECONDS = 600

# The public origin this deployment is reachable at. Derived from configuration rather
# than the Host header: a redirect_uri built from an attacker-supplied Host is the
# classic SSO open-redirect, and it also breaks the IdP's registered URI match.

def public_origin() -> str:
    import os

    explicit = (os.environ.get("COMPLIANCE_PUBLIC_ORIGIN") or "").strip().rstrip("/")
    if explicit:
        return explicit
    return "http://localhost:3000"


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _as_utc(value):
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=_dt.timezone.utc)


# ------------------------------------------------------------------ serialisation

def _config_payload(row: models_identity.SsoConfiguration, *, include_secret: bool = False) -> dict:
    """Serialise a configuration, NEVER including the client secret.

    `has_client_secret` exists so the UI can show "configured" without the value"; a
    secret that can be read back is a secret that leaks through a support screenshot.
    """
    return {
        "id": row.id,
        "protocol": row.protocol,
        "preset": row.preset,
        "display_name": row.display_name,
        "is_enabled": bool(row.is_enabled),
        "issuer": row.issuer or "",
        "discovery_url": row.discovery_url or "",
        "authorization_endpoint": row.authorization_endpoint or "",
        "token_endpoint": row.token_endpoint or "",
        "jwks_uri": row.jwks_uri or "",
        "userinfo_endpoint": row.userinfo_endpoint or "",
        "client_id": row.client_id or "",
        "has_client_secret": bool(row.oidc_client_secret),
        "scopes": row.scopes or "",
        "email_claim": row.email_claim or "email",
        "name_claim": row.name_claim or "name",
        "saml_entity_id": row.saml_entity_id or "",
        "saml_sso_url": row.saml_sso_url or "",
        "saml_slo_url": row.saml_slo_url or "",
        "saml_audience": row.saml_audience or "",
        "has_saml_certificate": bool(row.saml_idp_certificate),
        "auto_provision": bool(row.auto_provision),
        "default_role": row.default_role or "employee",
        "allowed_email_domains": row.allowed_email_domains or "",
        "default_client_id": row.default_client_id or "",
        "cert_rotated_at": row.cert_rotated_at.isoformat() if row.cert_rotated_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        "callback_url": _callback_url(row),
        # The XML metadata a SAML IdP needs. Served as data so an admin can copy it
        # rather than hand-assemble a URL.
        "sp_entity_id": _sp_entity_id(),
    }


def _callback_url(row: models_identity.SsoConfiguration) -> str:
    origin = public_origin()
    if row.protocol == sso.PROTOCOL_SAML:
        return origin + "/api/sso/saml/acs"
    return origin + "/api/sso/oidc/callback"


def _sp_entity_id() -> str:
    return public_origin() + "/api/sso/saml/metadata"


# ------------------------------------------------------------------- presets
#
# A preset prefills ENDPOINTS; it never restricts which providers are allowed, and it is
# never trusted for security decisions (issuer and audience always come from the stored
# configuration, which an administrator supplied).
PRESETS = {
    "entra": {
        "protocol": "oidc",
        "display_name": "Microsoft Entra ID",
        "discovery_url": "https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration",
        "scopes": "openid email profile",
        "email_claim": "preferred_username",
        "name_claim": "name",
        "help": "Create an App registration, add a Web redirect URI equal to the callback "
                "URL below, and copy the Application (client) ID and a client secret.",
    },
    "okta": {
        "protocol": "oidc",
        "display_name": "Okta",
        "discovery_url": "https://{domain}/.well-known/openid-configuration",
        "scopes": "openid email profile",
        "email_claim": "email",
        "name_claim": "name",
        "help": "Create an OIDC Web Application, set the Sign-in redirect URI to the "
                "callback URL below, and copy the Client ID and Client secret.",
    },
    "google_workspace": {
        "protocol": "oidc",
        "display_name": "Google Workspace",
        "discovery_url": "https://accounts.google.com/.well-known/openid-configuration",
        "scopes": "openid email profile",
        "email_claim": "email",
        "name_claim": "name",
        "help": "Create an OAuth client of type Web application and add the callback URL "
                "below as an authorised redirect URI.",
    },
    "generic_oidc": {
        "protocol": "oidc",
        "display_name": "OIDC provider",
        "discovery_url": "",
        "scopes": "openid email profile",
        "email_claim": "email",
        "name_claim": "name",
        "help": "Supply the issuer and either a discovery URL or the individual endpoints.",
    },
    "generic_saml": {
        "protocol": "saml",
        "display_name": "SAML 2.0 provider",
        "help": "Paste the IdP's signing certificate (PEM), SSO URL and Entity ID. Set "
                "the Assertion Consumer Service URL to the callback URL below.",
    },
}


@router.get("/presets")
def list_presets(principal: Principal = Depends(require_admin)):
    """Guided-setup copy for every supported provider."""
    origin = public_origin()
    return {
        "presets": [
            {
                "id": key,
                "protocol": value["protocol"],
                "display_name": value["display_name"],
                "discovery_url": value.get("discovery_url", ""),
                "scopes": value.get("scopes", ""),
                "email_claim": value.get("email_claim", "email"),
                "name_claim": value.get("name_claim", "name"),
                "help": value.get("help", ""),
            }
            for key, value in PRESETS.items()
        ],
        "oidc_callback_url": origin + "/api/sso/oidc/callback",
        "saml_acs_url": origin + "/api/sso/saml/acs",
        "sp_entity_id": _sp_entity_id(),
    }


# ----------------------------------------------------------------- config CRUD

@router.get("/configuration")
def get_configuration(
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Every SSO configuration in this tenant, plus which protocols are unconfigured."""
    rows = db.execute(
        select(models_identity.SsoConfiguration)
        .where(models_identity.SsoConfiguration.tenant_id == principal.tenant_id)
        .order_by(models_identity.SsoConfiguration.protocol)
    ).scalars().all()
    configured = {row.protocol for row in rows}
    return {
        "configurations": [_config_payload(row) for row in rows],
        "unconfigured_protocols": [p for p in (sso.PROTOCOL_OIDC, sso.PROTOCOL_SAML)
                                   if p not in configured],
        "presets": list(PRESETS),
    }


@router.put("/configuration/{protocol}")
def upsert_configuration(
    protocol: str,
    body: schemas.SsoConfigIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Create or update this tenant's configuration for one protocol.

    VALIDATION IS SERVER-SIDE AND FAILS CLOSED. A configuration that would accept any
    assertion -- no issuer, an http JWKS, a SAML config with no certificate -- is refused
    at save time rather than producing a silently unsafe login months later.
    """
    if protocol not in (sso.PROTOCOL_OIDC, sso.PROTOCOL_SAML):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown protocol")

    row = db.execute(
        select(models_identity.SsoConfiguration).where(
            models_identity.SsoConfiguration.tenant_id == principal.tenant_id,
            models_identity.SsoConfiguration.protocol == protocol,
        )
    ).scalars().first()
    created = row is None
    if row is None:
        row = models_identity.SsoConfiguration(tenant_id=principal.tenant_id, protocol=protocol)
        db.add(row)

    data = body.model_dump(exclude_unset=True)

    # ---- shared fields ----
    if "preset" in data:
        if data["preset"] not in sso.PROVIDER_PRESETS:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "unknown preset")
        row.preset = data["preset"]
    if "display_name" in data:
        row.display_name = (data["display_name"] or "")[:120]
    if "allowed_email_domains" in data:
        row.allowed_email_domains = (data["allowed_email_domains"] or "")[:1000]
    if "default_client_id" in data:
        row.default_client_id = (data["default_client_id"] or "")[:32]
    if "auto_provision" in data:
        row.auto_provision = bool(data["auto_provision"])
    if "default_role" in data:
        role = (data["default_role"] or "employee").strip()
        if role not in ("admin", "compliance_manager", "auditor", "employee"):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "unknown default_role")
        row.default_role = role

    if protocol == sso.PROTOCOL_OIDC:
        for field in ("authorization_endpoint", "token_endpoint", "jwks_uri",
                      "userinfo_endpoint", "discovery_url"):
            if field in data:
                value = (data[field] or "").strip()
                if value:
                    try:
                        sso.validate_https_url(value)
                    except sso.SsoError as exc:
                        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                            "%s: %s" % (field, exc.reason))
                setattr(row, field, value[:500])

        if "issuer" in data:
            value = (data["issuer"] or "").strip()
            if value:
                try:
                    sso.validate_https_url(value)
                except sso.SsoError as exc:
                    raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                        "issuer: %s" % exc.reason)
                # Check BEFORE writing, so the refusal is a specific 409 rather than an
                # IntegrityError surfacing as a 500. The unique constraint remains the
                # authoritative guard (it also covers concurrent writes); this check
                # exists so the common case is diagnosable.
                clash = db.execute(
                    select(models_identity.SsoConfiguration).where(
                        models_identity.SsoConfiguration.issuer == value,
                        models_identity.SsoConfiguration.id != (row.id or ""),
                    )
                ).scalars().first()
                if clash is not None:
                    raise HTTPException(
                        status.HTTP_409_CONFLICT,
                        "this issuer is already registered by another single sign-on "
                        "configuration; one provider issuer cannot serve two workspaces",
                    )
            row.issuer = value[:400] or None

        if "client_id" in data:
            row.client_id = (data["client_id"] or "").strip()[:300]
        if "scopes" in data:
            row.scopes = (data["scopes"] or "openid email profile").strip()[:300]
        if "email_claim" in data:
            row.email_claim = (data["email_claim"] or "email").strip()[:60]
        if "name_claim" in data:
            row.name_claim = (data["name_claim"] or "name").strip()[:60]

        # The secret is write-only: a PUT that omits it leaves the stored one intact, so
        # editing an endpoint does not force re-entering the secret.
        if data.get("oidc_client_secret"):
            row.oidc_client_secret = security.encrypt_secret(data["oidc_client_secret"])

        # Enabling requires a complete, verifiable configuration.
        if data.get("is_enabled"):
            missing = [name for name, value in (
                ("issuer", row.issuer),
                ("client_id", row.client_id),
                ("client_secret", row.oidc_client_secret),
                ("authorization_endpoint", row.authorization_endpoint),
                ("token_endpoint", row.token_endpoint),
                ("jwks_uri", row.jwks_uri),
            ) if not value]
            if missing:
                raise HTTPException(
                    status.HTTP_400_BAD_REQUEST,
                    "cannot enable OIDC until these are configured: %s" % ", ".join(missing),
                )

        # A discovery URL can fill the endpoints from the provider's own document.
        if row.discovery_url and not row.authorization_endpoint:
            _apply_discovery(row)

    else:
        if "saml_sso_url" in data:
            value = (data["saml_sso_url"] or "").strip()
            if value:
                try:
                    sso.validate_https_url(value)
                except sso.SsoError as exc:
                    raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                        "saml_sso_url: %s" % exc.reason)
            row.saml_sso_url = value[:500]
        if "saml_slo_url" in data:
            row.saml_slo_url = (data["saml_slo_url"] or "").strip()[:500]
        if "saml_entity_id" in data:
            value = (data["saml_entity_id"] or "").strip()
            if value:
                clash = db.execute(
                    select(models_identity.SsoConfiguration).where(
                        models_identity.SsoConfiguration.saml_entity_id == value,
                        models_identity.SsoConfiguration.id != (row.id or ""),
                    )
                ).scalars().first()
                if clash is not None:
                    raise HTTPException(
                        status.HTTP_409_CONFLICT,
                        "this SAML entity id is already registered by another single "
                        "sign-on configuration",
                    )
            row.saml_entity_id = value[:400] or None
        if "saml_audience" in data:
            row.saml_audience = (data["saml_audience"] or "").strip()[:400]
        if "saml_name_id_format" in data:
            row.saml_name_id_format = (data["saml_name_id_format"] or "").strip()[:200]
        if data.get("saml_idp_certificate"):
            pem = data["saml_idp_certificate"].strip()
            try:
                sso._load_x509(pem)
            except sso.SsoError as exc:
                raise HTTPException(
                    status.HTTP_400_BAD_REQUEST,
                    "saml_idp_certificate is not a valid PEM certificate (%s)" % exc.reason,
                )
            was_rotated = bool(row.saml_idp_certificate) and row.saml_idp_certificate != pem
            row.saml_idp_certificate = pem
            if was_rotated:
                row.cert_rotated_at = _now()

        # Default the audience to our SP entity id, which is what an IdP is told to send.
        if not row.saml_audience:
            row.saml_audience = _sp_entity_id()

        if data.get("is_enabled"):
            missing = [name for name, value in (
                ("saml_entity_id", row.saml_entity_id),
                ("saml_sso_url", row.saml_sso_url),
                ("saml_idp_certificate", row.saml_idp_certificate),
                ("saml_audience", row.saml_audience),
            ) if not value]
            if missing:
                raise HTTPException(
                    status.HTTP_400_BAD_REQUEST,
                    "cannot enable SAML until these are configured: %s" % ", ".join(missing),
                )

    if "is_enabled" in data:
        row.is_enabled = bool(data["is_enabled"])

    db.flush()
    audit(db, principal, "sso.configuration.%s" % ("create" if created else "update"),
          "sso_configuration", row.id,
          {"protocol": protocol, "preset": row.preset, "enabled": bool(row.is_enabled),
           "secret_rotated": bool(data.get("oidc_client_secret")),
           "certificate_rotated": bool(data.get("saml_idp_certificate"))},
          request)
    db.commit()
    db.refresh(row)
    return _config_payload(row)


def _apply_discovery(row: models_identity.SsoConfiguration) -> None:
    """Populate endpoints from the provider's OpenID discovery document.

    Network failures are a 400 with a clear message rather than a 500: the operator typed
    a URL and it did not resolve, which is a configuration error they can fix.
    """
    url = row.discovery_url.strip()
    if not url:
        return
    try:
        # Validated AND pinned (no second DNS lookup): see sso.fetch_json.
        document = sso.fetch_json(url)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "could not load the discovery document (%s)" % type(exc).__name__,
        )
    if not isinstance(document, dict):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "discovery document is not an object")

    issuer = document.get("issuer")
    if not isinstance(issuer, str) or not issuer:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "discovery document has no issuer")
    row.issuer = issuer[:400]
    row.authorization_endpoint = str(document.get("authorization_endpoint") or "")[:500]
    row.token_endpoint = str(document.get("token_endpoint") or "")[:500]
    row.jwks_uri = str(document.get("jwks_uri") or "")[:500]
    row.userinfo_endpoint = str(document.get("userinfo_endpoint") or "")[:500]


@router.delete("/configuration/{protocol}", status_code=204)
def delete_configuration(
    protocol: str,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    row = db.execute(
        select(models_identity.SsoConfiguration).where(
            models_identity.SsoConfiguration.tenant_id == principal.tenant_id,
            models_identity.SsoConfiguration.protocol == protocol,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "configuration not found")
    audit(db, principal, "sso.configuration.delete", "sso_configuration", row.id,
          {"protocol": protocol}, request)
    db.delete(row)
    db.commit()
    return None


@router.post("/configuration/{protocol}/validate")
def validate_configuration(
    protocol: str,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Prove the configuration is usable BEFORE enabling it.

    For OIDC this fetches the JWKS and confirms a usable RSA signing key exists -- the
    single most common setup failure is a JWKS URL that returns HTML or an empty key set.
    For SAML it confirms the certificate parses. It never authenticates a user.
    """
    row = db.execute(
        select(models_identity.SsoConfiguration).where(
            models_identity.SsoConfiguration.tenant_id == principal.tenant_id,
            models_identity.SsoConfiguration.protocol == protocol,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "configuration not found")

    result = {"ok": False, "checks": []}

    if protocol == sso.PROTOCOL_OIDC:
        if not row.jwks_uri:
            result["checks"].append({"name": "jwks_uri", "ok": False,
                                     "detail": "not configured"})
        else:
            try:
                document = sso.fetch_json(row.jwks_uri)
                keys = sso.parse_jwks(document)
                result["checks"].append({"name": "jwks", "ok": True,
                                         "detail": "%d usable signing key(s)" % len(keys)})
            except sso.SsoError as exc:
                result["checks"].append({"name": "jwks", "ok": False, "detail": exc.reason})
            except Exception as exc:  # noqa: BLE001
                result["checks"].append({"name": "jwks", "ok": False,
                                         "detail": type(exc).__name__})
        result["checks"].append({"name": "client_secret", "ok": bool(row.oidc_client_secret),
                                 "detail": "stored encrypted" if row.oidc_client_secret
                                 else "not set"})
    else:
        try:
            sso._load_x509(row.saml_idp_certificate or "")
            result["checks"].append({"name": "idp_certificate", "ok": True,
                                     "detail": "certificate parses"})
        except sso.SsoError as exc:
            result["checks"].append({"name": "idp_certificate", "ok": False,
                                     "detail": exc.reason})
        result["checks"].append({"name": "audience", "ok": bool(row.saml_audience),
                                 "detail": row.saml_audience or "not set"})

    result["ok"] = all(check["ok"] for check in result["checks"])
    audit(db, principal, "sso.configuration.validate", "sso_configuration", row.id,
          {"protocol": protocol, "ok": result["ok"]}, request)
    db.commit()
    return result


# ---------------------------------------------------------------- OIDC: start

@router.get("/oidc/start")
def oidc_start(
    request: Request,
    tenant: str = "",
    return_to: str = "/dashboard",
    db: Session = Depends(get_db),
):
    """Begin an OIDC authorization-code flow with PKCE.

    UNauthenticated by necessity -- this is the entry point for a user who has no session
    yet. It is therefore deliberately narrow: it resolves ONE enabled configuration for
    ONE tenant and redirects. `tenant` may be a tenant slug or id; when empty and exactly
    one tenant has OIDC enabled, that one is used.
    """
    configuration = _resolve_enabled_configuration(db, sso.PROTOCOL_OIDC, tenant)

    state = sso.new_state()
    nonce = sso.new_nonce()
    verifier = sso.new_pkce_verifier()
    redirect_uri = _callback_url(configuration)

    row = models_identity.SsoLoginState(
        tenant_id=configuration.tenant_id,
        sso_configuration_id=configuration.id,
        state=state,
        nonce=nonce,
        code_verifier=verifier,
        redirect_uri=redirect_uri,
        return_to=sso.safe_return_to(return_to),
        expires_at=_now() + _dt.timedelta(seconds=STATE_TTL_SECONDS),
    )
    db.add(row)
    db.commit()

    params = {
        "response_type": "code",
        "client_id": configuration.client_id,
        "redirect_uri": redirect_uri,
        "scope": configuration.scopes or "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": sso.pkce_challenge(verifier),
        "code_challenge_method": "S256",
    }
    separator = "&" if "?" in configuration.authorization_endpoint else "?"
    target = configuration.authorization_endpoint + separator + urllib.parse.urlencode(params)
    return RedirectResponse(target, status_code=status.HTTP_302_FOUND)


def _resolve_enabled_configuration(db: Session, protocol: str, tenant_hint: str):
    """Find the one enabled configuration this login attempt belongs to.

    Ambiguity is an ERROR, not a coin flip: if two tenants have SSO enabled and the
    caller did not name one, we cannot know which IdP to send them to, and guessing would
    be a cross-tenant login.
    """
    query = select(models_identity.SsoConfiguration).where(
        models_identity.SsoConfiguration.protocol == protocol,
        models_identity.SsoConfiguration.is_enabled.is_(True),
    )
    hint = (tenant_hint or "").strip()
    if hint:
        tenant = db.execute(
            select(models.Tenant).where(
                (models.Tenant.slug == hint) | (models.Tenant.id == hint)
            )
        ).scalars().first()
        if tenant is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "workspace not found")
        query = query.where(models_identity.SsoConfiguration.tenant_id == tenant.id)

    rows = db.execute(query).scalars().all()
    if not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND,
                            "single sign-on is not enabled for this workspace")
    if len(rows) > 1:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "more than one workspace has single sign-on enabled; specify ?tenant=<slug>",
        )
    return rows[0]


# ------------------------------------------------------------- OIDC: callback

@router.get("/oidc/callback")
def oidc_callback(
    request: Request,
    code: str = "",
    state: str = "",
    error: str = "",
    error_description: str = "",
    db: Session = Depends(get_db),
):
    """Complete the OIDC flow.

    ORDER OF OPERATIONS IS THE SECURITY DESIGN:
      1. `state` is looked up and CONSUMED first. An unknown, expired or already-used
         state ends the attempt before anything else is read -- so a replayed callback
         cannot even reach the code exchange.
      2. The code is exchanged with the stored PKCE verifier, server-side.
      3. The ID token is verified by `app.sso` (signature, iss, aud, nonce, exp).
      4. Only then is a user resolved, and only within the state's tenant.
    """
    if error:
        return _login_failure("idp_error", "%s: %s" % (error, error_description or error))

    if not state:
        return _login_failure("missing_state")

    row = db.execute(
        select(models_identity.SsoLoginState).where(models_identity.SsoLoginState.state == state)
    ).scalars().first()
    if row is None:
        return _login_failure("unknown_state")

    now = _now()
    if row.consumed_at is not None:
        # A second use of one state is an attack signal worth recording.
        logger.warning("SSO state replay rejected")
        return _login_failure("state_already_used")
    if _as_utc(row.expires_at) < now:
        return _login_failure("state_expired")

    # CONSUME IMMEDIATELY. Committing before the exchange means a failure downstream
    # cannot leave a reusable state behind.
    row.consumed_at = now
    db.commit()

    configuration = db.get(models_identity.SsoConfiguration, row.sso_configuration_id)
    if configuration is None or configuration.tenant_id != row.tenant_id:
        return _login_failure("configuration_missing")
    if not configuration.is_enabled:
        return _login_failure("sso_disabled")

    try:
        tokens = _exchange_code(configuration, code, row)
        jwks_document = _fetch_json(configuration.jwks_uri)
        jwks = sso.parse_jwks(jwks_document)
        claims = sso.validate_id_token(
            tokens.get("id_token", ""),
            jwks=jwks,
            expected_issuer=configuration.issuer or "",
            expected_audience=configuration.client_id or "",
            expected_nonce=row.nonce,
            email_claim=configuration.email_claim or "email",
            name_claim=configuration.name_claim or "name",
        )
    except sso.SsoError as exc:
        return _login_failure(exc.reason, exc.detail)
    except Exception as exc:  # noqa: BLE001
        logger.exception("OIDC callback failed")
        return _login_failure("exchange_failed", type(exc).__name__)

    return _complete_login(db, request, configuration, claims.email, claims.name,
                           subject=claims.subject, protocol=sso.PROTOCOL_OIDC,
                           return_to=row.return_to)


def _exchange_code(configuration: models_identity.SsoConfiguration, code: str,
                   state_row: models_identity.SsoLoginState) -> dict:
    """POST the authorization code to the token endpoint with the PKCE verifier."""
    if not code:
        raise sso.SsoError("missing_code")
    secret = security.decrypt_secret(configuration.oidc_client_secret)
    body = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": state_row.redirect_uri,
        "client_id": configuration.client_id,
        "client_secret": secret,
        "code_verifier": state_row.code_verifier,
    }).encode("ascii")

    payload = sso.fetch_json_form(configuration.token_endpoint, body, timeout=15.0)
    if not isinstance(payload, dict):
        raise sso.SsoError("token_response_invalid")
    if payload.get("error"):
        raise sso.SsoError("token_error", str(payload.get("error"))[:120])
    return payload


# Cache-free JWKS fetch. Caching a key set is an optimisation; correctness comes from
# always verifying against the provider's CURRENT keys, and a stale cache is how a
# rolled key causes a login outage.
def _fetch_json(url: str) -> dict:
    """Pinned JSON GET. Kept as a name because callers and tests reference it."""
    return sso.fetch_json(url)


# --------------------------------------------------------------- SAML: start & ACS

@router.get("/saml/start")
def saml_start(
    request: Request,
    tenant: str = "",
    return_to: str = "/dashboard",
    db: Session = Depends(get_db),
):
    """Begin a SAML flow by redirecting to the IdP with a correlation id.

    The `InResponseTo` value we send is recorded, so the ACS can REFUSE a response that
    does not answer a request this deployment actually issued.
    """
    configuration = _resolve_enabled_configuration(db, sso.PROTOCOL_SAML, tenant)

    request_id = "_" + secrets.token_urlsafe(24)
    state = sso.new_state()
    row = models_identity.SsoLoginState(
        tenant_id=configuration.tenant_id,
        sso_configuration_id=configuration.id,
        state=state,
        nonce=request_id,  # reused as the InResponseTo correlation value
        redirect_uri=_callback_url(configuration),
        return_to=sso.safe_return_to(return_to),
        expires_at=_now() + _dt.timedelta(seconds=STATE_TTL_SECONDS),
    )
    db.add(row)
    db.commit()

    params = {
        "SAMLRequest": _deflate_authn_request(configuration, request_id),
        "RelayState": state,
    }
    separator = "&" if "?" in configuration.saml_sso_url else "?"
    return RedirectResponse(
        configuration.saml_sso_url + separator + urllib.parse.urlencode(params),
        status_code=status.HTTP_302_FOUND,
    )


def _deflate_authn_request(configuration: models_identity.SsoConfiguration, request_id: str) -> str:
    """A minimal, unsigned AuthnRequest, DEFLATE+base64 per the SAML HTTP-Redirect binding.

    Unsigned on purpose: signing an AuthnRequest requires an SP private key, and requiring
    one would make setup harder than the security benefit justifies. The protection that
    matters -- refusing a response we did not ask for -- is enforced by InResponseTo
    correlation on the ACS, which works with an unsigned request.
    """
    import zlib

    issue_instant = _now().strftime("%Y-%m-%dT%H:%M:%SZ")
    xml = (
        '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
        ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
        ' ID="%s" Version="2.0" IssueInstant="%s"'
        ' Destination="%s" AssertionConsumerServiceURL="%s"'
        ' ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
        '<saml:Issuer>%s</saml:Issuer>'
        '</samlp:AuthnRequest>'
    ) % (
        request_id,
        issue_instant,
        _xml_escape(configuration.saml_sso_url),
        _xml_escape(_callback_url(configuration)),
        _xml_escape(configuration.saml_audience or _sp_entity_id()),
    )
    deflated = zlib.compress(xml.encode("utf-8"))[2:-4]  # raw DEFLATE, no zlib header
    import base64

    return base64.b64encode(deflated).decode("ascii")


def _xml_escape(value: str) -> str:
    return (str(value or "")
            .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&apos;"))


@router.post("/saml/acs")
async def saml_acs(request: Request, db: Session = Depends(get_db)):
    """SAML Assertion Consumer Service.

    Accepts the HTTP-POST binding only. The assertion is verified by `app.sso` against
    the ONE configuration identified by RelayState, so a response cannot be evaluated
    against a different tenant's certificate.
    """
    form = await request.form()
    raw = form.get("SAMLResponse")
    relay_state = form.get("RelayState")

    if not isinstance(raw, str) or not raw:
        return _login_failure("missing_saml_response")
    import base64

    try:
        xml_bytes = base64.b64decode(raw, validate=False)
    except Exception:  # noqa: BLE001
        return _login_failure("saml_response_not_base64")

    state_row = None
    if isinstance(relay_state, str) and relay_state:
        state_row = db.execute(
            select(models_identity.SsoLoginState).where(models_identity.SsoLoginState.state == relay_state)
        ).scalars().first()

    if state_row is None:
        # IdP-initiated flows carry no RelayState. Without it we cannot identify the
        # tenant, and guessing is cross-tenant authentication -- so it is refused.
        return _login_failure("unknown_relay_state",
                              "IdP-initiated SAML is not enabled; start from the workspace")

    now = _now()
    if state_row.consumed_at is not None:
        return _login_failure("state_already_used")
    if _as_utc(state_row.expires_at) < now:
        return _login_failure("state_expired")
    state_row.consumed_at = now
    db.commit()

    configuration = db.get(models_identity.SsoConfiguration, state_row.sso_configuration_id)
    if configuration is None or configuration.tenant_id != state_row.tenant_id:
        return _login_failure("configuration_missing")
    if not configuration.is_enabled:
        return _login_failure("sso_disabled")

    try:
        assertion = sso.validate_saml_response(
            xml_bytes,
            idp_certificate_pem=configuration.saml_idp_certificate or "",
            expected_audience=configuration.saml_audience or _sp_entity_id(),
            expected_recipient=_callback_url(configuration),
            expected_in_response_to=state_row.nonce,
        )
    except sso.SsoError as exc:
        return _login_failure(exc.reason, exc.detail)
    except Exception as exc:  # noqa: BLE001
        logger.exception("SAML ACS failed")
        return _login_failure("assertion_failed", type(exc).__name__)

    if not assertion.email:
        return _login_failure("assertion_without_email",
                              "the assertion carried no email address")

    # ASSERTION-ID REPLAY IS REFUSED, NOT MERELY LOGGED.
    #
    # Consuming RelayState only stops a replayed *form*; the assertion itself is signed and
    # stays valid until NotOnOrAfter, so a captured SAMLResponse could be posted again with a
    # fresh RelayState otherwise. The unique constraint on (tenant_id, assertion_id) is the
    # actual defence -- the insert either wins or raises, atomically.
    from sqlalchemy.exc import IntegrityError

    db.add(models_identity.SamlAssertionReplay(
        tenant_id=configuration.tenant_id,
        assertion_id=assertion.assertion_id,
        configuration_id=configuration.id,
    ))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        logger.warning("SAML assertion replay rejected: %s", assertion.assertion_id[:80])
        return _login_failure("assertion_already_used",
                              "this assertion has already authenticated a session")

    return _complete_login(db, request, configuration, assertion.email,
                           assertion.display_name,
                           subject=assertion.subject_name_id,
                           protocol=sso.PROTOCOL_SAML,
                           return_to=state_row.return_to,
                           assertion_id=assertion.assertion_id)


# ------------------------------------------------------------ shared completion

def _complete_login(db: Session, request: Request, configuration: models_identity.SsoConfiguration,
                    email: str, display_name: str, *, subject: str, protocol: str,
                    return_to: str, assertion_id: str = "") -> RedirectResponse:
    """Resolve the user in the configuration's tenant and mint a normal session.

    IDENTITY IS RESOLVED BY EMAIL WITHIN THE TENANT, and the tenant comes from the
    configuration -- never from the browser. Every refusal below is recorded in the audit
    chain, because "why could this person not sign in" is a question a customer will ask.
    """
    email = (email or "").strip().lower()
    if not email:
        return _login_failure("identity_without_email")

    if not sso.email_domain_allowed(email, configuration.allowed_email_domains or ""):
        audit(db, None, "sso.login.rejected", "sso_configuration", configuration.id,
              {"reason": "email_domain_not_allowed", "protocol": protocol}, request,
              tenant_id=configuration.tenant_id)
        db.commit()
        return _login_failure("email_domain_not_allowed",
                              "this address is outside the workspace's allowed domains")

    user = db.execute(
        select(models.User).where(
            models.User.email == email,
            models.User.tenant_id == configuration.tenant_id,
        )
    ).scalars().first()

    if user is None:
        if not configuration.auto_provision:
            audit(db, None, "sso.login.rejected", "sso_configuration", configuration.id,
                  {"reason": "no_matching_user", "protocol": protocol}, request,
                  tenant_id=configuration.tenant_id)
            db.commit()
            return _login_failure("no_matching_account",
                                  "no account with this address exists in this workspace")

        # Auto-provisioning is OPT-IN and NEVER grants admin implicitly.
        role_map = {
            "admin": models.ROLE_CLIENT_ADMIN,
            "compliance_manager": models.ROLE_CONSULTANT,
            "auditor": models.ROLE_EXTERNAL_AUDITOR,
            "employee": models.ROLE_CLIENT_MEMBER,
        }
        tenant_role = role_map.get(configuration.default_role, models.ROLE_CLIENT_MEMBER)
        user = models.User(
            tenant_id=configuration.tenant_id,
            email=email,
            # A random secret nobody holds: the account exists but has no usable password
            # until an administrator sets one. It is not a passwordless account.
            password_hash=security.hash_password(secrets.token_urlsafe(24)),
            role=tenant_role,
            is_active=True,
        )
        db.add(user)
        db.flush()
        audit(db, None, "sso.user.provisioned", "user", user.id,
              {"email": email, "role": configuration.default_role, "protocol": protocol,
               "subject": subject[:200]}, request, tenant_id=configuration.tenant_id)

        if configuration.default_client_id:
            _ensure_membership(db, configuration, user, configuration.default_role)

    if not user.is_active:
        audit(db, None, "sso.login.rejected", "user", user.id,
              {"reason": "inactive", "protocol": protocol}, request,
              tenant_id=configuration.tenant_id)
        db.commit()
        return _login_failure("account_inactive",
                              "this account is suspended; contact your administrator")

    tenant = db.get(models.Tenant, configuration.tenant_id)
    if tenant is None or not tenant.is_active:
        return _login_failure("tenant_inactive")

    # Workspace membership for the configured default client, if any.
    if configuration.default_client_id:
        _ensure_membership(db, configuration, user, None)

    user.last_login_at = _now()
    session = models.UserSession(
        tenant_id=user.tenant_id,
        user_id=user.id,
        session_token="",
        user_agent=(request.headers.get("user-agent") or "")[:400],
        ip_address=(request.client.host if request.client else "")[:64],
    )
    db.add(session)
    db.flush()
    session.session_token = session.id

    principal = Principal(user, tenant)
    audit(db, principal, "auth.login.sso", "user", user.id,
          {"protocol": protocol, "session_id": session.id,
           "assertion_id": assertion_id[:120] if assertion_id else "",
           "subject": subject[:200]}, request)
    db.commit()

    token = security.issue_token(user.id, user.tenant_id, user.role, user.email,
                                 sid=session.id)
    # The token is delivered in the FRAGMENT, which is never sent to a server, never in a
    # Referer, and never in an access log. A query parameter would land in all three.
    target = "%s/login#sso_token=%s&return_to=%s" % (
        public_origin(),
        urllib.parse.quote(token, safe=""),
        urllib.parse.quote(sso.safe_return_to(return_to), safe=""),
    )
    return RedirectResponse(target, status_code=status.HTTP_302_FOUND)


def _ensure_membership(db: Session, configuration: models_identity.SsoConfiguration,
                       user: models.User, role: str | None) -> None:
    """Bind the user to the configured workspace, honouring explicit group mappings.

    A group mapping grants a role ONLY because an administrator created that row. With no
    mapping, the configured default_role applies -- which is never admin by default.
    """
    client = db.get(models.ClientRecord, configuration.default_client_id)
    if client is None or client.tenant_id != configuration.tenant_id:
        return

    membership = db.execute(
        select(models.WorkspaceMembership).where(
            models.WorkspaceMembership.client_id == client.id,
            models.WorkspaceMembership.user_id == user.id,
        )
    ).scalars().first()

    if membership is None:
        membership = models.WorkspaceMembership(
            tenant_id=configuration.tenant_id,
            client_id=client.id,
            user_id=user.id,
            role=role or configuration.default_role or "employee",
            is_active=True,
        )
        db.add(membership)
        db.flush()
    elif role and membership.role != role:
        membership.role = role


def _login_failure(reason: str, detail: str = "") -> RedirectResponse:
    """Send the browser back to the login page with a reason CODE, never a token.

    The reason is a stable code (`nonce_mismatch`, `state_expired`) so the UI can render a
    translated message and support can search logs. It deliberately carries no internal
    detail that would help an attacker distinguish a bad signature from a bad audience.
    """
    params = {"sso_error": reason}
    target = "%s/login?%s" % (public_origin(), urllib.parse.urlencode(params))
    logger.info("SSO login failure: %s %s", reason, (detail or "")[:200])
    return RedirectResponse(target, status_code=status.HTTP_302_FOUND)


@router.get("/saml/metadata")
def saml_metadata(db: Session = Depends(get_db)):
    """Service-provider metadata for an IdP administrator.

    Unauthenticated: an IdP administrator configuring SAML needs this before any account
    exists. It exposes only public URLs and the SP entity id -- no tenant data.
    """
    entity_id = _sp_entity_id()
    acs = public_origin() + "/api/sso/saml/acs"
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">'
        '<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true"'
        ' protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'
        '</md:NameIDFormat>'
        '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"'
        ' Location="%s" index="0"/>'
        '</md:SPSSODescriptor></md:EntityDescriptor>'
    ) % (_xml_escape(entity_id), _xml_escape(acs))
    return HTMLResponse(content=xml, media_type="application/samlmetadata+xml")


# ---------------------------------------------------------------- discovery

@router.get("/discover")
def discover(tenant: str = "", db: Session = Depends(get_db)):
    """Which SSO options to offer on the login page for a workspace.

    Unauthenticated and intentionally MINIMAL: a protocol name and a display label. It
    reveals nothing about the configuration beyond "this workspace has SSO".
    """
    hint = (tenant or "").strip()
    if not hint:
        return {"providers": []}
    record = db.execute(
        select(models.Tenant).where(
            (models.Tenant.slug == hint) | (models.Tenant.id == hint)
        )
    ).scalars().first()
    if record is None:
        return {"providers": []}

    rows = db.execute(
        select(models_identity.SsoConfiguration).where(
            models_identity.SsoConfiguration.tenant_id == record.id,
            models_identity.SsoConfiguration.is_enabled.is_(True),
        )
    ).scalars().all()
    return {
        "providers": [
            {
                "protocol": row.protocol,
                "display_name": row.display_name or row.preset,
                "start_url": "/api/sso/%s/start?tenant=%s" % (
                    "saml" if row.protocol == sso.PROTOCOL_SAML else "oidc",
                    urllib.parse.quote(record.slug, safe=""),
                ),
            }
            for row in rows
        ]
    }
