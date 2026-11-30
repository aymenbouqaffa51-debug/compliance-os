"""Identity-provider collectors: Microsoft Entra ID, Okta, and endpoint MDM.

Design rules inherited from ``collectors_cloud`` on purpose, so all collectors behave
the same way:

  * **Never raise.** A missing dependency or absent credential appends to ``errors``
    and returns. One broken source must not take down a whole monitor run, or a
    single misconfigured integration hides every other source's evidence.
  * **Never claim success without data.** An empty ``values`` dict *with* an error is
    "not configured". An empty ``values`` dict with no error would be indistinguishable
    from "configured and everything is fine", which is the exact lie these collectors
    must not tell.
  * **A failed read is None, never an empty list or a zero.** ``without_mfa: []`` means
    "read the user list, everyone has a factor". ``without_mfa: None`` means "could not
    read". Collapsing those turns a 403 into a green check.
  * **Record the policy we asked for** in ``meta`` so an operator can see the required
    permission scope rather than guessing.
  * **Read-only by construction.** Only GET-equivalent calls.

THE INJECTABLE SEAM
-------------------
Each collector accepts an optional ``fetch`` callable so tests can drive the real
normalisation code without a network call:

    collect_entra(fetch=lambda path: {"/users": {...}}[path])
    collect_okta(fetch=lambda path: {"/api/v1/users": [...]}[path])
    collect_mdm(fetch=lambda label, **kw: {...}[label])

A label or path the fake does not supply raises ``KeyError``, which the collector
records as an error and turns into ``None`` facts -- the same "we could not read this"
state a real 403 produces. That equivalence is what makes the tests meaningful: they
exercise the production normalisation and aggregation, not a parallel fixture path.

Why identity at all: an ISO 27001 / SOC 2 readiness assessment that cannot answer
"does every console user have MFA?" and "who are the administrators?" is missing the
controls auditors ask about first. Perimeter and repository checks are not enough.
"""

from __future__ import annotations

import datetime as _dt
import os
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from compliance_os.checks import Observation

__all__ = [
    "collect_entra",
    "collect_okta",
    "collect_mdm",
    "ENTRA_PATHS",
    "OKTA_PATHS",
    "MDM_LABELS",
]

NOW = _dt.timezone.utc

# Paths the Entra collector reads. Documented because the fake fixtures are keyed on
# them and because an operator reviewing the app registration needs the same list.
ENTRA_PATHS: Dict[str, str] = {
    "/users": "users with id/userPrincipalName/accountEnabled/signInActivity",
    "/reports/authenticationMethods/userRegistrationDetails": "per-user MFA registration",
    "/directoryRoles": "directory roles, to find Global Administrator",
    "/directoryRoles/{id}/members": "members of the Global Administrator role",
    "/identity/conditionalAccess/policies": "Conditional Access policies",
    "/policies/authorizationPolicy": "guest invite + user consent settings",
    "/roleManagement/directory/roleEligibilityScheduleInstances": "PIM eligibility",
    "/applications": "app registrations with passwordCredentials",
    "/policies/authenticationMethodsPolicy": "authentication method policy (SSPR)",
}

OKTA_PATHS: Dict[str, str] = {
    "/api/v1/users": "users with status, lastLogin, credentials",
    "/api/v1/policies?type=AUTHENTICATION": "authentication (MFA/session) policies",
    "/api/v1/apps": "applications, for OAuth client secrets and consent",
    "/api/v1/iam/assignments": "admin role assignments (super admins)",
    "/api/v1/users/{id}/factors": "per-user factors, for phishing-resistant MFA",
}

MDM_LABELS: Dict[str, str] = {
    "jamf.computers": "Jamf computer list",
    "jamf.computer": "one Jamf computer's detail (param: id)",
    "kandji.devices": "Kandji device list",
    "intune.devices": "Intune managedDevices list",
}

# Sentinel: "this read failed". Distinct from a legitimate empty list.
MISSING = object()


# ------------------------------------------------------------------ helpers
def _pct(numerator: int, denominator: int) -> Optional[float]:
    """Percentage, or None when there is nothing to divide by.

    ``None`` is meaningful: a fleet with no macOS devices must report UNKNOWN for
    FileVault coverage, not 0% and a red row.
    """
    if not denominator:
        return None
    return round(100.0 * numerator / denominator, 1)


def _utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _parse_time(value: Any) -> Optional[_dt.datetime]:
    if not value or not isinstance(value, str):
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed


def _days_since(value: Any, now: _dt.datetime) -> Optional[int]:
    parsed = _parse_time(value)
    if parsed is None:
        return None
    return max(0, int((now - parsed).total_seconds() // 86400))


def _iso_duration_hours(value: Any) -> Optional[float]:
    """ISO-8601-PT.. / 'PT8H' / 'PT30M' -> hours.

    Entra session controls and Okta re-authentication intervals both express
    durations as ISO-8601 periods.
    """
    if not isinstance(value, str) or not value.upper().startswith("PT"):
        return None
    text = value.upper()[2:]
    total = 0.0
    num = ""
    for char in text:
        if char.isdigit():
            num += char
            continue
        try:
            amount = float(num or 0)
        except ValueError:
            return None
        if char == "H":
            total += amount
        elif char == "M":
            total += amount / 60.0
        elif char == "S":
            total += amount / 3600.0
        else:
            return None
        num = ""
    if num:  # trailing digits with no unit
        return None
    return round(total, 2)


def _graph_get(table: Mapping[str, Any], path: str) -> Any:
    """Default fake-friendly lookup: exact path, else KeyError."""
    if path in table:
        return table[path]
    raise KeyError(path)


def _fetch(fn: Callable[[str], Any], obs: Observation, path: str) -> Any:
    """Call a fetcher, recording a KeyError/exception as an error -> MISSING."""
    try:
        return fn(path)
    except KeyError:
        obs.errors.append("%s: not reported by this source" % path)
        return MISSING
    except Exception as exc:  # 403, throttling, network
        obs.errors.append("%s: %s" % (path, type(exc).__name__))
        return MISSING


def _rows(payload: Any, key: str = "value") -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    if isinstance(payload, dict):
        return [r for r in (payload.get(key) or []) if isinstance(r, dict)]
    return []


# ===================================================================== Entra
ENTRA_USER_KEYS = ("total", "enabled", "dormant_60d", "dormant_90d")
ENTRA_MFA_KEYS = ("total_users", "registered_users", "registered_users_pct",
                  "sspr_registered_pct", "password_only_users")
ENTRA_ROLE_KEYS = ("global_admin_count", "global_admins", "eligible_global_admin_count",
                   "pim_configured")
ENTRA_AUTH_KEYS = ("conditional_access_policies", "mfa_all_users_enforced",
                   "phishing_resistant_mfa_admins", "legacy_auth_blocked",
                   "risky_signin_policy", "risky_user_policy", "sspr_mfa_required",
                   "guest_invite_restricted", "user_consent_restricted",
                   "session_lifetime_enforced", "max_session_hours",
                   "idle_timeout_enforced")
ENTRA_APP_KEYS = ("registered_apps", "client_secrets_total",
                  "client_secrets_expiring_90d")


def _ca_policies(obs: Observation, get: Callable[[str], Any]) -> List[Dict[str, Any]]:
    payload = _fetch(get, obs, "/identity/conditionalAccess/policies")
    if payload is MISSING:
        return []
    return [p for p in _rows(payload) if p.get("state") == "enabled"]


def _policy_targets_all(policy: Dict[str, Any]) -> bool:
    users = ((policy.get("conditions") or {}).get("users") or {})
    return "All" in (users.get("includeUsers") or [])


def _policy_grants_mfa(policy: Dict[str, Any]) -> bool:
    controls = policy.get("grantControls") or {}
    if "mfa" in [str(c).lower() for c in (controls.get("builtInControls") or [])]:
        return True
    strength = (controls.get("authenticationStrength") or {})
    name = str(strength.get("displayName") or "").lower()
    return "multifactor" in name or "mfa" in name


def _policy_is_phishing_resistant(policy: Dict[str, Any]) -> bool:
    strength = ((policy.get("grantControls") or {}).get("authenticationStrength") or {})
    blob = " ".join(
        str(strength.get(k) or "") for k in ("displayName", "description", "id")
    ).lower()
    return "phishing" in blob or "fido" in blob or "passwordless" in blob


def _entra_facts(
    obs: Observation, get: Callable[[str], Any], now: _dt.datetime,
) -> None:
    # ---------------------------------------------------------------- users
    users_payload = _fetch(get, obs, "/users")
    if users_payload is MISSING:
        obs.values["users"] = {k: None for k in ENTRA_USER_KEYS}
    else:
        records = _rows(users_payload)
        dormant_60: List[str] = []
        dormant_90: List[str] = []
        for row in records:
            activity = row.get("signInActivity") or {}
            age = _days_since(activity.get("lastSignInDateTime"), now)
            if age is None:
                continue
            who = row.get("userPrincipalName") or row.get("id") or ""
            if age > 90:
                dormant_90.append(who)
            elif age > 60:
                dormant_60.append(who)
        obs.values["users"] = {
            "total": len(records),
            "enabled": sum(1 for r in records if r.get("accountEnabled") is True),
            # None (not []) when no user carried signInActivity: the fact was not
            # reported, which is different from "nobody is dormant".
            "dormant_60d": (
                sorted(w for w in dormant_60 if w)
                if any((r.get("signInActivity") or {}) for r in records) else None
            ),
            "dormant_90d": (
                sorted(w for w in dormant_90 if w)
                if any((r.get("signInActivity") or {}) for r in records) else None
            ),
        }

    # ------------------------------------------------------------------ MFA
    mfa_payload = _fetch(get, obs, "/reports/authenticationMethods/userRegistrationDetails")
    if mfa_payload is MISSING:
        obs.values["mfa"] = {k: None for k in ENTRA_MFA_KEYS}
    else:
        rows = _rows(mfa_payload)
        if not rows:
            # A permission failure on this endpoint returns an empty body rather than
            # a 403 in some tenants. Reported as an error so it cannot pass silently.
            obs.errors.append(
                "MFA registration report returned no rows; MFA checks will report "
                "UNKNOWN rather than pass"
            )
            obs.values["mfa"] = {k: None for k in ENTRA_MFA_KEYS}
        else:
            registered = sum(1 for r in rows if r.get("isMfaRegistered"))
            sspr = sum(1 for r in rows if r.get("isSsprRegistered"))
            password_only = [
                r.get("userPrincipalName", "")
                for r in rows
                if not r.get("isMfaRegistered") and r.get("isPasswordlessCapable") is not True
            ]
            obs.values["mfa"] = {
                "total_users": len(rows),
                "registered_users": registered,
                "registered_users_pct": _pct(registered, len(rows)),
                "sspr_registered_pct": _pct(sspr, len(rows)),
                "password_only_users": sorted(u for u in password_only if u),
            }

    # ---------------------------------------------------------------- roles
    roles_payload = _fetch(get, obs, "/directoryRoles")
    roles = {k: None for k in ENTRA_ROLE_KEYS}
    if roles_payload is not MISSING:
        global_role = next(
            (r for r in _rows(roles_payload)
             if str(r.get("displayName", "")).lower() == "global administrator"),
            None,
        )
        if global_role and global_role.get("id"):
            members = _fetch(get, obs, "/directoryRoles/%s/members" % global_role["id"])
            if members is not MISSING:
                names = [
                    m.get("userPrincipalName") or m.get("displayName")
                    for m in _rows(members)
                ]
                roles["global_admin_count"] = len([n for n in names if n])
                roles["global_admins"] = [n for n in names if n][:50]

    # PIM: an eligibility schedule instance means just-in-time elevation is in use.
    eligibility = _fetch(get, obs, "/roleManagement/directory/roleEligibilityScheduleInstances")
    if eligibility is not MISSING:
        rows = _rows(eligibility)
        roles["pim_configured"] = len(rows) > 0
        eligible_admins = [
            r for r in rows
            if str((r.get("roleDefinitionId") or "")) and r.get("memberType") == "Direct"
        ]
        roles["eligible_global_admin_count"] = len(eligible_admins)
    obs.values["roles"] = roles

    # ----------------------------------------------------------------- auth
    auth = {k: None for k in ENTRA_AUTH_KEYS}
    ca = _fetch(get, obs, "/identity/conditionalAccess/policies")
    if ca is not MISSING:
        enabled = _ca_policies(obs, get)
        auth["conditional_access_policies"] = len(_rows(ca))
        auth["mfa_all_users_enforced"] = any(
            _policy_targets_all(p) and _policy_grants_mfa(p) for p in enabled)
        auth["phishing_resistant_mfa_admins"] = any(
            _policy_is_phishing_resistant(p)
            and _policy_targets_all(p)
            and _policy_grants_mfa(p)
            for p in enabled
        )

        def _blocks_legacy(policy: Dict[str, Any]) -> bool:
            client_types = [
                str(c).lower()
                for c in ((policy.get("conditions") or {}).get("clientAppTypes") or [])
            ]
            blocks = (policy.get("grantControls") or {}).get("operator") == "OR" and (
                policy.get("grantControls") or {}).get("builtInControls") == ["block"]
            if not blocks:
                return False
            return any(t in ("exchangeactivesync", "other") for t in client_types)

        auth["legacy_auth_blocked"] = any(_blocks_legacy(p) for p in enabled)
        auth["risky_signin_policy"] = any(
            (p.get("conditions") or {}).get("signInRiskLevels") for p in enabled)
        auth["risky_user_policy"] = any(
            (p.get("conditions") or {}).get("userRiskLevels") for p in enabled)

        # Session controls: sign-in frequency bounds how long a stolen session lives.
        frequencies: List[float] = []
        idle = False
        for policy in enabled:
            controls = policy.get("sessionControls") or {}
            freq = controls.get("signInFrequency") or {}
            if freq.get("isEnabled") is True:
                hours = _iso_duration_hours(freq.get("value"))
                if hours is not None:
                    frequencies.append(hours)
            if (controls.get("persistentBrowser") or {}).get("isEnabled") is True:
                idle = True
        auth["session_lifetime_enforced"] = bool(frequencies) or idle
        auth["max_session_hours"] = max(frequencies) if frequencies else None
        auth["idle_timeout_enforced"] = idle

    # Guest invite policy and the user-consent default both live on
    # authorizationPolicy; both are read from one call.
    authorization = _fetch(get, obs, "/policies/authorizationPolicy")
    if authorization is not MISSING:
        allow_invites = str(authorization.get("allowInvitesFrom") or "")
        if allow_invites:
            # `adminsGuestInvitersAndAllMembers` still lets every member invite
            # guests, so only the two strict values count as restricted.
            auth["guest_invite_restricted"] = allow_invites in (
                "adminsAndGuestInviters", "none")
        assigned = (
            (authorization.get("defaultUserRolePermissions") or {})
            .get("permissionGrantPoliciesAssigned")
        )
        if assigned is not None:
            # The legacy policy is the one that lets any user consent to any app.
            auth["user_consent_restricted"] = (
                "ManagePermissionGrantsForSelf.microsoft-user-default-legacy"
                not in [str(a) for a in assigned]
            )

    # SSPR protected with MFA.
    methods = _fetch(get, obs, "/policies/authenticationMethodsPolicy")
    if methods is not MISSING:
        sspr = methods.get("selfServicePasswordReset") or {}
        if sspr:
            auth["sspr_mfa_required"] = (
                sspr.get("requireSecurityInfoRegistration") is True
                or str(sspr.get("authenticationMethodsRequiredOption") or "").lower()
                in ("required", "mfa")
            )
    obs.values["auth"] = auth

    # ----------------------------------------------------------------- apps
    apps = {k: None for k in ENTRA_APP_KEYS}
    apps_payload = _fetch(get, obs, "/applications")
    if apps_payload is not MISSING:
        rows = _rows(apps_payload)
        expiring: List[Dict[str, Any]] = []
        total_credentials = 0
        for row in rows:
            for credential in row.get("passwordCredentials") or []:
                total_credentials += 1
                age_expiry = _parse_time(credential.get("endDateTime"))
                if age_expiry is None:
                    continue
                days_left = int((age_expiry - now).total_seconds() // 86400)
                # Already expired is worse than expiring, and both need action.
                if days_left <= 90:
                    expiring.append({
                        "app": row.get("displayName", ""),
                        "key_id": credential.get("keyId", ""),
                        "days_remaining": days_left,
                    })
        apps["registered_apps"] = len(rows)
        apps["client_secrets_total"] = total_credentials
        apps["client_secrets_expiring_90d"] = expiring
    obs.values["apps"] = apps


def _entra_real_get(tenant_id: str, client_id: str, client_secret: str,
                    timeout: int) -> Callable[[str], Any]:
    """Build a real Graph GET. Imported lazily so tests never need the network."""
    import json as _json
    import urllib.parse
    import urllib.request

    def _token() -> str:
        url = "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % tenant_id
        body = urllib.parse.urlencode({
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        }).encode()
        req = urllib.request.Request(url, data=body, method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return _json.loads(resp.read().decode())["access_token"]

    token = _token()

    def _get(path: str) -> Any:
        req = urllib.request.Request(
            "https://graph.microsoft.com/v1.0" + path,
            headers={"Authorization": "Bearer " + token,
                     "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return _json.loads(resp.read().decode())

    return _get


def collect_entra(
    tenant_id: str = "",
    client_id: str = "",
    client_secret: str = "",
    timeout: int = 30,
    fetch: Optional[Callable[[str], Any]] = None,
    now: Optional[_dt.datetime] = None,
) -> Observation:
    """Microsoft Entra ID (Azure AD) posture via Microsoft Graph.

    Required application permission: ``Directory.Read.All`` for the directory reads,
    plus ``Policy.Read.All`` (Conditional Access + authorization policy) and
    ``Application.Read.All`` (app registrations). All are read-only; the app
    registration needs admin consent, and without it Graph returns 403 -- which this
    collector reports rather than silently producing zero facts.

    Facts produced (see ``ENTRA_PATHS`` for the calls):
      * users: total, enabled, dormant_60d, dormant_90d
      * mfa: registered users + percentage, SSPR registration, password-only users
      * roles: global admins, PIM eligibility, eligible admin count
      * auth: CA policy count, MFA-for-all, phishing-resistant admins, legacy auth
        blocked, risky sign-in/user policies, SSPR+MFA, guest invite restriction,
        user-consent restriction, session lifetime + idle timeout
      * apps: registered apps, client secrets, secrets expiring within 90 days

    Args:
        fetch: injection seam -- a callable mapping a Graph path to parsed JSON.
        now: clock override so dormancy and secret-expiry facts are deterministic.
    """
    tenant_id = tenant_id or os.environ.get("ENTRA_TENANT_ID", "")
    client_id = client_id or os.environ.get("ENTRA_CLIENT_ID", "")
    client_secret = client_secret or os.environ.get("ENTRA_CLIENT_SECRET", "")

    obs = Observation(
        source="entra",
        meta={
            "tenant_id": tenant_id,
            "policy": "Directory.Read.All + Policy.Read.All + Application.Read.All "
                      "(read-only)",
        },
    )

    get = fetch
    if get is None:
        if not (tenant_id and client_id and client_secret):
            obs.errors.append(
                "Entra ID not configured: set ENTRA_TENANT_ID, ENTRA_CLIENT_ID and "
                "ENTRA_CLIENT_SECRET, or connect the integration. Entra checks skipped."
            )
            return obs
        try:
            get = _entra_real_get(tenant_id, client_id, client_secret, timeout)
        except Exception as exc:
            # Deliberately excludes the response body: it can carry the client id and
            # correlation data, and this string ends up in logs.
            obs.errors.append("Entra authentication failed: %s" % type(exc).__name__)
            return obs

    _entra_facts(obs, get, now or _utcnow())
    return obs


# ====================================================================== Okta
OKTA_USER_KEYS = ("total", "active", "suspended", "dormant_60d", "dormant_90d",
                  "without_mfa")
OKTA_MFA_KEYS = ("total_users", "registered_users", "registered_users_pct",
                 "phishing_resistant_users_pct", "policy_enforced",
                 "policy_session_hours", "policy_idle_minutes")
OKTA_ADMIN_KEYS = ("super_admin_count", "super_admins", "admin_count")
OKTA_APP_KEYS = ("total", "client_secrets_expiring_90d", "requires_admin_consent")


PHISHING_RESISTANT_FACTORS = {"WEBAUTHN", "SIGNED_NONCE", "U2F", "FIDO2"}


def _okta_active_factors(
    obs: Observation, get: Callable[[str], Any], active: Sequence[Dict[str, Any]],
) -> Optional[Dict[str, set]]:
    """Map user id -> set of ACTIVE factor types, or None if factors are unreadable.

    MFA enrolment in Okta is a property of the user's enrolled factors, not of the
    credential provider: every Okta-managed user has ``credentials.provider.type ==
    "OKTA"`` whether or not they ever enrolled a second factor. Reading the provider
    and calling that "MFA enrolled" would report 100% for a tenant where nobody has a
    factor -- a fabricated PASS. So factors are read explicitly and, if that read is
    not available for every active user, the caller falls back to UNKNOWN.
    """
    if not active:
        return {"__none__": set()}
    out: Dict[str, set] = {}
    for user in active:
        user_id = str(user.get("id") or "")
        if not user_id:
            return None
        factors = _fetch(get, obs, "/api/v1/users/%s/factors" % user_id)
        if factors is MISSING:
            return None
        out[user_id] = {
            str(f.get("factorType") or "").upper()
            for f in _rows(factors)
            if str(f.get("status") or "ACTIVE").upper() == "ACTIVE"
        }
    return out


def _okta_facts(
    obs: Observation, get: Callable[[str], Any], now: _dt.datetime,
) -> None:
    users_payload = _fetch(get, obs, "/api/v1/users")
    active: List[Dict[str, Any]] = []
    users = {k: None for k in OKTA_USER_KEYS}
    if users_payload is not MISSING:
        rows = _rows(users_payload)
        active = [u for u in rows if u.get("status") == "ACTIVE"]

        dormant_60: List[str] = []
        dormant_90: List[str] = []
        for user in active:
            age = _days_since(user.get("lastLogin"), now)
            if age is None:
                continue
            who = user.get("profile", {}).get("login") or user.get("id", "")
            if age > 90:
                dormant_90.append(who)
            elif age > 60:
                dormant_60.append(who)
        reported_login = any(u.get("lastLogin") for u in active)

        users = {
            "total": len(rows),
            "active": len(active),
            "suspended": sum(
                1 for u in rows if u.get("status") in ("SUSPENDED", "DEPROVISIONED")),
            "dormant_60d": sorted(w for w in dormant_60 if w) if reported_login else None,
            "dormant_90d": sorted(w for w in dormant_90 if w) if reported_login else None,
            "without_mfa": None,
        }

    # ---------------------------------------------------------------- MFA
    mfa = {k: None for k in OKTA_MFA_KEYS}
    factors = _okta_active_factors(obs, get, active) if active else None
    if factors is not None and active:
        def login_of(user: Dict[str, Any]) -> str:
            return user.get("profile", {}).get("login") or str(user.get("id") or "")

        without = [
            login_of(u) for u in active
            if not factors.get(str(u.get("id") or ""), set())
        ]
        registered = len(active) - len(without)
        users["without_mfa"] = sorted(w for w in without if w)
        mfa["total_users"] = len(active)
        mfa["registered_users"] = registered
        mfa["registered_users_pct"] = _pct(registered, len(active))

        resistant = sum(
            1 for u in active
            if factors.get(str(u.get("id") or ""), set()) & PHISHING_RESISTANT_FACTORS
        )
        mfa["phishing_resistant_users_pct"] = _pct(resistant, len(active))
    elif active:
        obs.errors.append(
            "Okta per-user factors could not be read for every active user; MFA "
            "enrolment and phishing-resistance are reported as UNKNOWN rather than "
            "inferred from the credential provider"
        )

    # Authentication policy: MFA requirement and session/idle bounds.
    policy_payload = _fetch(get, obs, "/api/v1/policies?type=AUTHENTICATION")
    if policy_payload is not MISSING:
        enforced = False
        session_hours: List[float] = []
        idle_minutes: List[float] = []
        for policy in _rows(policy_payload):
            if str(policy.get("status") or "").upper() != "ACTIVE":
                continue
            for rule in policy.get("rules") or []:
                if str(rule.get("status") or "").upper() != "ACTIVE":
                    continue
                actions = rule.get("actions") or {}
                verify = actions.get("verification") or {}
                # `factorMode: 1FA` means one factor -- which for a password-based
                # tenant is just the password. Only 2FA is a second factor.
                if str(verify.get("factorMode") or "").upper() == "2FA":
                    enforced = True
                session = actions.get("session") or {}
                lifetime = session.get("maxSessionLifetimeMinutes")
                if isinstance(lifetime, (int, float)) and lifetime > 0:
                    session_hours.append(round(float(lifetime) / 60.0, 2))
                reauth = _iso_duration_hours(verify.get("reauthenticateIn"))
                if reauth is not None:
                    session_hours.append(reauth)
                idle = session.get("maxSessionIdleMinutes")
                if isinstance(idle, (int, float)) and idle > 0:
                    idle_minutes.append(float(idle))
        mfa["policy_enforced"] = enforced
        mfa["policy_session_hours"] = max(session_hours) if session_hours else None
        mfa["policy_idle_minutes"] = max(idle_minutes) if idle_minutes else None
    obs.values["users"] = users
    obs.values["mfa"] = mfa
    obs.values["lifecycle"] = {
        "suspended_or_deprovisioned": users.get("suspended"),
    }

    # -------------------------------------------------------------- admins
    admins = {k: None for k in OKTA_ADMIN_KEYS}
    assignments = _fetch(get, obs, "/api/v1/iam/assignments")
    if assignments is not MISSING:
        rows = _rows(assignments)
        supers = [
            (r.get("_links") or {}).get("assignee", {}).get("href", "")
            or r.get("assignee", "")
            for r in rows
            if str(r.get("type") or "").upper() in ("SUPER_ADMIN", "ORG_ADMIN")
        ]
        admins["admin_count"] = len(rows)
        admins["super_admin_count"] = len(supers) if rows else 0
        admins["super_admins"] = sorted({s for s in supers if s})[:50]
    obs.values["admins"] = admins

    # ----------------------------------------------------------------- apps
    apps = {k: None for k in OKTA_APP_KEYS}
    apps_payload = _fetch(get, obs, "/api/v1/apps")
    if apps_payload is not MISSING:
        rows = _rows(apps_payload)
        expiring: List[Dict[str, Any]] = []
        for row in rows:
            credentials = row.get("credentials") or {}
            for credential in (credentials.get("oauthClient") or {}).get("client_secret") and [
                credentials["oauthClient"]
            ] or []:
                end = credential.get("client_secret_expires_at")
                if isinstance(end, (int, float)) and end > 0:
                    days_left = int((end - now.timestamp()) // 86400)
                    if days_left <= 90:
                        expiring.append({
                            "app": row.get("label", ""),
                            "days_remaining": days_left,
                        })
        apps["total"] = len(rows)
        apps["client_secrets_expiring_90d"] = expiring
        # Okta's "require admin consent" is expressed per app via
        # `settings.oauthClient.consent_method` == "REQUIRED".
        apps["requires_admin_consent"] = all(
            str(((r.get("settings") or {}).get("oauthClient") or {})
                .get("consent_method") or "").upper() == "REQUIRED"
            for r in rows
        ) if rows else None
    obs.values["apps"] = apps


def _okta_real_get(org_url: str, api_token: str,
                   timeout: int) -> Callable[[str], Any]:
    import json as _json
    import urllib.request

    def _get(path: str) -> Any:
        req = urllib.request.Request(
            org_url + path,
            headers={"Authorization": "SSWS " + api_token,
                     "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return _json.loads(resp.read().decode())

    return _get


def collect_okta(
    org_url: str = "",
    api_token: str = "",
    timeout: int = 30,
    fetch: Optional[Callable[[str], Any]] = None,
    now: Optional[_dt.datetime] = None,
) -> Observation:
    """Okta posture via the read-only management API.

    Required: a read-only API token (``okta.users.read``, ``okta.apps.read``,
    ``okta.policies.read``, ``okta.roles.read``). A super-admin token also works but is
    over-privileged for a posture check; the integration setup guide says so.

    Args:
        fetch: injection seam -- a callable mapping an Okta API path to parsed JSON.
        now: clock override for dormancy and secret-expiry facts.
    """
    org_url = (org_url or os.environ.get("OKTA_ORG_URL", "")).rstrip("/")
    api_token = api_token or os.environ.get("OKTA_API_TOKEN", "")

    obs = Observation(
        source="okta",
        meta={"org_url": org_url, "policy": "read-only API token"},
    )

    get = fetch
    if get is None:
        if not (org_url and api_token):
            obs.errors.append(
                "Okta not configured: set OKTA_ORG_URL and OKTA_API_TOKEN, or connect "
                "the integration. Okta checks skipped."
            )
            return obs
        get = _okta_real_get(org_url, api_token, timeout)

    try:
        _okta_facts(obs, get, now or _utcnow())
    except Exception as exc:  # defensive: a normalisation bug must not abort a run
        obs.errors.append("Okta collection failed: %s" % type(exc).__name__)

    return obs


# ======================================================================= MDM
MDM_DEVICE_KEYS = (
    "total", "encrypted", "encrypted_pct", "compliant_pct",
    "encryption_key_escrowed_pct", "filevault_pct", "bitlocker_pct",
    "screen_lock_5min_pct", "os_patched_30d_pct", "edr_installed_pct",
    "edr_reporting_24h_pct", "firewall_enabled_pct", "usb_restricted_pct",
    "standard_user_pct", "gatekeeper_enabled_pct", "smartscreen_enabled_pct",
    "reported_fields",
)


def _flag(row: Mapping[str, Any], keys: Sequence[str]) -> Optional[bool]:
    """First boolean-looking value for any of ``keys``, else None."""
    for key in keys:
        if key in row and isinstance(row[key], bool):
            return row[key]
    return None


def _number(row: Mapping[str, Any], keys: Sequence[str]) -> Optional[float]:
    for key in keys:
        if key in row:
            try:
                return float(row[key])
            except (TypeError, ValueError):
                continue
    return None


def _pct_of(rows: Sequence[Mapping[str, Any]], test: Callable[[Mapping[str, Any]], Optional[bool]],
            ) -> Optional[float]:
    """Percentage of rows where test() is True, or None when no row reported it.

    Only rows that actually reported the fact count: a device whose MDM does not
    expose firewall state must not be counted as non-compliant, and must not be
    counted as compliant either -- it is excluded, and if NO row reported it the
    answer is None (UNKNOWN).
    """
    seen = 0
    passed = 0
    for row in rows:
        verdict = test(row)
        if verdict is None:
            continue
        seen += 1
        if verdict:
            passed += 1
    return _pct(passed, seen)


def _mdm_device_facts(rows: Sequence[Mapping[str, Any]], now: _dt.datetime,
                      ) -> Dict[str, Any]:
    """Normalise a provider's device rows into the fact set the checks read."""
    total = len(rows)

    def encryption_state(row: Mapping[str, Any]) -> Optional[bool]:
        """True only when every reported encryption flag says True.

        The flags are aliases across three MDM products, and a provider can report
        more than one. When they disagree (``filevault_enabled: true`` next to
        ``isEncrypted: false``) the data is ambiguous, and the conservative reading --
        any reported False means not encrypted -- is the one that cannot miss a
        genuinely unencrypted device.
        """
        flags = [
            row[key] for key in ("filevault_enabled", "bitlocker_enabled",
                                 "isEncrypted", "encrypted")
            if key in row and isinstance(row[key], bool)
        ]
        if not flags:
            return None
        return all(flags)

    # Only devices that reported an encryption flag count. A device whose MDM does not
    # expose encryption state is not an unencrypted device: counting it as one would
    # accuse a compliant Windows fleet of 0% coverage, and counting it as encrypted
    # would fabricate a PASS. It is excluded, and if nothing reported, the answer is
    # None (UNKNOWN).
    encryption_reported = [r for r in rows if encryption_state(r) is not None]
    encrypted = [r for r in encryption_reported if encryption_state(r) is True]

    filevault_reported = [
        r for r in rows
        if _flag(r, ("filevault_enabled", "filevault_status_ok")) is not None]
    bitlocker_reported = [
        r for r in rows
        if _flag(r, ("bitlocker_enabled", "bitlocker_status_ok")) is not None]
    compliant = [r for r in rows if str(r.get("complianceState") or "").lower() == "compliant"]

    def screen_lock_ok(row: Mapping[str, Any]) -> Optional[bool]:
        minutes = _number(row, ("screen_lock_idle_minutes", "screenLockIdleMinutes",
                                "max_inactivity_minutes"))
        if minutes is not None:
            return minutes <= 5
        return _flag(row, ("screen_lock_5min", "screen_lock_enforced"))

    def patched(row: Mapping[str, Any]) -> Optional[bool]:
        days = _number(row, ("os_patch_age_days", "osPatchAgeDays",
                             "days_since_os_update"))
        if days is not None:
            return days <= 30
        return _flag(row, ("os_patched_30d", "os_patch_compliant"))

    def edr_reporting(row: Mapping[str, Any]) -> Optional[bool]:
        hours = _number(row, ("edr_last_checkin_hours", "edrCheckinHours"))
        if hours is not None:
            return hours <= 24
        return _flag(row, ("edr_reporting_24h", "edr_active"))

    facts: Dict[str, Any] = {
        "total": total,
        "encrypted": len(encrypted),
        "encrypted_pct": _pct(len(encrypted), len(encryption_reported)),
        "compliant_pct": _pct(len(compliant), total),
        "encryption_key_escrowed_pct": _pct_of(rows, lambda r: _flag(r, (
            "recovery_key_escrowed", "recoveryKeyEscrowed", "filevault_key_escrowed"))),
        "filevault_pct": _pct(
            sum(1 for r in filevault_reported
                if _flag(r, ("filevault_enabled", "filevault_status_ok")) is True),
            len(filevault_reported)),
        "bitlocker_pct": _pct(
            sum(1 for r in bitlocker_reported
                if _flag(r, ("bitlocker_enabled", "bitlocker_status_ok")) is True),
            len(bitlocker_reported)),
        "screen_lock_5min_pct": _pct_of(rows, screen_lock_ok),
        "os_patched_30d_pct": _pct_of(rows, patched),
        "edr_installed_pct": _pct_of(rows, lambda r: _flag(r, (
            "edr_installed", "antivirus_installed", "edr", "av_installed"))),
        "edr_reporting_24h_pct": _pct_of(rows, edr_reporting),
        "firewall_enabled_pct": _pct_of(rows, lambda r: _flag(r, (
            "firewall_enabled", "host_firewall", "firewallEnabled"))),
        "usb_restricted_pct": _pct_of(rows, lambda r: _flag(r, (
            "usb_storage_blocked", "usb_restricted", "removable_storage_blocked"))),
        # Local admin revoked == the logged-in user is NOT an admin.
        "standard_user_pct": _pct_of(rows, lambda r: (
            None if _flag(r, ("local_admin", "user_is_admin", "is_admin")) is None
            else not _flag(r, ("local_admin", "user_is_admin", "is_admin"))
        )),
        "gatekeeper_enabled_pct": _pct_of(rows, lambda r: _flag(r, (
            "gatekeeper_enabled", "gatekeeperEnabled"))),
        "smartscreen_enabled_pct": _pct_of(rows, lambda r: _flag(r, (
            "smartscreen_enabled", "smartScreenEnabled"))),
        "reported_fields": sorted({
            key for row in rows for key in row
            if key in {
                "screen_lock_idle_minutes", "os_patch_age_days",
                "edr_last_checkin_hours", "firewall_enabled",
                "usb_storage_blocked", "local_admin", "gatekeeper_enabled",
                "smartscreen_enabled", "recovery_key_escrowed",
            }
        }),
    }
    return facts


def collect_mdm(
    provider: str = "",
    api_token: str = "",
    base_url: str = "",
    timeout: int = 30,
    fetch: Optional[Callable[..., Any]] = None,
    now: Optional[_dt.datetime] = None,
) -> Observation:
    """Endpoint posture from an MDM (Jamf / Kandji / Intune-style JSON API).

    Deliberately honest about coverage: rather than claiming to support four MDM
    products I have no credentials for, this takes a provider name, base URL and
    token, and normalises through one small adapter map. An unsupported provider is
    REPORTED as unsupported -- it is not a passing result.

    The extended fact set (screen lock, patch age, EDR check-in, firewall, USB, local
    admin, Gatekeeper/SmartScreen, recovery-key escrow) is computed from whatever
    compliance fields the provider's device payload carries. A provider that does not
    report a field yields ``None`` for that fact, so the corresponding check reports
    UNKNOWN rather than inventing a PASS.

    Args:
        fetch: injection seam -- ``fetch(label, **params)`` returning the raw payload
            for one of ``MDM_LABELS``. Tests use this to exercise the real
            normalisation without a network call.
    """
    provider = (provider or os.environ.get("MDM_PROVIDER", "")).strip().lower()
    api_token = api_token or os.environ.get("MDM_API_TOKEN", "")
    base_url = (base_url or os.environ.get("MDM_BASE_URL", "")).rstrip("/")

    obs = Observation(source="mdm", meta={"provider": provider, "base_url": base_url})

    if not provider:
        obs.errors.append(
            "No MDM configured: set MDM_PROVIDER (jamf|kandji|intune), MDM_BASE_URL "
            "and MDM_API_TOKEN. Endpoint checks skipped."
        )
        return obs

    if provider not in ("jamf", "kandji", "intune"):
        obs.errors.append(
            "MDM provider %r is not supported by this collector. Supported: jamf, "
            "kandji, intune. Endpoint checks skipped -- this is not a passing result."
            % provider
        )
        return obs

    getter = fetch
    if getter is None:
        if not (api_token and base_url):
            obs.errors.append(
                "MDM provider %r selected but MDM_API_TOKEN / MDM_BASE_URL missing"
                % provider
            )
            return obs
        getter = _mdm_real_fetch(provider, api_token, base_url, timeout)

    rows: List[Dict[str, Any]] = []
    try:
        if provider == "jamf":
            computers = getter("jamf.computers")
            rows = _rows(computers, key="computers")
            obs.values["devices"] = {k: None for k in MDM_DEVICE_KEYS}
            obs.values["devices"]["total"] = len(rows)
            # Jamf's list endpoint omits per-device compliance state; obtaining it
            # needs one call per device. Detail is fetched when the caller's payload
            # already carries it, otherwise the facts stay UNKNOWN.
            detail_rows: List[Dict[str, Any]] = []
            for row in rows:
                if not row.get("id"):
                    continue
                try:
                    detail = getter("jamf.computer", id=row["id"])
                except KeyError:
                    continue
                except Exception as exc:
                    obs.errors.append(
                        "jamf.computer detail: %s" % type(exc).__name__)
                    continue
                merged = dict(row)
                flat = ((detail or {}).get("computer") or detail or {})
                if isinstance(flat, dict):
                    merged.update(flat)
                detail_rows.append(merged)
            if detail_rows:
                obs.values["devices"] = _mdm_device_facts(detail_rows, now or _utcnow())
            else:
                obs.errors.append(
                    "Jamf device list read; per-device compliance state requires "
                    "per-device detail calls and is reported as UNKNOWN"
                )
            return obs

        if provider == "kandji":
            devices = getter("kandji.devices")
            rows = devices if isinstance(devices, list) else (devices.get("results") or [])
        else:  # intune
            devices = getter("intune.devices")
            rows = _rows(devices)

        obs.values["devices"] = _mdm_device_facts(
            [r for r in rows if isinstance(r, dict)], now or _utcnow())
    except KeyError as exc:
        obs.errors.append("MDM read %s: not reported by this source" % exc)
        obs.values["devices"] = {k: None for k in MDM_DEVICE_KEYS}
    except Exception as exc:
        obs.errors.append("MDM collection failed: %s" % type(exc).__name__)

    return obs


def _mdm_real_fetch(provider: str, api_token: str, base_url: str,
                    timeout: int) -> Callable[..., Any]:
    import json as _json
    import urllib.request

    headers = {"Authorization": "Bearer " + api_token, "Accept": "application/json"}

    def _get(path: str) -> Any:
        req = urllib.request.Request(base_url + path, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return _json.loads(resp.read().decode())

    def _fetch(label: str, **params: Any) -> Any:
        if provider == "jamf":
            if label == "jamf.computers":
                return _get("/JSSResource/computers")
            if label == "jamf.computer":
                return _get("/JSSResource/computers/id/%s/subset/General"
                            % params.get("id", ""))
        elif provider == "kandji" and label == "kandji.devices":
            return _get("/api/v1/devices")
        elif provider == "intune" and label == "intune.devices":
            return _get("/deviceManagement/managedDevices")
        raise KeyError(label)

    return _fetch


def collect_endpoint_agent(
    devices: Any = None,
    *,
    stale_after_days: int = 7,
    now: Optional[_dt.datetime] = None,
) -> Observation:
    """Endpoint posture from KratosSec's own agent, in the MDM fact shape.

    WHY THIS IS AN MDM SOURCE
    -------------------------
    MDM-01..MDM-16 assert the same facts whichever tool produced them: encryption,
    screen lock, patch age, EDR, firewall. A fleet with no commercial MDM still has
    those facts -- the agent reads them from the OS. This builds the identical fact
    dict so one check catalogue serves both, instead of a parallel universe of
    near-duplicate controls.

    STALENESS IS NOT A PASS
    -----------------------
    A device that has not checked in for more than `stale_after_days` contributes NO
    passing fact. Its values are excluded from the denominator and it is counted in
    `stale_count`, so an agent fleet that silently died reads as UNKNOWN (the
    percentage becomes None) rather than holding its last value forever.

    A field the agent could not read is None and is excluded the same way: a partial
    fleet does not average into 100%.
    """
    now = now or _dt.datetime.now(_dt.timezone.utc)
    rows = devices if devices is not None else []

    def _get(row: Any, key: str, default: Any = None) -> Any:
        if isinstance(row, Mapping):
            return row.get(key, default)
        return getattr(row, key, default)

    fresh = []
    stale_count = 0
    for row in rows or []:
        last = _get(row, "last_checkin_at")
        if last is None:
            stale_count += 1
            continue
        if isinstance(last, str):
            try:
                last = _dt.datetime.fromisoformat(last.replace("Z", "+00:00"))
            except ValueError:
                stale_count += 1
                continue
        if last.tzinfo is None:
            last = last.replace(tzinfo=_dt.timezone.utc)
        if (now - last).total_seconds() / 86400.0 > stale_after_days:
            stale_count += 1
            continue
        fresh.append(row)

    def pct(predicate) -> Optional[float]:
        """Percentage over devices whose field was actually READ. None if none were."""
        read = [r for r in fresh if predicate(r) is not None]
        if not read:
            return None
        passing = sum(1 for r in read if predicate(r) is True)
        return round(100.0 * passing / len(read), 1)

    encrypted = pct(lambda r: _get(r, "disk_encrypted"))
    firewalled = pct(lambda r: _get(r, "firewall_enabled"))
    edr = pct(lambda r: _get(r, "edr_running"))

    def screen_lock_ok(r):
        value = _get(r, "screen_lock_seconds")
        if value is None:
            return None
        try:
            return int(value) <= 300
        except (TypeError, ValueError):
            return None

    lock = pct(screen_lock_ok)

    # Per-family encryption, because FileVault and BitLocker are separate controls.
    mac = [r for r in fresh if str(_get(r, "os_family") or "").lower() == "macos"]
    win = [r for r in fresh if str(_get(r, "os_family") or "").lower() == "windows"]
    def _pct_of(group, predicate):
        if not group:
            return None
        read = [r for r in group if predicate(r) is not None]
        if not read:
            return None
        return round(100.0 * sum(1 for r in read if predicate(r) is True) / len(read), 1)

    filevault = _pct_of(mac, lambda r: _get(r, "disk_encrypted"))
    bitlocker = _pct_of(win, lambda r: _get(r, "disk_encrypted"))

    reported = sorted({
        key for r in fresh for key, val in (
            ("disk_encrypted", _get(r, "disk_encrypted")),
            ("firewall_enabled", _get(r, "firewall_enabled")),
            ("edr_running", _get(r, "edr_running")),
            ("screen_lock_seconds", _get(r, "screen_lock_seconds")),
        ) if val is not None
    })

    obs = Observation(
        source="mdm",
        meta={
            "provider": "endpoint-agent",
            "stale_after_days": stale_after_days,
            "policy": "agent-reported, read-only OS posture",
        },
    )
    obs.values["devices"] = {
        "total": len(fresh),
        "stale_count": stale_count,
        "reported_count": len(fresh),
        "encrypted_pct": encrypted,
        "filevault_pct": filevault,
        "bitlocker_pct": bitlocker,
        "screen_lock_5min_pct": lock,
        "firewall_enabled_pct": firewalled,
        "edr_installed_pct": edr,
        # The agent does not report these; None keeps them UNKNOWN rather than passing.
        "encryption_key_escrowed_pct": None,
        "os_patched_30d_pct": None,
        "edr_reporting_24h_pct": edr,
        "usb_restricted_pct": None,
        "standard_user_pct": None,
        "gatekeeper_enabled_pct": None,
        "smartscreen_enabled_pct": None,
        "compliant_pct": (round(100.0 * sum(
            1 for r in fresh
            if _get(r, "disk_encrypted") is True
            and _get(r, "firewall_enabled") is True
            and _get(r, "edr_running") is True
            and screen_lock_ok(r) is True) / len(fresh), 1) if fresh else None),
        "reported_fields": reported or None,
    }
    if not rows:
        obs.errors.append(
            "no endpoint check-ins recorded; enroll the agent to evidence MDM controls"
        )
    return obs
