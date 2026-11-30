"""Google Workspace posture collector, aligned to the CIS Google Workspace benchmark.

Same contract as every other collector in this product:

  * never raise -- record in ``errors`` and return;
  * report an empty ``values`` dict *with* an error when unconfigured, so an
    unconfigured tenant can never look compliant;
  * a failed read is ``None``, never an empty list (see ``_unknown`` below) --
    ``users_without_2sv: []`` means "checked, everyone enrolled", while
    ``users_without_2sv: None`` means "could not read". Collapsing the two turns a
    permission error into a green check;
  * read-only: only ``users.list`` / ``roles.list`` / ``roleAssignments.list`` /
    ``domains.list`` and Policy API ``policies.get`` are used, and the scope asked
    for is the read-only one.

DNS FACTS ARE INJECTED, NOT RESOLVED HERE
-----------------------------------------
SPF / DKIM / DMARC live in DNS, not in the Workspace API. Resolving them inside a
collector would make the checks non-deterministic (DNS changes, resolvers differ,
CI has no outbound DNS) and untestable. So ``collect_google_workspace`` accepts
``dns_records`` -- a mapping of the shape::

    {
      "example.com": {
        "spf":   ["v=spf1 include:_spf.google.com -all"],
        "dmarc": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        "dkim":  {"selector": "google", "key_bits": 2048, "valid": True},
      },
    }

The caller (the monitor run builder, or a test fixture) supplies it. Absent DNS
data yields ``None`` for those facts, never a pass.
"""

from __future__ import annotations

import datetime as _dt
import os
import re
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence

from compliance_os.checks import Observation

__all__ = ["collect_google_workspace", "LABELS", "parse_spf_all_qualifier",
           "parse_dmarc", "dkim_key_bits_ok"]

READ_ONLY_SCOPES = [
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly",
    "https://www.googleapis.com/auth/admin.directory.domain.readonly",
]

# The complete fetch-label contract for the Workspace collector.
LABELS: Dict[str, str] = {
    "directory.users.list": "all users with isEnrolledIn2Sv, isAdmin, lastLoginTime",
    "directory.roles.list": "admin roles, to identify super-admin assignments",
    "directory.roleAssignments.list": "role assignments: {items}",
    "directory.domains.list": "verified domains: {domains}",
    "policy.2svEnforcement": "2SV enforcement policy (param: orgUnitPath)",
    "policy.passwordPolicy": "password policy: length/strength/reuse/expiry",
    "policy.sessionLength": "session duration policy: {session_length_hours}",
    "policy.driveSharing": "Drive external sharing + link default: {…}",
    "policy.oauthApps": "third-party OAuth app access restrictions",
    "policy.imapPop": "POP/IMAP access state",
    "policy.inactiveSuspension": "inactive-user suspension policy",
}

MISSING = object()


def _unknown(keys: Sequence[str]) -> Dict[str, Any]:
    return {key: None for key in keys}


def _pct(numerator: int, denominator: int) -> Optional[float]:
    if not denominator:
        return None
    return round(100.0 * numerator / denominator, 1)


def _utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def parse_rfc3339(value: Any) -> Optional[_dt.datetime]:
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
    parsed = parse_rfc3339(value)
    if parsed is None:
        return None
    return max(0, int((now - parsed).total_seconds() // 86400))


# ------------------------------------------------------------- DNS parsing
def parse_spf_all_qualifier(records: Iterable[str]) -> Optional[str]:
    """Return the ``all`` mechanism qualifier of an SPF record: '-', '~', '?', '+'.

    The qualifier is the whole point of the check: ``-all`` is a hard fail (unknown
    senders rejected), ``~all`` is soft fail (marked, still delivered), ``?all`` is
    neutral (no statement), ``+all`` is effectively no policy at all.

    Multiple SPF records for one domain is itself an RFC 7208 error (``permerror``),
    so when several are present the WEAKEST qualifier wins -- reported honestly rather
    than picking the good one.
    """
    rank = {"-": 0, "~": 1, "?": 2, "+": 3}
    found: List[str] = []
    for record in records or []:
        text = str(record or "").strip()
        if not text.lower().startswith("v=spf1"):
            continue
        m = re.search(r"([-~+?])?all\b", text, re.IGNORECASE)
        if m:
            found.append(m.group(1) or "+")
        else:
            # No `all` mechanism: the record permits nothing implicitly, but it also
            # states no default. Treated as the weakest statement.
            found.append("?")
    if not found:
        return None
    return max(found, key=lambda q: rank.get(q, 9))


def parse_dmarc(records: Iterable[str]) -> Dict[str, Any]:
    """Parse a DMARC record into its policy, subdomain policy and reporting tags."""
    for record in records or []:
        text = str(record or "").strip()
        if not text.lower().startswith("v=dmarc1"):
            continue
        tags: Dict[str, str] = {}
        for part in text.split(";"):
            if "=" not in part:
                continue
            key, _, val = part.partition("=")
            tags[key.strip().lower()] = val.strip()
        return {
            "policy": tags.get("p", "").lower() or None,
            "subdomain_policy": tags.get("sp", "").lower() or None,
            "pct": tags.get("pct") or None,
            "has_rua": bool(tags.get("rua")),
            "has_ruf": bool(tags.get("ruf")),
            "raw": text,
        }
    return {"policy": None, "subdomain_policy": None, "pct": None,
            "has_rua": False, "has_ruf": False, "raw": None}


def dkim_key_bits_ok(key_bits: Any, required: int = 2048) -> Optional[bool]:
    """True when the DKIM key length meets the requirement.

    Returns None for a key whose length was not reported -- a selector that exists but
    whose key length is unknown must not be reported as strong.
    """
    try:
        bits = int(key_bits)
    except (TypeError, ValueError):
        return None
    return bits >= required


# --------------------------------------------------------- fact assemblies
USER_KEYS = ("total", "admin_count", "without_2sv", "without_2sv_pct",
             "dormant_60d", "dormant_90d", "suspended")
ROLE_KEYS = ("super_admin_count", "super_admin_users")
TWO_STEP_KEYS = ("enforced", "security_key_enforced_for_admins")
PASSWORD_KEYS = ("min_length", "requires_strong", "reuse_prevention",
                 "max_age_days")
SESSION_KEYS = ("session_length_hours",)
DRIVE_KEYS = ("external_sharing_restricted", "allowed_sharing_domains",
              "link_sharing_default")
OAUTH_KEYS = ("third_party_restricted", "allowed_apps")
MAIL_KEYS = ("pop_enabled", "imap_enabled")
INACTIVE_KEYS = ("suspension_enabled", "suspension_days")
AUDIT_KEYS = ("sink_count", "alerting_rules")
DNS_KEYS = ("domains_checked", "domains_missing_spf", "domains_with_weak_spf",
            "domains_missing_dmarc", "domains_with_weak_dmarc",
            "domains_without_valid_dkim", "all_domains_have_hard_fail_spf",
            "all_domains_have_enforcing_dmarc", "all_domains_have_strong_dkim")


def _user_facts(obs: Observation, fetch: Callable[..., Any], now: _dt.datetime) -> None:
    raw = _safe(obs, fetch, "directory.users.list")
    if raw is MISSING:
        obs.values["users"] = _unknown(USER_KEYS)
        return

    users = raw.get("users") or []
    total = len(users)
    admins = [u for u in users if u.get("isAdmin") is True]
    without_2sv = [
        u.get("primaryEmail", "") for u in users
        if u.get("isEnrolledIn2Sv") is not True
        and u.get("suspended") is not True
    ]
    dormant_60: List[str] = []
    dormant_90: List[str] = []
    for user in users:
        if user.get("suspended") is True:
            continue
        age = _days_since(user.get("lastLoginTime"), now)
        if age is None:
            continue
        if age > 90:
            dormant_90.append(user.get("primaryEmail", ""))
        elif age > 60:
            dormant_60.append(user.get("primaryEmail", ""))

    obs.values["users"] = {
        "total": total,
        "admin_count": len(admins),
        "without_2sv": sorted(e for e in without_2sv if e),
        "without_2sv_pct": _pct(len(without_2sv), total),
        "dormant_60d": sorted(e for e in dormant_60 if e),
        "dormant_90d": sorted(e for e in dormant_90 if e),
        "suspended": sum(1 for u in users if u.get("suspended") is True),
    }


def _role_facts(obs: Observation, fetch: Callable[..., Any]) -> None:
    roles = _safe(obs, fetch, "directory.roles.list")
    assignments = _safe(obs, fetch, "directory.roleAssignments.list")
    if roles is MISSING or assignments is MISSING:
        obs.values["roles"] = _unknown(ROLE_KEYS)
        return

    super_role_ids = {
        r.get("roleId") for r in (roles.get("items") or [])
        if str(r.get("roleName", "")).lower() == "super admin"
        or str(r.get("roleId", "")) == "_SEED_ADMIN_ROLE"
    }
    holders = []
    for assignment in assignments.get("items") or []:
        if assignment.get("roleId") in super_role_ids:
            holder = assignment.get("assignedTo") or assignment.get("roleAssignmentId")
            if holder:
                holders.append(str(holder))
    obs.values["roles"] = {
        "super_admin_count": len(set(holders)),
        "super_admin_users": sorted(set(holders)),
    }


def _policy_facts(
    obs: Observation,
    fetch: Callable[..., Any],
    dns_records: Optional[Mapping[str, Any]],
    domains: List[str],
) -> None:
    # --- 2-Step Verification enforcement
    two_step = _safe(obs, fetch, "policy.2svEnforcement")
    if two_step is MISSING:
        obs.values["two_step"] = _unknown(TWO_STEP_KEYS)
    else:
        obs.values["two_step"] = {
            "enforced": two_step.get("enforced"),
            "security_key_enforced_for_admins":
                two_step.get("security_key_enforced_for_admins"),
        }

    # --- password policy
    password = _safe(obs, fetch, "policy.passwordPolicy")
    if password is MISSING:
        obs.values["password"] = _unknown(PASSWORD_KEYS)
    else:
        obs.values["password"] = {
            "min_length": password.get("min_length"),
            "requires_strong": password.get("requires_strong"),
            "reuse_prevention": password.get("reuse_prevention"),
            "max_age_days": password.get("max_age_days"),
        }

    # --- session length
    session = _safe(obs, fetch, "policy.sessionLength")
    obs.values["session"] = (
        _unknown(SESSION_KEYS) if session is MISSING else {
            "session_length_hours": session.get("session_length_hours")})

    # --- Drive sharing
    drive = _safe(obs, fetch, "policy.driveSharing")
    if drive is MISSING:
        obs.values["drive"] = _unknown(DRIVE_KEYS)
    else:
        obs.values["drive"] = {
            "external_sharing_restricted": drive.get("external_sharing_restricted"),
            "allowed_sharing_domains": drive.get("allowed_sharing_domains") or [],
            "link_sharing_default": drive.get("link_sharing_default"),
        }

    # --- third-party OAuth apps
    oauth = _safe(obs, fetch, "policy.oauthApps")
    if oauth is MISSING:
        obs.values["oauth"] = _unknown(OAUTH_KEYS)
    else:
        obs.values["oauth"] = {
            "third_party_restricted": oauth.get("third_party_restricted"),
            "allowed_apps": oauth.get("allowed_apps") or [],
        }

    # --- POP / IMAP
    mail = _safe(obs, fetch, "policy.imapPop")
    if mail is MISSING:
        obs.values["mail"] = _unknown(MAIL_KEYS)
    else:
        obs.values["mail"] = {
            "pop_enabled": mail.get("pop_enabled"),
            "imap_enabled": mail.get("imap_enabled"),
        }

    # --- inactive user suspension
    inactive = _safe(obs, fetch, "policy.inactiveSuspension")
    if inactive is MISSING:
        obs.values["inactive"] = _unknown(INACTIVE_KEYS)
    else:
        obs.values["inactive"] = {
            "suspension_enabled": inactive.get("suspension_enabled"),
            "suspension_days": inactive.get("suspension_days"),
        }

    # --- audit log export and alerting
    # Workspace exposes neither as a directory fact: the export target is a BigQuery
    # dataset or a SIEM, and alert rules live in the alert centre. Both are supplied by
    # the caller (or a test fixture) rather than guessed, and stay None when absent so
    # the checks report UNKNOWN instead of inventing a green row.
    obs.values["audit"] = {
        "sink_count": obs.meta.get("audit_sink_count"),
        "alerting_rules": obs.meta.get("alerting_rules"),
    }

    # --- DNS posture (SPF / DKIM / DMARC) from the injected mapping
    obs.values["dns"] = _dns_facts(dns_records, domains)


def _dns_facts(
    dns_records: Optional[Mapping[str, Any]], domains: List[str],
) -> Dict[str, Any]:
    """Build SPF/DKIM/DMARC facts from an injected mapping. No live DNS.

    ``None`` when no DNS mapping was supplied at all: the checks then report UNKNOWN
    rather than PASS. That distinction is the whole point -- "we did not look" is not
    "it is configured".
    """
    if dns_records is None:
        return _unknown(DNS_KEYS)

    checked: List[str] = []
    missing_spf: List[str] = []
    weak_spf: List[str] = []
    missing_dmarc: List[str] = []
    weak_dmarc: List[str] = []
    bad_dkim: List[str] = []

    targets = domains or list(dns_records.keys())
    for domain in targets:
        entry = dns_records.get(domain) or {}
        checked.append(domain)

        qualifier = parse_spf_all_qualifier(entry.get("spf") or [])
        if qualifier is None:
            missing_spf.append(domain)
        elif qualifier != "-":
            # ~all, ?all and +all all permit delivery on failure.
            weak_spf.append(domain)

        dmarc = parse_dmarc(entry.get("dmarc") or [])
        if dmarc["policy"] is None:
            missing_dmarc.append(domain)
        elif dmarc["policy"] not in ("reject", "quarantine") or not dmarc["has_rua"]:
            weak_dmarc.append(domain)

        dkim = entry.get("dkim") or {}
        if dkim.get("valid") is not True or dkim_key_bits_ok(
            dkim.get("key_bits"), 2048
        ) is not True:
            bad_dkim.append(domain)

    return {
        "domains_checked": sorted(checked),
        "domains_missing_spf": sorted(missing_spf),
        "domains_with_weak_spf": sorted(weak_spf),
        "domains_missing_dmarc": sorted(missing_dmarc),
        "domains_with_weak_dmarc": sorted(weak_dmarc),
        "domains_without_valid_dkim": sorted(bad_dkim),
        # Convenience booleans for the "every domain" checks; None when nothing was
        # checked so the check reads UNKNOWN instead of vacuously passing.
        "all_domains_have_hard_fail_spf":
            None if not checked else not (missing_spf or weak_spf),
        "all_domains_have_enforcing_dmarc":
            None if not checked else not (missing_dmarc or weak_dmarc),
        "all_domains_have_strong_dkim":
            None if not checked else not bad_dkim,
    }


def _safe(obs: Observation, fetch: Callable[..., Any], label: str, **params: Any) -> Any:
    try:
        return fetch(label, **params)
    except KeyError:
        obs.errors.append("%s: no data available for this label" % label)
        return MISSING
    except Exception as exc:
        obs.errors.append("%s: %s" % (label, type(exc).__name__))
        return MISSING


# ------------------------------------------------------------- real fetcher
class _WorkspaceApiFetch:
    """Converts admin SDK / Policy API responses into the label contract above."""

    def __init__(self, domain: str, credentials: Any, timeout: int = 30):
        self.domain = domain
        self.credentials = credentials
        self.timeout = timeout
        self._clients: Dict[str, Any] = {}

    def _build(self, service: str, version: str) -> Any:
        key = "%s.%s" % (service, version)
        if key not in self._clients:
            from googleapiclient.discovery import build

            self._clients[key] = build(
                service, version, credentials=self.credentials, cache_discovery=False)
        return self._clients[key]

    def __call__(self, label: str, **params: Any) -> Any:
        handler = getattr(self, "_" + label.replace(".", "_"), None)
        if handler is None:
            raise KeyError(label)
        return handler(**params)

    # -- directory
    def _directory_users_list(self) -> Dict[str, Any]:
        svc = self._build("admin", "directory_v1")
        out: List[Dict[str, Any]] = []
        token = None
        while True:
            kwargs: Dict[str, Any] = {
                "customer": "my_customer", "maxResults": 200, "projection": "full",
            }
            if token:
                kwargs["pageToken"] = token
            res = svc.users().list(**kwargs).execute()
            out.extend(res.get("users") or [])
            token = res.get("nextPageToken")
            if not token:
                return {"users": out}

    def _directory_roles_list(self) -> Dict[str, Any]:
        svc = self._build("admin", "directory_v1")
        res = svc.roles().list(customer="my_customer").execute()
        return {"items": res.get("items") or []}

    def _directory_roleAssignments_list(self) -> Dict[str, Any]:
        svc = self._build("admin", "directory_v1")
        out: List[Dict[str, Any]] = []
        token = None
        while True:
            kwargs: Dict[str, Any] = {"customer": "my_customer", "maxResults": 200}
            if token:
                kwargs["pageToken"] = token
            res = svc.roleAssignments().list(**kwargs).execute()
            out.extend(res.get("items") or [])
            token = res.get("nextPageToken")
            if not token:
                return {"items": out}

    def _directory_domains_list(self) -> Dict[str, Any]:
        svc = self._build("admin", "directory_v1")
        res = svc.domains().list(customer="my_customer").execute()
        return {"domains": [d.get("domainName", "") for d in (res.get("domains") or [])]}

    # -- Admin console policy settings
    #
    # These seven live behind Admin console endpoints that the Admin SDK does not
    # expose; each raises NotImplementedError, which ``_safe`` turns into an error and
    # a None fact, so the check reports UNKNOWN. That is deliberate: guessing "enforced"
    # for a setting nobody read would put a fabricated green row in front of an auditor.
    # Callers with the appropriate access pass them in through the ``fetch`` seam.
    def _policy_2svEnforcement(self, orgUnitPath: str = "/") -> Dict[str, Any]:
        raise NotImplementedError(
            "2SV enforcement requires the Admin console config API; supply it via the "
            "fetch seam or read it from the audit export")

    def _policy_passwordPolicy(self, orgUnitPath: str = "/") -> Dict[str, Any]:
        raise NotImplementedError("password policy is read from the Admin console API")

    def _policy_sessionLength(self, orgUnitPath: str = "/") -> Dict[str, Any]:
        raise NotImplementedError("session length is read from the Admin console API")

    def _policy_driveSharing(self, orgUnitPath: str = "/") -> Dict[str, Any]:
        raise NotImplementedError("Drive sharing settings are read from the Drive API")

    def _policy_oauthApps(self, orgUnitPath: str = "/") -> Dict[str, Any]:
        raise NotImplementedError("OAuth app allowlisting is read from the Admin console API")

    def _policy_imapPop(self, orgUnitPath: str = "/") -> Dict[str, Any]:
        raise NotImplementedError("POP/IMAP state is read from the Gmail API")

    def _policy_inactiveSuspension(self, orgUnitPath: str = "/") -> Dict[str, Any]:
        raise NotImplementedError("inactive suspension is an Admin console setting")


def _real_fetch(
    obs: Observation, domain: str, credentials_json: str, timeout: int,
) -> Optional[Callable[..., Any]]:
    try:
        from google.oauth2 import service_account  # noqa: F401
        from googleapiclient.discovery import build  # noqa: F401
    except ImportError:
        obs.errors.append(
            "google-api-python-client / google-auth not installed "
            "(pip install google-api-python-client google-auth); Workspace checks "
            "skipped"
        )
        return None

    cred_path = credentials_json or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    if not cred_path or not os.path.isfile(cred_path):
        obs.errors.append(
            "no service-account key found (set GOOGLE_APPLICATION_CREDENTIALS to the "
            "delegated key file); Workspace checks skipped"
        )
        return None

    try:
        from google.oauth2 import service_account as sa

        creds = sa.Credentials.from_service_account_file(
            cred_path, scopes=READ_ONLY_SCOPES).with_subject(domain)
    except Exception as exc:
        obs.errors.append("Workspace auth failed: %s" % type(exc).__name__)
        return None

    return _WorkspaceApiFetch(domain, creds, timeout=timeout)


# ------------------------------------------------------------------- entry
def collect_google_workspace(
    domain: str = "",
    credentials_json: str = "",
    fetch: Optional[Callable[..., Any]] = None,
    dns_records: Optional[Mapping[str, Any]] = None,
    audit_sink_count: Optional[int] = None,
    alerting_rules: Optional[int] = None,
    now: Optional[_dt.datetime] = None,
    timeout: int = 30,
) -> Observation:
    """Collect Google Workspace posture using read-only calls only.

    Required: a service account with domain-wide delegation, authorised for the three
    read-only directory scopes in ``READ_ONLY_SCOPES``, and a super-admin subject.

    Args:
        domain: the primary Workspace domain; falls back to ``WORKSPACE_DOMAIN``.
        credentials_json: path to the delegated service-account key JSON.
        fetch: injection seam for tests -- see ``LABELS``.
        dns_records: injected SPF/DKIM/DMARC data (see module docstring). No live DNS.
        audit_sink_count: number of log-export destinations, supplied by the caller.
            Not a directory fact: the export target is a BigQuery dataset or a SIEM.
        alerting_rules: number of configured Workspace alert rules, supplied by the
            caller for the same reason.
        now: clock override so dormancy facts are deterministic in tests.

    Returns:
        An ``Observation`` with ``source="google_workspace"``.
    """
    domain = domain or os.environ.get("WORKSPACE_DOMAIN", "")
    obs = Observation(
        source="google_workspace",
        meta={"domain": domain, "policy": "directory read-only scopes"},
    )
    if audit_sink_count is not None:
        obs.meta["audit_sink_count"] = audit_sink_count
    if alerting_rules is not None:
        obs.meta["alerting_rules"] = alerting_rules

    if not domain:
        obs.errors.append(
            "no Workspace domain configured (set WORKSPACE_DOMAIN); Workspace checks "
            "skipped"
        )
        return obs

    fetcher: Optional[Callable[..., Any]] = fetch
    if fetcher is None:
        fetcher = _real_fetch(obs, domain, credentials_json, timeout)
        if fetcher is None:
            return obs

    clock = now or _utcnow()

    _user_facts(obs, fetcher, clock)
    _role_facts(obs, fetcher)

    domains = [domain]
    listed = _safe(obs, fetcher, "directory.domains.list")
    if listed is not MISSING:
        # The contract is a list of domain name strings, but an injected fixture (or a
        # future API change) may hand back the raw Admin SDK objects. Accept both
        # rather than crashing on the difference: a TypeError here would take down a
        # whole monitor run for a cosmetic shape mismatch.
        extra = []
        for entry in listed.get("domains") or []:
            if isinstance(entry, dict):
                name = entry.get("domainName") or entry.get("domain") or ""
            else:
                name = str(entry or "")
            if name:
                extra.append(name)
        if extra:
            domains = sorted(set(extra) | {domain})
    obs.values["domains"] = {"verified": domains}

    _policy_facts(obs, fetcher, dns_records, domains)

    if not any(v is not None for group in obs.values.values()
               if isinstance(group, dict) for v in group.values()):
        obs.errors.append(
            "Workspace collection produced no readable facts for %r; checks will "
            "report UNKNOWN rather than pass" % domain
        )
    return obs
