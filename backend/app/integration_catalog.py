"""The integration catalogue: one source of truth for the 13 wired providers.

Why a catalogue module instead of a literal inside the router:

The check counts are the thing an operator actually reads on the integrations
screen -- "connect AWS and 89 controls start being evidenced" is the whole value
proposition. A hardcoded count in a router, a TypeScript constant, or a docstring
drifts the moment a check YAML is added, and a stale count is not a cosmetic bug:
it is the product lying about its own coverage. So every count here is derived
from `compliance_os.checks.load_checks()` at request time and never written down.

The second invariant is the one `tests/test_integrations.py` was written for. A
provider may be *advertised* by this catalogue but only be *writable* if the
monitor dispatcher can actually run a collector for it. `collector_available`
exposes that explicitly, so a catalogue-only provider (if one is ever added) reads
as "catalogue only" on screen instead of silently collecting nothing forever.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from compliance_os import checks as check_engine
from compliance_os import monitor

__all__ = [
    "CATEGORIES",
    "PROVIDER_SPECS",
    "PROVIDER_IDS",
    "PublicConfigError",
    "SECRET_KEY_TOKENS",
    "build_catalog",
    "catalog_counts",
    "config_allowlist",
    "is_secret_key",
    "provider_spec",
    "strip_secret_config",
    "validate_public_config",
    "writable_providers",
]

# Ordered because the UI renders the filter tabs in this order: the broad cloud
# and identity families first (where most enterprises start), then code, then the
# narrower surfaces.
CATEGORIES = (
    "cloud",
    "identity",
    "code",
    "kubernetes",
    "mdm",
    "database",
    "network",
    "cicd",
)

# Environment variable that makes the dispatcher register each source. Kept next
# to the spec so "is it dispatched?" can be checked with a single variable flip
# instead of reading monitor.py by eye.
_CONFIG_ENV: Dict[str, str] = {
    "github": "GITHUB_ORG",
    "aws": "AWS_PROFILE",
    "gcp": "GOOGLE_CLOUD_PROJECT",
    "google_workspace": "WORKSPACE_DOMAIN",
    "azure": "AZURE_SUBSCRIPTION_ID",
    "entra": "ENTRA_TENANT_ID",
    "okta": "OKTA_ORG_URL",
    "cloudflare": "CLOUDFLARE_ZONE_ID",
    "ticketing": "TICKETING_PROVIDER",
    "hris": "HRIS_PROVIDER",
    "kubernetes": "K8S_MANIFEST_PATH",
    "mdm": "MDM_PROVIDER",
    "database": "DATABASE_DSN",
    "cicd": "CICD_API_TOKEN",
    "perimeter": "PERIMETER_DOMAIN",
}


@dataclass(frozen=True)
class ProviderSpec:
    """Static description of one provider. `check_count` is NOT here -- see build."""

    id: str
    name: str
    category: str
    value: str
    permissions: str
    config_template: Dict[str, Any] = field(default_factory=dict)

    @property
    def config_env(self) -> str:
        return _CONFIG_ENV.get(self.id, "")


# The permission text is deliberately IAM-guidance shaped: the exact role, policy
# or scope an enterprise operator has to grant, and a statement that it is
# read-only. A vague "we need access to your cloud" is what makes a security team
# stall a rollout, so each of these names the minimum grant.
PROVIDER_SPECS: Dict[str, ProviderSpec] = {
    "aws": ProviderSpec(
        id="aws",
        name="Amazon Web Services",
        category="cloud",
        value=(
            "Proves the AWS technical controls your ISO 27001 and SOC 2 audits ask "
            "about -- encryption at rest, logging, network exposure, IAM hygiene -- "
            "from the account itself instead of a screenshot."
        ),
        permissions=(
            "Attach the managed policy `ReadOnlyAccess` (AWS) or, for least "
            "privilege, a customer policy granting only: "
            "ec2:Describe*, s3:GetBucketEncryption, s3:GetBucketLogging, "
            "s3:GetBucketPolicy, s3:GetPublicAccessBlock, "
            "cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus, "
            "iam:GetAccountSummary, iam:ListUsers, iam:ListMFADevices, "
            "iam:GetPasswordPolicy, rds:DescribeDBInstances, "
            "kms:ListKeys, kms:DescribeKey. All read-only. Prefer a dedicated "
            "cross-account role with an external ID over long-lived access keys."
        ),
        config_template={
            "region": "",
            "role_arn": "",
            "external_id": "",
            "account_id": "",
        },
    ),
    "gcp": ProviderSpec(
        id="gcp",
        name="Google Cloud Platform",
        category="cloud",
        value=(
            "Evidences GCP project posture against the CIS-aligned check set: "
            "IAM primitive roles, audit log sinks, VPC firewall exposure and "
            "bucket public-access settings."
        ),
        permissions=(
            "Create a service account and grant the predefined roles "
            "`roles/viewer` and `roles/iam.securityReviewer` at project scope. "
            "Both are read-only. The collector authenticates with the "
            "`cloud-platform.read-only` OAuth scope, so it cannot write even if "
            "the role were over-granted."
        ),
        config_template={
            "project_id": "",
            "service_account_email": "",
        },
    ),
    "azure": ProviderSpec(
        id="azure",
        name="Microsoft Azure",
        category="cloud",
        value=(
            "Covers subscription-level Azure controls: storage encryption, "
            "network security group exposure, diagnostic settings and "
            "defender/activity-log retention."
        ),
        permissions=(
            "Assign the built-in `Reader` role at subscription scope, plus the "
            "`Security Reader` role if you want Defender for Cloud posture. Both "
            "are read-only and built in. A few facts need `Reader` on the Log "
            "Analytics workspace too; anything not readable degrades to an "
            "explicit 'unknown' rather than a guess."
        ),
        config_template={
            "tenant_id": "",
            "subscription_id": "",
            "client_id": "",
        },
    ),
    "entra": ProviderSpec(
        id="entra",
        name="Microsoft Entra ID",
        category="identity",
        value=(
            "Answers the identity questions auditors actually ask: is MFA "
            "enforced for admins, is legacy authentication blocked, how many "
            "guest and stale accounts exist, are Conditional Access policies live."
        ),
        permissions=(
            "Register an app and grant these Microsoft Graph APPLICATION "
            "permissions, then grant admin consent: `Directory.Read.All`, "
            "`Policy.Read.All`, `Application.Read.All`. All are read-only. Do not "
            "grant `Directory.ReadWrite.All` -- the collector never writes."
        ),
        config_template={
            "tenant_id": "",
            "client_id": "",
        },
    ),
    "okta": ProviderSpec(
        id="okta",
        name="Okta",
        category="identity",
        value=(
            "Same identity assurance for an Okta estate: MFA enrolment, "
            "admin-role breadth, inactive users, session lifetime and app "
            "assignment hygiene."
        ),
        permissions=(
            "Create a read-only API token with the roles `okta.users.read`, "
            "`okta.apps.read`, `okta.policies.read`, `okta.roles.read` and "
            "`okta.groups.read`. A super-admin token also works but is "
            "over-privileged for a posture check -- prefer the read-only role set."
        ),
        config_template={
            "org_url": "",
            "auth_type": "api_token",
        },
    ),
    "google_workspace": ProviderSpec(
        id="google_workspace",
        name="Google Workspace",
        category="identity",
        value=(
            "Directory-level posture for Workspace: 2-step verification "
            "enrolment, super-admin count, password policy strength, and "
            "external-sharing defaults."
        ),
        permissions=(
            "Create a service account, enable domain-wide delegation, and "
            "authorise these read-only scopes: "
            "`admin.directory.user.readonly`, "
            "`admin.directory.group.readonly`, "
            "`admin.reports.audit.readonly`. Impersonate a super-admin only for "
            "the read; nothing is modified."
        ),
        config_template={
            "domain": "example.com",
            "delegated_admin": "",
            "customer_id": "C01234567",
        },
    ),
    "github": ProviderSpec(
        id="github",
        name="GitHub",
        category="code",
        value=(
            "Evidences source-control governance: branch protection on default "
            "branches, required reviews, secret scanning, Dependabot ageing, and "
            "MFA enforcement. Works for an ORGANISATION or a PERSONAL ACCOUNT -- "
            "the collector detects which and reads the matching endpoints."
        ),
        permissions=(
            "Prefer a GitHub App installation with read-only permissions "
            "(`administration: read`, `metadata: read`, `members: read`). A "
            "classic PAT needs `read:org` and `repo` (read); for a personal "
            "account `repo` (read) alone is enough. Never grant write scopes -- "
            "the collector only reads."
        ),
        config_template={
            # `org` accepts either a login. `account_type` is optional: leave it out and the
            # collector asks GET /users/{login} whether the login is an Organization or a User.
            "org": "",
            "account_type": "auto",
            "auth_type": "github_app",
            "repos": [],
        },
    ),
    "cicd": ProviderSpec(
        id="cicd",
        name="CI/CD Pipelines",
        category="cicd",
        value=(
            "Change-management evidence for ISO 27001 A.8.32 and SOC 2 CC8.1: "
            "does the pipeline require review, is the default branch protected, "
            "is force-push blocked, is secret scanning on. Covers GitHub Actions "
            "and GitLab CI."
        ),
        permissions=(
            "For GitHub Actions use the same read-only App/PAT as the GitHub "
            "source. For GitLab use a project or group access token with the "
            "`read_api` scope only. Read-only in both cases."
        ),
        config_template={
            "provider": "gitlab",
            "org": "",
            "repos": [],
        },
    ),
    "cloudflare": ProviderSpec(
        id="cloudflare",
        name="Cloudflare",
        category="network",
        value=(
            "Edge and perimeter posture: TLS mode and minimum version, HSTS, "
            "WAF enablement, bot-fight coverage, and whether origin IPs are "
            "exposed."
        ),
        permissions=(
            "Create an API token scoped to the specific zone with "
            "`Zone:Read`, `Zone Settings:Read`, `Zone WAF:Read` and "
            "`SSL and Certificates:Read`. All read-only. Scope to one zone, not "
            "the whole account."
        ),
        config_template={
            "zone_id": "023e105f4ecef8ad9ca31a8372d0c353",
            "domain": "example.com",
        },
    ),
    "ticketing": ProviderSpec(
        id="ticketing",
        name="Ticketing (Jira / Linear)",
        category="code",
        value=(
            "Security-issue SLA compliance, change approval tickets linked to production "
            "releases, and incident post-mortem capture. Read-only."
        ),
        permissions=(
            "Jira Cloud: create an API token for a dedicated read-only account with "
            "`Browse Projects` on the audited projects. Linear: a personal API key with "
            "read access to the team. No write scope is required or requested."
        ),
        config_template={
            "provider": "jira",
            "base_url": "https://your-org.atlassian.net",
            "project": "SEC",
        },
    ),
    "hris": ProviderSpec(
        id="hris",
        name="HRIS (BambooHR / Rippling)",
        category="identity",
        value=(
            "Onboarding background-check completion, security-training completion, and "
            "offboarding access revocation within 24 hours of the end date. Read-only."
        ),
        permissions=(
            "BambooHR: an API key for a user with read-only access to the employee "
            "directory. Rippling: a read-only API token. The collector never writes a "
            "record."
        ),
        config_template={
            "provider": "bamboohr",
            "subdomain": "your-company",
        },
    ),
    "kubernetes": ProviderSpec(
        id="kubernetes",
        name="Kubernetes",
        category="kubernetes",
        value=(
            "Evaluates your manifests against cluster hardening baselines -- "
            "privileged containers, missing resource limits, hostPath mounts, "
            "root user, image provenance -- before anything is deployed."
        ),
        permissions=(
            "No credential required. Point the collector at a manifest path or a "
            "rendered Helm output; the evaluator is static. If you prefer live "
            "cluster reads, a ClusterRole with `get`, `list` on pods, "
            "deployments and namespaces is sufficient (read-only)."
        ),
        config_template={
            "manifest_path": "./deploy/k8s",
            "approved_registries": [],
        },
    ),
    "mdm": ProviderSpec(
        id="mdm",
        name="Mobile Device Management",
        category="mdm",
        value=(
            "Endpoint assurance: how many managed devices are encrypted, "
            "passcode-protected, and actually compliant versus enrolled-but-"
            "unmanaged."
        ),
        permissions=(
            "Jamf: an API account with read-only privileges on computers and "
            "mobile devices. Kandji: an API token with read scope. Intune: the "
            "same Graph permissions as Entra plus `DeviceManagementManagedDevices.Read.All`."
        ),
        config_template={
            "provider": "jamf",
            "base_url": "",
        },
    ),
    "database": ProviderSpec(
        id="database",
        name="Databases",
        category="database",
        value=(
            "Data-store posture: encryption at rest and in transit, "
            "authentication mode, public network exposure, and the three backup "
            "states auditors ask about."
        ),
        permissions=(
            "Use a read-only monitoring account. For PostgreSQL a role with "
            "`CONNECT` and `pg_read_all_settings` is enough; for MySQL, "
            "`SELECT` on `performance_schema` and `information_schema`. Never "
            "supply a user with DDL or write grants."
        ),
        config_template={
            "engine": "postgresql",
            "dsn": "",
            "instances": [],
        },
    ),
    "perimeter": ProviderSpec(
        id="perimeter",
        name="Internet Perimeter",
        category="network",
        value=(
            "External exposure and DNS hygiene for your own domain: "
            "SPF, DMARC, DKIM, CAA, dangling DNS records and certificate "
            "transparency exposure."
        ),
        permissions=(
            "No credential required. Public DNS and certificate-transparency "
            "lookups only, against the domain you nominate. This is the one "
            "source that works with zero setup."
        ),
        config_template={
            "domain": "example.com",
            "check_dmarc": True,
            "check_dnssec": True,
        },
    ),
}

PROVIDER_IDS: tuple = (
    "github", "aws", "gcp", "google_workspace", "azure", "entra", "okta",
    "cloudflare", "kubernetes", "mdm", "database", "cicd", "perimeter",
    "ticketing", "hris",
)

# ------------------------------------------------------- public config contract
# WHY THIS LIVES HERE
# `POST /clients/{id}/integrations` used to store the request's `config` dict
# verbatim and `GET` returned it verbatim. Nothing stopped -- or even noticed --
# an operator pasting a whole service-account JSON (private key included) into a
# "non-secret config" box, so the credential ended up in plaintext in the database
# and on screen, next to a Fernet-encrypted `secret` that was supposed to be the
# only place it lived. The catalogue already documents the exact non-secret shape
# (`config_template`), so the template is the allow-list: one source of truth for
# "what may be public about this integration".
#
# Matching is deliberately fuzzy-but-strict: keys are normalised (lower-cased,
# non-alphanumerics removed) and matched on SUBSTRING, so `credentials_json`,
# `credentialsJson`, `GCP_CREDENTIALS_JSON` and a nested
# `{"gcp": {"service_account_json": {...}}}` all trip the same gate. A blocklist
# of exact names would be one camelCase variant away from leaking again.

# Normalised key names that are known-benign even though they contain a token
# below. Every entry is justified:
#   *path / *file   -- a filesystem location, not the credential material
#   *email / *id    -- public identifiers printed in every cloud console
#   dsn             -- an allow-listed connection string for `database`, but it is
#                      password-redacted before storage (see `redact_dsn_password`)
_SAFE_CONFIG_KEYS: FrozenSet[str] = frozenset({
    "dsn",
    "credentialspath", "keypath", "credentialsfile",
    "serviceaccountemail",
    "accountid", "clientid", "tenantid", "subscriptionid", "projectid",
    "zoneid", "customerid", "externalid",
})

# Substrings that mark a key as secret-bearing. Ordered longest-first only for
# readability of the error message; membership is what matters.
SECRET_KEY_TOKENS: tuple = (
    "credentialsjson",
    "serviceaccountjson",
    "privatekeyid",
    "privatekey",
    "clientsecret",
    "accesskey",
    "sessiontoken",
    "password",
    "passphrase",
    "apikey",
    "authorization",
    "credentials",
    "secret",
    "token",
    "dsn",
)

# Keys the dispatcher reads as legacy aliases (`app/monitor_dispatch.py`), kept
# writable so a deployment that connected a provider before the catalogue existed
# does not break on upgrade. They are not secret-bearing.
_LEGACY_ALIASES: Dict[str, tuple] = {
    "github": ("organisation", "organization"),
    "aws": ("profile",),
    "gcp": ("project", "credentials_path", "key_path"),
    "google_workspace": ("primary_domain", "credentials_path", "key_path"),
    "workspace": ("workspace_domain", "credentials_path", "key_path"),
    "azure": ("application_id",),
    "entra": ("application_id",),
    "okta": ("url",),
    "cloudflare": ("zone",),
    "kubernetes": ("path",),
    "mdm": ("mdm_provider", "url"),
    "database": ("snapshot_path",),
    "cicd": ("organisation", "organization"),
    "perimeter": (),
}

# The legacy `workspace` alias is accepted by the credential endpoint but owns no
# catalogue entry; it shares the Google Workspace secret/config shape.
_ALIAS_OF: Dict[str, str] = {"workspace": "google_workspace"}


class PublicConfigError(ValueError):
    """A `config` dict that cannot be stored without exposing a plaintext secret."""

    def __init__(self, message: str, key: str = "", path: str = ""):
        super().__init__(message)
        self.key = key
        self.path = path


def _normalise_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def is_secret_key(name: str) -> bool:
    """True when a config key name looks like it carries credential material.

    Substring matching on a normalised name, so casing and separators cannot hide
    a secret (`clientSecret`, `client_secret`, `CLIENT-SECRET` are one key).
    """
    norm = _normalise_key(name)
    if not norm:
        return False
    if norm in _SAFE_CONFIG_KEYS:
        return False
    return any(token in norm for token in SECRET_KEY_TOKENS)


def config_allowlist(provider: str) -> FrozenSet[str]:
    """The non-secret keys a provider accepts in its public `config`.

    Derived from the documented `config_template` -- the JSON an operator is shown
    and asked to fill in -- plus that provider's legacy aliases. Nothing else is
    storable, so "what may be public" has exactly one definition.
    """
    key = (provider or "").strip().lower()
    spec = PROVIDER_SPECS.get(_ALIAS_OF.get(key, key))
    if spec is None:
        return frozenset()
    allowed = {str(k) for k in spec.config_template}
    allowed.update(_LEGACY_ALIASES.get(key, ()))
    allowed.update(_LEGACY_ALIASES.get(_ALIAS_OF.get(key, key), ()))
    return frozenset(allowed)


def _walk_secret_keys(value: Any, path: str = "") -> List[str]:
    """Every dotted path under `value` whose key looks secret-bearing."""
    found: List[str] = []
    if isinstance(value, dict):
        for raw_key, item in value.items():
            here = "%s.%s" % (path, raw_key) if path else str(raw_key)
            if is_secret_key(raw_key):
                found.append(here)
            found.extend(_walk_secret_keys(item, here))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            found.extend(_walk_secret_keys(item, "%s[%d]" % (path, index)))
    return found


_DSN_PASSWORD_RE = re.compile(r"^(?P<scheme>[a-zA-Z0-9+.\-]+://)(?P<user>[^:/@]*):(?P<pw>[^@/]*)@(?P<rest>.*)$")


def redact_dsn_password(dsn: str) -> Tuple[str, bool]:
    """`(dsn_without_password, had_password)`.

    A DSN is the one allow-listed config value that can embed a credential. The
    password is dropped before the DSN is stored, and the collector re-injects the
    separately-encrypted `secret` at dispatch time, so the plaintext password
    never sits in `integration_credentials.config`.
    """
    text = (dsn or "").strip()
    match = _DSN_PASSWORD_RE.match(text)
    if not match:
        return text, False
    if not match.group("pw"):
        # `user:@host` carries no password; leaving it alone is lossless.
        return text, False
    return "%s%s@%s" % (match.group("scheme"), match.group("user"), match.group("rest")), True


def inject_dsn_password(dsn: str, password: str) -> str:
    """Put `password` back into a DSN that was stored password-redacted."""
    text = (dsn or "").strip()
    password = password or ""
    if not (text and password) or "://" not in text:
        return text
    if _DSN_PASSWORD_RE.match(text):
        # A password is already present; the stored value wins.
        return text
    scheme, _, rest = text.partition("://")
    userinfo_end = rest.find("@")
    if userinfo_end < 0:
        return text
    userinfo, hostpart = rest[:userinfo_end], rest[userinfo_end + 1:]
    if ":" in userinfo:
        userinfo = userinfo.split(":", 1)[0]
    if not userinfo:
        return text
    return "%s://%s:%s@%s" % (scheme, userinfo, password, hostpart)


def strip_secret_config(provider: str, config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return the storable public config: allow-listed keys only, DSN redacted.

    Non-allow-listed *non-secret* keys are dropped rather than rejected: they are
    harmless noise from an operator-edited JSON box, and silently keeping them is
    what would let an undocumented key become a public field by accident.
    Secret-like keys are rejected earlier by `validate_public_config`, because
    quietly deleting a pasted private key would look like success.
    """
    allowed = config_allowlist(provider)
    cleaned: Dict[str, Any] = {}
    for raw_key, value in (config or {}).items():
        key = str(raw_key)
        if key not in allowed:
            continue
        if _normalise_key(key) == "dsn" and isinstance(value, str):
            cleaned[key], _ = redact_dsn_password(value)
        else:
            cleaned[key] = value
    return cleaned


def validate_public_config(provider: str, config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Enforce the public-config contract for one provider, or raise.

    Rejects (HTTP 400 at the router) any secret-bearing key found at any depth,
    naming the offending path so the operator can fix the form; returns the
    allow-listed, DSN-redacted dict that is safe to persist and to serve.
    """
    key = (provider or "").strip().lower()
    allowed = config_allowlist(key)
    if not allowed:
        raise PublicConfigError(
            "provider %r has no config contract, so no config can be stored"
            % (provider or ""), path="config")

    offending = _walk_secret_keys(config or {})
    if offending:
        raise PublicConfigError(
            "config must contain only non-secret public fields; found secret-like "
            "key(s) %s -- pass credential material in `secret` (it is encrypted) "
            "instead of `config` (it is stored and returned in plaintext). "
            "Allowed keys for %s: %s"
            % (", ".join(sorted(offending)), key, ", ".join(sorted(allowed))),
            key=sorted(offending)[0], path=sorted(offending)[0])

    return strip_secret_config(key, config)


# Order the catalogue for display: category order above, then by check count
# descending inside a category, so the highest-value provider is first.
_CATEGORY_RANK = {c: i for i, c in enumerate(CATEGORIES)}


def provider_spec(provider: str) -> Optional[ProviderSpec]:
    return PROVIDER_SPECS.get(provider)


def catalog_counts() -> Dict[str, int]:
    """Real check counts per source, derived from the YAML catalogues.

    Never hardcoded: `load_checks()` is the same loader the monitor run uses, so
    the number shown to an operator is the number that will actually execute.
    """
    counts: Dict[str, int] = {}
    for check in check_engine.load_checks():
        source = getattr(check, "source", "") or ""
        if source:
            counts[source] = counts.get(source, 0) + 1
    return counts


def _dispatched_sources() -> Dict[str, str]:
    """Which sources the monitor dispatcher can register, and on what variable.

    Runs the real `build_collectors_from_env()` with a sentinel value for each
    known configuration variable, so this reflects monitor.py rather than a list
    that could drift from it. The sentinel is only set if the variable is not
    already configured, so a read-only catalogue listing never clobbers a live
    deployment's own settings.
    """
    import os

    saved: Dict[str, Optional[str]] = {}
    for var in _CONFIG_ENV.values():
        saved[var] = os.environ.get(var)
        if not saved[var]:
            os.environ[var] = "catalog-probe"
    try:
        active = set(monitor.build_collectors_from_env().keys())
    finally:
        for var, value in saved.items():
            if value is None:
                os.environ.pop(var, None)
            else:
                os.environ[var] = value
    return {source: var for source, var in _CONFIG_ENV.items() if source in active}


def writable_providers() -> List[str]:
    """Providers that are both catalogued and actually dispatchable.

    This is the allow-list the credential endpoint should accept. Anything else
    is a silent-zero-evidence trap.
    """
    dispatched = _dispatched_sources()
    counts = catalog_counts()
    return [p for p in PROVIDER_IDS if p in counts and p in dispatched]


def build_catalog(connected: Optional[Dict[str, Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """The full catalogue, with live counts and per-client connection state.

    `connected` maps provider id -> {"last_used_at": str|None, "config": {...}} for
    the client in question. Absent means "no client selected", which is reported
    as connected=false rather than being faked.
    """
    connected = connected or {}
    counts = catalog_counts()
    dispatched = _dispatched_sources()

    rows: List[Dict[str, Any]] = []
    for provider_id in PROVIDER_IDS:
        spec = PROVIDER_SPECS[provider_id]
        state = connected.get(provider_id) or {}
        is_connected = bool(state)
        rows.append({
            "id": spec.id,
            "name": spec.name,
            "category": spec.category,
            # Derived, never written down. 0 would mean the YAML catalogue is
            # missing, which is itself worth seeing rather than hiding.
            "check_count": counts.get(spec.id, 0),
            "value": spec.value,
            "permissions": spec.permissions,
            # A dict, not a JSON string blob: the UI renders it as editable JSON
            # and a string would have to be parsed again on the client.
            "config_template": dict(spec.config_template),
            # The exact non-secret keys this provider accepts. Published so the
            # screen can show them and so a rejected config names a shape the
            # operator can actually satisfy, instead of an opaque 400.
            "config_allowlist": sorted(config_allowlist(spec.id)),
            "config_env": spec.config_env,
            "collector_available": spec.id in dispatched,
            "connected": is_connected,
            "last_used_at": state.get("last_used_at"),
            # Three separate facts, so "connected" never has to imply "working".
            # A provider that answered ten minutes ago and one that timed out ten
            # minutes ago used to look identical.
            "last_attempted_at": state.get("last_attempted_at"),
            "last_success_at": state.get("last_success_at"),
            "last_error_at": state.get("last_error_at"),
            "last_error": state.get("last_error") or "",
            "config": strip_secret_config(spec.id, state.get("config")) or None,
            # Explicit, so the screen never has to say "No opinion" about a
            # provider it does not actually cover.
            "status": (
                "error" if state.get("last_error_at") and (
                    not state.get("last_success_at")
                    or state.get("last_error_at") >= state.get("last_success_at")
                ) else "ok" if state.get("last_success_at") else (
                    "pending" if state.get("last_attempted_at") else (
                        "connected" if is_connected else "awaiting_source"
                    )
                )
            ),
        })

    rows.sort(key=lambda r: (
        _CATEGORY_RANK.get(r["category"], len(CATEGORIES)),
        -r["check_count"],
        r["name"],
    ))
    return rows
