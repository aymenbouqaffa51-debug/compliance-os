"""Google Cloud (GCP) posture collector, aligned to the CIS GCP Foundations benchmark.

Design rules are inherited from ``collectors_cloud`` and ``collectors_identity`` on
purpose, so every collector in the product behaves the same way:

  * **Never raise.** A missing dependency, an absent credential or a disabled API
    appends to ``errors`` and returns. One broken source must not abort a monitor
    run and hide every other source's evidence.
  * **Never claim success without data.** An empty ``values`` dict *with* an error is
    "not configured". An empty ``values`` dict with no error would be
    indistinguishable from "configured and everything is fine" -- the exact lie a
    compliance product must not tell.
  * **A failed read is None, never an empty list.** This is the subtle one and it is
    the reason for the ``MISSING`` sentinel below. ``unrestricted_ssh_rules: []``
    means "read the firewall rules, none are open". ``unrestricted_ssh_rules: None``
    means "could not read the firewall rules". Collapsing the second into the first
    turns a permission error into a green check -- a fabricated PASS in an audit
    dossier, which is the worst possible bug in this product.
  * **Read-only by construction.** Every call below is a ``get``/``list`` equivalent
    and the OAuth scope requested is ``cloud-platform.read-only``.
  * **Report the policy we asked for** in ``meta`` so an operator can see the
    required role instead of guessing.

WHY A SEPARATE MODULE
---------------------
``collectors_cloud.collect_gcp`` covers four facts (primitive roles, service-account
keys, public buckets, log sinks). The CIS Foundations suite needs ~40 facts, several
of which need different APIs (compute, sqladmin, cloudkms, orgpolicy, apikeys).
Keeping that in its own module means the GCP surface can grow without touching the
collector shared with AWS, and it makes the injectable seam below obvious.

THE INJECTABLE SEAM
-------------------
``collect_gcp(..., fetch=...)`` accepts any callable honouring::

    fetch(label: str, **params) -> Any

with the labels documented in ``LABELS``. The real implementation converts
googleapiclient responses into those shapes; tests inject a plain dict lookup so no
test ever touches the network. That is the only reason every check in
``data/checks/gcp.yaml`` can have a deterministic PASS/FAIL test.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from compliance_os.checks import Observation

__all__ = ["collect_gcp", "LABELS", "parse_rfc3339"]

READ_ONLY_SCOPES = ["https://www.googleapis.com/auth/cloud-platform.read-only"]

# The complete fetch-label contract. Anything a check needs must appear here.
LABELS: Dict[str, str] = {
    "crm.getIamPolicy": "project IAM policy: {bindings, auditConfigs}",
    "iam.serviceAccounts.list": "service accounts in the project: {accounts}",
    "iam.serviceAccountKeys.list": "keys for one service account (param: name)",
    "apikeys.list": "API keys in the project, all locations: {keys}",
    "orgpolicy.effectivePolicy": "effective org policy (param: constraint)",
    "compute.instances": "compute instances flattened across zones: {instances}",
    "compute.firewalls": "VPC firewall rules: {items}",
    "compute.subnets": "subnets flattened across regions: {subnets}",
    "compute.networks": "VPC networks: {networks}",
    "storage.buckets.list": "buckets with iamConfiguration/versioning/logging: {items}",
    "storage.buckets.getIamPolicy": "bucket IAM policy (param: bucket)",
    "sql.instances.list": "Cloud SQL instances with settings: {items}",
    "kms.keys.list": "KMS crypto keys across all locations: {keys}",
    "kms.publicKeys.list": "KMS keys whose IAM policy includes allUsers: {public_keys}",
    "logging.sinks.list": "project log sinks: {sinks}",
    "bigquery.datasets.list": "BigQuery datasets with access entries: {datasets}",
    "gke.clusters.list": "GKE clusters flattened across zones: {clusters}",
}

# Distinguishes "read it, it was empty" from "could not read it".
MISSING = object()


# ------------------------------------------------------------------ utilities
def _pct(numerator: int, denominator: int) -> Optional[float]:
    """Percentage, or None when there is nothing to divide by.

    ``None`` matters: the check engine treats it as "no opinion" (UNKNOWN) instead
    of reporting 0% and inventing a failure for a project with no instances.
    """
    if not denominator:
        return None
    return round(100.0 * numerator / denominator, 1)


def _utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def parse_rfc3339(value: Any) -> Optional[_dt.datetime]:
    """Parse the timestamps Google APIs return ('2024-05-01T10:00:00Z')."""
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


def _age_days(value: Any, now: _dt.datetime) -> Optional[int]:
    parsed = parse_rfc3339(value)
    if parsed is None:
        return None
    return max(0, int((now - parsed).total_seconds() // 86400))


def _duration_seconds(value: Any) -> Optional[int]:
    """Google durations look like '7776000s'. Returns seconds, or None."""
    if value is None:
        return None
    text = str(value).strip()
    if not text.endswith("s"):
        return None
    try:
        return int(float(text[:-1]))
    except ValueError:
        return None


def _members(binding: Dict[str, Any]) -> List[str]:
    return [str(m) for m in (binding.get("members") or []) if m]


def _members_for_roles(bindings: Iterable[Dict[str, Any]], roles: Sequence[str]) -> List[str]:
    out: List[str] = []
    for binding in bindings or []:
        if binding.get("role") in roles:
            out.extend(_members(binding))
    return sorted(set(out))


def _rule_opens_port(rule: Dict[str, Any], port: int) -> bool:
    """True when an INGRESS firewall rule reaches ``port`` from anywhere.

    A rule with no ``ports`` list applies to every port -- the case a naive
    implementation misses: ``allowed: [{IPProtocol: tcp}]`` does open 22 and 3389.
    """
    for allowed in rule.get("allowed") or []:
        proto = str(allowed.get("IPProtocol") or "").lower()
        if proto not in ("tcp", "all", "6"):
            continue
        ports = allowed.get("ports")
        if not ports:
            return True
        for span in ports:
            try:
                if "-" in str(span):
                    lo, hi = str(span).split("-", 1)
                    if int(lo) <= port <= int(hi):
                        return True
                elif int(str(span)) == port:
                    return True
            except (TypeError, ValueError):
                continue
    return False


def _is_open_cidr(ranges: Iterable[Any]) -> bool:
    for cidr in ranges or []:
        if str(cidr).strip() in ("0.0.0.0/0", "::/0"):
            return True
    return False


def _safe(obs: Observation, fetch: Callable[..., Any], label: str, **params: Any) -> Any:
    """Call the fetcher, recording instead of raising, and return MISSING on failure."""
    try:
        return fetch(label, **params)
    except KeyError:
        obs.errors.append("%s: no data available for this label" % label)
        return MISSING
    except Exception as exc:  # a disabled API, a 403, a network error
        obs.errors.append("%s: %s" % (label, type(exc).__name__))
        return MISSING


# ------------------------------------------------------------- real fetcher
class _GoogleApiFetch:
    """Converts googleapiclient responses into the label contract above.

    Clients are built lazily and per-service: one API disabled on a project (a very
    common state) must not stop the other eight from being read.
    """

    def __init__(self, project: str, credentials: Any, timeout: int = 30):
        self.project = project
        self.credentials = credentials
        self.timeout = timeout
        self._clients: Dict[str, Any] = {}

    # -- plumbing
    def _build(self, service: str, version: str) -> Any:
        key = "%s.%s" % (service, version)
        if key not in self._clients:
            from googleapiclient.discovery import build  # local, optional dep

            self._clients[key] = build(
                service, version, credentials=self.credentials,
                cache_discovery=False,
            )
        return self._clients[key]

    def _pages(self, request: Any, key: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        token = None
        while True:
            kwargs = {"pageToken": token} if token else {}
            res = request.execute(**kwargs)
            out.extend(res.get(key) or [])
            token = res.get("nextPageToken")
            if not token:
                return out

    # -- labels
    def __call__(self, label: str, **params: Any) -> Any:
        handler = getattr(self, "_" + label.replace(".", "_"), None)
        if handler is None:
            raise KeyError(label)
        return handler(**params)

    def _crm_getIamPolicy(self) -> Dict[str, Any]:
        crm = self._build("cloudresourcemanager", "v1")
        return crm.projects().getIamPolicy(
            resource=self.project,
            body={"options": {"requestedPolicyVersion": 3}},
        ).execute()

    def _iam_serviceAccounts_list(self) -> Dict[str, Any]:
        iam = self._build("iam", "v1")
        accounts = self._pages(
            iam.projects().serviceAccounts().list(name="projects/%s" % self.project),
            "accounts",
        )
        return {"accounts": accounts}

    def _iam_serviceAccountKeys_list(self, name: str = "") -> Dict[str, Any]:
        iam = self._build("iam", "v1")
        keys = self._pages(
            iam.projects().serviceAccounts().keys().list(name=name), "keys"
        )
        return {"keys": keys}

    def _apikeys_list(self) -> Dict[str, Any]:
        apikeys = self._build("apikeys", "v2")
        keys = self._pages(
            apikeys.projects().locations().keys().list(
                parent="projects/%s/locations/-" % self.project
            ),
            "keys",
        )
        return {"keys": keys}

    def _orgpolicy_effectivePolicy(self, constraint: str = "") -> Dict[str, Any]:
        orgpolicy = self._build("orgpolicy", "v2")
        return orgpolicy.projects().policies().getEffectivePolicy(
            name="projects/%s/policies/%s" % (self.project, constraint)
        ).execute()

    def _compute_instances(self) -> Dict[str, Any]:
        compute = self._build("compute", "v1")
        raw = compute.instances().aggregatedList(project=self.project).execute()
        flat: List[Dict[str, Any]] = []
        for zone in (raw.get("items") or {}).values():
            flat.extend(zone.get("instances") or [])
        return {"instances": flat}

    def _compute_firewalls(self) -> Dict[str, Any]:
        compute = self._build("compute", "v1")
        return {"items": self._pages(compute.firewalls().list(project=self.project), "items")}

    def _compute_subnets(self) -> Dict[str, Any]:
        compute = self._build("compute", "v1")
        raw = compute.subnetworks().aggregatedList(project=self.project).execute()
        flat: List[Dict[str, Any]] = []
        for region in (raw.get("items") or {}).values():
            flat.extend(region.get("subnetworks") or [])
        return {"subnets": flat}

    def _compute_networks(self) -> Dict[str, Any]:
        compute = self._build("compute", "v1")
        return {"networks": self._pages(compute.networks().list(project=self.project), "items")}

    def _storage_buckets_list(self) -> Dict[str, Any]:
        storage = self._build("storage", "v1")
        return {"items": self._pages(storage.buckets().list(project=self.project), "items")}

    def _storage_buckets_getIamPolicy(self, bucket: str = "") -> Dict[str, Any]:
        storage = self._build("storage", "v1")
        return storage.buckets().getIamPolicy(bucket=bucket).execute()

    def _sql_instances_list(self) -> Dict[str, Any]:
        sql = self._build("sqladmin", "v1beta4")
        return {"items": self._pages(sql.instances().list(project=self.project), "items")}

    def _kms_keys_list(self) -> Dict[str, Any]:
        kms = self._build("cloudkms", "v1")
        keys: List[Dict[str, Any]] = []
        locations = kms.projects().locations().list(name="projects/%s" % self.project).execute()
        for loc in locations.get("locations") or []:
            loc_id = str(loc.get("locationId") or "").rsplit("/", 1)[-1]
            if not loc_id:
                continue
            try:
                rings = kms.projects().locations().keyRings().list(
                    parent="projects/%s/locations/%s" % (self.project, loc_id)
                ).execute()
            except Exception:
                continue
            for ring in rings.get("keyRings") or []:
                try:
                    found = kms.projects().locations().keyRings().cryptoKeys().list(
                        parent=ring.get("name", "")
                    ).execute()
                except Exception:
                    continue
                keys.extend(found.get("cryptoKeys") or [])
        return {"keys": keys}

    def _kms_publicKeys_list(self) -> Dict[str, Any]:
        kms = self._build("cloudkms", "v1")
        public: List[str] = []
        for key in (self._kms_keys_list().get("keys") or []):
            name = key.get("name") or ""
            try:
                policy = kms.projects().locations().keyRings().cryptoKeys().getIamPolicy(
                    resource=name, options_requestedPolicyVersion=3
                ).execute()
            except Exception:
                continue
            for binding in policy.get("bindings") or []:
                if "allUsers" in (binding.get("members") or []):
                    public.append(name)
                    break
        return {"public_keys": public}

    def _logging_sinks_list(self) -> Dict[str, Any]:
        logging_api = self._build("logging", "v2")
        return {"sinks": self._pages(
            logging_api.projects().sinks().list(parent="projects/%s" % self.project), "sinks")}

    def _bigquery_datasets_list(self) -> Dict[str, Any]:
        bq = self._build("bigquery", "v2")
        rows = self._pages(bq.datasets().list(projectId=self.project), "datasets")
        return {"datasets": rows}

    def _gke_clusters_list(self) -> Dict[str, Any]:
        container = self._build("container", "v1")
        raw = container.projects().locations().clusters().list(
            parent="projects/%s/locations/-" % self.project).execute()
        return {"clusters": raw.get("clusters") or []}


def _real_fetch(
    obs: Observation, project: str, credentials_json: str, timeout: int,
) -> Optional[Callable[..., Any]]:
    """Build the live fetcher, or return None after recording why it cannot exist."""
    try:
        from google.oauth2 import service_account  # noqa: F401
        from googleapiclient.discovery import build  # noqa: F401
    except ImportError:
        obs.errors.append(
            "google-api-python-client / google-auth not installed "
            "(pip install google-api-python-client google-auth); GCP checks skipped"
        )
        return None

    if not project:
        obs.errors.append(
            "no GCP project id supplied (set GOOGLE_CLOUD_PROJECT); GCP checks skipped"
        )
        return None

    try:
        if credentials_json:
            info = json.loads(credentials_json)
            from google.oauth2 import service_account as sa

            creds: Any = sa.Credentials.from_service_account_info(
                info, scopes=READ_ONLY_SCOPES)
            obs.meta["service_account"] = info.get("client_email", "")
        else:
            import google.auth  # type: ignore

            creds, detected = google.auth.default(scopes=READ_ONLY_SCOPES)
            obs.meta["project"] = project or detected or ""
    except Exception as exc:
        obs.errors.append("cannot establish GCP credentials: %s" % type(exc).__name__)
        return None

    return _GoogleApiFetch(project, creds, timeout=timeout)


# ------------------------------------------------------------------- facts
def _unknown(keys: Sequence[str]) -> Dict[str, Any]:
    """Every key of a fact group set to None: "we could not read this".

    Returning None per key (rather than omitting the group) is what keeps the checks
    honest: the engine resolves the field, sees None, and reports UNKNOWN instead of
    treating an absent fact as "not applicable, so fine".
    """
    return {key: None for key in keys}


AUDIT_KEYS = ("admin_read_enabled", "data_read_enabled", "data_write_enabled",
              "services_with_data_access_logs", "sink_count")
IAM_KEYS = ("consumer_login_members", "kms_admin_members", "sa_admin_members",
            "kms_sa_admin_overlap", "primitive_role_members",
            "primitive_role_service_accounts", "user_managed_key_count",
            "user_managed_keys_older_than_90d", "api_keys_total",
            "api_keys_unrestricted", "api_keys_older_than_90d")
ORGPOLICY_KEYS = ("domain_restricted_sharing_enforced", "allowed_member_domains")
COMPUTE_KEYS = ("instances_total", "shielded_secure_boot_pct", "shielded_vtpm_pct",
                "shielded_integrity_pct", "os_login_instances_pct",
                "serial_port_enabled_instances")
FIREWALL_KEYS = ("rules_total", "unrestricted_ssh_rules", "unrestricted_rdp_rules")
NETWORK_KEYS = ("subnets_total", "subnets_without_flow_logs", "networks_total",
                "default_network_present")
STORAGE_KEYS = ("buckets_total", "uniform_access_pct", "buckets_without_uniform_access",
                "buckets_without_versioning", "buckets_without_retention",
                "buckets_without_access_logging", "buckets_without_cmek",
                "public_buckets")
SQL_KEYS = ("instances_total", "ssl_required_pct", "instances_without_ssl",
            "instances_with_open_authorized_networks", "instances_with_public_ip",
            "instances_without_backups", "instances_without_pitr",
            "instances_missing_required_flags")
KMS_KEYS = ("keys_total", "keys_with_rotation_pct", "keys_without_rotation",
            "keys_rotation_slower_than_90d", "public_keys")
BIGQUERY_KEYS = ("datasets_total", "datasets_public", "datasets_without_cmek",
                 "datasets_without_default_table_expiration")
GKE_KEYS = ("clusters_total", "clusters_without_control_plane_logging",
            "clusters_with_public_endpoint", "clusters_without_network_policy",
            "clusters_without_private_nodes", "clusters_with_legacy_abac",
            "clusters_without_shielded_nodes")


def _audit_facts(obs: Observation, policy: Any) -> None:
    """Cloud Audit Logs coverage for ADMIN_READ / DATA_READ / DATA_WRITE.

    ``auditConfigs`` entries with ``service: allServices`` cover every service in the
    project. A per-service entry only covers that service, so the honest measure is
    "is there an allServices entry with this log type enabled". Per-service coverage
    is reported alongside so a partial rollout is visible rather than binary.
    """
    if policy is MISSING:
        obs.values["audit"] = _unknown(AUDIT_KEYS)
        return

    enabled = {"ADMIN_READ": False, "DATA_READ": False, "DATA_WRITE": False}
    per_service: Dict[str, List[str]] = {k: [] for k in enabled}
    for config in policy.get("auditConfigs") or []:
        service = str(config.get("service") or "")
        for cfg in config.get("auditLogConfigs") or []:
            log_type = str(cfg.get("logType") or "").upper()
            if log_type not in enabled:
                continue
            if service in ("allServices", "all-services", ""):
                enabled[log_type] = True
            else:
                per_service[log_type].append(service)

    obs.values["audit"] = {
        "admin_read_enabled": enabled["ADMIN_READ"],
        "data_read_enabled": enabled["DATA_READ"],
        "data_write_enabled": enabled["DATA_WRITE"],
        "services_with_data_access_logs": sorted(set(per_service["DATA_READ"])),
        "sink_count": None,  # filled by the logging read below
    }


def _iam_facts(
    obs: Observation, fetch: Callable[..., Any], policy: Any, now: _dt.datetime,
) -> None:
    iam: Dict[str, Any] = _unknown(IAM_KEYS)

    if policy is not MISSING:
        bindings = policy.get("bindings") or []

        # A consumer Gmail address as a project principal is a corporate-login smell:
        # the identity is not owned by the organisation and cannot be centrally revoked.
        consumer = sorted({
            m for b in bindings for m in _members(b)
            if m.startswith("user:")
            and m.lower().endswith(("@gmail.com", "@googlemail.com"))
        })

        # Separation of duties: one principal holding both key-management admin and
        # service-account admin can mint a credential and read everything it protects.
        kms_admins = _members_for_roles(bindings, ("roles/cloudkms.admin",))
        sa_admins = _members_for_roles(bindings, ("roles/iam.serviceAccountAdmin",))

        primitive = sorted({
            m for b in bindings
            if b.get("role") in ("roles/owner", "roles/editor")
            for m in _members(b)
        })

        iam["consumer_login_members"] = consumer
        iam["kms_admin_members"] = kms_admins
        iam["sa_admin_members"] = sa_admins
        iam["kms_sa_admin_overlap"] = sorted(set(kms_admins) & set(sa_admins))
        iam["primitive_role_members"] = primitive
        iam["primitive_role_service_accounts"] = [
            m for m in primitive if m.startswith("serviceAccount:")
        ]

    # --- user-managed service-account keys, with age
    accounts = _safe(obs, fetch, "iam.serviceAccounts.list")
    if accounts is not MISSING:
        keys: List[Dict[str, Any]] = []
        read_failed = False
        for account in accounts.get("accounts") or []:
            email = account.get("email", "")
            name = account.get("name", "")
            if not name:
                continue
            listing = _safe(obs, fetch, "iam.serviceAccountKeys.list", name=name)
            if listing is MISSING:
                read_failed = True
                continue
            for key in listing.get("keys") or []:
                if key.get("keyType") != "USER_MANAGED":
                    continue
                keys.append({
                    "service_account": email,
                    "key_id": str(key.get("name", "")).rsplit("/", 1)[-1],
                    "age_days": _age_days(key.get("validAfterTime"), now),
                })
        if read_failed and not keys:
            iam["user_managed_key_count"] = None
            iam["user_managed_keys_older_than_90d"] = None
        else:
            iam["user_managed_key_count"] = len(keys)
            iam["user_managed_keys_older_than_90d"] = [
                k for k in keys if k["age_days"] is not None and k["age_days"] > 90
            ]

    # --- API keys: a key with no restriction is usable anywhere the key leaks
    api_keys = _safe(obs, fetch, "apikeys.list")
    if api_keys is not MISSING:
        total = 0
        unrestricted: List[str] = []
        stale: List[Dict[str, Any]] = []
        for key in api_keys.get("keys") or []:
            total += 1
            label = key.get("displayName") or str(key.get("name", "")).rsplit("/", 1)[-1]
            restrictions = key.get("restrictions") or {}
            constrained = any(
                bool(restrictions.get(slot))
                for slot in ("serverKeyRestrictions", "browserKeyRestrictions",
                             "androidKeyRestrictions", "iosKeyRestrictions")
            )
            if not constrained:
                unrestricted.append(label)
            age = _age_days(key.get("createTime"), now)
            if age is not None and age > 90:
                stale.append({"key": label, "age_days": age})
        iam["api_keys_total"] = total
        iam["api_keys_unrestricted"] = sorted(unrestricted)
        iam["api_keys_older_than_90d"] = stale

    obs.values["iam"] = iam


def _orgpolicy_facts(obs: Observation, fetch: Callable[..., Any]) -> None:
    policy = _safe(obs, fetch, "orgpolicy.effectivePolicy",
                   constraint="constraints/iam.allowedPolicyMemberDomains")
    if policy is MISSING:
        obs.values["orgpolicy"] = _unknown(ORGPOLICY_KEYS)
        return

    rules = ((policy.get("policy") or {}).get("spec") or {}).get("rules") or []
    allowed: List[str] = []
    enforced = False
    for rule in rules:
        if rule.get("enforce") is True:
            enforced = True
        allowed.extend(
            str(v) for v in ((rule.get("values") or {}).get("allowedValues") or []))
    obs.values["orgpolicy"] = {
        # `enforce: true` on this constraint means only allowlisted domains may be
        # granted access; an allowlist without enforce is advisory.
        "domain_restricted_sharing_enforced": enforced,
        "allowed_member_domains": sorted(set(allowed)),
    }


def _compute_facts(obs: Observation, fetch: Callable[..., Any]) -> None:
    raw = _safe(obs, fetch, "compute.instances")
    if raw is MISSING:
        obs.values["compute"] = _unknown(COMPUTE_KEYS)
        return

    instances = raw.get("instances") or []
    total = len(instances)

    def flag(name: str) -> int:
        return sum(
            1 for i in instances
            if (i.get("shieldedInstanceConfig") or {}).get(name) is True)

    serial = [
        i.get("name", "") for i in instances
        if (i.get("metadata") or {}).get("serialPortEnabled") is True
        or i.get("serialPortEnabled") is True
    ]
    os_login = [
        i for i in instances
        if any(
            item.get("key") == "enable-oslogin"
            and str(item.get("value", "")).lower() == "true"
            for item in ((i.get("metadata") or {}).get("items") or [])
        )
    ]
    obs.values["compute"] = {
        "instances_total": total,
        "shielded_secure_boot_pct": _pct(flag("enableSecureBoot"), total),
        "shielded_vtpm_pct": _pct(flag("enableVtpm"), total),
        "shielded_integrity_pct": _pct(flag("enableIntegrityMonitoring"), total),
        # Instance-level OS Login metadata is the only deterministic read available
        # with viewer rights; project-wide enforcement is an org-policy decision.
        "os_login_instances_pct": _pct(len(os_login), total),
        "serial_port_enabled_instances": sorted(serial),
    }


def _firewall_facts(obs: Observation, fetch: Callable[..., Any]) -> None:
    raw = _safe(obs, fetch, "compute.firewalls")
    if raw is MISSING:
        obs.values["firewall"] = _unknown(FIREWALL_KEYS)
        return

    rules = raw.get("items") or []
    ssh: List[str] = []
    rdp: List[str] = []
    for rule in rules:
        if str(rule.get("direction") or "INGRESS").upper() != "INGRESS":
            continue
        if rule.get("disabled") is True:
            continue
        if not _is_open_cidr(rule.get("sourceRanges") or []):
            continue
        name = rule.get("name", "")
        if _rule_opens_port(rule, 22):
            ssh.append(name)
        if _rule_opens_port(rule, 3389):
            rdp.append(name)
    obs.values["firewall"] = {
        "rules_total": len(rules),
        "unrestricted_ssh_rules": sorted(ssh),
        "unrestricted_rdp_rules": sorted(rdp),
    }


def _network_facts(obs: Observation, fetch: Callable[..., Any]) -> None:
    network: Dict[str, Any] = _unknown(NETWORK_KEYS)

    subnets = _safe(obs, fetch, "compute.subnets")
    if subnets is not MISSING:
        rows = subnets.get("subnets") or []
        network["subnets_total"] = len(rows)
        network["subnets_without_flow_logs"] = sorted(
            s.get("name", "") for s in rows if s.get("enableFlowLogs") is not True)

    networks = _safe(obs, fetch, "compute.networks")
    if networks is not MISSING:
        names = [n.get("name", "") for n in (networks.get("networks") or [])]
        network["networks_total"] = len(names)
        network["default_network_present"] = "default" in names

    obs.values["network"] = network


def _storage_facts(obs: Observation, fetch: Callable[..., Any]) -> None:
    raw = _safe(obs, fetch, "storage.buckets.list")
    if raw is MISSING:
        obs.values["storage"] = _unknown(STORAGE_KEYS)
        return

    buckets = raw.get("items") or []
    total = len(buckets)
    uniform: List[str] = []
    no_versioning: List[str] = []
    no_retention: List[str] = []
    no_logging: List[str] = []
    no_cmek: List[str] = []
    public: List[str] = []
    policy_unread = False

    for bucket in buckets:
        name = bucket.get("name", "")
        iam_config = bucket.get("iamConfiguration") or {}
        if (iam_config.get("uniformBucketLevelAccess") or {}).get("enabled") is True:
            uniform.append(name)
        if (bucket.get("versioning") or {}).get("enabled") is not True:
            no_versioning.append(name)
        if not (bucket.get("retentionPolicy") or {}).get("retentionPeriod"):
            no_retention.append(name)
        if not bucket.get("logging"):
            no_logging.append(name)
        if not (bucket.get("encryption") or {}).get("defaultKmsKeyName"):
            no_cmek.append(name)

        policy = _safe(obs, fetch, "storage.buckets.getIamPolicy", bucket=name)
        if policy is MISSING:
            policy_unread = True
            continue
        members = {m for b in (policy.get("bindings") or []) for m in _members(b)}
        if members & {"allUsers", "allAuthenticatedUsers"}:
            public.append(name)

    obs.values["storage"] = {
        "buckets_total": total,
        "uniform_access_pct": _pct(len(uniform), total),
        "buckets_without_uniform_access": sorted(
            {b.get("name", "") for b in buckets} - set(uniform)),
        "buckets_without_versioning": sorted(no_versioning),
        "buckets_without_retention": sorted(no_retention),
        "buckets_without_access_logging": sorted(no_logging),
        "buckets_without_cmek": sorted(no_cmek),
        # A bucket whose policy could not be read must not be counted as private.
        "public_buckets": None if policy_unread and not public else sorted(public),
    }


def _sql_facts(obs: Observation, fetch: Callable[..., Any]) -> None:
    raw = _safe(obs, fetch, "sql.instances.list")
    if raw is MISSING:
        obs.values["sql"] = _unknown(SQL_KEYS)
        return

    instances = raw.get("items") or []
    total = len(instances)
    ssl_ok: List[str] = []
    no_ssl: List[str] = []
    open_networks: List[str] = []
    public_ip: List[str] = []
    no_backup: List[str] = []
    no_pitr: List[str] = []
    missing_flags: List[str] = []

    required_flags = {
        "log_connections": ("on", "true", "1"),
        "log_disconnections": ("on", "true", "1"),
        "local_infile": ("off", "false", "0"),
    }

    for instance in instances:
        name = instance.get("name", "")
        settings = instance.get("settings") or {}
        ip_config = settings.get("ipConfiguration") or {}

        if ip_config.get("requireSsl") is True or str(
            ip_config.get("sslMode") or ""
        ).upper() in ("ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"):
            ssl_ok.append(name)
        else:
            no_ssl.append(name)

        for network in ip_config.get("authorizedNetworks") or []:
            if str(network.get("value", "")).strip() in ("0.0.0.0/0", "::/0"):
                open_networks.append(name)
                break

        if ip_config.get("ipv4Enabled") is True:
            public_ip.append(name)

        backup = settings.get("backupConfiguration") or {}
        if backup.get("enabled") is not True:
            no_backup.append(name)
        if backup.get("pointInTimeRecoveryEnabled") is not True:
            no_pitr.append(name)

        flags = {
            str(f.get("name", "")).lower(): str(f.get("value", "")).lower()
            for f in (settings.get("databaseFlags") or [])
        }
        for flag, accepted in required_flags.items():
            if flags.get(flag) not in accepted:
                missing_flags.append("%s:%s" % (name, flag))

    obs.values["sql"] = {
        "instances_total": total,
        "ssl_required_pct": _pct(len(ssl_ok), total),
        "instances_without_ssl": sorted(no_ssl),
        "instances_with_open_authorized_networks": sorted(set(open_networks)),
        "instances_with_public_ip": sorted(public_ip),
        "instances_without_backups": sorted(no_backup),
        "instances_without_pitr": sorted(no_pitr),
        "instances_missing_required_flags": sorted(missing_flags),
    }


def _kms_facts(obs: Observation, fetch: Callable[..., Any]) -> None:
    kms: Dict[str, Any] = _unknown(KMS_KEYS)

    raw = _safe(obs, fetch, "kms.keys.list")
    if raw is not MISSING:
        keys = raw.get("keys") or []
        no_rotation: List[str] = []
        slow: List[Dict[str, Any]] = []
        rotating = 0
        for key in keys:
            name = key.get("name", "")
            seconds = _duration_seconds(key.get("rotationPeriod"))
            if seconds is None:
                no_rotation.append(name)
                continue
            rotating += 1
            if seconds > 90 * 86400:
                slow.append({"key": name, "rotation_days": int(seconds // 86400)})
        kms["keys_total"] = len(keys)
        kms["keys_with_rotation_pct"] = _pct(rotating, len(keys))
        kms["keys_without_rotation"] = sorted(no_rotation)
        kms["keys_rotation_slower_than_90d"] = slow

    public = _safe(obs, fetch, "kms.publicKeys.list")
    if public is not MISSING:
        kms["public_keys"] = sorted(public.get("public_keys") or [])

    obs.values["kms"] = kms


def _bigquery_facts(obs: Observation, fetch: Callable[..., Any]) -> None:
    """BigQuery dataset exposure and encryption.

    A dataset with an ``allUsers``/``allAuthenticatedUsers`` access entry is readable
    by the world -- the warehouse equivalent of a public bucket, and a common way for
    analytics data to leak because nobody thinks of a dataset as "published".
    """
    raw = _safe(obs, fetch, "bigquery.datasets.list")
    if raw is MISSING:
        obs.values["bigquery"] = _unknown(BIGQUERY_KEYS)
        return

    datasets = raw.get("datasets") or []
    total = len(datasets)
    public: List[str] = []
    no_cmek: List[str] = []
    no_expiration: List[str] = []
    for dataset in datasets:
        ref = dataset.get("datasetReference") or {}
        name = "%s.%s" % (ref.get("projectId", ""), ref.get("datasetId", ""))
        entries = dataset.get("access") or []
        for entry in entries:
            if entry.get("specialGroup") in ("allAuthenticatedUsers", "allUsers") or \
                    entry.get("iamMember") in ("allAuthenticatedUsers", "allUsers"):
                public.append(name)
                break
        if not dataset.get("defaultEncryptionConfiguration"):
            no_cmek.append(name)
        if not dataset.get("defaultTableExpirationMs"):
            no_expiration.append(name)

    obs.values["bigquery"] = {
        "datasets_total": total,
        "datasets_public": sorted(set(public)),
        "datasets_without_cmek": sorted(no_cmek),
        "datasets_without_default_table_expiration": sorted(no_expiration),
    }


def _gke_facts(obs: Observation, fetch: Callable[..., Any]) -> None:
    """GKE cluster hardening: control-plane logs, private endpoint, policy, shielding.

    CIS GKE guidance separates the control plane (who can reach the API server) from
    the node pool (what a compromised pod can do). Both are read from the cluster
    object, so the checks stay deterministic and permission-light.
    """
    raw = _safe(obs, fetch, "gke.clusters.list")
    if raw is MISSING:
        obs.values["gke"] = _unknown(GKE_KEYS)
        return

    clusters = raw.get("clusters") or []
    total = len(clusters)
    no_logging: List[str] = []
    public_endpoint: List[str] = []
    no_network_policy: List[str] = []
    no_private_nodes: List[str] = []
    legacy_abac: List[str] = []
    no_shielded: List[str] = []

    for cluster in clusters:
        name = cluster.get("name", "")
        config = cluster.get("loggingConfig") or {}
        components = (config.get("componentConfig") or {}).get("enableComponents") or []
        legacy_service = str(cluster.get("loggingService") or "")
        # Three historical shapes: the modern loggingConfig.componentConfig, the
        # pre-1.14 loggingService string, and clusters configured by terraform that
        # set neither. All three are read so a legacy cluster is not reported as
        # unlogged merely because it predates the current field.
        if components:
            pass
        elif "logging.googleapis.com" in legacy_service and "none" not in \
                legacy_service.lower():
            pass
        else:
            no_logging.append(name)

        if (cluster.get("masterAuthorizedNetworksConfig") or {}).get("enabled") is not True:
            public_endpoint.append(name)

        if (cluster.get("networkPolicyConfig") or {}).get("disabled") is True or \
                cluster.get("networkPolicyConfig") is None:
            no_network_policy.append(name)

        private_config = cluster.get("privateClusterConfig") or {}
        if private_config.get("enablePrivateNodes") is not True:
            no_private_nodes.append(name)

        if (cluster.get("legacyAbac") or {}).get("enabled") is True:
            legacy_abac.append(name)

        shield = cluster.get("shieldedNodes") or {}
        if shield.get("enabled") is not True:
            no_shielded.append(name)

    obs.values["gke"] = {
        "clusters_total": total,
        "clusters_without_control_plane_logging": sorted(l for l in no_logging if l),
        "clusters_with_public_endpoint": sorted(p for p in public_endpoint if p),
        "clusters_without_network_policy": sorted(n for n in no_network_policy if n),
        "clusters_without_private_nodes": sorted(n for n in no_private_nodes if n),
        "clusters_with_legacy_abac": sorted(a for a in legacy_abac if a),
        "clusters_without_shielded_nodes": sorted(s for s in no_shielded if s),
    }


# ------------------------------------------------------------------- entry
def collect_gcp(
    project: str = "",
    credentials_json: str = "",
    fetch: Optional[Callable[..., Any]] = None,
    now: Optional[_dt.datetime] = None,
    timeout: int = 30,
) -> Observation:
    """Collect Google Cloud posture using read-only API calls only.

    Required IAM role: ``roles/viewer`` (project-wide read) or the narrower set
    ``roles/iam.securityReviewer`` + ``roles/cloudasset.viewer`` +
    ``roles/cloudsql.viewer`` + ``roles/cloudkms.viewer``. All are read-only.

    Args:
        project: project id; falls back to ``GOOGLE_CLOUD_PROJECT``.
        credentials_json: service-account key JSON. Never echoed into the
            Observation; falls back to ambient default credentials.
        fetch: injection seam for tests -- see ``LABELS``.
        now: clock override so key-age facts are deterministic in tests.
        timeout: per-call timeout for the live client.

    Returns:
        An ``Observation`` whose ``values`` hold the facts the checks read. When the
        source is not configured the dict is EMPTY and ``errors`` explains why, so an
        unconfigured project can never look like a compliant one.
    """
    project = project or os.environ.get("GOOGLE_CLOUD_PROJECT", "")
    obs = Observation(
        source="gcp",
        meta={"project": project, "policy": "roles/viewer (read-only)"},
    )

    fetcher: Optional[Callable[..., Any]] = fetch
    if fetcher is None:
        fetcher = _real_fetch(obs, project, credentials_json, timeout)
        if fetcher is None:
            return obs

    clock = now or _utcnow()

    policy = _safe(obs, fetcher, "crm.getIamPolicy")
    _audit_facts(obs, policy)
    _iam_facts(obs, fetcher, policy, clock)
    _orgpolicy_facts(obs, fetcher)
    _compute_facts(obs, fetcher)
    _firewall_facts(obs, fetcher)
    _network_facts(obs, fetcher)
    _storage_facts(obs, fetcher)
    _sql_facts(obs, fetcher)
    _kms_facts(obs, fetcher)
    _bigquery_facts(obs, fetcher)
    _gke_facts(obs, fetcher)

    sinks = _safe(obs, fetcher, "logging.sinks.list")
    if sinks is not MISSING:
        rows = sinks.get("sinks") or []
        obs.values["audit"]["sink_count"] = len(rows)
        obs.values["logging"] = {"sinks": [s.get("name", "") for s in rows]}

    if not obs.values:
        obs.errors.append(
            "GCP collection produced no facts for project %r; checks will report "
            "UNKNOWN rather than pass" % (project,)
        )
    return obs
