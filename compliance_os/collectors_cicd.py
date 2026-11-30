"""Azure and CI/CD posture collectors.

Same contract as every other collector in this package: never raise, never claim
success without data, record the permission policy asked for, read-only only.

Why these two families together: they answer the two questions that follow identity in
a real audit -- "is the cloud account configured safely?" and "can an unreviewed
commit reach production?". Both are frequently skipped by compliance tools that stop at
AWS and GitHub, and both produce evidence an auditor explicitly asks for under
ISO 27001 A.8.9 / A.8.28 / A.8.32 and SOC 2 CC8.1.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from compliance_os.checks import Observation

# ---------------------------------------------------------------------- Azure
# Management-plane API versions, pinned per resource type rather than one global
# version: `Microsoft.Security/pricings` and
# `Microsoft.Network/networkWatchers/flowLogs` do not share a version, and using
# one version for everything silently returns 400s that look like permission
# failures.
_AZ_API = {
    "resources": "2023-01-01",
    "storage": "2023-01-01",
    "blob_services": "2022-09-01",
    "nsg": "2023-09-01",
    "vaults": "2023-02-01",
    "pricings": "2023-01-01",
    "security_contacts": "2020-01-01-preview",
    "auto_provisioning": "2017-08-01-preview",
    "classic_admins": "2015-07-01",
    "role_assignments": "2022-04-01",
    "servers": "2022-05-01-preview",
    "sql_auditing": "2021-11-01",
    "sql_alerts": "2021-11-01",
    "sql_firewall": "2021-11-01",
    "sql_tde": "2021-11-01",
    "network_watchers": "2023-09-01",
    "flow_logs": "2023-09-01",
    "diagnostics": "2021-05-01",
    "log_profiles": "2016-03-01",
}

# Defender for Cloud plan names that CIS Azure 2.x expects to be on, mapped to
# the coverage family each one buys.
_DEFENDER_REQUIRED = {
    "VirtualMachines": "Servers",
    "AppServices": "App Service",
    "SqlServers": "SQL",
    "StorageAccounts": "Storage",
    "KeyVaults": "Key Vault",
    "ContainerRegistry": "Containers",
}

# A role assignment whose role grants write over everything defeats every other
# control in this file, so privileged-role MFA is measured against these.
_PRIVILEGED_ROLE_IDS = {
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
    "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
}

# Inbound ports that must never be reachable from the internet on an NSG.
_AZ_RESTRICTED_PORTS = (22, 3389, 445, 1433, 3306, 5432)
_AZ_INTERNET_SOURCES = ("*", "0.0.0.0/0", "internet", "any", "::/0")

_AZ_MAX_NESTED = 25


def _az_ports_cover(spec: str, port: int) -> bool:
    """Does a ``destinationPortRange`` spec (value, list-ish or '*') cover port?"""
    spec = str(spec or "").strip()
    if not spec:
        return False
    if spec in ("*", "Any", "any"):
        return True
    if spec.isdigit():
        return int(spec) == port
    if "-" in spec:
        lo, _, hi = spec.partition("-")
        if lo.strip().isdigit() and hi.strip().isdigit():
            return int(lo) <= port <= int(hi)
    if "," in spec:
        return any(_az_ports_cover(p, port) for p in spec.split(","))
    return False


def collect_azure(
    subscription_id: str = "",
    tenant_id: str = "",
    client_id: str = "",
    client_secret: str = "",
    timeout: int = 30,
    http_get=None,
    graph_get=None,
    access_token: str = "",
    vault_get=None,
) -> Observation:
    """Azure subscription posture via the Resource Manager and Graph APIs.

    Required role: ``Reader`` at subscription scope (read-only by definition). A
    few facts need more than Reader and degrade honestly instead of guessing:

      * Defender for Cloud plan state needs ``Security Reader``.
      * Per-vault key/secret expiry needs Key Vault data-plane ``get`` on keys
        and secrets (Reader grants only the control plane).
      * MFA registration, guest-access policy and classic administrators are
        Azure AD facts; they need ``UserAuthenticationMethod.Read.All`` /
        ``Policy.Read.All`` through the Graph endpoint.

    When any of those is unavailable the corresponding fact is ``None`` and an
    explanatory entry is appended to ``errors``. ``None`` makes the check resolve
    NOT_APPLICABLE in ``checks.py`` -- never PASS. That is the whole point: an
    unconfigured or under-permissioned integration must not look healthy.

    ``http_get`` / ``graph_get`` / ``vault_get`` / ``access_token`` exist for
    tests, and for a caller that already holds a token: inject ``f(path) -> dict``
    and skip the Entra token round trips. This matters because each token request
    is a real network call, so without these hooks no test could run this
    collector offline. ``vault_get`` is separate because Key Vault uses its own
    resource scope and its own data-plane API.
    """
    subscription_id = subscription_id or os.environ.get("AZURE_SUBSCRIPTION_ID", "")
    tenant_id = tenant_id or os.environ.get("AZURE_TENANT_ID", "")
    client_id = client_id or os.environ.get("AZURE_CLIENT_ID", "")
    client_secret = client_secret or os.environ.get("AZURE_CLIENT_SECRET", "")

    obs = Observation(
        source="azure",
        meta={
            "subscription_id": subscription_id,
            "policy": "Reader at subscription scope (read-only)",
        },
    )

    if not (subscription_id and tenant_id and client_id and client_secret):
        obs.errors.append(
            "Azure not configured: set AZURE_SUBSCRIPTION_ID, AZURE_TENANT_ID, "
            "AZURE_CLIENT_ID and AZURE_CLIENT_SECRET, or connect the integration. "
            "Azure checks skipped."
        )
        return obs

    import json as _json
    import urllib.parse
    import urllib.request

    def _token(scope: str) -> Any:
        body = urllib.parse.urlencode({
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": scope,
            "grant_type": "client_credentials",
        }).encode()
        req = urllib.request.Request(
            "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % tenant_id,
            data=body, method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return _json.loads(resp.read().decode())["access_token"]

    if access_token:
        token = access_token
    else:
        try:
            token = _token("https://management.azure.com/.default")
        except Exception as exc:
            obs.errors.append("Azure authentication failed: %s" % type(exc).__name__)
            return obs

    def _get_real(path: str) -> Dict[str, Any]:
        req = urllib.request.Request(
            "https://management.azure.com" + path,
            headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return _json.loads(resp.read().decode())

    get = http_get or _get_real

    def api(kind: str) -> str:
        return "?api-version=" + _AZ_API[kind]

    def try_get(path: str, label: str, default=None):
        """GET one path; record a failure and return default. Never raises."""
        try:
            return get(path)
        except Exception as exc:
            code = ""
            resp = getattr(exc, "response", None)
            if isinstance(resp, dict):
                code = str(resp.get("status") or "")
            obs.errors.append("%s: %s%s" % (label, type(exc).__name__,
                                            (" HTTP " + code) if code else ""))
            return default

    def rows(path: str, label: str, default=None) -> Optional[List[Dict[str, Any]]]:
        body = try_get(path, label, default)
        if body is None:
            return None if default is None else default
        if not isinstance(body, dict):
            return []
        return body.get("value") or []

    sub = "/subscriptions/%s" % subscription_id

    # ---------------------------------------------------------- inventory
    resources = rows(sub + "/resources" + api("resources"), "arm:resources", None)
    obs.values["resources"] = {"total": len(resources) if resources is not None else None}
    if resources is None:
        # Without the resource list the subscription is unreadable. Every other
        # fact below would be None too, so stop with an explicit error rather
        # than a page of NOT_APPLICABLE that reads like "nothing to fix".
        obs.errors.append(
            "cannot list subscription resources: the Reader role is probably "
            "missing at subscription scope; remaining Azure facts are unknown"
        )
        return obs

    # ------------------------------------------- Defender for Cloud (CIS 2.x)
    defender: Dict[str, Any] = {
        "plans_enabled": None,
        "missing_plans": None,
        "security_contact_configured": None,
        "alert_notifications_enabled": None,
        "auto_provisioning_enabled": None,
    }
    obs.values["defender"] = defender

    pricings = rows(sub + "/providers/Microsoft.Security/pricings" + api("pricings"),
                    "security:pricings", None)
    if pricings is not None:
        enabled: List[str] = []
        for plan in pricings:
            name = plan.get("name", "")
            tier = str((plan.get("properties") or {}).get("pricingTier") or "")
            if name and tier.lower() == "standard":
                enabled.append(name)
        defender["plans_enabled"] = sorted(enabled)
        defender["missing_plans"] = sorted(
            fam for plan, fam in _DEFENDER_REQUIRED.items() if plan not in enabled)

    contacts = rows(sub + "/providers/Microsoft.Security/securityContacts"
                    + api("security_contacts"), "security:contacts", None)
    if contacts is not None:
        with_email = [c for c in contacts
                      if (c.get("properties") or {}).get("emails")]
        defender["security_contact_configured"] = bool(with_email)
        notified = False
        for c in with_email:
            props = c.get("properties") or {}
            state = str((props.get("alertNotifications") or {}).get("state") or "").lower()
            if state in ("on", "enabled", "true"):
                notified = True
        defender["alert_notifications_enabled"] = notified

    auto = rows(sub + "/providers/Microsoft.Security/autoProvisioningSettings"
                + api("auto_provisioning"), "security:autoProvisioning", None)
    if auto is not None:
        defender["auto_provisioning_enabled"] = any(
            str((a.get("properties") or {}).get("autoProvision") or "").lower() == "on"
            for a in auto)

    # --------------------------------------- Azure AD facts via Graph (CIS 1.x)
    aad: Dict[str, Any] = {
        "mfa_registered_pct": None,
        "privileged_users_without_mfa": None,
        "guest_invite_restricted": None,
    }
    obs.values["aad"] = aad

    gget = graph_get
    if gget is None and access_token:
        def _build_graph_get():
            gtoken = _token("https://graph.microsoft.com/.default")

            def _graph_get(path: str) -> Dict[str, Any]:
                req = urllib.request.Request(
                    "https://graph.microsoft.com/v1.0" + path,
                    headers={"Authorization": "Bearer " + gtoken,
                             "Accept": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    return _json.loads(resp.read().decode())
            return _graph_get

        gget = None
    if gget is None and not access_token:
        try:
            gget = _build_graph_get()
        except Exception as exc:
            obs.errors.append(
                "graph: cannot acquire a Microsoft Graph token (%s); Azure AD "
                "MFA/guest facts are unknown" % type(exc).__name__)
            gget = None

    if gget is not None:
        def _graph(path: str, label: str):
            try:
                return gget(path)
            except Exception as exc:
                obs.errors.append("graph:%s: %s" % (label, type(exc).__name__))
                return None

        registrations = _graph(
            "/reports/authenticationMethods/userRegistrationDetails", "registrationDetails")
        if isinstance(registrations, dict):
            detail_rows = registrations.get("value") or []
            registered = [d for d in detail_rows if d.get("isMfaRegistered")]
            aad["mfa_registered_pct"] = (
                round(100.0 * len(registered) / len(detail_rows), 1) if detail_rows else None)

            # Privileged-role MFA: map role assignments on the subscription to
            # sign-in ids, then look each one up in the registration report.
            assignments = rows(
                sub + "/providers/Microsoft.Authorization/roleAssignments"
                + api("role_assignments") + "&$filter=atScope()",
                "arm:roleAssignments", None)
            if assignments is not None:
                privileged_ids = set()
                for ra in assignments:
                    props = ra.get("properties") or {}
                    role_id = str(props.get("roleDefinitionId") or "").rsplit("/", 1)[-1]
                    if role_id in _PRIVILEGED_ROLE_IDS and props.get("principalId"):
                        privileged_ids.add(str(props["principalId"]))
                by_id = {str(d.get("id")): d for d in detail_rows if d.get("id")}
                without: List[str] = []
                for pid in privileged_ids:
                    entry = by_id.get(pid)
                    if entry is None or not entry.get("isMfaRegistered"):
                        without.append(pid)
                aad["privileged_users_without_mfa"] = sorted(without)

        policy = _graph("/policies/authorizationPolicy", "authorizationPolicy")
        if isinstance(policy, dict):
            value = policy.get("value") or []
            first = value[0] if value else {}
            invites = str(first.get("allowInvitesFrom") or "").lower()
            # adminsAndGuestInviters / none are the restricted settings.
            if invites:
                aad["guest_invite_restricted"] = invites in (
                    "adminsandguestinviters", "none")

    # Classic Administrators (legacy co-admins) -- pure ARM, no Graph needed.
    classic = rows(sub + "/providers/Microsoft.Authorization/classicAdministrators"
                   + api("classic_admins"), "arm:classicAdministrators", None)
    obs.values["aad"]["classic_administrators"] = (
        sorted({str((c.get("properties") or {}).get("emailAddress")
                or (c.get("properties") or {}).get("role") or "")
                for c in classic if c}) if classic is not None else None)

    # ----------------------------------------------------------- Storage
    accounts = rows(sub + "/providers/Microsoft.Storage/storageAccounts"
                    + api("storage"), "arm:storageAccounts", None)
    storage: Dict[str, Any] = {
        "total": None,
        "public_blob_accounts": None,
        "https_only": None,
        "https_only_pct": None,
        "min_tls_below_12": None,
        "without_blob_soft_delete": None,
        "without_container_soft_delete": None,
        "accounts_allowing_network_access": None,
    }
    obs.values["storage"] = storage

    if accounts is not None:
        public_blob = 0
        https_only = 0
        below_tls: List[str] = []
        no_blob_sd: List[str] = []
        open_network: List[str] = []
        for acc in accounts:
            props = acc.get("properties") or {}
            name = acc.get("name", "")
            if props.get("allowBlobPublicAccess"):
                public_blob += 1
            if props.get("supportsHttpsTrafficOnly"):
                https_only += 1
            tls = str(props.get("minimumTlsVersion") or "")
            if tls in ("TLS1_0", "TLS1_1"):
                below_tls.append(name)
            # networkAcls.defaultAction "Allow" means any network can reach the
            # account's public endpoint; "Deny" is what makes the firewall real.
            acls = props.get("networkAcls") or {}
            if str(acls.get("defaultAction") or "").lower() != "deny":
                open_network.append(name)

            # Blob and container soft delete live on the blobServices/default
            # sub-resource, not on the account, so they need their own call.
            rid = acc.get("id") or ""
            if not rid:
                continue
            svc = try_get(
                rid + "/blobServices/default" + api("blob_services"),
                "arm:blobServices %s" % name, None)
            svc_props = (svc or {}).get("properties") or {}
            blob_sd = svc_props.get("deleteRetentionPolicy") or {}
            if not blob_sd.get("enabled"):
                no_blob_sd.append(name)

        storage["total"] = len(accounts)
        storage["public_blob_accounts"] = public_blob
        storage["https_only"] = https_only
        storage["https_only_pct"] = round(100.0 * https_only / max(1, len(accounts)), 1)
        storage["min_tls_below_12"] = below_tls
        storage["accounts_allowing_network_access"] = open_network
        storage["without_blob_soft_delete"] = no_blob_sd

    # Container soft delete is collected in a second pass so a single missing
    # sub-resource cannot erase the blob-soft-delete fact for every account.
    if accounts is not None:
        no_container_sd: List[str] = []
        for acc in accounts:
            rid = acc.get("id") or ""
            if not rid:
                continue
            svc = try_get(
                rid + "/blobServices/default" + api("blob_services"),
                "arm:blobServices/container %s" % acc.get("name", ""), None)
            props = (svc or {}).get("properties") or {}
            cont_sd = props.get("containerDeleteRetentionPolicy") or {}
            if not cont_sd.get("enabled"):
                no_container_sd.append(acc.get("name", ""))
        storage["without_container_soft_delete"] = no_container_sd

    # --------------------------------------------------------- Key Vault
    vaults = rows(sub + "/providers/Microsoft.KeyVault/vaults" + api("vaults"),
                  "arm:keyVaults", None)
    keyvault: Dict[str, Any] = {
        "total": None,
        "without_soft_delete": None,
        "without_purge_protection": None,
        "keys_without_expiry": None,
        "without_rbac_authorization": None,
    }
    obs.values["keyvault"] = keyvault

    if vaults is not None:
        keyvault["total"] = len(vaults)
        keyvault["without_soft_delete"] = [
            v.get("name", "") for v in vaults
            if not (v.get("properties") or {}).get("enableSoftDelete")]
        keyvault["without_purge_protection"] = [
            v.get("name", "") for v in vaults
            if not (v.get("properties") or {}).get("enablePurgeProtection")]
        # Access-policy vaults grant per-object permissions to arbitrary
        # principals; RBAC-authorised vaults are reviewable through role
        # assignments like every other Azure resource.
        keyvault["without_rbac_authorization"] = [
            v.get("name", "") for v in vaults
            if not (v.get("properties") or {}).get("enableRbacAuthorization")]

        # Key and secret expiry are data-plane facts. The same app registration
        # can be granted Key Vault secrets/keys `get`; Reader alone cannot read
        # them. Bounded, and every failure is reported per vault.
        def _vault_expiry() -> List[str]:
            if vault_get is not None:
                vget = vault_get
            else:
                vtoken = _token("https://vault.azure.net/.default")
                import urllib.request as _ur

                def vget(url: str) -> Dict[str, Any]:
                    req = _ur.Request(url, headers={
                        "Authorization": "Bearer " + vtoken,
                        "Accept": "application/json"})
                    with _ur.urlopen(req, timeout=timeout) as resp:
                        return _json.loads(resp.read().decode())

            missing: List[str] = []
            for v in vaults[:_AZ_MAX_NESTED]:
                uri = str((v.get("properties") or {}).get("vaultUri") or "").rstrip("/")
                name = v.get("name", "")
                if not uri:
                    continue
                for kind in ("keys", "secrets"):
                    try:
                        body = vget("%s/%s?api-version=7.4" % (uri, kind))
                    except Exception as exc:
                        obs.errors.append("vault:%s/%s: %s" % (name, kind,
                                                               type(exc).__name__))
                        continue
                    for item in body.get("value") or []:
                        attrs = item.get("attributes") or {}
                        if attrs.get("enabled") is False:
                            continue
                        if not attrs.get("exp"):
                            missing.append("%s/%s" % (name, item.get("kid")
                                                      or item.get("id") or "?"))
            return missing

        try:
            keyvault["keys_without_expiry"] = _vault_expiry()
        except Exception as exc:
            obs.errors.append("vault:data plane unavailable: %s" % type(exc).__name__)

    # -------------------------------------------------------------- SQL
    servers = rows(sub + "/providers/Microsoft.Sql/servers" + api("servers"),
                   "arm:sqlServers", None)
    sql: Dict[str, Any] = {
        "total": None,
        "servers_without_auditing": None,
        "servers_without_threat_detection": None,
        "servers_with_public_firewall": None,
        "servers_without_tde": None,
        "servers_public_network_enabled": None,
        "servers_below_tls12": None,
    }
    obs.values["sql"] = sql

    if servers is not None:
        sql["total"] = len(servers)
        no_audit: List[str] = []
        no_alerts: List[str] = []
        open_fw: List[str] = []
        no_tde: List[str] = []
        public_net: List[str] = []
        old_tls: List[str] = []
        for srv in servers[:_AZ_MAX_NESTED]:
            rid = srv.get("id") or ""
            name = srv.get("name", "")
            if not rid:
                continue
            props = srv.get("properties") or {}
            if str(props.get("publicNetworkAccess") or "").lower() == "enabled":
                public_net.append(name)
            tls = str(props.get("minimalTlsVersion") or "")
            if tls in ("1.0", "1.1"):
                old_tls.append(name)

            audit = try_get(rid + "/auditingSettings/default" + api("sql_auditing"),
                            "arm:sqlAuditing %s" % name, None)
            audit_state = str(((audit or {}).get("properties") or {})
                              .get("state") or "").lower()
            if audit_state != "enabled":
                no_audit.append(name)

            alerts = try_get(rid + "/securityAlertPolicies/default" + api("sql_alerts"),
                             "arm:sqlAlerts %s" % name, None)
            alert_state = str(((alerts or {}).get("properties") or {})
                              .get("state") or "").lower()
            if alert_state != "enabled":
                no_alerts.append(name)

            rules = rows(rid + "/firewallRules" + api("sql_firewall"),
                         "arm:sqlFirewall %s" % name, None)
            for rule in rules or []:
                rp = rule.get("properties") or {}
                start = str(rp.get("startIpAddress") or "")
                end = str(rp.get("endIpAddress") or "")
                # 0.0.0.0..255.255.255.255 is the world; 0.0.0.0..0.0.0.0 is the
                # "Allow Azure services" switch, which is also a public path.
                if start in ("0.0.0.0", "0.0.0.1") and end in (
                        "255.255.255.255", "0.0.0.0"):
                    open_fw.append("%s/%s" % (name, rule.get("name", "?")))
                    break

            dbs = rows(rid + "/databases" + api("servers"),
                       "arm:sqlDatabases %s" % name, None)
            for db in (dbs or [])[:10]:
                db_name = db.get("name", "")
                if db_name in ("master",):
                    continue
                db_rid = db.get("id") or ""
                if not db_rid:
                    continue
                tde = try_get(
                    db_rid + "/transparentDataEncryption/current" + api("sql_tde"),
                    "arm:sqlTde %s/%s" % (name, db_name), None)
                tde_state = str(((tde or {}).get("properties") or {})
                                .get("state") or "").lower()
                if tde_state != "enabled":
                    no_tde.append("%s/%s" % (name, db_name))

        sql["servers_without_auditing"] = no_audit
        sql["servers_without_threat_detection"] = no_alerts
        sql["servers_with_public_firewall"] = open_fw
        sql["servers_without_tde"] = no_tde
        sql["servers_public_network_enabled"] = public_net
        sql["servers_below_tls12"] = old_tls

    # ----------------------------------------------------------- Network
    nsgs = rows(sub + "/providers/Microsoft.Network/networkSecurityGroups"
                + api("nsg"), "arm:networkSecurityGroups", None)
    network: Dict[str, Any] = {
        "open_management_ports": None,
        "open_management_rules": None,
        "nsgs_without_flow_logs": None,
        "watcher_locations_missing": None,
    }
    obs.values["network"] = network

    if nsgs is not None:
        risky_rules: List[str] = []
        for nsg in nsgs:
            nsg_name = nsg.get("name", "")
            for rule in (nsg.get("properties") or {}).get("securityRules") or []:
                props = rule.get("properties") or {}
                if props.get("access") != "Allow":
                    continue
                if props.get("direction") != "Inbound":
                    continue
                src = str(props.get("sourceAddressPrefix") or "").lower()
                src_list = [str(s).lower() for s in
                            (props.get("sourceAddressPrefixes") or [])]
                if src not in _AZ_INTERNET_SOURCES and not any(
                        s in _AZ_INTERNET_SOURCES for s in src_list):
                    continue
                specs = [props.get("destinationPortRange")]
                specs += list(props.get("destinationPortRanges") or [])
                for spec in specs:
                    for port in _AZ_RESTRICTED_PORTS:
                        if _az_ports_cover(spec, port):
                            risky_rules.append("%s:%s:%s" % (
                                nsg_name, rule.get("name", "?"), port))
        network["open_management_rules"] = sorted(set(risky_rules))
        # Kept as a count because the pre-existing AZ-03 check compares it
        # against 0, and a list would compare as a non-zero length either way.
        network["open_management_ports"] = len(set(risky_rules))

    watchers = rows(sub + "/providers/Microsoft.Network/networkWatchers"
                    + api("network_watchers"), "arm:networkWatchers", None)
    if watchers is not None:
        # A subscription needs one Network Watcher per region it deploys into;
        # flow logs attach to a watcher, so a missing one means no flow logs.
        flows: List[Dict[str, Any]] = []
        for w in watchers[:_AZ_MAX_NESTED]:
            wid = w.get("id") or ""
            if not wid:
                continue
            flows.extend(rows(wid + "/flowLogs" + api("flow_logs"),
                              "arm:flowLogs %s" % w.get("name", ""), []) or [])
        # An NSG is covered if any enabled flow log targets it or its subnet.
        covered: set = set()
        for f in flows:
            props = f.get("properties") or {}
            if not props.get("enabled"):
                continue
            target = str(props.get("targetResourceId") or "")
            if target:
                covered.add(target)
        network["nsgs_without_flow_logs"] = (
            [n.get("name", "") for n in nsgs or []
             if (n.get("id") or "") not in covered]
            if nsgs is not None else None)

        # Region coverage: which locations have a watcher.
        locations = {str(w.get("location") or "").lower() for w in watchers}
        resource_locations = {
            str(r.get("location") or "").lower() for r in resources
            if r.get("location")}
        network["watcher_locations_missing"] = sorted(
            loc for loc in resource_locations - locations if loc)
    else:
        network["nsgs_without_flow_logs"] = None

    # ------------------------------------------------- Activity log + diagnostics
    activitylog: Dict[str, Any] = {
        "retention_days": None,
        "diagnostic_settings_configured": None,
    }
    obs.values["activitylog"] = activitylog

    profiles = rows(sub + "/providers/microsoft.insights/logprofiles"
                    + api("log_profiles"), "insights:logProfiles", None)
    if profiles is not None:
        # A subscription has one active log profile; its retentionPolicy is what
        # CIS 5.1.2 actually measures.
        days = [int(((p.get("properties") or {}).get("retentionPolicy") or {})
                    .get("days") or 0) for p in profiles if p.get("properties")]
        activitylog["retention_days"] = max(days) if days else 0
        # Which control-plane categories the profile actually collects. Write,
        # Delete and Action are the three CIS requires; a profile that omits
        # Action records every change except the ones made by Azure itself.
        required = {"write", "delete", "action"}
        covered: set = set()
        for p in profiles:
            props = p.get("properties") or {}
            if not props:
                continue
            covered |= {str(c).lower() for c in (props.get("categories") or [])}
        activitylog["missing_categories"] = sorted(required - covered)

    sub_diag = rows(sub + "/providers/microsoft.insights/diagnosticSettings"
                    + api("diagnostics"), "insights:diagnosticSettings", None)
    if sub_diag is not None:
        activitylog["diagnostic_settings_configured"] = bool(sub_diag)

    # ----------------------------------- Diagnostic settings per Key Vault and NSG
    diag: Dict[str, Any] = {
        "keyvaults_without_settings": None,
        "nsgs_without_settings": None,
    }
    obs.values["diagnostics"] = diag

    def _without_settings(items: Optional[List[Dict[str, Any]]], label: str):
        if items is None:
            return None
        missing: List[str] = []
        for item in items[:_AZ_MAX_NESTED]:
            rid = item.get("id") or ""
            name = item.get("name", "")
            if not rid:
                continue
            got = rows(rid + "/providers/microsoft.insights/diagnosticSettings"
                       + api("diagnostics"), "%s diagSettings %s" % (label, name), None)
            if got is not None and not got:
                missing.append(name)
        return missing

    diag["keyvaults_without_settings"] = _without_settings(vaults, "keyvault")
    diag["nsgs_without_settings"] = _without_settings(nsgs, "nsg")

    return obs


# ------------------------------------------------------------------- CI/CD
def collect_cicd(
    provider: str = "",
    api_token: str = "",
    org: str = "",
    repos: Optional[List[str]] = None,
    timeout: int = 30,
) -> Observation:
    """CI/CD governance posture: branch protection, review requirement, secret scanning.

    Covers GitHub Actions and GitLab CI through one normalised shape. The facts that
    matter for ISO 27001 A.8.32 (change management) and SOC 2 CC8.1 are:

      * does the default branch require a pull request?
      * does it require at least one approval?
      * is force-push blocked?
      * is secret scanning enabled?
      * are workflows able to run with broad write tokens?

    A repo with no branch protection is the finding, and it is extremely common.

    Required scope: ``repo`` read (GitHub) or ``read_api`` (GitLab). Read-only.
    """
    provider = (provider or os.environ.get("CICD_PROVIDER", "github")).strip().lower()
    api_token = api_token or os.environ.get(
        "CICD_API_TOKEN", os.environ.get("GITHUB_TOKEN", "")
    )
    org = org or os.environ.get("CICD_ORG", os.environ.get("GITHUB_ORG", ""))

    obs = Observation(
        source="cicd",
        meta={"provider": provider, "org": org, "policy": "read-only repo metadata"},
    )

    if not provider:
        obs.errors.append(
            "No CI/CD provider selected: set CICD_PROVIDER (github|gitlab). Checks skipped."
        )
        return obs

    if provider not in ("github", "gitlab"):
        obs.errors.append(
            "CI/CD provider %r is not supported. Supported: github, gitlab. "
            "Checks skipped -- this is not a passing result." % provider
        )
        return obs

    if not (api_token and org):
        obs.errors.append(
            "CI/CD not configured: set CICD_ORG and CICD_API_TOKEN (or GITHUB_TOKEN "
            "with repo read). Checks skipped."
        )
        return obs

    import json as _json
    import urllib.request

    if provider == "github":
        base = "https://api.github.com"
        headers = {
            "Authorization": "Bearer " + api_token,
            "Accept": "application/vnd.github+json",
            "User-Agent": "KratoSsec/6.3",
        }
    else:
        base = "https://gitlab.com/api/v4"
        headers = {"Authorization": "Bearer " + api_token, "User-Agent": "KratoSsec/6.3"}

    def _get(path: str) -> Any:
        req = urllib.request.Request(base + path, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return _json.loads(resp.read().decode())

    try:
        if provider == "github":
            listing = _get("/orgs/%s/repos?per_page=100&sort=pushed" % org)
            repo_list = listing if isinstance(listing, list) else []
            names = [r.get("full_name") for r in repo_list if r.get("full_name")]
        else:
            listing = _get("/groups/%s/projects?per_page=100" % org)
            repo_list = listing if isinstance(listing, list) else []
            names = [str(r.get("id")) for r in repo_list if r.get("id")]

        obs.values["repos"] = {"total": len(names)}

        unprotected = 0
        no_review = 0
        force_push_allowed = 0
        checked = 0

        for name in names[:50]:
            try:
                if provider == "github":
                    prot = _get("/repos/%s/branches/main/protection" % name)
                    checked += 1
                    required_pr = bool((prot.get("required_pull_request_reviews") or {}))
                    if not required_pr:
                        no_review += 1
                    if not prot.get("allow_force_pushes", {}).get("enabled") is False:
                        force_push_allowed += 1
                else:
                    prot = _get("/projects/%s/protected_branches" % name)
                    checked += 1
                    if not prot:
                        unprotected += 1
            except Exception:
                # A 404 on branch protection is the common case for an unprotected
                # repo. Counted as unprotected, which is the finding.
                unprotected += 1
                checked += 1

        obs.values["branch_protection"] = {
            "repos_checked": checked,
            "repos_without_protection": unprotected,
            "repos_without_review_requirement": no_review,
            "repos_allowing_force_push": force_push_allowed,
        }
        if checked == 0:
            obs.errors.append(
                "no repository branch protection could be read; counts are not a pass"
            )

    except Exception as exc:
        obs.errors.append("CI/CD collection failed: %s" % type(exc).__name__)

    return obs
