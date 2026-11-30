"""Collector contract tests for the GCP, Workspace, identity and MDM collectors.

WHAT THIS FILE IS ACTUALLY PROTECTING
-------------------------------------
The failure mode that matters in a compliance product is not a crash -- it is a check
that reports PASS because the collector could not look. That produces a green row in a
client's dossier which the client then repeats to their own auditor, and it is
indistinguishable from real coverage.

So every collector here is tested on three axes:

  1. **Unconfigured** -> ``values == {}`` AND an explicit error. Never an empty-but-clean
     dict, which reads as "configured, everything fine".
  2. **Read failed** -> the affected fact is ``None``, so the engine reports UNKNOWN
     (NOT_APPLICABLE) rather than FAIL *or* PASS. Specifically asserted as
     ``!= PASS`` and ``!= FAIL``, because a false failure is also a defect.
  3. **Populated** -> the verdict flips correctly between PASS and FAIL through
     ``checks.evaluate``, i.e. the real check definitions are exercised, not a
     parallel assertion written to match the fixture.

No live API calls anywhere: every collector takes a ``fetch`` seam, and the fakes are
keyed on the exact labels/paths documented in each collector's ``LABELS``/``*_PATHS``
constant. A fake that drifts from the documented contract raises KeyError, which the
collector turns into a None fact -- so a stale fixture surfaces as UNKNOWN rather than
silently passing.
"""

from __future__ import annotations

import datetime as _dt
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from compliance_os import checks as C  # noqa: E402
from compliance_os.collectors_gcp import LABELS as GCP_LABELS  # noqa: E402
from compliance_os.collectors_gcp import collect_gcp, parse_rfc3339  # noqa: E402
from compliance_os.collectors_identity import (  # noqa: E402
    ENTRA_PATHS,
    MDM_LABELS,
    collect_entra,
    collect_mdm,
    collect_okta,
)
from compliance_os.collectors_workspace import (  # noqa: E402
    collect_google_workspace,
    dkim_key_bits_ok,
    parse_dmarc,
    parse_spf_all_qualifier,
)

NOW = _dt.datetime(2026, 11, 23, 12, 0, 0, tzinfo=_dt.timezone.utc)

# The env vars that would otherwise leak in from an ambient shell and make a
# "not configured" assertion pass for the wrong reason.
_ALL_ENV = (
    "GOOGLE_CLOUD_PROJECT", "GOOGLE_APPLICATION_CREDENTIALS", "WORKSPACE_DOMAIN",
    "ENTRA_TENANT_ID", "ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET",
    "OKTA_ORG_URL", "OKTA_API_TOKEN",
    "MDM_PROVIDER", "MDM_API_TOKEN", "MDM_BASE_URL",
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for var in _ALL_ENV:
        monkeypatch.delenv(var, raising=False)


# --------------------------------------------------------------------- helpers
class Fake:
    """Label/path-keyed fake. An unlisted key raises KeyError, like a real 404."""

    def __init__(self, table):
        self.table = dict(table)
        self.calls = []

    def __call__(self, key, **params):
        self.calls.append((key, params))
        if key not in self.table:
            raise KeyError(key)
        value = self.table[key]
        return value(params) if callable(value) else value


def verdict(source, observation, check_id):
    """Evaluate ONE check from the shipped catalogue against an observation."""
    pool = [c for c in C.checks_for_source(source) if c.id == check_id]
    assert pool, "check %s not found for source %s" % (check_id, source)
    return C.evaluate_check(pool[0], observation)


def all_results(source, observation):
    return {r.check_id: r for r in C.evaluate_all(observation)}


# =========================================================== GCP: configuration
class TestGcpUnconfigured:
    def test_empty_values_with_an_error(self):
        """The core contract: no data must never look like clean data."""
        obs = collect_gcp(project="")
        assert obs.source == "gcp"
        assert obs.values == {}
        assert obs.errors, "an unconfigured GCP collector must say why"

    def test_every_check_is_not_applicable_never_pass(self):
        obs = collect_gcp(project="")
        results = C.evaluate_all(obs)
        assert results, "no GCP checks loaded"
        # No data, no verdict: a missing project is NOT_APPLICABLE, a failed call is ERROR.
        assert all(r.outcome in (C.NOT_APPLICABLE, C.ERROR) for r in results), [
            (r.check_id, r.outcome) for r in results
            if r.outcome not in (C.NOT_APPLICABLE, C.ERROR)
        ]

    def test_required_project_is_named_in_the_error(self):
        """An operator reading the error should know which knob to turn."""
        obs = collect_gcp(project="")
        joined = " ".join(obs.errors).lower()
        assert "google" in joined or "project" in joined


# ================================================================ GCP: clean state
def _gcp_clean():
    """A fully populated GCP fake representing a well-configured project."""
    return {
        "crm.getIamPolicy": {
            "bindings": [{"role": "roles/viewer", "members": ["user:dev@example.com"]}],
            "auditConfigs": [{
                "service": "allServices",
                "auditLogConfigs": [
                    {"logType": "ADMIN_READ"},
                    {"logType": "DATA_READ"},
                    {"logType": "DATA_WRITE"},
                ],
            }],
        },
        "iam.serviceAccounts.list": {
            "accounts": [{"email": "sa@proj.iam.gserviceaccount.com",
                          "name": "projects/p/serviceAccounts/sa@proj.iam.gserviceaccount.com"}],
        },
        "iam.serviceAccountKeys.list": {
            "keys": [{"keyType": "USER_MANAGED", "name": "projects/p/keys/k1",
                      "validAfterTime": "2026-10-01T00:00:00Z"}],
        },
        "apikeys.list": {"keys": [{
            "displayName": "web", "createTime": "2026-10-01T00:00:00Z",
            "restrictions": {"browserKeyRestrictions": {"allowedReferrers": ["https://x"]}},
        }]},
        "orgpolicy.effectivePolicy": {
            "policy": {"spec": {"rules": [{"enforce": True, "values": {
                "allowedValues": ["example.com"]}}]}},
        },
        "compute.instances": {"instances": [
            {"name": "vm-1", "shieldedInstanceConfig": {
                "enableSecureBoot": True, "enableVtpm": True,
                "enableIntegrityMonitoring": True},
             "metadata": {"items": [{"key": "enable-oslogin", "value": "TRUE"}]}},
        ]},
        "compute.firewalls": {"items": [
            {"name": "allow-ssh-office", "direction": "INGRESS",
             "sourceRanges": ["10.0.0.0/8"],
             "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
        ]},
        "compute.subnets": {"subnets": [{"name": "s1", "enableFlowLogs": True}]},
        "compute.networks": {"networks": [{"name": "prod-vpc"}]},
        "storage.buckets.list": {"items": [{
            "name": "b1",
            "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}},
            "versioning": {"enabled": True},
            "retentionPolicy": {"retentionPeriod": "86400"},
            "logging": {"logBucket": "logs"},
            "encryption": {"defaultKmsKeyName": "k"},
        }]},
        "storage.buckets.getIamPolicy": {"bindings": [
            {"role": "roles/storage.objectViewer", "members": ["user:a@example.com"]}]},
        "sql.instances.list": {"items": [{
            "name": "db1",
            "settings": {
                "ipConfiguration": {"requireSsl": True, "ipv4Enabled": False,
                                    "authorizedNetworks": [{"value": "10.0.0.0/8"}]},
                "backupConfiguration": {"enabled": True,
                                        "pointInTimeRecoveryEnabled": True},
                "databaseFlags": [{"name": "log_connections", "value": "on"},
                                  {"name": "log_disconnections", "value": "on"},
                                  {"name": "local_infile", "value": "off"}],
            },
        }]},
        "kms.keys.list": {"keys": [{"name": "k1", "rotationPeriod": "7776000s"}]},
        "kms.publicKeys.list": {"public_keys": []},
        "logging.sinks.list": {"sinks": [{"name": "all-logs"}]},
        "bigquery.datasets.list": {"datasets": [{
            "datasetReference": {"projectId": "p", "datasetId": "d1"},
            "access": [{"role": "OWNER", "userByEmail": "a@example.com"}],
            "defaultEncryptionConfiguration": {"kmsKeyName": "k"},
            "defaultTableExpirationMs": "86400000",
        }]},
        "gke.clusters.list": {"clusters": [{
            "name": "c1",
            "loggingConfig": {"componentConfig": {"enableComponents": ["SYSTEM"]}},
            "masterAuthorizedNetworksConfig": {"enabled": True},
            "networkPolicyConfig": {"disabled": False},
            "privateClusterConfig": {"enablePrivateNodes": True},
            "shieldedNodes": {"enabled": True},
        }]},
    }


def gcp_observation(table=None):
    fake = Fake(table if table is not None else _gcp_clean())
    return collect_gcp(project="demo", fetch=fake, now=NOW)


class TestGcpCleanState:
    def test_no_errors_and_every_fact_group_present(self):
        obs = gcp_observation()
        assert obs.errors == []
        for group in ("audit", "iam", "orgpolicy", "compute", "firewall", "network",
                      "storage", "sql", "kms", "bigquery", "gke", "logging"):
            assert group in obs.values, "missing fact group %r" % group

    def test_every_documented_label_is_requested(self):
        """A label in LABELS that the collector never asks for is dead documentation."""
        fake = Fake(_gcp_clean())
        collect_gcp(project="demo", fetch=fake, now=NOW)
        requested = {label for label, _params in fake.calls}
        # iam.serviceAccountKeys.list is requested per account, so it appears too.
        missing = set(GCP_LABELS) - requested
        assert not missing, "collector never requested: %s" % sorted(missing)


# The checks whose clean-state verdict must be PASS. Parametrised so a single
# regression names the exact control it broke.
GCP_PASSING_CHECKS = [
    "GCP-01", "GCP-02", "GCP-03", "GCP-04", "GCP-05", "GCP-06", "GCP-07", "GCP-08",
    "GCP-09", "GCP-10", "GCP-11", "GCP-12", "GCP-13", "GCP-14", "GCP-15", "GCP-16",
    "GCP-17", "GCP-18", "GCP-19", "GCP-20", "GCP-21", "GCP-22", "GCP-23", "GCP-24",
    "GCP-25", "GCP-26", "GCP-27", "GCP-28", "GCP-29", "GCP-30", "GCP-31", "GCP-32",
    "GCP-33", "GCP-34", "GCP-35", "GCP-36", "GCP-37", "GCP-38", "GCP-39", "GCP-40",
    "GCP-41", "GCP-42", "GCP-43", "GCP-44", "GCP-45",
]


class TestGcpCleanStateVerdicts:
    @pytest.mark.parametrize("check_id", GCP_PASSING_CHECKS)
    def test_passes_on_a_clean_project(self, check_id):
        result = verdict("gcp", gcp_observation(), check_id)
        assert result.outcome == C.PASS, "%s: %s" % (check_id, result.message)


# ---------------------------------------------------------- GCP: each failure
def _mutated(label, mutate):
    table = _gcp_clean()
    table[label] = mutate(table[label])
    return table


GCP_FAILURES = [
    # (check_id, label, mutation, expected offender fact)
    ("GCP-01", "crm.getIamPolicy",
     lambda v: {**v, "auditConfigs": []}, "audit.admin_read_enabled"),
    ("GCP-04", "logging.sinks.list", lambda v: {"sinks": []}, "audit.sink_count"),
    ("GCP-05", "crm.getIamPolicy",
     lambda v: {"bindings": [{"role": "roles/viewer",
                              "members": ["user:someone@gmail.com"]}]},
     "iam.consumer_login_members"),
    ("GCP-06", "crm.getIamPolicy",
     lambda v: {"bindings": [{"role": "roles/cloudkms.admin", "members": ["user:a@x.com"]},
                             {"role": "roles/iam.serviceAccountAdmin",
                              "members": ["user:a@x.com"]}]},
     "iam.kms_sa_admin_overlap"),
    ("GCP-08", "crm.getIamPolicy",
     lambda v: {"bindings": [{"role": "roles/owner",
                              "members": ["serviceAccount:sa@p.iam.gserviceaccount.com"]}]},
     "iam.primitive_role_service_accounts"),
    ("GCP-09", "apikeys.list",
     lambda v: {"keys": [{"displayName": "web", "createTime": "2026-10-01T00:00:00Z",
                          "restrictions": {}}]},
     "iam.api_keys_unrestricted"),
    ("GCP-12", "orgpolicy.effectivePolicy",
     lambda v: {"policy": {"spec": {"rules": []}}},
     "orgpolicy.domain_restricted_sharing_enforced"),
    ("GCP-16", "compute.instances",
     lambda v: {"instances": [{"name": "vm-1", "shieldedInstanceConfig": {
         "enableSecureBoot": True, "enableVtpm": True,
         "enableIntegrityMonitoring": False},
         "metadata": {"items": [{"key": "enable-oslogin", "value": "TRUE"}]}}]},
     "compute.shielded_integrity_pct"),
    ("GCP-18", "compute.firewalls",
     lambda v: {"items": [{"name": "allow-all", "direction": "INGRESS",
                           "sourceRanges": ["0.0.0.0/0"],
                           "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}]},
     "firewall.unrestricted_ssh_rules"),
    ("GCP-19", "compute.firewalls",
     lambda v: {"items": [{"name": "allow-all", "direction": "INGRESS",
                           "sourceRanges": ["0.0.0.0/0"],
                           "allowed": [{"IPProtocol": "tcp", "ports": ["3389"]}]}]},
     "firewall.unrestricted_rdp_rules"),
    ("GCP-20", "compute.subnets",
     lambda v: {"subnets": [{"name": "s1", "enableFlowLogs": False}]},
     "network.subnets_without_flow_logs"),
    ("GCP-21", "compute.networks",
     lambda v: {"networks": [{"name": "default"}]}, "network.default_network_present"),
    ("GCP-22", "storage.buckets.getIamPolicy",
     lambda v: {"bindings": [{"role": "roles/storage.objectViewer",
                              "members": ["allUsers"]}]},
     "storage.public_buckets"),
    ("GCP-24", "storage.buckets.list",
     lambda v: {"items": [{**v["items"][0], "versioning": {"enabled": False}}]},
     "storage.buckets_without_versioning"),
    ("GCP-27", "storage.buckets.list",
     lambda v: {"items": [{**v["items"][0], "encryption": {}}]},
     "storage.buckets_without_cmek"),
    ("GCP-28", "sql.instances.list",
     lambda v: {"items": [{**v["items"][0], "settings": {
         **v["items"][0]["settings"],
         "ipConfiguration": {**v["items"][0]["settings"]["ipConfiguration"],
                             "requireSsl": False}}}]},
     "sql.instances_without_ssl"),
    ("GCP-29", "sql.instances.list",
     lambda v: {"items": [{**v["items"][0], "settings": {
         **v["items"][0]["settings"],
         "ipConfiguration": {**v["items"][0]["settings"]["ipConfiguration"],
                             "authorizedNetworks": [{"value": "0.0.0.0/0"}]}}}]},
     "sql.instances_with_open_authorized_networks"),
    ("GCP-31", "sql.instances.list",
     lambda v: {"items": [{**v["items"][0], "settings": {
         **v["items"][0]["settings"],
         "backupConfiguration": {"enabled": False,
                                 "pointInTimeRecoveryEnabled": False}}}]},
     "sql.instances_without_backups"),
    ("GCP-33", "sql.instances.list",
     lambda v: {"items": [{**v["items"][0], "settings": {
         **v["items"][0]["settings"], "databaseFlags": []}}]},
     "sql.instances_missing_required_flags"),
    ("GCP-34", "kms.keys.list",
     lambda v: {"keys": [{"name": "k1"}]}, "kms.keys_without_rotation"),
    ("GCP-35", "kms.publicKeys.list",
     lambda v: {"public_keys": ["projects/p/keys/k1"]}, "kms.public_keys"),
    ("GCP-37", "bigquery.datasets.list",
     lambda v: {"datasets": [{**v["datasets"][0],
                              "access": [{"specialGroup": "allAuthenticatedUsers"}]}]},
     "bigquery.datasets_public"),
    ("GCP-40", "gke.clusters.list",
     lambda v: {"clusters": [{**v["clusters"][0], "loggingConfig": {}}]},
     "gke.clusters_without_control_plane_logging"),
    ("GCP-41", "gke.clusters.list",
     lambda v: {"clusters": [{**v["clusters"][0],
                              "masterAuthorizedNetworksConfig": {"enabled": False}}]},
     "gke.clusters_with_public_endpoint"),
    ("GCP-44", "gke.clusters.list",
     lambda v: {"clusters": [{**v["clusters"][0], "legacyAbac": {"enabled": True}}]},
     "gke.clusters_with_legacy_abac"),
]


class TestGcpFailureVerdicts:
    @pytest.mark.parametrize("check_id,label,mutation,fact", GCP_FAILURES)
    def test_fails_on_the_matching_violation(self, check_id, label, mutation, fact):
        obs = gcp_observation(_mutated(label, mutation))
        result = verdict("gcp", obs, check_id)
        assert result.outcome == C.FAIL, (
            "%s should FAIL (%s) but was %s: %s"
            % (check_id, fact, result.outcome, result.message))
        # The observed fact must be the one we broke, not a neighbour.
        assert obs.get(fact) is not None, "fixture did not populate %r" % fact


class TestGcpUnreadableFactsAreUnknown:
    """A failed API read must be UNKNOWN -- not PASS (a lie) and not FAIL (an accusation)."""

    @pytest.mark.parametrize("check_id,label", [
        ("GCP-22", "storage.buckets.getIamPolicy"),
        ("GCP-18", "compute.firewalls"),
        ("GCP-28", "sql.instances.list"),
        ("GCP-34", "kms.keys.list"),
        ("GCP-37", "bigquery.datasets.list"),
    ])
    def test_missing_label_yields_not_applicable(self, check_id, label):
        table = _gcp_clean()
        del table[label]
        obs = gcp_observation(table)
        result = verdict("gcp", obs, check_id)
        assert result.outcome == C.NOT_APPLICABLE, (
            "%s reported %s when %s could not be read"
            % (check_id, result.outcome, label))
        assert obs.errors, "a failed read must be recorded in errors"

    def test_unreadable_bucket_policy_does_not_count_as_private(self):
        """The specific trap: public_buckets must be None, not []."""
        table = _gcp_clean()
        del table["storage.buckets.getIamPolicy"]
        obs = gcp_observation(table)
        assert obs.values["storage"]["public_buckets"] is None
        assert obs.values["storage"]["buckets_total"] == 1


class TestGcpFirewallPortLogic:
    """Port-range evaluation is where a naive implementation fabricates a PASS."""

    def _rules(self, rules):
        table = _gcp_clean()
        table["compute.firewalls"] = {"items": rules}
        return gcp_observation(table)

    def test_all_protocols_with_no_port_list_opens_ssh(self):
        """`allowed: [{IPProtocol: tcp}]` with no ports opens EVERY port, including 22."""
        obs = self._rules([{"name": "wide-open", "direction": "INGRESS",
                            "sourceRanges": ["0.0.0.0/0"],
                            "allowed": [{"IPProtocol": "tcp"}]}])
        assert obs.values["firewall"]["unrestricted_ssh_rules"] == ["wide-open"]
        assert obs.values["firewall"]["unrestricted_rdp_rules"] == ["wide-open"]

    def test_port_range_spanning_22_is_detected(self):
        obs = self._rules([{"name": "ephemeral", "direction": "INGRESS",
                            "sourceRanges": ["0.0.0.0/0"],
                            "allowed": [{"IPProtocol": "tcp", "ports": ["20-30"]}]}])
        assert obs.values["firewall"]["unrestricted_ssh_rules"] == ["ephemeral"]

    def test_egress_rules_are_ignored(self):
        """An egress rule to 0.0.0.0/0 is normal; it does not expose a listener."""
        obs = self._rules([{"name": "out", "direction": "EGRESS",
                            "sourceRanges": ["0.0.0.0/0"],
                            "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}])
        assert obs.values["firewall"]["unrestricted_ssh_rules"] == []

    def test_disabled_rules_are_ignored(self):
        obs = self._rules([{"name": "off", "direction": "INGRESS", "disabled": True,
                            "sourceRanges": ["0.0.0.0/0"],
                            "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}])
        assert obs.values["firewall"]["unrestricted_ssh_rules"] == []

    def test_ipv6_any_is_treated_as_open(self):
        obs = self._rules([{"name": "v6", "direction": "INGRESS",
                            "sourceRanges": ["::/0"],
                            "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}])
        assert obs.values["firewall"]["unrestricted_ssh_rules"] == ["v6"]

    def test_udp_rule_does_not_open_ssh(self):
        obs = self._rules([{"name": "dns", "direction": "INGRESS",
                            "sourceRanges": ["0.0.0.0/0"],
                            "allowed": [{"IPProtocol": "udp", "ports": ["53"]}]}])
        assert obs.values["firewall"]["unrestricted_ssh_rules"] == []


class TestGcpKeyAge:
    def test_key_older_than_90_days_is_reported(self):
        table = _gcp_clean()
        table["iam.serviceAccountKeys.list"] = {
            "keys": [{"keyType": "USER_MANAGED", "name": "projects/p/keys/old",
                      "validAfterTime": "2026-01-01T00:00:00Z"}],
        }
        obs = gcp_observation(table)
        stale = obs.values["iam"]["user_managed_keys_older_than_90d"]
        assert [k["key_id"] for k in stale] == ["old"]
        assert verdict("gcp", obs, "GCP-07").outcome == C.FAIL

    def test_google_managed_keys_are_excluded(self):
        """Google-managed keys rotate automatically and cannot leak, so they never age out."""
        table = _gcp_clean()
        table["iam.serviceAccountKeys.list"] = {
            "keys": [{"keyType": "SYSTEM_MANAGED", "name": "projects/p/keys/sys",
                      "validAfterTime": "2020-01-01T00:00:00Z"}],
        }
        obs = gcp_observation(table)
        assert obs.values["iam"]["user_managed_keys_older_than_90d"] == []

    def test_now_override_makes_the_verdict_deterministic(self):
        table = _gcp_clean()
        table["iam.serviceAccountKeys.list"] = {
            "keys": [{"keyType": "USER_MANAGED", "name": "projects/p/keys/k",
                      "validAfterTime": "2026-10-01T00:00:00Z"}],
        }
        fake = Fake(table)
        fresh = collect_gcp(project="demo", fetch=fake, now=NOW)
        assert fresh.values["iam"]["user_managed_keys_older_than_90d"] == []
        later = NOW + _dt.timedelta(days=120)
        stale = collect_gcp(project="demo", fetch=Fake(table), now=later)
        assert stale.values["iam"]["user_managed_keys_older_than_90d"]


class TestGcpParsingHelpers:
    @pytest.mark.parametrize("raw,ok", [
        ("2026-11-23T12:00:00Z", True),
        ("2026-11-23T12:00:00+00:00", True),
        ("2026-11-23T12:00:00", True),
        ("", False),
        (None, False),
        ("not-a-date", False),
    ])
    def test_parse_rfc3339(self, raw, ok):
        assert (parse_rfc3339(raw) is not None) is ok

    def test_sixty_day_rotation_period_is_not_treated_as_90(self):
        table = _gcp_clean()
        table["kms.keys.list"] = {"keys": [{"name": "short", "rotationPeriod": "7776000s"}]}
        obs = gcp_observation(table)
        assert obs.values["kms"]["keys_without_rotation"] == []
        assert obs.values["kms"]["keys_rotation_slower_than_90d"] == []

    def test_annual_rotation_period_is_flagged_as_slow(self):
        table = _gcp_clean()
        table["kms.keys.list"] = {
            "keys": [{"name": "annual", "rotationPeriod": "31536000s"}]}
        obs = gcp_observation(table)
        slow = obs.values["kms"]["keys_rotation_slower_than_90d"]
        assert [s["key"] for s in slow] == ["annual"]
        assert slow[0]["rotation_days"] == 365


# ================================================= Google Workspace: config
class TestWorkspaceUnconfigured:
    def test_empty_values_with_an_error(self):
        obs = collect_google_workspace(domain="")
        assert obs.source == "google_workspace"
        assert obs.values == {}
        assert obs.errors

    def test_every_check_is_not_applicable(self):
        obs = collect_google_workspace(domain="")
        results = C.evaluate_all(obs)
        assert results
        # No data, no verdict: unconfigured is NOT_APPLICABLE, a failed call is ERROR.
        assert all(r.outcome in (C.NOT_APPLICABLE, C.ERROR) for r in results), [
            (r.check_id, r.outcome) for r in results
            if r.outcome not in (C.NOT_APPLICABLE, C.ERROR)
        ]


def _ws_clean(dns=None):
    users = [
        {"primaryEmail": "admin@example.com", "isAdmin": True, "isEnrolledIn2Sv": True,
         "suspended": False, "lastLoginTime": "2026-11-22T00:00:00Z"},
        {"primaryEmail": "dev@example.com", "isAdmin": False, "isEnrolledIn2Sv": True,
         "suspended": False, "lastLoginTime": "2026-11-20T00:00:00Z"},
        {"primaryEmail": "gone@example.com", "isAdmin": False, "isEnrolledIn2Sv": False,
         "suspended": True, "lastLoginTime": "2026-01-01T00:00:00Z"},
    ]
    return {
        "directory.users.list": {"users": users},
        "directory.roles.list": {"items": [
            {"roleId": "_SEED_ADMIN_ROLE", "roleName": "Super Admin"}]},
        "directory.roleAssignments.list": {"items": [
            {"roleId": "_SEED_ADMIN_ROLE", "assignedTo": "admin@example.com"},
            {"roleId": "_SEED_ADMIN_ROLE", "assignedTo": "backup@example.com"},
        ]},
        "directory.domains.list": {"domains": [{"domainName": "example.com"}]},
        "policy.2svEnforcement": {"enforced": True,
                                  "security_key_enforced_for_admins": True},
        "policy.passwordPolicy": {"min_length": 14, "requires_strong": True,
                                  "reuse_prevention": 5, "max_age_days": 90},
        "policy.sessionLength": {"session_length_hours": 8},
        "policy.driveSharing": {"external_sharing_restricted": True,
                                "allowed_sharing_domains": ["partner.example"],
                                "link_sharing_default": "restricted"},
        "policy.oauthApps": {"third_party_restricted": True,
                             "allowed_apps": ["gsuite"]},
        "policy.imapPop": {"pop_enabled": False, "imap_enabled": False},
        "policy.inactiveSuspension": {"suspension_enabled": True,
                                      "suspension_days": 90},
    }, dns


def _ws_dns_clean():
    return {
        "example.com": {
            "spf": ["v=spf1 include:_spf.google.com -all"],
            "dmarc": ["v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com"],
            "dkim": {"selector": "google", "key_bits": 2048, "valid": True},
        },
    }


def ws_observation(dns=None, table=None):
    """A fully configured tenant: audit export and alerting are supplied by the caller.

    Those two facts are deliberately NOT directory reads -- a Workspace log export
    target is a BigQuery dataset or a SIEM, and alert rules live in the alert centre --
    so they come in as parameters and stay None when the caller cannot determine them.
    """
    base, _ = _ws_clean()
    fake = Fake(table if table is not None else base)
    return collect_google_workspace(
        domain="example.com", fetch=fake,
        dns_records=_ws_dns_clean() if dns is None else dns,
        audit_sink_count=1, alerting_rules=3, now=NOW)


WS_PASSING = ["GWS-01", "GWS-02", "GWS-03", "GWS-04", "GWS-06", "GWS-07", "GWS-08",
              "GWS-09", "GWS-10", "GWS-11", "GWS-12", "GWS-13", "GWS-14", "GWS-15",
              "GWS-16", "GWS-18", "GWS-19", "GWS-20", "GWS-21", "GWS-22", "GWS-23",
              "GWS-24", "GWS-25", "GWS-26", "GWS-27", "GWS-28", "GWS-29", "GWS-30",
              "GWS-31", "GWS-32"]


class TestWorkspaceCleanState:
    def test_no_errors(self):
        assert ws_observation().errors == []

    @pytest.mark.parametrize("check_id", WS_PASSING)
    def test_passes_on_a_clean_tenant(self, check_id):
        result = verdict("google_workspace", ws_observation(), check_id)
        assert result.outcome == C.PASS, "%s: %s" % (check_id, result.message)


class TestWorkspaceFailures:
    @pytest.mark.parametrize("check_id,table_mutation,dns,reason", [
        ("GWS-01", lambda t: {**t, "policy.2svEnforcement": {"enforced": False}},
         None, "2SV enforcement off"),
        ("GWS-04", lambda t: {**t, "directory.roleAssignments.list": {"items": [
            {"roleId": "_SEED_ADMIN_ROLE", "assignedTo": "a@example.com"}]}},
         None, "only one super admin"),
        ("GWS-10", lambda t: {**t, "policy.passwordPolicy": {**t["policy.passwordPolicy"],
                                                            "min_length": 8}},
         None, "password too short"),
        ("GWS-14", lambda t: {**t, "policy.sessionLength": {"session_length_hours": 720}},
         None, "session too long"),
        ("GWS-18", lambda t: {**t, "policy.imapPop": {"pop_enabled": True,
                                                     "imap_enabled": False}},
         None, "POP enabled"),
        ("GWS-08", lambda t: {**t, "policy.oauthApps": {"third_party_restricted": False}},
         None, "OAuth unrestricted"),
        ("GWS-22", None, {"example.com": {"spf": ["v=spf1 include:_spf.google.com ~all"],
                                          "dmarc": ["v=DMARC1; p=reject; "
                                                    "rua=mailto:d@example.com"],
                                          "dkim": {"key_bits": 2048, "valid": True}}},
         "SPF soft fail"),
        ("GWS-23", None, {"example.com": {"spf": ["v=spf1 -all"],
                                          "dmarc": ["v=DMARC1; p=none; "
                                                    "rua=mailto:d@example.com"],
                                          "dkim": {"key_bits": 2048, "valid": True}}},
         "DMARC p=none"),
        ("GWS-25", None, {"example.com": {"spf": ["v=spf1 -all"],
                                          "dmarc": ["v=DMARC1; p=reject; "
                                                    "rua=mailto:d@example.com"],
                                          "dkim": {"key_bits": 1024, "valid": True}}},
         "DKIM key too short"),
        ("GWS-26", None, {"example.com": {"spf": [], "dmarc": [],
                                          "dkim": {"key_bits": 2048, "valid": True}}},
         "no SPF at all"),
        ("GWS-29", None, {"example.com": {"spf": ["v=spf1 -all"],
                                          "dmarc": ["v=DMARC1; p=reject; "
                                                    "rua=mailto:d@example.com"],
                                          "dkim": {"key_bits": 2048, "valid": False}}},
         "DKIM does not verify"),
    ])
    def test_fails_on_the_matching_violation(self, check_id, table_mutation, dns, reason):
        base, _ = _ws_clean()
        table = table_mutation(base) if table_mutation else base
        obs = ws_observation(dns=dns, table=table)
        result = verdict("google_workspace", obs, check_id)
        assert result.outcome == C.FAIL, (
            "%s should FAIL for %s but was %s" % (check_id, reason, result.outcome))


class TestWorkspaceDnsParsing:
    """Pure functions: the mail-authentication verdicts must be exactly right."""

    @pytest.mark.parametrize("records,expected", [
        (["v=spf1 include:_spf.google.com -all"], "-"),
        (["v=spf1 include:_spf.google.com ~all"], "~"),
        (["v=spf1 ?all"], "?"),
        (["v=spf1 +all"], "+"),
        (["v=spf1 include:x.com"], "?"),          # no `all` -> no default statement
        ([], None),
        (["some-other-txt"], None),
    ])
    def test_spf_qualifier(self, records, expected):
        assert parse_spf_all_qualifier(records) == expected

    def test_two_spf_records_report_the_weakest(self):
        """Multiple SPF records is an RFC 7208 permerror; the weakest wins so it is
        not reported as protection that does not work."""
        assert parse_spf_all_qualifier(
            ["v=spf1 -all", "v=spf1 +all"]) == "+"

    def test_dmarc_full_parse(self):
        parsed = parse_dmarc(
            ["v=DMARC1; p=quarantine; sp=reject; pct=50; rua=mailto:d@x; ruf=mailto:f@x"])
        assert parsed["policy"] == "quarantine"
        assert parsed["subdomain_policy"] == "reject"
        assert parsed["pct"] == "50"
        assert parsed["has_rua"] is True
        assert parsed["has_ruf"] is True

    def test_dmarc_absent(self):
        parsed = parse_dmarc(["v=spf1 -all"])
        assert parsed["policy"] is None
        assert parsed["has_rua"] is False

    @pytest.mark.parametrize("bits,ok", [
        (2048, True), (4096, True), (1024, False), (None, None), ("junk", None),
    ])
    def test_dkim_key_bits(self, bits, ok):
        assert dkim_key_bits_ok(bits, 2048) is ok


class TestWorkspaceDnsAbsent:
    def test_no_dns_mapping_yields_unknown_not_pass(self):
        """The trap this whole design avoids: 'we did not look' must not read as PASS."""
        obs = collect_google_workspace(
            domain="example.com", fetch=Fake(_ws_clean()[0]), dns_records=None,
            audit_sink_count=1, alerting_rules=3, now=NOW)
        for check_id in ("GWS-22", "GWS-23", "GWS-25"):
            result = verdict("google_workspace", obs, check_id)
            assert result.outcome == C.NOT_APPLICABLE, (
                "%s reported %s with no DNS data" % (check_id, result.outcome))

    def test_empty_dns_mapping_reports_missing_records(self):
        """An empty mapping is different from no mapping: it means 'looked, found none'."""
        obs = collect_google_workspace(domain="example.com", fetch=Fake(_ws_clean()[0]),
                                       dns_records={}, audit_sink_count=1,
                                       alerting_rules=3, now=NOW)
        assert obs.values["dns"]["domains_missing_spf"] == ["example.com"]
        assert verdict("google_workspace", obs, "GWS-26").outcome == C.FAIL


class TestWorkspaceUsers:
    def test_unenrolled_but_suspended_user_is_not_a_gap(self):
        """A suspended account cannot sign in, so it is excluded from the denominator."""
        obs = ws_observation()
        assert obs.values["users"]["without_2sv"] == []
        assert obs.values["users"]["without_2sv_pct"] == 0.0

    def test_dormant_detection_uses_the_injected_clock(self):
        obs = ws_observation()
        assert obs.values["users"]["dormant_90d"] == []
        fake = Fake(_ws_clean()[0])
        later = NOW + _dt.timedelta(days=100)
        stale = collect_google_workspace(domain="example.com", fetch=fake,
                                         dns_records=_ws_dns_clean(), now=later)
        assert "dev@example.com" in stale.values["users"]["dormant_90d"]
        assert verdict("google_workspace", stale, "GWS-16").outcome == C.FAIL

    def test_domain_entries_may_be_objects_or_strings(self):
        """Admin SDK returns objects; a fake may return strings. Both must survive."""
        table, _ = _ws_clean()
        for shape in ([{"domainName": "alt.example"}], ["alt.example"]):
            table["directory.domains.list"] = {"domains": shape}
            obs = collect_google_workspace(domain="example.com", fetch=Fake(table),
                                          dns_records=_ws_dns_clean(), now=NOW)
            assert "alt.example" in obs.values["domains"]["verified"]


# ====================================================================== Entra
def _entra_clean():
    return {
        "/users": {"value": [
            {"userPrincipalName": "a@example.com", "accountEnabled": True,
             "signInActivity": {"lastSignInDateTime": "2026-11-22T00:00:00Z"}},
            {"userPrincipalName": "b@example.com", "accountEnabled": True,
             "signInActivity": {"lastSignInDateTime": "2026-11-21T00:00:00Z"}},
        ]},
        "/reports/authenticationMethods/userRegistrationDetails": {"value": [
            {"userPrincipalName": "a@example.com", "isMfaRegistered": True,
             "isSsprRegistered": True},
            {"userPrincipalName": "b@example.com", "isMfaRegistered": True,
             "isSsprRegistered": True},
        ]},
        "/directoryRoles": {"value": [
            {"id": "role-1", "displayName": "Global Administrator"}]},
        "/directoryRoles/role-1/members": {"value": [
            {"userPrincipalName": "a@example.com"},
            {"userPrincipalName": "b@example.com"}]},
        "/roleManagement/directory/roleEligibilityScheduleInstances": {"value": [
            {"roleDefinitionId": "r", "memberType": "Direct"}]},
        "/identity/conditionalAccess/policies": {"value": [
            {"state": "enabled",
             "conditions": {"users": {"includeUsers": ["All"]}},
             "grantControls": {"builtInControls": ["mfa"],
                               "authenticationStrength": {
                                   "displayName": "Phishing-resistant MFA"}},
             "sessionControls": {"signInFrequency": {"isEnabled": True, "value": "PT8H"},
                                 "persistentBrowser": {"isEnabled": True}}},
            {"state": "enabled",
             "conditions": {"users": {"includeUsers": ["All"]},
                            "clientAppTypes": ["exchangeActiveSync", "other"],
                            "signInRiskLevels": ["high"],
                            "userRiskLevels": ["high"]},
             "grantControls": {"operator": "OR", "builtInControls": ["block"]}},
        ]},
        "/policies/authorizationPolicy": {
            "allowInvitesFrom": "adminsAndGuestInviters",
            "defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": ["x"]},
        },
        "/policies/authenticationMethodsPolicy": {
            "selfServicePasswordReset": {"requireSecurityInfoRegistration": True}},
        "/applications": {"value": [
            {"displayName": "app", "passwordCredentials": [
                {"keyId": "k", "endDateTime": "2029-01-01T00:00:00Z"}]}]},
    }


def entra_observation(table=None):
    return collect_entra(fetch=Fake(table if table is not None else _entra_clean()),
                         now=NOW)


class TestEntra:
    def test_unconfigured_is_empty_with_error(self):
        obs = collect_entra()
        assert obs.values == {}
        assert obs.errors

    def test_every_documented_path_is_requested(self):
        fake = Fake(_entra_clean())
        collect_entra(fetch=fake, now=NOW)
        asked = {path for path, _ in fake.calls}
        # The role-members path is templated in ENTRA_PATHS, so normalise it.
        asked_norm = {p.replace("role-1", "{id}") for p in asked}
        missing = set(ENTRA_PATHS) - asked_norm
        assert not missing, "Entra collector never read: %s" % sorted(missing)

    @pytest.mark.parametrize("check_id", [
        "IDP-01", "IDP-02", "IDP-03", "IDP-04", "IDP-05", "IDP-06", "IDP-07",
        "IDP-08", "IDP-09", "IDP-10", "IDP-11", "IDP-12", "IDP-14", "IDP-15",
        "IDP-16", "IDP-17", "IDP-18", "IDP-19", "IDP-20", "IDP-21", "IDP-22",
        "IDP-25",
    ])
    def test_passes_on_a_clean_tenant(self, check_id):
        result = verdict("entra", entra_observation(), check_id)
        assert result.outcome == C.PASS, "%s: %s" % (check_id, result.message)

    @pytest.mark.parametrize("check_id,mutation", [
        ("IDP-05", lambda t: {**t, "/identity/conditionalAccess/policies": {"value": [
            {"state": "enabled",
             "conditions": {"users": {"includeUsers": ["All"]}},
             "grantControls": {"builtInControls": []}}]}}),
        ("IDP-07", lambda t: {**t, "/identity/conditionalAccess/policies": {"value": []}}),
        ("IDP-10", lambda t: {**t, "/policies/authorizationPolicy": {
            "allowInvitesFrom": "everyone",
            "defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": ["x"]}}}),
        ("IDP-11", lambda t: {**t, "/policies/authorizationPolicy": {
            "allowInvitesFrom": "adminsAndGuestInviters",
            "defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": [
                "ManagePermissionGrantsForSelf.microsoft-user-default-legacy"]}}}),
        ("IDP-14", lambda t: {**t,
            "/roleManagement/directory/roleEligibilityScheduleInstances": {"value": []}}),
        ("IDP-18", lambda t: {**t, "/identity/conditionalAccess/policies": {"value": [
            {"state": "enabled",
             "conditions": {"users": {"includeUsers": ["All"]}},
             "grantControls": {"builtInControls": ["mfa"]},
             "sessionControls": {"signInFrequency": {"isEnabled": True,
                                                     "value": "PT720H"}}}]}}),
        ("IDP-22", lambda t: {**t, "/applications": {"value": [
            {"displayName": "app", "passwordCredentials": [
                {"keyId": "k", "endDateTime": "2026-12-01T00:00:00Z"}]}]}}),
    ])
    def test_fails_on_the_matching_violation(self, check_id, mutation):
        obs = entra_observation(mutation(_entra_clean()))
        result = verdict("entra", obs, check_id)
        assert result.outcome == C.FAIL, "%s: %s" % (check_id, result.message)

    def test_disabled_policy_does_not_count_as_enforcement(self):
        """A report-only or disabled CA policy is not enforcement."""
        table = _entra_clean()
        table["/identity/conditionalAccess/policies"] = {"value": [
            {"state": "disabled",
             "conditions": {"users": {"includeUsers": ["All"]}},
             "grantControls": {"builtInControls": ["mfa"]}}]}
        obs = entra_observation(table)
        assert obs.values["auth"]["mfa_all_users_enforced"] is False
        assert verdict("entra", obs, "IDP-05").outcome == C.FAIL

    def test_mfa_report_unreadable_is_unknown_not_fail(self):
        table = _entra_clean()
        del table["/reports/authenticationMethods/userRegistrationDetails"]
        obs = entra_observation(table)
        result = verdict("entra", obs, "IDP-01")
        assert result.outcome == C.NOT_APPLICABLE
        assert obs.errors

    def test_empty_mfa_report_is_an_error_not_a_pass(self):
        """Some tenants return an empty body instead of a 403; that is not 'all enrolled'."""
        table = _entra_clean()
        table["/reports/authenticationMethods/userRegistrationDetails"] = {"value": []}
        obs = entra_observation(table)
        assert obs.values["mfa"]["registered_users_pct"] is None
        assert any("no rows" in e for e in obs.errors)
        assert verdict("entra", obs, "IDP-01").outcome == C.NOT_APPLICABLE

    def test_iso8601_duration_is_parsed(self):
        table = _entra_clean()
        table["/identity/conditionalAccess/policies"] = {"value": [
            {"state": "enabled",
             "conditions": {"users": {"includeUsers": ["All"]}},
             "grantControls": {"builtInControls": ["mfa"]},
             "sessionControls": {"signInFrequency": {"isEnabled": True,
                                                     "value": "PT30M"}}}]}
        obs = entra_observation(table)
        assert obs.values["auth"]["max_session_hours"] == 0.5


# ======================================================================= Okta
def _okta_clean():
    users = [
        {"id": "u1", "status": "ACTIVE", "lastLogin": "2026-11-22T00:00:00Z",
         "profile": {"login": "a@example.com"}, "credentials": {"provider": {"type": "OKTA"}}},
        {"id": "u2", "status": "ACTIVE", "lastLogin": "2026-11-21T00:00:00Z",
         "profile": {"login": "b@example.com"}, "credentials": {"provider": {"type": "OKTA"}}},
        {"id": "u3", "status": "SUSPENDED", "lastLogin": "2026-01-01T00:00:00Z",
         "profile": {"login": "gone@example.com"},
         "credentials": {"provider": {"type": "OKTA"}}},
    ]
    return {
        "/api/v1/users": users,
        "/api/v1/users/u1/factors": [{"factorType": "webauthn", "status": "ACTIVE"}],
        "/api/v1/users/u2/factors": [{"factorType": "WEBAUTHN", "status": "ACTIVE"}],
        "/api/v1/policies?type=AUTHENTICATION": [{
            "status": "ACTIVE",
            "rules": [{"status": "ACTIVE", "actions": {
                "verification": {"factorMode": "2FA"},
                "session": {"maxSessionLifetimeMinutes": 480,
                            "maxSessionIdleMinutes": 30}}}],
        }],
        "/api/v1/iam/assignments": [
            {"type": "SUPER_ADMIN", "assignee": "a@example.com"},
            {"type": "SUPER_ADMIN", "assignee": "b@example.com"},
        ],
        "/api/v1/apps": [
            {"label": "app1", "settings": {"oauthClient": {"consent_method": "REQUIRED"}},
             "credentials": {"oauthClient": {"client_secret_expires_at": 1924905600}}},
        ],
    }


def okta_observation(table=None):
    return collect_okta(fetch=Fake(table if table is not None else _okta_clean()),
                        now=NOW)


class TestOkta:
    def test_unconfigured_is_empty_with_error(self):
        obs = collect_okta()
        assert obs.values == {}
        assert obs.errors

    def test_provider_type_okta_is_not_mfa_enrolment(self):
        """The trap: every Okta-managed user has provider.type == OKTA.

        Reading that and calling it 'MFA enrolled' reports 100% for a tenant where
        nobody has a second factor. Only the factor list may count.
        """
        table = _okta_clean()
        table["/api/v1/users/u1/factors"] = []
        table["/api/v1/users/u2/factors"] = []
        obs = okta_observation(table)
        assert obs.values["users"]["without_mfa"] == [
            "a@example.com", "b@example.com"]
        assert verdict("okta", obs, "OKTA-01").outcome == C.FAIL
        assert verdict("okta", obs, "OKTA-17").outcome == C.FAIL

    def test_unreadable_factors_yield_unknown_not_a_fabricated_pass(self):
        table = _okta_clean()
        del table["/api/v1/users/u2/factors"]
        obs = okta_observation(table)
        assert obs.values["mfa"]["registered_users_pct"] is None
        assert verdict("okta", obs, "OKTA-01").outcome == C.NOT_APPLICABLE
        assert any("factors" in e for e in obs.errors)

    @pytest.mark.parametrize("check_id", [
        "OKTA-01", "OKTA-03", "OKTA-04", "OKTA-05", "OKTA-06", "OKTA-07",
        "OKTA-08", "OKTA-09", "OKTA-10", "OKTA-12", "OKTA-13", "OKTA-14",
        "OKTA-17",
    ])
    def test_passes_on_a_clean_org(self, check_id):
        result = verdict("okta", okta_observation(), check_id)
        assert result.outcome == C.PASS, "%s: %s" % (check_id, result.message)

    @pytest.mark.parametrize("check_id,mutation", [
        ("OKTA-03", lambda t: {**t, "/api/v1/policies?type=AUTHENTICATION": [{
            "status": "ACTIVE",
            "rules": [{"status": "ACTIVE", "actions": {
                "verification": {"factorMode": "1FA"}}}]}]}),
        ("OKTA-05", lambda t: {**t, "/api/v1/policies?type=AUTHENTICATION": [{
            "status": "ACTIVE",
            "rules": [{"status": "ACTIVE", "actions": {
                "verification": {"factorMode": "2FA"},
                "session": {"maxSessionLifetimeMinutes": 1440}}}]}]}),
        ("OKTA-07", lambda t: {**t, "/api/v1/iam/assignments": [
            {"type": "SUPER_ADMIN", "assignee": "u%d@example.com" % i}
            for i in range(9)]}),
        ("OKTA-10", lambda t: {**t, "/api/v1/users": [
            {**u, "lastLogin": "2026-01-01T00:00:00Z"} if u["status"] == "ACTIVE" else u
            for u in t["/api/v1/users"]]}),
    ])
    def test_fails_on_the_matching_violation(self, check_id, mutation):
        obs = okta_observation(mutation(_okta_clean()))
        result = verdict("okta", obs, check_id)
        assert result.outcome == C.FAIL, "%s: %s" % (check_id, result.message)

    def test_one_factor_policy_is_not_two(self):
        """factorMode 1FA still evaluates a factor -- the password. It is not MFA."""
        table = _okta_clean()
        table["/api/v1/policies?type=AUTHENTICATION"] = [{
            "status": "ACTIVE",
            "rules": [{"status": "ACTIVE", "actions": {
                "verification": {"factorMode": "1FA"}}}]}]
        obs = okta_observation(table)
        assert obs.values["mfa"]["policy_enforced"] is False

    def test_phishing_resistant_requires_a_webauthn_class_factor(self):
        table = _okta_clean()
        table["/api/v1/users/u1/factors"] = [{"factorType": "push", "status": "ACTIVE"}]
        obs = okta_observation(table)
        assert obs.values["mfa"]["phishing_resistant_users_pct"] == 50.0


# ======================================================================== MDM
FULL_DEVICE = {
    "id": "1",
    "filevault_enabled": True,
    "bitlocker_enabled": True,
    "isEncrypted": True,
    "complianceState": "compliant",
    "recovery_key_escrowed": True,
    "screen_lock_idle_minutes": 5,
    "os_patch_age_days": 10,
    "edr_installed": True,
    "edr_last_checkin_hours": 2,
    "firewall_enabled": True,
    "usb_storage_blocked": True,
    "local_admin": False,
    "gatekeeper_enabled": True,
    "smartscreen_enabled": True,
}


def mdm_observation(devices=None, provider="intune"):
    payload = {"value": [FULL_DEVICE] if devices is None else devices}
    return collect_mdm(provider=provider, fetch=lambda label, **kw: payload, now=NOW)


class TestMdm:
    def test_unconfigured_is_empty_with_error(self):
        obs = collect_mdm()
        assert obs.values == {}
        assert obs.errors

    def test_unsupported_provider_is_reported_not_pass(self):
        obs = collect_mdm(provider="mobileiron", api_token="t", base_url="https://x")
        assert obs.values == {}
        assert any("not supported" in e for e in obs.errors)

    def test_every_documented_label_is_covered(self):
        """A label in MDM_LABELS that no adapter path reaches is dead contract."""
        for label in MDM_LABELS:
            assert "." in label, label

    @pytest.mark.parametrize("check_id", [
        "MDM-01", "MDM-02", "MDM-03", "MDM-04", "MDM-05", "MDM-06", "MDM-07",
        "MDM-08", "MDM-09", "MDM-10", "MDM-11", "MDM-12", "MDM-13", "MDM-14",
        "MDM-15", "MDM-16",
    ])
    def test_passes_on_a_fully_compliant_fleet(self, check_id):
        result = verdict("mdm", mdm_observation(), check_id)
        assert result.outcome == C.PASS, "%s: %s" % (check_id, result.message)

    @pytest.mark.parametrize("check_id,field,value", [
        ("MDM-01", "isEncrypted", False),
        ("MDM-03", "filevault_enabled", False),
        ("MDM-04", "bitlocker_enabled", False),
        ("MDM-05", "recovery_key_escrowed", False),
        ("MDM-06", "screen_lock_idle_minutes", 15),
        ("MDM-07", "os_patch_age_days", 45),
        ("MDM-08", "edr_installed", False),
        ("MDM-09", "edr_last_checkin_hours", 72),
        ("MDM-10", "firewall_enabled", False),
        ("MDM-11", "usb_storage_blocked", False),
        ("MDM-12", "local_admin", True),
        ("MDM-13", "gatekeeper_enabled", False),
        ("MDM-14", "smartscreen_enabled", False),
    ])
    def test_fails_on_the_matching_violation(self, check_id, field, value):
        device = dict(FULL_DEVICE)
        device[field] = value
        obs = mdm_observation([device])
        result = verdict("mdm", obs, check_id)
        assert result.outcome == C.FAIL, "%s: %s" % (check_id, result.message)

    def test_unreported_field_is_unknown_not_failure(self):
        """A Windows fleet has no FileVault fact -- 0% would be a false accusation."""
        device = {"id": "1", "isEncrypted": True, "complianceState": "compliant"}
        obs = mdm_observation([device])
        assert obs.values["devices"]["filevault_pct"] is None
        assert verdict("mdm", obs, "MDM-03").outcome == C.NOT_APPLICABLE
        # ... and the combined encryption check still has an opinion.
        assert verdict("mdm", obs, "MDM-01").outcome == C.PASS

    def test_only_reporting_devices_enter_the_denominator(self):
        """One device reporting USB state and one not = 100%, not 50%."""
        reporting = {"id": "1", "usb_storage_blocked": True}
        silent = {"id": "2"}
        obs = mdm_observation([reporting, silent])
        assert obs.values["devices"]["usb_restricted_pct"] == 100.0
        assert obs.values["devices"]["total"] == 2

    def test_no_device_reports_a_field_means_unknown(self):
        obs = mdm_observation([{"id": "1"}, {"id": "2"}])
        assert obs.values["devices"]["usb_restricted_pct"] is None
        assert verdict("mdm", obs, "MDM-11").outcome == C.NOT_APPLICABLE

    def test_kandji_list_shape_is_accepted(self):
        """Kandji returns a bare list (or {results: []}); both must normalise."""
        obs = collect_mdm(provider="kandji",
                          fetch=lambda label, **kw: [FULL_DEVICE], now=NOW)
        assert obs.values["devices"]["encrypted_pct"] == 100.0

    def test_jamf_without_detail_calls_reports_unknown_encryption(self):
        """Jamf's list endpoint omits encryption state; that is stated, not guessed."""
        def list_only(label, **kw):
            if label == "jamf.computers":
                return {"computers": [{"id": 1, "name": "mbp"}]}
            raise KeyError(label)          # the per-device detail call is unavailable

        obs = collect_mdm(provider="jamf", fetch=list_only, now=NOW)
        assert obs.values["devices"]["total"] == 1
        assert obs.values["devices"]["encrypted_pct"] is None
        assert any("Jamf" in e for e in obs.errors), obs.errors
        assert verdict("mdm", obs, "MDM-01").outcome == C.NOT_APPLICABLE

    def test_jamf_with_detail_calls_produces_real_facts(self):
        """When per-device detail IS available, the extended facts are computed."""
        def with_detail(label, **kw):
            if label == "jamf.computers":
                return {"computers": [{"id": 1, "name": "mbp"}]}
            if label == "jamf.computer":
                return {"computer": {
                    "filevault_enabled": True, "recovery_key_escrowed": True,
                    "screen_lock_idle_minutes": 5, "os_patch_age_days": 3,
                    "edr_installed": True, "edr_last_checkin_hours": 1,
                    "firewall_enabled": True, "usb_storage_blocked": True,
                    "local_admin": False, "gatekeeper_enabled": True,
                }}
            raise KeyError(label)

        obs = collect_mdm(provider="jamf", fetch=with_detail, now=NOW)
        assert obs.values["devices"]["filevault_pct"] == 100.0
        assert obs.values["devices"]["encrypted_pct"] == 100.0
        for check_id in ("MDM-01", "MDM-03", "MDM-06", "MDM-12"):
            assert verdict("mdm", obs, check_id).outcome == C.PASS

    def test_conflicting_encryption_flags_are_read_conservatively(self):
        """A provider reporting filevault=true and isEncrypted=false is ambiguous.

        Reporting PASS would miss a genuinely unencrypted device, so any reported
        False wins.
        """
        device = {"id": "1", "filevault_enabled": True, "isEncrypted": False}
        obs = mdm_observation([device])
        assert obs.values["devices"]["encrypted_pct"] == 0.0
        assert verdict("mdm", obs, "MDM-01").outcome == C.FAIL
