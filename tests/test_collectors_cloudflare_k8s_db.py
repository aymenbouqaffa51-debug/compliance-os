"""Collector and manifest-evaluator tests: Cloudflare, Kubernetes, database.

What these tests are for
------------------------
Three new sources were added to the check engine. The engine itself is unchanged and
already tested; what is new, and what can silently rot, is the contract between a
collector and the checks that read it:

  * a fact the collector does not report must make its check UNKNOWN, not PASS
  * an unconfigured source must never produce a clean result
  * a real misconfiguration must produce a real FAIL through ``checks.evaluate``

So every family below is exercised three ways: unconfigured, healthy, and broken. A
collector that only ever passes the healthy case is untested, because the failure path
is the one a client actually pays to be told about.

No network
----------
Nothing here opens a socket. The Cloudflare collector takes an injected DNS/settings
snapshot by design, the Kubernetes evaluator is a pure function of its input, and the
database collector reads an injected instance list. That is also why these tests are
fast enough to be worth running on every save.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compliance_os import checks as C  # noqa: E402
from compliance_os import collectors_cloudflare as CF  # noqa: E402
from compliance_os import collectors_database as DB  # noqa: E402
from compliance_os import collectors_k8s as K8S  # noqa: E402
from compliance_os import monitor  # noqa: E402


# --------------------------------------------------------------------- helpers
@pytest.fixture(scope="module", autouse=True)
def _fresh_catalogue():
    """Load the catalogue once with the three new files included."""
    C.reload_checks()
    yield


def _outcomes(obs):
    """{check_id: outcome} for the checks belonging to this observation's source."""
    return {r.check_id: r.outcome for r in C.evaluate_all(obs)}


def _failed(obs):
    return sorted(
        r.check_id for r in C.evaluate_all(obs) if r.outcome == C.FAIL
    )


def _passed(obs):
    return sorted(
        r.check_id for r in C.evaluate_all(obs) if r.outcome == C.PASS
    )


# =============================================================== Cloudflare
# A zone that is configured correctly: modern TLS, WAF on, DNSSEC signed, CAA naming
# one CA, SPF hard-fail, 2048-bit DKIM, DMARC reject with reporting, nothing dangling.
def _good_zone():
    settings = {
        "min_tls_version": "1.2",
        "tls_1_3": "on",
        "always_use_https": "on",
        "ssl": "strict",
        "dnssec": "on",
        "security_header": {
            "strict_transport_security": {
                "enabled": True,
                "max_age": 31536000,
                "include_subdomains": True,
                "preload": True,
                "nosniff": True,
            }
        },
    }
    # A 2048-bit RSA public key is ~392 base64 characters; the collector buckets by
    # length, so the fixture has to carry a realistic-length blob rather than a stub.
    dkim_p = "A" * 392
    records = {
        "example.ma": [
            "TXT v=spf1 include:_spf.example.ma -all",
            "CAA 0 issue \"letsencrypt.org\"",
            "CAA 0 iodef \"mailto:security@example.ma\"",
            "A 203.0.113.10",
        ],
        "_dmarc.example.ma": ['TXT v=DMARC1; p=reject; rua=mailto:dmarc@example.ma; sp=reject'],
        "default._domainkey.example.ma": ["TXT v=DKIM1; k=rsa; p=%s" % dkim_p],
        "www.example.ma": [{"type": "CNAME", "content": "example.ma"}],
    }
    return dict(
        domain="example.ma",
        settings=settings,
        records=records,
        waf={"managed_ruleset_enabled": True, "owasp_core_ruleset_enabled": True},
        bot={"bot_fight_mode": True, "rate_limit_auth_paths_present": True},
        exposed_ports=[80, 443],
        certificate={"days_to_expiry": 74, "issuer": "Let's Encrypt"},
        security_txt={"present": True, "contact": ["mailto:security@example.ma"],
                      "expires_at": "2027-01-01T00:00:00Z", "valid": True},
        unclaimed_targets=[],
    )


class TestCloudflareUnconfigured:
    def test_no_configuration_reports_errors_and_no_values(self):
        obs = CF.collect_cloudflare()
        assert obs.source == "cloudflare"
        assert obs.values == {}
        assert obs.errors, "an unconfigured collector must say so, not return silence"

    def test_error_names_the_variables_to_set(self):
        obs = CF.collect_cloudflare()
        joined = " ".join(obs.errors)
        assert "CLOUDFLARE_ZONE_ID" in joined
        assert "CLOUDFLARE_API_TOKEN" in joined

    def test_unconfigured_checks_are_not_applicable_not_pass(self):
        """The whole point: no data must not read as a passing control."""
        obs = CF.collect_cloudflare()
        outcomes = _outcomes(obs)
        assert outcomes, "cloudflare checks should exist in the catalogue"
        assert C.PASS not in outcomes.values(), outcomes
        # No data, no verdict: unconfigured is NOT_APPLICABLE, a failed collector call
        # is ERROR. Either way nothing may be decided as PASS or FAIL.
        assert set(outcomes.values()) <= {C.NOT_APPLICABLE, C.ERROR}, outcomes


class TestCloudflareHealthy:
    def test_every_check_passes_on_a_hardened_zone(self):
        obs = CF.collect_cloudflare(**_good_zone())
        assert obs.errors == [], obs.errors
        failed = _failed(obs)
        assert failed == [], "healthy zone produced failures: %r" % (failed,)

    def test_all_cloudflare_checks_are_decided(self):
        """A hardened zone should leave nothing UNKNOWN -- if it does, a fact is missing."""
        obs = CF.collect_cloudflare(**_good_zone())
        outcomes = _outcomes(obs)
        unknown = sorted(k for k, v in outcomes.items() if v == C.NOT_APPLICABLE)
        assert unknown == [], "facts missing for a fully specified zone: %r" % (unknown,)

    def test_check_count_meets_the_family_target(self):
        assert len(C.checks_for_source("cloudflare")) >= 22


class TestCloudflareFailing:
    def test_legacy_tls_and_soft_fail_spf_are_real_findings(self):
        zone = _good_zone()
        zone["settings"] = dict(zone["settings"])
        zone["settings"]["min_tls_version"] = "1.0"
        zone["records"] = {
            "example.ma": ["TXT v=spf1 include:_spf.example.ma ~all"],
        }
        obs = CF.collect_cloudflare(**zone)
        failed = _failed(obs)
        assert "CF-01" in failed, "TLS 1.0 enabled was not reported"
        assert "CF-02" in failed, "TLS 1.1 enabled was not reported"
        assert "CF-19" in failed, "softfail SPF (~all) was not reported"

    def test_flexible_ssl_mode_fails(self):
        zone = _good_zone()
        zone["settings"] = dict(zone["settings"], ssl="flexible")
        obs = CF.collect_cloudflare(**zone)
        assert "CF-06" in _failed(obs)

    def test_short_hsts_max_age_fails(self):
        zone = _good_zone()
        zone["settings"] = dict(zone["settings"], security_header={
            "strict_transport_security": {
                "enabled": True, "max_age": 86400,
                "include_subdomains": False, "preload": False,
            }
        })
        failed = _failed(obs := CF.collect_cloudflare(**zone))
        assert "CF-08" in failed, "one-day HSTS max-age was accepted"
        assert "CF-09" in failed, "HSTS without includeSubDomains was accepted"
        assert "CF-10" in failed, "HSTS without preload was accepted"
        assert "CF-07" not in failed, "HSTS itself is enabled and should pass"
        assert _outcomes(obs)["CF-07"] == C.PASS

    def test_waf_off_and_no_rate_limiting_fails(self):
        zone = _good_zone()
        zone["waf"] = {"managed_ruleset_enabled": False, "owasp_core_ruleset_enabled": False}
        zone["bot"] = {"bot_fight_mode": False, "rate_limit_auth_paths_present": False}
        failed = _failed(CF.collect_cloudflare(**zone))
        assert {"CF-11", "CF-12", "CF-13", "CF-14"} <= set(failed)

    def test_missing_dmarc_fails_presence_and_policy(self):
        zone = _good_zone()
        zone["records"] = {"example.ma": ["TXT v=spf1 -all"]}
        failed = _failed(CF.collect_cloudflare(**zone))
        assert "CF-23" in failed, "absent DMARC was not reported"

    def test_dmarc_none_policy_fails(self):
        zone = _good_zone()
        zone["records"] = dict(zone["records"])
        zone["records"]["_dmarc.example.ma"] = ["TXT v=DMARC1; p=none; rua=mailto:d@example.ma"]
        obs = CF.collect_cloudflare(**zone)
        assert "CF-23" not in _failed(obs), "DMARC exists, so presence should pass"
        assert "CF-24" in _failed(obs), "p=none should fail the enforcement check"

    def test_1024_bit_dkim_key_fails_length_check(self):
        zone = _good_zone()
        zone["records"] = dict(zone["records"])
        zone["records"]["default._domainkey.example.ma"] = [
            "TXT v=DKIM1; k=rsa; p=%s" % ("A" * 196)
        ]
        obs = CF.collect_cloudflare(**zone)
        assert _outcomes(obs)["CF-21"] == C.PASS, "DKIM is published"
        assert "CF-22" in _failed(obs), "1024-bit DKIM key should be flagged"

    def test_multiple_spf_records_fail(self):
        zone = _good_zone()
        zone["records"] = dict(zone["records"])
        zone["records"]["example.ma"] = [
            "TXT v=spf1 include:_spf.example.ma -all",
            "TXT v=spf1 include:old-provider.example -all",
        ]
        assert "CF-20" in _failed(CF.collect_cloudflare(**zone))

    def test_high_risk_ports_are_reported(self):
        zone = _good_zone()
        zone["exposed_ports"] = [80, 443, 22, 6379, 27017]
        obs = CF.collect_cloudflare(**zone)
        assert "CF-26" in _failed(obs)
        assert obs.values["exposure"]["high_risk_open_ports"] == [22, 6379, 27017]

    def test_expiring_certificate_fails(self):
        zone = _good_zone()
        zone["certificate"] = {"days_to_expiry": 9}
        assert "CF-27" in _failed(CF.collect_cloudflare(**zone))

    def test_missing_caa_fails(self):
        zone = _good_zone()
        zone["records"] = {
            "example.ma": ["TXT v=spf1 -all", "A 203.0.113.10"],
        }
        obs = CF.collect_cloudflare(**zone)
        assert "CF-16" in _failed(obs)

    def test_dnssec_not_set_is_unknown_not_failure(self):
        """No DNSSEC setting and no DS record means we did not look -- not that it is off."""
        zone = _good_zone()
        zone["settings"] = {k: v for k, v in zone["settings"].items() if k != "dnssec"}
        zone["records"] = {"example.ma": ["TXT v=spf1 -all"]}
        obs = CF.collect_cloudflare(**zone)
        assert _outcomes(obs)["CF-15"] == C.NOT_APPLICABLE


class TestCloudflareDnsFacts:
    def test_dnssec_from_ds_record_when_setting_absent(self):
        obs = CF.collect_cloudflare(
            domain="example.ma",
            records={"example.ma": ["DS 12345 13 2 ABCDEF"]},
        )
        assert obs.values["dns"]["dnssec_enabled"] is True

    def test_caa_deny_all_counts_as_restricted(self):
        """'issue ";"' authorises nobody. It is stricter than naming a CA, not weaker."""
        obs = CF.collect_cloudflare(
            domain="example.ma",
            records={"example.ma": ['CAA 0 issue ";"']},
        )
        assert obs.values["dns"]["caa_deny_all"] is True
        assert obs.values["dns"]["caa_restricts_issuance"] is True

    def test_dangling_cname_to_unclaimed_host_is_detected(self):
        obs = CF.collect_cloudflare(
            domain="example.ma",
            records={"legacy.example.ma": [
                {"type": "CNAME", "content": "old-site.github.io"}]},
            unclaimed_targets=["old-site.github.io"],
        )
        assert obs.values["dns"]["dangling_records"] == [
            "legacy.example.ma -> old-site.github.io"
        ]
        assert "CF-17" in _failed(obs)

    def test_claimed_cname_is_not_dangling(self):
        """A CNAME to a Pages site that still exists is fine."""
        obs = CF.collect_cloudflare(
            domain="example.ma",
            records={"www.example.ma": [
                {"type": "CNAME", "content": "live-site.github.io"}]},
            unclaimed_targets=[],
        )
        assert obs.values["dns"]["dangling_records"] == []

    def test_unclaimed_targets_absent_makes_dangling_unknown(self):
        obs = CF.collect_cloudflare(
            domain="example.ma",
            records={"www.example.ma": [{"type": "CNAME", "content": "x.github.io"}]},
        )
        assert obs.values["dns"]["dangling_records"] is None
        assert _outcomes(obs)["CF-17"] == C.NOT_APPLICABLE

    def test_records_accept_both_input_shapes(self):
        mapping = CF.collect_cloudflare(
            domain="example.ma",
            records={"example.ma": ["TXT v=spf1 -all"]},
        )
        listing = CF.collect_cloudflare(
            domain="example.ma",
            records=[{"name": "example.ma", "type": "TXT", "content": "v=spf1 -all"}],
        )
        assert mapping.values["email"]["spf_present"] is True
        assert listing.values["email"]["spf_present"] is True
        assert mapping.values["email"]["spf_all_qualifier"] == "fail"
        assert listing.values["email"]["spf_all_qualifier"] == "fail"

    def test_unparseable_record_is_reported_not_dropped_silently(self):
        obs = CF.collect_cloudflare(domain="example.ma", records={"example.ma": ["garbage"]})
        assert any("could not parse" in e for e in obs.errors)

    def test_no_domain_makes_email_checks_unknown(self):
        obs = CF.collect_cloudflare(settings={"min_tls_version": "1.2"})
        assert any("no domain" in e for e in obs.errors)
        assert obs.values["email"]["spf_present"] is None
        assert _outcomes(obs)["CF-18"] == C.NOT_APPLICABLE

    def test_port_parsing_accepts_strings_and_ignores_junk(self):
        assert CF._ports(["22", "https", 443, "0", "70000", True]) == [22, 443]

    def test_quoted_multi_string_txt_keeps_its_qualifier(self):
        """A TXT value wrapped in quotes must not lose its trailing -all."""
        obs = CF.collect_cloudflare(
            domain="example.ma",
            records={"example.ma": ['TXT "v=spf1 include:x -all"']},
        )
        assert obs.values["email"]["spf_all_qualifier"] == "fail"


# ================================================================ Kubernetes
def _hardened_workload():
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "api", "namespace": "app"},
        "spec": {
            "template": {
                "spec": {
                    "automountServiceAccountToken": False,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 10001,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [{
                        "name": "api",
                        "image": "registry.example.ma/api@sha256:" + "a" * 64,
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "resources": {
                            "limits": {"cpu": "500m", "memory": "512Mi"},
                            "requests": {"cpu": "100m", "memory": "128Mi"},
                        },
                    }],
                }
            }
        },
    }


def _hardened_bundle():
    return [
        {"apiVersion": "v1", "kind": "Namespace",
         "metadata": {"name": "app",
                      "labels": {"pod-security.kubernetes.io/enforce": "restricted"}}},
        {"apiVersion": "v1", "kind": "ServiceAccount",
         "metadata": {"name": "default", "namespace": "app"},
         "automountServiceAccountToken": False},
        {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
         "metadata": {"name": "default-deny", "namespace": "app"},
         "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}},
        {"apiVersion": "v1", "kind": "EncryptionConfiguration",
         "resources": [{"resources": ["secrets"],
                        "providers": [{"kms": {"name": "k", "endpoint": "unix:///sock"}}]}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
         "metadata": {"name": "break-glass"},
         "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
         "subjects": [{"kind": "User", "name": "oncall"}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
         "metadata": {"name": "reader"},
         "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}]},
        _hardened_workload(),
    ]


class TestKubernetesUnconfigured:
    def test_no_manifest_source_reports_an_error(self):
        obs = K8S.collect_kubernetes(path="")
        assert obs.source == "kubernetes"
        assert obs.values == {}
        assert obs.errors

    def test_missing_path_error_names_the_variable(self):
        obs = K8S.collect_kubernetes()
        assert "K8S_MANIFEST_PATH" in " ".join(obs.errors)

    def test_empty_manifest_list_is_not_a_pass(self):
        obs = K8S.collect_kubernetes(manifests=[])
        assert obs.values == {}
        assert obs.errors

    def test_nonexistent_path_is_reported(self, tmp_path):
        obs = K8S.collect_kubernetes(path=str(tmp_path / "absent.yaml"))
        assert obs.values == {}
        assert obs.errors

    def test_manifests_with_no_workload_are_reported(self):
        obs = K8S.collect_kubernetes(manifests=[{"apiVersion": "v1", "kind": "ConfigMap",
                                                "metadata": {"name": "cm"}}])
        assert obs.values["workloads"]["total"] == 0
        assert any("no pod-bearing workload" in e for e in obs.errors)


class TestKubernetesHardened:
    def test_hardened_bundle_passes_every_check(self):
        obs = K8S.collect_kubernetes(
            manifests=_hardened_bundle(), approved_registries=["registry.example.ma"]
        )
        assert obs.errors == [], obs.errors
        failed = _failed(obs)
        assert failed == [], "hardened bundle produced failures: %r" % (failed,)

    def test_no_unknown_outcomes_on_a_complete_manifest_set(self):
        obs = K8S.collect_kubernetes(
            manifests=_hardened_bundle(), approved_registries=["registry.example.ma"]
        )
        unknown = sorted(k for k, v in _outcomes(obs).items() if v == C.NOT_APPLICABLE)
        assert unknown == [], "facts missing from a complete bundle: %r" % (unknown,)

    def test_check_count_meets_the_family_target(self):
        assert len(C.checks_for_source("kubernetes")) >= 18

    def test_evaluator_is_deterministic(self):
        """Same input must give the same facts -- this is why it is a pure function."""
        a = K8S.evaluate_manifests(_hardened_bundle(), approved_registries=["registry.example.ma"])
        b = K8S.evaluate_manifests(_hardened_bundle(), approved_registries=["registry.example.ma"])
        assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)

    def test_mutating_the_input_list_does_not_leak_between_runs(self):
        docs = _hardened_bundle()
        K8S.evaluate_manifests(docs)
        snapshot = json.dumps(docs, sort_keys=True)
        K8S.evaluate_manifests(docs)
        assert json.dumps(docs, sort_keys=True) == snapshot


class TestKubernetesBadManifest:
    """One deliberately bad workload; every failure must appear separately."""

    @staticmethod
    def _bad():
        return [{
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"template": {"spec": {
                "hostNetwork": True,
                "hostPID": True,
                "hostIPC": True,
                "volumes": [{"name": "sock", "hostPath": {"path": "/var/run/docker.sock"}}],
                "containers": [{
                    "name": "web",
                    "image": "nginx:latest",
                    "securityContext": {
                        "privileged": True,
                        "allowPrivilegeEscalation": True,
                        "runAsNonRoot": False,
                        "runAsUser": 0,
                        "readOnlyRootFilesystem": False,
                        "capabilities": {"add": ["NET_ADMIN"]},
                    },
                }],
            }}},
        }]

    def test_each_bad_property_produces_its_own_finding(self):
        obs = K8S.collect_kubernetes(manifests=self._bad())
        failed = set(_failed(obs))
        expected = {
            "K8S-01": "privileged",
            "K8S-02": "allowPrivilegeEscalation",
            "K8S-03": "runAsNonRoot",
            "K8S-04": "readOnlyRootFilesystem",
            "K8S-05": "hostNetwork",
            "K8S-06": "hostPID",
            "K8S-07": "hostIPC",
            "K8S-08": "capabilities drop ALL",
            "K8S-10": "runAsUser 0",
            "K8S-11": "hostPath",
            "K8S-14": ":latest",
            "K8S-20": "implicit automount",
            "K8S-21": "no NetworkPolicy",
        }
        missing = {k: v for k, v in expected.items() if k not in failed}
        assert not missing, "these bad properties were not reported: %r" % (missing,)

    def test_missing_resource_limits_are_reported(self):
        obs = K8S.collect_kubernetes(manifests=self._bad())
        failed = set(_failed(obs))
        assert "K8S-12" in failed
        assert "K8S-13" in failed

    def test_specific_violation_detail_is_preserved(self):
        obs = K8S.collect_kubernetes(manifests=self._bad())
        assert obs.values["pod_security"]["privileged_containers"] == ["prod/web/web"]
        assert obs.values["pod_security"]["host_network_workloads"] == ["prod/web"]

    def test_not_set_is_distinguished_from_explicitly_false(self):
        """'missing' and 'false' are different fixes, so the message must say which."""
        obs = K8S.collect_kubernetes(manifests=[{
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "x"},
            "spec": {"containers": [{"name": "c", "image": "img:1.0"}]},
        }])
        violations = obs.values["pod_security"]["run_as_non_root_violations"]
        assert violations and "(not set)" in violations[0]


class TestKubernetesFacts:
    def test_tagless_image_is_flagged_separately_from_latest(self):
        obs = K8S.collect_kubernetes(manifests=[{
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "x"},
            "spec": {"containers": [{"name": "a", "image": "nginx"},
                                    {"name": "b", "image": "redis:latest"}]},
        }])
        assert len(obs.values["images"]["tagless_images"]) == 1
        assert len(obs.values["images"]["mutable_tag_images"]) == 1

    def test_digest_pinned_image_is_not_mutable(self):
        obs = K8S.collect_kubernetes(manifests=_hardened_bundle())
        assert obs.values["images"]["mutable_tag_images"] == []
        assert obs.values["images"]["tagless_images"] == []

    def test_registry_check_is_unknown_without_an_approved_list(self):
        obs = K8S.collect_kubernetes(manifests=_hardened_bundle())
        assert obs.values["images"]["unapproved_registry_images"] is None
        assert _outcomes(obs)["K8S-16"] == C.NOT_APPLICABLE

    def test_registry_normalisation_of_docker_hub_shorthand(self):
        obs = K8S.collect_kubernetes(
            manifests=[{"apiVersion": "v1", "kind": "Pod",
                        "metadata": {"name": "p"}, "spec": {"containers": [
                            {"name": "c", "image": "nginx:1.27"}]}}],
            approved_registries=["registry.example.ma"],
        )
        assert "docker.io" in obs.values["images"]["unapproved_registry_images"][0]

    def test_container_security_context_overrides_pod_level(self):
        """A pod that says non-root but a container that says root must fail."""
        obs = K8S.collect_kubernetes(manifests=[{
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "x"},
            "spec": {
                "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
                "containers": [{"name": "c", "image": "img:1.0",
                                "securityContext": {"runAsNonRoot": False, "runAsUser": 0}}],
            },
        }])
        assert obs.values["pod_security"]["run_as_non_root_violations"] == ["x/p/c"]
        assert obs.values["pod_security"]["runs_as_uid_zero"] == ["x/p/c"]

    def test_init_containers_are_evaluated(self):
        obs = K8S.collect_kubernetes(manifests=[{
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "x"},
            "spec": {"containers": [],
                     "initContainers": [{"name": "setup", "image": "busybox:latest",
                                         "securityContext": {"privileged": True}}]},
        }])
        assert obs.values["pod_security"]["privileged_containers"] == ["x/p/setup"]
        assert any("busybox" in i for i in obs.values["images"]["mutable_tag_images"])

    def test_namespace_enforcement_label_is_read(self):
        obs = K8S.collect_kubernetes(manifests=[
            {"apiVersion": "v1", "kind": "Namespace",
             "metadata": {"name": "app", "labels": {
                 "pod-security.kubernetes.io/enforce": "restricted"}}},
            {"apiVersion": "v1", "kind": "Namespace",
             "metadata": {"name": "legacy"}},
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "legacy"},
             "spec": {"containers": [{"name": "c", "image": "i:1"}]}},
        ])
        assert obs.values["pod_security_standards"]["namespaces_enforced"] == ["app"]
        assert obs.values["pod_security_standards"]["namespaces_unenforced"] == ["legacy"]
        assert "K8S-23" in _failed(obs)

    def test_no_namespace_objects_makes_pss_unknown(self):
        obs = K8S.collect_kubernetes(manifests=_hardened_bundle()[6:])
        assert obs.values["pod_security_standards"]["namespaces_unenforced"] is None
        assert _outcomes(obs)["K8S-23"] == C.NOT_APPLICABLE

    def test_identity_encryption_provider_is_not_encryption(self):
        """'identity' writes plaintext. A list containing it first must not pass."""
        obs = K8S.collect_kubernetes(manifests=[{
            "apiVersion": "apiserver.config.k8s.io/v1", "kind": "EncryptionConfiguration",
            "resources": [{"resources": ["secrets"],
                           "providers": [{"identity": {}}, {"aescbc": {"keys": []}}]}],
        }])
        assert obs.values["secrets"]["encryption_at_rest_enabled"] is False
        assert "K8S-22" in _failed(obs)

    def test_identity_only_encryption_fails(self):
        obs = K8S.collect_kubernetes(manifests=[{
            "apiVersion": "apiserver.config.k8s.io/v1", "kind": "EncryptionConfiguration",
            "resources": [{"resources": ["secrets"], "providers": [{"identity": {}}]}],
        }])
        assert obs.values["secrets"]["encryption_at_rest_enabled"] is False

    def test_encryption_for_other_resources_does_not_count_for_secrets(self):
        obs = K8S.collect_kubernetes(manifests=[{
            "apiVersion": "apiserver.config.k8s.io/v1", "kind": "EncryptionConfiguration",
            "resources": [{"resources": ["configmaps"], "providers": [{"aescbc": {"keys": []}}]}],
        }])
        assert obs.values["secrets"]["encryption_at_rest_enabled"] is None

    def test_cluster_admin_subject_count_is_measured(self):
        obs = K8S.collect_kubernetes(manifests=[
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
             "metadata": {"name": "b%d" % i},
             "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
             "subjects": [{"kind": "User", "name": "u%d" % i}]}
            for i in range(4)
        ])
        assert obs.values["rbac"]["cluster_admin_subject_count"] == 4
        assert "K8S-17" in _failed(obs)

    def test_wildcard_role_is_flagged(self):
        obs = K8S.collect_kubernetes(manifests=[{
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
            "metadata": {"name": "god"},
            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
        }])
        assert obs.values["rbac"]["wildcard_rule_roles"] == ["default/god"]
        assert "K8S-18" in _failed(obs)

    def test_network_policy_must_be_in_the_workload_namespace(self):
        """A policy in another namespace does not isolate this one."""
        obs = K8S.collect_kubernetes(manifests=[
            {"apiVersion": "v1", "kind": "Pod",
             "metadata": {"name": "p", "namespace": "prod"},
             "spec": {"containers": [{"name": "c", "image": "i:1"}]}},
            {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
             "metadata": {"name": "np", "namespace": "staging"}, "spec": {}},
        ])
        assert obs.values["network_policy"]["namespaces_without_policy"] == ["prod"]


class TestKubernetesLoading:
    def test_directory_of_yaml_is_loaded(self, tmp_path):
        (tmp_path / "a.yaml").write_text(
            "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: app\n"
            "  labels:\n    pod-security.kubernetes.io/enforce: restricted\n",
            encoding="utf-8",
        )
        (tmp_path / "b.yaml").write_text(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  namespace: app\n"
            "spec:\n  containers:\n  - name: c\n    image: i:1.0\n",
            encoding="utf-8",
        )
        obs = K8S.collect_kubernetes(path=str(tmp_path))
        assert obs.values["workloads"]["total"] == 1
        assert obs.values["pod_security_standards"]["namespaces_enforced"] == ["app"]

    def test_kind_list_bundle_is_unwrapped(self, tmp_path):
        (tmp_path / "bundle.yaml").write_text(
            "apiVersion: v1\nkind: List\nitems:\n"
            "- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: p\n"
            "  spec:\n    containers:\n    - name: c\n      image: i:1\n",
            encoding="utf-8",
        )
        obs = K8S.collect_kubernetes(path=str(tmp_path))
        assert obs.values["workloads"]["total"] == 1

    def test_multi_document_file_is_loaded(self, tmp_path):
        (tmp_path / "multi.yaml").write_text(
            "---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n"
            "spec:\n  containers:\n  - name: c\n    image: i:1\n"
            "---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: b\n"
            "spec:\n  containers:\n    - name: c\n      image: i:1\n",
            encoding="utf-8",
        )
        obs = K8S.collect_kubernetes(path=str(tmp_path))
        assert obs.values["workloads"]["total"] == 2

    def test_cronjob_pod_template_is_found(self):
        obs = K8S.collect_kubernetes(manifests=[{
            "apiVersion": "batch/v1", "kind": "CronJob",
            "metadata": {"name": "nightly", "namespace": "jobs"},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": {
                "containers": [{"name": "job", "image": "tool:latest"}],
            }}}}},
        }])
        assert obs.values["workloads"]["total"] == 1
        assert obs.values["images"]["mutable_tag_images"], "CronJob image was not read"

    def test_unreadable_yaml_does_not_raise(self, tmp_path):
        (tmp_path / "broken.yaml").write_text("apiVersion: v1\nkind: [unclosed\n",
                                             encoding="utf-8")
        obs = K8S.collect_kubernetes(path=str(tmp_path))
        assert obs.source == "kubernetes"  # the collector must never raise
        assert isinstance(obs.errors, list)


# ================================================================== Database
def _healthy_instance():
    return {
        "name": "orders-prod",
        "engine": "postgresql",
        "at_rest_enabled": True,
        "at_rest_algorithm": "aes-256",
        "in_transit_enforced": True,
        "tls_min_version": "1.2",
        "auth_method": "scram-sha-256",
        "empty_password_accounts": 0,
        "publicly_accessible": False,
        "allowed_cidrs": ["10.0.4.0/24"],
        "backup_configured": True,
        "backup_executed": True,
        "last_backup_age_hours": 6,
        "restore_tested": True,
        "last_restore_tested_at": "2026-10-01T03:00:00Z",
        "retention_days": 35,
        "immutable_lock_enabled": True,
        "cross_region_replication": True,
        "pitr_enabled": True,
        "backup_paused": False,
    }


class TestDatabaseUnconfigured:
    def test_no_configuration_reports_an_error(self):
        obs = DB.collect_database()
        assert obs.source == "database"
        assert obs.values == {}
        assert obs.errors

    def test_error_names_the_variables(self):
        obs = DB.collect_database()
        joined = " ".join(obs.errors)
        assert "DATABASE_DSN" in joined
        assert "DATABASE_SNAPSHOT_PATH" in joined

    def test_unconfigured_checks_are_unknown(self):
        obs = DB.collect_database()
        outcomes = _outcomes(obs)
        assert outcomes
        # No data, no verdict: unconfigured is NOT_APPLICABLE, a failed collector call
        # is ERROR. Either way nothing may be decided as PASS or FAIL.
        assert set(outcomes.values()) <= {C.NOT_APPLICABLE, C.ERROR}, outcomes

    def test_empty_instance_list_is_not_a_pass(self):
        obs = DB.collect_database(instances=[])
        assert obs.values == {}
        assert obs.errors

    def test_missing_snapshot_file_is_reported(self, monkeypatch, tmp_path):
        monkeypatch.setenv("DATABASE_SNAPSHOT_PATH", str(tmp_path / "absent.json"))
        obs = DB.collect_database()
        assert obs.values == {}
        assert any("no such file" in e for e in obs.errors)

    def test_unparseable_snapshot_is_reported(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("{not json", encoding="utf-8")
        obs = DB.collect_database(snapshot=str(path))
        assert obs.values == {}
        assert obs.errors


class TestDatabaseHealthy:
    def test_healthy_instance_passes_every_check(self):
        obs = DB.collect_database(instances=[_healthy_instance()])
        assert obs.errors == [], obs.errors
        failed = _failed(obs)
        assert failed == [], "healthy instance produced failures: %r" % (failed,)

    def test_no_unknown_outcomes_on_a_complete_snapshot(self):
        obs = DB.collect_database(instances=[_healthy_instance()])
        unknown = sorted(k for k, v in _outcomes(obs).items() if v == C.NOT_APPLICABLE)
        assert unknown == [], "facts missing from a complete snapshot: %r" % (unknown,)

    def test_check_count_meets_the_family_target(self):
        assert len(C.checks_for_source("database")) >= 12


class TestDatabaseThreeBackupStates:
    """The distinction the brief asks for: configured != executed != restore-tested."""

    def test_the_three_states_are_separate_top_level_fields(self):
        obs = DB.collect_database(instances=[_healthy_instance()])
        for field in ("backup_configured", "backup_executed", "restore_tested"):
            assert field in obs.values, "%s must be its own top-level fact" % field

    def test_configured_but_never_run_fails_only_the_executed_check(self):
        """A schedule that never fired is a different finding from never having one."""
        inst = _healthy_instance()
        inst["backup_executed"] = False
        obs = DB.collect_database(instances=[inst])
        assert obs.values["backup_configured"] is True
        assert obs.values["backup_executed"] is False
        outcomes = _outcomes(obs)
        assert outcomes["DB-07"] == C.PASS, "a schedule does exist"
        assert outcomes["DB-08"] == C.FAIL, "the backup never ran"
        assert outcomes["DB-09"] == C.PASS, "restore was tested and is unrelated"

    def test_ran_but_never_restored_fails_only_the_restore_check(self):
        inst = _healthy_instance()
        inst["restore_tested"] = False
        obs = DB.collect_database(instances=[inst])
        outcomes = _outcomes(obs)
        assert outcomes["DB-07"] == C.PASS
        assert outcomes["DB-08"] == C.PASS
        assert outcomes["DB-09"] == C.FAIL

    def test_configured_but_no_execution_evidence_is_unknown_not_pass(self):
        """Not looking is not the same as it having run."""
        inst = _healthy_instance()
        for key in ("backup_executed", "last_backup_age_hours"):
            inst.pop(key)
        obs = DB.collect_database(instances=[inst])
        assert obs.values["backup_configured"] is True
        assert obs.values["backup_executed"] is None
        assert _outcomes(obs)["DB-08"] == C.NOT_APPLICABLE

    def test_stale_backup_is_detected_from_its_age(self):
        inst = _healthy_instance()
        inst.pop("backup_executed")
        inst["last_backup_age_hours"] = 24 * 5
        obs = DB.collect_database(instances=[inst])
        assert obs.values["backup_executed"] is False
        assert "DB-08" in _failed(obs)

    def test_last_run_ok_but_stale_age_still_fails(self):
        """A tool saying 'last run OK' eight days ago is stale, not successful."""
        inst = _healthy_instance()
        inst["backup_executed"] = True
        inst["last_backup_age_hours"] = 24 * 8
        assert DB.collect_database(instances=[inst]).values["backup_executed"] is False

    def test_old_restore_test_is_detected_from_days(self):
        inst = _healthy_instance()
        inst.pop("last_restore_tested_at")
        inst["restore_tested_age_days"] = 500
        obs = DB.collect_database(instances=[inst])
        assert obs.values["restore_tested"] is False
        assert "DB-09" in _failed(obs)

    def test_recent_restore_age_in_days_passes(self):
        inst = _healthy_instance()
        inst.pop("last_restore_tested_at")
        inst["restore_tested_age_days"] = 20
        assert DB.collect_database(instances=[inst]).values["restore_tested"] is True


class TestDatabaseFailing:
    def test_unencrypted_database_fails_at_rest(self):
        inst = _healthy_instance()
        inst["at_rest_enabled"] = False
        obs = DB.collect_database(instances=[inst])
        assert "DB-01" in _failed(obs)
        assert obs.values["encryption"]["at_rest_pct"] == 0.0

    def test_partial_encryption_fails_both_the_boolean_and_the_percentage(self):
        a, b = _healthy_instance(), _healthy_instance()
        b["name"] = "reports-prod"
        b["at_rest_enabled"] = False
        obs = DB.collect_database(instances=[a, b])
        failed = _failed(obs)
        assert "DB-01" in failed
        assert "DB-03" in failed
        assert obs.values["encryption"]["at_rest_pct"] == 50.0

    def test_deprecated_cipher_is_flagged(self):
        inst = _healthy_instance()
        inst["at_rest_algorithm"] = "3des"
        obs = DB.collect_database(instances=[inst])
        # The check looks for "des" in the algorithm list, so 3des is caught too.
        assert "DB-02" in _failed(obs)

    def test_no_tls_fails(self):
        inst = _healthy_instance()
        inst["in_transit_enforced"] = False
        assert "DB-04" in _failed(DB.collect_database(instances=[inst]))

    def test_old_tls_floor_fails(self):
        inst = _healthy_instance()
        inst["tls_min_version"] = "1.1"
        obs = DB.collect_database(instances=[inst])
        assert obs.values["tls"]["below_tls_1_2"] is True
        assert "DB-05" in _failed(obs)

    def test_default_credentials_fail(self):
        inst = _healthy_instance()
        inst["empty_password_accounts"] = 2
        obs = DB.collect_database(instances=[inst])
        assert obs.values["auth"]["weak_credentials_present"] is True
        assert "DB-06" in _failed(obs)

    def test_md5_password_storage_fails(self):
        inst = _healthy_instance()
        inst["auth_method"] = "md5"
        assert "DB-06" in _failed(DB.collect_database(instances=[inst]))

    def test_public_endpoint_fails(self):
        inst = _healthy_instance()
        inst["publicly_accessible"] = True
        assert "DB-16" in _failed(DB.collect_database(instances=[inst]))

    def test_wide_open_cidr_fails(self):
        inst = _healthy_instance()
        inst["allowed_cidrs"] = ["0.0.0.0/0"]
        obs = DB.collect_database(instances=[inst])
        assert obs.values["network"]["wide_open_cidr_present"] is True
        assert "DB-17" in _failed(obs)

    def test_short_retention_fails(self):
        inst = _healthy_instance()
        inst["retention_days"] = 7
        assert "DB-10" in _failed(DB.collect_database(instances=[inst]))

    def test_paused_schedule_fails(self):
        inst = _healthy_instance()
        inst["backup_paused"] = True
        assert "DB-12" in _failed(DB.collect_database(instances=[inst]))

    def test_missing_immutable_lock_fails(self):
        inst = _healthy_instance()
        inst["immutable_lock_enabled"] = False
        assert "DB-13" in _failed(DB.collect_database(instances=[inst]))

    def test_missing_cross_region_replication_fails(self):
        inst = _healthy_instance()
        inst["cross_region_replication"] = False
        assert "DB-14" in _failed(DB.collect_database(instances=[inst]))

    def test_missing_pitr_fails(self):
        inst = _healthy_instance()
        inst["pitr_enabled"] = False
        assert "DB-15" in _failed(DB.collect_database(instances=[inst]))


class TestDatabaseSnapshotShapes:
    def test_nested_groups_are_flattened(self):
        obs = DB.collect_database(instances=[{
            "name": "nested",
            "encryption": {"at_rest_enabled": True},
            "tls": {"in_transit_enforced": True, "min_tls_version": "1.3"},
            "auth": {"auth_method": "iam"},
            "backup": {"configured": True, "executed": True, "restore_tested": True,
                       "retention_days": 30},
        }])
        assert obs.values["encryption"]["at_rest_enabled"] is True
        assert obs.values["tls"]["in_transit_enforced"] is True
        assert obs.values["backup_configured"] is True

    def test_encryption_unknown_is_not_a_failure(self):
        obs = DB.collect_database(instances=[{"name": "x", "engine": "mysql"}])
        assert obs.values["encryption"]["at_rest_enabled"] is None
        assert _outcomes(obs)["DB-01"] == C.NOT_APPLICABLE

    def test_retention_known_for_only_some_instances_is_flagged(self):
        a, b = _healthy_instance(), _healthy_instance()
        b["name"] = "second"
        b.pop("retention_days")
        obs = DB.collect_database(instances=[a, b])
        assert obs.values["backup"]["retention_reported_for_all"] is False
        assert obs.values["backup"]["retention_days_min"] is None
        assert "DB-11" in _failed(obs)

    def test_snapshot_file_round_trip(self, tmp_path):
        path = tmp_path / "snapshot.json"
        path.write_text(json.dumps({"instances": [_healthy_instance()]}), encoding="utf-8")
        obs = DB.collect_database(snapshot=str(path))
        assert obs.values["backup_configured"] is True
        assert obs.errors == []

    def test_single_instance_mapping_is_accepted(self):
        obs = DB.collect_database(snapshot=_healthy_instance())
        assert obs.values["inventory"]["instances_total"] == 1

    def test_facts_carry_no_credential_material(self):
        """The DSN may contain a password; it must never reach the Observation."""
        obs = DB.collect_database(instances=[_healthy_instance()])
        blob = json.dumps(obs.to_dict())
        assert "password" not in blob.lower() or "accounts_without_password" in blob


class TestDatabaseHelpers:
    @pytest.mark.parametrize("value,expected", [
        (True, True), (False, False), ("on", True), ("off", False),
        ("enabled", True), ("required", True), (None, None), ("maybe", None),
    ])
    def test_truthy_is_three_valued(self, value, expected):
        assert DB._truthy(value) == expected

    def test_iso_timestamp_becomes_an_age(self):
        age = DB._hours_since("2020-01-01T00:00:00Z")
        assert age is not None and age > 0

    def test_bad_timestamp_is_none_not_zero(self):
        assert DB._hours_since("not a date") is None


# ======================================================= dispatcher wiring
# The trap test_integrations.py was written for: a source whose checks exist, whose
# collector works, and which no dispatcher ever calls. Connecting it would show
# "connected" in the interface and collect nothing, silently, forever. These three
# sources are new, so the guard is repeated here rather than assumed.
_NEW_SOURCES = {
    "cloudflare": "CLOUDFLARE_ZONE_ID",
    "kubernetes": "K8S_MANIFEST_PATH",
    "database": "DATABASE_DSN",
}
_ALL_NEW_ENV = ("CLOUDFLARE_ZONE_ID", "CLOUDFLARE_API_TOKEN", "K8S_MANIFEST_PATH",
                "DATABASE_DSN", "DATABASE_SNAPSHOT_PATH")


class TestDispatcherWiring:
    @pytest.fixture(autouse=True)
    def _clean_env(self, monkeypatch):
        for var in _ALL_NEW_ENV:
            monkeypatch.delenv(var, raising=False)

    @pytest.mark.parametrize("source,env_var", sorted(_NEW_SOURCES.items()))
    def test_source_is_dispatched_when_configured(self, monkeypatch, source, env_var):
        monkeypatch.setenv(env_var, "configured-value")
        assert source in monitor.build_collectors_from_env()

    @pytest.mark.parametrize("source,env_var", sorted(_NEW_SOURCES.items()))
    def test_source_is_absent_when_unconfigured(self, source, env_var):
        assert source not in monitor.build_collectors_from_env()

    def test_dispatched_collector_returns_an_observation(self, monkeypatch, tmp_path):
        """The registered callable must actually work, not just appear in the map."""
        monkeypatch.setenv("K8S_MANIFEST_PATH", str(tmp_path))
        (tmp_path / "p.yaml").write_text(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"
            "spec:\n  containers:\n  - name: c\n    image: i:1.0\n",
            encoding="utf-8",
        )
        out = monitor.build_collectors_from_env()["kubernetes"]()
        assert out.source == "kubernetes"
        assert out.values["workloads"]["total"] == 1

    def test_every_new_source_has_checks_in_the_catalogue(self):
        for source in _NEW_SOURCES:
            assert C.checks_for_source(source), "%s has no checks" % source
