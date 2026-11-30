"""Check-catalogue integrity.

These invariants are cheap to state and expensive to lose. The broken-reference test
exists because I invented a control id (``MA05-20-19``) while writing the Azure and
CI/CD catalogues: the framing loaded cleanly, the counts looked right, and every
reference pointed at a control that does not exist. A cross-framework view populated
with dead references is worse than an empty one, because it looks like coverage.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compliance_os import checks, registry  # noqa: E402


@pytest.fixture(scope="module")
def loaded():
    checks.reload_checks()
    return checks.load_checks()


@pytest.fixture(scope="module")
def control_ids():
    ids = set()
    for fid in registry.healthy_framework_ids():
        for ctrl in registry.load_framework(fid).controls:
            ids.add(ctrl.id)
            ids.update(ctrl.maps_to or [])
    return ids


class TestCatalogueLoads:
    def test_checks_load(self, loaded):
        assert len(loaded) >= 50

    def test_ids_are_unique(self, loaded):
        ids = [c.id for c in loaded]
        assert len(ids) == len(set(ids)), "duplicate check id"

    def test_every_source_has_checks(self, loaded):
        by_source = {}
        for c in loaded:
            by_source[c.source] = by_source.get(c.source, 0) + 1
        for source in ("aws", "azure", "cicd", "entra", "github", "mdm", "okta", "perimeter"):
            assert by_source.get(source), "no checks for source %r" % source


class TestNoBrokenReferences:
    def test_every_maps_to_resolves(self, loaded, control_ids):
        """A mapping to a non-existent control is a lie in a coverage report."""
        missing = [
            (c.id, ref)
            for c in loaded
            for ref in (c.maps_to or [])
            if ref not in control_ids
        ]
        assert not missing, (
            "checks reference controls that do not exist: %r" % (missing[:10],)
        )

    def test_moroccan_control_ids_match_the_catalogue_shape(self, loaded, control_ids):
        """Loi 05-20 has 12 controls and Loi 09-08 has 12; ids run 01..12.

        Pinned because an id like MA05-20-19 looks plausible and is out of range --
        exactly the mistake that got through once.
        """
        moroccan = {r for r in control_ids if r.startswith(("MA05-20-", "MA09-08-"))}
        for ref in moroccan:
            tail = ref.rsplit("-", 1)[-1]
            assert tail.isdigit(), ref
            n = int(tail)
            assert 1 <= n <= 12, (
                "%r is outside the real catalogue range 01..12" % ref
            )


class TestCheckQuality:
    def test_every_check_has_controls(self, loaded):
        missing = [c.id for c in loaded if not c.controls]
        assert not missing, "checks with no control mapping: %r" % (missing[:10],)

    def test_every_check_has_rationale(self, loaded):
        missing = [c.id for c in loaded if not (c.rationale or "").strip()]
        assert not missing, "checks with no rationale: %r" % (missing[:10],)

    def test_every_check_has_remediation(self, loaded):
        missing = [c.id for c in loaded if not (c.remediation or "").strip()]
        assert not missing, "checks with no remediation: %r" % (missing[:10],)

    def test_severities_are_known(self, loaded):
        allowed = {"critical", "high", "medium", "low", "info"}
        bad = [(c.id, c.severity) for c in loaded if c.severity not in allowed]
        assert not bad, bad

    def test_fields_are_dotted_paths(self, loaded):
        """A field with a space or a stray char silently resolves to None."""
        bad = [c.id for c in loaded if not all(p.replace("_", "").isalnum() for p in c.field.split("."))]
        assert not bad, bad


class TestCoverageFamilies:
    """The audit hypothesis was that catalogues covered only perimeter/GitHub/AWS."""

    @pytest.mark.parametrize("source", ["entra", "okta", "azure", "cicd", "mdm"])
    def test_new_families_present(self, loaded, source):
        assert any(c.source == source for c in loaded), "no %s checks" % source

    def test_identity_covers_mfa_and_admin(self, loaded):
        entra = [c for c in loaded if c.source == "entra"]
        fields = " ".join(c.field for c in entra)
        assert "mfa" in fields, "no MFA check in the identity family"
        assert "roles" in fields, "no administrative-role check"

    # ------------------------------------------------------------ new families
    # The cloud/identity/SaaS expansion added four catalogues. Pinned with minimum
    # counts rather than exact ones so a future check can be added without editing a
    # number here -- but a silent shrink (a bad merge dropping a file) fails loudly.
    @pytest.mark.parametrize("source,minimum", [
        ("gcp", 30),
        ("google_workspace", 20),
        ("entra", 20),
        ("okta", 15),
        ("mdm", 12),
    ])
    def test_expanded_family_meets_its_target(self, loaded, source, minimum):
        n = len([c for c in loaded if c.source == source])
        assert n >= minimum, "%s has only %d checks, target is %d" % (source, n, minimum)

    def test_identity_and_saas_area_reaches_25_combined(self, loaded):
        """The assignment's combined target across the identity/SaaS area."""
        n = len([c for c in loaded if c.source in ("entra", "okta")])
        assert n >= 25, "identity/SaaS area has only %d checks" % n

    def test_gcp_covers_the_cis_control_families(self, loaded):
        """Spot-check one fact per CIS GCP section, so a whole section cannot vanish."""
        fields = {c.field for c in loaded if c.source == "gcp"}
        for needed in (
            "audit.admin_read_enabled",          # audit logging
            "iam.user_managed_keys_older_than_90d",   # IAM
            "orgpolicy.domain_restricted_sharing_enforced",  # org policy
            "firewall.unrestricted_ssh_rules",   # networking
            "storage.public_buckets",            # storage
            "sql.instances_without_ssl",         # Cloud SQL
            "kms.keys_without_rotation",         # KMS
            "bigquery.datasets_public",          # BigQuery
            "gke.clusters_with_public_endpoint",  # GKE
        ):
            assert needed in fields, "GCP family lost its %r check" % needed

    def test_workspace_covers_mail_authentication(self, loaded):
        fields = {c.field for c in loaded if c.source == "google_workspace"}
        for needed in ("dns.all_domains_have_hard_fail_spf",
                       "dns.all_domains_have_enforcing_dmarc",
                       "dns.all_domains_have_strong_dkim"):
            assert needed in fields, "Workspace family lost %r" % needed

    def test_mdm_covers_the_endpoint_baseline(self, loaded):
        fields = {c.field for c in loaded if c.source == "mdm"}
        for needed in ("devices.filevault_pct", "devices.bitlocker_pct",
                       "devices.encryption_key_escrowed_pct",
                       "devices.screen_lock_5min_pct", "devices.os_patched_30d_pct",
                       "devices.edr_reporting_24h_pct", "devices.firewall_enabled_pct",
                       "devices.usb_restricted_pct", "devices.standard_user_pct"):
            assert needed in fields, "MDM family lost %r" % needed


class TestExpandedCheckQuality:
    """Every rule the assignment imposed on the new files, asserted catalogue-wide."""

    def test_every_catalogue_check_declares_a_positive_cadence(self, loaded):
        import yaml

        missing = []
        for filename in sorted(os.listdir(checks.CHECKS_DIR)):
            if not filename.endswith(".yaml"):
                continue
            full = os.path.join(checks.CHECKS_DIR, filename)
            with open(full, encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            for raw in data.get("checks") or []:
                cadence = raw.get("cadence_days")
                if not isinstance(cadence, int) or isinstance(cadence, bool) or cadence < 1:
                    missing.append("%s:%s" % (filename, raw.get("id")))
        assert not missing, "checks with no explicit positive cadence_days: %r" % missing

    NEW_SOURCES = ("gcp", "google_workspace", "entra", "okta", "mdm")

    def test_every_new_check_declares_a_cadence(self, loaded):
        """Cadence is how staleness is decided; without it a check never goes stale."""
        missing = []
        for path in ("gcp", "google_workspace", "entra", "okta", "mdm"):
            import yaml

            full = os.path.join(checks.CHECKS_DIR, path + ".yaml")
            with open(full, encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            for raw in data.get("checks") or []:
                cadence = raw.get("cadence_days")
                if not isinstance(cadence, int) or cadence < 1:
                    missing.append("%s:%s" % (path, raw.get("id")))
        assert not missing, "checks with no positive cadence_days: %r" % missing

    def test_every_new_check_has_a_remediation_and_rationale(self, loaded):
        bad = [
            c.id for c in loaded
            if c.source in self.NEW_SOURCES
            and (not (c.remediation or "").strip() or not (c.rationale or "").strip())
        ]
        assert not bad, bad

    def test_every_new_check_names_a_valid_framework(self, loaded):
        # Frameworks a check may legitimately declare. Extended in 16.2.0 by the
        # multi-framework repair: `owasp-asvs-5.0` (61 curated controls) and `iso-42001`
        # (34) are real assessment frameworks with shipped controls, and a check that
        # proves an ASVS control should say so rather than being forced onto ISO alone.
        # Every id here must ship controls; `test_check_framework_integrity` proves the
        # reference-only catalogue entries (BAM, DGSSI, Decree 2-24-921) are never
        # declared by a check, because there would be nothing to resolve against.
        allowed = {
            "iso-27001-2022", "soc2-tsc", "nist-csf-2.0", "pci-dss-4.0", "gdpr",
            "loi-09-08", "loi-05-20", "owasp-asvs-5.0", "iso-42001",
        }
        bad = [
            (c.id, fw) for c in loaded
            if c.source in self.NEW_SOURCES
            for fw in c.frameworks
            if fw not in allowed
        ]
        assert not bad, bad

    def test_new_check_ids_are_unique_across_the_whole_catalogue(self, loaded):
        """A duplicate id would make the drift comparison compare two different rules."""
        ids = [c.id for c in loaded]
        assert len(ids) == len(set(ids))

    def test_new_checks_use_known_operators(self, loaded):
        from compliance_os.checks import _OPERATORS

        bad = [
            (c.id, c.operator) for c in loaded
            if c.source in self.NEW_SOURCES and c.operator not in _OPERATORS
        ]
        assert not bad, bad
