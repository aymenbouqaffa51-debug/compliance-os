"""Framework completeness and applicability tests.

These exist because a framework dataset is the product. If ISO 27001 silently
loses 32 controls, every readiness score the platform produces is wrong, and no
unit test of the scoring engine would notice — the engine cannot know how many
controls Annex A is supposed to contain.

So the assertions here are against **external, checkable facts**:

* ISO/IEC 27001:2022 Annex A has exactly 93 controls: 37 + 8 + 14 + 34 across the
  four themes. Published in the standard; any shortfall is a data defect.
* The AICPA Trust Services Criteria has 62 criteria at criterion granularity:
  33 common criteria (CC1-CC9) plus Availability A1 (3), Confidentiality C1 (2),
  Processing Integrity PI1 (5) and Privacy P1-P8 (19).
* Optional trust services categories must be gated, not assumed. A client with no
  personal data must not be reported as having 19 privacy gaps.

The last point is the one that matters commercially: inflating a client's gap
list with work they were never required to do destroys trust in the number.
"""

from __future__ import annotations

import pytest

from compliance_os import registry, scoring
from compliance_os.models import Client

ISO_KEY = "iso-27001-2022"
SOC2_KEY = "soc2-tsc"

ISO_EXPECTED = {
    "A.5 Organisationnel": 37,
    "A.6 Personnes": 8,
    "A.7 Physique": 14,
    "A.8 Technologique": 34,
}
ISO_TOTAL = 93

SOC2_EXPECTED = {"CC": 33, "A": 3, "C": 2, "PI": 5, "P": 19}
SOC2_TOTAL = 62


def _families(refs):
    out: dict[str, int] = {}
    for ref in refs:
        fam = "".join(ch for ch in ref if not (ch.isdigit() or ch == "."))
        out[fam] = out.get(fam, 0) + 1
    return out


# --------------------------------------------------------------- ISO 27001
class TestIso27001Completeness:
    def test_annex_a_has_all_93_controls(self):
        fw = registry.load_framework(ISO_KEY)
        refs = [c.ref for c in fw.controls]
        assert len(refs) == ISO_TOTAL, (
            f"ISO/IEC 27001:2022 Annex A has {ISO_TOTAL} controls, dataset has "
            f"{len(refs)}. Missing: {sorted(set(_iso_expected_refs()) - set(refs))}"
        )

    def test_control_counts_per_theme(self):
        fw = registry.load_framework(ISO_KEY)
        counts: dict[str, int] = {}
        for c in fw.controls:
            counts[c.theme] = counts.get(c.theme, 0) + 1
        assert counts == ISO_EXPECTED

    def test_no_duplicate_refs(self):
        fw = registry.load_framework(ISO_KEY)
        refs = [c.ref for c in fw.controls]
        dupes = {r for r in refs if refs.count(r) > 1}
        assert not dupes, f"duplicate control refs: {sorted(dupes)}"

    @pytest.mark.parametrize(
        "theme,lo,hi",
        [("A.5", 1, 37), ("A.6", 1, 8), ("A.7", 1, 14), ("A.8", 1, 34)],
    )
    def test_no_gaps_within_a_theme(self, theme, lo, hi):
        fw = registry.load_framework(ISO_KEY)
        have = {c.ref for c in fw.controls}
        missing = [f"{theme}.{i}" for i in range(lo, hi + 1) if f"{theme}.{i}" not in have]
        assert not missing, f"{theme} is missing {missing}"

    def test_every_control_has_an_auditable_objective_and_evidence(self):
        fw = registry.load_framework(ISO_KEY)
        for c in fw.controls:
            assert c.objective and len(c.objective) > 40, f"{c.ref} objective too thin"
            assert c.evidence, f"{c.ref} lists no evidence an auditor could request"
            assert c.weight > 0

    def test_moroccan_mappings_reference_real_controls(self):
        """Every maps_to must resolve to a control that actually exists."""
        fw = registry.load_framework(ISO_KEY)
        ma05 = {c.id for c in registry.load_framework("loi-05-20").controls}
        ma09 = {c.id for c in registry.load_framework("loi-09-08").controls}
        known = ma05 | ma09
        bad = []
        for c in fw.controls:
            for target in c.maps_to or []:
                if target.strip() and target not in known:
                    bad.append(f"{c.ref} -> {target}")
        assert not bad, f"maps_to points at controls that do not exist: {bad}"

    def test_moroccan_layer_is_actually_used(self):
        """A framework that never cites Moroccan law is not the moat."""
        fw = registry.load_framework(ISO_KEY)
        mapped = sum(1 for c in fw.controls if c.maps_to)
        assert mapped >= 50, f"only {mapped} controls cross-map to Moroccan law"


# ------------------------------------------------------------------- SOC 2
class TestSoc2Completeness:
    def test_tsc_has_all_62_criteria(self):
        fw = registry.load_framework(SOC2_KEY)
        assert len(fw.controls) == SOC2_TOTAL, (
            f"AICPA TSC has {SOC2_TOTAL} criteria, dataset has {len(fw.controls)}"
        )

    def test_criteria_counts_per_series(self):
        fw = registry.load_framework(SOC2_KEY)
        got = _families([c.id for c in fw.controls])
        assert got == SOC2_EXPECTED, f"got {got}, expected {SOC2_EXPECTED}"

    def test_common_criteria_all_mandatory(self):
        """CC1-CC9 apply to every SOC 2 engagement with no gating."""
        fw = registry.load_framework(SOC2_KEY)
        gated = [
            c.id for c in fw.controls
            if c.id.startswith("CC") and c.applicability != "all"
        ]
        assert not gated, f"common criteria must never be gated: {gated}"

    def test_optional_categories_are_gated(self):
        fw = registry.load_framework(SOC2_KEY)
        ungated = [
            c.id for c in fw.controls
            if not c.id.startswith("CC") and c.applicability != "conditional"
        ]
        assert not ungated, (
            f"optional-category criteria must be conditional, found ungated: {ungated}"
        )

    def test_every_condition_evaluates_without_error(self):
        """A condition that raises would be silently treated as applicable."""
        fw = registry.load_framework(SOC2_KEY)
        probe = Client(slug="probe", legal_name="Probe SA")
        broken = []
        for c in fw.controls:
            if c.applicability != "conditional":
                continue
            try:
                scoring.evaluate_condition(c.condition, probe)
            except Exception as exc:  # noqa: BLE001 - we want the message
                broken.append(f"{c.id}: {c.condition} -> {exc}")
        assert not broken, f"unevaluable conditions: {broken}"


class TestSoc2ApplicabilityGating:
    """The commercial assertion: do not bill a client for work they do not owe."""

    @staticmethod
    def _saas() -> Client:
        return Client(
            slug="saas", legal_name="SaaS SARL",
            handles_personal_data=True, has_cloud=True, has_source_code=True,
            export_markets=["FR"], hosting_region="eu-west-3",
        )

    @staticmethod
    def _local() -> Client:
        return Client(
            slug="local", legal_name="Local Services SARL",
            handles_personal_data=False, has_cloud=False, has_source_code=False,
            export_markets=[], hosting_region="ma-casa",
        )

    def test_saas_gets_almost_everything(self):
        fw = registry.load_framework(SOC2_KEY)
        res = scoring.resolve(fw, self._saas())
        applicable = sum(1 for r in res if r["applies"])
        assert applicable >= 58, (
            f"a SaaS company exporting to the EU should carry nearly all criteria, "
            f"got {applicable}/{len(res)}"
        )

    def test_privacy_not_charged_to_a_client_without_personal_data(self):
        fw = registry.load_framework(SOC2_KEY)
        res = scoring.resolve(fw, self._local())
        gated = [r["control"].id for r in res if not r["applies"]]
        privacy_gated = [g for g in gated if g.startswith("P")]
        assert len(privacy_gated) >= 19, (
            "a client that handles no personal data must not receive privacy gaps; "
            f"only {len(privacy_gated)} privacy criteria were gated out"
        )

    def test_gating_never_hides_a_common_criterion(self):
        fw = registry.load_framework(SOC2_KEY)
        for client in (self._saas(), self._local()):
            res = scoring.resolve(fw, client)
            hidden_cc = [
                r["control"].id for r in res
                if r["control"].id.startswith("CC") and not r["applies"]
            ]
            assert not hidden_cc, f"{client.slug}: common criteria hidden {hidden_cc}"

    def test_gating_is_recorded_with_a_reason(self):
        fw = registry.load_framework(SOC2_KEY)
        res = scoring.resolve(fw, self._local())
        for row in res:
            assert row["reason"], "every applicability decision needs a reason"
            if not row["applies"]:
                assert "condition not met" in row["reason"]


# ------------------------------------------------------- data file hygiene
class TestFrameworkFileHygiene:
    @pytest.mark.parametrize(
        "key",
        [
            "iso-27001-2022", "soc2-tsc", "soc-1", "soc-3", "gdpr",
            "nist-csf-2.0", "pci-dss-4.0", "iso-27701", "iso-27017",
            "iso-27018", "iso-22301", "iso-42001", "owasp-asvs-5.0",
            "loi-05-20", "loi-09-08",
        ],
    )
    def test_framework_loads_and_declares_itself(self, key):
        fw = registry.load_framework(key)
        assert fw.id == key
        assert fw.name
        assert fw.controls, f"{key} has no controls"

    @pytest.mark.parametrize(
        "key",
        [
            "iso-27001-2022", "soc2-tsc", "soc-1", "soc-3", "gdpr",
            "nist-csf-2.0", "pci-dss-4.0", "iso-27701", "iso-27017",
            "iso-27018", "iso-22301", "iso-42001", "owasp-asvs-5.0",
            "loi-05-20", "loi-09-08",
        ],
    )
    def test_no_duplicate_ids_and_all_have_evidence(self, key):
        fw = registry.load_framework(key)
        ids = [c.id for c in fw.controls]
        assert len(ids) == len(set(ids)), f"{key} has duplicate control ids"
        empty = [c.id for c in fw.controls if not c.evidence]
        assert not empty, f"{key} controls with no evidence: {empty}"


def _iso_expected_refs() -> list[str]:
    refs = []
    for theme, lo, hi in (("A.5", 1, 37), ("A.6", 1, 8), ("A.7", 1, 14), ("A.8", 1, 34)):
        refs += [f"{theme}.{i}" for i in range(lo, hi + 1)]
    return refs
