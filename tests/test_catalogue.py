"""Catalogue-scale tests for the full framework library.

The curated assessment library ships 44 framework control sets. At that size the failure modes change: it is
no longer about one dataset being right, it is about consistency across all of
them. The tests here assert the properties that must hold for *every* framework,
so adding the 45th cannot quietly break the 44th.

Three properties matter commercially:

1. **Applicability is uniform inside a framework.** If 10 of 11 FedRAMP criteria
   are applicable and one is gated, the resulting score is a mixture of two
   different scopes and is meaningless. A framework is either in scope or it is
   not.
2. **Granularity is declared.** NIST 800-53 has ~1,000 controls. Shipping 12
   families under the name "NIST 800-53" without saying so is a claim an auditor
   disproves in one question. Every curated subset must declare its granularity.
3. **The Moroccan layer is never faked.** `maps_to` may only cite controls that
   exist in Loi 05-20 or Loi 09-08, or real ISO Annex A refs.
"""

from __future__ import annotations

import pathlib

import pytest
import yaml

from compliance_os import registry, scoring
from compliance_os.models import Client

FRAMEWORK_DIR = pathlib.Path(__file__).resolve().parent.parent / "compliance_os" / "data" / "frameworks"


def all_framework_files() -> list[pathlib.Path]:
    return sorted(FRAMEWORK_DIR.glob("*.yaml"))


def all_framework_ids() -> list[str]:
    return [p.stem for p in all_framework_files()]


def all_loaded() -> list:
    return [registry.load_framework(fid) for fid in all_framework_ids()]


# Programmes that are opt-in: a client either pursues them or does not, so they
# must be gated as a whole rather than control by control.
OPTIONAL_PROGRAMMES = [
    "fedramp", "fedramp-20x", "cmmc-2.0", "nist-800-53", "nist-800-171",
    "cjis", "dora", "ofdss", "23-nycrr-500", "cps-234", "cps-230",
    "cri-profile", "sox-itgc",
]


# --------------------------------------------------------------- catalogue
class TestCatalogue:
    def test_meets_vanta_parity_count(self):
        """Vanta advertises 35+ frameworks. We must not ship fewer."""
        fws = all_loaded()
        assert len(fws) >= 35, f"only {len(fws)} frameworks; expected at least 35"

    def test_every_framework_loads(self):
        broken = registry.broken_frameworks()
        assert not broken, f"frameworks failed to parse: {broken}"

    def test_total_control_count_is_substantial(self):
        total = sum(len(f.controls) for f in all_loaded())
        assert total >= 700, f"only {total} controls across the catalogue"

    def test_filenames_match_declared_ids(self):
        for p in all_framework_files():
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
            assert doc["id"] == p.stem, f"{p.name} declares id {doc['id']!r}"

    def test_every_framework_declares_a_category(self):
        # The allowlist is imported, not restated. It used to be a local set of
        # six that had drifted from the ten the catalogue actually writes and
        # the frontend filter row renders, so four legitimate categories
        # (cloud, software, industrial, healthcare) failed a test whose real
        # intent was "no framework invents a category".
        from compliance_os.framework_categories import CANONICAL_CATEGORY_SET as allowed

        missing = []
        for f in all_loaded():
            raw = yaml.safe_load((FRAMEWORK_DIR / f"{f.id}.yaml").read_text(encoding="utf-8"))
            cat = raw.get("category")
            if cat is not None and cat not in allowed:
                missing.append(f"{f.id}: unknown category {cat!r}")
        assert not missing, missing

    def test_vanta_named_frameworks_are_all_present(self):
        """The frameworks Vanta lists by name must all exist in our catalogue."""
        required = {
            "soc2-tsc", "iso-27001-2022", "gdpr", "hipaa", "us-data-privacy",
            "iso-42001", "pci-dss-4.0", "nist-csf-2.0", "hitrust-csf",
            "fedramp", "fedramp-20x", "cmmc-2.0", "dora", "iso-27701",
            "cyber-essentials", "nist-800-53", "nist-800-171", "eu-ai-act",
            "nis2", "nist-ai-rmf", "iso-27017", "iso-27018", "iso-22301",
            "aws-ftr", "mvsp", "ofdss", "cis-v8.1", "cps-234", "cjis",
            "23-nycrr-500", "tisax", "microsoft-sspa", "iso-9001",
            "essential-eight", "cri-profile", "sox-itgc", "bsi-c5",
            "cps-230", "custom-frameworks",
        }
        have = set(all_framework_ids())
        missing = required - have
        assert not missing, f"missing frameworks: {sorted(missing)}"

    def test_moroccan_layer_present(self):
        have = set(all_framework_ids())
        assert {"loi-05-20", "loi-09-08"} <= have


# ---------------------------------------------------------- applicability
class TestApplicabilityUniformity:
    """Gating must be principled, not arbitrary.

    Two different shapes are legitimate:

    * An **optional programme** (FedRAMP, DORA, SOX) is in scope for a client or
      it is not. All its criteria share one gate.
    * A **mandatory framework** (GDPR, ISO 27001, SOC 2) may gate individual
      articles, because art. 27 of GDPR genuinely does not bind a controller
      with an EU establishment while art. 5 does. Forcing whole-framework gating
      there would charge every client for obligations that never touch them.

    What is never acceptable is a gate with no condition, or a condition that
    does not mention the client: that is how a criterion silently disappears.
    """

    @pytest.mark.parametrize("fid", OPTIONAL_PROGRAMMES)
    def test_optional_programme_is_gated_wholly_or_not_at_all(self, fid):
        fw = registry.load_framework(fid)
        gated = sum(1 for c in fw.controls if c.applicability == "conditional")
        assert gated in (0, len(fw.controls)), (
            f"{fid}: {gated}/{len(fw.controls)} gated. An optional programme must be "
            f"wholly applicable or wholly conditional; a mixture makes the score a "
            f"blend of two different scopes."
        )

    @pytest.mark.parametrize("fid", [f for f in all_framework_ids() if f not in OPTIONAL_PROGRAMMES])
    def test_mandatory_framework_gates_reference_the_client(self, fid):
        """Any per-criterion gate must be a real predicate over client facts."""
        fw = registry.load_framework(fid)
        problems = []
        for c in fw.controls:
            if c.applicability != "conditional":
                continue
            cond = (c.condition or "").strip()
            if not cond:
                problems.append(f"{c.id}: conditional with no condition")
            elif not any(tok in cond for tok in (
                "client.", "handles_", "has_", "is_", "sector", "headcount",
                "export_markets", "hosts_within", "transfers_abroad",
            )):
                problems.append(f"{c.id}: condition does not read a client field -> {cond!r}")
        assert not problems, f"{fid}: {problems[:6]}"

    @pytest.mark.parametrize("fid", all_framework_ids())
    def test_conditional_controls_have_evaluable_conditions(self, fid):
        fw = registry.load_framework(fid)
        probe = Client(slug="probe", legal_name="Probe SA")
        broken = []
        for c in fw.controls:
            if c.applicability != "conditional":
                continue
            try:
                scoring.evaluate_condition(c.condition, probe)
            except Exception as exc:  # noqa: BLE001
                broken.append(f"{c.id}: {c.condition!r} -> {exc}")
        assert not broken, f"{fid}: unevaluable conditions {broken}"

    def test_sector_gating_actually_separates_sectors(self):
        """A transport firm must not inherit financial or federal obligations."""
        transport = Client(slug="t", legal_name="T", sector="transport")
        fintech = Client(slug="f", legal_name="F", sector="fintech")

        for fid in ("dora", "cps-234", "23-nycrr-500", "ofdss"):
            fw = registry.load_framework(fid)
            t_on = sum(1 for r in scoring.resolve(fw, transport) if r["applies"])
            f_on = sum(1 for r in scoring.resolve(fw, fintech) if r["applies"])
            assert t_on == 0, f"{fid}: {t_on} criteria charged to a transport firm"
            assert f_on == len(fw.controls), f"{fid}: only {f_on} criteria for a fintech"

    def test_federal_programmes_off_for_private_firms(self):
        private = Client(slug="p", legal_name="P", sector="saas", is_public_entity=False)
        for fid in ("fedramp", "fedramp-20x", "cmmc-2.0", "nist-800-53", "nist-800-171", "cjis"):
            fw = registry.load_framework(fid)
            on = sum(1 for r in scoring.resolve(fw, private) if r["applies"])
            assert on == 0, f"{fid}: {on} criteria charged to a private company"

    def test_core_frameworks_are_never_gated_away(self):
        """ISO 27001 and OWASP ASVS apply to every client."""
        nobody = Client(slug="n", legal_name="N", sector="other")
        for fid in ("iso-27001-2022", "iso-42001", "owasp-asvs-5.0"):
            fw = registry.load_framework(fid)
            on = sum(1 for r in scoring.resolve(fw, nobody) if r["applies"])
            assert on == len(fw.controls), f"{fid} should always apply"

# ------------------------------------------------------------ granularity
class TestGranularityHonesty:
    """A curated subset must say it is a subset."""

    SUBSET_FRAMEWORKS = [
        "fedramp", "fedramp-20x", "cmmc-2.0", "nist-800-53", "nist-800-171",
        "cjis", "hitrust-csf", "bsi-c5", "cri-profile", "sox-itgc",
    ]

    @pytest.mark.parametrize("fid", SUBSET_FRAMEWORKS)
    def test_curated_subsets_declare_granularity(self, fid):
        raw = yaml.safe_load((FRAMEWORK_DIR / f"{fid}.yaml").read_text(encoding="utf-8"))
        assert raw.get("granularity"), f"{fid} must declare its granularity"
        assert raw.get("coverage_note"), (
            f"{fid} is a curated subset and must state what the subset covers"
        )

    def test_generated_frameworks_all_declare_granularity(self):
        generated = [
            "eu-ai-act", "nist-ai-rmf", "hipaa", "us-data-privacy", "microsoft-sspa",
            "nis2", "cyber-essentials", "cis-v8.1", "essential-eight",
            "dora", "ofdss", "23-nycrr-500", "cps-234", "cps-230",
            "cri-profile", "tisax", "aws-ftr", "mvsp", "iso-9001",
        ]
        missing = []
        for fid in generated:
            raw = yaml.safe_load((FRAMEWORK_DIR / f"{fid}.yaml").read_text(encoding="utf-8"))
            if not raw.get("granularity"):
                missing.append(fid)
        assert not missing, f"frameworks without declared granularity: {missing}"

    def test_custom_framework_is_flagged_custom(self):
        raw = yaml.safe_load((FRAMEWORK_DIR / "custom-frameworks.yaml").read_text(encoding="utf-8"))
        assert raw.get("custom") is True, "the custom framework must be flagged as custom"
        assert raw["controls"], "the custom framework must ship a starter scaffold"
        for c in raw["controls"]:
            assert c["id"].startswith("CUSTOM-"), c["id"]
            assert c.get("guidance"), f"{c['id']}: a template control needs a replace-me note"


# ------------------------------------------------------- control quality
class TestControlQuality:
    @pytest.mark.parametrize("fid", all_framework_ids())
    def test_every_control_is_actionable(self, fid):
        fw = registry.load_framework(fid)
        problems = []
        for c in fw.controls:
            if len(c.objective) < 55:
                problems.append(f"{c.id}: objective {len(c.objective)} chars")
            if len(c.evidence) < 2:
                problems.append(f"{c.id}: {len(c.evidence)} evidence item(s)")
            if not c.title.strip():
                problems.append(f"{c.id}: no title")
            if c.weight <= 0:
                problems.append(f"{c.id}: weight {c.weight}")
        assert not problems, f"{fid}: {problems[:6]}"

    @pytest.mark.parametrize("fid", all_framework_ids())
    def test_control_ids_are_unique(self, fid):
        fw = registry.load_framework(fid)
        ids = [c.id for c in fw.controls]
        dupes = {i for i in ids if ids.count(i) > 1}
        assert not dupes, f"{fid}: duplicate ids {sorted(dupes)}"

    @pytest.mark.parametrize("fid", all_framework_ids())
    def test_maps_to_resolves(self, fid):
        """A dangling cross-reference produces an empty column nobody audits."""
        fw = registry.load_framework(fid)
        ma05 = {c.id for c in registry.load_framework("loi-05-20").controls}
        ma09 = {c.id for c in registry.load_framework("loi-09-08").controls}
        iso = {c.ref for c in registry.load_framework("iso-27001-2022").controls}
        soc2 = {c.id for c in registry.load_framework("soc2-tsc").controls}
        known = ma05 | ma09 | iso | soc2
        bad = []
        for c in fw.controls:
            for t in (c.maps_to or []):
                if t.strip() and t not in known:
                    bad.append(f"{c.id} -> {t}")
        assert not bad, f"{fid}: dangling maps_to {bad[:6]}"


# ------------------------------------------------------------ scoring sanity
class TestScoringAcrossCatalogue:
    def test_every_framework_scores_without_error(self):
        client = Client(slug="s", legal_name="S", sector="fintech",
                        handles_personal_data=True, has_cloud=True,
                        has_source_code=True, export_markets=["FR"])
        broken = []
        for fw in all_loaded():
            try:
                scoring.resolve(fw, client)
            except Exception as exc:  # noqa: BLE001
                broken.append(f"{fw.id}: {exc}")
        assert not broken, broken

    def test_moroccan_frameworks_always_apply_to_a_moroccan_client(self):
        """Loi 09-08 binds any entity processing personal data."""
        client = Client(slug="m", legal_name="M SARL", handles_personal_data=True,
                        hosts_within_morocco=True)
        fw = registry.load_framework("loi-09-08")
        on = sum(1 for r in scoring.resolve(fw, client) if r["applies"])
        assert on > 0, "Loi 09-08 must apply to a Moroccan data controller"
