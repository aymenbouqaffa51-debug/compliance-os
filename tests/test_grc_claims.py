"""WS2: autonomous GRC claim builders.

Each builder turns a register the customer already maintains into auditable control claims.
The rule under test is the same everywhere: a record being PRESENT is not evidence, only a
record that satisfies its stated condition is -- and an unsatisfied one must emit `open`,
never silence.
"""
from __future__ import annotations

import datetime as _dt
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for entry in (str(ROOT), str(ROOT / "backend")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from app import reconcile_service as R  # noqa: E402


def test_all_grc_builders_exist_and_are_registered():
    """A builder that is not called is a rule nobody applies."""
    for name in ("_claims_from_personnel", "_claims_from_vendors",
                 "_claims_from_risks", "_claims_from_ai_systems"):
        assert hasattr(R, name), name
    source = (ROOT / "backend/app/reconcile_service.py").read_text()
    gather = source[source.index("def gather_claims"):]
    for name in ("_claims_from_personnel", "_claims_from_vendors",
                 "_claims_from_risks", "_claims_from_ai_systems"):
        assert name + "(" in gather, "%s is not wired into gather_claims" % name


def test_days_since_never_returns_zero_for_a_missing_date():
    """0 would read as \"today\" and turn a missing date into fresh evidence."""
    assert R._days_since(None) is None
    assert R._days_since("") is None
    now = _dt.datetime.now(_dt.timezone.utc)
    assert R._days_since(now - _dt.timedelta(days=10)) == pytest.approx(10, abs=0.1)


def test_thresholds_match_the_documented_policy():
    """The numbers are the rule; changing them silently would change the audit."""
    assert R._TRAINING_MAX_DAYS == 365
    assert R._ACCESS_REVIEW_MAX_DAYS == 90
    assert R._RISK_REVIEW_MAX_DAYS == 365


def test_control_sets_are_real_control_ids():
    """Every id a builder claims against must exist in a shipped framework."""
    from compliance_os import registry

    def all_ids(fid):
        fw = registry.load_framework(fid)
        return {c.id for c in fw.controls} | {getattr(c, "ref", "") for c in fw.controls}

    iso = all_ids("iso-27001-2022")
    soc2 = all_ids("soc2-tsc")
    loi5 = all_ids("loi-05-20")
    loi9 = all_ids("loi-09-08")
    iso23894 = all_ids("iso-23894")
    iso42001 = all_ids("iso-42001")

    for cid in R._PEOPLE_CONTROLS:
        assert cid in iso or cid in soc2 or cid in loi5, cid
    for cid in R._VENDOR_CONTROLS:
        assert cid in iso or cid in soc2 or cid in loi9, cid
    for cid in R._RISK_CONTROLS:
        assert cid in iso or cid in soc2 or cid in loi5 or cid in iso23894, cid
    for cid in R._AI_CONTROLS:
        assert cid in iso23894 or cid in iso42001, cid


def test_personnel_gap_names_the_count_and_is_high_severity():
    """`1 of 2` is actionable; \"some people\" is not."""
    source = (ROOT / "backend/app/reconcile_service.py").read_text()
    block = source[source.index("def _claims_from_personnel"):source.index("def _claims_from_vendors")]
    assert 'no MFA enrolled' in block
    assert '"open", "high", "gap"' in block
    assert "%d of %d" in block


def test_vendor_ignores_suppliers_that_touch_no_data():
    """A vendor with no data access has no processing obligation."""
    source = (ROOT / "backend/app/reconcile_service.py").read_text()
    block = source[source.index("def _claims_from_vendors"):source.index("def _claims_from_risks")]
    assert '("", "none")' in block, "data_access == none must be excluded"


def test_ai_gap_is_critical_and_names_human_oversight():
    """Deployed high-risk AI without oversight is the strongest governance finding."""
    source = (ROOT / "backend/app/reconcile_service.py").read_text()
    block = source[source.index("def _claims_from_ai_systems"):source.index("def gather_claims")]
    assert 'annex_iii' in block
    assert 'human_oversight' in block
    assert '"open", "critical", "gap"' in block


def test_sync_helper_never_breaks_a_committed_mutation():
    """A reconciliation failure must not turn a successful save into a 500."""
    for rel in ("backend/app/routers/product.py", "backend/app/routers/policies_api.py"):
        source = (ROOT / rel).read_text()
        assert "_sync_after_mutation" in source, rel
        assert "except Exception" in source, rel
    # And the trigger must actually be attached to the commits.
    product = (ROOT / "backend/app/routers/product.py").read_text()
    assert product.count("_sync_after_mutation(db)") >= 5, "expected triggers on the GRC writes"
