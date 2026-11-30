"""Cross-framework mapping and evidence freshness.

The invariants that matter: an unreviewed equivalence must not widen coverage, and
staleness must be a third state (unknown) rather than being rounded to pass or fail.
"""

from __future__ import annotations

import datetime as _dt
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from compliance_os import crossmap as cm  # noqa: E402


def link(evidence="check:AWS-02", control="A.8.9", fw="iso-27001-2022",
         confidence="direct", reviewed="alice@example.com", partial=False):
    return cm.EvidenceLink(
        evidence_ref=evidence, control_id=control, framework_id=fw,
        confidence=confidence, rationale="shares the same observed fact",
        reviewed_by=reviewed,
    )


class TestCadence:
    def test_explicit_cadence_wins(self):
        class C:
            cadence_days = 7
            theme = "identity"
        assert cm.cadence_for(C()) == 7

    def test_theme_lookup(self):
        class C:
            cadence_days = None
            theme = "access_control"
        assert cm.cadence_for(C()) == 30

    def test_falls_back_to_default(self):
        class C:
            cadence_days = None
            theme = "unlisted_theme"
        assert cm.cadence_for(C()) == cm.DEFAULT_CADENCE_DAYS

    def test_never_returns_zero(self):
        """Zero would mean 'never stale', the one answer that must never happen."""
        class C:
            cadence_days = 0
            theme = ""
        assert cm.cadence_for(C()) >= 1


class TestFreshness:
    def test_fresh_evidence(self):
        now = _dt.datetime(2026, 11, 23, tzinfo=_dt.timezone.utc)
        state, age = cm.freshness_state("2026-11-20T00:00:00Z", 30, now=now)
        assert state == "fresh"
        assert age == pytest.approx(3.0, abs=0.1)

    def test_stale_evidence(self):
        now = _dt.datetime(2026, 11, 23, tzinfo=_dt.timezone.utc)
        state, age = cm.freshness_state("2026-01-01T00:00:00Z", 30, now=now)
        assert state == "stale"
        assert age > 30

    def test_unparseable_is_unknown_not_fresh(self):
        """Rounding an unparseable timestamp to 'fresh' is the dangerous direction."""
        state, age = cm.freshness_state("not-a-timestamp", 30)
        assert state == "unknown"
        assert age is None

    def test_empty_is_unknown(self):
        assert cm.freshness_state("", 30)[0] == "unknown"

    def test_same_evidence_fresh_for_one_control_stale_for_another(self):
        """The whole point of per-control cadence."""
        now = _dt.datetime(2026, 11, 23, tzinfo=_dt.timezone.utc)
        observed = "2026-10-01T00:00:00Z"   # 53 days old
        fast, _ = cm.freshness_state(observed, 30, now=now)   # monthly control
        slow, _ = cm.freshness_state(observed, 365, now=now)  # annual control
        assert fast == "stale"
        assert slow == "fresh"

    def test_naive_timestamp_is_treated_as_utc(self):
        now = _dt.datetime(2026, 11, 23, tzinfo=_dt.timezone.utc)
        state, age = cm.freshness_state("2026-11-22T00:00:00", 30, now=now)
        assert state == "fresh"
        assert age is not None


class TestReviewedLinksOnly:
    def test_unreviewed_links_are_excluded_by_default(self):
        """An equivalence nobody approved must not widen a coverage claim."""
        links = [link(control="A.8.9"), link(control="A.8.1", reviewed="")]
        kept = cm.applicable_links(links)
        assert [l.control_id for l in kept] == ["A.8.9"]

    def test_unreviewed_can_be_forced(self):
        links = [link(reviewed="")]
        assert len(cm.applicable_links(links, require_reviewed=False)) == 1


class TestGrouping:
    def test_one_evidence_maps_to_many_frameworks(self):
        links = [
            link(control="A.8.9", fw="iso-27001-2022"),
            link(control="CC6.6", fw="soc2-tsc"),
            link(control="MA05-20-12", fw="loi-05-20"),
        ]
        groups = cm.group_by_evidence(links)
        assert len(groups) == 1
        assert groups[0].frameworks() == ["iso-27001-2022", "loi-05-20", "soc2-tsc"]

    def test_separate_evidence_produces_separate_groups(self):
        links = [link(evidence="check:A"), link(evidence="check:B")]
        assert len(cm.group_by_evidence(links)) == 2

    def test_stale_controls_are_listed_not_hidden(self):
        now = _dt.datetime(2026, 11, 23, tzinfo=_dt.timezone.utc)
        links = [link(control="A.8.9")]
        groups = cm.group_by_evidence(
            links, observed_at="2020-01-01T00:00:00Z",
            cadences={"A.8.9": 30}, now=now,
        )
        assert "A.8.9" in groups[0].stale_for

    def test_partial_links_are_flagged(self):
        links = [link(control="A.8.9", confidence="partial")]
        groups = cm.group_by_evidence(links, observed_at="2026-11-23T00:00:00Z")
        assert "A.8.9" in groups[0].partial_for

    def test_empty_input(self):
        assert cm.group_by_evidence([]) == []


class TestCoverageSummary:
    def test_summary_counts_are_consistent(self):
        links = [link(control="A.8.9"), link(control="CC6.6", fw="soc2-tsc")]
        groups = cm.group_by_evidence(links, observed_at="2026-11-23T00:00:00Z")
        summary = cm.coverage_summary(groups)
        assert summary["control_links"] == 2
        assert summary["fully_covered_links"] == 2
        assert summary["stale_links"] == 0
        assert summary["by_framework"]["soc2-tsc"] == 1

    def test_stale_links_reduce_fully_covered(self):
        now = _dt.datetime(2026, 11, 23, tzinfo=_dt.timezone.utc)
        links = [link(control="A.8.9")]
        groups = cm.group_by_evidence(
            links, observed_at="2020-01-01T00:00:00Z", cadences={"A.8.9": 30}, now=now)
        summary = cm.coverage_summary(groups)
        assert summary["stale_links"] == 1
        assert summary["fully_covered_links"] == 0
