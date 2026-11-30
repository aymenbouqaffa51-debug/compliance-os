"""WS4: SOC 2 Type II observation windows.

THE INVARIANT UNDER TEST
------------------------
A day with no completed monitor cycle is UNMONITORED. It is never interpolated as passing and
it never enters the pass-rate denominator. Every test below exists to stop a future change from
quietly turning a gap into a green square.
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

from compliance_os import observation_window as W  # noqa: E402


class Run:
    """Minimal MonitorRunRecord shape."""

    def __init__(self, started, score=0.0, counts=None, results=None, finished=True):
        self.started_at = started
        self.score = score
        self.counts = counts or {}
        self.results = results or []
        self.finished_at = started if finished else None


def _now():
    return _dt.datetime.now(_dt.timezone.utc)


# ---------------------------------------------------------------- validation
def test_only_the_four_audit_windows_are_accepted():
    for good in (30, 90, 180, 365):
        assert W.validate_window(good) == good
    for bad in (0, 7, 45, 91, 400, -30):
        with pytest.raises(ValueError):
            W.validate_window(bad)


def test_a_non_integer_window_is_rejected():
    with pytest.raises(ValueError):
        W.validate_window("ninety")


# ------------------------------------------------------------- gap handling
def test_missing_days_are_unmonitored_never_passing():
    now = _now()
    # Two observed days out of thirty.
    runs = [
        Run((now - _dt.timedelta(days=3)).isoformat(), 90, {"PASS": 9, "FAIL": 1}),
        Run((now - _dt.timedelta(days=1)).isoformat(), 95, {"PASS": 10, "FAIL": 0}),
    ]
    out = W.build_observation_window(runs, window_days=30, now=now)
    assert out["observation_days_covered"] == 2
    assert out["observation_days_unmonitored"] == 28
    assert out["coverage_pct"] == pytest.approx(6.67, abs=0.01)
    assert len(out["daily_posture_series"]) == 30
    unmonitored = [d for d in out["daily_posture_series"] if d["unmonitored"]]
    assert len(unmonitored) == 28
    # And crucially: an unmonitored day carries NO score, not a carried-forward one.
    assert all(d["score_pct"] is None for d in unmonitored)


def test_pass_rate_excludes_unobserved_days_from_the_denominator():
    """10 PASS + 10 FAIL observed across 2 days is 50%, not 10/30 days of green."""
    now = _now()
    runs = [
        Run((now - _dt.timedelta(days=5)).isoformat(), 50, {"PASS": 5, "FAIL": 5}),
        Run((now - _dt.timedelta(days=2)).isoformat(), 50, {"PASS": 5, "FAIL": 5}),
    ]
    out = W.build_observation_window(runs, window_days=30, now=now)
    assert out["pass_rate_pct"] == 50.0
    assert out["pass_rate_basis"] == "time_weighted_over_observed_checks"


def test_no_telemetry_at_all_claims_nothing():
    out = W.build_observation_window([], window_days=90, now=_now())
    assert out["observation_days_covered"] == 0
    assert out["pass_rate_pct"] is None, "no observation must not be reported as 0% or 100%"
    assert "not evidence" in out["type2_statement"].lower()


def test_an_error_only_cycle_does_not_make_a_day_observed():
    """A run whose collectors all errored is not evidence the controls operated."""
    now = _now()
    runs = [Run((now - _dt.timedelta(days=1)).isoformat(), 0,
                {"PASS": 0, "FAIL": 0, "ERROR": 7}, finished=False)]
    out = W.build_observation_window(runs, window_days=30, now=now)
    assert out["observation_days_covered"] == 0


def test_a_run_outside_the_window_is_ignored():
    now = _now()
    runs = [Run((now - _dt.timedelta(days=200)).isoformat(), 100, {"PASS": 9, "FAIL": 0})]
    out = W.build_observation_window(runs, window_days=90, now=now)
    assert out["observation_days_covered"] == 0


# ---------------------------------------------------------------- drift/MTTR
def test_mttr_is_measured_from_fail_to_next_pass():
    now = _now()
    runs = [
        Run((now - _dt.timedelta(days=4)).isoformat(), 80, {"PASS": 8, "FAIL": 2},
            [{"check_id": "PER-03", "outcome": "FAIL"}]),
        Run((now - _dt.timedelta(days=2)).isoformat(), 100, {"PASS": 10, "FAIL": 0},
            [{"check_id": "PER-03", "outcome": "PASS"}]),
    ]
    out = W.build_observation_window(runs, window_days=30, now=now)
    assert out["drift_events_count"] >= 1
    assert out["mean_time_to_remediate_hours"] == pytest.approx(48.0, abs=0.5)


def test_a_never_remediated_check_counts_as_drift_with_no_mttr_sample():
    """Inventing an MTTR for an unfixed control would flatter the mean."""
    now = _now()
    runs = [Run((now - _dt.timedelta(days=3)).isoformat(), 90, {"PASS": 9, "FAIL": 1},
                [{"check_id": "CF-07", "outcome": "FAIL"}])]
    out = W.build_observation_window(runs, window_days=30, now=now)
    assert out["drift_events_count"] == 1
    assert out["mean_time_to_remediate_hours"] is None


# --------------------------------------------------------- audit chain / 4-state
def test_audit_chain_continuity_is_reported():
    now = _now()
    out = W.build_observation_window(
        [], window_days=30, now=now,
        audit_chain={"ok": False, "records": 12, "broken_at": 5})
    assert out["audit_chain"]["continuity"] == "broken"
    assert out["audit_chain"]["records"] == 12


def test_the_four_state_breakdown_matches_the_ui():
    class Row:
        def __init__(self, state, signed=""):
            self.state = state
            self.signed_off_by = signed

    rows = [Row("implemented"), Row("implemented", "auditor@x"),
            Row("gap"), Row("partial"), Row("not_assessed")]
    out = W.build_observation_window([], window_days=30, now=_now(), control_states=rows)
    split = out["control_states"]
    assert split["auto_verified"] == 1
    assert split["human_signed_off"] == 1
    assert split["gap_or_override"] == 2
    assert split["unassessed"] == 1


# ------------------------------------------------------------------- wiring
def test_endpoint_and_binder_are_wired():
    source = (ROOT / "backend/app/routers/auditor_room.py").read_text()
    assert "/observation-window" in source
    assert "type2_observation_window" in source, "the binder must carry the window"
    assert '"observations": _type2_observation(' in source


# ------------------------------------------------- drift/coverage consistency
def test_drift_is_zero_when_no_day_is_observed():
    """A window cannot report drift it never observed.

    This is the exact defect found in live testing: `drift_events_count: 22` alongside
    `observation_days_covered: 0`, because drift was computed from a wider set of runs than
    the day-index accepted. An auditor reading those two numbers together would reject the
    report, so the two must share one gate.
    """
    now = _now()
    # Every run is older than the window, so NO day is observed.
    runs = [Run((now - _dt.timedelta(days=200)).isoformat(), 50, {"PASS": 1, "FAIL": 1},
                [{"check_id": "A", "outcome": "FAIL"}]),
            Run((now - _dt.timedelta(days=201)).isoformat(), 50, {"PASS": 1, "FAIL": 1},
                [{"check_id": "B", "outcome": "FAIL"}])]
    out = W.build_observation_window(runs, window_days=30, now=now)
    assert out["observation_days_covered"] == 0
    assert out["drift_events_count"] == 0, "drift must not be counted outside the window"
    assert out["pass_rate_pct"] is None


def test_drift_and_coverage_are_always_consistent():
    """drift > 0 implies at least one observed day, for any input."""
    now = _now()
    cases = [
        [],
        [Run((now - _dt.timedelta(days=1)).isoformat(), 90, {"PASS": 9, "FAIL": 1},
             [{"check_id": "X", "outcome": "FAIL"}])],
        [Run((now - _dt.timedelta(days=400)).isoformat(), 90, {"PASS": 9, "FAIL": 1},
             [{"check_id": "Y", "outcome": "FAIL"}])],
    ]
    for runs in cases:
        out = W.build_observation_window(runs, window_days=30, now=now)
        if out["drift_events_count"]:
            assert out["observation_days_covered"] > 0, out
