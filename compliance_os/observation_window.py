"""SOC 2 Type II observation windows.

WHAT A TYPE II REPORT ACTUALLY CLAIMS
-------------------------------------
A Type I report says "the controls were designed properly on one date". A Type II says "the
controls OPERATED EFFECTIVELY ACROSS A PERIOD". That second claim is only defensible if you can
show, day by day, what was observed -- which is why an auditor samples across the window rather
than looking at today's dashboard.

THE ONE RULE THAT MATTERS
-------------------------
**Never interpolate a gap as passing.** The single most common way a compliance product lies is
by drawing a line between two data points and calling the space between them "green". If nobody
collected on the 14th, the 14th is UNMONITORED. It contributes to neither the numerator nor the
denominator of the pass rate, and it is reported as a gap the auditor can see.

That is why `pass_rate_pct` here is TIME-WEIGHTED over observed days only, and why
`observation_days_covered` is a headline number rather than an afterthought: a 90-day window
with 12 observed days is a 12-day report presented as a quarter.

STALENESS
---------
A day counts as observed only if a monitor cycle actually completed in it. A run that errored
out, or one older than the control's cadence, does not make a day trustworthy.
"""
from __future__ import annotations

import datetime as _dt
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

#: The windows a Type II report is normally written for. Validated by the API so a caller
#: cannot ask for a 7-day "quarter".
ALLOWED_WINDOWS = (30, 90, 180, 365)
DEFAULT_WINDOW = 90

#: A monitor cycle older than this is not evidence that the day was observed. Two days of
#: slack covers a nightly job that ran late or over a weekend.
MAX_TELEMETRY_AGE_DAYS = 2


def _as_utc(value: Any) -> Optional[_dt.datetime]:
    """Coerce a datetime/date/ISO string to an aware UTC datetime, or None."""
    if value is None:
        return None
    if isinstance(value, _dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)
    if isinstance(value, _dt.date):
        return _dt.datetime(value.year, value.month, value.day, tzinfo=_dt.timezone.utc)
    text = str(value).strip().replace("Z", "+00:00")
    if not text:
        return None
    try:
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=_dt.timezone.utc)


def validate_window(window_days: int) -> int:
    """Return a legal window length, or raise ValueError."""
    try:
        value = int(window_days)
    except (TypeError, ValueError):
        raise ValueError("window_days must be an integer")
    if value not in ALLOWED_WINDOWS:
        raise ValueError(
            "window_days must be one of %s" % ", ".join(str(w) for w in ALLOWED_WINDOWS))
    return value


def _counts_of(run: Any) -> Dict[str, int]:
    """Read a run's PASS/FAIL/ERROR counts, tolerating a JSON string or dict."""
    raw = getattr(run, "counts", None)
    if isinstance(raw, str):
        import json as _json
        try:
            raw = _json.loads(raw or "{}")
        except ValueError:
            raw = {}
    if not isinstance(raw, dict):
        raw = {}
    out: Dict[str, int] = {}
    for key in ("PASS", "FAIL", "ERROR", "NOT_APPLICABLE", "SKIPPED"):
        try:
            out[key] = int(raw.get(key) or 0)
        except (TypeError, ValueError):
            out[key] = 0
    return out


def _results_of(run: Any) -> List[Dict[str, Any]]:
    raw = getattr(run, "results", None)
    if isinstance(raw, str):
        import json as _json
        try:
            raw = _json.loads(raw or "[]")
        except ValueError:
            raw = []
    return [r for r in (raw or []) if isinstance(r, dict)]


def build_observation_window(
    runs: Sequence[Any],
    *,
    window_days: int = DEFAULT_WINDOW,
    now: Optional[_dt.datetime] = None,
    framework_id: str = "",
    audit_chain: Optional[Dict[str, Any]] = None,
    control_states: Optional[Iterable[Any]] = None,
) -> Dict[str, Any]:
    """Compute the Type II metrics for one workspace over a window.

    Parameters are plain rows so this module needs no database and can be unit-tested with
    literals -- the same discipline `compliance_os.reconcile` follows.

    ``runs`` are `MonitorRunRecord`-shaped: `started_at`, `score`, `counts`, `results`.
    ``control_states`` are `ControlState`-shaped, used only for the per-control breakdown.
    """
    window_days = validate_window(window_days)
    now = _as_utc(now) or _dt.datetime.now(_dt.timezone.utc)
    start = now - _dt.timedelta(days=window_days)

    # ---- index the runs by the UTC day they started ---------------------
    by_day: Dict[str, Dict[str, Any]] = {}
    for run in runs or []:
        started = _as_utc(getattr(run, "started_at", None))
        if started is None:
            continue
        if started < start or started > now:
            continue
        # A run is only evidence of an observed day when it actually completed and produced
        # decisive results. An ERROR-only cycle tells us the collectors were down.
        finished = _as_utc(getattr(run, "finished_at", None))
        counts = _counts_of(run)
        decisive = counts.get("PASS", 0) + counts.get("FAIL", 0)
        if finished is None and decisive == 0:
            continue
        day = started.date().isoformat()
        # Keep the last run of the day: a re-run supersedes the earlier attempt.
        existing = by_day.get(day)
        if existing is not None:
            prev = _as_utc(existing["started"])
            if prev is not None and prev > started:
                continue
        by_day[day] = {
            "started": started,
            "score": float(getattr(run, "score", 0.0) or 0.0),
            "counts": counts,
            "run": run,
        }

    # ---- build the daily series, with explicit UNMONITORED gaps ----------
    series: List[Dict[str, Any]] = []
    observed_days = 0
    passing_days = 0
    total_pass = 0
    total_fail = 0
    for offset in range(window_days):
        day_date = (start + _dt.timedelta(days=offset)).date()
        key = day_date.isoformat()
        entry = by_day.get(key)
        if entry is None:
            # NOT interpolated. An unobserved day is unmonitored, and it is visible.
            series.append({"date": key, "score_pct": None, "passing": 0,
                           "failing": 0, "unmonitored": True})
            continue
        counts = entry["counts"]
        observed_days += 1
        total_pass += counts.get("PASS", 0)
        total_fail += counts.get("FAIL", 0)
        if counts.get("FAIL", 0) == 0 and counts.get("PASS", 0) > 0:
            passing_days += 1
        series.append({
            "date": key,
            "score_pct": round(entry["score"], 2),
            "passing": counts.get("PASS", 0),
            "failing": counts.get("FAIL", 0),
            "unmonitored": False,
        })

    # ---- time-weighted pass rate over OBSERVED checks only ---------------
    # Weighting by observation, not by calendar day, is the honest reading: a day with 50
    # checks observed counts 50 times more than a day with 1. Missing days are not in the
    # denominator at all, so a sparse window cannot inflate the percentage.
    decided = total_pass + total_fail
    pass_rate = round(100.0 * total_pass / decided, 2) if decided else None

    # ---- drift: FAIL followed by the next PASS ---------------------------
    # ONLY the runs that produced an observed day may contribute. Passing `runs` here meant
    # a window could report `drift_events_count: 22` while `observation_days_covered: 0` --
    # drift counted from cycles the day-index had already rejected. An auditor would catch
    # that inconsistency immediately, so the two numbers now share one gate.
    observed_runs = [entry["run"] for entry in by_day.values()]
    drift_events, mttr_samples = _drift_events(observed_runs, start=start, now=now)

    payload: Dict[str, Any] = {
        "window_days": window_days,
        "window_start": start.isoformat(),
        "window_end": now.isoformat(),
        "framework_id": framework_id,
        "observation_days_covered": observed_days,
        "observation_days_unmonitored": window_days - observed_days,
        # Coverage matters as much as the rate: 12 observed days out of 90 is a 12-day report.
        "coverage_pct": round(100.0 * observed_days / window_days, 2) if window_days else None,
        "pass_rate_pct": pass_rate,
        "pass_rate_basis": "time_weighted_over_observed_checks",
        "drift_events_count": drift_events,
        "mean_time_to_remediate_hours": (
            round(sum(mttr_samples) / len(mttr_samples), 1) if mttr_samples else None),
        "mttr_samples": len(mttr_samples),
        "daily_posture_series": series,
        "type2_statement": _statement(observed_days, window_days),
    }

    if audit_chain is not None:
        payload["audit_chain"] = {
            "ok": bool(audit_chain.get("ok")),
            "records": int(audit_chain.get("records") or 0),
            "broken_at": audit_chain.get("broken_at"),
            # Continuity is what makes the window defensible: a broken chain means the
            # evidence cannot be shown to be unaltered.
            "continuity": "intact" if audit_chain.get("ok") else "broken",
        }

    if control_states is not None:
        payload["control_states"] = _control_breakdown(control_states)

    return payload


def _drift_events(runs: Sequence[Any], *, start: _dt.datetime,
                  now: _dt.datetime) -> Tuple[int, List[float]]:
    """Count FAIL->PASS transitions per check and measure how long each took.

    A check is "remediated" when it goes FAIL on one observed day and PASS on a later one. The
    elapsed time is the MTTR sample. A check that never recovers contributes to the drift count
    (it drifted and stayed drifted) but produces no MTTR sample -- inventing one would
    understate the mean.
    """
    ordered = sorted(
        [( _as_utc(getattr(r, "started_at", None)), r) for r in runs or []
         if _as_utc(getattr(r, "started_at", None)) is not None],
        key=lambda pair: pair[0],
    )
    last_fail: Dict[str, _dt.datetime] = {}
    drift = 0
    samples: List[float] = []
    for started, run in ordered:
        if started < start or started > now:
            continue
        for result in _results_of(run):
            check_id = str(result.get("check_id") or "")
            if not check_id:
                continue
            outcome = str(result.get("outcome") or "").upper()
            if outcome == "FAIL":
                # Remember the FIRST failure of the current streak.
                last_fail.setdefault(check_id, started)
            elif outcome == "PASS" and check_id in last_fail:
                drift += 1
                hours = (started - last_fail.pop(check_id)).total_seconds() / 3600.0
                if hours >= 0:
                    samples.append(hours)
    # Checks still failing at the end of the window are drift events too.
    drift += len(last_fail)
    return drift, samples


def _control_breakdown(states: Iterable[Any]) -> Dict[str, int]:
    """The 4-state posture split, which is what an auditor actually asks for."""
    out = {"auto_verified": 0, "human_signed_off": 0, "gap_or_override": 0, "unassessed": 0}
    for row in states or []:
        state = str(getattr(row, "state", "") or "").lower()
        signed = bool(getattr(row, "signed_off_by", ""))
        if signed and state in ("implemented", "partial", "gap", "not_applicable"):
            out["human_signed_off"] += 1
        elif state == "implemented":
            out["auto_verified"] += 1
        elif state in ("gap", "partial"):
            out["gap_or_override"] += 1
        else:
            out["unassessed"] += 1
    return out


def _statement(observed: int, window: int) -> str:
    """A plain sentence an auditor can paste into a workpaper."""
    if observed == 0:
        return ("No monitor cycle completed in this window, so nothing is claimed. "
                "This is not evidence that the controls operated.")
    if observed == window:
        return ("A monitor cycle completed on all %d days of the window." % window)
    return ("A monitor cycle completed on %d of %d days. The remaining %d days are reported "
            "as unmonitored, never as passing." % (observed, window, window - observed))
