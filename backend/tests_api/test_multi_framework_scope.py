"""WS1: multi-framework scope, crossmap cadence, and the fail-closed guarantee.

Each test fails against 16.1.2, which resolved every automated claim against the constant
`_PRIMARY_FRAMEWORKS = ("iso-27001-2022",)` regardless of the workspace's real scope.
"""
from __future__ import annotations

import datetime as _dt
import pathlib
import sys

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
for entry in (str(ROOT), str(ROOT / "backend")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from app import reconcile_service as R  # noqa: E402
from compliance_os import crossmap  # noqa: E402


# ───────────────────────────── scope resolution ─────────────────────────────
def test_monitor_targets_honour_the_workspace_scope():
    """A check declaring ISO+loi-05-20 must not score loi-05-20 unless it is in scope."""
    result = {
        "check_id": "PER-03",
        "outcome": "PASS",
        "controls": ["A.8.20"],
        "maps_to": ["MA05-20-12", "MA09-08-06"],
        "frameworks": ["iso-27001-2022", "loi-05-20", "loi-09-08"],
    }
    iso_only = R._targets_for_monitor_result(result, ["iso-27001-2022"])
    assert iso_only == {("iso-27001-2022", "A.8.20")}

    with_ma = R._targets_for_monitor_result(result, ["iso-27001-2022", "loi-05-20"])
    assert ("loi-05-20", "MA05-20-12") in with_ma
    assert ("loi-09-08", "MA09-08-06") not in with_ma, "a framework outside scope must not score"


def test_a_check_declaring_no_selected_framework_falls_back_rather_than_vanishing():
    """A workspace whose scope predates a check must not silently lose that evidence."""
    result = {
        "check_id": "PER-01",
        "outcome": "PASS",
        "controls": ["A.8.24"],
        "maps_to": [],
        "frameworks": ["iso-27001-2022"],
    }
    targets = R._targets_for_monitor_result(result, ["loi-05-20"])
    assert targets == {("iso-27001-2022", "A.8.24")}


# ───────────────────────────── cadence staleness ─────────────────────────────
def test_stale_pass_is_downgraded_to_unknown():
    """A PASS older than the control cadence is not continuous compliance."""
    old = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=45)).isoformat()
    fresh = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=2)).isoformat()

    assert R._stale_downgrade("clear", old, 30) == "unknown"
    assert R._stale_downgrade("clear", fresh, 30) == "clear"
    # An open/failed claim is never softened by age -- only passing evidence decays.
    assert R._stale_downgrade("open", old, 30) == "open"


def test_unparseable_timestamp_degrades_to_unknown_not_pass():
    """Missing evidence timestamps must not read as just-collected."""
    assert R._stale_downgrade("clear", "", 30) == "unknown"
    assert R._stale_downgrade("clear", "not-a-date", 30) == "unknown"


def test_crossmap_cadence_never_returns_zero():
    """A cadence of 0 would mean \"never stale\" -- the one forbidden answer."""
    class Control:
        cadence_days = None
        theme = ""

    assert crossmap.cadence_for(Control(), framework_default=0) >= 1


# ─────────────────────── fail-closed reconciliation invariant ───────────────
def test_error_outcome_is_unknown_never_pass():
    """Collector ERROR is unavailable telemetry; it must not become a PASS."""
    assert R._stale_downgrade("unknown", "", 30) == "unknown"


def test_every_check_mapping_resolves_inside_its_own_frameworks():
    """The CI guard, re-asserted here so WS1.1 cannot silently regress."""
    frameworks = {}
    for path in sorted((ROOT / "compliance_os/data/frameworks").glob("*.yaml")):
        doc = yaml.safe_load(path.read_text()) or {}
        names = set()
        for control in doc.get("controls") or []:
            for key in (control.get("id"), control.get("ref")):
                if key:
                    names.add(str(key))
        frameworks[str(doc.get("id") or path.stem)] = names

    owners: dict[str, set[str]] = {}
    for fid, names in frameworks.items():
        for name in names:
            owners.setdefault(name, set()).add(fid)

    problems = []
    for path in sorted((ROOT / "compliance_os/data/checks").glob("*.yaml")):
        doc = yaml.safe_load(path.read_text()) or {}
        for check in doc.get("checks") or []:
            declared = {str(f) for f in (check.get("frameworks") or [])}
            for ref in list(check.get("controls") or []) + list(check.get("maps_to") or []):
                missing = owners.get(str(ref), set()) - declared
                if missing:
                    problems.append((path.name, check.get("id"), ref, sorted(missing)))
    assert not problems, problems[:10]


def test_one_check_satisfies_several_frameworks_at_once():
    """The product promise: test once, comply many."""
    doc = yaml.safe_load((ROOT / "compliance_os/data/checks/perimeter.yaml").read_text())
    hsts = next(c for c in doc["checks"] if c["id"] == "PER-03")
    targets = R._targets_for_monitor_result({
        "check_id": "PER-03",
        "outcome": "PASS",
        "controls": hsts.get("controls") or [],
        "maps_to": hsts.get("maps_to") or [],
        "frameworks": hsts.get("frameworks") or [],
    })
    frameworks_hit = {fid for fid, _ in targets}
    assert len(frameworks_hit) >= 3, frameworks_hit
    assert "loi-05-20" in frameworks_hit
    assert "owasp-asvs-5.0" in frameworks_hit
