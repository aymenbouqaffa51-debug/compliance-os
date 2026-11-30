"""CI guard: every control a check maps must resolve inside that check's own frameworks.

THE DEFECT THIS PINS
--------------------
`reconcile_service._exact_targets()` resolves a check's `controls`/`maps_to` ONLY within the
framework ids listed in that check's `frameworks:`. A check that mapped `MA05-20-12` without
declaring `loi-05-20` therefore produced NO claim for it -- and nothing failed. 178 such refs
existed across 10 check files, silently discarding valid Moroccan mappings.

Two assertions:
  1. COMPLETENESS  every framework that physically ships a referenced control id is declared by
     the check. Otherwise the mapping is dead weight.
  2. EXISTENCE     every referenced id exists in at least one framework. A typo'd control id is
     a mapping nobody can ever satisfy, and it looks identical to a real one.

Frameworks with `controls: []` are reference-only catalogue entries (BAM, DGSSI, Decree
2-24-921); they are never required, because there is no control there to resolve against.
"""
from __future__ import annotations

import pathlib

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
CHECKS = ROOT / "compliance_os" / "data" / "checks"
FRAMEWORKS = ROOT / "compliance_os" / "data" / "frameworks"


def _framework_docs():
    for path in sorted(FRAMEWORKS.glob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text()) or {}
        except yaml.YAMLError as exc:  # pragma: no cover - a broken YAML is its own failure
            pytest.fail("framework %s is not valid YAML: %s" % (path.name, exc))
        yield str(doc.get("id") or path.stem), doc


def _check_docs():
    for path in sorted(CHECKS.glob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text()) or {}
        except yaml.YAMLError as exc:  # pragma: no cover
            pytest.fail("check file %s is not valid YAML: %s" % (path.name, exc))
        yield path.name, doc


def _owners() -> dict[str, set[str]]:
    """control id/ref -> every framework id that actually ships it."""
    owners: dict[str, set[str]] = {}
    for fid, doc in _framework_docs():
        for control in doc.get("controls") or []:
            for key in (control.get("id"), control.get("ref")):
                if key:
                    owners.setdefault(str(key), set()).add(fid)
    return owners


@pytest.fixture(scope="module")
def owners():
    return _owners()


def test_every_check_declares_the_frameworks_it_maps_into(owners):
    """A referenced control whose framework is omitted is a mapping that never fires."""
    problems: list[str] = []
    for name, doc in _check_docs():
        for check in doc.get("checks") or []:
            declared = {str(f) for f in (check.get("frameworks") or [])}
            refs = list(check.get("controls") or []) + list(check.get("maps_to") or [])
            for ref in refs:
                missing = owners.get(str(ref), set()) - declared
                if missing:
                    problems.append(
                        "%s %s: maps %r but omits %s"
                        % (name, check.get("id"), ref, ", ".join(sorted(missing)))
                    )
    assert not problems, "%d orphaned mapping(s):\n  %s" % (
        len(problems), "\n  ".join(problems[:25]))


def test_every_referenced_control_exists_somewhere(owners):
    """A control id no framework ships can never be satisfied by any assessment."""
    unknown: list[str] = []
    for name, doc in _check_docs():
        for check in doc.get("checks") or []:
            for ref in list(check.get("controls") or []) + list(check.get("maps_to") or []):
                if str(ref) not in owners:
                    unknown.append("%s %s: unknown control %r" % (name, check.get("id"), ref))
    assert not unknown, "%d unresolved control id(s):\n  %s" % (
        len(unknown), "\n  ".join(sorted(set(unknown))[:25]))


def test_reference_only_frameworks_are_not_required():
    """Frameworks with zero controls must not be forced into `frameworks:`."""
    empty = {fid for fid, doc in _framework_docs() if not (doc.get("controls") or [])}
    assert empty, "expected some reference-only frameworks in the catalogue"
    # Spot-check the three the brief calls out as procurement references.
    for fid in ("bam-circulaire-40-g-2007", "morocco-dnssi", "morocco-cloud-decree-2-24-921"):
        assert fid in empty, "%s is expected to be reference-only" % fid


def test_moroccan_mappings_resolve_through_the_reconciler(owners):
    """End-to-end: a mapped Moroccan control must produce a resolvable target."""
    import sys

    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    if str(ROOT / "backend") not in sys.path:
        sys.path.insert(0, str(ROOT / "backend"))
    from app import reconcile_service

    checked = 0
    for name, doc in _check_docs():
        for check in doc.get("checks") or []:
            maps_to = [str(m) for m in (check.get("maps_to") or [])]
            moroccan = [m for m in maps_to if m.startswith(("MA05-20-", "MA09-08-"))]
            if not moroccan:
                continue
            targets = reconcile_service._targets_for_monitor_result({
                "check_id": check.get("id"),
                "outcome": "PASS",
                "controls": check.get("controls") or [],
                "maps_to": maps_to,
                "frameworks": check.get("frameworks") or [],
            })
            resolved = {cid for _fid, cid in targets}
            for ref in moroccan:
                assert ref in resolved, (
                    "%s %s maps %r but the reconciler drops it (targets=%s)"
                    % (name, check.get("id"), ref, sorted(targets))
                )
                checked += 1
    assert checked > 0, "expected at least one Moroccan mapping to verify"
