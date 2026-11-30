"""Validate a check catalog file before it reaches the full test suite.

WHY THIS EXISTS
---------------
The check catalogue has ~350 entries across a dozen files, written in a declarative
format whose `controls` / `maps_to` fields reference control ids that must exist. An
invented id (``MA05-20-19``) shipped once in a draft and looked entirely plausible; only
a reference-resolution test caught it. With a catalogue ten times this size, waiting for
the full suite to discover the third bad reference in a 60-check file is a slow loop.

This script validates ONE file in isolation and prints actionable errors, so a writer can
iterate quickly. The authoritative gate remains ``tests/test_check_catalog.py``; this is
the fast inner loop, not a replacement.

USAGE
    python scripts/validate_check_catalog.py compliance_os/data/checks/aws.yaml
    python scripts/validate_check_catalog.py --all
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Set, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import yaml

from compliance_os import checks as checks_mod
from compliance_os import registry

ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}

# Every framework a check may name in `frameworks:`.
FRAMEWORK_IDS = {
    "iso-27001-2022", "soc2-tsc", "nist-csf-2.0", "pci-dss-4.0", "gdpr",
    "loi-09-08", "loi-05-20",
}

# Frameworks whose control ids must resolve when named in `frameworks:`.
CONTROL_FRAMEWORKS = {
    "iso-27001-2022", "soc2-tsc", "nist-csf-2.0", "pci-dss-4.0", "gdpr",
    "loi-09-08", "loi-05-20",
}

# Deterministic evaluator required on every check.
REQUIRED_FIELDS = ("id", "title", "field", "operator", "severity", "controls",
                   "frameworks", "remediation", "rationale", "cadence_days")


def load_control_ids() -> Dict[str, Set[str]]:
    """Every valid control id per framework, from the shipped catalogue."""
    out: Dict[str, Set[str]] = {}
    for fid in CONTROL_FRAMEWORKS:
        try:
            fw = registry.load_framework(fid)
        except Exception:
            continue
        ids = {c.id for c in fw.controls}
        for c in fw.controls:
            ids.update(getattr(c, "maps_to", None) or [])
        out[fid] = ids
    return out


def validate_file(path: str, control_ids: Dict[str, Set[str]]) -> Tuple[List[str], int]:
    """Validate one YAML check file. Returns (errors, check_count)."""
    errors: List[str] = []

    with open(path, encoding="utf-8") as fh:
        try:
            data = yaml.safe_load(fh) or {}
        except yaml.YAMLError as exc:
            return ["YAML parse error: %s" % exc], 0

    source = data.get("source")
    if not source:
        errors.append("file does not declare a top-level `source`")
    if not data.get("collector"):
        errors.append("file does not declare a top-level `collector` (needed for wiring)")

    raw_checks = data.get("checks") or []
    if not isinstance(raw_checks, list):
        return ["`checks` must be a list"], 0
    if not raw_checks:
        errors.append("no checks in file")

    seen_ids: Set[str] = set()

    for idx, raw in enumerate(raw_checks):
        label = raw.get("id") or "checks[%d]" % idx

        for requirement in REQUIRED_FIELDS:
            if requirement not in raw or raw[requirement] in (None, "", []):
                errors.append("%s: missing required field `%s`" % (label, requirement))

        cid = raw.get("id")
        if cid:
            if cid in seen_ids:
                errors.append("%s: duplicate id within file" % label)
            seen_ids.add(cid)

        # Operator must be one the engine can actually evaluate.
        op = raw.get("operator")
        if op and op not in checks_mod._OPERATORS:
            errors.append(
                "%s: unknown operator %r (allowed: %s)"
                % (label, op, ", ".join(sorted(checks_mod._OPERATORS)))
            )

        # A check whose operator needs a threshold but has none evaluates against None.
        if op in {"eq", "ne", "gt", "gte", "lt", "lte", "contains", "not_contains",
                  "matches", "len_gte", "len_lte", "len_eq", "version_gte",
                  "in", "not_in"} and raw.get("value") is None:
            errors.append("%s: operator %r requires a `value`" % (label, op))

        sev = raw.get("severity")
        if sev and sev not in ALLOWED_SEVERITIES:
            errors.append("%s: severity %r not in %s" % (label, sev, sorted(ALLOWED_SEVERITIES)))

        # Field must be a dotted path the observation walker can resolve.
        field = raw.get("field") or ""
        if field:
            for part in field.split("."):
                if not part.replace("_", "").replace("-", "").isalnum():
                    errors.append("%s: field segment %r is not a plain key" % (label, part))

        # Every definition must state its review horizon. The runtime parser has a safe
        # 30-day fallback for legacy imports, but shipping a catalogue omission is not valid.
        cadence = raw.get("cadence_days")
        if not isinstance(cadence, int) or isinstance(cadence, bool) or cadence < 1:
            errors.append("%s: cadence_days must be an explicit positive int, got %r" % (label, cadence))

        # `controls` must reference ids inside the frameworks the check names.
        declared_fws = raw.get("frameworks") or []
        for fw in declared_fws:
            if fw not in FRAMEWORK_IDS:
                errors.append("%s: unknown framework %r" % (label, fw))

        named_ids = set(raw.get("controls") or []) | set(raw.get("maps_to") or [])
        if named_ids and declared_fws:
            resolvable: Set[str] = set()
            for fw in declared_fws:
                resolvable |= control_ids.get(fw, set())
            for ref in sorted(named_ids):
                if ref not in resolvable:
                    hint = ""
                    if ref.startswith("MA05-20-") or ref.startswith("MA09-08-"):
                        hint = " (Moroccan control ids run 01..12)"
                    errors.append(
                        "%s: control id %r does not resolve within frameworks %s%s"
                        % (label, ref, sorted(declared_fws), hint)
                    )

    return errors, len(raw_checks)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()

    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    check_dir = os.path.join(base, "compliance_os", "data", "checks")

    if args.all:
        paths = sorted(os.path.join(check_dir, f) for f in os.listdir(check_dir)
                       if f.endswith(".yaml"))
    else:
        paths = args.paths or []
    if not paths:
        ap.error("give one or more files, or --all")

    control_ids = load_control_ids()
    total_checks = 0
    all_errors: List[str] = []

    for path in paths:
        rel = os.path.relpath(path, base)
        errors, count = validate_file(path, control_ids)
        total_checks += count
        status = "OK  " if not errors else "FAIL"
        print("%s %-46s %3d checks" % (status, rel, count))
        for e in errors:
            print("       - " + e)
        all_errors.extend("%s: %s" % (rel, e) for e in errors)

    print("\n%d files, %d checks, %d error(s)" % (len(paths), total_checks, len(all_errors)))
    return 1 if all_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
