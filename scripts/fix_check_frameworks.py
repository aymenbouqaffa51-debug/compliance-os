#!/usr/bin/env python3
"""Repair check-YAML framework declarations so every mapped control resolves (WS1.1).

THE DEFECT
----------
`reconcile_service._exact_targets()` resolves a check's `controls`/`maps_to` ONLY inside the
framework ids listed in that check's `frameworks:`. When a check maps `MA05-20-12` but omits
`loi-05-20`, the target silently disappears -- 178 such refs existed across 10 files, so valid
Moroccan mappings produced no claims at all.

THE RULE APPLIED
----------------
A control id belongs to a framework only if that framework actually SHIPS that control id.
Some frameworks in this catalogue are deliberately `catalogue_type: reference` with
`controls: []` (BAM, DGSSI, Decree 2-24-921, most `morocco-*`): mapping to those would create a
NEW orphan, because there is no control there to resolve against. So the repair only ever adds
frameworks that genuinely own the id.

Ids are matched by exact id OR ref, which is the same rule `_exact_targets` uses -- no guessing.
"""
from __future__ import annotations

import pathlib
import sys

import yaml

ROOT = pathlib.Path("/workspace/tasks/a58c0b1d-d12f-438e-b7d9-0edfb10ce155/v1601")
CHECKS = ROOT / "compliance_os/data/checks"
FRAMEWORKS = ROOT / "compliance_os/data/frameworks"


def load_framework_index() -> dict[str, set[str]]:
    """framework_id -> every id AND ref it ships (exact match, like _exact_targets)."""
    index: dict[str, set[str]] = {}
    for path in FRAMEWORKS.glob("*.yaml"):
        try:
            doc = yaml.safe_load(path.read_text()) or {}
        except Exception:
            continue
        fid = str(doc.get("id") or path.stem)
        names: set[str] = set()
        for control in doc.get("controls") or []:
            if control.get("id"):
                names.add(str(control["id"]))
            if control.get("ref"):
                names.add(str(control["ref"]))
        index[fid] = names
    return index


def main(apply: bool) -> int:
    index = load_framework_index()
    # Only frameworks that actually ship controls can be a valid target.
    owners: dict[str, list[str]] = {}
    for fid, names in index.items():
        if not names:
            continue
        for name in names:
            owners.setdefault(name, []).append(fid)

    changed_files = 0
    added_total = 0
    unresolved: list[tuple[str, str]] = []

    for path in sorted(CHECKS.glob("*.yaml")):
        text = path.read_text()
        doc = yaml.safe_load(text) or {}
        checks = doc.get("checks") or []
        touched = False
        for check in checks:
            declared = [str(f) for f in (check.get("frameworks") or [])]
            refs = [str(r) for r in (check.get("controls") or [])] + \
                   [str(r) for r in (check.get("maps_to") or [])]
            need: list[str] = []
            for ref in refs:
                hits = owners.get(ref)
                if not hits:
                    unresolved.append((check.get("id", "?"), ref))
                    continue
                for fid in hits:
                    if fid not in declared and fid not in need:
                        need.append(fid)
            if need:
                # Deterministic order so the file diff is reviewable.
                merged = sorted(set(declared) | set(need))
                check["frameworks"] = merged
                added_total += len(need)
                touched = True
        if touched:
            changed_files += 1
            if apply:
                header = []
                if text.startswith("#"):
                    for line in text.splitlines(keepends=True):
                        if line.startswith("#") or not line.strip():
                            header.append(line)
                        else:
                            break
                body = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True,
                                      default_flow_style=False, width=100)
                path.write_text("".join(header) + body)

    print("files changed : %d" % changed_files)
    print("frameworks added: %d" % added_total)
    if unresolved:
        print("\nUNRESOLVED refs (no framework ships this id) -- %d:" % len(unresolved))
        for cid, ref in unresolved[:20]:
            print("   %-10s %s" % (cid, ref))
    return 0 if not unresolved else 1


if __name__ == "__main__":
    sys.exit(main(apply="--apply" in sys.argv))
