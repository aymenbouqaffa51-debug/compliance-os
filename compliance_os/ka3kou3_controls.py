"""`ka3kou3_controls.yaml` loader and mapping resolver.

WHY THIS IS A SEPARATE MODULE FROM THE ENGINE
The engine must not know about frameworks: it detects technical facts. Framework mapping is
compliance interpretation, is reviewed by a different person, and changes on a different
schedule. Keeping them apart means a mapping edit cannot alter detection behaviour.

WHY `suggested` IS ENFORCED RATHER THAN DEFAULTED
Every mapping this product proposes starts `suggested` and stays that way until a human
confirms it against the customer's actual implementation. The status is stamped HERE, on read,
from the file's own default -- so no caller can accidentally emit a machine proposal as
`confirmed` by forgetting to set a field.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Sequence

_MAPPING_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data", "ka3kou3_controls.yaml"
)

_cache: Dict[str, Any] = {"at": 0.0, "data": None}

#: The ONLY status a machine-proposed mapping may carry.
SUGGESTED = "suggested"
#: Statuses a HUMAN may set after review.
CONFIRMABLE = ("confirmed", "rejected")


def _load() -> Dict[str, Any]:
    """Parse the mapping file. A malformed file yields an EMPTY mapping, never a crash.

    Rationale: a bad YAML edit must not take the scanner down. The failure is logged and the
    product degrades to "no control mapping", which is visible (findings show no controls) rather
    than fatal.
    """
    import logging

    log = logging.getLogger(__name__)
    try:
        import yaml

        with open(_MAPPING_FILE, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except FileNotFoundError:
        return {"version": 0, "default_status": SUGGESTED, "mappings": []}
    except Exception as exc:  # noqa: BLE001
        log.warning("ka3kou3_controls.yaml could not be parsed: %s", exc)
        return {"version": 0, "default_status": SUGGESTED, "mappings": []}
    if not isinstance(data, dict):
        return {"version": 0, "default_status": SUGGESTED, "mappings": []}
    data.setdefault("mappings", [])
    data.setdefault("default_status", SUGGESTED)
    return data


def load_mappings(force: bool = False) -> List[Dict[str, Any]]:
    """The mapping rules. Cached: the file is read once per process, not once per finding."""
    if force or _cache["data"] is None:
        _cache["data"] = _load()
    return list(_cache["data"].get("mappings") or [])


def _tags_of(finding: Any) -> set:
    raw = getattr(finding, "tags", None) or []
    if isinstance(raw, str):
        raw = [t.strip() for t in raw.split(",")]
    return {(t or "").strip().lower() for t in raw}


def controls_for(finding: Any) -> List[Dict[str, str]]:
    """Resolve the controls a finding evidences, always `suggested`.

    MATCHING RULES
      * `template_id` only -> that exact template.
      * `tags` only       -> any finding carrying one of those tags (family rule).
      * both              -> both must match (a narrowing rule).

    Many rules may match one finding; results are deduplicated by (framework, control) so the
    same control is not listed twice from two overlapping rules.
    """
    template_id = str(getattr(finding, "template_id", "") or "")
    tags = _tags_of(finding)

    out: List[Dict[str, str]] = []
    seen: set = set()
    for rule in load_mappings():
        rule_tpl = str(rule.get("template_id") or "")
        rule_tags = {str(t).strip().lower() for t in (rule.get("tags") or [])}

        if rule_tpl and rule_tpl != template_id:
            continue
        if rule_tags and not (rule_tags & tags):
            continue
        if not rule_tpl and not rule_tags:
            # A rule with no selector would match EVERY finding. Refused rather than applied:
            # a wildcard mapping would attach a control to every detection in the product.
            continue

        for ctrl in rule.get("controls") or []:
            framework = str(ctrl.get("framework") or "")
            control = str(ctrl.get("control") or "")
            if not framework or not control:
                continue
            key = (framework, control)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "framework": framework,
                "control": control,
                "rationale": str(ctrl.get("rationale") or "").strip(),
                # STAMPED HERE. A caller cannot set this; the machine never claims a human
                # confirmed a mapping.
                "status": SUGGESTED,
                "rule_id": str(rule.get("id") or ""),
            })
    return out


def confirm_mapping(
    mappings: Sequence[Dict[str, str]], framework: str, control: str, by: str
) -> List[Dict[str, str]]:
    """Promote ONE mapping to `confirmed`, recording who did it.

    Returns a NEW list: the resolver's output is shared across findings and mutating it in place
    would confirm a mapping everywhere because one reviewer looked at one finding.
    """
    if not (by or "").strip():
        raise ValueError("confirming a control mapping requires a named reviewer")
    out: List[Dict[str, str]] = []
    for m in mappings:
        item = dict(m)
        if item.get("framework") == framework and item.get("control") == control:
            item["status"] = "confirmed"
            item["confirmed_by"] = by.strip()
        out.append(item)
    return out


def mapping_stats() -> Dict[str, Any]:
    """Counts for the operator/health view: how much of the corpus is mapped at all."""
    rules = load_mappings()
    by_selector = {"template_id": 0, "tags": 0, "both": 0}
    for rule in rules:
        has_tpl = bool(rule.get("template_id"))
        has_tags = bool(rule.get("tags"))
        if has_tpl and has_tags:
            by_selector["both"] += 1
        elif has_tpl:
            by_selector["template_id"] += 1
        elif has_tags:
            by_selector["tags"] += 1
    return {
        "rules": len(rules),
        "by_selector": by_selector,
        "default_status": SUGGESTED,
        "file": _MAPPING_FILE,
    }
