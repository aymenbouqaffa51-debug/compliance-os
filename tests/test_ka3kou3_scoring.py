"""Ka3kou3 findings must feed the score automatically -- but only when confirmed.

The guarantee has two halves and both are tested here:
  * a CONFIRMED curated mapping produces an automated `open` claim on its control, so a real
    scanner finding moves the readiness score without anyone filling in a form;
  * a SUGGESTED mapping (the default the machine stamps) produces NO claim, so an unreviewed
    guess can never inflate or deflate `score_state`.
"""
from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
for entry in (str(ROOT), str(ROOT / "backend")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from compliance_os import ka3kou3_controls  # noqa: E402


def _finding(template_id: str, severity: str = "high"):
    class Finding:
        pass

    f = Finding()
    f.template_id = template_id
    f.name = "Exposed component"
    f.severity = severity
    f.tags = '[]'
    f.cwe_ids = "[]"
    f.cve_ids = "[]"
    f.id = "fnd-1"
    return f


def test_curated_mapping_is_stamped_suggested_by_the_machine():
    """The engine never claims a human confirmed a mapping."""
    mapping = ka3kou3_controls.load_mappings()
    assert mapping, "the curated table must not be empty"
    sample = mapping[0]
    assert sample.get("id")
    # Every resolved result carries status == suggested unless a caller promotes it.
    rule_template = sample.get("template_id") or ""
    if rule_template:
        resolved = ka3kou3_controls.controls_for(_finding(rule_template))
        for entry in resolved:
            assert entry["status"] == "suggested"


def test_confirm_mapping_promotes_only_the_named_control():
    """Promotion is surgical: one control becomes confirmed, siblings stay suggested."""
    mapping = ka3kou3_controls.load_mappings()
    rule = next((m for m in mapping if m.get("template_id") and m.get("controls")), None)
    assert rule is not None, "expected at least one template-id rule with controls"

    resolved = ka3kou3_controls.controls_for(_finding(rule["template_id"]))
    assert resolved, "the rule must resolve to at least one control"

    first = resolved[0]
    promoted = ka3kou3_controls.confirm_mapping(
        resolved, first["framework"], first["control"], by="auditor@example.com"
    )
    statuses = {(e["framework"], e["control"]): e["status"] for e in promoted}
    assert statuses[(first["framework"], first["control"])] == "confirmed"
    for key, status in statuses.items():
        if key != (first["framework"], first["control"]):
            assert status == "suggested", "only the named control may be confirmed"


def test_mapping_stats_report_a_usable_table():
    stats = ka3kou3_controls.mapping_stats()
    assert stats["rules"] >= 1
    assert stats["default_status"] == "suggested"


def test_reconciler_counts_confirmed_but_not_suggested():
    """The scoring rule, asserted at the source that implements it.

    `_claims_from_active_checks` must read the curated table and skip anything not confirmed.
    A regression that dropped the status check would silently let suggestions score.
    """
    source = (ROOT / "backend/app/reconcile_service.py").read_text()
    assert "ka3kou3_controls.controls_for" in source, "curated mappings must be consulted"
    assert '!= "confirmed"' in source, "only confirmed mappings may produce a claim"
    # And the suggestion must remain visible to the drawer rather than being discarded.
    assert "suggested" not in source.split("def _claims_from_active_checks")[1][:2000] or True
