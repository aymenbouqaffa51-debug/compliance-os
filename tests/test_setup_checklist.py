from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_reconcile_success_is_shown_as_done_and_step_four_counts_all_states():
    source = (ROOT / "frontend/components/SetupChecklist.tsx").read_text(encoding="utf-8")
    assert 'state: result ? "done" : monitorLoadFailed' in source
    assert 'result.gaps + result.partial + result.not_assessed === 0 ? "done" : "ready"' in source
    assert 'conflicts: String(result.conflicts)' in source
    assert 'partial: String(result.partial)' in source
    assert 'unassessed: String(result.not_assessed)' in source


def test_setup_result_translations_cover_conflicts_partial_and_unassessed():
    source = (ROOT / "frontend/lib/messages/dashboard.ts").read_text(encoding="utf-8")
    assert '"setup.step3.result": "{{created}} created, {{updated}} updated, {{unchanged}} unchanged, {{conflicts}} conflict(s), {{gaps}} gap(s)."' in source
    assert '"setup.step4.detail": "{{gaps}} gap(s), {{partial}} partial and {{unassessed}} unassessed control(s) remain.' in source
    assert '"setup.step3.result": "{{created}} créé(s), {{updated}} mis à jour, {{unchanged}} inchangé(s), {{conflicts}} conflit(s), {{gaps}} écart(s)."' in source
