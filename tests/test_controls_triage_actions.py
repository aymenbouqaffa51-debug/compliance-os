from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_control_register_loads_workspace_membership_and_respects_write_scope():
    source = (ROOT / "frontend/app/controls/page.tsx").read_text(encoding="utf-8")
    assert 'type Membership = {\n  role: string;\n  assigned_controls: string[];\n  is_active: boolean;\n};' in source
    assert 'api<Membership>(`/api/clients/${clientId}/membership`)' in source
    assert '["admin", "compliance_manager"].includes(membership.role)' in source
    assert 'membership.role === "employee" && membership.assigned_controls.includes(row.control_id)' in source
    assert 'canWrite={canWriteControl(selected)}' in source


def test_control_rows_expose_an_action_for_missing_evidence_owner_or_due_date():
    source = (ROOT / "frontend/app/controls/page.tsx").read_text(encoding="utf-8")
    assert '"ctrl.action.addEvidence"' in source
    assert '"ctrl.action.assignOwner"' in source
    assert '"ctrl.action.setDue"' in source
    assert '"ctrl.action.review"' in source
    assert 't("ctrl.unassigned")' in source
    assert 't("ctrl.noDue")' in source
    assert 't("ctrl.colNextStep")' in source


def test_control_register_uses_real_evidence_label_in_english_and_french():
    source = (ROOT / "frontend/lib/messages/registers.ts").read_text(encoding="utf-8")
    assert '"ctrl.noEvidence": "No evidence"' in source
    assert '"ctrl.noEvidence": "Aucune preuve"' in source
