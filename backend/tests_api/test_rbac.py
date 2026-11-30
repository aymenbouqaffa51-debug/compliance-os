import json
import uuid


def _workspace(owner_client):
    created = owner_client.post("/api/clients", json={"legal_name": f"RBAC Workspace {uuid.uuid4().hex[:8]}"})
    assert created.status_code == 201, created.text
    return created.json()["id"]


def _set_role(owner_client, client_id, role, controls=None, policies=None, tasks=None):
    from sqlalchemy import select

    from app import db, models

    session = db.SessionLocal()
    try:
        user = session.execute(select(models.User).where(models.User.email == owner_client.tenant_email)).scalar_one()
        member = session.execute(select(models.WorkspaceMembership).where(
            models.WorkspaceMembership.client_id == client_id,
            models.WorkspaceMembership.user_id == user.id,
        )).scalar_one()
        member.role = role
        member.assigned_controls = json.dumps(controls or [])
        member.assigned_policies = json.dumps(policies or [])
        member.assigned_tasks = json.dumps(tasks or [])
        session.commit()
    finally:
        session.close()


def test_auditor_can_read_but_cannot_mutate_workspace(owner_client):
    from compliance_os import registry

    client_id = _workspace(owner_client)
    _set_role(owner_client, client_id, "auditor")
    framework_id = "iso-27001-2022"
    control_id = registry.load_framework(framework_id).controls[0].id

    assert owner_client.get(f"/api/clients/{client_id}/frameworks/{framework_id}/state").status_code == 200
    assert owner_client.get(f"/api/clients/{client_id}/frameworks/coverage").status_code == 200
    denied = owner_client.put(
        f"/api/clients/{client_id}/frameworks/{framework_id}/controls/{control_id}",
        json={"state": "implemented"},
    )
    assert denied.status_code == 403, denied.text
    integration = owner_client.post(
        f"/api/clients/{client_id}/integrations",
        json={"provider": "github", "secret": "not-a-real-secret", "config": {"org": "example"}},
    )
    assert integration.status_code == 403, integration.text


def test_employee_can_write_only_assigned_controls(owner_client):
    from compliance_os import registry

    client_id = _workspace(owner_client)
    framework_id = "iso-27001-2022"
    controls = registry.load_framework(framework_id).controls
    assigned = controls[0].id
    unassigned = controls[1].id
    _set_role(owner_client, client_id, "employee", controls=[assigned])

    allowed = owner_client.put(
        f"/api/clients/{client_id}/frameworks/{framework_id}/controls/{assigned}",
        json={"state": "implemented", "notes": "Reviewed", "owner": "Control owner"},
    )
    assert allowed.status_code == 200, allowed.text
    denied = owner_client.put(
        f"/api/clients/{client_id}/frameworks/{framework_id}/controls/{unassigned}",
        json={"state": "implemented"},
    )
    assert denied.status_code == 403, denied.text
    settings = owner_client.patch(
        f"/api/clients/{client_id}", json={"legal_name": "Not allowed"}
    )
    assert settings.status_code == 403, settings.text


def test_workspace_membership_hides_unassigned_clients(owner_client):
    from sqlalchemy import select

    from app import db, models

    first_id = _workspace(owner_client)
    second_id = _workspace(owner_client)
    session = db.SessionLocal()
    try:
        user = session.execute(select(models.User).where(models.User.email == owner_client.tenant_email)).scalar_one()
        membership = session.execute(select(models.WorkspaceMembership).where(
            models.WorkspaceMembership.client_id == second_id,
            models.WorkspaceMembership.user_id == user.id,
        )).scalar_one()
        membership.is_active = False
        session.commit()
    finally:
        session.close()
    listed = owner_client.get("/api/clients")
    assert listed.status_code == 200, listed.text
    ids = {row["id"] for row in listed.json()}
    assert first_id in ids
    assert second_id not in ids
    assert owner_client.get(f"/api/clients/{second_id}").status_code == 404


def test_auditor_and_employee_cannot_manage_billing_or_members(owner_client):
    from sqlalchemy import select
    from app import db, models

    client_id = _workspace(owner_client)
    _set_role(owner_client, client_id, "auditor")
    session = db.SessionLocal()
    try:
        user = session.execute(select(models.User).where(models.User.email == owner_client.tenant_email)).scalar_one()
        user.role = models.ROLE_EXTERNAL_AUDITOR
        session.commit()
    finally:
        session.close()

    assert owner_client.get(f"/api/clients/{client_id}/members").status_code == 403
    assert owner_client.post("/api/billing/checkout", json={"plan_id": "growth", "interval": "month"}).status_code == 403
    assert owner_client.post("/api/billing/portal").status_code == 403
    membership = owner_client.get(f"/api/clients/{client_id}/membership")
    assert membership.status_code == 200, membership.text
    assert membership.json()["role"] == "auditor"


def test_employee_cannot_manage_members_or_billing(owner_client):
    from sqlalchemy import select
    from app import db, models

    client_id = _workspace(owner_client)
    _set_role(owner_client, client_id, "employee", controls=["A.5.1"])
    session = db.SessionLocal()
    try:
        user = session.execute(select(models.User).where(models.User.email == owner_client.tenant_email)).scalar_one()
        user.role = models.ROLE_CLIENT_MEMBER
        session.commit()
    finally:
        session.close()

    assert owner_client.get(f"/api/clients/{client_id}/members").status_code == 403
    assert owner_client.post("/api/billing/checkout", json={"plan_id": "growth", "interval": "month"}).status_code == 403
    assert owner_client.post("/api/billing/portal").status_code == 403


def test_employee_reads_only_assigned_controls_and_evidence(owner_client):
    from compliance_os import registry

    client_id = _workspace(owner_client)
    framework_id = "iso-27001-2022"
    controls = registry.load_framework(framework_id).controls
    assigned = controls[0].id
    unassigned = controls[1].id
    saved = owner_client.put(
        f"/api/clients/{client_id}/frameworks/{framework_id}/controls/{assigned}",
        json={"state": "implemented", "notes": "assigned only"},
    )
    assert saved.status_code == 200, saved.text
    evidence = owner_client.post(
        f"/api/clients/{client_id}/frameworks/{framework_id}/controls/{assigned}/evidence",
        json={"kind": "attestation", "summary": "Assigned evidence", "source": "test", "review_cadence_days": 90},
    )
    assert evidence.status_code == 201, evidence.text
    _set_role(owner_client, client_id, "employee", controls=[assigned])

    states = owner_client.get(f"/api/clients/{client_id}/frameworks/{framework_id}/state")
    assert states.status_code == 200, states.text
    assert [row["control_id"] for row in states.json()] == [assigned]
    controls_view = owner_client.get(f"/api/clients/{client_id}/controls?framework_id={framework_id}")
    assert controls_view.status_code == 200, controls_view.text
    assert {row["control_id"] for row in controls_view.json()} <= {assigned}
    evidence_view = owner_client.get(f"/api/clients/{client_id}/evidence")
    assert evidence_view.status_code == 200, evidence_view.text
    assert all(row["control_id"] == assigned for row in evidence_view.json())
    assert all(row["control_id"] != unassigned for row in states.json())


def test_workspace_auditor_can_review_and_comment_without_global_auditor_role(owner_client):
    from sqlalchemy import select
    from app import db, models

    client_id = _workspace(owner_client)
    framework_id = "iso-27001-2022"
    created = owner_client.post(
        f"/api/clients/{client_id}/audit/requests",
        json={"title": "Evidence sample", "control_id": "A.5.1", "framework_id": framework_id},
    )
    assert created.status_code == 201, created.text
    request_id = created.json()["id"]
    supplied = owner_client.post(
        f"/api/clients/{client_id}/audit/requests/{request_id}/supply",
        json={"evidence_refs": ["evidence:record-1"]},
    )
    assert supplied.status_code == 200, supplied.text

    _set_role(owner_client, client_id, "auditor")
    session = db.SessionLocal()
    try:
        user = session.execute(select(models.User).where(models.User.email == owner_client.tenant_email)).scalar_one()
        user.role = models.ROLE_CLIENT_MEMBER
        session.commit()
    finally:
        session.close()

    review = owner_client.post(
        f"/api/clients/{client_id}/audit/requests/{request_id}/review",
        json={"decision": "accepted", "note": "Evidence reviewed"},
    )
    assert review.status_code == 200, review.text
    auditor_request = owner_client.post(
        f"/api/clients/{client_id}/audit/requests",
        json={"title": "Auditor follow-up", "control_id": "A.5.1", "framework_id": framework_id, "auditor_client_id": client_id},
    )
    assert auditor_request.status_code == 201, auditor_request.text
    comment = owner_client.post(
        f"/api/clients/{client_id}/audit/comments",
        json={"body": "Auditor review note", "control_id": "A.5.1", "visibility": "auditor_internal"},
    )
    assert comment.status_code == 201, comment.text


def test_auditor_and_employee_cannot_create_workspace_remediations(owner_client):
    client_id = _workspace(owner_client)
    payload = {
        "kind": "risk",
        "title": "Resolve security monitoring gap",
        "detail": "Connect the approved provider and validate read-only access.",
        "source_ref": "monitor:provider-test",
        "severity": "high",
    }
    _set_role(owner_client, client_id, "auditor")
    denied_auditor = owner_client.post(f"/api/clients/{client_id}/remediations", json=payload)
    assert denied_auditor.status_code == 403, denied_auditor.text
    _set_role(owner_client, client_id, "employee", controls=["A.5.1"])
    denied_employee = owner_client.post(f"/api/clients/{client_id}/remediations", json=payload)
    assert denied_employee.status_code == 403, denied_employee.text
