import hashlib
import json


def _client(owner_client):
    response = owner_client.post("/api/clients", json={"legal_name": "Enterprise Report Workspace"})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_policy_approval_events_are_sha256_chained(owner_client):
    client_id = _client(owner_client)
    policy = owner_client.post(
        f"/api/clients/{client_id}/policies",
        json={"title": "Access Control Policy", "body_md": "Access is managed and reviewed."},
    )
    assert policy.status_code == 201, policy.text
    policy_id = policy.json()["id"]

    first = owner_client.post(f"/api/clients/{client_id}/approvals", json={
        "object_type": "policy", "object_id": policy_id, "state": "draft", "comment": "Draft recorded"
    })
    assert first.status_code == 201, first.text
    second = owner_client.post(f"/api/clients/{client_id}/approvals", json={
        "object_type": "policy", "object_id": policy_id, "state": "in_review", "comment": "Ready for review"
    })
    assert second.status_code == 201, second.text
    third = owner_client.post(f"/api/clients/{client_id}/approvals", json={
        "object_type": "policy", "object_id": policy_id, "state": "approved", "comment": "Signed off"
    })
    assert third.status_code == 201, third.text
    assert second.json()["previous_hash"] == first.json()["event_hash"]
    assert third.json()["previous_hash"] == second.json()["event_hash"]
    assert len(third.json()["event_hash"]) == 64

    invalid = owner_client.post(f"/api/clients/{client_id}/approvals", json={
        "object_type": "policy", "object_id": policy_id, "state": "draft"
    })
    assert invalid.status_code == 409


def test_executive_report_contains_posture_and_chain_verification(owner_client):
    client_id = _client(owner_client)
    response = owner_client.get(f"/api/clients/{client_id}/reports/executive")
    assert response.status_code == 200, response.text
    assert "text/html" in response.headers.get("content-type", "")
    assert "attachment; filename=\"kratossec-executive-" in response.headers.get("content-disposition", "")
    assert "Framework readiness" in response.text
    assert "Verified assets" in response.text
    assert "Vulnerability posture" in response.text
    assert "SHA-256 audit chain" in response.text


def test_evidence_review_schedule_and_alerts(owner_client):
    from compliance_os import registry

    client_id = _client(owner_client)
    framework_id = "iso-27001-2022"
    control_id = registry.load_framework(framework_id).controls[0].id
    evidence = owner_client.post(
        f"/api/clients/{client_id}/frameworks/{framework_id}/controls/{control_id}/evidence",
        json={"kind": "attestation", "summary": "Current access review", "review_cadence_days": 30},
    )
    assert evidence.status_code == 201, evidence.text
    assert evidence.json()["review_cadence_days"] == 30
    assert evidence.json()["next_review_at"]

    scheduled = owner_client.patch(
        f"/api/clients/{client_id}/evidence/{evidence.json()['id']}/review",
        json={"review_cadence_days": 180},
    )
    assert scheduled.status_code == 200, scheduled.text
    assert scheduled.json()["review_cadence_days"] == 180
    alerts = owner_client.get(f"/api/clients/{client_id}/evidence/alerts")
    assert alerts.status_code == 200, alerts.text
    assert alerts.json()["count"] == 0


def test_workspace_remediation_creates_commitment_and_audit_event(owner_client):
    client_id = _client(owner_client)
    response = owner_client.post(f"/api/clients/{client_id}/remediations", json={
        "kind": "commitment",
        "title": "Resolve failing endpoint baseline",
        "detail": "Require encrypted transport and record the verification evidence.",
        "source_ref": "monitor:TLS-001",
        "severity": "high",
        "due_in_days": 14,
    })
    assert response.status_code == 201, response.text
    created = response.json()
    assert created["kind"] == "commitment"
    assert created["due_date"]
    commitments = owner_client.get("/api/commitments")
    assert commitments.status_code == 200
    row = next(item for item in commitments.json() if item["id"] == created["id"])
    assert row["status"] == "at_risk"
    assert "monitor:TLS-001" in row["evidence_note"]
    events = owner_client.get("/api/audit-log?limit=100")
    assert events.status_code == 200
    assert any(item["action"] == "remediation.create" for item in events.json())


def test_workspace_remediation_creates_risk(owner_client):
    client_id = _client(owner_client)
    response = owner_client.post(f"/api/clients/{client_id}/remediations", json={
        "kind": "risk",
        "title": "Mitigate exposed critical CVE",
        "detail": "Confirm the affected software version and apply the vendor fix.",
        "source_ref": "cve:CVE-2026-12345:app.example",
        "severity": "critical",
        "due_in_days": 7,
    })
    assert response.status_code == 201, response.text
    created = response.json()
    assert created["kind"] == "risk"
    assert created["residual_score"] == 25
    risks = owner_client.get("/api/risks")
    assert risks.status_code == 200
    row = next(item for item in risks.json() if item["id"] == created["id"])
    assert row["status"] == "open"
    assert "cve:CVE-2026-12345:app.example" in row["description"]


def test_control_assessment_approval_creates_initial_state(owner_client):
    from compliance_os import registry

    client_id = _client(owner_client)
    framework_id = "iso-27001-2022"
    control_id = registry.load_framework(framework_id).controls[0].id
    response = owner_client.post(f"/api/clients/{client_id}/approvals", json={
        "object_type": "control_assessment",
        "object_id": f"{framework_id}/{control_id}",
        "state": "draft",
        "comment": "Control assessment prepared for review.",
    })
    assert response.status_code == 201, response.text
    assert response.json()["state"] == "draft"
    submitted = owner_client.post(f"/api/clients/{client_id}/approvals", json={
        "object_type": "control_assessment",
        "object_id": f"{framework_id}/{control_id}",
        "state": "in_review",
    })
    assert submitted.status_code == 201, submitted.text
    assert submitted.json()["previous_hash"] == response.json()["event_hash"]
