from __future__ import annotations

import uuid


def _client_id(client, name="KratoSsec Test Client"):
    response = client.post("/api/clients", json={"legal_name": name, "headcount": "40", "handles_cin": True})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _framework_payload(name="Security Operations Baseline"):
    return {
        "name": name,
        "version": "1.0",
        "category": "security",
        "authority": "Internal security policy",
        "description": "A client-specific security control set.",
        "controls": [
            {
                "id": "SEC-01",
                "title": "Privileged access is protected",
                "objective": "Privileged identities use strong authentication and least privilege.",
                "guidance": "Review privileged access at least quarterly.",
                "evidence": ["MFA configuration", "Access review record"],
                "maps_to": ["A.5.15"],
                "weight": 1.0,
            },
            {
                "id": "SEC-02",
                "title": "Recovery is tested",
                "objective": "Critical workloads can be restored within approved recovery objectives.",
                "guidance": "Record restore tests and their outcomes.",
                "evidence": ["Restore test report"],
                "maps_to": [],
                "weight": 1.5,
            },
        ],
    }


def test_custom_framework_lifecycle_and_readiness(owner_client):
    client_id = _client_id(owner_client)
    created = owner_client.post(
        f"/api/clients/{client_id}/custom-frameworks", json=_framework_payload()
    )
    assert created.status_code == 201, created.text
    framework = created.json()
    framework_id = framework["id"]
    assert framework["status"] == "draft"
    assert framework["control_count"] == 2
    assert framework["summary"]["readiness_pct"] is None
    assert framework["summary"]["score_available"] is False
    assert framework["summary"]["score_denominator_weight"] == 2.5

    saved = owner_client.put(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}/controls/SEC-01/state",
        json={"state": "implemented", "owner": "security@example.com", "due": "2026-12-15", "notes": "MFA enforced and access review attached."},
    )
    assert saved.status_code == 200, saved.text
    assert saved.json()["summary"]["implemented"] == 1
    assert saved.json()["summary"]["readiness_pct"] == 40.0
    assert saved.json()["summary"]["score_available"] is True
    assert saved.json()["summary"]["score_numerator_weight"] == 1.0
    assert saved.json()["summary"]["score_denominator_weight"] == 2.5

    excluded = owner_client.put(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}/controls/SEC-02/state",
        json={"state": "not_applicable", "notes": "No production workloads in scope."},
    )
    assert excluded.status_code == 200, excluded.text
    assert excluded.json()["summary"]["applicable"] == 1
    assert excluded.json()["summary"]["readiness_pct"] == 100.0

    readiness = owner_client.get(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}/readiness"
    )
    assert readiness.status_code == 200
    assert len(readiness.json()["controls"]) == 2
    assert readiness.json()["controls"][0]["owner"] == "security@example.com"

    activated = owner_client.patch(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}", json={"status": "active"}
    )
    assert activated.status_code == 200
    assert activated.json()["status"] == "active"

    locked = owner_client.post(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}/controls",
        json={"id": "SEC-03", "title": "New control"},
    )
    assert locked.status_code == 409

    cloned = owner_client.post(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}/clone", json={}
    )
    assert cloned.status_code == 201, cloned.text
    assert cloned.json()["version"] == "1.1"
    assert cloned.json()["status"] == "draft"
    assert cloned.json()["summary"]["implemented"] == 0
    assert cloned.json()["summary"]["readiness_pct"] is None
    assert cloned.json()["summary"]["score_available"] is False


def test_custom_framework_rejects_invalid_state_and_duplicate_controls(owner_client):
    client_id = _client_id(owner_client, "Validation Client")
    created = owner_client.post(
        f"/api/clients/{client_id}/custom-frameworks", json=_framework_payload("Validation Baseline")
    )
    assert created.status_code == 201, created.text
    framework_id = created.json()["id"]

    duplicate = owner_client.post(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}/controls",
        json={"id": "SEC-01", "title": "Duplicate identifier"},
    )
    assert duplicate.status_code == 409

    invalid_state = owner_client.put(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}/controls/SEC-01/state",
        json={"state": "certified"},
    )
    assert invalid_state.status_code == 422

    missing_exclusion_reason = owner_client.put(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}/controls/SEC-01/state",
        json={"state": "not_applicable", "notes": "   "},
    )
    assert missing_exclusion_reason.status_code == 422

    malformed_due = owner_client.put(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}/controls/SEC-01/state",
        json={"state": "partial", "notes": "Review underway", "due": "next week"},
    )
    assert malformed_due.status_code == 422


def test_custom_framework_rejects_unknown_mapping_reference(owner_client):
    client_id = _client_id(owner_client, "Mapping Validation Client")
    payload = _framework_payload("Mapping Validation Baseline")
    payload["controls"][0]["maps_to"] = ["NOT-A-REAL-CONTROL"]
    response = owner_client.post(f"/api/clients/{client_id}/custom-frameworks", json=payload)
    assert response.status_code == 422
    assert "not in the built-in framework catalogue" in response.text


def test_custom_framework_is_tenant_scoped(owner_client, client):
    first_client_id = _client_id(owner_client, "Tenant One Client")
    created = owner_client.post(
        f"/api/clients/{first_client_id}/custom-frameworks", json=_framework_payload("Tenant One Baseline")
    )
    assert created.status_code == 201, created.text

    email = f"other-{uuid.uuid4().hex[:10]}@example.com"
    registered = client.post("/api/auth/register", json={
        "tenant_name": "Separate Tenant",
        "email": email,
        "password": "TestPassword123!",
        "name": "Other Owner",
    })
    assert registered.status_code in (200, 201), registered.text
    other_headers = {"Authorization": f"Bearer {registered.json()['access_token']}"}
    other_client = client.post("/api/clients", headers=other_headers, json={"legal_name": "Other Tenant Client"})
    assert other_client.status_code == 201, other_client.text

    response = client.get(
        f"/api/clients/{other_client.json()['id']}/custom-frameworks/{created.json()['id']}",
        headers=other_headers,
    )
    assert response.status_code == 404


def test_template_catalog_filters_and_applies_real_records(owner_client):
    client_id = _client_id(owner_client, "Template Customer")
    catalog = owner_client.get("/api/templates")
    assert catalog.status_code == 200
    payload = catalog.json()
    assert payload["total"] >= 19
    assert {item["type"] for item in payload["templates"]} == {"policy", "risk", "questionnaire", "framework"}

    policies = owner_client.get("/api/templates", params={"type": "policy", "q": "access"})
    assert policies.status_code == 200
    assert policies.json()["templates"]
    assert all(item["type"] == "policy" for item in policies.json()["templates"])

    cases = [
        ("policy-information-security", "policy", "/policies"),
        ("risk-cloud-account-compromise", "risk", "/risks"),
        ("questionnaire-vendor-security", "questionnaire", "/questionnaires"),
        ("framework-cloud-baseline", "framework", "/custom-frameworks"),
    ]
    for template_id, expected_type, _ in cases:
        applied = owner_client.post(
            f"/api/clients/{client_id}/templates/{template_id}/apply", json={}
        )
        assert applied.status_code == 201, applied.text
        assert applied.json()["type"] == expected_type
        assert applied.json()["status"] == "draft" if expected_type != "risk" else applied.json()["status"] == "open"

    frameworks = owner_client.get(f"/api/clients/{client_id}/custom-frameworks")
    assert frameworks.status_code == 200
    assert any(item["slug"] == "cloud-security-baseline" for item in frameworks.json())


def test_template_catalog_explains_internal_framework_baseline(owner_client):
    detail = owner_client.get("/api/templates/framework-cloud-baseline")
    assert detail.status_code == 200
    assert "not a certification" in detail.json()["description"].lower()
    assert len(detail.json()["controls"]) >= 10


def test_custom_framework_readiness_uses_control_weights_and_partial_credit(owner_client):
    client_id = _client_id(owner_client, "Weighted Readiness Client")
    payload = _framework_payload("Weighted Readiness Baseline")
    created = owner_client.post(f"/api/clients/{client_id}/custom-frameworks", json=payload)
    assert created.status_code == 201, created.text
    framework_id = created.json()["id"]

    partial = owner_client.put(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}/controls/SEC-01/state",
        json={"state": "partial"},
    )
    assert partial.status_code == 200, partial.text
    gap = owner_client.put(
        f"/api/clients/{client_id}/custom-frameworks/{framework_id}/controls/SEC-02/state",
        json={"state": "gap"},
    )
    assert gap.status_code == 200, gap.text
    assert gap.json()["summary"]["readiness_pct"] == 20.0


def test_cors_allows_framework_patch_operations(owner_client):
    response = owner_client.options(
        "/api/clients/example/custom-frameworks/example",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )
    assert response.status_code == 200
    assert "PATCH" in response.headers.get("access-control-allow-methods", "")
