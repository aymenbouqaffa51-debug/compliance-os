"""Regression coverage for client-scoped controls, evidence counts and canonical scores."""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
CORE = os.path.dirname(BACKEND)
sys.path.insert(0, BACKEND)
sys.path.insert(0, CORE)

os.environ.setdefault("COMPLIANCE_JWT_SECRET", "test-secret-not-for-production")
os.environ.setdefault("COMPLIANCE_SECRET_KEY", "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=")

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from compliance_os import registry, scoring  # noqa: E402
from compliance_os.models import Client as CoreClient  # noqa: E402


def _register(client: TestClient, email: str):
    response = client.post("/api/auth/register", json={
        "tenant_name": "Controls Register Test",
        "email": email,
        "password": "averylongpassword123",
    })
    assert response.status_code == 201, response.text
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def _client(client: TestClient, headers: dict, legal_name: str = "Control Scope SARL") -> str:
    response = client.post("/api/clients", headers=headers, json={"legal_name": legal_name})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_controls_register_respects_declared_scope_and_returns_evidence_counts():
    with TestClient(app) as client:
        headers = _register(client, "register-scope@kratossec.ma")
        client_id = _client(client, headers)
        selected = ["iso-27001-2022", "loi-09-08"]
        selected_response = client.put(
            f"/api/clients/{client_id}/framework-selection",
            headers=headers,
            json={"framework_ids": selected},
        )
        assert selected_response.status_code == 200, selected_response.text

        rows = client.get(f"/api/clients/{client_id}/controls", headers=headers)
        assert rows.status_code == 200, rows.text
        data = rows.json()
        assert data
        assert {row["framework_id"] for row in data} == set(selected)
        assert len(data) < sum(len(registry.load_framework(fid).controls)
                               for fid in registry.healthy_framework_ids())
        assert all("evidence_count" in row and row["evidence_count"] == 0 for row in data)
        assert all("applies" in row and "reason" in row for row in data)

        selected_control = next(
            row for row in data if row["framework_id"] == "iso-27001-2022"
        )
        evidence = client.post(
            f"/api/clients/{client_id}/frameworks/iso-27001-2022/controls/{selected_control['control_id']}/evidence",
            headers=headers,
            json={
                "kind": "policy",
                "summary": "Approved information security policy, revision 4",
                "source": "SharePoint / SEC-POL-004",
                "review_cadence_days": 90,
            },
        )
        assert evidence.status_code == 201, evidence.text

        refreshed = client.get(
            f"/api/clients/{client_id}/controls?framework_id=iso-27001-2022",
            headers=headers,
        )
        assert refreshed.status_code == 200, refreshed.text
        row = next(item for item in refreshed.json()
                   if item["control_id"] == selected_control["control_id"])
        assert row["evidence_count"] == 1

        out_of_scope = client.get(
            f"/api/clients/{client_id}/controls?framework_id=soc2",
            headers=headers,
        )
        assert out_of_scope.status_code == 404


def test_readiness_and_score_use_same_weighted_partial_credit_and_scope():
    with TestClient(app) as client:
        headers = _register(client, "register-score@kratossec.ma")
        client_id = _client(client, headers, "Weighted Score SARL")
        selected = ["iso-27001-2022"]
        set_scope = client.put(
            f"/api/clients/{client_id}/framework-selection",
            headers=headers,
            json={"framework_ids": selected},
        )
        assert set_scope.status_code == 200, set_scope.text

        framework = registry.load_framework("iso-27001-2022")
        first = framework.controls[0]
        update = client.put(
            f"/api/clients/{client_id}/frameworks/iso-27001-2022/controls/{first.id}",
            headers=headers,
            json={"state": "partial", "notes": "Partial control evidence is recorded."},
        )
        assert update.status_code == 200, update.text

        readiness = client.get(f"/api/clients/{client_id}/readiness", headers=headers)
        scores = client.get(f"/api/clients/{client_id}/score", headers=headers)
        assert readiness.status_code == scores.status_code == 200
        summary = readiness.json()
        score_rows = scores.json()
        assert [row["framework_id"] for row in summary["frameworks"]] == selected
        assert [row["framework_id"] for row in score_rows] == selected
        assert summary["overall_pct"] == score_rows[0]["pct"]
        assert summary["totals"]["partial"] == 1
        # v16 introduced weighted_controls_v2_automated_evidence: decisive exact mapped
        # monitor claims may now populate posture when no signed human assessment
        # exists. The arithmetic under test (partial credit, weight accounting and
        # scope) is unchanged and is asserted on the lines that follow.
        assert summary["score_basis"] == "weighted_controls_v2_automated_evidence"
        assert summary["score_available"] is True
        assert score_rows[0]["score_available"] is True
        assert score_rows[0]["weight_by_state"]["partial"] == first.weight
        assert score_rows[0]["assessed_weight"] == first.weight
        assert score_rows[0]["assessment_weight_coverage_pct"] == summary["assessment_weight_coverage_pct"]
        assert summary["evidence_count"] == score_rows[0]["evidence_count"] == 0
        assert summary["controls_with_evidence"] == 0

        # Independently derive the expected weighted score using the same public
        # framework catalogue and applicability resolver, not a page constant.
        created_client = client.get(f"/api/clients/{client_id}", headers=headers).json()
        facts = {**created_client}
        core = CoreClient.from_dict(facts)
        applicable = [
            control for control in framework.controls
            if scoring.applicability(framework, control, core)[0]
        ]
        total_weight = sum(control.weight for control in applicable)
        first_applicable = next(control for control in applicable if control.id == first.id)
        expected = round(100.0 * (first_applicable.weight * 0.5) / total_weight, 1)
        assert summary["overall_pct"] == expected


def test_control_input_limits_and_blank_evidence_are_rejected():
    with TestClient(app) as client:
        headers = _register(client, "register-validation@kratossec.ma")
        client_id = _client(client, headers, "Validation SARL")
        bad_owner = client.put(
            f"/api/clients/{client_id}/frameworks/iso-27001-2022/controls/A.5.1",
            headers=headers,
            json={"state": "gap", "owner": "x" * 121},
        )
        assert bad_owner.status_code == 422
        blank_evidence = client.post(
            f"/api/clients/{client_id}/frameworks/iso-27001-2022/controls/A.5.1/evidence",
            headers=headers,
            json={"kind": "policy", "summary": "   "},
        )
        assert blank_evidence.status_code == 422


def test_unjustified_not_applicable_is_rejected_and_dates_are_strict():
    with TestClient(app) as client:
        headers = _register(client, "register-validate-state@kratossec.ma")
        client_id = _client(client, headers, "Control Validation SARL")
        scope = client.put(
            f"/api/clients/{client_id}/framework-selection",
            headers=headers,
            json={"framework_ids": ["iso-27001-2022"]},
        )
        assert scope.status_code == 200, scope.text

        first = registry.load_framework("iso-27001-2022").controls[0]
        no_reason = client.put(
            f"/api/clients/{client_id}/frameworks/iso-27001-2022/controls/{first.id}",
            headers=headers,
            json={"state": "not_applicable", "notes": "   "},
        )
        assert no_reason.status_code == 422, no_reason.text

        bad_date = client.put(
            f"/api/clients/{client_id}/frameworks/iso-27001-2022/controls/{first.id}",
            headers=headers,
            json={"state": "gap", "due": "next Friday"},
        )
        assert bad_date.status_code == 422, bad_date.text

        bad_evidence_kind = client.post(
            f"/api/clients/{client_id}/frameworks/iso-27001-2022/controls/{first.id}/evidence",
            headers=headers,
            json={"kind": "shell", "summary": "Not an accepted evidence record"},
        )
        assert bad_evidence_kind.status_code == 422, bad_evidence_kind.text


def test_legacy_unjustified_exclusion_is_counted_as_not_assessed():
    """A legacy N/A without human rationale must not silently improve readiness."""
    from app import models
    from app.db import SessionLocal

    with TestClient(app) as client:
        headers = _register(client, "register-legacy-na@kratossec.ma")
        client_id = _client(client, headers, "Legacy Exclusion SARL")
        scope = client.put(
            f"/api/clients/{client_id}/framework-selection",
            headers=headers,
            json={"framework_ids": ["iso-27001-2022"]},
        )
        assert scope.status_code == 200, scope.text
        control = registry.load_framework("iso-27001-2022").controls[0]
        # Simulate old persisted data written before the justification guard.
        with SessionLocal() as db:
            tenant_id = db.query(models.ClientRecord).filter_by(id=client_id).one().tenant_id
            db.add(models.ControlState(
                tenant_id=tenant_id, client_id=client_id,
                framework_id="iso-27001-2022", control_id=control.id,
                state="not_applicable", notes="", signed_off_by="legacy-user@acme.ma",
            ))
            db.commit()

        rows = client.get(f"/api/clients/{client_id}/controls?framework_id=iso-27001-2022", headers=headers)
        assert rows.status_code == 200, rows.text
        item = next(row for row in rows.json() if row["control_id"] == control.id)
        assert item["state"] == "not_assessed"

        readiness = client.get(f"/api/clients/{client_id}/readiness", headers=headers)
        assert readiness.status_code == 200, readiness.text
        data = readiness.json()
        assert data["totals"]["not_assessed"] >= 1
        assert data["score_available"] is False
