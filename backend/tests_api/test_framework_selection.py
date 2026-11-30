"""Client-declared framework scope is explicit, audited, and separate from readiness commits."""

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
from sqlalchemy import select  # noqa: E402

from app.main import app  # noqa: E402
from app import models  # noqa: E402
from app import db as db_module  # noqa: E402


def _register(client: TestClient, email: str):
    response = client.post("/api/auth/register", json={
        "tenant_name": "Framework Scope Test",
        "email": email,
        "password": "averylongpassword123",
    })
    assert response.status_code == 201, response.text
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_framework_scope_write_is_audited_but_does_not_commit_readiness():
    with TestClient(app) as client:
        headers = _register(client, "scope-owner@kratossec.ma")
        created = client.post("/api/clients", headers=headers, json={"legal_name": "Scope Test SARL"})
        assert created.status_code == 201, created.text
        client_id = created.json()["id"]

        selected = ["iso-27001-2022", "loi-09-08"]
        saved = client.put(
            f"/api/clients/{client_id}/framework-selection",
            headers=headers,
            json={"framework_ids": selected},
        )
        assert saved.status_code == 200, saved.text
        assert saved.json()["framework_ids"] == selected
        with db_module.SessionLocal() as db:
            audit_row = db.execute(
                select(models.AuditLog).where(
                    models.AuditLog.action == "client.framework_scope.update",
                    models.AuditLog.object_id == client_id,
                )
            ).scalars().first()
            assert audit_row is not None

        reread = client.get(f"/api/clients/{client_id}/framework-selection", headers=headers)
        assert reread.status_code == 200
        assert reread.json()["framework_ids"] == selected

        # Declaring a scope and reading readiness must not create or mutate ControlState rows.
        with db_module.SessionLocal() as db:
            before = db.execute(
                select(models.ControlState).where(models.ControlState.client_id == client_id)
            ).scalars().all()
            assert before == []

        first = client.get(f"/api/clients/{client_id}/readiness", headers=headers)
        second = client.get(f"/api/clients/{client_id}/readiness", headers=headers)
        assert first.status_code == second.status_code == 200
        first_body = first.json()
        second_body = second.json()
        # Readiness is recalculated on each read, so the calculation timestamp is
        # expected to advance even when the underlying assessment data is unchanged.
        first_calculated_at = first_body.pop("calculated_at")
        second_calculated_at = second_body.pop("calculated_at")
        from datetime import datetime
        assert datetime.fromisoformat(second_calculated_at) >= datetime.fromisoformat(first_calculated_at)
        assert first_body == second_body
        assert first_body["assessed"] == 0
        assert first.json()["denominator"] > 0
        assert first.json()["totals"]["not_assessed"] == first.json()["denominator"]
        assert {row["framework_id"] for row in first.json()["frameworks"]} == set(selected)
        with db_module.SessionLocal() as db:
            after = db.execute(
                select(models.ControlState).where(models.ControlState.client_id == client_id)
            ).scalars().all()
            assert after == []

        # The explicit reconcile is the commit boundary and honours the declared scope.
        reconciled = client.post(f"/api/clients/{client_id}/reconcile", headers=headers)
        assert reconciled.status_code == 200, reconciled.text
        with db_module.SessionLocal() as db:
            committed = db.execute(
                select(models.ControlState.framework_id)
                .where(models.ControlState.client_id == client_id)
                .distinct()
            ).scalars().all()
        assert set(committed) == set(selected)


def test_framework_scope_is_tenant_isolated_and_rejects_reference_only_ids():
    with TestClient(app) as client:
        owner = _register(client, "scope-owner-2@kratossec.ma")
        other = _register(client, "scope-other@kratossec.ma")
        created = client.post("/api/clients", headers=owner, json={"legal_name": "Private Scope SARL"})
        assert created.status_code == 201, created.text
        client_id = created.json()["id"]

        assert client.get(f"/api/clients/{client_id}/framework-selection", headers=other).status_code == 404
        denied = client.put(
            f"/api/clients/{client_id}/framework-selection",
            headers=other,
            json={"framework_ids": ["iso-27001-2022"]},
        )
        assert denied.status_code == 404

        invalid = client.put(
            f"/api/clients/{client_id}/framework-selection",
            headers=owner,
            json={"framework_ids": ["apec-cbpr"]},
        )
        assert invalid.status_code == 422
