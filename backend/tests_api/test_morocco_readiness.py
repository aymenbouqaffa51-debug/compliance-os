"""The Morocco dashboard is a projection of the real, tenant-scoped control register."""
from __future__ import annotations

import os
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
ROOT = os.path.dirname(BACKEND)
sys.path.insert(0, BACKEND)
sys.path.insert(0, ROOT)
os.environ.setdefault("COMPLIANCE_JWT_SECRET", "test-secret-not-for-production")
os.environ.setdefault("COMPLIANCE_SECRET_KEY", "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=")

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from backend.app.routers.morocco import _articles  # noqa: E402


def _signup(client: TestClient):
    email = f"ma-v16-{uuid.uuid4().hex[:12]}@example.ma"
    response = client.post("/api/auth/register", json={
        "tenant_name": "Morocco V16 Validation",
        "email": email,
        "password": "V16-Test-Password-Long-2026",
    })
    assert response.status_code == 201, response.text
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def _workspace(client: TestClient, headers: dict[str, str]) -> str:
    response = client.post("/api/clients", headers=headers, json={"legal_name": "Atlas Software SARL"})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_article_reference_parser_expands_lists_ranges_and_ignores_subsections():
    assert _articles("art. 12, 19, 20") == ["12", "19", "20"]
    assert _articles("art. 23(2)-(4), 25") == ["23", "25"]
    assert _articles("art. 5-11") == [str(value) for value in range(5, 12)]
    assert _articles("art. 14(i)") == ["14"]
    assert _articles("art. 14 (par analogie) ; bonne pratique") == ["14"]


def test_morocco_assessment_uses_selected_scope_and_real_control_signoff():
    with TestClient(app) as client:
        headers = _signup(client)
        client_id = _workspace(client, headers)

        # Registration establishes an httpOnly session cookie on this client. Clear it
        # to prove the endpoint rejects a truly unauthenticated request; the bearer token
        # remains available to the authenticated test calls below.
        client.cookies.clear()
        unauthenticated = client.get(f"/api/morocco/assessment/{client_id}")
        assert unauthenticated.status_code == 401

        unselected = client.get(f"/api/morocco/assessment/{client_id}", headers=headers)
        assert unselected.status_code == 200
        assert unselected.json()["framework_selected"] is False
        assert unselected.json()["score_available"] is False

        selected = client.put(
            f"/api/clients/{client_id}/framework-selection",
            headers=headers,
            json={"framework_ids": ["loi-09-08"]},
        )
        assert selected.status_code == 200, selected.text

        initial = client.get(f"/api/morocco/assessment/{client_id}", headers=headers)
        assert initial.status_code == 200, initial.text
        payload = initial.json()
        assert payload["framework_selected"] is True
        assert payload["score_available"] is False
        by_article = {row["article"]: row for row in payload["articles"]}
        # A reference such as art. 12, 19, 20 must be represented in all three cards.
        for article in ("12", "19", "20"):
            assert "MA09-08-01" in {row["id"] for row in by_article[article]["controls"]}

        saved = client.put(
            f"/api/clients/{client_id}/frameworks/loi-09-08/controls/MA09-08-01",
            headers=headers,
            json={"state": "implemented", "notes": "Reviewed against current process and evidence."},
        )
        assert saved.status_code == 200, saved.text
        scored = client.get(f"/api/morocco/assessment/{client_id}", headers=headers).json()
        assert scored["score_available"] is True
        assert scored["score_pct"] is not None
        assert scored["evidence_count"] >= 0


def test_morocco_assessment_is_tenant_isolated():
    with TestClient(app) as client:
        owner = _signup(client)
        other = _signup(client)
        client_id = _workspace(client, owner)
        assert client.get(f"/api/morocco/assessment/{client_id}", headers=other).status_code == 404
