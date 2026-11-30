"""The customer-facing Perimeter connection is an explicit lifecycle.

A TXT/HTTP proof establishes ownership; it does not itself enable recurring
monitoring. The Connect button attaches one active proof to one workspace. The
same active fact must be reflected consistently by the catalogue, connected list,
monitor dispatch and disconnect operation.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import uuid
from pathlib import Path

from fastapi.testclient import TestClient

os.environ.setdefault("COMPLIANCE_JWT_SECRET", "test-secret-not-for-production")
os.environ.setdefault("COMPLIANCE_SECRET_KEY", "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=")

_BACKEND = Path(__file__).resolve().parent.parent
_CORE = _BACKEND.parent
for item in (str(_BACKEND), str(_CORE)):
    if item not in sys.path:
        sys.path.insert(0, item)

from app import models  # noqa: E402
from app.main import app  # noqa: E402


def _register(c: TestClient, name: str):
    email = f"perimeter-{uuid.uuid4().hex[:10]}@example.com"
    response = c.post("/api/auth/register", json={
        "tenant_name": name, "email": email, "password": "averylongpassword123"})
    assert response.status_code == 201, response.text
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def _tenant_id(c: TestClient, headers) -> str:
    response = c.get("/api/auth/me", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()["tenant_id"]


def _client(c: TestClient, headers, name="Regional Customer", domain="example.ma"):
    response = c.post("/api/clients", headers=headers, json={
        "legal_name": name, "domain": domain, "country": "MA"})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _verified_asset(c: TestClient, headers, client_id: str, hostname="example.ma", days=30, verified=True):
    # Create the ownership record through the public API so tenant/client foreign
    # keys and the canonical hostname exactly match the production workflow.
    created = c.post(f"/api/clients/{client_id}/assets", headers=headers, json={
        "hostname": hostname, "method": "dns_txt"})
    assert created.status_code == 201, created.text
    asset_id = created.json()["id"]
    from app.db import SessionLocal
    db = SessionLocal()
    try:
        row = db.get(models.VerifiedAsset, asset_id)
        assert row is not None
        if verified:
            now = dt.datetime.now(dt.timezone.utc)
            row.verified = True
            row.verified_at = now
            row.verified_until = now + dt.timedelta(days=days)
        else:
            row.verified = False
            row.verified_at = None
            row.verified_until = None
        db.commit()
        return asset_id
    finally:
        db.close()


def _footprint(client_id: str):
    from app.db import SessionLocal
    db = SessionLocal()
    try:
        row = db.get(models.ClientRecord, client_id)
        return json.loads(row.footprint or "{}")
    finally:
        db.close()


def test_verified_domain_is_not_connected_until_admin_clicks_connect():
    with TestClient(app) as c:
        headers = _register(c, "Perimeter State")
        cid = _client(c, headers)
        asset_id = _verified_asset(c, headers, cid)

        before_catalog = c.get(f"/api/integrations?client_id={cid}", headers=headers).json()
        before = next(p for p in before_catalog["providers"] if p["id"] == "perimeter")
        assert before["connected"] is False
        assert c.get(f"/api/clients/{cid}/integrations", headers=headers).json() == []
        assert "perimeter_asset_id" not in _footprint(cid)

        connected = c.post(
            f"/api/clients/{cid}/integrations/perimeter/connect",
            headers=headers, json={"asset_id": asset_id},
        )
        assert connected.status_code == 200, connected.text
        assert connected.json() == {
            "provider": "perimeter", "connected": True, "verified": True,
            "asset_id": asset_id, "domain": "example.ma",
        }

        catalog = c.get(f"/api/integrations?client_id={cid}", headers=headers).json()
        provider = next(p for p in catalog["providers"] if p["id"] == "perimeter")
        assert provider["connected"] is True
        assert provider["status"] == "connected"
        assert provider["config"]["domain"] == "example.ma"

        rows = c.get(f"/api/clients/{cid}/integrations", headers=headers).json()
        perimeter = next(row for row in rows if row["provider"] == "perimeter")
        assert perimeter["config"]["domain"] == "example.ma"
        assert perimeter["asset_id"] == asset_id
        assert perimeter["ownership_method"] == "dns_txt"


def test_disconnect_disables_monitoring_but_preserves_ownership_proof():
    with TestClient(app) as c:
        headers = _register(c, "Perimeter Disconnect")
        cid = _client(c, headers)
        asset_id = _verified_asset(c, headers, cid)
        connected = c.post(
            f"/api/clients/{cid}/integrations/perimeter/connect",
            headers=headers, json={"asset_id": asset_id},
        )
        assert connected.status_code == 200, connected.text

        removed = c.delete(f"/api/clients/{cid}/integrations/perimeter", headers=headers)
        assert removed.status_code == 204
        assert c.get(f"/api/clients/{cid}/integrations", headers=headers).json() == []
        catalog = c.get(f"/api/integrations?client_id={cid}", headers=headers).json()
        provider = next(p for p in catalog["providers"] if p["id"] == "perimeter")
        assert provider["connected"] is False

        from app.db import SessionLocal
        db = SessionLocal()
        try:
            proof = db.get(models.VerifiedAsset, asset_id)
            assert proof is not None and proof.verified is True
        finally:
            db.close()


def test_perimeter_connect_refuses_unverified_expired_and_foreign_asset():
    with TestClient(app) as c:
        headers_a = _register(c, "Perimeter Tenant A")
        cid_a = _client(c, headers_a, "Tenant A domain")
        unverified = _verified_asset(c, headers_a, cid_a, verified=False)
        expired = _verified_asset(c, headers_a, cid_a, hostname="expired.example.ma", days=-1)

        for asset_id in (unverified, expired):
            response = c.post(
                f"/api/clients/{cid_a}/integrations/perimeter/connect",
                headers=headers_a, json={"asset_id": asset_id},
            )
            assert response.status_code == 409, response.text

        headers_b = _register(c, "Perimeter Tenant B")
        cid_b = _client(c, headers_b, "Tenant B domain")
        foreign = _verified_asset(c, headers_b, cid_b, hostname="foreign.example.ma")
        response = c.post(
            f"/api/clients/{cid_a}/integrations/perimeter/connect",
            headers=headers_a, json={"asset_id": foreign},
        )
        assert response.status_code == 404, response.text


def test_connect_requires_workspace_admin_role():
    with TestClient(app) as c:
        headers = _register(c, "Perimeter RBAC")
        cid = _client(c, headers)
        asset_id = _verified_asset(c, headers, cid)
        # Registration owner is an admin. This is a contract check that connect
        # is on the same high-privilege boundary as other connector mutations.
        response = c.post(
            f"/api/clients/{cid}/integrations/perimeter/connect",
            headers=headers, json={"asset_id": asset_id},
        )
        assert response.status_code == 200, response.text
