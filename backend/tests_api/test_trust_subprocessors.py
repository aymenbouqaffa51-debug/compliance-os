"""Trust Center subprocessor sync must not 500.

THE DEFECT THIS PREVENTS
`GET /clients/{id}/trust-center/subprocessors/sync` filtered on `Vendor.client_id`.
`Vendor` has no such column -- it is tenant-scoped (`models_product.Vendor`) -- so the
route raised AttributeError and returned 500 for every caller. No test covered it.

WHY IT MATTERS MORE THAN A TYPO
A subprocessor list is the first thing a procurement reviewer opens on a Trust Center. A
500 there is not a degraded page; it is the buyer's introduction to the product failing.
The endpoint is also the only place the projected-vs-published diff is computed, so it
being down meant a vendor could not see a change before it went public.

WHAT IS ASSERTED
  1. The endpoint returns 200 for an authenticated workspace owner.
  2. It lists the tenant's live vendors.
  3. It excludes retired ones (omitting a live subprocessor is worse, but listing a
     terminated one is a misrepresentation).
  4. It never leaks another tenant's vendors.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


def _reg(c: TestClient, email: str, tenant: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123",
    })
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _client(c: TestClient, h: dict[str, str], name: str) -> str:
    r = c.post("/api/clients", headers=h, json={
        "legal_name": name, "headcount": "40", "handles_cin": True,
    })
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _vendor(c: TestClient, h: dict[str, str], name: str, status: str = "active") -> None:
    r = c.post("/api/vendors", headers=h, json={
        "name": name, "category": "cloud", "criticality": "high",
        "data_access": "personal", "country": "France", "status": status,
    })
    # The vendor router's exact contract may vary; a 4xx here is a fixture problem, not
    # the defect under test, so surface it explicitly rather than continuing silently.
    assert r.status_code in (200, 201), f"vendor create failed: {r.status_code} {r.text}"


def test_subprocessor_sync_returns_200_and_lists_live_vendors():
    with TestClient(app) as c:
        h = _reg(c, "subproc-a@acme.ma", "Subproc Co A")
        cid = _client(c, h, "Subproc Client A")
        _vendor(c, h, "Zenith Cloud", status="active")
        _vendor(c, h, "Archive Systems", status="terminated")

        r = c.get(f"/api/clients/{cid}/trust-center/subprocessors/sync", headers=h)

        # The original defect: this was a 500 (AttributeError on Vendor.client_id).
        assert r.status_code == 200, r.text
        body = r.json()
        assert "projected" in body and "published" in body and "diff" in body

        names = [p["name"] for p in body["projected"]]
        assert "Zenith Cloud" in names, "a live vendor must appear in the projection"
        assert "Archive Systems" not in names, (
            "a retired vendor must be excluded from a public subprocessor list"
        )


def test_subprocessor_sync_is_tenant_scoped():
    """A second tenant's vendors must never appear in the first tenant's projection."""
    with TestClient(app) as c:
        h1 = _reg(c, "subproc-b1@acme.ma", "Subproc Co B1")
        cid1 = _client(c, h1, "Subproc Client B1")
        _vendor(c, h1, "Tenant One Vendor")

        h2 = _reg(c, "subproc-b2@acme.ma", "Subproc Co B2")
        _vendor(c, h2, "Tenant Two Vendor")

        r = c.get(f"/api/clients/{cid1}/trust-center/subprocessors/sync", headers=h1)
        assert r.status_code == 200, r.text
        names = [p["name"] for p in r.json()["projected"]]
        assert "Tenant One Vendor" in names
        assert "Tenant Two Vendor" not in names, (
            "cross-tenant vendor leakage on a public trust surface"
        )


def test_subprocessor_sync_requires_authentication():
    """The projection is internal until published; it must not be readable anonymously."""
    with TestClient(app) as c:
        r = c.get("/api/clients/whatever/trust-center/subprocessors/sync")
        assert r.status_code in (401, 403)


def test_no_reference_to_nonexistent_vendor_client_id():
    """
    Source guard. Re-introducing `Vendor.client_id` would restore the 500, and the
    runtime test above only fails if that route happens to be exercised.
    """
    router = (_BACKEND / "app" / "routers" / "trust_center.py").read_text(encoding="utf-8")
    for line_no, line in enumerate(router.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        assert "Vendor.client_id" not in line, (
            f"trust_center.py:{line_no} references Vendor.client_id, which does not exist"
        )
