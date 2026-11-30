"""Public Trust Center request intake and its administrator queue.

The invariants under test:

* the intake really is public -- no ``Authorization`` header at all,
* it only answers for a *published* page (an unpublished draft must look absent),
* the input schema refuses what a hostile visitor would send,
* the admin queue is admin-only and tenant-isolated (another tenant's row is 404),
* handling a request advances it and lands in the hash-chained audit log, and the
  chain still verifies afterwards.

The tenant-isolation test is the one that matters commercially: the queue returns
requester names and email addresses, so a missing tenant filter is a personal-data
leak between customers, not a cosmetic bug.
"""

from __future__ import annotations

import uuid

import pytest

from app.routers.trust_requests import PUBLIC_REQUEST_LIMIT, reset_public_request_throttle

PUBLIC_REQUEST = {
    "requester_name": "Nadia Buyer",
    "requester_email": "nadia@buyer-example.com",
    "requester_company": "Buyer Industries",
    "request_kind": "audit_package",
    "message": "We are evaluating you for a 2027 contract and need the ISO report.",
}


@pytest.fixture(autouse=True)
def _fresh_throttle():
    """The public intake throttles per (slug, IP); tests share one client address."""
    reset_public_request_throttle()
    yield
    reset_public_request_throttle()


# --------------------------------------------------------------------- helpers
def _register(c, email: str, tenant: str) -> dict:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123"})
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _workspace(c, headers: dict, name: str) -> str:
    r = c.post("/api/clients", headers=headers, json={"legal_name": name})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _publish_trust_center(c, headers: dict, client_id: str, published: bool = True) -> dict:
    """Configure and (optionally) publish the page; returns the config payload."""
    put = c.put(f"/api/clients/{client_id}/trust-center", headers=headers, json={
        "headline": "Security posture",
        "contact_email": "security@vendor-example.com",
        "show_frameworks": True,
        "published": published,
    })
    assert put.status_code == 200, put.text
    return put.json()


def _published_slug(c, headers: dict) -> tuple[str, str]:
    """A fresh tenant's client with a published trust page: (slug, client_id)."""
    client_id = _workspace(c, headers, "Trust Vendor %s" % uuid.uuid4().hex[:6])
    cfg = _publish_trust_center(c, headers, client_id)
    assert cfg["published"] is True
    return cfg["slug"], client_id


def _post_public(c, slug: str, **overrides):
    body = dict(PUBLIC_REQUEST)
    body.update(overrides)
    return c.post(f"/api/public/trust/{slug}/requests", json=body)


def _set_role(c, email: str, role: str) -> None:
    from sqlalchemy import select

    from app import db, models

    session = db.SessionLocal()
    try:
        user = session.execute(
            select(models.User).where(models.User.email == email)).scalar_one()
        user.role = role
        session.commit()
    finally:
        session.close()


def _change_throttle_limit(monkeypatch, limit: int) -> None:
    import app.routers.trust_requests as tr

    monkeypatch.setattr(tr, "PUBLIC_REQUEST_LIMIT", limit)


# ------------------------------------------------------------------ public POST
def test_public_request_succeeds_without_any_authorization_header(client):
    headers = _register(client, "pub1@vendor-example.com", "Public Vendor One")
    slug, _client_id = _published_slug(client, headers)

    # Deliberately a bare client: whatever headers the earlier calls left behind
    # are not sent, because this is a brand-new TestClient with no auth at all.
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as anonymous:
        r = anonymous.post(f"/api/public/trust/{slug}/requests", json=PUBLIC_REQUEST)

    assert r.status_code == 201, r.text
    body = r.json()
    assert body["status"] == "pending"
    assert body["request_kind"] == "audit_package"
    assert body["slug"] == slug
    assert body["id"]
    # A receipt, not a directory: the visitor's own email is not echoed back.
    assert "requester_email" not in body


def test_unknown_slug_is_404(client):
    r = _post_public(client, "no-such-trust-page-%s" % uuid.uuid4().hex[:8])
    assert r.status_code == 404, r.text


def test_unpublished_page_is_404_and_stores_nothing(client):
    """An unpublished draft must be indistinguishable from a page that never existed."""
    headers = _register(client, "pub2@vendor-example.com", "Public Vendor Two")
    client_id = _workspace(client, headers, "Draft Vendor")
    cfg = _publish_trust_center(client, headers, client_id, published=False)
    assert cfg["published"] is False

    r = _post_public(client, cfg["slug"])
    assert r.status_code == 404, r.text

    listed = client.get("/api/security-center/trust-requests", headers=headers)
    assert listed.status_code == 200, listed.text
    assert listed.json()["requests"] == []


def test_invalid_email_is_422(client):
    headers = _register(client, "pub3@vendor-example.com", "Public Vendor Three")
    slug, _cid = _published_slug(client, headers)

    r = _post_public(client, slug, requester_email="not-an-email")
    assert r.status_code == 422, r.text


def test_unknown_request_kind_is_422(client):
    headers = _register(client, "pub4@vendor-example.com", "Public Vendor Four")
    slug, _cid = _published_slug(client, headers)

    r = _post_public(client, slug, request_kind="free_money")
    assert r.status_code == 422, r.text


def test_oversized_message_is_422(client):
    headers = _register(client, "pub5@vendor-example.com", "Public Vendor Five")
    slug, _cid = _published_slug(client, headers)

    r = _post_public(client, slug, message="x" * 4001)
    assert r.status_code == 422, r.text

    # 4000 exactly is still a paragraph, and is accepted.
    ok = _post_public(client, slug, message="y" * 4000)
    assert ok.status_code == 201, ok.text


def test_missing_required_fields_is_422(client):
    headers = _register(client, "pub6@vendor-example.com", "Public Vendor Six")
    slug, _cid = _published_slug(client, headers)

    r = client.post(f"/api/public/trust/{slug}/requests",
                    json={"request_kind": "nda"})
    assert r.status_code == 422, r.text


def test_request_kinds_helper_is_public_and_lists_the_enum(client):
    headers = _register(client, "pub7@vendor-example.com", "Public Vendor Seven")
    slug, _cid = _published_slug(client, headers)

    r = client.get(f"/api/public/trust/{slug}/request-kinds")
    assert r.status_code == 200, r.text
    ids = [k["id"] for k in r.json()["kinds"]]
    assert ids == ["audit_package", "nda", "questionnaire"]
    for kind in r.json()["kinds"]:
        assert kind["label"] and kind["label_fr"]


def test_intake_is_throttled_per_slug(client, monkeypatch):
    """A public write endpoint with no limit is a queue-flooding primitive."""
    _change_throttle_limit(monkeypatch, 3)
    headers = _register(client, "pub8@vendor-example.com", "Public Vendor Eight")
    slug, _cid = _published_slug(client, headers)

    for i in range(3):
        assert _post_public(client, slug, message="attempt %d" % i).status_code == 201
    blocked = _post_public(client, slug, message="attempt 4")
    assert blocked.status_code == 429, blocked.text
    assert blocked.headers.get("Retry-After")

    # The limit is per (slug, address); another tenant's page still accepts.
    other_slug, _ = _published_slug(
        client, _register(client, "pub9@vendor-example.com", "Public Vendor Nine"))
    assert _post_public(client, other_slug).status_code == 201


def test_configured_limit_default_is_sane():
    assert 1 <= PUBLIC_REQUEST_LIMIT <= 100


# ------------------------------------------------------------------- admin queue
def test_admin_queue_returns_the_public_request(client):
    headers = _register(client, "adm1@vendor-example.com", "Admin Vendor One")
    slug, _cid = _published_slug(client, headers)
    created = _post_public(client, slug)
    assert created.status_code == 201, created.text

    listed = client.get("/api/security-center/trust-requests", headers=headers)
    assert listed.status_code == 200, listed.text
    body = listed.json()
    assert body["count"] == 1
    assert body["counts_by_status"]["pending"] == 1
    row = body["requests"][0]
    assert row["id"] == created.json()["id"]
    assert row["requester_email"] == "nadia@buyer-example.com"
    assert row["requester_company"] == "Buyer Industries"
    assert row["status"] == "pending"
    assert row["handled_by_user_id"] == ""


def test_admin_queue_filters_by_status_and_kind(client):
    headers = _register(client, "adm2@vendor-example.com", "Admin Vendor Two")
    slug, _cid = _published_slug(client, headers)
    first = _post_public(client, slug, request_kind="audit_package").json()["id"]
    _post_public(client, slug, request_kind="nda",
                 requester_email="other@buyer-example.com")

    patched = client.patch(f"/api/security-center/trust-requests/{first}",
                           headers=headers, json={"status": "approved"})
    assert patched.status_code == 200, patched.text

    approved = client.get("/api/security-center/trust-requests?status=approved",
                          headers=headers)
    assert approved.status_code == 200, approved.text
    assert [r["id"] for r in approved.json()["requests"]] == [first]

    nda = client.get("/api/security-center/trust-requests?request_kind=nda",
                     headers=headers)
    assert nda.status_code == 200, nda.text
    assert len(nda.json()["requests"]) == 1
    assert nda.json()["requests"][0]["request_kind"] == "nda"

    bad = client.get("/api/security-center/trust-requests?status=nonsense",
                     headers=headers)
    assert bad.status_code == 422, bad.text


def test_admin_queue_is_newest_first(client):
    headers = _register(client, "adm3@vendor-example.com", "Admin Vendor Three")
    slug, _cid = _published_slug(client, headers)
    ids = [_post_public(client, slug, message="m%d" % i).json()["id"] for i in range(3)]

    listed = client.get("/api/security-center/trust-requests", headers=headers)
    got = [r["id"] for r in listed.json()["requests"]]
    assert got == list(reversed(ids))


@pytest.mark.parametrize("role", ["external_auditor", "client_member"])
def test_non_admin_roles_cannot_read_the_queue(client, role):
    email = "role-%s@vendor-example.com" % role
    headers = _register(client, email, "Role Vendor %s" % role)
    _published_slug(client, headers)
    _set_role(client, email, role)

    r = client.get("/api/security-center/trust-requests", headers=headers)
    assert r.status_code == 403, r.text


def test_anonymous_cannot_read_the_queue(client):
    r = client.get("/api/security-center/trust-requests")
    assert r.status_code == 401, r.text


def test_non_admin_cannot_patch_a_request(client):
    email = "patcher@vendor-example.com"
    headers = _register(client, email, "Patcher Vendor")
    slug, _cid = _published_slug(client, headers)
    request_id = _post_public(client, slug).json()["id"]

    _set_role(client, email, "external_auditor")
    r = client.patch(f"/api/security-center/trust-requests/{request_id}",
                     headers=headers, json={"status": "approved"})
    assert r.status_code == 403, r.text


# --------------------------------------------------------------- tenant isolation
def test_another_tenant_neither_sees_nor_patches_tenant_a_request(client):
    a_headers = _register(client, "tena@vendor-a-example.com", "Vendor A")
    a_slug, _a_client = _published_slug(client, a_headers)
    a_request = _post_public(client, a_slug).json()["id"]

    b_headers = _register(client, "tenb@vendor-b-example.com", "Vendor B")
    b_slug, _b_client = _published_slug(client, b_headers)
    b_request = _post_public(client, b_slug,
                             requester_email="b-buyer@buyer-example.com").json()["id"]

    b_queue = client.get("/api/security-center/trust-requests", headers=b_headers)
    assert b_queue.status_code == 200, b_queue.text
    ids = [r["id"] for r in b_queue.json()["requests"]]
    assert ids == [b_request]
    assert a_request not in ids

    a_queue = client.get("/api/security-center/trust-requests", headers=a_headers)
    assert [r["id"] for r in a_queue.json()["requests"]] == [a_request]

    # Writing across the tenant boundary is a 404, not a silent success.
    cross = client.patch(f"/api/security-center/trust-requests/{a_request}",
                         headers=b_headers, json={"status": "declined"})
    assert cross.status_code == 404, cross.text

    still_pending = client.get("/api/security-center/trust-requests", headers=a_headers)
    assert still_pending.json()["requests"][0]["status"] == "pending"


# ------------------------------------------------------------------- disposition
def test_patch_records_handler_and_advances_status(client):
    headers = _register(client, "disp@vendor-example.com", "Dispatch Vendor")
    slug, _cid = _published_slug(client, headers)
    request_id = _post_public(client, slug).json()["id"]

    r = client.patch(f"/api/security-center/trust-requests/{request_id}",
                     headers=headers, json={"status": "fulfilled"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "fulfilled"
    assert body["handled_by_user_id"], "the queue must record who handled the request"

    bad = client.patch(f"/api/security-center/trust-requests/{request_id}",
                       headers=headers, json={"status": "lost-in-space"})
    assert bad.status_code == 422, bad.text

    missing = client.patch("/api/security-center/trust-requests/%s" % uuid.uuid4().hex,
                           headers=headers, json={"status": "approved"})
    assert missing.status_code == 404, missing.text


# ---------------------------------------------------------------- audit integrity
def test_public_intake_appends_an_audit_row_and_chain_still_verifies(client):
    """A request that arrives must be in the tamper-evident log, and provably so."""
    from app import audit_chain, db, models

    headers = _register(client, "audit@vendor-example.com", "Audit Vendor")
    slug, _cid = _published_slug(client, headers)
    created = _post_public(client, slug)
    assert created.status_code == 201, created.text

    session = db.SessionLocal()
    try:
        from sqlalchemy import select

        user = session.execute(select(models.User).where(
            models.User.email == "audit@vendor-example.com")).scalar_one()
        rows = session.execute(select(models.AuditLog).where(
            models.AuditLog.tenant_id == user.tenant_id)).scalars().all()
        received = [r for r in rows if r.action == "trust.request.received"]
        assert len(received) == 1, [r.action for r in rows]
        assert received[0].object_type == "trust_access_request"
        assert received[0].object_id == created.json()["id"]
        # The visitor has no account, so the row must be anonymous rather than
        # attributed to whoever happened to be logged in.
        assert received[0].actor_email == ""

        result = audit_chain.verify_tenant_chain(session, models, user.tenant_id)
        assert result["ok"] is True, result
        assert result["records"] >= 2  # registration + the public intake
    finally:
        session.close()


def test_patch_appends_an_audit_row(client):
    from sqlalchemy import select

    from app import audit_chain, db, models

    headers = _register(client, "audit2@vendor-example.com", "Audit Vendor Two")
    slug, _cid = _published_slug(client, headers)
    request_id = _post_public(client, slug).json()["id"]
    client.patch(f"/api/security-center/trust-requests/{request_id}",
                 headers=headers, json={"status": "approved"})

    session = db.SessionLocal()
    try:
        user = session.execute(select(models.User).where(
            models.User.email == "audit2@vendor-example.com")).scalar_one()
        rows = session.execute(select(models.AuditLog).where(
            models.AuditLog.tenant_id == user.tenant_id,
            models.AuditLog.action == "trust.request.handled",
        )).scalars().all()
        assert len(rows) == 1
        assert rows[0].actor_email == "audit2@vendor-example.com"
        assert audit_chain.verify_tenant_chain(session, models, user.tenant_id)["ok"] is True
    finally:
        session.close()
