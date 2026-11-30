"""Phase 3 — a tenant may only scan a host it has proven it may scan.

TWO AUTHORISATION ROUTES, AND WHY BOTH EXIST
--------------------------------------------
  ROUTE 1  Proven ownership: the tenant published our DNS TXT record (or the
           /.well-known file) for that host and the proof has not expired.
  ROUTE 2  Signed engagement scope: an assessor sold a human engagement whose
           rules-of-engagement document names the in-scope hosts, with a live
           testing window.

Route 1 alone would block the assessor workflow the product is sold around.
Route 2 alone would let a self-service customer scan nothing. The tests below pin
each route's accept and reject cases independently, because a bug that collapses
them into one condition passes a test for either and fails in production.

SSRF IS UNTOUCHED
-----------------
`tests/test_ssrf.py` is run unmodified as part of this phase's gate. It is a separate,
independently-verified layer: it answers "is this address dangerous to fetch?", not
"do you own it?". The tests here assert the authorisation layer sits IN FRONT of it
and that the SSRF rejection still wins the diagnostic race for a metadata address.
"""

from __future__ import annotations

import datetime as _dt
import json
import uuid

import pytest

from app import models


def _client_id(client) -> str:
    """Create a client workspace and return its id."""
    resp = client.post("/api/clients", json={
        "legal_name": "Authorization Test %s" % uuid.uuid4().hex[:6],
        "sector": "technology",
        "headcount": "50",
    })
    assert resp.status_code in (200, 201), resp.text
    return resp.json()["id"]


def _engage(client, client_id: str, *, host: str, signed=True, ref="RoE-2026-001",
            start=None, end=None, out_of_scope=None, store_id=None):
    """Create an engagement row directly (the API path needs a productised type)."""
    from app import db as app_db

    today = _dt.date.today()
    with app_db.SessionLocal() as session:
        row = models.EngagementRecord(
            tenant_id=_tenant_id(client),
            client_id=client_id,
            fingerprint=uuid.uuid4().hex,
            type_id="essential",
            status="authorised",
            title="Phase 3 authorisation test",
            scope_hosts=json.dumps([host]),
            out_of_scope=json.dumps(out_of_scope or []),
            scope_signed=signed,
            authorisation_ref=ref,
            window_start=(start or (today - _dt.timedelta(days=1)).isoformat()),
            window_end=(end or (today + _dt.timedelta(days=1)).isoformat()),
        )
        session.add(row)
        session.commit()
        return row.id


def _tenant_id(client) -> str:
    return client.get("/api/auth/me").json()["tenant_id"]


def _mark_verified(client, client_id: str, host: str, *, days=30):
    """Insert a current ownership proof directly."""
    from app import db as app_db

    now = _dt.datetime.now(_dt.timezone.utc)
    with app_db.SessionLocal() as session:
        session.add(models.VerifiedAsset(
            tenant_id=_tenant_id(client),
            client_id=client_id,
            hostname=host,
            method="dns_txt",
            token="kratossec-verify-test",
            verified=True,
            verified_at=now,
            verified_until=now + _dt.timedelta(days=days),
        ))
        session.commit()


# ------------------------------------------------------- route 1: ownership
def test_unverified_target_is_rejected_with_a_specific_reason(owner_client):
    cid = _client_id(owner_client)
    resp = owner_client.post(
        f"/api/clients/{cid}/scan", json={"target": "not-owned.example.org"}
    )
    assert resp.status_code == 403, resp.text
    detail = resp.json()["detail"]
    assert "not a verified asset" in detail, (
        "a silent no-op or a generic 400 would leave the operator guessing"
    )
    assert "DNS TXT" in detail, "the reason must name the fix"


def test_verified_target_is_authorised(owner_client):
    cid = _client_id(owner_client)
    _mark_verified(owner_client, cid, "owned.example.org")

    # Authorisation is asserted at the gate, not by running an engine: the gate is
    # what this phase changes, and an engine call would need a live target.
    from app import db as app_db
    from app.routers.scanners import _host_is_authorised

    with app_db.SessionLocal() as session:
        assert _host_is_authorised(
            session, _tenant_id(owner_client), cid, "owned.example.org"
        ) is True


def test_expired_ownership_proof_is_rejected(owner_client):
    """A domain changes hands; an old proof says nothing about today."""
    cid = _client_id(owner_client)
    _mark_verified(owner_client, cid, "expired.example.org", days=-2)

    from app import db as app_db
    from app.routers.scanners import _host_is_authorised

    with app_db.SessionLocal() as session:
        assert _host_is_authorised(
            session, _tenant_id(owner_client), cid, "expired.example.org"
        ) is False


def test_another_tenants_verified_asset_does_not_authorise(owner_client, client):
    """Cross-tenant isolation on the authorisation query itself."""
    cid_mine = _client_id(owner_client)
    _mark_verified(owner_client, cid_mine, "mine.example.org")

    # A second, unrelated tenant.
    other = "other-%s@example.com" % uuid.uuid4().hex[:8]
    reg = client.post("/api/auth/register", json={
        "email": other, "password": "TestPassword123!", "name": "Other",
        "tenant_name": "Other %s" % uuid.uuid4().hex[:6], "role": "owner",
    })
    assert reg.status_code in (200, 201), reg.text
    token = client.post("/api/auth/login", json={
        "email": other, "password": "TestPassword123!"
    }).json()["access_token"]
    other_headers = {"Authorization": "Bearer %s" % token}

    resp = client.post(
        f"/api/clients/{cid_mine}/scan",
        json={"target": "mine.example.org"},
        headers=other_headers,
    )
    # Either the client is invisible to them (404) or the asset is not theirs (403).
    assert resp.status_code in (403, 404), resp.text


# ------------------------------------------------ route 2: engagement scope
def test_signed_engagement_scope_authorises_a_host(owner_client):
    cid = _client_id(owner_client)
    _engage(owner_client, cid, host="engagement.example.org")

    from app import db as app_db
    from app.routers.scanners import _host_is_authorised

    with app_db.SessionLocal() as session:
        assert _host_is_authorised(
            session, _tenant_id(owner_client), cid, "engagement.example.org"
        ) is True


def test_unsigned_engagement_does_not_authorise(owner_client):
    cid = _client_id(owner_client)
    _engage(owner_client, cid, host="unsigned.example.org", signed=False)

    from app import db as app_db
    from app.routers.scanners import _host_is_authorised

    with app_db.SessionLocal() as session:
        assert _host_is_authorised(
            session, _tenant_id(owner_client), cid, "unsigned.example.org"
        ) is False


def test_engagement_without_authorisation_reference_does_not_authorise(owner_client):
    cid = _client_id(owner_client)
    _engage(owner_client, cid, host="noref.example.org", ref="")

    from app import db as app_db
    from app.routers.scanners import _host_is_authorised

    with app_db.SessionLocal() as session:
        assert _host_is_authorised(
            session, _tenant_id(owner_client), cid, "noref.example.org"
        ) is False


def test_expired_testing_window_does_not_authorise(owner_client):
    cid = _client_id(owner_client)
    today = _dt.date.today()
    _engage(
        owner_client, cid, host="window.example.org",
        start=(today - _dt.timedelta(days=30)).isoformat(),
        end=(today - _dt.timedelta(days=10)).isoformat(),
    )

    from app import db as app_db
    from app.routers.scanners import _host_is_authorised

    with app_db.SessionLocal() as session:
        assert _host_is_authorised(
            session, _tenant_id(owner_client), cid, "window.example.org"
        ) is False, "a signed scope that ended last month does not authorise today"


def test_explicit_out_of_scope_wins_over_in_scope(owner_client):
    """The client's explicit exclusion must override every inclusion rule."""
    cid = _client_id(owner_client)
    _engage(
        owner_client, cid, host="*.corp.example.org",
        out_of_scope=["payments.corp.example.org"],
    )

    from app import db as app_db
    from app.routers.scanners import _host_is_authorised

    with app_db.SessionLocal() as session:
        tid = _tenant_id(owner_client)
        assert _host_is_authorised(session, tid, cid, "www.corp.example.org") is True
        assert _host_is_authorised(
            session, tid, cid, "payments.corp.example.org"
        ) is False, "an explicit exclusion in the signed document must win"


def test_wildcard_scope_does_not_cover_a_lookalike_host(owner_client):
    cid = _client_id(owner_client)
    _engage(owner_client, cid, host="*.corp.example.org")

    from app import db as app_db
    from app.routers.scanners import _host_is_authorised

    with app_db.SessionLocal() as session:
        tid = _tenant_id(owner_client)
        assert _host_is_authorised(
            session, tid, cid, "evil.corp.example.org.attacker.test"
        ) is False


# ----------------------------------------------------------- SSRF ordering
def test_metadata_address_reports_the_ssrf_reason_not_the_ownership_reason(owner_client):
    """The more specific diagnostic must win.

    'You have not verified this host' invites the customer to go and try to verify
    a cloud metadata address. 'That address is in a denied range' is the true and
    actionable answer.
    """
    cid = _client_id(owner_client)
    resp = owner_client.post(
        f"/api/clients/{cid}/scan", json={"target": "169.254.169.254"}
    )
    assert resp.status_code == 400, resp.text
    assert "not a verified asset" not in resp.json()["detail"], (
        "the SSRF reason must be reported before the ownership reason"
    )


def test_ssrf_module_is_unchanged_and_still_blocks_loopback():
    """`tests/test_ssrf.py` is the authority; this is a canary for this phase."""
    from compliance_os import ssrf

    for bad in ("127.0.0.1", "localhost", "10.0.0.5", "169.254.169.254", "[::1]"):
        with pytest.raises(ssrf.SSRFBlocked):
            ssrf.validate_hostname(bad)
