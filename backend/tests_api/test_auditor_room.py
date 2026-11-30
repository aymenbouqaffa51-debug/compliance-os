"""Auditor Room: PBC requests, the SHA-256 binder, freshness SLAs and remediation.

What these tests hold the code to:

* a PBC request can only be raised against a control that exists in the shipped
  catalogue (a request nobody could ever satisfy is worse than no request),
* the role matrix is the auditor's real working life: a manager creates, an
  auditor reviews, an employee only sees what was assigned to them,
* the binder is a ZIP whose members all pass ``export_safety.validate_archive_name``
  and whose manifest actually describes the archive,
* freshness is *computed* from real timestamps and says which basis it used,
* a remediation task is created from a re-computed candidate, so a stale
  reference cannot turn into a task.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import uuid
import zipfile

import pytest

from compliance_os import export_safety, registry

FRAMEWORK_ID = "iso-27001-2022"


@pytest.fixture(autouse=True)
def _throttle_reset():
    from app.routers.trust_requests import reset_public_request_throttle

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


def _user_id(email: str) -> str:
    from sqlalchemy import select

    from app import db, models

    session = db.SessionLocal()
    try:
        return session.execute(
            select(models.User).where(models.User.email == email)).scalar_one().id
    finally:
        session.close()


def _tenant_id(email: str) -> str:
    from sqlalchemy import select

    from app import db, models

    session = db.SessionLocal()
    try:
        return session.execute(
            select(models.User).where(models.User.email == email)).scalar_one().tenant_id
    finally:
        session.close()


def _set_workspace_role(email: str, client_id: str, role: str,
                        controls: list[str] | None = None) -> None:
    from sqlalchemy import select

    from app import db, models

    session = db.SessionLocal()
    try:
        user = session.execute(
            select(models.User).where(models.User.email == email)).scalar_one()
        member = session.execute(select(models.WorkspaceMembership).where(
            models.WorkspaceMembership.client_id == client_id,
            models.WorkspaceMembership.user_id == user.id,
        )).scalar_one()
        member.role = role
        member.assigned_controls = json.dumps(controls or [])
        session.commit()
    finally:
        session.close()


def _seed_evidence(client_id: str, tenant_id: str, control_id: str, *,
                   framework_id: str = FRAMEWORK_ID, expires_in_days: float | None = 400,
                   cadence_days: int = 90, next_review_in_days: float | None = None,
                   summary: str = "seeded evidence") -> str:
    """Write one real EvidenceRecord row with the dates the test cares about."""
    from app import db, models

    now = dt.datetime.now(dt.timezone.utc)
    session = db.SessionLocal()
    try:
        row = models.EvidenceRecord(
            tenant_id=tenant_id,
            client_id=client_id,
            control_id=control_id,
            framework_id=framework_id,
            kind="attestation",
            summary=summary,
            source="test-fixture",
            sha256="0" * 64,
            collector="manual",
            collected_at=now - dt.timedelta(days=10),
            review_cadence_days=cadence_days,
            expires_at=(now + dt.timedelta(days=expires_in_days)
                        if expires_in_days is not None else None),
            next_review_at=(now + dt.timedelta(days=next_review_in_days)
                            if next_review_in_days is not None else None),
        )
        session.add(row)
        session.commit()
        return row.id
    finally:
        session.close()


def _seed_monitor_run(client_id: str, tenant_id: str, results: list[dict]) -> str:
    from app import db, models

    session = db.SessionLocal()
    try:
        counts = {"PASS": 0, "FAIL": 0, "NOT_APPLICABLE": 0}
        for item in results:
            counts[item.get("outcome", "NOT_APPLICABLE")] = (
                counts.get(item.get("outcome", "NOT_APPLICABLE"), 0) + 1)
        row = models.MonitorRunRecord(
            tenant_id=tenant_id,
            client_id=client_id,
            fingerprint="f" * 64,
            score=50.0,
            counts=json.dumps(counts),
            results=json.dumps(results),
            sources=json.dumps(sorted({r.get("source", "") for r in results})),
            started_at=dt.datetime.now(dt.timezone.utc),
            finished_at=dt.datetime.now(dt.timezone.utc),
        )
        session.add(row)
        session.commit()
        return row.id
    finally:
        session.close()


def _seed_kev(client_id: str, tenant_id: str, cve_id: str = "CVE-2024-0001", *,
              severity: str = "critical", kev: bool = True,
              resolved: bool = False, asset: str = "app.example.ma") -> str:
    from app import db, models

    session = db.SessionLocal()
    try:
        row = models.CveExposureRecord(
            tenant_id=tenant_id,
            client_id=client_id,
            cve_id=cve_id,
            asset=asset,
            matched_on="nginx 1.18",
            severity=severity,
            cvss_score=9.8,
            kev=kev,
            description="remote code execution in the tested component",
            resolved=resolved,
        )
        session.add(row)
        session.commit()
        return row.id
    finally:
        session.close()


def _real_control(framework_id: str = FRAMEWORK_ID, index: int = 0):
    fw = registry.load_framework(framework_id)
    return fw.controls[index]


def _pbc_body(client_id: str, **overrides) -> dict:
    control = _real_control()
    body = {
        "client_id": client_id,
        "framework_id": FRAMEWORK_ID,
        "control_id": control.id,
        "title": "Provide the signed information security policy",
        "description": "Signed PDF plus the approval minute.",
    }
    body.update(overrides)
    return body


# ================================================================ PBC requests
def test_create_pbc_against_a_real_catalogue_control(owner_client):
    email = owner_client.tenant_email
    client_id = _workspace(owner_client, {}, "PBC Workspace %s" % uuid.uuid4().hex[:6])
    control = _real_control()

    created = owner_client.post("/api/auditor/pbc-requests", json=_pbc_body(client_id))
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["control_id"] == control.id
    assert body["framework_id"] == FRAMEWORK_ID
    assert body["status"] == "open"
    assert body["title"].startswith("Provide the signed")
    assert body["created_by_user_id"] == _user_id(email)
    assert body["evidence_count"] == 0

    listed = owner_client.get(f"/api/auditor/pbc-requests?client_id={client_id}")
    assert listed.status_code == 200, listed.text
    assert [r["id"] for r in listed.json()["requests"]] == [body["id"]]


def test_create_pbc_against_a_non_existent_control_is_422(owner_client):
    client_id = _workspace(owner_client, {}, "PBC Bad Control %s" % uuid.uuid4().hex[:6])

    r = owner_client.post("/api/auditor/pbc-requests",
                          json=_pbc_body(client_id, control_id="NOT-A-REAL-CONTROL"))
    assert r.status_code == 422, r.text
    assert "NOT-A-REAL-CONTROL" in r.text


def test_create_pbc_with_unknown_framework_is_422(owner_client):
    client_id = _workspace(owner_client, {}, "PBC Bad FW %s" % uuid.uuid4().hex[:6])
    r = owner_client.post("/api/auditor/pbc-requests",
                          json=_pbc_body(client_id, framework_id="no-such-framework"))
    assert r.status_code == 422, r.text


def test_create_pbc_without_framework_resolves_uniquely(owner_client):
    """A control id that lives in exactly one framework is resolvable on its own."""
    client_id = _workspace(owner_client, {}, "PBC Infer FW %s" % uuid.uuid4().hex[:6])
    control = _real_control()

    r = owner_client.post("/api/auditor/pbc-requests",
                          json=_pbc_body(client_id, framework_id=""))
    assert r.status_code == 201, r.text
    assert r.json()["framework_id"] == FRAMEWORK_ID
    assert r.json()["control_id"] == control.id


def test_pbc_status_transitions_honour_the_literal(owner_client):
    client_id = _workspace(owner_client, {}, "PBC Status %s" % uuid.uuid4().hex[:6])
    pbc_id = owner_client.post("/api/auditor/pbc-requests",
                               json=_pbc_body(client_id)).json()["id"]

    for state in ("evidence_submitted", "in_review", "needs_revision", "accepted"):
        r = owner_client.patch(f"/api/auditor/pbc-requests/{pbc_id}",
                               json={"status": state})
        assert r.status_code == 200, (state, r.text)
        assert r.json()["status"] == state

    bad = owner_client.patch(f"/api/auditor/pbc-requests/{pbc_id}",
                             json={"status": "signed_off_by_email"})
    assert bad.status_code == 422, bad.text


def test_pbc_review_notes_and_due_date_are_persisted(owner_client):
    client_id = _workspace(owner_client, {}, "PBC Notes %s" % uuid.uuid4().hex[:6])
    pbc_id = owner_client.post("/api/auditor/pbc-requests",
                               json=_pbc_body(client_id)).json()["id"]

    r = owner_client.patch(f"/api/auditor/pbc-requests/{pbc_id}", json={
        "status": "needs_revision",
        "review_notes": "The policy is unsigned; send the signed scan.",
        "due_at": "2027-01-15T00:00:00Z",
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["review_notes"].startswith("The policy is unsigned")
    assert body["due_at"].startswith("2027-01-15")
    assert body["updated_at"]


def test_auditor_can_review_but_cannot_reassign(owner_client):
    email = owner_client.tenant_email
    client_id = _workspace(owner_client, {}, "PBC Auditor %s" % uuid.uuid4().hex[:6])
    pbc_id = owner_client.post("/api/auditor/pbc-requests",
                               json=_pbc_body(client_id)).json()["id"]
    _set_workspace_role(email, client_id, "auditor")

    reviewed = owner_client.patch(f"/api/auditor/pbc-requests/{pbc_id}", json={
        "status": "accepted", "review_notes": "Sampled and accepted."})
    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json()["status"] == "accepted"

    # Reassigning is a staffing decision, not a review act.
    reassign = owner_client.patch(f"/api/auditor/pbc-requests/{pbc_id}",
                                  json={"assignee_user_id": _user_id(email)})
    assert reassign.status_code == 403, reassign.text

    # An auditor may not create either: creation is the client's commitment.
    created = owner_client.post("/api/auditor/pbc-requests", json=_pbc_body(client_id))
    assert created.status_code == 403, created.text


def test_employee_cannot_create_a_pbc_request(owner_client):
    email = owner_client.tenant_email
    client_id = _workspace(owner_client, {}, "PBC Employee %s" % uuid.uuid4().hex[:6])
    _set_workspace_role(email, client_id, "employee")

    r = owner_client.post("/api/auditor/pbc-requests", json=_pbc_body(client_id))
    assert r.status_code == 403, r.text


def test_employee_sees_only_requests_assigned_to_them(owner_client):
    email = owner_client.tenant_email
    client_id = _workspace(owner_client, {}, "PBC Mine %s" % uuid.uuid4().hex[:6])
    mine = owner_client.post("/api/auditor/pbc-requests",
                             json=_pbc_body(client_id, title="Mine to answer")).json()["id"]
    owner_client.post("/api/auditor/pbc-requests",
                      json=_pbc_body(client_id, title="Somebody else's"))

    _set_workspace_role(email, client_id, "employee", controls=[_real_control().id])
    listed = owner_client.get(f"/api/auditor/pbc-requests?client_id={client_id}")
    assert listed.status_code == 200, listed.text
    assert listed.json()["viewer_role"] == "employee"
    # Nothing was assigned to this user yet, so nothing is theirs.
    assert listed.json()["count"] == 0

    # Assign the request and it appears.
    from app import db, models

    session = db.SessionLocal()
    try:
        row = session.get(models.PbcRequest, mine)
        row.assignee_user_id = _user_id(email)
        session.commit()
    finally:
        session.close()

    listed_again = owner_client.get(f"/api/auditor/pbc-requests?client_id={client_id}")
    assert [r["id"] for r in listed_again.json()["requests"]] == [mine]


def test_pbc_filters_by_status_framework_and_control(owner_client):
    client_id = _workspace(owner_client, {}, "PBC Filter %s" % uuid.uuid4().hex[:6])
    first = owner_client.post("/api/auditor/pbc-requests",
                              json=_pbc_body(client_id)).json()["id"]
    other_control = _real_control(index=1).id
    second = owner_client.post(
        "/api/auditor/pbc-requests",
        json=_pbc_body(client_id, control_id=other_control, title="Second")).json()["id"]
    owner_client.patch(f"/api/auditor/pbc-requests/{first}", json={"status": "accepted"})

    by_status = owner_client.get(
        f"/api/auditor/pbc-requests?client_id={client_id}&status=accepted")
    assert [r["id"] for r in by_status.json()["requests"]] == [first]

    by_control = owner_client.get(
        f"/api/auditor/pbc-requests?client_id={client_id}&control_id={other_control}")
    assert [r["id"] for r in by_control.json()["requests"]] == [second]

    by_framework = owner_client.get(
        f"/api/auditor/pbc-requests?client_id={client_id}&framework_id={FRAMEWORK_ID}")
    assert by_framework.json()["count"] == 2

    none = owner_client.get(
        f"/api/auditor/pbc-requests?client_id={client_id}&framework_id=soc2")
    assert none.json()["count"] == 0


def test_pbc_is_tenant_isolated(owner_client):
    a_email = owner_client.tenant_email
    a_client = _workspace(owner_client, {}, "PBC Tenant A %s" % uuid.uuid4().hex[:6])
    a_pbc = owner_client.post("/api/auditor/pbc-requests",
                              json=_pbc_body(a_client)).json()["id"]

    b_headers = _register(owner_client, "pbc-b@vendor-b-example.com", "PBC Vendor B")
    b_client = _workspace(owner_client, b_headers, "PBC Tenant B")

    # Tenant B cannot read A's request, nor its workspace at all.
    assert owner_client.get(f"/api/auditor/pbc-requests?client_id={a_client}",
                            headers=b_headers).status_code == 404
    cross = owner_client.patch(f"/api/auditor/pbc-requests/{a_pbc}",
                               headers=b_headers, json={"status": "accepted"})
    assert cross.status_code == 404, cross.text

    b_list = owner_client.get(f"/api/auditor/pbc-requests?client_id={b_client}",
                              headers=b_headers)
    assert b_list.status_code == 200, b_list.text
    assert b_list.json()["count"] == 0
    assert a_email  # keeps the fixture explicit about which tenant owns A


def test_pbc_evidence_returns_the_real_attached_rows(owner_client):
    email = owner_client.tenant_email
    client_id = _workspace(owner_client, {}, "PBC Evidence %s" % uuid.uuid4().hex[:6])
    control = _real_control()
    pbc_id = owner_client.post("/api/auditor/pbc-requests",
                               json=_pbc_body(client_id, control_id=control.id)).json()["id"]

    evidence_id = _seed_evidence(client_id, _tenant_id(email), control.id,
                                 summary="signed ISMS policy v3")
    # Evidence attached to a different control must not leak into this request.
    _seed_evidence(client_id, _tenant_id(email), _real_control(index=2).id,
                   summary="unrelated control")

    r = owner_client.get(f"/api/auditor/pbc-requests/{pbc_id}/evidence")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["count"] == 1
    row = body["evidence"][0]
    assert row["id"] == evidence_id
    assert row["summary"] == "signed ISMS policy v3"
    assert row["sha256"] == "0" * 64
    assert row["review_state"] in {"fresh", "expiring_soon", "expired"}

    listed = owner_client.get(f"/api/auditor/pbc-requests?client_id={client_id}")
    assert listed.json()["requests"][0]["evidence_count"] == 1


# ==================================================================== the binder
def test_audit_binder_is_a_valid_zip_with_a_verifiable_manifest(owner_client):
    email = owner_client.tenant_email
    client_id = _workspace(owner_client, {}, "Binder %s" % uuid.uuid4().hex[:6])
    control = _real_control()
    _seed_evidence(client_id, _tenant_id(email), control.id)
    owner_client.post("/api/auditor/pbc-requests",
                      json=_pbc_body(client_id, control_id=control.id))

    r = owner_client.get(f"/api/auditor/audit-binder?client_id={client_id}")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/zip"
    assert "attachment;" in r.headers["content-disposition"]
    assert ".zip" in r.headers["content-disposition"]
    assert r.headers.get("X-Manifest-Verified") == "true"

    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        names = zf.namelist()
        # Every member name must survive the traversal guard the exporter applies.
        assert export_safety.validate_archive_members(names) == names
        assert "manifest.json" in names
        assert "README.md" in names
        assert "posture.md" in names
        assert "evidence-index.csv" in names

        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["client_slug"]
        listed = {item["path"] for item in manifest["files"]}
        assert listed <= set(names)
        import hashlib
        for item in manifest["files"]:
            assert hashlib.sha256(zf.read(item["path"])).hexdigest() == item["sha256"]

        # The PBC and freshness payloads ride inside the manifest-covered set.
        pbc_doc = json.loads(
            zf.read("observations/auditor-room-pbc-requests.json").decode("utf-8"))
        assert pbc_doc["count"] == 1
        assert pbc_doc["requests"][0]["control_id"] == control.id

        fresh_doc = json.loads(
            zf.read("observations/auditor-room-evidence-freshness.json").decode("utf-8"))
        assert fresh_doc["counts"]["fresh"] + fresh_doc["counts"]["expiring_soon"] \
            + fresh_doc["counts"]["expired"] == 1


def test_audit_binder_is_readable_by_an_auditor_and_refused_for_an_employee(owner_client):
    email = owner_client.tenant_email
    client_id = _workspace(owner_client, {}, "Binder Roles %s" % uuid.uuid4().hex[:6])

    _set_workspace_role(email, client_id, "auditor")
    assert owner_client.get(
        f"/api/auditor/audit-binder?client_id={client_id}").status_code == 200

    _set_workspace_role(email, client_id, "employee")
    denied = owner_client.get(f"/api/auditor/audit-binder?client_id={client_id}")
    assert denied.status_code == 403, denied.text
    assert "auditor" not in email  # fixture clarity


# ========================================================= evidence freshness
def test_freshness_classifies_expired_and_expiring_soon(owner_client):
    email = owner_client.tenant_email
    tenant_id = _tenant_id(email)
    client_id = _workspace(owner_client, {}, "Freshness %s" % uuid.uuid4().hex[:6])
    controls = registry.load_framework(FRAMEWORK_ID).controls

    expired_id = _seed_evidence(client_id, tenant_id, controls[0].id,
                                expires_in_days=-2, summary="expired two days ago")
    soon_id = _seed_evidence(client_id, tenant_id, controls[1].id,
                             expires_in_days=10, summary="expires in ten days")
    fresh_id = _seed_evidence(client_id, tenant_id, controls[2].id,
                              expires_in_days=300, summary="expires next year")

    r = owner_client.get(f"/api/auditor/evidence-freshness?client_id={client_id}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["counts"] == {"fresh": 1, "expiring_soon": 1, "expired": 1}
    assert body["total"] == 3
    states = {row["evidence_id"]: row for row in body["rows"]}
    assert states[expired_id]["state"] == "expired"
    assert states[soon_id]["state"] == "expiring_soon"
    assert states[fresh_id]["state"] == "fresh"
    # Every row declares the basis it was judged on, and none of these was inferred.
    for row in body["rows"]:
        assert row["basis"] == "expires_at"
        assert row["derived"] is False
        assert row["effective_deadline"]

    filtered = owner_client.get(
        f"/api/auditor/evidence-freshness?client_id={client_id}&state=expired")
    assert [row["evidence_id"] for row in filtered.json()["rows"]] == [expired_id]
    # counts describes the whole scope, not the filtered page.
    assert filtered.json()["counts"]["fresh"] == 1


def test_freshness_derives_from_cadence_and_says_so(owner_client):
    """No stored expiry means an inferred one, and the payload must admit that."""
    email = owner_client.tenant_email
    tenant_id = _tenant_id(email)
    client_id = _workspace(owner_client, {}, "Cadence %s" % uuid.uuid4().hex[:6])
    control = _real_control()

    from app import db, models

    now = dt.datetime.now(dt.timezone.utc)
    session = db.SessionLocal()
    try:
        # Collected 100 days ago on a 90-day cadence: inferred expired.
        row = models.EvidenceRecord(
            tenant_id=tenant_id, client_id=client_id, control_id=control.id,
            framework_id=FRAMEWORK_ID, kind="attestation",
            summary="quarterly review that is overdue",
            collected_at=now - dt.timedelta(days=100),
            review_cadence_days=90, expires_at=None, next_review_at=None,
        )
        session.add(row)
        session.commit()
        evidence_id = row.id
    finally:
        session.close()

    r = owner_client.get(f"/api/auditor/evidence-freshness?client_id={client_id}")
    assert r.status_code == 200, r.text
    row = next(x for x in r.json()["rows"] if x["evidence_id"] == evidence_id)
    assert row["state"] == "expired"
    assert row["basis"] == "review_cadence"
    assert row["derived"] is True
    assert row["cadence"] == "quarterly"
    assert row["review_cadence_days"] == 90
    assert "inference" in r.json()["basis_note"]


def test_freshness_prefers_next_review_at_over_cadence(owner_client):
    email = owner_client.tenant_email
    tenant_id = _tenant_id(email)
    client_id = _workspace(owner_client, {}, "NextReview %s" % uuid.uuid4().hex[:6])
    control = _real_control()

    evidence_id = _seed_evidence(client_id, tenant_id, control.id,
                                 expires_in_days=None, cadence_days=30,
                                 next_review_in_days=20,
                                 summary="review scheduled")
    r = owner_client.get(f"/api/auditor/evidence-freshness?client_id={client_id}")
    row = next(x for x in r.json()["rows"] if x["evidence_id"] == evidence_id)
    assert row["basis"] == "next_review_at"
    assert row["state"] == "expiring_soon"
    assert row["derived"] is False


def test_freshness_is_tenant_isolated(owner_client):
    tenant_id = _tenant_id(owner_client.tenant_email)
    a_client = _workspace(owner_client, {}, "Fresh Tenant A %s" % uuid.uuid4().hex[:6])
    _seed_evidence(a_client, tenant_id, _real_control().id)

    b_headers = _register(owner_client, "fresh-b@vendor-b-example.com", "Fresh B")
    assert owner_client.get(f"/api/auditor/evidence-freshness?client_id={a_client}",
                            headers=b_headers).status_code == 404


# ============================================================== remediation
def test_remediation_candidates_come_from_real_monitor_and_kev_rows(owner_client):
    email = owner_client.tenant_email
    tenant_id = _tenant_id(email)
    client_id = _workspace(owner_client, {}, "Remediation %s" % uuid.uuid4().hex[:6])

    _seed_monitor_run(client_id, tenant_id, [
        {"check_id": "tls.certificate.validity", "title": "TLS certificate valid",
         "outcome": "FAIL", "severity": "high", "source": "tls",
         "message": "certificate expires in 5 days",
         "remediation": "Renew the certificate.", "controls": ["A.8.24"]},
        {"check_id": "dns.spf.present", "title": "SPF record present",
         "outcome": "PASS", "severity": "medium", "source": "dns"},
        {"check_id": "http.hsts.present", "title": "HSTS present",
         "outcome": "NOT_APPLICABLE", "severity": "low", "source": "http"},
    ])
    _seed_kev(client_id, tenant_id, "CVE-2024-3094", severity="critical")
    # Not candidates: a KEV that is resolved, and a critical that is not known-exploited.
    _seed_kev(client_id, tenant_id, "CVE-2023-1111", severity="critical",
              resolved=True, asset="resolved.example.ma")
    _seed_kev(client_id, tenant_id, "CVE-2023-2222", severity="high",
              kev=False, asset="nonkev.example.ma")

    r = owner_client.get(f"/api/auditor/remediation-candidates?client_id={client_id}")
    assert r.status_code == 200, r.text
    body = r.json()
    ids = {c["candidate_id"] for c in body["candidates"]}
    assert "monitor:tls.certificate.validity" in ids
    assert "cve:CVE-2024-3094@app.example.ma" in ids
    assert "monitor:dns.spf.present" not in ids
    assert "cve:CVE-2023-1111@resolved.example.ma" not in ids
    assert "cve:CVE-2023-2222@nonkev.example.ma" not in ids
    assert body["count"] == 2
    assert body["by_severity"] == {"high": 1, "critical": 1}

    only_cve = owner_client.get(
        f"/api/auditor/remediation-candidates?client_id={client_id}&kind=cve_exposure")
    assert [c["kind"] for c in only_cve.json()["candidates"]] == ["cve_exposure"]


def test_one_click_remediation_task_is_persisted_with_a_due_date(owner_client):
    email = owner_client.tenant_email
    tenant_id = _tenant_id(email)
    client_id = _workspace(owner_client, {}, "Task %s" % uuid.uuid4().hex[:6])
    _seed_monitor_run(client_id, tenant_id, [
        {"check_id": "tls.certificate.validity", "title": "TLS certificate valid",
         "outcome": "FAIL", "severity": "high", "source": "tls",
         "message": "certificate expires in 5 days",
         "controls": ["A.8.24"]},
    ])

    created = owner_client.post("/api/auditor/remediation-tasks", json={
        "client_id": client_id,
        "source_ref": "monitor:tls.certificate.validity",
        "due_in_days": 5,
    })
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["record"] == "commitment"
    assert body["severity"] == "high"
    assert body["candidate_kind"] == "monitor_check"
    assert body["framework_refs"] == ["A.8.24"]
    expected_due = (dt.date.today() + dt.timedelta(days=5)).isoformat()
    assert body["due_date"] == expected_due
    assert "TLS certificate valid" in body["title"]

    # It really is in the commitments register the rest of the product reads.
    from sqlalchemy import select

    from app import db, models_product as mp

    session = db.SessionLocal()
    try:
        stored = session.get(mp.Commitment, body["id"])
        assert stored is not None
        assert stored.due_date == expected_due
        assert stored.source == "sla"
        assert "Auditor room remediation" in stored.evidence_note
        listed = session.execute(select(mp.Commitment).where(
            mp.Commitment.tenant_id == tenant_id)).scalars().all()
        assert body["id"] in {r.id for r in listed}
    finally:
        session.close()

    tasks = owner_client.get(f"/api/auditor/remediation-tasks?client_id={client_id}")
    assert tasks.status_code == 200, tasks.text
    assert [t["id"] for t in tasks.json()["tasks"]] == [body["id"]]
    assert tasks.json()["tasks"][0]["client_slug"]


def test_remediation_task_from_a_cve_candidate(owner_client):
    email = owner_client.tenant_email
    tenant_id = _tenant_id(email)
    client_id = _workspace(owner_client, {}, "TaskCve %s" % uuid.uuid4().hex[:6])
    _seed_kev(client_id, tenant_id, "CVE-2024-3094", severity="critical")

    created = owner_client.post("/api/auditor/remediation-tasks", json={
        "client_id": client_id,
        "source_ref": "cve:CVE-2024-3094@app.example.ma",
    })
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["candidate_kind"] == "cve_exposure"
    assert body["severity"] == "critical"
    # A critical known-exploited CVE defaults to a 7-day deadline, not 30.
    assert body["due_date"] == (dt.date.today() + dt.timedelta(days=7)).isoformat()


def test_remediation_task_refuses_a_stale_or_invented_candidate(owner_client):
    client_id = _workspace(owner_client, {}, "TaskStale %s" % uuid.uuid4().hex[:6])

    r = owner_client.post("/api/auditor/remediation-tasks", json={
        "client_id": client_id, "source_ref": "monitor:never.observed"})
    assert r.status_code == 422, r.text


def test_remediation_task_is_not_duplicated(owner_client):
    email = owner_client.tenant_email
    tenant_id = _tenant_id(email)
    client_id = _workspace(owner_client, {}, "TaskDupe %s" % uuid.uuid4().hex[:6])
    _seed_kev(client_id, tenant_id, "CVE-2024-3094", severity="critical")
    payload = {"client_id": client_id, "source_ref": "cve:CVE-2024-3094@app.example.ma"}

    assert owner_client.post("/api/auditor/remediation-tasks",
                             json=payload).status_code == 201
    again = owner_client.post("/api/auditor/remediation-tasks", json=payload)
    assert again.status_code == 409, again.text


def test_employee_cannot_create_a_remediation_task(owner_client):
    email = owner_client.tenant_email
    tenant_id = _tenant_id(email)
    client_id = _workspace(owner_client, {}, "TaskEmp %s" % uuid.uuid4().hex[:6])
    _seed_kev(client_id, tenant_id, "CVE-2024-3094")
    _set_workspace_role(email, client_id, "employee", controls=[_real_control().id])

    r = owner_client.post("/api/auditor/remediation-tasks", json={
        "client_id": client_id, "source_ref": "cve:CVE-2024-3094@app.example.ma"})
    assert r.status_code == 403, r.text


# ================================================================== audit trail
def test_auditor_mutations_are_audited_and_the_chain_verifies(owner_client):
    from sqlalchemy import select

    from app import audit_chain, db, models

    email = owner_client.tenant_email
    client_id = _workspace(owner_client, {}, "AuditRoom %s" % uuid.uuid4().hex[:6])
    pbc_id = owner_client.post("/api/auditor/pbc-requests",
                               json=_pbc_body(client_id)).json()["id"]
    owner_client.patch(f"/api/auditor/pbc-requests/{pbc_id}",
                       json={"status": "in_review"})
    owner_client.get(f"/api/auditor/audit-binder?client_id={client_id}")

    session = db.SessionLocal()
    try:
        user = session.execute(
            select(models.User).where(models.User.email == email)).scalar_one()
        actions = {r.action for r in session.execute(select(models.AuditLog).where(
            models.AuditLog.tenant_id == user.tenant_id)).scalars().all()}
        assert {"auditor.pbc.create", "auditor.pbc.status",
                "auditor.binder.export"} <= actions
        result = audit_chain.verify_tenant_chain(session, models, user.tenant_id)
        assert result["ok"] is True, result
    finally:
        session.close()
