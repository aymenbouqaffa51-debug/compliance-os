"""2e gated trust documents + 2f branded PDFs.

THE TWO THINGS THAT MUST NOT REGRESS
1. A public listing must never leak a file location. Asserted by scanning the serialised JSON for
   the storage key, not merely by "the field is not in the schema" -- a future refactor could add
   it back and only a byte-level check would notice.
2. An approval must stop working when it expires or is revoked. Asserted on the DOWNLOAD call,
   because checking only at claim time would leave live cookies working indefinitely.
"""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

import datetime as _dt  # noqa: E402
import hashlib  # noqa: E402

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

PW = "averylongpassword123"
NDA = "Mutual NDA v1: the recipient shall not disclose..."
NDA_SHA = hashlib.sha256(NDA.encode()).hexdigest()


def _client() -> TestClient:
    return TestClient(app, base_url="https://testserver")


def _register(c: TestClient, email: str, tenant: str) -> dict:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": PW,
    })
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _workspace(c: TestClient, h: dict, name: str, slug: str) -> str:
    r = c.post("/api/clients", headers=h, json={"legal_name": name})
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


def _make_doc(tenant_id: str, client_id: str, storage_key: str = "secret/key.pdf",
              published: bool = True) -> str:
    """Create a trust document row directly (there is no public create endpoint by design:
    publishing a document is a deliberate operator act, not an API convenience)."""
    from app import db as _db
    from app import models_workflows

    s = _db.SessionLocal()
    try:
        doc = models_workflows.TrustDocument(
            tenant_id=tenant_id, client_id=client_id,
            doc_type="assessment_summary", title="Security assessment summary 2026",
            scope="External web application", document_date="2026-01-15",
            storage_key=storage_key, gated=True, published=published,
        )
        s.add(doc)
        s.commit()
        return doc.id
    finally:
        s.close()


# ============================================================ 2e public listing

def test_public_listing_never_serialises_the_storage_key():
    """The listing must contain metadata only -- no file location, anywhere in the bytes."""
    with _client() as c:
        h = _register(c, "td-a@acme.ma", "TD Co")
        ws = _workspace(c, h, "TD Client", "td-client")
        me = c.get("/api/auth/me", headers=h).json()
        _make_doc(me["tenant_id"], ws, storage_key="VERY/SECRET/KEY.pdf")

        r = c.get("/api/trust/whatever/td-client/documents")
        assert r.status_code == 200, r.text
        body = r.text
        assert "Security assessment summary 2026" in body, body
        # The whole point: the key must appear NOWHERE in the response.
        assert "VERY/SECRET/KEY.pdf" not in body, "storage key leaked into the public listing"
        assert "storage_key" not in body


def test_unpublished_document_is_not_listed():
    with _client() as c:
        h = _register(c, "td-b@acme.ma", "TD B Co")
        ws = _workspace(c, h, "TD B Client", "td-b")
        me = c.get("/api/auth/me", headers=h).json()
        _make_doc(me["tenant_id"], ws, published=False)
        body = c.get("/api/trust/x/td-b/documents").text
        assert "Security assessment summary 2026" not in body


# ====================================================== 2e request + NDA gate

def test_request_requires_nda_acceptance():
    with _client() as c:
        h = _register(c, "td-c@acme.ma", "TD C Co")
        ws = _workspace(c, h, "TD C Client", "td-c")
        me = c.get("/api/auth/me", headers=h).json()
        did = _make_doc(me["tenant_id"], ws)

        r = c.post("/api/trust/documents/%s/request" % did, json={
            "name": "Buyer", "work_email": "buyer@corp.ma", "company": "Corp",
            "nda_accepted": False, "nda_version_hash": NDA_SHA,
        })
        assert r.status_code == 400, r.text
        assert "NDA" in r.text


def test_request_requires_a_real_nda_hash():
    """An empty hash would record "accepted an NDA we cannot identify" -- worse than none."""
    with _client() as c:
        h = _register(c, "td-d@acme.ma", "TD D Co")
        ws = _workspace(c, h, "TD D Client", "td-d")
        me = c.get("/api/auth/me", headers=h).json()
        did = _make_doc(me["tenant_id"], ws)
        r = c.post("/api/trust/documents/%s/request" % did, json={
            "name": "Buyer", "work_email": "b@corp.ma", "company": "Corp",
            "nda_accepted": True, "nda_version_hash": "",
        })
        assert r.status_code == 400, r.text


def test_request_creates_pending_and_queues_reviewer_notification():
    from app import db as _db
    from app import models_workflows

    with _client() as c:
        h = _register(c, "td-e@acme.ma", "TD E Co")
        ws = _workspace(c, h, "TD E Client", "td-e")
        me = c.get("/api/auth/me", headers=h).json()
        did = _make_doc(me["tenant_id"], ws)

        r = c.post("/api/trust/documents/%s/request" % did, json={
            "name": "Buyer", "work_email": "Buyer@Corp.MA", "company": "Corp",
            "nda_accepted": True, "nda_version_hash": NDA_SHA,
        })
        assert r.status_code == 201, r.text
        rid = r.json()["id"]
        assert r.json()["status"] == "pending"

    s = _db.SessionLocal()
    try:
        row = s.get(models_workflows.TrustDocumentRequest, rid)
        assert row.nda_accepted is True
        assert row.requester_email == "buyer@corp.ma", "email must be normalised"
        assert row.nda_version_hash == NDA_SHA
        # A request nobody is told about sits pending until the buyer gives up.
        queued = s.query(models_workflows.NotificationOutbox).filter_by(
            kind="trust_document_request"
        ).all()
        assert len(queued) == 1, queued
    finally:
        s.close()


# ============================================ 2e approval, expiry, revocation

def _approve_and_claim(c, h, ws, rid, hours=24):
    ap = c.post("/api/trust/clients/%s/document-requests/%s/approve" % (ws, rid),
                headers=h, json={"expires_in_hours": hours})
    assert ap.status_code == 200, ap.text
    cl = c.post("/api/trust/document-requests/%s/claim" % rid)
    assert cl.status_code == 200, cl.text
    return ap.json()


def test_approved_request_can_download_after_claim():
    """The cookie path works end to end, and nothing secret is in the URL."""
    from app import db as _db
    from app import models_workflows, storage

    with _client() as c:
        h = _register(c, "td-f@acme.ma", "TD F Co")
        ws = _workspace(c, h, "TD F Client", "td-f")
        me = c.get("/api/auth/me", headers=h).json()

        # Store a real artefact so _serve has bytes to return.
        stored = storage.store_upload(
            tenant_id=me["tenant_id"], client_id=ws,
            filename="summary.pdf", stream=io.BytesIO(b"%PDF-1.4 fake"),
            declared_size=len(b"%PDF-1.4 fake"),
        )
        did = _make_doc(me["tenant_id"], ws, storage_key=stored.key)

        rid = c.post("/api/trust/documents/%s/request" % did, json={
            "name": "B", "work_email": "b@corp.ma", "company": "C",
            "nda_accepted": True, "nda_version_hash": NDA_SHA,
        }).json()["id"]

        _approve_and_claim(c, h, ws, rid)
        dl = c.post("/api/trust/documents/%s/download" % did)
        assert dl.status_code == 200, dl.text
        assert dl.content.startswith(b"%PDF")

    s = _db.SessionLocal()
    try:
        row = s.get(models_workflows.TrustDocumentRequest, rid)
        assert row.download_count == 1
        assert row.first_downloaded_at, "a disclosure event must be dated"
    finally:
        s.close()


def test_expired_approval_cannot_claim():
    from app import db as _db
    from app import models_workflows

    with _client() as c:
        h = _register(c, "td-g@acme.ma", "TD G Co")
        ws = _workspace(c, h, "TD G Client", "td-g")
        me = c.get("/api/auth/me", headers=h).json()
        did = _make_doc(me["tenant_id"], ws)
        rid = c.post("/api/trust/documents/%s/request" % did, json={
            "name": "B", "work_email": "b@corp.ma", "company": "C",
            "nda_accepted": True, "nda_version_hash": NDA_SHA,
        }).json()["id"]
        _approve_and_claim(c, h, ws, rid)

        # Push expiry into the past.
        s = _db.SessionLocal()
        try:
            row = s.get(models_workflows.TrustDocumentRequest, rid)
            row.expires_at = (
                _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(hours=1)
            ).isoformat()[:40]
            s.commit()
        finally:
            s.close()

        dl = c.post("/api/trust/documents/%s/download" % did)
        assert dl.status_code == 403, dl.text


def test_revoked_request_cannot_download_even_with_a_live_cookie():
    """Revocation must take effect on the NEXT download, not only on new claims."""
    from app import db as _db
    from app import models_workflows, storage

    with _client() as c:
        h = _register(c, "td-h@acme.ma", "TD H Co")
        ws = _workspace(c, h, "TD H Client", "td-h")
        me = c.get("/api/auth/me", headers=h).json()
        stored = storage.store_upload(
            tenant_id=me["tenant_id"], client_id=ws,
            filename="s.pdf", stream=io.BytesIO(b"%PDF-1.4 x"),
            declared_size=len(b"%PDF-1.4 x"),
        )
        did = _make_doc(me["tenant_id"], ws, storage_key=stored.key)
        rid = c.post("/api/trust/documents/%s/request" % did, json={
            "name": "B", "work_email": "b@corp.ma", "company": "C",
            "nda_accepted": True, "nda_version_hash": NDA_SHA,
        }).json()["id"]
        _approve_and_claim(c, h, ws, rid)
        assert c.post("/api/trust/documents/%s/download" % did).status_code == 200

        s = _db.SessionLocal()
        try:
            s.get(models_workflows.TrustDocumentRequest, rid).status = "revoked"
            s.commit()
        finally:
            s.close()

        assert c.post("/api/trust/documents/%s/download" % did).status_code == 403, (
            "a revoked approval must stop an existing cookie working"
        )


def test_download_without_claim_is_401():
    with _client() as c:
        h = _register(c, "td-i@acme.ma", "TD I Co")
        ws = _workspace(c, h, "TD I Client", "td-i")
        me = c.get("/api/auth/me", headers=h).json()
        did = _make_doc(me["tenant_id"], ws)
        r = c.post("/api/trust/documents/%s/download" % did)
        assert r.status_code == 401, r.text


def test_cross_tenant_cannot_list_or_approve_requests():
    with _client() as c:
        h = _register(c, "td-j@acme.ma", "TD J Co")
        ws = _workspace(c, h, "TD J Client", "td-j")
        me = c.get("/api/auth/me", headers=h).json()
        did = _make_doc(me["tenant_id"], ws)
        rid = c.post("/api/trust/documents/%s/request" % did, json={
            "name": "B", "work_email": "b@corp.ma", "company": "C",
            "nda_accepted": True, "nda_version_hash": NDA_SHA,
        }).json()["id"]

        with _client() as c2:
            h2 = _register(c2, "td-k@acme.ma", "TD K Co")
            ws2 = _workspace(c2, h2, "TD K Client", "td-k")
            assert c2.get("/api/trust/clients/%s/document-requests" % ws, headers=h2).status_code == 404
            assert c2.post(
                "/api/trust/clients/%s/document-requests/%s/approve" % (ws2, rid),
                headers=h2, json={"expires_in_hours": 5},
            ).status_code == 404


# ================================================================== 2f PDFs

def test_three_pdfs_parse_and_contain_the_client_name():
    """pypdf must parse every PDF, and the client name must appear."""
    from app import pdf_report
    from pypdf import PdfReader

    grc = pdf_report.grc_report(
        "Acme & Fils SARL",
        [{"framework": "iso-27001-2022", "implemented": 3, "total": 10, "readiness_pct": 30}],
        [{"control": "A.5.1", "framework": "iso", "state": "gap", "severity": "high"}],
    )
    text = "".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(grc)).pages)
    assert "Acme" in text
    # The ampersand proves the escaping works: an unescaped '&' makes reportlab raise.
    assert "Fils" in text
    assert "not a certification" in text.lower(), (
        "the report must never read as a compliance claim"
    )


def test_pentest_pdf_preserves_suggested_control_label():
    from app import pdf_report
    from pypdf import PdfReader

    pdf = pdf_report.assessment_report(
        "Acme",
        {"name": "Q1", "scope": "app.acme.ma", "methodology": "OWASP WSTG",
         "authorization_confirmed": True, "authorization_confirmed_at": "2026-01-01",
         "confirmed_by": "ciso@acme.ma"},
        [{"title": "Reflected XSS", "severity": "high", "cvss": "6.1",
          "cwe": "CWE-79", "endpoint": "/search?q=", "remediation": "encode output",
          "controls": [{"control": "A.8.28", "status": "suggested"}]}],
    )
    text = "".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf)).pages)
    assert "suggested" in text.lower(), "a suggested mapping must not print as confirmed"
    assert "authorization" in text.lower()


def test_pentest_pdf_says_not_confirmed_when_it_is_not():
    """A report must not imply authorization it cannot demonstrate."""
    from app import pdf_report
    from pypdf import PdfReader

    pdf = pdf_report.assessment_report(
        "Acme", {"name": "Q1", "authorization_confirmed": False}, []
    )
    text = "".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf)).pages)
    assert "NOT CONFIRMED" in text


def test_binder_zip_contains_manifest_and_three_pdfs():
    from app import pdf_report

    grc = pdf_report.grc_report("Acme", [], [])
    pt = pdf_report.assessment_report("Acme", {}, [])
    cover = pdf_report.binder_cover("Acme", [("a.pdf", "pdf", "")])
    zbytes, manifest_hash = pdf_report.build_zip(
        [("01-grc.pdf", grc), ("02-assessment.pdf", pt), ("03-cover.pdf", cover)]
    )
    assert len(manifest_hash) == 64
    with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
        names = zf.namelist()
        assert "MANIFEST.sha256" in names, names
        pdfs = [n for n in names if n.endswith(".pdf")]
        assert len(pdfs) == 3, names
        manifest = zf.read("MANIFEST.sha256").decode()
        # Every listed hash must match the bytes actually stored.
        for line in manifest.strip().splitlines():
            digest, name = line.split("  ", 1)
            assert hashlib.sha256(zf.read(name)).hexdigest() == digest, name


def test_audit_binder_endpoint_returns_a_valid_zip():
    from pypdf import PdfReader

    with _client() as c:
        h = _register(c, "bind-a@acme.ma", "Bind Co")
        ws = _workspace(c, h, "Bind Client SARL", "bind-client")
        r = c.get("/api/clients/%s/audit-binder.zip" % ws, headers=h)
        assert r.status_code == 200, r.text
        assert r.headers["content-type"] == "application/zip"
        assert len(r.headers.get("X-Manifest-SHA256", "")) == 64

        with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
            assert "MANIFEST.sha256" in zf.namelist()
            pdfs = [n for n in zf.namelist() if n.endswith(".pdf")]
            assert len(pdfs) == 3, pdfs
            for name in pdfs:
                # Every embedded PDF must actually parse -- a ZIP of broken files is worse
                # than no binder, because the client only discovers it in front of an auditor.
                PdfReader(io.BytesIO(zf.read(name)))


def test_audit_binder_is_tenant_scoped():
    with _client() as c:
        h = _register(c, "bind-b@acme.ma", "Bind B Co")
        ws = _workspace(c, h, "Bind B Client", "bind-b")
        with _client() as c2:
            h2 = _register(c2, "bind-c@acme.ma", "Bind C Co")
            r = c2.get("/api/clients/%s/audit-binder.zip" % ws, headers=h2)
            assert r.status_code == 404, r.text
