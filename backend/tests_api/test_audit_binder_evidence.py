"""The audit binder must contain evidence FILES, not only an index of them.

WHY THIS TEST EXISTS
`GET /audit-binder` shipped an `evidence-index.csv` listing ids, hashes and summaries. An
auditor receiving that could see evidence existed but could not read it -- which defeats the
purpose of a binder. Worse, nothing failed: the ZIP was valid, the manifest verified, and the
gap was invisible unless you opened it and looked for the documents.

It also covers the two ways this can go wrong quietly:
  * a stored artifact whose bytes no longer match the recorded digest (the binder must SAY so,
    not ship the file as if it were verified);
  * an artifact missing from the store (the binder must list the gap, not abort the delivery).
"""

from __future__ import annotations

import hashlib
import io
import sys
import zipfile
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


def _client():
    """A real Client for -- the dossier builds posture text from these fields."""
    from compliance_os.dossier import Client

    return Client(
        slug="acme", legal_name="Acme SARL", sector="technology", headcount="40",
        hosting_region="eu-west-3", hosting_country="France",
    )


def _register(c: TestClient, email: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": "Binder Co SARL", "email": email,
        "password": "averylongpassword123",
    })
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _workspace(email: str) -> str:
    from app import db as _db
    from app import models

    s = _db.SessionLocal()
    try:
        tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
        rec = models.ClientRecord(
            tenant_id=tenant.id,
            slug="binder-" + email.split("@")[0].replace(".", "-")[:20],
            legal_name="Binder Co SARL",
        )
        s.add(rec)
        s.commit()
        return rec.id
    finally:
        s.close()


def _upload_evidence(c: TestClient, h: dict, client_id: str, payload: bytes, name: str) -> dict:
    r = c.post(
        "/api/clients/%s/evidence/upload" % client_id,
        headers=h,
        data={"summary": "Binder fixture"},
        files={"file": (name, payload, "text/plain")},
    )
    assert r.status_code in (200, 201), r.text
    return r.json()


def test_binder_contains_the_actual_evidence_bytes():
    """The document an auditor opens must be the document that was stored."""
    with TestClient(app) as c:
        h = _register(c, "binder-a@acme.ma")
        ws = _workspace("binder-a@acme.ma")
        payload = b"backup-policy-v3: nightly, encrypted, 35-day retention\n"
        rec = _upload_evidence(c, h, ws, payload, "backup-policy.txt")

        r = c.get("/api/auditor/audit-binder?client_id=" + ws, headers=h)
        assert r.status_code == 200, r.text

        zf = zipfile.ZipFile(io.BytesIO(r.content))
        names = zf.namelist()
        evidence_members = [n for n in names if n.startswith("evidence/") and n.endswith(".txt")]
        assert evidence_members, (
            "the binder contains no evidence files; members were: %r" % names[:30]
        )

        member = evidence_members[0]
        assert zf.read(member) == payload, (
            "the archived bytes differ from the stored bytes -- the binder is fabricating content"
        )
        # The index must still be present: the files complement it, they do not replace it.
        assert "evidence-index.csv" in names

        # The manifest must cover the new member, or the binder is unverifiable where it
        # matters most.
        manifest = zf.read("manifest.json").decode()
        assert member in manifest, "manifest does not cover %s" % member
        assert hashlib.sha256(payload).hexdigest()[:16] in manifest or rec.get("sha256", "")[:16] in manifest


def test_binder_records_a_digest_mismatch_instead_of_hiding_it():
    """Stored bytes that disagree with the record are a finding, not a formatting detail."""
    from compliance_os import dossier
    good = b"original-bytes"
    wrong_declared = hashlib.sha256(b"something-else").hexdigest()

    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        path = dossier.build_dossier(
            client=_client(), scores=[], control_rows=[], evidence_rows=[],
            attachments=[{
                "evidence_id": "ev-2", "name": "policy.txt",
                "sha256": wrong_declared, "data": good,
            }],
            output_path=Path(tmp) / "d.zip",
        )
        zf = zipfile.ZipFile(path)
        assert "evidence/INTEGRITY-WARNINGS.json" in zf.namelist(), (
            "a digest mismatch must be reported, not silently shipped"
        )
        warn = zf.read("evidence/INTEGRITY-WARNINGS.json").decode()
        assert "ev-2" in warn
        assert wrong_declared in warn


def test_binder_flattens_path_traversal_in_evidence_names():
    """An upload filename is user-influenced; a ZIP member must not escape the extract dir."""
    import tempfile

    from compliance_os import dossier

    class _Client:
        slug = "acme"
        legal_name = "Acme SARL"
        country = "MA"
        sector = ""

    with tempfile.TemporaryDirectory() as tmp:
        path = dossier.build_dossier(
            client=_client(), scores=[], control_rows=[], evidence_rows=[],
            attachments=[{
                "evidence_id": "ev-3",
                "name": "../../etc/passwd",
                "sha256": "",
                "data": b"x",
            }],
            output_path=Path(tmp) / "d.zip",
        )
        names = zipfile.ZipFile(path).namelist()
        assert not any(".." in n for n in names), names
        assert any(n.endswith("passwd") for n in names), names


def test_binder_lists_artifacts_missing_from_the_store():
    """A store outage must produce a visible gap, not a failed audit delivery."""
    with TestClient(app) as c:
        h = _register(c, "binder-b@acme.ma")
        ws = _workspace("binder-b@acme.ma")

        # A row whose artifact_key points at nothing: the store cannot return it.
        from app import db as _db
        from app import models

        s = _db.SessionLocal()
        try:
            tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
            s.add(models.EvidenceRecord(
                tenant_id=tenant.id, client_id=ws, control_id="A.5.2",
                kind="document", summary="points at a missing object",
                artifact_key="evidence/does/not/exist.txt",
                artifact_sha256="0" * 64,
            ))
            s.commit()
        finally:
            s.close()

        r = c.get("/api/auditor/audit-binder?client_id=" + ws, headers=h)
        assert r.status_code == 200, (
            "a missing object must not abort the binder: %s" % r.text
        )
        names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
        assert any("evidence-fetch-failures" in n for n in names), (
            "the gap must be recorded in the binder; members: %r" % names[:30]
        )
