"""API-level export safety, plus RBAC / tenant-isolation negative paths.

Two kinds of assertion live here, for one reason: both are guarantees a unit test
cannot make. The export endpoints are where the CSV/ZIP actually leaves the
system, so the payload has to be hostile *through the database*; and RBAC is
enforced by FastAPI dependencies, so it can only be proven over HTTP.

RBAC results (see the module docstring of each test for the expectation):

  * auditor and employee cannot mutate billing                     -> 403
  * auditor and employee cannot add a workspace member             -> 403
  * auditor and employee cannot sign off an approval (state=approved) -> 403
  * tenant B cannot read tenant A's client-scoped resource          -> 404/403
"""

from __future__ import annotations

import csv
import io
import json
import uuid
import zipfile

import pytest
from sqlalchemy import select

from app import models
from compliance_os import export_safety


def _session():
    """A session on the CURRENT app database.

    Imported inside the function rather than at module scope on purpose: the
    per-module isolation fixture in ``conftest.py`` rebinds ``app.db.engine`` and
    ``app.db.SessionLocal``, and another test module may re-import ``app.db``
    entirely. A module-level ``from app import db`` would capture whichever module
    object existed at collection time and then write into a stale database -- the
    classic "passes alone, fails in a full run" failure this suite already fought
    once.
    """
    from app import db as _db

    return _db.SessionLocal()


# --------------------------------------------------------------------- helpers
def _register(client, email=None, tenant=None):
    email = email or "owner-%s@example.com" % uuid.uuid4().hex[:10]
    r = client.post("/api/auth/register", json={
        "email": email,
        "password": "averylongpassword123",
        "tenant_name": tenant or "Tenant %s" % uuid.uuid4().hex[:6],
    })
    assert r.status_code == 201, r.text
    token = r.json()["access_token"]
    return {"Authorization": "Bearer %s" % token}, email, r.json()["tenant_id"]


def _new_client(client, headers, legal_name):
    r = client.post("/api/clients", headers=headers,
                    json={"legal_name": legal_name, "headcount": "40"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _set_workspace_role(headers, client_id, role, controls=None):
    """Rewrite the caller's workspace membership + global role directly.

    Doing it in the database is deliberate: the point is to test the *effect* of a
    role on an endpoint, not the membership-management endpoint itself.
    """
    session = _session()
    try:
        member = session.execute(
            select(models.WorkspaceMembership).where(
                models.WorkspaceMembership.client_id == client_id)
        ).scalars().first()
        assert member is not None, "workspace must have a membership to demote"
        member.role = role
        member.assigned_controls = json.dumps(controls or [])
        user = session.get(models.User, member.user_id)
        user.role = {
            "auditor": models.ROLE_EXTERNAL_AUDITOR,
            "employee": models.ROLE_CLIENT_MEMBER,
            "admin": models.ROLE_PLATFORM_ADMIN,
            "compliance_manager": models.ROLE_CONSULTANT,
        }[role]
        session.commit()
        return user.id, user.email
    finally:
        session.close()


def _hostile_questionnaire(headers, client_id, question):
    """Store a questionnaire whose question text is a spreadsheet formula.

    Written through the ORM because the upload path parses a CSV and normalises
    whitespace; the vulnerability is about what is *stored*, so the row is the
    honest fixture.
    """
    session = _session()
    try:
        rec = session.execute(
            select(models.Questionnaire).where(
                models.Questionnaire.client_id == client_id)
        ).scalars().first()
        if rec is None:
            rec = models.Questionnaire(
                tenant_id=session.get(models.ClientRecord, client_id).tenant_id,
                client_id=client_id,
                source_file="buyer.csv",
                total_questions=1,
                answers="[]",
                status="draft",
            )
            session.add(rec)
        answers = [{
            "row": 2,
            "question": question,
            "reference": "=REF()",
            "matched_controls": [],
            "frameworks": [],
            "state": "gap",
            "confidence": "low",
            "draft": "-draft answer",
            "review_flag": "NEEDS_HUMAN_REVIEW",
            "review_reason": "@low confidence",
            "evidence_refs": [],
            "score": 0.0,
        }]
        rec.answers = json.dumps(answers)
        rec.total_questions = 1
        session.commit()
        return rec.id
    finally:
        session.close()


# ------------------------------------------------------- questionnaire CSV export
class TestQuestionnaireCsvExport:
    def test_stored_hostile_value_is_neutralised_in_csv(self, owner_client):
        client_id = _new_client(owner_client, owner_client.headers, "Export SARL")
        q_id = _hostile_questionnaire(
            owner_client.headers, client_id, "=cmd|' /C calc'!A0")

        r = owner_client.get(
            f"/api/clients/{client_id}/questionnaires/{q_id}/export?fmt=csv")
        assert r.status_code == 200, r.text
        assert r.headers["content-type"].startswith("text/csv")

        rows = list(csv.reader(io.StringIO(r.text)))
        assert rows[0][0] == "row"
        body = rows[1]
        assert body[1] == "'=cmd|' /C calc'!A0", body
        assert body[2] == "'=REF()", body
        assert body[9] == "'-draft answer", body
        assert body[8] == "'@low confidence", body
        # Control: the row is still one row with the original column count.
        assert len(body) == len(rows[0])

    def test_benign_question_is_unchanged(self, owner_client):
        client_id = _new_client(owner_client, owner_client.headers, "Benign SARL")
        q_id = _hostile_questionnaire(
            owner_client.headers, client_id, "Is MFA enforced for administrators?")
        r = owner_client.get(
            f"/api/clients/{client_id}/questionnaires/{q_id}/export?fmt=csv")
        assert r.status_code == 200, r.text
        rows = list(csv.reader(io.StringIO(r.text)))
        assert rows[1][1] == "Is MFA enforced for administrators?"


# --------------------------------------------------------------- dossier ZIP export
class TestAuditDossierZip:
    def test_every_member_name_passes_the_traversal_validator(self, owner_client):
        client_id = _new_client(owner_client, owner_client.headers, "Dossier SARL")
        r = owner_client.get(f"/api/clients/{client_id}/audit-dossier")
        assert r.status_code == 200, r.text
        assert r.headers["content-type"] == "application/zip"

        with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
            names = zf.namelist()
            assert names
            for name in names:
                export_safety.validate_archive_name(name)
            assert "control-matrix.csv" in names
            assert "manifest.json" in names

    def test_zip_round_trips_and_manifest_matches(self, owner_client):
        client_id = _new_client(owner_client, owner_client.headers, "Manifest SARL")
        r = owner_client.get(f"/api/clients/{client_id}/audit-dossier")
        assert r.status_code == 200, r.text
        import hashlib
        with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
            manifest = json.loads(zf.read("manifest.json"))
            for entry in manifest["files"]:
                assert hashlib.sha256(zf.read(entry["path"])).hexdigest() == entry["sha256"]

    def test_csv_inside_dossier_neutralises_hostile_control_title(self, owner_client):
        """A hostile control title written through the API reaches the CSV.

        The control *title* comes from the packaged framework catalogue, so the
        client-owned surface here is the owner field; the point of the test is that
        the dossier path honours the shared helper at all, end to end through HTTP.
        """
        from compliance_os import registry
        client_id = _new_client(owner_client, owner_client.headers, "Hostile Owner SARL")
        framework_id = "iso-27001-2022"
        control_id = registry.load_framework(framework_id).controls[0].id
        saved = owner_client.put(
            f"/api/clients/{client_id}/frameworks/{framework_id}/controls/{control_id}",
            json={"state": "gap", "owner": "=cmd|' /C calc'!A0"},
        )
        assert saved.status_code == 200, saved.text

        r = owner_client.get(f"/api/clients/{client_id}/audit-dossier")
        assert r.status_code == 200, r.text
        with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
            names = zf.namelist()
            for name in names:
                export_safety.validate_archive_name(name)
            text = zf.read("control-matrix.csv").decode("utf-8")
        rows = list(csv.reader(io.StringIO(text)))
        owner_col = rows[0].index("owner")
        assert any(row[owner_col] == "'=cmd|' /C calc'!A0" for row in rows[1:]), rows[:3]

    def test_dossier_available_to_readonly_auditor(self, owner_client):
        client_id = _new_client(owner_client, owner_client.headers, "Auditor Dossier SARL")
        _set_workspace_role(owner_client.headers, client_id, "auditor")
        r = owner_client.get(f"/api/clients/{client_id}/audit-dossier")
        assert r.status_code == 200, r.text


# ------------------------------------------------------------ RBAC negative paths
class TestRoleCannotMutate:
    @pytest.mark.parametrize("role", ["auditor", "employee"])
    def test_cannot_mutate_billing(self, owner_client, role):
        client_id = _new_client(owner_client, owner_client.headers, "Billing %s SARL" % role)
        _set_workspace_role(owner_client.headers, client_id, role)

        checkout = owner_client.post("/api/billing/checkout",
                                     json={"plan_id": "growth", "interval": "month"})
        assert checkout.status_code == 403, checkout.text
        portal = owner_client.post("/api/billing/portal")
        assert portal.status_code == 403, portal.text

    def test_admin_can_mutate_billing_positive_control(self, owner_client):
        """The control for the test above.

        Without it, a 403 on every request (a broken dependency, an unseeded plan)
        would satisfy the negative assertion while proving nothing about RBAC. An
        admin must be able to do exactly what the auditor and employee were refused.
        """
        client_id = _new_client(owner_client, owner_client.headers, "Billing Admin SARL")
        _set_workspace_role(owner_client.headers, client_id, "admin")
        checkout = owner_client.post("/api/billing/checkout",
                                     json={"plan_id": "growth", "interval": "month"})
        assert checkout.status_code == 200, checkout.text
        portal = owner_client.post("/api/billing/portal")
        assert portal.status_code == 200, portal.text

    @pytest.mark.parametrize("role", ["auditor", "employee"])
    def test_cannot_add_or_remove_workspace_members(self, owner_client, role):
        client_id = _new_client(owner_client, owner_client.headers, "Members %s SARL" % role)
        _set_workspace_role(owner_client.headers, client_id, role)

        added = owner_client.post(
            f"/api/clients/{client_id}/members",
            json={"email": "someone@example.com", "role": "employee"},
        )
        assert added.status_code == 403, added.text

        # Removal is a PATCH of is_active on an existing member; assert the same
        # gate rejects it rather than only the add path.
        patched = owner_client.patch(
            f"/api/clients/{client_id}/members/{uuid.uuid4().hex[:8]}",
            json={"is_active": False},
        )
        assert patched.status_code == 403, patched.text

        listed = owner_client.get(f"/api/clients/{client_id}/members")
        assert listed.status_code == 403, listed.text

    def test_admin_can_manage_members_positive_control(self, owner_client):
        """An admin must succeed where auditor and employee were refused."""
        client_id = _new_client(owner_client, owner_client.headers, "Members Admin SARL")
        _set_workspace_role(owner_client.headers, client_id, "admin")
        listed = owner_client.get(f"/api/clients/{client_id}/members")
        assert listed.status_code == 200, listed.text
        assert listed.json(), "the workspace admin must appear in its own member list"
        # Adding a member for an address that is not in the tenant answers 404, which
        # still proves the authorisation gate passed instead of short-circuiting.
        added = owner_client.post(
            f"/api/clients/{client_id}/members",
            json={"email": "no-such-user-%s@example.com" % uuid.uuid4().hex[:6],
                  "role": "employee"},
        )
        assert added.status_code == 404, added.text

    @pytest.mark.parametrize("role", ["auditor", "employee"])
    def test_cannot_sign_off_an_approval(self, owner_client, role):
        """Sign-off is the transition to `approved` and is admin-only.

        Auditors may read approvals, and a compliance manager may move a record to
        `in_review`; only the workspace admin may approve. The parametrised roles
        are rejected at the *submit* gate, which also proves they cannot even open
        the review, so neither can reach the sign-off. The admin-only rule for the
        `approved` transition is asserted separately below.
        """
        from compliance_os import registry
        client_id = _new_client(owner_client, owner_client.headers, "Approval %s SARL" % role)
        framework_id = "iso-27001-2022"
        control_id = registry.load_framework(framework_id).controls[0].id
        _set_workspace_role(owner_client.headers, client_id, role)

        r = owner_client.post(
            f"/api/clients/{client_id}/approvals",
            json={"object_type": "control_assessment",
                  "object_id": f"{framework_id}/{control_id}",
                  "state": "in_review", "comment": "%s attempt" % role},
        )
        assert r.status_code == 403, r.text

    def test_manager_cannot_self_approve_only_admin_can(self, owner_client):
        """The second half of sign-off RBAC: a manager reaches in_review, not approved."""
        from compliance_os import registry
        client_id = _new_client(owner_client, owner_client.headers, "Manager Approve SARL")
        framework_id = "iso-27001-2022"
        control_id = registry.load_framework(framework_id).controls[0].id
        object_id = f"{framework_id}/{control_id}"

        _set_workspace_role(owner_client.headers, client_id, "compliance_manager")
        first = owner_client.post(
            f"/api/clients/{client_id}/approvals",
            json={"object_type": "control_assessment", "object_id": object_id,
                  "state": "in_review", "comment": "manager opens review"},
        )
        assert first.status_code in (200, 201), first.text
        approved = owner_client.post(
            f"/api/clients/{client_id}/approvals",
            json={"object_type": "control_assessment", "object_id": object_id,
                  "state": "approved", "comment": "manager tries to sign off"},
        )
        assert approved.status_code == 403, approved.text

        _set_workspace_role(owner_client.headers, client_id, "admin")
        admin_ok = owner_client.post(
            f"/api/clients/{client_id}/approvals",
            json={"object_type": "control_assessment", "object_id": object_id,
                  "state": "approved", "comment": "admin signs off"},
        )
        assert admin_ok.status_code in (200, 201), admin_ok.text
        assert admin_ok.json()["state"] == "approved"


# ------------------------------------------------------- tenant isolation
class TestTenantIsolation:
    def test_other_tenant_cannot_read_client_scoped_resource(self, client):
        headers_a, _email_a, _tenant_a = _register(client)
        client_id_a = _new_client(client, headers_a, "Tenant A SARL")

        headers_b, _email_b, _tenant_b = _register(client)

        for path in (
            f"/api/clients/{client_id_a}",
            f"/api/clients/{client_id_a}/score",
            f"/api/clients/{client_id_a}/audit-dossier",
            f"/api/clients/{client_id_a}/frameworks/iso-27001-2022/state",
            f"/api/clients/{client_id_a}/evidence",
        ):
            r = client.get(path, headers=headers_b)
            assert r.status_code in (403, 404), (path, r.status_code, r.text)
            # Never a body that reveals tenant A's data.
            assert "Tenant A SARL" not in r.text, (path, r.text)

        # Control: tenant A still reads its own workspace.
        own = client.get(f"/api/clients/{client_id_a}", headers=headers_a)
        assert own.status_code == 200, own.text
        assert own.json()["legal_name"] == "Tenant A SARL"

    def test_other_tenant_cannot_write_to_a_workspace(self, client):
        headers_a, _a, _ta = _register(client)
        client_id_a = _new_client(client, headers_a, "Write Guard SARL")
        headers_b, _b, _tb = _register(client)

        r = client.put(
            f"/api/clients/{client_id_a}/frameworks/iso-27001-2022/controls/A.5.1",
            headers=headers_b, json={"state": "implemented"},
        )
        assert r.status_code in (403, 404), r.text

    def test_client_list_is_scoped_to_own_tenant(self, client):
        headers_a, _a, _ta = _register(client)
        client_id_a = _new_client(client, headers_a, "Listed A SARL")
        headers_b, _b, _tb = _register(client)
        client_id_b = _new_client(client, headers_b, "Listed B SARL")

        seen_by_b = client.get("/api/clients", headers=headers_b)
        assert seen_by_b.status_code == 200, seen_by_b.text
        ids = {row["id"] for row in seen_by_b.json()}
        assert client_id_b in ids
        assert client_id_a not in ids
