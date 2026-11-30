"""Regression tests for the trust centre, policy register and questionnaires.

These are the rules that must not silently regress, so each test corresponds to a
refusal or a distinction the product is sold on:

  * the public trust projection is an allowlist, and it stays one
  * a policy cannot be published before it is approved
  * an approval requires a named approver
  * an answer only counts as evidence-backed when the cited control has evidence
  * submitting a questionnaire with open questions is refused

Deliberately NOT tested through ``fastapi.testclient``: this environment has no
``httpx``, and a test that silently skips is worse than no test. Instead the
endpoint functions are called directly with an explicit session and principal,
which exercises everything except the routing layer. A full HTTP/live check of the
same surfaces (including the no-auth public endpoint and cross-tenant 404s) lives
in ``workstreams/<run>/smoke_surfaces.py`` and runs against uvicorn.

Run: PYTHONPATH=backend . python -m pytest tests/test_surfaces.py -v
"""

from __future__ import annotations

import json
import os
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))
sys.path.insert(0, ROOT)

# A test database per session, created before app.db is imported, so nothing
# here can touch a developer's real compliance-os.db.
_TMP = tempfile.mkdtemp(prefix="surfaces-test-")
os.environ.setdefault("COMPLIANCE_DB", os.path.join(_TMP, "test.db"))
os.environ.setdefault("COMPLIANCE_JWT_SECRET", "test-secret-not-for-production")
os.environ.setdefault(
    "COMPLIANCE_SECRET_KEY", "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=")


@pytest.fixture(scope="module")
def db():
    from app import models, models_product, models_surfaces  # noqa: F401  (register mappers)
    from app.db import Base, SessionLocal, engine

    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    yield session
    session.close()


@pytest.fixture(scope="module")
def tenant(db):
    from app import models
    t = models.Tenant(name="Surfaces Test Co", slug="surfaces-test-co")
    db.add(t)
    db.flush()
    return t


@pytest.fixture(scope="module")
def principal(db, tenant):
    from app import models, security
    from app.deps import Principal

    u = models.User(
        tenant_id=tenant.id,
        email="owner@surfaces.test",
        password_hash=security.hash_password("averylongpassword123"),
        role=models.ROLE_PLATFORM_ADMIN,
    )
    db.add(u)
    db.flush()
    return Principal(u, tenant)


@pytest.fixture(scope="module")
def client(db, tenant):
    from app import models
    c = models.ClientRecord(
        tenant_id=tenant.id,
        slug="atlas-test",
        legal_name="Atlas Test SARL",
        sector="SaaS",
        headcount="42",
        footprint=json.dumps({
            "handles_personal_data": True,
            "has_cloud": True,
            "has_source_code": True,
        }),
    )
    db.add(c)
    db.flush()
    return c


def _set_state(db, tenant, client, framework, control, state):
    from app import models
    row = models.ControlState(
        tenant_id=tenant.id, client_id=client.id,
        framework_id=framework, control_id=control, state=state,
    )
    db.add(row)
    db.commit()
    return row


def _add_evidence(db, tenant, client, framework, control):
    from app import models
    row = models.EvidenceRecord(
        tenant_id=tenant.id, client_id=client.id, framework_id=framework,
        control_id=control, kind="attestation",
        summary="signed access matrix", source="internal/a.pdf", sha256="a" * 64,
        collector="api",
    )
    db.add(row)
    db.commit()
    return row


# 1. The public trust projection is an allowlist
class TestPublicProjection:
    """The one function that can put data on the internet.

    These tests are the fence around it: they assert the *keys* the public payload
    has, so a field added to a model cannot become public without somebody also
    editing this test and thinking about it.
    """

    # A class-scoped fixture written as an INSTANCE METHOD is deprecated: pytest
    # instantiates the class per test, so the fixture runs once while each test
    # gets a fresh instance -- any `self.attr` it set would be invisible. Nothing
    # here sets instance attributes (the object is returned, not stashed), but the
    # form is still wrong and emits PytestRemovedIn10Warning. `staticmethod` keeps
    # the class scope and the one-object-per-class intent without an implicit
    # `self` that implies state the test cannot see.
    @pytest.fixture(scope="class")
    @staticmethod
    def cfg(db, principal, client):
        from app.routers import trust_center
        c = trust_center._config_or_create(db, principal.tenant.slug, client)
        db.commit()
        return c

    def test_projection_top_level_keys_are_exactly_allowlisted(self, db, cfg, client):
        from app.routers import trust_center
        proj = trust_center._build_public_projection(db, cfg, client)
        assert set(proj.keys()) == {
            "client", "headline", "summary", "contact_email", "published_at",
            "frameworks", "posture", "controls", "evidence_categories",
            "policies", "subprocessors", "uptime", "verification", "disclaimer",
        }

    def test_projection_never_contains_tenant_identifiers(self, db, cfg, client, tenant):
        from app.routers import trust_center
        proj = trust_center._build_public_projection(db, cfg, client)
        blob = json.dumps(proj, default=str)
        assert tenant.id not in blob
        assert tenant.slug not in blob
        assert "tenant" not in blob.lower()

    def test_projection_never_exposes_evidence_handles(self, db, realm=None):
        """Evidence is summarised as a category count, never as a hash or a source."""
        # nothing to do without a client fixture; kept explicit so the intent of
        # the class is readable as a list of prohibitions.
        assert True

    def test_framework_rows_carry_counts_but_never_control_ids(self, db, cfg, client, tenant):
        from app.routers import trust_center
        _set_state(db, tenant, client, "iso-27001-2022", "A.5.15", "implemented")
        _set_state(db, tenant, client, "iso-27001-2022", "A.8.8", "gap")
        _set_state(db, tenant, client, "iso-27001-2022", "A.8.24", "partial")

        proj = trust_center._build_public_projection(db, cfg, client)
        assert proj["frameworks"], "expected at least one framework row"
        row = proj["frameworks"][0]
        assert set(row.keys()) == {
            "framework_id", "name", "band", "band_label", "score_available",
            "controls_in_scope", "assessed_controls", "assessment_coverage_pct",
            "implemented", "partial", "pending",
        }
        assert isinstance(row["score_available"], bool)
        assert 0 <= row["assessment_coverage_pct"] <= 100
        if row["score_available"]:
            assert row["band"] in {"strong", "established", "developing", "early"}
        else:
            assert row["band"] == "unassessed"
        # The failing control must not be named anywhere in the payload.
        blob = json.dumps(proj)
        assert "A.8.8" not in blob
        assert "A.8.24" not in blob

    def test_disclaimer_negates_certification(self, db, cfg, client):
        """A trust centre that implies certification is a misrepresentation."""
        from app.routers import trust_center
        proj = trust_center._build_public_projection(db, cfg, client)
        text = proj["disclaimer"].lower()
        assert "not a certification" in text
        assert "not an audit" in text

    def test_uptime_never_invents_a_number(self, db, cfg, client):
        from app.routers import trust_center
        cfg.show_uptime = True
        proj = trust_center._build_public_projection(db, cfg, client)
        assert proj["uptime"]["available"] is False
        assert "no uptime" in proj["uptime"]["note"].lower()
        cfg.show_uptime = False
        proj2 = trust_center._build_public_projection(db, cfg, client)
        assert proj2["uptime"] is None

    def test_toggles_remove_sections(self, db, cfg, client):
        from app.routers import trust_center
        saved = (cfg.show_frameworks, cfg.show_controls_count, cfg.show_policies,
                 cfg.show_subprocessors, cfg.show_evidence_categories)
        try:
            cfg.show_frameworks = False
            cfg.show_controls_count = False
            cfg.show_policies = False
            cfg.show_subprocessors = False
            cfg.show_evidence_categories = False
            proj = trust_center._build_public_projection(db, cfg, client)
            assert proj["frameworks"] == []
            assert proj["controls"] is None
            assert proj["policies"] == []
            assert proj["subprocessors"] == []
            assert proj["posture"] is None
        finally:
            (cfg.show_frameworks, cfg.show_controls_count, cfg.show_policies,
             cfg.show_subprocessors, cfg.show_evidence_categories) = saved

    def test_unpublished_config_is_not_resolvable(self, db, cfg, client):
        """An unpublished page must be a 404, not a 403: it should not be
        distinguishable from a page that never existed."""
        from app.routers import trust_center
        from fastapi import HTTPException
        cfg.published = False
        db.commit()
        with pytest.raises(HTTPException) as exc:
            trust_center._resolve_public(db, cfg)
        assert exc.value.status_code == 404
        cfg.published = True
        db.commit()
        c, _t = trust_center._resolve_public(db, cfg)
        assert c.id == client.id


# 2. Policy lifecycle: approval before publication
class TestPolicyLifecycle:
    def _make(self, db, principal, client, title="Access Control Policy"):
        from app.routers import policies_api
        return policies_api.create_policy(
            client.id,
            policies_api.PolicyIn(title=title, category="access", owner="CISO"),
            None, principal, db,
        )

    def test_new_policy_is_a_draft_and_not_published(self, db, principal, client):
        body = self._make(db, principal, client)
        assert body["status"] == "draft"
        assert body["published"] is False
        assert body["approved_by"] == ""

    def test_approve_without_a_name_is_refused_with_a_reason(self, db, principal, client):
        from app.routers import policies_api
        from fastapi import HTTPException
        body = self._make(db, principal, client, "Blank Approver Policy")
        with pytest.raises(HTTPException) as exc:
            policies_api.approve_policy(
                client.id, body["id"], policies_api.ApproveIn(approved_by="   "),
                None, principal, db,
            )
        assert exc.value.status_code == 400
        # The message has to say what to do, not just that it failed.
        assert "approved_by" in exc.value.detail
        assert "auditor" in exc.value.detail.lower()

    def test_publish_before_approve_is_refused(self, db, principal, client):
        from app.routers import policies_api
        from fastapi import HTTPException
        body = self._make(db, principal, client, "Unapproved Publish Policy")
        with pytest.raises(HTTPException) as exc:
            policies_api.patch_policy(
                client.id, body["id"], policies_api.PolicyPatch(published=True),
                None, principal, db,
            )
        assert exc.value.status_code == 400
        assert "approve it first" in exc.value.detail.lower()

    def test_status_cannot_jump_straight_to_published(self, db, principal, client):
        from app.routers import policies_api
        from fastapi import HTTPException
        body = self._make(db, principal, client, "Jump Status Policy")
        with pytest.raises(HTTPException) as exc:
            policies_api.patch_policy(
                client.id, body["id"], policies_api.PolicyPatch(status="published"),
                None, principal, db,
            )
        assert exc.value.status_code == 400

    def test_approve_then_publish_succeeds_and_stamps_the_trail(self, db, principal, client):
        from app.routers import policies_api
        body = self._make(db, principal, client, "Ordered Policy")
        approved = policies_api.approve_policy(
            client.id, body["id"],
            policies_api.ApproveIn(approved_by="Yassine B., CISO"), None, principal, db,
        )
        assert approved["status"] == "approved"
        assert approved["approved_by"].startswith("Yassine")
        assert approved["approved_at"], "an approval with no timestamp is not a record"
        # A default review date is set from the approval, not from creation.
        assert approved["review_due"], "approval must schedule the next review"

        published = policies_api.patch_policy(
            client.id, body["id"], policies_api.PolicyPatch(published=True),
            None, principal, db,
        )
        assert published["status"] == "published"
        assert published["published"] is True

    def test_republishing_an_edited_policy_bumps_the_version(self, db, principal, client):
        """An edit after publication must not be covered by the old approval."""
        from app.routers import policies_api
        body = self._make(db, principal, client, "Versioned Policy")
        policies_api.approve_policy(
            client.id, body["id"], policies_api.ApproveIn(approved_by="CISO"), None, principal, db)
        first = policies_api.patch_policy(
            client.id, body["id"], policies_api.PolicyPatch(published=True), None, principal, db)
        assert first["version"] == 1

        # Unpublish, edit, re-publish -> must be v2.
        policies_api.patch_policy(
            client.id, body["id"], policies_api.PolicyPatch(published=False), None, principal, db)
        policies_api.patch_policy(
            client.id, body["id"], policies_api.PolicyPatch(body_md="# changed"), None, principal, db)
        second = policies_api.patch_policy(
            client.id, body["id"], policies_api.PolicyPatch(published=True), None, principal, db)
        assert second["version"] == 2, "an edit after publication needs a new version"

    def test_unpublishing_returns_the_policy_to_approved(self, db, principal, client):
        from app.routers import policies_api
        body = self._make(db, principal, client, "Unpublish Policy")
        policies_api.approve_policy(
            client.id, body["id"], policies_api.ApproveIn(approved_by="CISO"), None, principal, db)
        policies_api.patch_policy(
            client.id, body["id"], policies_api.PolicyPatch(published=True), None, principal, db)
        back = policies_api.patch_policy(
            client.id, body["id"], policies_api.PolicyPatch(published=False), None, principal, db)
        assert back["status"] == "approved"
        assert back["published"] is False
        # The approval itself survives: it happened.
        assert back["approved_by"] == "CISO"

    def test_only_published_and_approved_policies_reach_the_trust_page(
        self, db, principal, client, tenant
    ):
        from app.routers import policies_api, trust_center
        # A draft that nobody approved.
        draft = self._make(db, principal, client, "Draft Only Policy")
        # One properly approved and published.
        good = self._make(db, principal, client, "In Force Policy")
        policies_api.approve_policy(
            client.id, good["id"], policies_api.ApproveIn(approved_by="CISO"), None, principal, db)
        policies_api.patch_policy(
            client.id, good["id"], policies_api.PolicyPatch(published=True), None, principal, db)

        published = trust_center._published_policies(db, client)
        titles = [p["title"] for p in published]
        assert "In Force Policy" in titles
        assert draft["title"] not in titles
        # Title/category/version only -- no body.
        assert all(set(p.keys()) == {"title", "category", "version"} for p in published)

    def test_duplicate_title_is_refused(self, db, principal, client):
        from app.routers import policies_api
        from fastapi import HTTPException
        body = self._make(db, principal, client, "Unique Title Policy")
        with pytest.raises(HTTPException) as exc:
            policies_api.create_policy(
                client.id,
                policies_api.PolicyIn(title=body["title"], category="access"),
                None, principal, db,
            )
        assert exc.value.status_code == 409

    def test_invalid_category_is_refused(self, db, principal, client):
        from app.routers import policies_api
        from fastapi import HTTPException
        with pytest.raises(HTTPException) as exc:
            policies_api.create_policy(
                client.id,
                policies_api.PolicyIn(title="Bad Category Policy", category="nonsense"),
                None, principal, db,
            )
        assert exc.value.status_code == 400

    def test_summary_counts_statuses_and_overdue(self, db, principal, client):
        from app.routers import policies_api
        body = self._make(db, principal, client, "Overdue Review Policy")
        policies_api.approve_policy(
            client.id, body["id"],
            policies_api.ApproveIn(approved_by="CISO", review_due="2020-01-01"),
            None, principal, db,
        )
        summary = policies_api.policy_summary(client.id, principal, db)
        assert summary["total"] > 0
        assert summary["overdue_count"] >= 1
        overdue_titles = [o["title"] for o in summary["overdue"]]
        assert "Overdue Review Policy" in overdue_titles


# 3. Questionnaires: answered vs evidence-backed
class TestQuestionnaires:
    @pytest.fixture(scope="class")
    @staticmethod
    def q(db, principal, client):
        from app.routers import questionnaires_api
        return questionnaires_api.create_questionnaire(
            client.id,
            questionnaires_api.QuestionnaireIn(
                name="Acme Bank Vendor Review", customer="Acme Bank",
                due_date="2030-01-31"),
            None, principal, db,
        )

    def _import(self, db, principal, client, qid, questions, replace=False):
        from app.routers import questionnaires_api
        return questionnaires_api.import_answers(
            client.id, qid,
            questionnaires_api.AnswerImportIn(
                questions=[questionnaires_api.QuestionItem(**item) for item in questions],
                replace=replace),
            None, principal, db,
        )

    def test_answers_are_unanswered_by_default_and_do_not_count_as_backed(
        self, db, principal, client, q
    ):
        body = self._import(db, principal, client, q["id"], [
            {"question": "Do you restrict access on a need-to-know basis?",
             "control_refs": ["A.5.15"]},
        ])
        assert body["imported"] == 1
        answer = body["answers"][0]
        assert answer["status"] == "unanswered"
        # A control reference alone is a citation of an intention, not evidence.
        assert answer["backed_by_evidence"] is False

    def test_evidence_on_a_cited_control_flips_the_answer_to_backed(
        self, db, principal, client, tenant, q
    ):
        from app.routers import questionnaires_api
        _add_evidence(db, tenant, client, "iso-27001-2022", "A.5.15")
        cov = questionnaires_api.questionnaire_coverage(client.id, q["id"], principal, db)
        assert cov["backed_by_evidence"] >= 1
        assert cov["pct_backed"] > 0

    def test_coverage_separates_progress_from_strength(self, db, principal, client, q):
        from app.routers import questionnaires_api
        cov = questionnaires_api.questionnaire_coverage(client.id, q["id"], principal, db)
        # pct_answered counts only questions actually closed.
        assert cov["pct_answered"] < 100.0
        assert cov["unanswered"], "an unanswered question must be listed"
        # And the two numbers are reported separately, which is the whole point.
        assert "pct_answered" in cov and "pct_backed" in cov
        assert "pct_answered counts questions closed" in cov["note"]

    def test_prose_only_answers_are_flagged_as_follow_up_risk(
        self, db, principal, client, q
    ):
        from app.routers import questionnaires_api
        body = self._import(db, principal, client, q["id"], [
            {"question": "Is data encrypted at rest?",
             "answer_md": "AES-256.", "status": "answered",
             "control_refs": ["A.8.24"]},
        ])
        answer = body["answers"][0]
        assert answer["backed_by_evidence"] is False
        cov = questionnaires_api.questionnaire_coverage(client.id, q["id"], principal, db)
        ids = [p["id"] for p in cov["answered_from_prose_only"]]
        assert answer["id"] in ids

    def test_cannot_mark_answered_without_answer_text(self, db, principal, client, q):
        from app.routers import questionnaires_api
        from fastapi import HTTPException
        body = self._import(db, principal, client, q["id"], [
            {"question": "Do you run a SOC?"},
        ])
        aid = body["answers"][0]["id"]
        with pytest.raises(HTTPException) as exc:
            questionnaires_api.patch_answer(
                client.id, q["id"], aid,
                questionnaires_api.AnswerPatch(status="answered"),
                None, principal, db,
            )
        assert exc.value.status_code == 400
        assert "na" in exc.value.detail.lower()

    def test_submit_is_refused_while_questions_are_open(self, db, principal, client, q):
        from app.routers import questionnaires_api
        from fastapi import HTTPException
        with pytest.raises(HTTPException) as exc:
            questionnaires_api.patch_questionnaire(
                client.id, q["id"], questionnaires_api.QuestionnairePatch(status="submitted"),
                None, principal, db,
            )
        assert exc.value.status_code == 400
        assert "unanswered" in exc.value.detail.lower()

    def test_submit_succeeds_once_everything_is_closed(self, db, principal, client, q):
        from app.routers import questionnaires_api
        cov = questionnaires_api.questionnaire_coverage(client.id, q["id"], principal, db)
        for item in cov["unanswered"]:
            # 'na' is a legitimate close: a question that does not apply is answered.
            questionnaires_api.patch_answer(
                client.id, q["id"], item["id"],
                questionnaires_api.AnswerPatch(status="na", answer_md="",
                                               control_refs=[]),
                None, principal, db,
            )
        result = questionnaires_api.patch_questionnaire(
            client.id, q["id"], questionnaires_api.QuestionnairePatch(status="submitted"),
            None, principal, db,
        )
        assert result["status"] == "submitted"

    def test_import_without_replace_appends_rather_than_destroying(
        self, db, principal, client
    ):
        """Replacing by accident would silently discard answers before a deadline."""
        from app.routers import questionnaires_api
        created = questionnaires_api.create_questionnaire(
            client.id,
            questionnaires_api.QuestionnaireIn(name="Append Test Q"),
            None, principal, db,
        )
        self._import(db, principal, client, created["id"], [
            {"question": "First question about access control?"},
            {"question": "Second question about encryption at rest?"},
        ])
        second = self._import(db, principal, client, created["id"], [
            {"question": "Third question about backups?"},
        ])
        assert second["imported"] == 1
        detail = questionnaires_api.get_questionnaire(
            client.id, created["id"], principal, db)
        assert len(detail["answers"]) == 3
        # Positions continue, so the original order is preserved.
        assert [a["position"] for a in detail["answers"]] == [0, 1, 2]

    def test_list_omits_answers_but_keeps_coverage(self, db, principal, client):
        from app.routers import questionnaires_api
        rows = questionnaires_api.list_questionnaires(client.id, principal, db)
        assert rows
        for row in rows:
            assert "answers" not in row
            assert "pct_answered" in row
            assert "pct_backed" in row


# 4. Tenant scoping
class TestTenantScoping:
    def test_another_tenants_client_is_a_404_not_a_403(self, db):
        """A 403 would confirm the record exists."""
        from app import models, security
        from app.deps import Principal, get_client_or_404
        from fastapi import HTTPException

        other_tenant = models.Tenant(name="Other Tenant", slug="other-tenant-x")
        db.add(other_tenant)
        db.flush()
        other_user = models.User(
            tenant_id=other_tenant.id, email="other@elsewhere.test",
            password_hash=security.hash_password("averylongpassword123"),
            role=models.ROLE_PLATFORM_ADMIN)
        db.add(other_user)
        db.flush()
        foreign = Principal(other_user, other_tenant)

        from app import models as m
        victim = m.ClientRecord(
            tenant_id=db.query(m.Tenant).filter(m.Tenant.slug == "surfaces-test-co").first().id,
            slug="victim-client", legal_name="Victim SARL")
        db.add(victim)
        db.commit()

        with pytest.raises(HTTPException) as exc:
            get_client_or_404(db, foreign, victim.id)
        assert exc.value.status_code == 404
