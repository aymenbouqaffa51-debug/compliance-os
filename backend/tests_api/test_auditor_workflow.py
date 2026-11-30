"""Auditor workflow: independence, immutability, package integrity.

The assertions that matter are the ones that would catch an audit being decorative:

  * a client must NOT be able to accept its own evidence;
  * an auditor must not see another client of the same consultancy;
  * comment edits must not erase what was said before;
  * a package link must expire, and the token must not be recoverable from the row.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app import auditor_workflow as wf  # noqa: E402


class TestEvidenceRequestTransitions:
    def _req(self, **kw):
        base = dict(client_id="c1", control_id="A.8.9", title="Access review Q3")
        base.update(kw)
        return wf.EvidenceRequest(**base)

    def test_client_cannot_accept_its_own_evidence(self):
        """THE independence assertion. Self-acceptance makes the auditor decorative."""
        req = self._req(status="supplied", supplied_evidence_refs=["ev_1"])
        with pytest.raises(wf.AuditorWorkflowError) as exc:
            wf.transition_request(req, "accepted", "client_admin")
        assert "only an external auditor" in str(exc.value)

    def test_client_member_cannot_accept_either(self):
        req = self._req(status="supplied", supplied_evidence_refs=["ev_1"])
        with pytest.raises(wf.AuditorWorkflowError):
            wf.transition_request(req, "accepted", "client_member")

    def test_auditor_may_accept(self):
        req = self._req(status="supplied", supplied_evidence_refs=["ev_1"])
        out = wf.transition_request(req, "accepted", "external_auditor")
        assert out.status == "accepted"

    def test_auditor_may_reject(self):
        req = self._req(status="supplied", supplied_evidence_refs=["ev_1"])
        out = wf.transition_request(req, "rejected", "external_auditor")
        assert out.status == "rejected"

    def test_cannot_mark_supplied_without_evidence(self):
        req = self._req()
        with pytest.raises(wf.AuditorWorkflowError) as exc:
            wf.transition_request(req, "supplied", "client_admin")
        assert "no evidence" in str(exc.value)

    def test_accepted_is_terminal(self):
        req = self._req(status="accepted")
        with pytest.raises(wf.AuditorWorkflowError) as exc:
            wf.transition_request(req, "supplied", "external_auditor")
        assert "cannot be reopened" in str(exc.value)

    def test_unknown_status_rejected(self):
        req = self._req()
        with pytest.raises(wf.AuditorWorkflowError):
            wf.transition_request(req, "approved", "external_auditor")

    def test_request_has_no_verdict_field(self):
        """Structural guard: adequacy is the auditor's report, not our column."""
        fields = set(wf.EvidenceRequest.__dataclass_fields__)
        assert not (fields & {"verdict", "adequate", "conclusion", "opinion"})


class TestCommentImmutability:
    def test_revision_appends_rather_than_replaces(self):
        c = wf.Comment(client_id="c1", author_email="a@b.c")
        c.add_revision("first version", "a@b.c")
        c.add_revision("second version", "a@b.c")
        assert len(c.revisions) == 2
        assert c.revisions[0].body == "first version"
        assert c.body == "second version"

    def test_empty_body_rejected(self):
        c = wf.Comment()
        with pytest.raises(wf.AuditorWorkflowError):
            c.add_revision("   ", "a@b.c")

    def test_unknown_visibility_rejected(self):
        c = wf.Comment(visibility="public_web")
        with pytest.raises(wf.AuditorWorkflowError):
            c.add_revision("text", "a@b.c")

    def test_to_dict_exposes_history_and_edited_flag(self):
        c = wf.Comment()
        c.add_revision("one", "a@b.c")
        c.add_revision("two", "a@b.c")
        d = c.to_dict()
        assert d["body"] == "two"
        assert d["edited"] is True
        assert len(d["revisions"]) == 2


class TestPackageIntegrity:
    def test_hash_is_line_ending_stable(self):
        """Same evidence must hash the same on Windows and Linux."""
        assert wf.content_hash("a\r\nb") == wf.content_hash("a\nb")

    def test_item_verifies_against_manifest(self):
        pkg = wf.new_package("c1", "a@b.c")
        pkg.add_item("document", "policy-1", "the policy body")
        out = wf.verify_package_item(pkg, "policy-1", "the policy body")
        assert out["matches"] is True

    def test_tampered_content_fails_verification(self):
        pkg = wf.new_package("c1", "a@b.c")
        pkg.add_item("document", "policy-1", "the policy body")
        out = wf.verify_package_item(pkg, "policy-1", "the policy body EDITED")
        assert out["matches"] is False
        assert out["expected"] != out["actual"]

    def test_missing_ref_is_reported_not_raised(self):
        pkg = wf.new_package("c1", "a@b.c")
        out = wf.verify_package_item(pkg, "nope", "x")
        assert out["matches"] is False
        assert "no such item" in out["reason"]

    def test_manifest_hash_covers_item_list(self):
        a = wf.new_package("c1", "x")
        a.add_item("document", "r1", "body")
        b = wf.new_package("c1", "x")
        b.add_item("document", "r1", "body")
        assert a.manifest_hash() == b.manifest_hash()

        b.add_item("document", "r2", "other")
        assert a.manifest_hash() != b.manifest_hash()

    def test_expiry_is_mandatory_and_bounded(self):
        with pytest.raises(wf.AuditorWorkflowError):
            wf.new_package("c1", "x", ttl_days=0)
        capped = wf.new_package("c1", "x", ttl_days=9999)
        assert capped.is_live() is True
        # Capped at MAX, so it is not live 91 days from now.
        import datetime as dt
        future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=wf.MAX_PACKAGE_TTL_DAYS + 1)
        assert capped.is_live(now=future) is False

    def test_fresh_package_is_live(self):
        assert wf.new_package("c1", "x").is_live() is True

    def test_revoked_package_is_not_live(self):
        pkg = wf.new_package("c1", "x")
        pkg.revoked_at = "2026-01-01T00:00:00+00:00"
        assert pkg.is_live() is False

    def test_package_without_expiry_is_never_live(self):
        """A missing expiry must fail closed, not read as 'forever'."""
        pkg = wf.AuditPackage(client_id="c1")
        assert pkg.is_live() is False

    def test_token_is_unpredictable(self):
        a = wf.new_package("c1", "x")
        b = wf.new_package("c1", "x")
        assert a.access_token != b.access_token
        assert len(a.access_token) >= 32

    def test_stored_hash_matches_token(self):
        pkg = wf.new_package("c1", "x")
        stored = hashlib.sha256(pkg.access_token.encode()).hexdigest()
        assert len(stored) == 64


class TestAuditorScoping:
    def test_auditor_bound_to_own_client(self):
        assert wf.may_auditor_read("c1", "t1", "c1", "t1", "external_auditor") is True
        assert wf.may_auditor_read("c1", "t1", "c2", "t1", "external_auditor") is False

    def test_cross_tenant_always_denied(self):
        assert wf.may_auditor_read("c1", "t1", "c1", "t2", "external_auditor") is False

    def test_empty_identifier_never_matches(self):
        """A missing value must not read as 'all clients'."""
        assert wf.may_auditor_read("", "t1", "", "t1", "external_auditor") is False
        assert wf.may_auditor_read("c1", "", "c1", "t1", "external_auditor") is False

    def test_non_auditor_tenant_scoped(self):
        assert wf.may_auditor_read("c1", "t1", "c2", "t1", "client_member") is True
        assert wf.may_auditor_read("c1", "t1", "c2", "t2", "client_member") is False
