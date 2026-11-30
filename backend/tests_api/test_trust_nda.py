"""Trust Center NDA clickwrap and subprocessor projection.

The invariants: the record must prove WHAT was agreed (a hash, not a version label),
gating must fail closed, an edited agreement must invalidate old acceptances, and the
subprocessor list must be derived from the vendor register rather than duplicated.
"""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app import trust_nda as nda  # noqa: E402

GOOD_TEXT = (
    "CONFIDENTIALITY AGREEMENT. By accepting, you agree to keep the information "
    "disclosed on this page confidential, to use it solely to evaluate whether to "
    "enter into a business relationship, and not to disclose it to any third party "
    "without prior written consent. This obligation survives for three years."
)


class TestAgreementValidation:
    def test_real_agreement_passes(self):
        assert nda.validate_agreement_text(GOOD_TEXT)

    def test_stub_agreement_is_refused(self):
        """Gating evidence behind 'I agree' is theatre, not a control."""
        with pytest.raises(nda.NdaError) as exc:
            nda.validate_agreement_text("I agree")
        assert "at least" in str(exc.value)

    def test_empty_refused(self):
        with pytest.raises(nda.NdaError):
            nda.validate_agreement_text("")


class TestAgreementHash:
    def test_hash_is_line_ending_stable(self):
        assert nda.agreement_hash("a\r\nb") == nda.agreement_hash("a\nb")

    def test_hash_changes_when_text_changes(self):
        """A version label would not notice; the hash must."""
        a = nda.agreement_hash(GOOD_TEXT)
        b = nda.agreement_hash(GOOD_TEXT.replace("three years", "five years"))
        assert a != b

    def test_hash_is_64_hex(self):
        h = nda.agreement_hash(GOOD_TEXT)
        assert len(h) == 64 and all(c in "0123456789abcdef" for c in h)


class TestRecordAcceptance:
    def _rec(self, **kw):
        base = dict(tenant_id="t1", client_id="c1", email="buyer@example.com",
                    agreement_text=GOOD_TEXT)
        base.update(kw)
        return nda.record_acceptance(**base)

    def test_records_all_five_facts(self):
        rec = self._rec(full_name="A Buyer", organisation="ACME",
                        ip_address="203.0.113.9", user_agent="Mozilla/5.0",
                        checkbox_label="I have read and agree")
        d = rec.to_dict()
        assert d["email"] == "buyer@example.com"      # who
        assert d["agreement_sha256"]                   # what
        assert d["accepted_at"]                        # when
        assert d["ip_address"] == "203.0.113.9"        # how
        assert d["checkbox_label"]                     # the act

    def test_email_is_normalised(self):
        rec = self._rec(email="BUYER@Example.COM")
        assert rec.email == "buyer@example.com"

    def test_invalid_email_refused(self):
        with pytest.raises(nda.NdaError):
            self._rec(email="not-an-email")

    def test_missing_tenant_or_client_refused(self):
        with pytest.raises(nda.NdaError):
            self._rec(tenant_id="")
        with pytest.raises(nda.NdaError):
            self._rec(client_id="")

    def test_short_agreement_refused(self):
        with pytest.raises(nda.NdaError):
            self._rec(agreement_text="yes")


class TestSessionLiveness:
    def _rec(self, hours=72):
        return nda.record_acceptance(
            tenant_id="t1", client_id="c1", email="a@b.c",
            agreement_text=GOOD_TEXT, session_hours=hours)

    def test_fresh_acceptance_is_live(self):
        assert nda.access_is_live(self._rec()) is True

    def test_expired_acceptance_is_not_live(self):
        rec = self._rec(hours=1)
        future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2)
        assert nda.access_is_live(rec, now=future) is False

    def test_missing_expiry_fails_closed(self):
        rec = self._rec()
        rec.expires_at = ""
        assert nda.access_is_live(rec) is False

    def test_unparseable_expiry_fails_closed(self):
        rec = self._rec()
        rec.expires_at = "not-a-date"
        assert nda.access_is_live(rec) is False


class TestAgreementDrift:
    def test_unchanged_agreement_still_matches(self):
        rec = nda.record_acceptance(tenant_id="t", client_id="c", email="a@b.c",
                                    agreement_text=GOOD_TEXT)
        assert nda.acceptance_matches_agreement(rec, GOOD_TEXT) is True

    def test_edited_agreement_invalidates_old_acceptance(self):
        """If the terms changed, the old acceptance does not cover the new text.

        Reporting this honestly is what separates a clickwrap from a checkbox.
        """
        rec = nda.record_acceptance(tenant_id="t", client_id="c", email="a@b.c",
                                    agreement_text=GOOD_TEXT)
        edited = GOOD_TEXT.replace("three years", "ten years")
        assert nda.acceptance_matches_agreement(rec, edited) is False

    def test_blanked_agreement_invalidates(self):
        rec = nda.record_acceptance(tenant_id="t", client_id="c", email="a@b.c",
                                    agreement_text=GOOD_TEXT)
        assert nda.acceptance_matches_agreement(rec, "") is False


class TestVisibleSections:
    def test_public_sections_always_visible(self):
        v = nda.visible_sections(nda_required=True, accepted=False)
        assert v["overview"] is True
        assert v["frameworks"] is True

    def test_gated_sections_hidden_before_acceptance(self):
        v = nda.visible_sections(nda_required=True, accepted=False)
        assert v["detailed_evidence"] is False
        assert v["download_reports"] is False

    def test_gated_sections_shown_after_acceptance(self):
        v = nda.visible_sections(nda_required=True, accepted=True)
        assert v["detailed_evidence"] is True

    def test_nothing_gated_when_nda_not_required(self):
        v = nda.visible_sections(nda_required=False, accepted=False)
        assert all(v.values())


class TestToken:
    def test_tokens_are_unique_and_long(self):
        a, b = nda.mint_access_token(), nda.mint_access_token()
        assert a != b and len(a) >= 32

    def test_token_hash_is_stable(self):
        t = nda.mint_access_token()
        assert nda.token_hash(t) == nda.token_hash(t)
        assert len(nda.token_hash(t)) == 64


class TestSubprocessorProjection:
    class _V:
        def __init__(self, **kw):
            self.__dict__.update({"id": "v1", "name": "AWS", "purpose": "hosting",
                                  "data_categories": "", "location": "eu-west-3",
                                  "website": "", "risk_tier": "high",
                                  "status": "active"} | kw)

    def test_projects_from_vendor(self):
        out = nda.subprocessor_from_vendor(self._V())
        assert out["name"] == "AWS"
        assert out["purpose"] == "hosting"
        assert out["source"] == "vendor_register"

    def test_nameless_vendor_is_refused(self):
        with pytest.raises(nda.NdaError):
            nda.subprocessor_from_vendor(self._V(name=""))

    def test_missing_data_categories_is_empty_not_invented(self):
        """An empty field is honest; a guessed one misrepresents the processing."""
        out = nda.subprocessor_from_vendor(self._V(data_categories=""))
        assert out["data_categories"] == ""

    def test_retired_vendors_excluded(self):
        vendors = [self._V(name="AWS"), self._V(name="Old", status="retired")]
        out = nda.sync_subprocessors(vendors)
        assert [v["name"] for v in out] == ["AWS"]

    def test_unknown_status_is_included(self):
        """Omitting a live subprocessor is worse than listing a just-retired one."""
        vendors = [self._V(name="Mystery", status="unknown")]
        assert len(nda.sync_subprocessors(vendors)) == 1

    def test_output_is_sorted_for_stability(self):
        vendors = [self._V(name="Zeta"), self._V(name="alpha")]
        out = nda.sync_subprocessors(vendors)
        assert [v["name"] for v in out] == ["alpha", "Zeta"]


class TestSubprocessorDiff:
    def _s(self, name, purpose="hosting", location="eu"):
        return {"name": name, "purpose": purpose, "location": location,
                "data_categories": ""}

    def test_added_and_removed(self):
        prev = [self._s("AWS"), self._s("Old")]
        curr = [self._s("AWS"), self._s("New")]
        d = nda.diff_subprocessors(prev, curr)
        assert d["added"] == ["new"]
        assert d["removed"] == ["old"]

    def test_material_change_detected(self):
        """A purpose or location change is the common real event, not add/remove."""
        prev = [self._s("AWS", purpose="hosting")]
        curr = [self._s("AWS", purpose="analytics", location="us-east-1")]
        d = nda.diff_subprocessors(prev, curr)
        assert d["changed"] == ["AWS"]

    def test_no_change_is_empty(self):
        prev = [self._s("AWS")]
        d = nda.diff_subprocessors(prev, prev)
        assert d == {"added": [], "removed": [], "changed": []}
