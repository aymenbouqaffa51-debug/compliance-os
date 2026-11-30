"""GRC workflow semantics: access reviews, incidents, continuity plans.

These are controls an auditor asks to see evidence of having HAPPENED. The tests
therefore pin the honesty properties: unreviewed stays unreviewed, self-review is
refused, an incident cannot close without a review, and an untested plan is reported
as untested rather than compliant.
"""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent) + "/backend")

from app import grc_workflows as grc  # noqa: E402


def item(email="alice@acme.ma", privileged=False, decision=""):
    return grc.ReviewItem(person_email=email, person_name=email.split("@")[0],
                          system="AWS", entitlement="s3:Read",
                          privileged=privileged, decision=decision)


class TestAccessReviewDecisions:
    def test_decision_is_recorded_with_reviewer(self):
        i = item()
        grc.decide_item(i, "keep", "reviewer@acme.ma")
        assert i.decision == "keep"
        assert i.decided_by == "reviewer@acme.ma"
        assert i.decided_at
        assert i.is_decided is True

    def test_self_review_is_refused(self):
        """Separation of duties is the entire control. Reviewing your own access is not
        a review."""
        i = item(email="alice@acme.ma")
        with pytest.raises(grc.WorkflowError) as exc:
            grc.decide_item(i, "keep", "alice@acme.ma")
        assert "own access" in str(exc.value)

    def test_self_review_allowed_only_explicitly(self):
        i = item(email="alice@acme.ma")
        grc.decide_item(i, "keep", "alice@acme.ma", allow_self_review=True)
        assert i.is_decided

    def test_invalid_decision_refused(self):
        with pytest.raises(grc.WorkflowError):
            grc.decide_item(item(), "approve", "r@acme.ma")

    def test_named_reviewer_required(self):
        with pytest.raises(grc.WorkflowError):
            grc.decide_item(item(), "keep", "  ")

    def test_email_comparison_is_case_insensitive(self):
        i = item(email="Alice@ACME.ma")
        with pytest.raises(grc.WorkflowError):
            grc.decide_item(i, "keep", "alice@acme.ma")


class TestCampaignHonesty:
    def test_unreviewed_items_stay_unreviewed(self):
        items = [item("a@x.ma", decision="keep"), item("b@x.ma")]
        state = grc.campaign_state(items, "open")
        assert state["reviewed"] == 1
        assert state["unreviewed"] == 1
        assert state["completion_pct"] == 50.0

    def test_rubber_stamp_is_flagged(self):
        """A large review that changes nothing is the classic rubber-stamp."""
        items = [item("u%d@x.ma" % n, decision="keep") for n in range(30)]
        state = grc.campaign_state(items, "closed")
        assert any("rubber-stamped" in s for s in state["signals"])

    def test_small_review_without_changes_is_not_flagged(self):
        items = [item("u%d@x.ma" % n, decision="keep") for n in range(5)]
        state = grc.campaign_state(items, "closed")
        assert not any("rubber-stamped" in s for s in state["signals"])

    def test_privileged_unreviewed_is_flagged(self):
        items = [item("admin@x.ma", privileged=True)]
        state = grc.campaign_state(items, "open")
        assert state["privileged_unreviewed"] == 1
        assert any("privileged" in s for s in state["signals"])

    def test_revocation_rate_reported(self):
        items = [item("a@x.ma", decision="revoke"), item("b@x.ma", decision="keep")]
        state = grc.campaign_state(items, "closed")
        assert state["revoked"] == 1
        assert state["revocation_rate_pct"] == 50.0

    def test_closing_with_pending_is_flagged(self):
        items = [item("a@x.ma")]
        state = grc.campaign_state(items, "closed")
        assert state["unreviewed"] == 1

    def test_cannot_close_with_pending_items(self):
        ok, reason = grc.can_close_campaign([item("a@x.ma")], "in_review")
        assert ok is False
        assert "unreviewed" in reason

    def test_can_close_when_all_decided(self):
        ok, _ = grc.can_close_campaign([item("a@x.ma", decision="keep")], "in_review")
        assert ok is True

    def test_escalate_counts_as_a_decision(self):
        """An explicit 'cannot review now' is a decision; silence is not."""
        i = item("a@x.ma")
        grc.decide_item(i, "escalate", "r@x.ma", note="contractor left, account being closed")
        ok, _ = grc.can_close_campaign([i], "in_review")
        assert ok is True

    def test_empty_campaign(self):
        state = grc.campaign_state([], "draft")
        assert state["completion_pct"] == 0.0


class TestIncidentNotification:
    def _inc(self, **kw):
        base = dict(title="Credential leak", severity="high",
                    detected_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                    involves_personal_data=True)
        base.update(kw)
        return grc.Incident(**base)

    def test_undetermined_when_nobody_has_decided(self):
        """Whether notification is required is a controller's determination, not an
        automatic one -- so the absence of a decision is itself the reported state."""
        st = grc.notification_status(self._inc())
        assert st["state"] == "undetermined"
        assert "determination" in st["message"]

    def test_determination_requires_a_named_person(self):
        with pytest.raises(grc.WorkflowError) as exc:
            grc.record_notification_determination(self._inc(), True, "")
        assert "named person" in str(exc.value)

    def test_determination_is_recorded_with_signer(self):
        inc = grc.record_notification_determination(self._inc(), True, "dpo@acme.ma")
        assert inc.notification_required is True
        assert inc.notification_determined_by == "dpo@acme.ma"
        assert inc.notification_determined_at

    def test_not_required_state(self):
        inc = grc.record_notification_determination(self._inc(), False, "dpo@acme.ma")
        assert grc.notification_status(inc)["state"] == "not_required"

    def test_pending_inside_target(self):
        inc = grc.record_notification_determination(self._inc(), True, "dpo@acme.ma")
        st = grc.notification_status(inc)
        assert st["state"] == "pending"
        assert st["target_hours"] == grc.NOTIFICATION_TARGET_HOURS

    def test_overdue_past_target(self):
        old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=100)).isoformat()
        inc = grc.record_notification_determination(
            self._inc(detected_at=old), True, "dpo@acme.ma")
        st = grc.notification_status(inc)
        assert st["state"] == "overdue"
        assert st["hours_since_detection"] > 72

    def test_notified_records_hours_to_notification(self):
        old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=10)).isoformat()
        inc = grc.record_notification_determination(
            self._inc(detected_at=old), True, "dpo@acme.ma")
        inc.regulator_notified_at = dt.datetime.now(dt.timezone.utc).isoformat()
        st = grc.notification_status(inc)
        assert st["state"] == "notified"
        assert st["within_target"] is True
        assert st["hours_to_notification"] == pytest.approx(10.0, abs=0.2)

    def test_target_is_labelled_as_target_not_law(self):
        """Law 09-08 does not itself state 72 hours; calling it a legal deadline would
        be a false claim."""
        inc = grc.record_notification_determination(self._inc(), True, "dpo@acme.ma")
        msg = grc.notification_status(inc)["message"]
        assert "processing target" in msg
        assert "statutory" not in msg.lower()


class TestIncidentClosure:
    def test_cannot_close_without_review(self):
        inc = grc.Incident(title="x", corrective_actions=["rotate key"])
        with pytest.raises(grc.WorkflowError) as exc:
            grc.close_incident(inc)
        assert "post-incident review" in str(exc.value)

    def test_cannot_close_without_corrective_action(self):
        inc = grc.Incident(title="x", review_completed_at="2026-01-01T00:00:00+00:00")
        with pytest.raises(grc.WorkflowError) as exc:
            grc.close_incident(inc)
        assert "corrective" in str(exc.value)

    def test_closes_when_review_and_action_present(self):
        inc = grc.Incident(title="x", review_completed_at="2026-01-01T00:00:00+00:00",
                           corrective_actions=["rotate key"])
        out = grc.close_incident(inc)
        assert out.status == "closed"
        assert out.closed_at

    def test_explicit_no_action_still_closes(self):
        """If genuinely nothing needs changing, recording that explicitly is an action."""
        inc = grc.Incident(title="x", review_completed_at="2026-01-01T00:00:00+00:00")
        out = grc.close_incident(inc, corrective_actions=["no change required: misconfiguration already corrected"])
        assert out.status == "closed"


class TestBcpStatus:
    def _plan(self, **kw):
        base = dict(name="Core platform", rto_hours=4.0, rpo_hours=1.0, owner="ops")
        base.update(kw)
        return grc.BcpPlan(**base)

    def test_never_tested_is_reported_as_such(self):
        """An untested plan is an assertion, not a control."""
        st = grc.bcp_test_status(self._plan())
        assert st["state"] == "never_tested"
        assert "not\n" or "assertion" in st["message"]

    def test_tested_meeting_target(self):
        st = grc.bcp_test_status(self._plan(
            last_tested_at=dt.datetime.now(dt.timezone.utc).isoformat(),
            last_tested_rto_hours=3.0, last_tested_rpo_hours=0.5))
        assert st["state"] == "tested_and_met"
        assert st["met_rto"] is True
        assert st["met_rpo"] is True

    def test_tested_exceeding_target_is_a_gap(self):
        st = grc.bcp_test_status(self._plan(
            last_tested_at=dt.datetime.now(dt.timezone.utc).isoformat(),
            last_tested_rto_hours=9.0, last_tested_rpo_hours=0.5))
        assert st["state"] == "tested_with_gaps"
        assert st["met_rto"] is False
        assert any("exceeded" in p for p in st["problems"])

    def test_test_without_observed_rto_is_a_gap(self):
        """A test that did not measure the RTO did not test the RTO."""
        st = grc.bcp_test_status(self._plan(
            last_tested_at=dt.datetime.now(dt.timezone.utc).isoformat()))
        assert st["state"] == "tested_with_gaps"
        assert any("observed RTO" in p for p in st["problems"])

    def test_age_is_reported(self):
        old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=400)).isoformat()
        st = grc.bcp_test_status(self._plan(last_tested_at=old, last_tested_rto_hours=1.0))
        assert st["age_days"] > 399
