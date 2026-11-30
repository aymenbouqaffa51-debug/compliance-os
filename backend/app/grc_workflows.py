"""Access reviews and incident/BCP records.

Both are controls that auditors ask for evidence of *having happened*, not evidence of
having been designed. That distinction drives every decision here.

ACCESS REVIEWS
--------------
The failure mode of an access-review feature is a campaign marked "completed" with every
item rubber-stamped in ninety seconds. An auditor's question is not "was a review
performed" but "did anyone actually look, and what did they decide". So:

  * every decision is **per entitlement**, with a recorded reviewer and timestamp;
  * "revoke" is a distinct decision from "keep" -- a campaign with zero revocations
    across a large population is reported as a signal, not celebrated as a clean result;
  * **unreviewed items stay unreviewed**. Auto-closing them would produce a 100%
    completion figure that means nothing;
  * a campaign cannot be closed while items are pending, because "closed with pending
    items" is exactly the state that hides a gap.

INCIDENTS
---------
Two things distinguish an incident record from a ticket:

  * **Law 09-08 requires notification, not merely recollection.** The record therefore
    tracks whether a CNDP notification was required, when the 72-hour-style clock
    started, and whether the notification was actually made. Whether notification is
    legally required is a determination someone must make and sign; the record tracks the
    determination and its date rather than guessing.
  * **A post-incident review with an owner and a due date.** An incident closed without
    a corrective action is a recurrence waiting to happen.

BCP
---
A continuity plan is not a document in a folder. The facts an auditor asks for are: when
was it last tested, what was the tested RTO/RPO versus the stated target, and what were
the findings. A plan that has never been tested is reported as `never_tested` -- not as
compliant.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

ACCESS_DECISIONS = ("keep", "revoke", "modify", "escalate")
CAMPAIGN_STATUSES = ("draft", "open", "in_review", "closed")
INCIDENT_SEVERITIES = ("low", "medium", "high", "critical")
INCIDENT_STATUSES = ("open", "contained", "eradicated", "recovered", "closed")

# GDPR-style 72 hours is the reference clock most Moroccan processors are asked about
# contractually, even though Law 09-08 does not itself state 72 hours. Recorded as the
# processing target and labelled as such, never as a legal deadline.
NOTIFICATION_TARGET_HOURS = 72


class WorkflowError(Exception):
    """A transition that would produce a misleading record."""


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


# ================================================================ access reviews
@dataclass
class ReviewItem:
    """One entitlement belonging to one person, and the decision made about it.

    ``entitlement`` is a free-text system/permission string rather than a foreign key
    into an integrations table, because most customers review systems we do not connect
    to. Pretending otherwise would exclude the very access that matters most.
    """

    id: str = ""
    person_email: str = ""
    person_name: str = ""
    system: str = ""
    entitlement: str = ""
    privileged: bool = False
    decision: str = ""            # "" means unreviewed
    decided_by: str = ""
    decided_at: str = ""
    note: str = ""

    @property
    def is_decided(self) -> bool:
        return self.decision in ACCESS_DECISIONS

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "person_email": self.person_email,
            "person_name": self.person_name, "system": self.system,
            "entitlement": self.entitlement, "privileged": self.privileged,
            "decision": self.decision or "unreviewed",
            "decided_by": self.decided_by, "decided_at": self.decided_at,
            "note": self.note, "reviewed": self.is_decided,
        }


def decide_item(
    item: ReviewItem,
    decision: str,
    reviewer: str,
    note: str = "",
    *,
    allow_self_review: bool = False,
) -> ReviewItem:
    """Record a decision on one entitlement.

    ``allow_self_review`` defaults False. Reviewing your own access is not a review --
    separation of duties is the entire control. A customer may switch it off for a
    small team, but that choice is explicit and the caller must pass it.
    """
    if decision not in ACCESS_DECISIONS:
        raise WorkflowError(
            "decision %r is not valid; use one of %s"
            % (decision, ", ".join(ACCESS_DECISIONS))
        )
    if not (reviewer or "").strip():
        raise WorkflowError("a decision requires a named reviewer")

    if not allow_self_review and (item.person_email or "").strip().lower() == reviewer.strip().lower():
        raise WorkflowError(
            "a person cannot review their own access (%s); separation of duties is "
            "the control being tested" % reviewer
        )

    item.decision = decision
    item.decided_by = reviewer.strip()
    item.decided_at = _now().isoformat()
    item.note = (note or "")[:2000]
    return item


def campaign_state(items: List[ReviewItem], status: str) -> Dict[str, Any]:
    """Summarise a campaign honestly.

    Reports ``revocation_rate`` and ``privileged_unreviewed`` because those are the two
    numbers that reveal a rubber-stamped campaign. A 400-item review with zero
    revocations and every privileged account untouched is not a pass, and the summary
    says so in ``signals``.
    """
    total = len(items)
    decided = [i for i in items if i.is_decided]
    unreviewed = total - len(decided)

    revocations = [i for i in decided if i.decision == "revoke"]
    modifications = [i for i in decided if i.decision == "modify"]
    escalations = [i for i in decided if i.decision == "escalate"]

    privileged = [i for i in items if i.privileged]
    privileged_unreviewed = [i for i in privileged if not i.is_decided]

    signals: List[str] = []
    if total and unreviewed == 0 and not revocations and not modifications and total >= 25:
        signals.append(
            "%d entitlements reviewed with no revocation or modification; a review of "
            "this size that changes nothing usually means it was rubber-stamped" % total
        )
    if privileged_unreviewed:
        signals.append(
            "%d privileged entitlement(s) not reviewed; these are the accounts an "
            "attacker wants" % len(privileged_unreviewed)
        )
    if status == "closed" and unreviewed:
        signals.append(
            "%d entitlement(s) were never reviewed before the campaign closed" % unreviewed
        )

    return {
        "status": status,
        "total": total,
        "reviewed": len(decided),
        "unreviewed": unreviewed,
        "completion_pct": round(100.0 * len(decided) / total, 1) if total else 0.0,
        "kept": sum(1 for i in decided if i.decision == "keep"),
        "revoked": len(revocations),
        "modified": len(modifications),
        "escalated": len(escalations),
        "revocation_rate_pct": round(100.0 * len(revocations) / total, 1) if total else 0.0,
        "privileged_total": len(privileged),
        "privileged_unreviewed": len(privileged_unreviewed),
        "signals": signals,
        "honest_note": (
            "Unreviewed items are reported as unreviewed, not auto-closed. A completion "
            "figure that counts them as done would be meaningless."
        ),
    }


def can_close_campaign(items: List[ReviewItem], status: str) -> Tuple[bool, str]:
    """Refuse to close a campaign with pending items.

    NOT because closing is forbidden, but because 'closed with pending items' is exactly
    the state that hides a gap. An operator who genuinely wants to abandon the remaining
    items must mark them explicitly.
    """
    if status not in CAMPAIGN_STATUSES:
        raise WorkflowError("unknown campaign status %r" % status)
    pending = [i for i in items if not i.is_decided]
    if pending:
        return False, (
            "%d entitlement(s) are still unreviewed. Review them, or record an explicit "
            "'escalate' decision explaining why they cannot be reviewed now."
            % len(pending)
        )
    return True, ""


# ==================================================================== incidents
@dataclass
class Incident:
    """A security or privacy incident with the notification determination attached."""

    id: str = ""
    title: str = ""
    severity: str = "medium"
    status: str = "open"
    detected_at: str = ""
    contained_at: str = ""
    closed_at: str = ""
    # Personal data involvement drives Law 09-08 obligations; recorded explicitly
    # rather than inferred from the description.
    involves_personal_data: bool = False
    data_subjects_affected_estimate: int = 0
    # The notification DETERMINATION, signed by a person. Not inferred.
    notification_required: Optional[bool] = None
    notification_determined_by: str = ""
    notification_determined_at: str = ""
    regulator_notified_at: str = ""
    subjects_notified_at: str = ""
    # Post-incident review: an incident closed without one recurs.
    review_owner: str = ""
    review_due_at: str = ""
    review_completed_at: str = ""
    corrective_actions: List[str] = field(default_factory=list)
    narrative: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "severity": self.severity,
            "status": self.status, "detected_at": self.detected_at,
            "contained_at": self.contained_at, "closed_at": self.closed_at,
            "involves_personal_data": self.involves_personal_data,
            "data_subjects_affected_estimate": self.data_subjects_affected_estimate,
            "notification_required": self.notification_required,
            "notification_determined_by": self.notification_determined_by,
            "notification_determined_at": self.notification_determined_at,
            "regulator_notified_at": self.regulator_notified_at,
            "subjects_notified_at": self.subjects_notified_at,
            "review_owner": self.review_owner, "review_due_at": self.review_due_at,
            "review_completed_at": self.review_completed_at,
            "corrective_actions": self.corrective_actions,
            "narrative": self.narrative,
        }


def hours_since(start_iso: str, now: Optional[_dt.datetime] = None) -> Optional[float]:
    """Hours elapsed since an ISO timestamp, or None if unparseable."""
    if not start_iso:
        return None
    try:
        ts = _dt.datetime.fromisoformat(start_iso.replace("Z", "+00:00"))
    except ValueError:
        return None
    now = now or _now()
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=_dt.timezone.utc)
    return (now - ts).total_seconds() / 3600.0


def record_notification_determination(
    incident: Incident,
    required: bool,
    determined_by: str,
    rationale: str = "",
) -> Incident:
    """Record the human determination of whether notification is required.

    Deliberately a human act with a name and a timestamp. Whether a breach triggers a
    Law 09-08 notification depends on risk to data subjects, and no rule engine should
    assert that on a controller's behalf -- the controller is legally responsible.
    """
    if not (determined_by or "").strip():
        raise WorkflowError(
            "the notification determination must be signed by a named person; the "
            "controller is legally responsible for it"
        )
    if not incident.involves_personal_data and required:
        # Not an error, but worth surfacing: notification without personal data is
        # unusual and may indicate the involvement flag is wrong.
        pass
    incident.notification_required = bool(required)
    incident.notification_determined_by = determined_by.strip()
    incident.notification_determined_at = _now().isoformat()
    if rationale:
        incident.narrative = (incident.narrative + "\n\nNotification rationale: " +
                              rationale.strip())[:20000]
    return incident


def notification_status(incident: Incident, now: Optional[_dt.datetime] = None) -> Dict[str, Any]:
    """Where this incident stands against the notification clock.

    The clock runs from **detection**, not from containment: the obligation starts when
    the controller becomes aware. Reported against a 72-hour *processing target* which is
    labelled as a target, not a statutory deadline, because Law 09-08 does not itself
    state 72 hours.
    """
    if incident.notification_required is None:
        return {
            "state": "undetermined",
            "message": ("No notification determination has been recorded. Whether a "
                        "breach must be notified depends on risk to data subjects and "
                        "is the controller's determination, not an automatic one."),
            "hours_since_detection": hours_since(incident.detected_at, now=now),
        }

    if not incident.notification_required:
        return {
            "state": "not_required",
            "determined_by": incident.notification_determined_by,
            "determined_at": incident.notification_determined_at,
            "message": "Notification determined not to be required.",
        }

    elapsed = hours_since(incident.detected_at, now=now)

    if incident.regulator_notified_at:
        notified_after = hours_since(incident.detected_at, now=_parse(incident.regulator_notified_at))
        return {
            "state": "notified",
            "regulator_notified_at": incident.regulator_notified_at,
            "hours_to_notification": round(notified_after, 1) if notified_after is not None else None,
            "within_target": (notified_after is not None
                              and notified_after <= NOTIFICATION_TARGET_HOURS),
            "message": "Regulator notification recorded.",
        }

    if elapsed is None:
        return {"state": "unknown", "message": "detection time is not recorded"}

    overdue = elapsed > NOTIFICATION_TARGET_HOURS
    return {
        "state": "overdue" if overdue else "pending",
        "hours_since_detection": round(elapsed, 1),
        "target_hours": NOTIFICATION_TARGET_HOURS,
        "message": (
            "Notification is required and has not been recorded; %.1f hours since "
            "detection against a %d-hour processing target."
            % (elapsed, NOTIFICATION_TARGET_HOURS)
            if overdue else
            "Notification required, %.1f hours since detection, still inside the "
            "%d-hour processing target." % (elapsed, NOTIFICATION_TARGET_HOURS)
        ),
    }


def _parse(iso: str) -> Optional[_dt.datetime]:
    if not iso:
        return None
    try:
        ts = _dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=_dt.timezone.utc)


def close_incident(incident: Incident, corrective_actions: Optional[List[str]] = None) -> Incident:
    """Close an incident, refusing if the post-incident review never happened.

    An incident closed without a review is a recurrence waiting to happen, and the review
    is what an auditor asks to see. Allowing closure without it would make the field
    decorative.
    """
    if not incident.review_completed_at:
        raise WorkflowError(
            "cannot close an incident before the post-incident review is completed; "
            "the review is the evidence an auditor asks for"
        )
    if not (corrective_actions or incident.corrective_actions):
        raise WorkflowError(
            "cannot close an incident with no corrective action recorded; if genuinely "
            "nothing needs changing, record that explicitly as an action"
        )
    if corrective_actions:
        incident.corrective_actions = list(corrective_actions)
    incident.status = "closed"
    incident.closed_at = _now().isoformat()
    return incident


# ========================================================= business continuity
@dataclass
class BcpPlan:
    """A continuity plan with the facts an auditor actually asks for."""

    id: str = ""
    name: str = ""
    scope: str = ""
    rto_hours: float = 0.0          # stated target
    rpo_hours: float = 0.0
    owner: str = ""
    last_tested_at: str = ""
    last_tested_rto_hours: Optional[float] = None   # observed, not claimed
    last_tested_rpo_hours: Optional[float] = None
    test_findings: List[str] = field(default_factory=list)
    review_due_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "scope": self.scope,
            "rto_hours": self.rto_hours, "rpo_hours": self.rpo_hours,
            "owner": self.owner, "last_tested_at": self.last_tested_at,
            "last_tested_rto_hours": self.last_tested_rto_hours,
            "last_tested_rpo_hours": self.last_tested_rpo_hours,
            "test_findings": self.test_findings, "review_due_at": self.review_due_at,
        }


def bcp_test_status(plan: BcpPlan, now: Optional[_dt.datetime] = None) -> Dict[str, Any]:
    """Report whether the plan has been tested, and whether the test met the target.

    A plan that has never been tested returns ``never_tested``. It does NOT return
    "compliant" with a note -- an untested plan is an untested plan, and the difference
    between a stated RTO and an observed one is the whole point of testing.
    """
    if not plan.last_tested_at:
        return {
            "state": "never_tested",
            "message": ("This plan has never been tested. A continuity plan that has not "
                        "been exercised is an assertion, not a control."),
            "target_rto_hours": plan.rto_hours,
            "target_rpo_hours": plan.rpo_hours,
        }

    age_days = None
    tested = _parse(plan.last_tested_at)
    if tested is not None:
        reference = now if now is not None else _now()
        age_days = (reference - tested).total_seconds() / 86400.0

    met_rto = None
    if plan.last_tested_rto_hours is not None and plan.rto_hours:
        met_rto = plan.last_tested_rto_hours <= plan.rto_hours
    met_rpo = None
    if plan.last_tested_rpo_hours is not None and plan.rpo_hours:
        met_rpo = plan.last_tested_rpo_hours <= plan.rpo_hours

    problems = []
    if met_rto is False:
        problems.append(
            "tested RTO %.1fh exceeded the stated target %.1fh"
            % (plan.last_tested_rto_hours, plan.rto_hours)
        )
    if met_rpo is False:
        problems.append(
            "tested RPO %.1fh exceeded the stated target %.1fh"
            % (plan.last_tested_rpo_hours, plan.rpo_hours)
        )
    if plan.last_tested_rto_hours is None:
        problems.append("the test did not record an observed RTO")

    return {
        "state": "tested_with_gaps" if problems else "tested_and_met",
        "last_tested_at": plan.last_tested_at,
        "age_days": round(age_days, 1) if age_days is not None else None,
        "met_rto": met_rto, "met_rpo": met_rpo,
        "problems": problems,
        "findings_count": len(plan.test_findings),
        "message": (
            "Tested %s; %s" % (plan.last_tested_at,
                               "; ".join(problems) if problems
                               else "observed RTO and RPO were within target")
        ),
    }
