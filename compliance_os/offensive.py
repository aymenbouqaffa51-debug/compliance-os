"""Offensive team findings: the manual work, recorded properly.

WHY THIS IS THE DIFFERENTIATOR
------------------------------
Every compliance platform stores what a checklist says. None of them store what
a human attacker actually did, verified, and proved with a working exploit. That
is the gap this module fills.

The distinction that matters to a buyer's security team:

  a checkbox   says "we have a vulnerability management process"
  a scan hit   says "the check engine matched a signature against a banner"
  this module  says "on 2026-11-14 our tester authenticated as a low-priv user,
                escalated to admin via IDOR on /api/v2/invoices/{id}, and
dumped 412 records. Here is the request, the response, and the fix."

Only the third one is evidence of a real security posture.

SLA MODEL
---------
Findings carry a remediation SLA derived from severity. The clock is not
decorative: `sla_state()` answers "is this overdue", which is what makes the
board question answerable months later.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

__all__ = [
    "SLA_DAYS",
    "STATUSES",
    "SEVERITIES",
    "OffensiveFinding",
    "sla_due_date",
    "sla_state",
    "validate_finding",
    "finding_from_dict",
    "summarise",
    "SEVERITY_ORDER",
]

SEVERITIES = ("critical", "high", "medium", "low", "info")

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Remediation SLAs in days. These are the numbers a client will be held to by
# their own auditor, so they are stated explicitly rather than left implicit.
SLA_DAYS = {
    "critical": 7,
    "high": 30,
    "medium": 90,
    "low": 180,
    "info": 365,
}

# The lifecycle. "verified" means the tester confirmed exploitability, not that
# they merely suspected it -- the word is used strictly.
STATUSES = (
    "open",
    "triaged",
    "in_progress",
    "fixed",
    "verified_fixed",
    "accepted_risk",
    "false_positive",
    "duplicate",
)

_OPEN_STATUSES = {"open", "triaged", "in_progress"}


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def sla_due_date(severity: str, reported_at: Optional[str] = None) -> str:
    """When remediation is due, ISO date. Empty on unknown severity."""
    days = SLA_DAYS.get((severity or "").lower())
    if days is None:
        return ""
    base = _now()
    if reported_at:
        try:
            base = _dt.datetime.fromisoformat(reported_at.replace("Z", "+00:00"))
            if base.tzinfo is None:
                base = base.replace(tzinfo=_dt.timezone.utc)
        except Exception:
            pass
    return (base + _dt.timedelta(days=days)).date().isoformat()


def sla_state(severity: str, due: str, status: str) -> Dict[str, Any]:
    """Where this finding stands against its SLA.

    Returns a dict so the UI and the agent both read from one computation:
      state:   ok | due_soon | overdue | closed | unknown
      days_left: negative when overdue
    """
    if (status or "").lower() in ("fixed", "verified_fixed", "false_positive", "duplicate"):
        return {"state": "closed", "days_left": None, "due": due}
    if not due:
        return {"state": "unknown", "days_left": None, "due": ""}
    try:
        due_date = _dt.date.fromisoformat(due)
    except Exception:
        return {"state": "unknown", "days_left": None, "due": due}

    today = _now().date()
    days_left = (due_date - today).days
    if days_left < 0:
        state = "overdue"
    elif days_left <= 7:
        state = "due_soon"
    else:
        state = "ok"
    return {"state": state, "days_left": days_left, "due": due}


@dataclass
class OffensiveFinding:
    """A verified finding from the human offensive team."""

    id: str = ""
    title: str = ""
    severity: str = "medium"
    status: str = "open"
    category: str = ""            # e.g. "IDOR", "SQLi", "SSRF", "auth bypass"
    asset: str = ""               # host/endpoint/application
    endpoint: str = ""            # specific path or resource

    description: str = ""
    impact: str = ""
    reproduction: str = ""        # the actual steps the tester executed
    remediation: str = ""
    proof: List[str] = field(default_factory=list)   # request/response excerpts, artifact paths

    cve_ids: List[str] = field(default_factory=list)
    cwe_ids: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_vector: str = ""

    # Linkage -- this is what makes it compliance evidence rather than a ticket.
    controls: List[str] = field(default_factory=list)      # e.g. ["A.8.8", "MA05-20-12"]
    """A check that was matched by a scan finding, if any.

    The field name is the legacy spelling of the engine that produced it. It is
    part of the persisted schema and the JSON the API returns, so it is kept as
    a wire name for compatibility; nothing in the UI renders it.
    """
    nuclei_template: str = ""

    tester: str = ""
    verified: bool = False
    reported_at: str = ""
    due_at: str = ""
    resolved_at: str = ""

    def __post_init__(self) -> None:
        if not self.reported_at:
            self.reported_at = _now().strftime("%Y-%m-%dT%H:%M:%SZ")
        if not self.due_at:
            self.due_at = sla_due_date(self.severity, self.reported_at)

    @property
    def fingerprint(self) -> str:
        """Identity across re-imports: same title on same asset is the same issue."""
        key = "%s|%s|%s" % (
            re.sub(r"\s+", " ", (self.title or "").lower()).strip(),
            (self.asset or "").lower(),
            (self.endpoint or "").lower(),
        )
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]

    @property
    def is_open(self) -> bool:
        return (self.status or "").lower() in _OPEN_STATUSES

    def sla(self) -> Dict[str, Any]:
        return sla_state(self.severity, self.due_at, self.status)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "category": self.category,
            "asset": self.asset,
            "endpoint": self.endpoint,
            "description": self.description,
            "impact": self.impact,
            "reproduction": self.reproduction,
            "remediation": self.remediation,
            "proof": self.proof,
            "cve_ids": self.cve_ids,
            "cwe_ids": self.cwe_ids,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "controls": self.controls,
            "nuclei_template": self.nuclei_template,
            "tester": self.tester,
            "verified": self.verified,
            "reported_at": self.reported_at,
            "due_at": self.due_at,
            "resolved_at": self.resolved_at,
            "sla": self.sla(),
            "fingerprint": self.fingerprint,
        }


_FIELDS = set(OffensiveFinding.__dataclass_fields__)


def finding_from_dict(d: Dict[str, Any]) -> OffensiveFinding:
    return OffensiveFinding(**{k: v for k, v in (d or {}).items() if k in _FIELDS})


def validate_finding(d: Dict[str, Any]) -> Dict[str, Any]:
    """Validate before it becomes evidence.

    An offensive finding that cannot be reproduced is a rumour. This enforces
    the minimum that makes it answerable in a client meeting: a title, a
    severity, an asset, and reproduction steps.
    """
    problems: List[str] = []

    title = (d.get("title") or "").strip()
    if len(title) < 8:
        problems.append("title must be at least 8 characters and describe the issue")

    sev = (d.get("severity") or "").lower()
    if sev not in SEVERITIES:
        problems.append("severity must be one of: %s" % ", ".join(SEVERITIES))

    status = (d.get("status") or "open").lower()
    if status not in STATUSES:
        problems.append("status must be one of: %s" % ", ".join(STATUSES))

    if not (d.get("asset") or "").strip():
        problems.append("asset is required -- a finding with no affected asset cannot be actioned")

    repro = (d.get("reproduction") or "").strip()
    if len(repro) < 20:
        problems.append(
            "reproduction must describe the steps actually executed (at least 20 characters); "
            "a finding that cannot be reproduced is a rumour, not evidence"
        )

    if not d.get("verified"):
        problems.append(
            "verified must be true: the offensive team confirms exploitability before a finding "
            "is recorded as evidence. Use a scan hit for unconfirmed signals."
        )

    cvss = d.get("cvss_score")
    if cvss is not None:
        try:
            v = float(cvss)
            if v < 0 or v > 10:
                problems.append("cvss_score must be between 0 and 10")
        except (TypeError, ValueError):
            problems.append("cvss_score must be a number")

    return {"valid": not problems, "problems": problems}


def summarise(findings: List[OffensiveFinding]) -> Dict[str, Any]:
    """Aggregate for the dashboard and the agent.

    `blocking` counts open high/critical findings, which is the number that
    should stop a client claiming they are audit-ready.
    """
    by_sev = {s: 0 for s in SEVERITIES}
    by_status: Dict[str, int] = {}
    overdue: List[OffensiveFinding] = []
    open_high = 0

    for f in findings:
        sev = (f.severity or "info").lower()
        by_sev[sev] = by_sev.get(sev, 0) + 1
        st = (f.status or "open").lower()
        by_status[st] = by_status.get(st, 0) + 1
        if f.is_open:
            if sev in ("critical", "high"):
                open_high += 1
            if f.sla().get("state") == "overdue":
                overdue.append(f)

    overdue.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.due_at))

    return {
        "total": len(findings),
        "by_severity": by_sev,
        "by_status": by_status,
        "open_high_or_critical": open_high,
        "blocking": open_high,
        "overdue": len(overdue),
        "overdue_findings": [f.to_dict() for f in overdue[:20]],
        "verified": sum(1 for f in findings if f.verified),
    }


# Where automation stops
# This list exists because the product must be honest about its own limits. Every
# item here is something a template cannot decide, either because it requires
# understanding intent, holding two sessions at once, or knowing the business
# rule the code was supposed to enforce.

AUTOMATION_LIMITS = [
    {
        "id": "business-logic",
        "name": "Business logic flaws",
        "why": "A scanner cannot know your pricing rules. It cannot tell that a discount "
               "code applies twice, or that an approval workflow lets the requester approve "
               "their own payment. Deciding that requires reading your specification.",
    },
    {
        "id": "idor",
        "name": "Broken object-level authorization (IDOR)",
        "why": "Proving it needs two authenticated identities and a deliberate attempt to "
               "read the other's object. A template sees one response and no context.",
    },
    {
        "id": "auth-bypass",
        "name": "Authentication and session bypass",
        "why": "Session fixation, token confusion and privilege escalation need state carried "
               "across requests and an understanding of what 'privileged' means here.",
    },
    {
        "id": "chained-exploits",
        "name": "Chained exploits",
        "why": "The high-impact cases are chains: an open redirect into a token leak into "
               "account takeover. Each link may be low severity alone, so no single template "
               "flags the combination.",
    },
    {
        "id": "manual-proxy-testing",
        "name": "Manual request manipulation",
        "why": "Intercepting and editing a live session -- parameter pollution, header "
               "smuggling, race conditions -- is interactive work by definition.",
    },
    {
        "id": "cloud-identity-paths",
        "name": "Cloud identity escalation paths",
        "why": "Mapping which role can assume which, and where that reaches customer data, "
               "requires reasoning across the whole IAM graph rather than matching rules.",
    },
]


# Methodologies a specialist engagement can be scoped to.
METHODOLOGIES = {
    "web": "Web application, authenticated and unauthenticated",
    "api": "API surface, authorization matrix across roles",
    "cloud": "Cloud configuration and identity escalation paths",
    "internal": "Internal network, assumed-breach perspective",
    "mobile": "Mobile application and its backend",
}

# Why the buyer is commissioning the work -- drives which controls are evidenced.
COMPLIANCE_DRIVERS = {
    "iso-27001": "ISO/IEC 27001:2022 certification",
    "soc2": "SOC 2 Type II report",
    "pci-dss": "PCI DSS v4.0 assessment",
    "loi-05-20": "Loi 05-20 (Morocco) obligations",
    "loi-09-08": "Loi 09-08 / CNDP personal-data obligations",
    "customer-review": "Enterprise customer security review",
}


@dataclass
class SpecialistRequest:
    """A scoped request for human assessment work.

    Deliberately separate from `Engagement` (the commercial/delivery record):
    this is the ask, which may be raised by the client or by the account owner
    before any contract exists. Keeping them apart means a prospective customer
    can request an assessment without the platform creating a fake engagement.
    """

    client_id: str = ""
    methodology: str = "web"
    compliance_driver: str = ""
    targets: List[str] = field(default_factory=list)
    roles_to_test: int = 2
    notes: str = ""
    requested_by: str = ""
    urgency: str = "normal"          # normal | high | incident
    created_at: str = ""

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = _now().strftime("%Y-%m-%dT%H:%M:%SZ")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "client_id": self.client_id,
            "methodology": self.methodology,
            "methodology_label": METHODOLOGIES.get(self.methodology, self.methodology),
            "compliance_driver": self.compliance_driver,
            "compliance_driver_label": COMPLIANCE_DRIVERS.get(
                self.compliance_driver, self.compliance_driver),
            "targets": self.targets,
            "roles_to_test": self.roles_to_test,
            "notes": self.notes,
            "requested_by": self.requested_by,
            "urgency": self.urgency,
            "created_at": self.created_at,
        }


def validate_specialist_request(d: Dict[str, Any]) -> Dict[str, Any]:
    """Check a specialist request before it is accepted.

    A request with no named targets cannot be scoped, and a request with no
    compliance driver has no defined purpose -- both waste a specialist's day.
    """
    problems: List[str] = []

    method = (d.get("methodology") or "").lower()
    if method not in METHODOLOGIES:
        problems.append("methodology must be one of: %s" % ", ".join(sorted(METHODOLOGIES)))

    driver = (d.get("compliance_driver") or "").lower()
    if driver and driver not in COMPLIANCE_DRIVERS:
        problems.append(
            "compliance_driver must be one of: %s" % ", ".join(sorted(COMPLIANCE_DRIVERS)))

    targets = d.get("targets") or []
    if not targets:
        problems.append(
            "at least one target is required; without a named scope the request "
            "cannot be priced or authorised")

    urgency = (d.get("urgency") or "normal").lower()
    if urgency not in ("normal", "high", "incident"):
        problems.append("urgency must be normal, high or incident")

    return {"valid": not problems, "problems": problems}


def coverage_gap(automated_findings: int, has_specialist: bool) -> Dict[str, Any]:
    """What the automated layer has NOT covered.

    The Security page shows this next to the scan results. A client with 40
    automated findings and no specialist engagement has a blind spot in exactly
    the categories that cause breaches, and the product should say so rather
    than letting a green scan imply completeness.
    """
    covered = ["Signatures, CVEs, exposed panels, TLS/DNS hygiene"]
    uncovered = [x["name"] for x in AUTOMATION_LIMITS]
    return {
        "automated_findings": automated_findings,
        "has_specialist_engagement": has_specialist,
        "covered_by_automation": covered,
        "not_covered": uncovered,
        "limits_detail": AUTOMATION_LIMITS,
        "message": (
            "Automated scanning covers known patterns only."
            if not has_specialist else
            "A specialist engagement is in place, which covers the categories "
            "automated scanning cannot reach."
        ),
    }
