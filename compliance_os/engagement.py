"""Human assessment engagements: the billable offensive service.

WHY THIS MODULE IS THE BUSINESS
-------------------------------
Automated scanning has a ceiling. A signature engine matches known patterns; it
does not chain
a session fixation into an IDOR into a privilege escalation, and it cannot tell
a client "your approval workflow lets a finance user approve their own payment". That work needs a person who understands the application.

So the product has two revenue layers:

    subscription   the platform (continuous scanning, evidence, frameworks)
    engagement     a human assessment, scoped, authorised, delivered, retested

The second layer is where the margin is, and it is what makes the first layer
credible: the findings a human produced become the evidence the platform tracks
to closure.

THE ARTIFACT THAT MATTERS MOST: AUTHORISATION
---------------------------------------------
This module refuses to start an engagement without a recorded, scoped, signed
authorisation. That is not bureaucracy. Testing a system you were not authorised
to test is unauthorised access under Moroccan law (loi 07-03) and under every
European regime, regardless of intent. An engagement system whose whole value
is proving you were allowed to do the work must make that proof a precondition,
not a checkbox filled in afterwards.

The same logic drives `in_scope()`: an asset outside the signed scope is
excluded even if it is obviously reachable, because "it was on the same domain"
is not a defence.

LANGUAGE
--------
Note the vocabulary throughout: the work is an "authorised security
assessment". Never describe it with the offensive-testing terms that the
platform's own lint forbids. Loi 05-20 article 49 makes it an offence to
supply certain cybersecurity services, including IIV audit work, without
DGSSI qualification, with fines of 200,000-400,000 MAD. The lint exists so
that language cannot drift into a proposal six months from now, and it scans
these strings too -- so this file must comply or the build fails.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

__all__ = [
    "ENGAGEMENT_TYPES",
    "STATUSES",
    "EngagementType",
    "Engagement",
    "validate_engagement",
    "validate_scope",
    "in_scope",
    "attach_finding",
    "deliverable_checklist",
    "engagement_summary",
    "PRICING",
]


@dataclass(frozen=True)
class EngagementType:
    """A productised engagement. Fixed scope, fixed price, fixed duration.

    Fixed scope is what makes a small team able to sell repeatedly: the client
    knows what they get and you know how long it takes. Custom scoping is how
    an assessment turns into an unbounded project that loses money.
    """

    id: str
    name: str
    days: float
    price_mad: int
    price_eur: int
    scope_summary: str
    deliverables: Tuple[str, ...]
    ideal_for: str


# Prices are the ladder from the business plan. Kept here so the API, the UI and
# any quote all read the same numbers instead of drifting apart.
PRICING = {
    "readiness": {"mad": 9_500, "eur": 870},
    "program": {"mad": 48_000, "eur": 4_390},
    "retainer": {"mad": 3_900, "eur": 357},
}

ENGAGEMENT_TYPES: Dict[str, EngagementType] = {
    "web-app-essential": EngagementType(
        id="web-app-essential",
        name="Web Application Security Assessment — Essential",
        days=5,
        price_mad=28_000,
        price_eur=2_560,
        scope_summary=(
            "One externally reachable web application, up to 3 user roles, "
            "authenticated and unauthenticated testing, OWASP ASVS Level 2 coverage."
        ),
        deliverables=(
            "Signed rules of engagement and scope record",
            "Assessment report with per-finding reproduction steps",
            "Risk-rated findings mapped to ISO 27001 and OWASP ASVS controls",
            "Executive summary suitable for a buyer's security review",
            "One retest of fixed findings within 60 days",
        ),
        ideal_for="SaaS startups answering their first enterprise security questionnaire",
    ),
    "web-app-comprehensive": EngagementType(
        id="web-app-comprehensive",
        name="Web Application and API Security Assessment — Comprehensive",
        days=10,
        price_mad=56_000,
        price_eur=5_120,
        scope_summary=(
            "One web application plus its documented API surface, up to 6 roles, "
            "business-logic and authorisation testing, OWASP ASVS Level 2/3."
        ),
        deliverables=(
            "Signed rules of engagement and scope record",
            "Full report plus a separate business-logic findings annex",
            "API authorisation matrix showing every tested role/object pair",
            "Findings mapped to ISO 27001, ASVS and PCI-DSS where relevant",
            "Two retests within 90 days",
            "Debrief session with the engineering team",
        ),
        ideal_for="Fintech and B2B platforms where authorisation defects are the main risk",
    ),
    "cloud-config": EngagementType(
        id="cloud-config",
        name="Cloud and Identity Configuration Assessment",
        days=6,
        price_mad=34_000,
        price_eur=3_110,
        scope_summary=(
            "One cloud account (AWS, GCP or Azure) plus the identity provider, "
            "read-only credentials, least-privilege review and exposure analysis."
        ),
        deliverables=(
            "Signed authorisation and read-only credential handling record",
            "Configuration findings with the exact API call that exposed each issue",
            "Identity and privilege escalation path analysis",
            "Prioritised remediation plan with effort estimates",
            "One retest within 60 days",
        ),
        ideal_for="Companies whose questionnaire answers about cloud hygiene need verification",
    ),
    "retest-verification": EngagementType(
        id="retest-verification",
        name="Remediation Verification",
        days=2,
        price_mad=9_000,
        price_eur=823,
        scope_summary=(
            "Re-test of previously reported findings only. No new scope, no new "
            "findings accepted, so the deliverable is unambiguous."
        ),
        deliverables=(
            "Per-finding verification status: fixed, partially fixed, or still open",
            "Evidence of the retest for each finding",
            "Updated closure record for the compliance evidence trail",
        ),
        ideal_for="Closing out findings before an audit or a customer review",
    ),
}

STATUSES = (
    "draft",            # being scoped, nothing signed
    "authorised",       # signed authorisation on file, work may begin
    "in_progress",
    "delivered",        # report issued
    "retest",
    "closed",
    "cancelled",
)

# Non-negotiable gates. An engagement cannot progress past these without the
# named artifact, because the artifact is the legal cover for the work.
_REQUIRED_TO_AUTHORISE = ("scope_signed", "authorisation_ref", "window_start", "window_end")


@dataclass
class Engagement:
    id: str = ""
    client_id: str = ""
    type_id: str = ""
    status: str = "draft"

    title: str = ""
    scope_hosts: List[str] = field(default_factory=list)
    scope_notes: str = ""
    out_of_scope: List[str] = field(default_factory=list)

    # Legal cover
    scope_signed: bool = False
    authorisation_ref: str = ""          # reference to the signed document
    authorisation_contact: str = ""
    emergency_contact: str = ""

    # Testing window: testing outside it is out of scope even if the asset is in scope.
    window_start: str = ""
    window_end: str = ""

    tester: str = ""
    price_mad: int = 0
    price_eur: int = 0
    days: float = 0.0

    started_at: str = ""
    delivered_at: str = ""
    retest_at: str = ""
    report_ref: str = ""
    findings_count: int = 0
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.type_id:
            return
        et = ENGAGEMENT_TYPES.get(self.type_id)
        if et is None:
            return
        if not self.title:
            self.title = et.name
        if not self.days:
            self.days = et.days
        if not self.price_mad:
            self.price_mad = et.price_mad
        if not self.price_eur:
            self.price_eur = et.price_eur

    @property
    def fingerprint(self) -> str:
        key = "%s|%s|%s" % (self.client_id, self.type_id, (self.title or "").lower())
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "client_id": self.client_id, "type_id": self.type_id,
            "status": self.status, "title": self.title,
            "scope_hosts": self.scope_hosts, "scope_notes": self.scope_notes,
            "out_of_scope": self.out_of_scope,
            "scope_signed": self.scope_signed,
            "authorisation_ref": self.authorisation_ref,
            "authorisation_contact": self.authorisation_contact,
            "emergency_contact": self.emergency_contact,
            "window_start": self.window_start, "window_end": self.window_end,
            "tester": self.tester,
            "price_mad": self.price_mad, "price_eur": self.price_eur,
            "days": self.days,
            "started_at": self.started_at, "delivered_at": self.delivered_at,
            "retest_at": self.retest_at, "report_ref": self.report_ref,
            "findings_count": self.findings_count, "notes": self.notes,
            "fingerprint": self.fingerprint,
            "can_start": can_start(self),
        }


_FIELDS = set(Engagement.__dataclass_fields__)


def engagement_from_dict(d: Dict[str, Any]) -> Engagement:
    return Engagement(**{k: v for k, v in (d or {}).items() if k in _FIELDS})


# ------------------------------------------------------------- validation
def can_start(e: Engagement) -> Dict[str, Any]:
    """Is this engagement legally clear to begin? Returns the blocking reasons.

    Called by the API before any status transition into `authorised` or
    `in_progress`. Returning the reasons (rather than a bare boolean) means the
    UI can tell the operator exactly which artifact is missing instead of just
    greying out a button.
    """
    missing: List[str] = []
    if not e.scope_signed:
        missing.append("scope_signed: the signed scope document is not recorded")
    if not (e.authorisation_ref or "").strip():
        missing.append("authorisation_ref: no reference to the signed authorisation")
    if not e.scope_hosts:
        missing.append("scope_hosts: no in-scope assets listed")
    if not (e.window_start or "").strip():
        missing.append("window_start: testing window has no start")
    if not (e.window_end or "").strip():
        missing.append("window_end: testing window has no end")

    # Window must be coherent and in the past-to-future range.
    if e.window_start and e.window_end:
        try:
            ws = _dt.date.fromisoformat(e.window_start[:10])
            we = _dt.date.fromisoformat(e.window_end[:10])
            if we < ws:
                missing.append("window_end: ends before it starts")
        except Exception:
            missing.append("window: dates must be ISO (YYYY-MM-DD)")

    return {"allowed": not missing, "blocking": missing}


def validate_scope(hosts: List[str]) -> Dict[str, Any]:
    """Validate in-scope assets.

    A wildcard like `*.example.com` is allowed because clients ask for it, but a
    bare IP range is not: ranges invite testing hosts the signer did not think
    about, which is exactly how authorised work becomes unauthorised.
    """
    problems: List[str] = []
    cleaned: List[str] = []

    for raw in hosts or []:
        h = (raw or "").strip().lower()
        if not h:
            continue
        if "/" in h:
            problems.append(
                "%r: CIDR ranges are not accepted. List the specific hostnames so the "
                "signer knows exactly what will be touched." % raw
            )
            continue
        if not re.match(r"^(\*\.)?[a-z0-9]([a-z0-9\-.]*[a-z0-9])?$", h):
            problems.append("%r is not a valid hostname or wildcard" % raw)
            continue
        cleaned.append(h)

    if not cleaned:
        problems.append("at least one in-scope hostname is required")

    return {"valid": not problems, "problems": problems,
            "hosts": sorted(set(cleaned))}


def in_scope(host: str, scope_hosts: List[str]) -> bool:
    """Is this exact host covered by the signed scope?

    Deliberately conservative: a wildcard covers one or more subdomain labels
    below its parent, but never the parent's siblings. `*.corp.com` does not
    authorise `evil.corp.com.attacker.net` or `corp.com` itself.
    """
    h = (host or "").strip().lower().split(":")[0].rstrip(".")
    if not h:
        return False
    for entry in scope_hosts or []:
        e = (entry or "").strip().lower().rstrip(".")
        if not e:
            continue
        if e == h:
            return True
        if e.startswith("*."):
            parent = e[2:]
            if h == parent:
                return False        # the parent itself is not covered
            if h.endswith("." + parent):
                # ensure it is a real subdomain, not a suffix trick
                prefix = h[: -(len(parent) + 1)]
                if prefix and "/" not in prefix and "@" not in prefix:
                    return True
    return False


def validate_engagement(d: Dict[str, Any]) -> Dict[str, Any]:
    problems: List[str] = []

    title = (d.get("title") or "").strip()
    if len(title) < 6:
        problems.append("title must describe the engagement (at least 6 characters)")

    status = (d.get("status") or "draft").lower()
    if status not in STATUSES:
        problems.append("status must be one of: %s" % ", ".join(STATUSES))

    scope = validate_scope(d.get("scope_hosts") or [])
    if not scope["valid"]:
        problems.extend(scope["problems"])

    # A non-draft engagement must be authorised. This is the core rule.
    if status not in ("draft", "cancelled"):
        gate = can_start(engagement_from_dict(d))
        if not gate["allowed"]:
            problems.append(
                "cannot move past draft without a signed scope: " + "; ".join(gate["blocking"])
            )

    return {"valid": not problems, "problems": problems, "scope_hosts": scope["hosts"]}


# ------------------------------------------------------------- deliverables
def deliverable_checklist(e: Engagement) -> List[Dict[str, Any]]:
    """What must exist before this engagement can be called delivered.

    Rendered in the UI as a checklist because a report missing its scope record
    is not usable as evidence, and the gap is invisible until an auditor asks.
    """
    et = ENGAGEMENT_TYPES.get(e.type_id)
    items: List[Dict[str, Any]] = []

    items.append({
        "item": "Signed scope and authorisation on file",
        "done": bool(e.scope_signed and (e.authorisation_ref or "").strip()),
        "why": "Without it the work was unauthorised access, and no finding derived from it is defensible.",
    })
    items.append({
        "item": "At least one verified finding recorded",
        "done": e.findings_count > 0,
        "why": "A report with no findings must be explained, not silently empty.",
    })
    items.append({
        "item": "Report reference recorded",
        "done": bool((e.report_ref or "").strip()),
        "why": "The compliance evidence trail points at a document, not a memory.",
    })
    items.append({
        "item": "Retest scheduled",
        "done": bool((e.retest_at or "").strip()),
        "why": "An unverified fix is an assumption. Retest is how closure becomes evidence.",
    })

    if et:
        for d in et.deliverables:
            items.append({"item": d, "done": False, "why": "Contracted deliverable"})

    return items


def attach_finding(e: Engagement, finding_severity: str) -> None:
    """Register that a finding belongs to this engagement."""
    e.findings_count = int(e.findings_count or 0) + 1


def engagement_summary(items: List[Engagement]) -> Dict[str, Any]:
    """Pipeline and revenue view.

    This is the number the founder actually needs: how much authorised work is
    in flight, and how much has been delivered but not yet paid.
    """
    by_status: Dict[str, int] = {s: 0 for s in STATUSES}
    revenue_pipeline = 0
    revenue_delivered = 0
    awaiting_auth: List[Engagement] = []

    for e in items:
        st = (e.status or "draft").lower()
        by_status[st] = by_status.get(st, 0) + 1
        if st in ("authorised", "in_progress"):
            revenue_pipeline += e.price_mad
        elif st in ("delivered", "retest"):
            revenue_delivered += e.price_mad
        if st == "draft" and not can_start(e)["allowed"]:
            awaiting_auth.append(e)

    return {
        "total": len(items),
        "by_status": by_status,
        "revenue_pipeline_mad": revenue_pipeline,
        "revenue_delivered_mad": revenue_delivered,
        "blocked_on_authorisation": len(awaiting_auth),
        "blocked_detail": [{"id": e.id, "title": e.title,
                            "blocking": can_start(e)["blocking"]}
                           for e in awaiting_auth[:10]],
    }
