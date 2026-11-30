"""Cross-framework mapping: "test once, comply many" with provenance.

THE PROBLEM THIS SOLVES
-----------------------
44 curated control sets and 865 controls contain a lot of the same requirements stated in
different words. ISO 27001 A.8.9 (configuration management) and SOC 2 CC6.6
(logical access boundaries) are not identical, but a single observed fact -- "no
storage account allows public blob access" -- is legitimate evidence for both.

Without a mapping layer, a customer running ISO 27001 and SOC 2 collects the same
evidence twice, and the two assessments drift apart because different people answered
the same question on different days.

THE DANGER, WHICH THIS MODULE REFUSES TO HIDE
---------------------------------------------
"Equivalent controls" is a claim about requirements, and most cross-framework mappings
in the market are asserted rather than reasoned. Two controls can share evidence while
having **different applicability** (SOC 2 does not have an IIV category), **different
evidence periods** (Type I point-in-time vs Type II over a window), and **different
testing burden**.

So this module never says "these controls are equivalent". It says:

    these controls can share THIS EVIDENCE, with this rationale, reviewed by this
    person, at this confidence

Every link carries ``rationale``, ``confidence`` and ``reviewed_by``. An unreviewed
link is not silently trusted -- ``applicable_links`` filters it out by default, because
an unreviewed equivalence is exactly the kind of thing that silently widens a scope
claim.

EVIDENCE FRESHNESS
------------------
A control's ``cadence_days`` describes how often its evidence must be refreshed. An
observation older than that is STALE for that control -- not "passed", not "failed",
but *unknown*, which is the honest third state. Freshness is computed per control, not
per evidence item, because the same evidence can be adequate for a 365-day control and
inadequate for a 30-day one.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

# Cadence defaults by control semantics. A control that is not listed falls back to
# the framework default rather than being treated as "continuous" -- assuming
# continuous monitoring for an unlisted control is how staleness goes unnoticed.
CADENCE_BY_THEME = {
    "access_control": 30,
    "identity": 30,
    "logging": 30,
    "monitoring": 30,
    "vulnerability": 30,
    "change_management": 90,
    "asset_management": 90,
    "network": 90,
    "cryptography": 365,
    "policy": 365,
    "governance": 365,
    "supplier": 365,
}

DEFAULT_CADENCE_DAYS = 90


@dataclass
class EvidenceLink:
    """A reviewed statement that one piece of evidence supports one control.

    ``confidence`` is deliberately explicit. A ``partial`` link means the evidence
    addresses part of the requirement, and the control still needs something else --
    which is different from ``direct`` and must not be presented as full coverage.
    """

    evidence_ref: str          # e.g. "check:AWS-02" or "evidence:ev_abc"
    control_id: str            # e.g. "A.8.9"
    framework_id: str          # e.g. "iso-27001-2022"
    confidence: str = "direct"  # direct | partial | supporting
    rationale: str = ""
    reviewed_by: str = ""
    rationale_url: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_ref": self.evidence_ref,
            "control_id": self.control_id,
            "framework_id": self.framework_id,
            "confidence": self.confidence,
            "rationale": self.rationale,
            "reviewed_by": self.reviewed_by,
            "rationale_url": self.rationale_url,
            "reviewed": bool(self.reviewed_by),
        }


@dataclass
class SharedEvidence:
    """Evidence and every control it can support, with the blockers made visible."""

    evidence_ref: str
    links: List[EvidenceLink] = field(default_factory=list)
    # Controls whose cadence this evidence cannot satisfy.
    stale_for: List[str] = field(default_factory=list)
    # Controls where the evidence only partly addresses the requirement.
    partial_for: List[str] = field(default_factory=list)

    def frameworks(self) -> List[str]:
        return sorted({l.framework_id for l in self.links})

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_ref": self.evidence_ref,
            "frameworks_covered": self.frameworks(),
            "links": [l.to_dict() for l in self.links],
            "stale_for": self.stale_for,
            "partial_for": self.partial_for,
            "direct_control_count": sum(1 for l in self.links if l.confidence == "direct"),
        }


def cadence_for(control: Any, framework_default: int = DEFAULT_CADENCE_DAYS) -> int:
    """Evidence cadence in days for a control.

    Prefers an explicit ``cadence_days`` on the control, then a theme lookup, then the
    framework default. Never returns 0: a cadence of zero would mean "never stale",
    which is the one answer that must never be given by accident.
    """
    explicit = getattr(control, "cadence_days", None)
    if isinstance(explicit, int) and explicit > 0:
        return explicit

    theme = (getattr(control, "theme", "") or "").strip().lower().replace(" ", "_")
    if theme in CADENCE_BY_THEME:
        return CADENCE_BY_THEME[theme]

    return max(1, framework_default)


def age_days(observed_at: str, now: Optional[_dt.datetime] = None) -> Optional[float]:
    """Age of an ISO timestamp in days, or None if it cannot be parsed.

    Returning None rather than 0 for an unparseable timestamp matters: 0 would read as
    "just collected".
    """
    if not observed_at:
        return None
    text = observed_at.strip().replace("Z", "+00:00")
    try:
        ts = _dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    now = now or _dt.datetime.now(_dt.timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=_dt.timezone.utc)
    return (now - ts).total_seconds() / 86400.0


def freshness_state(
    observed_at: str,
    cadence_days: int,
    now: Optional[_dt.datetime] = None,
) -> Tuple[str, Optional[float]]:
    """Classify evidence as ``fresh``, ``stale`` or ``unknown``.

    Three states, not two. Mapping staleness onto "fail" would tell a customer their
    control is broken when the truth is that nobody looked recently; mapping it onto
    "pass" is worse. ``unknown`` is the honest answer and the UI must show it as such.
    """
    age = age_days(observed_at, now=now)
    if age is None:
        return "unknown", None
    if age > max(1, cadence_days):
        return "stale", age
    return "fresh", age


def applicable_links(
    links: Iterable[EvidenceLink],
    require_reviewed: bool = True,
) -> List[EvidenceLink]:
    """Filter to links that may actually be relied on.

    ``require_reviewed`` defaults True. An unreviewed equivalence has no owner and no
    rationale, so using it to widen coverage is a claim nobody has agreed to.
    """
    out = []
    for link in links:
        if require_reviewed and not link.reviewed_by:
            continue
        out.append(link)
    return out


def group_by_evidence(
    links: Iterable[EvidenceLink],
    observed_at: str = "",
    cadences: Optional[Dict[str, int]] = None,
    now: Optional[_dt.datetime] = None,
    require_reviewed: bool = True,
) -> List[SharedEvidence]:
    """Group links by evidence reference, computing staleness per control.

    This is the "test once, comply many" view: one evidence item, every framework it
    legitimately supports, and the controls it is too old or too weak for.
    """
    cadences = cadences or {}
    buckets: Dict[str, SharedEvidence] = {}

    for link in applicable_links(links, require_reviewed=require_reviewed):
        bucket = buckets.setdefault(
            link.evidence_ref, SharedEvidence(evidence_ref=link.evidence_ref)
        )
        bucket.links.append(link)

        cadence = cadences.get(link.control_id, DEFAULT_CADENCE_DAYS)
        state, _age = freshness_state(observed_at, cadence, now=now)
        if state == "stale":
            bucket.stale_for.append(link.control_id)
        elif link.confidence == "partial":
            bucket.partial_for.append(link.control_id)

    return sorted(buckets.values(), key=lambda b: b.evidence_ref)


def coverage_summary(shared: Iterable[SharedEvidence]) -> Dict[str, Any]:
    """Aggregate a set of shared-evidence groups for a dashboard.

    Reports the counts a customer needs and nothing flattering: how many controls are
    genuinely covered, how many only partly, and how many are blocked by staleness.
    """
    total_links = 0
    by_framework: Dict[str, int] = {}
    stale = 0
    partial = 0

    for group in shared:
        total_links += len(group.links)
        for link in group.links:
            by_framework[link.framework_id] = by_framework.get(link.framework_id, 0) + 1
        stale += len(group.stale_for)
        partial += len(group.partial_for)

    return {
        "evidence_items": len(list(shared)) if not isinstance(shared, list) else len(shared),
        "control_links": total_links,
        "by_framework": dict(sorted(by_framework.items())),
        "stale_links": stale,
        "partial_links": partial,
        "fully_covered_links": total_links - stale - partial,
    }
