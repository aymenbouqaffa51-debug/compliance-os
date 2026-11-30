"""Control state reconciliation: the single source of truth for readiness.

THE BUG THIS MODULE EXISTS TO FIX
---------------------------------
Before this, evidence and readiness were two disconnected worlds. A monitor run
wrote `PASS`/`FAIL` rows to `monitor_runs`; the check engine wrote to
`scan_findings`; CVE matching wrote to `cve_exposures`; the offensive team wrote to
`offensive_findings`. Meanwhile `control_states` sat at `not_assessed` forever.

The consequence was visible on the dashboard and fatal to the product:

    Open gaps        0
    Not assessed     500
    Readiness        0.0%   (across all 15 frameworks)

A client could have six failing perimeter checks and a verified critical IDOR,
and the platform would happily report zero gaps. That is not a cosmetic bug: it
is the platform lying about the one number the customer bought it for.

THE MODEL
---------
Evidence arrives from independent sources and each one carries a claim about
specific controls. Reconciliation gathers every claim, resolves conflicts by a
fixed precedence rule, and writes one authoritative state per control.

Automated decision rules, most adverse first:

    1. verified offensive finding / KEV / high-impact open signal -> gap
    2. failing mapped monitor check                              -> gap
    3. medium open signal                                       -> partial
    4. a decisive pass with no open or unavailable check         -> implemented
    5. only unavailable/unknown checks                           -> not_assessed

A successful check proves only the control aspect it actually tests. If another
mapped check errored, the platform must not turn the partial observation into a
100%-implemented assertion. Signed human assessments are preserved separately.

WHAT IS NEVER OVERWRITTEN
-------------------------
A human assessor's explicit judgement is not silently replaced by an automated
signal. If someone marks a control `implemented` with a note, reconciliation
records that an automated source disagrees but leaves the state alone and flags
it. Automating away human judgement is how compliance tools lose their users'
trust -- and it is also how a real gap gets buried.

Open technical findings remain visible as automated observations and conflicts;
they do not rewrite a signed human decision. The customer can then review and
re-sign the control after remediation, preserving who made the governance decision.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

__all__ = [
    "SOURCES",
    "EvidenceClaim",
    "ReconcileResult",
    "CWE_TO_CONTROLS",
    "TAG_TO_CONTROLS",
    "controls_for_cwe",
    "controls_for_tags",
    "resolve_state",
    "explain",
]

# Where a state came from. Stored so the UI can answer "why is this a gap?"
# without re-deriving it from six tables.
#
# `active_check` is what the active check layer reports now. `nuclei` is the
# legacy spelling of the same source: it is still accepted on input because rows
# written before the rebrand and older callers use it, and `_alias()` normalises
# it so both mean one source everywhere downstream. See docs/VULN-REBRAND.md.
SOURCES = (
    "manual",
    "monitor",
    "active_check",
    "nuclei",          # legacy alias for active_check; kept, never dropped
    "cve",
    "offensive",
    "policy",
)

# Legacy source spellings -> the value used from now on.
_SOURCE_ALIASES = {"nuclei": "active_check"}


def _alias(source: str) -> str:
    """Normalise a legacy source name to its current spelling."""
    return _SOURCE_ALIASES.get(source, source)


# A label for each source, used in place of the raw key in user-visible text.
# Any source without an entry falls back to its own key, so adding a source
# cannot silently produce a blank explanation.

# Ranking used when two claims disagree. Higher wins.
_PRECEDENCE = {
    "offensive": 100,
    "cve": 80,
    "active_check": 70,
    "nuclei": 70,       # legacy alias
    "monitor": 50,
    "policy": 30,
    "manual": 200,      # human judgement outranks everything for non-critical
}


@dataclass
class EvidenceClaim:
    """One source's assertion about one control.

    `direction` is deliberately coarse: "open" means this evidence demonstrates
the control is NOT working, "clear" means it demonstrates it is. Keeping it
binary means new sources cannot invent half-states that the resolver does not
understand.
    """

    framework_id: str
    control_id: str
    source: str
    direction: str          # "open" | "clear" | "unknown"
    severity: str = "medium"
    state: str = "gap"      # proposed state when direction == open
    detail: str = ""
    ref: str = ""           # check id / check name / finding id

    def __post_init__(self) -> None:
        # Normalise a legacy source spelling once, at construction, so every
        # consumer downstream (precedence, grouping, explanation text) sees the
        # current name and the two spellings can never diverge in behaviour.
        self.source = _alias(self.source)

    @property
    def rank(self) -> int:
        return _PRECEDENCE.get(self.source, 10)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "framework_id": self.framework_id,
            "control_id": self.control_id,
            "source": self.source,
            "direction": self.direction,
            "severity": self.severity,
            "state": self.state,
            "detail": self.detail,
            "ref": self.ref,
        }


# --------------------------------------------------------------- mappings
# CWE -> ISO 27001:2022 Annex A control id.
#
# Findings from the active check layer carry CWE ids and not compliance
# controls, so this table is
# what connects a technical detection to an auditable requirement. It is
# deliberately small and defensible: only mappings where the control genuinely
# addresses the weakness class. A padded table would produce nonsense such as
# "XSS violates physical security".
CWE_TO_CONTROLS: Dict[str, List[str]] = {
    # Injection and input handling
    "CWE-79": ["A.8.28"],    # XSS -> secure coding
    "CWE-89": ["A.8.28"],    # SQLi -> secure coding
    "CWE-77": ["A.8.28"],    # command injection
    "CWE-78": ["A.8.28"],
    "CWE-94": ["A.8.28"],    # code injection
    "CWE-611": ["A.8.28"],   # XXE
    "CWE-502": ["A.8.28"],   # deserialization
    # Access control
    "CWE-639": ["A.5.15", "A.5.18"],    # IDOR -> information access restriction
    "CWE-284": ["A.5.15", "A.5.18"],    # improper access control
    "CWE-862": ["A.5.15", "A.5.18"],    # missing authorization
    "CWE-863": ["A.5.15", "A.5.18"],    # incorrect authorization
    "CWE-269": ["A.8.2"],    # privilege management
    # Authentication and session
    "CWE-287": ["A.8.5"],    # improper authentication
    "CWE-384": ["A.8.5"],    # session fixation
    "CWE-307": ["A.8.5"],    # brute force
    "CWE-798": ["A.8.5"],    # hardcoded credentials
    "CWE-522": ["A.8.5"],
    # Cryptography and transport
    "CWE-295": ["A.8.24"],   # improper cert validation
    "CWE-326": ["A.8.24"],   # weak encryption
    "CWE-327": ["A.8.24"],   # broken crypto
    "CWE-319": ["A.8.24"],   # cleartext transmission
    "CWE-312": ["A.8.10"],   # cleartext storage
    # Exposure and disclosure
    "CWE-200": ["A.8.12"],   # information disclosure -> data leakage prevention
    "CWE-209": ["A.8.28"],   # error message info leak
    "CWE-532": ["A.8.12"],   # log info exposure
    "CWE-548": ["A.5.15", "A.5.18"],    # directory listing
    # Configuration
    "CWE-16": ["A.8.9"],     # configuration
    "CWE-1188": ["A.8.9"],
    "CWE-942": ["A.8.20"],   # permissive CORS -> network security
    "CWE-1004": ["A.8.24"],
    # Availability
    "CWE-400": ["A.8.14"],    # resource exhaustion -> capacity management
    "CWE-770": ["A.8.14"],
    # Supply chain
    "CWE-1104": ["A.8.8"],   # unmaintained component -> vulnerability mgmt
    "CWE-1035": ["A.8.8"],
    "CWE-1395": ["A.8.8"],
}

# Check-engine tag -> ISO control. Tags are how a check declares what
# class of weakness it tests, which is the same question a control answers.
TAG_TO_CONTROLS: Dict[str, List[str]] = {
    "cve": ["A.8.8"],
    "cves": ["A.8.8"],
    "exposure": ["A.8.12"],
    "exposures": ["A.8.12"],
    "config": ["A.8.9"],
    "misconfig": ["A.8.9"],
    "misconfiguration": ["A.8.9"],
    "ssl": ["A.8.24"],
    "tls": ["A.8.24"],
    "headers": ["A.8.24"],
    "hsts": ["A.8.24"],
    "cors": ["A.8.20"],
    "xss": ["A.8.28"],
    "sqli": ["A.8.28"],
    "injection": ["A.8.28"],
    "lfi": ["A.8.28"],
    "rfi": ["A.8.28"],
    "ssrf": ["A.8.28"],
    "rce": ["A.8.28"],
    "auth": ["A.8.5"],
    "default-login": ["A.8.5"],
    "takeover": ["A.8.20"],
    "dns": ["A.8.20"],
    "panel": ["A.8.9"],
    "backup": ["A.8.13"],
    "logs": ["A.8.15"],
}


def controls_for_cwe(cwe_ids: Iterable[str]) -> Set[str]:
    out: Set[str] = set()
    for raw in cwe_ids or []:
        c = str(raw).strip().upper()
        if not c.startswith("CWE-"):
            c = "CWE-" + c
        out.update(CWE_TO_CONTROLS.get(c, []))
    return out


def controls_for_tags(tags: Iterable[str]) -> Set[str]:
    out: Set[str] = set()
    for t in tags or []:
        out.update(TAG_TO_CONTROLS.get(str(t).strip().lower(), []))
    return out


# --------------------------------------------------------------- resolver
def resolve_state(
    claims: List[EvidenceClaim],
    manual_state: str = "not_assessed",
    manual_is_human: bool = True,
) -> Tuple[str, Optional[EvidenceClaim], List[str]]:
    """Resolve competing claims into one state.

    Returns (state, deciding_claim, notes).

    Signed human assessment is immutable to automated reconciliation. The resolver
    retains the automated conflict as a review note; it never rewrites the assessor's
    choice.
    """
    if not claims:
        return (manual_state or "not_assessed", None, [])

    open_claims = [c for c in claims if c.direction == "open"]
    clear_claims = [c for c in claims if c.direction == "clear"]
    unknown_claims = [c for c in claims if c.direction not in {"open", "clear"}]

    notes: List[str] = []

    # A signed human assessment is an explicit governance decision. Automation may
    # disagree and must surface that disagreement, but it must not mutate the
    # human's assessment or effective state. This applies to every signed state,
    # including partial/gap/N/A, not only implemented. A critical CVE or exploit
    # still appears as a separate open finding and attention item; it does not
    # rewrite the assessor's record behind their back.
    if manual_is_human and manual_state in (
        "implemented", "partial", "gap", "not_applicable"
    ):
        open_claims.sort(key=lambda c: (c.rank, c.severity == "critical"), reverse=True)
        clear_claims.sort(key=lambda c: c.rank, reverse=True)
        deciding = open_claims[0] if open_claims else (clear_claims[0] if clear_claims else None)
        contradicts = bool(
            (manual_state in ("implemented", "not_applicable") and open_claims)
            or (manual_state in ("gap", "partial") and clear_claims)
        )
        if contradicts and deciding is not None:
            notes.append(
                "signed human assessment %r preserved; automated source %s reports %s (%s); review conflict"
                % (manual_state, deciding.source, deciding.direction, deciding.ref or "n/a")
            )
        return (manual_state, None, notes)

    if open_claims:
        open_claims.sort(key=lambda c: (c.rank, c.severity == "critical"), reverse=True)
        deciding = open_claims[0]

        state = "gap" if deciding.severity in ("critical", "high") else "partial"
        if deciding.state in ("gap", "partial"):
            state = deciding.state

        others = len(open_claims) - 1
        if others:
            notes.append("%d further open signal(s) on this control" % others)
        return (state, deciding, notes)

    # Human judgement wins over an automated pass: a config check passing does
    # not prove a control is implemented, only that one aspect of it is.
    if manual_is_human and manual_state not in ("not_assessed", ""):
        return (manual_state, None, notes)

    # A PASS cannot establish implementation when another mapped check failed to
    # execute. Keep the control unassessed until all relevant automated checks have
    # a decisive result; errors remain visible in their own evidence snapshots.
    if unknown_claims:
        notes.append("%d mapped automated check(s) could not be evaluated" % len(unknown_claims))
        return ("not_assessed", unknown_claims[0], notes)

    clear_claims.sort(key=lambda c: c.rank, reverse=True)
    deciding = clear_claims[0]
    return ("implemented", deciding, notes)


# --------------------------------------------------------------- results
@dataclass
class ReconcileResult:
    client_id: str
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    gaps: int = 0
    partial: int = 0
    implemented: int = 0
    not_assessed: int = 0
    not_applicable: int = 0
    conflicts: int = 0
    by_source: Dict[str, int] = field(default_factory=dict)
    frameworks: List[Dict[str, Any]] = field(default_factory=list)
    duration_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "client_id": self.client_id,
            "created": self.created,
            "updated": self.updated,
            "unchanged": self.unchanged,
            "gaps": self.gaps,
            "partial": self.partial,
            "implemented": self.implemented,
            "not_assessed": self.not_assessed,
            "not_applicable": self.not_applicable,
            "conflicts": self.conflicts,
            "by_source": self.by_source,
            "frameworks": self.frameworks,
            "duration_ms": round(self.duration_ms, 1),
        }


def explain(claim: Optional[EvidenceClaim], state: str) -> str:
    """One line the UI can render verbatim as the 'why'."""
    if claim is None:
        return {
            "not_assessed": "Not yet assessed. No evidence source covers this control.",
            "implemented": "Marked implemented by a human assessor.",
            "not_applicable": "Excluded as not applicable to this client.",
            "partial": "Partially implemented per human assessment.",
            "gap": "Marked gap by a human assessor.",
        }.get(state, state)

    label = {
        "monitor": "Automated configuration monitor",
        "active_check": "Active check engine",
        "nuclei": "Active check engine",
        "cve": "CVE / KEV exposure match",
        "offensive": "Verified specialist assessment finding",
        "policy": "Published and acknowledged policy",
        "manual": "Human assessor",
    }.get(claim.source, claim.source)

    if claim.direction == "open":
        return "%s reports an open %s issue (%s)%s" % (
            label, claim.severity, claim.ref or "n/a",
            ": " + claim.detail if claim.detail else "")
    return "%s confirms this control (%s)%s" % (
        label, claim.ref or "n/a",
        ": " + claim.detail if claim.detail else "")
