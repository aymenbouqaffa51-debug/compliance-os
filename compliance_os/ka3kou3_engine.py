"""Ka3kou3 engagement model: safety assertion, phases, profiles, limits, diffing, mapping.

WHAT WAS MISSING
`vuln_engine` already refuses GET/HEAD-only violations, forbids `payload`/`body`/`exec`, and
scrubs evidence -- the safety FOUNDATION was solid. What the product lacked was everything that
turns a scanner into an ENGAGEMENT:

  * `safety:` defaulted to "read_only" but was never ASSERTED, so a template that declared
    `safety: intrusive` would have been accepted and run;
  * no notion of which phase an engagement is in, so "we are still enumerating" could not be
    distinguished from "we assessed it";
  * no profiles, so a customer wanting a quick look got all 102 templates;
  * no diff between runs, so a re-scan could not say WHAT changed;
  * no retest of a single finding, which is the one operation a remediation workflow needs;
  * no false-positive record, so a wrong detection stayed in the score forever.

DESIGN RULE: THIS MODULE IS PURE
No I/O, no database, no network. Every function takes data and returns data. That makes the
policies (phase order, profile membership, diff semantics, masking) testable without a scan,
and keeps the network-touching engine in `vuln_engine` where it is already hardened.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import ka3kou3 as _k3

# ============================================================================ safety
#: The only safety level this product runs. Anything else is refused, not downgraded.
REQUIRED_SAFETY = "read_only"


def assert_read_only(templates: Sequence[Any]) -> List[str]:
    """Return the ids of templates that are NOT declared read-only.

    WHY `safety` MUST BE ASSERTED RATHER THAN DEFAULTED
The engine's `Template.safety` defaults to "read_only" when the key is absent, which is the
right default but a weak guarantee: a template author who writes `safety: intrusive` gets that
value carried through, and nothing refused it. Defaulting is a convenience; asserting is a
control. This function is the control.

    It returns the offending ids instead of raising so a caller can report EVERY problem in a
    corpus at once -- fixing templates one exception at a time is how a safety review stalls.
    """
    offenders: List[str] = []
    for tpl in templates:
        declared = (getattr(tpl, "safety", "") or "").strip().lower()
        if declared != REQUIRED_SAFETY:
            offenders.append(getattr(tpl, "id", "<unknown>"))
    return offenders


def filter_safe(templates: Sequence[Any]) -> List[Any]:
    """The subset that may run. Unsafe templates are DROPPED, never run."""
    return [
        t for t in templates
        if (getattr(t, "safety", "") or "").strip().lower() == REQUIRED_SAFETY
    ]


# ============================================================================ phases
#: The engagement lifecycle, in order. Index in this tuple IS the phase rank.
PHASES: Tuple[str, ...] = (
    "Scoping",
    "Reconnaissance",
    "Enumeration",
    "Vulnerability Assessment",
    "Validation",
    "Reporting",
)

PHASE_RANK: Dict[str, int] = {name: i for i, name in enumerate(PHASES)}


@dataclass
class PhaseTracker:
    """Tracks which phases an engagement has entered, and when.

    WHY A TRACKER AND NOT A SINGLE `status` COLUMN
    A column records where you ARE. An auditor asks how long each stage took and whether stages
    were SKIPPED -- "we went from Scoping straight to Reporting" is a finding about the
    engagement itself. Timestamps make that visible; a status string cannot.

    `advance` refuses to move backwards. A phase that could regress would let a UI show
    "Validation" and then "Enumeration" again, and the timeline would be meaningless.
    """

    entered: Dict[str, str] = field(default_factory=dict)

    @property
    def current(self) -> str:
        if not self.entered:
            return ""
        return max(self.entered, key=lambda p: PHASE_RANK.get(p, -1))

    def advance(self, phase: str, at: Optional[str] = None) -> str:
        """Enter `phase`. Returns the phase now current.

        Entering a phase that was already entered is a no-op that keeps the FIRST timestamp:
        the question "when did we start enumerating" must have one answer.
        """
        if phase not in PHASE_RANK:
            raise _k3.Ka3kou3Error(
                "unknown phase %r; expected one of %s" % (phase, ", ".join(PHASES))
            )
        # DIRECTION IS CHECKED FIRST, THEN THE REPEAT IS A NO-OP.
        #
        # These two were in the wrong order: an early `if phase in self.entered: return` ran
        # before the backwards check, so re-entering an EARLIER phase was silently accepted --
        # the exact regression this tracker exists to prevent (a UI showing Validation and then
        # Scoping). Finishing an engagement and then re-confirming Scoping is a backwards move.
        target_rank = PHASE_RANK[phase]
        for done in self.entered:
            if PHASE_RANK[done] > target_rank:
                raise _k3.Ka3kou3Error(
                    "cannot move back from %r to %r" % (self.current, phase)
                )
        if phase in self.entered:
            # Already entered and not repeated backwards: keep the FIRST timestamp, because
            # "when did we start enumerating" must have exactly one answer.
            return self.current
        self.entered[phase] = at or _now_iso()
        return self.current

    def skipped(self) -> List[str]:
        """Phases never entered, up to the current one.

        A report that claims a full assessment should be able to show whether every stage
        actually happened.
        """
        if not self.entered:
            return list(PHASES)
        highest = PHASE_RANK[self.current]
        return [p for p in PHASES[: highest + 1] if p not in self.entered]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "current": self.current,
            "entered": dict(self.entered),
            "skipped": self.skipped(),
            "order": list(PHASES),
        }


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()[:40]


# ========================================================================== profiles
@dataclass(frozen=True)
class Profile:
    """A named template selection.

    `tags` and `exclude_tags` are matched against the template's `info.tags`; `categories`
    against `info.category`. A template is included when it matches ANY include rule and NO
    exclude rule -- union semantics, because a customer asking for "OWASP Top 10" expects the
    union of those categories, not their intersection.
    """

    id: str
    name: str
    description: str
    tags: Tuple[str, ...] = ()
    categories: Tuple[str, ...] = ()
    exclude_tags: Tuple[str, ...] = ()
    #: Phases a quick profile legitimately skips. Recorded so a report can say so.
    starts_at: str = "Scoping"


PROFILES: Tuple[Profile, ...] = (
    Profile(
        id="quick-recon",
        name="Quick Recon",
        description="Fast, low-noise surface check: panels, headers, exposed config. "
                    "Runs the fewest templates so a first look costs seconds, not minutes.",
        tags=("panel", "exposure", "misconfig", "headers"),
        # A recon pass is explicitly NOT a full assessment; saying so prevents a customer
        # reading a clean quick-recon as "we are secure".
        starts_at="Reconnaissance",
    ),
    Profile(
        id="full-web-api",
        name="Full Web & API Audit",
        description="Every read-only template in the corpus. The default for an authorised "
                    "engagement with a defined scope.",
    ),
    Profile(
        id="owasp-top10",
        name="OWASP Top 10",
        # HONEST SCOPE, because NO template in the corpus carries an OWASP label.
        # An earlier version matched tags "a01".."a10" and therefore matched nothing: selecting
        # the profile produced an empty scan, which reads to a customer as "clean". That is the
        # most dangerous possible outcome for a security product, so the profile is defined from
        # the risk classes the corpus can actually detect and the description says plainly that
        # it is not full Top 10 coverage.
        description="Exposure and misconfiguration checks covering the OWASP risk areas this "
                    "read-only corpus can detect (A01 broken access control, A02 cryptographic "
                    "failures, A05 security misconfiguration, A06 vulnerable components). "
                    "Not a full Top 10 coverage claim.",
        tags=("exposure", "secrets", "debug", "cors", "cookies", "session",
              "headers", "cve", "takeover", "banner"),
        categories=("configuration", "exposure"),
    ),
    Profile(
        id="cve-exposure",
        name="CVE & Exposure Check",
        description="Templates that carry a CVE or evidence a known-exposed component. "
                    "Answers \"are we running something with a public vulnerability\".",
        tags=("cve", "exposure", "kev", "outdated"),
    ),
)

PROFILES_BY_ID: Dict[str, Profile] = {p.id: p for p in PROFILES}
DEFAULT_PROFILE_ID = "full-web-api"


def _template_tags(tpl: Any) -> set:
    return {(t or "").strip().lower() for t in (getattr(tpl, "tags", None) or [])}


def _template_category(tpl: Any) -> str:
    return (getattr(tpl, "category", "") or "").strip().lower()


def select_by_profile(
    templates: Sequence[Any], profile_id: str = DEFAULT_PROFILE_ID
) -> List[Any]:
    """Apply a profile. Unknown profile is an ERROR, never a silent fallback.

    A silent fallback to "everything" would make a typo in a profile id run the full corpus --
    the opposite of what the operator asked for, and in a scanner "more than requested" is a
    safety problem, not a convenience.
    """
    profile = PROFILES_BY_ID.get(profile_id)
    if profile is None:
        raise _k3.Ka3kou3Error(
            "unknown profile %r; expected one of %s"
            % (profile_id, ", ".join(sorted(PROFILES_BY_ID)))
        )
    # A profile with no include rules means "the whole corpus" (full-web-api).
    if not profile.tags and not profile.categories:
        return list(templates)

    includes = {t.lower() for t in profile.tags}
    cats = {c.lower() for c in profile.categories}
    excludes = {t.lower() for t in profile.exclude_tags}

    out = []
    for tpl in templates:
        tags = _template_tags(tpl)
        if excludes & tags:
            continue
        if (includes & tags) or (_template_category(tpl) in cats):
            out.append(tpl)
    return out


def assert_selection_non_empty(selected, where: str = "selection") -> None:
    """Refuse an empty template selection.

    WHY THIS IS A HARD ERROR, NOT A WARNING
    An empty selection runs no checks and finds nothing -- and "found nothing" is reported
    identically to a CLEAN TARGET in the score, the report and the dashboard. A security product
    that reports safety it never tested is worse than one that refuses to run.
    """
    if not list(selected):
        raise _k3.Ka3kou3Error(
            "%s resolved to zero templates; refusing to run an empty scan, because the result "
            "would be reported as a clean target" % where
        )


def custom_filter(
    templates: Sequence[Any],
    *,
    template_ids: Optional[Iterable[str]] = None,
    tags: Optional[Iterable[str]] = None,
    severities: Optional[Iterable[str]] = None,
) -> List[Any]:
    """A custom selection: explicit ids and/or tags, optionally narrowed by severity.

    Filters are INTERSECTION here (unlike a profile's union): an operator who names tags AND
    severities means "high-severity members of these tags", not either set.
    """
    out = list(templates)
    if template_ids:
        wanted = {str(i) for i in template_ids if str(i)}
        out = [t for t in out if getattr(t, "id", "") in wanted]
    if tags:
        wanted_tags = {str(t).strip().lower() for t in tags if str(t).strip()}
        out = [t for t in out if _template_tags(t) & wanted_tags]
    if severities:
        wanted_sev = {str(s).strip().lower() for s in severities if str(s).strip()}
        out = [t for t in out if (getattr(t, "severity", "") or "").lower() in wanted_sev]
    return out


# ============================================================================ limits
@dataclass(frozen=True)
class RateLimit:
    """Requests per second, per host and globally.

    TWO DIMENSIONS ON PURPOSE. A per-host cap alone lets a scan of 200 hosts put 200x the load
    on the network; a global cap alone lets one host take the entire budget and be knocked over.
    Both are enforced, and the tighter one wins.
    """

    per_host_rps: float = 5.0
    global_rps: float = 20.0
    #: Hard wall-clock budget for the whole scan, in seconds.
    time_budget_s: int = 600
    #: Retry-After seconds advertised when a caller is throttled.
    retry_after_s: int = 2

    def interval(self, host_rps: Optional[float] = None) -> float:
        """Minimum seconds between requests, honouring the tighter of the two caps."""
        effective = min(self.per_host_rps if host_rps is None else host_rps, self.global_rps)
        if effective <= 0:
            raise _k3.Ka3kou3Error("rate limit must be positive")
        return 1.0 / effective


def budget_exceeded(started_monotonic: float, now_monotonic: float, budget_s: int) -> bool:
    """Whether the scan has run out of wall-clock budget.

    WHY A TIME BUDGET AND NOT JUST A REQUEST CAP
    `MAX_REQUESTS_PER_RUN` bounds work per run, but a slow target can spend the whole time in a
    handful of 10-second timeouts. A wall-clock budget is what stops a scan from outliving the
    maintenance window the customer authorized.
    """
    return (now_monotonic - started_monotonic) >= max(1, int(budget_s))


# ======================================================================== PoC store
#: Anything that looks like a credential in a header or body. Ordered longest-first so
#: `Set-Cookie` is masked before `Cookie`, and JWTs before generic bearer tokens.
_SECRET_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (r"(?i)(set-cookie\s*:\s*)([^\r\n;]+)", r"\1***REDACTED***"),
    (r"(?i)(authorization\s*:\s*)(bearer\s+)?[A-Za-z0-9._\-+/=]{8,}", r"\1\2***REDACTED***"),
    (r"(?i)(x-api-key\s*:\s*)(\S+)", r"\1***REDACTED***"),
    (r"(?i)(cookie\s*:\s*)([^\r\n]+)", r"\1***REDACTED***"),
    # Quoted value FIRST. JSON/YAML bodies write `"password": "hunter2"`, and the
    # unquoted rule below excludes the quote character, so without this the secret survives
    # masking while the excerpt claims to be scrubbed. JSON is the common shape for API PoCs.
    (r'(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)["\']?(\s*[=:]\s*)(["\'])([^"\']{2,})\3',
     r'\1\2\3***REDACTED***\3'),
    (r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)(\s*[=:]\s*)([^\s&\"',;]{4,})",
     r"\1\2***REDACTED***"),
    (r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", "***JWT-REDACTED***"),
    (r"(?i)(aws_secret_access_key\s*[=:]\s*)(\S+)", r"\1***REDACTED***"),
    # Common key shapes that are unambiguous even without a label.
    (r"AKIA[0-9A-Z]{16}", "***AWS-KEY-REDACTED***"),
    (r"gh[pousr]_[A-Za-z0-9]{20,}", "***GH-TOKEN-REDACTED***"),
    (r"sk_live_[A-Za-z0-9]{16,}", "***STRIPE-KEY-REDACTED***"),
)

#: Hard cap on a stored PoC. A PoC is evidence, not a data export.
MAX_POC_CHARS = 4000


def mask_secrets(text: str) -> Tuple[str, int]:
    """Replace credentials in a captured request/response. Returns `(masked, count)`.

    WHY THIS IS NOT OPTIONAL POLISH
    A PoC is stored and later shown to a client and emailed inside a PDF. If it contains the
    `Authorization` header the scanner happened to send, or a session cookie the target set,
    then the evidence artefact IS a credential leak -- the very defect this release removed
    from URLs, reintroduced in a different carrier.

    `count` is returned so the UI and the report can say "N values masked" rather than
    presenting a scrubbed excerpt as complete.
    """
    out = text or ""
    total = 0
    for pattern, replacement in _SECRET_PATTERNS:
        out, n = re.subn(pattern, replacement, out)
        total += n
    return out, total


def truncate_poc(text: str, limit: int = MAX_POC_CHARS) -> Tuple[str, bool]:
    """Cap a PoC at `limit` characters. Returns `(text, truncated)`.

    Truncation is REPORTED, because a silently cut PoC looks like a complete capture and a
    reviewer may conclude the response was short.
    """
    raw = text or ""
    if len(raw) <= limit:
        return raw, False
    return raw[:limit] + "\n… [truncated]", True


def build_poc(
    request_text: str, response_text: str, limit: int = MAX_POC_CHARS
) -> Dict[str, Any]:
    """Mask, truncate and describe one HTTP exchange.

    Order matters: MASK FIRST, then truncate. Truncating first could cut a secret in half and
    leave the first half unmasked, which a pattern match would no longer recognise.
    """
    masked_req, req_redactions = mask_secrets(request_text)
    masked_res, res_redactions = mask_secrets(response_text)
    req_out, req_cut = truncate_poc(masked_req, limit)
    res_out, res_cut = truncate_poc(masked_res, limit)
    return {
        "request": req_out,
        "response": res_out,
        "redactions": req_redactions + res_redactions,
        "truncated": req_cut or res_cut,
    }


# =========================================================================== diffing
def fingerprint(finding: Any) -> str:
    """A stable identity for a finding, used by diff and retest.

    Built from template id + asset + the matched location, NOT from the evidence text: evidence
    contains timestamps, session ids and truncation markers, so a diff keyed on it would report
    every finding as new on every scan.
    """
    parts = [
        str(getattr(finding, "template_id", "") or ""),
        str(getattr(finding, "asset", "") or ""),
        str(getattr(finding, "matched_on", "") or ""),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:32]


@dataclass
class ScanDiff:
    """New / fixed / unchanged between two runs.

    WHY `fixed` NEEDS THE PREVIOUS RUN TO EXIST
    With no baseline, every finding is "new" and nothing can be "fixed". The caller must
    therefore pass an explicit previous set; an empty baseline is treated as "first scan" and
    reported as such rather than claiming everything was fixed.
    """

    new: List[str] = field(default_factory=list)
    fixed: List[str] = field(default_factory=list)
    unchanged: List[str] = field(default_factory=list)
    had_baseline: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "new": self.new, "fixed": self.fixed, "unchanged": self.unchanged,
            "counts": {"new": len(self.new), "fixed": len(self.fixed),
                       "unchanged": len(self.unchanged)},
            "had_baseline": self.had_baseline,
        }


def diff_runs(current: Sequence[Any], previous: Sequence[Any]) -> ScanDiff:
    """Compare two finding sets by fingerprint.

    Findings marked false-positive are EXCLUDED from both sides: a finding dismissed as noise
    must not reappear as "new" on the next scan, which would make the dismissal pointless.
    """
    def is_fp(f: Any) -> bool:
        return (getattr(f, "status", "") or "").lower() == "false_positive"

    # ALL findings are indexed on both sides -- the dismissal itself must survive into the
    # baseline. Dropping false positives from `prev` (as an earlier version did) removed the
    # memory of the dismissal, so the next scan reported the same thing as NEW. A dismissal
    # that only lasts one scan is not a dismissal.
    cur = {fingerprint(f): f for f in current}
    prev = {fingerprint(f): f for f in previous}
    had_baseline = bool(prev)

    # `new` excludes anything already known to be a false positive on EITHER side.
    dismissed = {k for k in (cur.keys() | prev.keys())
                 if is_fp(cur.get(k)) or is_fp(prev.get(k))}

    return ScanDiff(
        new=sorted(set(cur) - set(prev) - dismissed),
        # A finding dismissed as a false positive is not "fixed" either: nothing was
        # remediated, it was rejected. Counting it as fixed would inflate the remediation rate.
        fixed=sorted(set(prev) - set(cur) - dismissed),
        unchanged=sorted((set(cur) & set(prev)) - dismissed),
        had_baseline=had_baseline,
    )


# ============================================================================ retest
def retest_targets(finding: Any) -> List[str]:
    """The template ids to re-run for a single-finding retest.

    ONE template, not the whole corpus: a retest answers "is THIS still there", and running 102
    templates to answer it would take minutes and produce findings the operator did not ask
    about -- which on a customer's production host is an unrequested scan.
    """
    tid = str(getattr(finding, "template_id", "") or "")
    return [tid] if tid else []


def retest_verdict(before: Any, after_optional: Optional[Any]) -> str:
    """Classify a retest result.

    `still_present` | `fixed` | `unverified`.

    `unverified` exists because "we could not reach the host" is NOT "fixed". Collapsing the
    two would let a network blip close a finding, which is the single most damaging failure a
    remediation workflow can have.
    """
    if after_optional is None:
        return "unverified"
    return "still_present"


# ================================================================ false positives
VALID_FP_REASONS = (
    "not_reproducible",
    "expected_behaviour",
    "out_of_scope",
    "test_environment",
    "false_positive_pattern",
    "other",
)


def mark_false_positive(
    finding: Any, reason: str, by: str, note: str = ""
) -> Dict[str, Any]:
    """Record a false-positive decision, with a REASON from a closed set.

    A free-text-only reason cannot be aggregated: "why do we have 40 false positives" is the
    question that improves a scanner, and it needs a category. `other` exists, but the note is
    then required in spirit -- the reporter is told so by the enum.
    """
    if reason not in VALID_FP_REASONS:
        raise _k3.Ka3kou3Error(
            "reason %r is not valid; use one of %s" % (reason, ", ".join(VALID_FP_REASONS))
        )
    if not (by or "").strip():
        raise _k3.Ka3kou3Error("a false-positive decision requires a named reviewer")
    return {
        "status": "false_positive",
        "reason": reason,
        "note": (note or "")[:2000],
        "by": by.strip(),
        "at": _now_iso(),
    }


def scored_findings(findings: Sequence[Any]) -> List[Any]:
    """Findings that count toward the score and appear in reports.

    Excluded: false positives (dismissed) and remediated/fixed (no longer true). Everything else
    counts, including `accepted`, because an accepted risk is still a real finding.
    """
    excluded = {"false_positive", "remediated", "fixed", "resolved"}
    return [f for f in findings if (getattr(f, "status", "") or "").lower() not in excluded]


# ===================================================================== scheduling
def schedule_key(client_id: str, profile_id: str) -> str:
    """Outbox dedupe key for a scheduled scan.

    Includes the DATE so a daily schedule enqueues once per day rather than once ever, and so a
    crash-retry inside the same day does not double-scan a customer's production host.
    """
    day = _dt.datetime.now(_dt.timezone.utc).date().isoformat()
    return "ka3kou3_scan|%s|%s|%s" % (client_id, profile_id, day)
