"""First-party, read-only vulnerability detection engine.

WHY A FIRST-PARTY ENGINE
------------------------
The product must own its detection layer: the template format, the scope policy, the
finding lifecycle, and the scoring. Depending on a globally installed third-party
binary for the core loop means the core loop cannot be tested in CI, cannot be
reasoned about for SSRF, and cannot be shipped as a proprietary capability.

Nuclei remains available through the existing adapter for cross-validation and for
customers who already run it (see ``nuclei_scan.py`` and ADR-001). It is not the
runtime this module needs.

WHAT THIS ENGINE CAN DO -- AND ONLY THIS
----------------------------------------
Deliberately tiny, because every primitive added is an attack surface:

  * ``http`` requests: GET and HEAD only. No POST, no PUT, no body, no cookies.
  * matchers: ``status``, ``header``, ``body_contains``, ``regex``, ``word``.
  * extractors: bounded regex with a hard cap, for version strings only.

There is no shell, no file access, no code interpolation, no loops, no template
includes, and no arbitrary destination. A template that asks for any of those is
REJECTED at load time, not silently ignored.

THE SAFETY MODEL, IN ORDER
--------------------------
1. **Scope first, and the address is PINNED.** Every request goes through
   :mod:`compliance_os.ssrf` (shape check + resolve + per-address validation) and
   then an explicit allowlist check. The hostname is resolved ONCE per run; every
   socket then connects to that literal IP while the original hostname is kept for
   the ``Host`` header and TLS SNI (``ssrf.pinned_connection``). A DNS answer that
   changes between validation and connect -- the rebinding window -- therefore
   cannot move the scan. A template cannot name a host the caller did not
   authorise; the target comes from the caller, never from the template.
2. **Budget.** Total requests and total bytes are capped per run, enforced before
   each request. A template cannot create unbounded work.
3. **Redirects are not followed by default.** A 30x is reported as an observation.
   Following it is how an authorised host becomes a request to an unauthorised one.
   A caller may opt in (``follow_redirects=True``); each hop is then re-validated
   through the same SSRF gate and re-pinned, and must stay inside the caller's
   authorised host set, up to :data:`MAX_REDIRECTS` hops.
4. **Response bodies are data, never instructions.** Extracted text is truncated,
   never executed, and never fed to an interpreter.

THE CORPUS
----------
The read-only templates ship inside the package (``data/vuln_templates``), so the
engine works on a box with no third-party binary and no template download. See
:func:`load_corpus` / :func:`corpus_stats`; the loader validates every file with
:func:`validate_template`, so a broken template is reported rather than run.

THE PRIORITY SCORE
------------------
A 0-100 heuristic that keeps its inputs visible. It is a prioritisation aid, NOT a
probability of compromise, and the response returns every factor separately so a
customer can disagree with the weighting. See :func:`priority_score`.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from compliance_os import ssrf

try:  # Redaction is the same deterministic scrubber used before any LLM call.
    from compliance_os import redaction as _redaction
except Exception:  # pragma: no cover - import must never break detection
    _redaction = None

# ---------------------------------------------------------------- hard limits
#
# The REQUEST and TEMPLATE ceilings are sized to cover the shipped read-only corpus
# (102 templates, 106 requests) in ONE run: a cap below the corpus size would make
# "we run our templates" quietly mean "we run the first 25 of them". They still bound
# the work absolutely -- a hostile or oversized template set cannot exceed them.
MAX_REQUESTS_PER_RUN = 180
MAX_BODY_BYTES = 262144          # 256 KiB per response
MAX_TOTAL_BYTES = 2 * 1024 * 1024
MAX_EXTRACT_CHARS = 200
EVIDENCE_EXCERPT_CHARS = 160
REQUEST_TIMEOUT = 10
MAX_TEMPLATES_PER_RUN = 128
MAX_EVIDENCE_JSON_PAIRS = 40
MAX_REDIRECTS = 3

# What the engine calls itself in a persisted finding / run record. The product
# ships its own detection layer, so the identifier is the product's, not a
# third-party tool's.
ENGINE_NAME = "native"
ENGINE_VERSION = "1.0.0"
DEFAULT_USER_AGENT = "KratoSsec-Native-Scanner/%s (read-only)" % ENGINE_VERSION

# THE TEST-ONLY LOOPBACK ALLOWANCE
# SSRF blocks 127.0.0.1 by design, which is correct: a tenant-supplied domain that
# resolves to loopback would let a scan reach the API's own process. The scanner lab
# test needs to scan a deliberately vulnerable server on 127.0.0.1, so it passes this
# module-level sentinel to `run(lab_loopback=...)`. An identity comparison against a
# unique object cannot be satisfied by a request payload, an environment variable, a
# config value, or a JSON-decoded string -- only by code that imported the name. The
# production call path never passes it, and the lab test asserts that the default path
# still refuses loopback. When it IS passed, only loopback is unblocked: private
# ranges, link-local and cloud metadata stay denied.
LAB_LOOPBACK = object()

ALLOWED_METHODS = {"GET", "HEAD"}
ALLOWED_MATCHERS = {"status", "header", "header_absent", "body_contains", "regex", "word"}

# Template keys we accept. Anything else is REJECTED -- an unknown key is either a
# mistake or an attempt, and silently ignoring it would run a template that does not
# do what its author thinks.
ALLOWED_TEMPLATE_KEYS = {
    "id", "info", "http", "remediation", "references", "controls",
    "safety", "author", "source", "version",
}
ALLOWED_INFO_KEYS = {
    "name", "severity", "description", "tags", "cve", "edb", "cvss",
    "category", "prerequisites",
}
ALLOWED_REQUEST_KEYS = {"method", "path", "match", "extract", "headers", "max_redirects"}

# Keys that are never allowed anywhere in a template, with the reason recorded so a
# reviewer learns why rather than just being told no.
FORBIDDEN_KEYS = {
    "exec": "code execution is not a detection primitive",
    "shell": "shell access is not a detection primitive",
    "command": "command execution is not a detection primitive",
    "script": "scripting is not a detection primitive",
    "file": "file access is not a detection primitive",
    "read_file": "file access is not a detection primitive",
    "include": "template includes would escape review",
    "import": "template includes would escape review",
    "payload": "payloads are for exploitation, not detection",
    "body": "request bodies are not permitted (GET/HEAD only)",
    "data": "request bodies are not permitted (GET/HEAD only)",
    "proxy": "proxies would bypass scope",
    "loop": "unbounded work is not permitted",
    "for": "unbounded work is not permitted",
    "while": "unbounded work is not permitted",
    "interactsh": "out-of-band callbacks are out of scope for a read-only engine",
}


class TemplateError(Exception):
    """A template is malformed or asks for something the engine refuses."""


@dataclass
class Matcher:
    kind: str
    value: str = ""
    name: str = ""
    status: int = 0
    negate: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"kind": self.kind, "value": self.value, "name": self.name,
                "status": self.status, "negate": self.negate}


@dataclass
class Extractor:
    name: str
    regex: str

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "regex": self.regex}


@dataclass
class Request:
    method: str = "GET"
    path: str = "/"
    match: List[Matcher] = field(default_factory=list)
    extract: List[Extractor] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class Template:
    id: str
    name: str
    severity: str = "info"
    description: str = ""
    category: str = ""
    cve: List[str] = field(default_factory=list)
    edb: List[str] = field(default_factory=list)
    cvss: Optional[float] = None
    tags: List[str] = field(default_factory=list)
    controls: List[str] = field(default_factory=list)
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    safety: str = "read_only"
    author: str = ""
    source: str = ""
    version: str = "1"
    requests: List[Request] = field(default_factory=list)
    # Hash of the canonical template body: lets a reviewer prove which revision ran.
    integrity: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "severity": self.severity,
            "description": self.description, "category": self.category,
            "cve": self.cve, "edb": self.edb, "cvss": self.cvss, "tags": self.tags,
            "controls": self.controls, "remediation": self.remediation,
            "references": self.references, "safety": self.safety,
            "author": self.author, "source": self.source, "version": self.version,
            "integrity": self.integrity,
            "requests": [{"method": r.method, "path": r.path,
                          "match": [m.to_dict() for m in r.match],
                          "extract": [e.to_dict() for e in r.extract]}
                         for r in self.requests],
        }


@dataclass
class Finding:
    template_id: str
    name: str
    severity: str
    asset: str
    matched_on: str = ""
    evidence: str = ""
    extracted: Dict[str, str] = field(default_factory=dict)
    cve: List[str] = field(default_factory=list)
    cwe: List[str] = field(default_factory=list)
    edb: List[str] = field(default_factory=list)
    remediation: str = ""
    # The template's own description. Carried on the finding so a persisted row and
    # an API response can explain the detection without re-reading the corpus --
    # which matters because the corpus a future release ships may differ from the one
    # that produced an old finding.
    description: str = ""
    controls: List[str] = field(default_factory=list)
    confidence: str = "probable"
    cvss: Optional[float] = None
    category: str = ""
    tags: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    # Which engine produced this. Carried on the finding rather than inferred by the
    # caller, so a run that mixed engines could never mislabel a row.
    engine: str = ENGINE_NAME
    # How many raw values in `evidence` were replaced by placeholders. A reviewer
    # needs to know the excerpt is scrubbed, not merely truncated.
    redactions: int = 0

    @property
    def cvss_score(self) -> Optional[float]:
        """Alias for `cvss` under the name the findings table and API use.

        The engine spells it `cvss` (matching the template key) while the persisted
        column and the wire field are `cvss_score`. One alias beats renaming either
        side, and stops a caller reaching for a field that does not exist.
        """
        return self.cvss

    @property
    def fingerprint(self) -> str:
        raw = "%s|%s|%s" % (self.template_id, self.asset.lower(), self.matched_on)
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id, "name": self.name,
            "severity": self.severity, "asset": self.asset,
            "matched_on": self.matched_on, "evidence": self.evidence,
            "evidence_redactions": self.redactions,
            "extracted": self.extracted, "cve": self.cve, "cwe": self.cwe,
            "edb": self.edb,
            "remediation": self.remediation, "description": self.description,
            "controls": self.controls,
            "confidence": self.confidence, "fingerprint": self.fingerprint,
            "cvss": self.cvss, "category": self.category, "tags": self.tags,
            "references": self.references, "engine": self.engine,
        }


@dataclass
class RunResult:
    asset: str
    started_at: str = ""
    finished_at: str = ""
    findings: List[Finding] = field(default_factory=list)
    checked: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    requests_made: int = 0
    extra_requests: int = 0
    bytes_read: int = 0
    scope_denied: List[str] = field(default_factory=list)
    # The validated addresses the run was PINNED to, in resolution order. Recorded
    # so "which machine did this actually talk to" is answerable after the fact.
    resolved_ips: List[str] = field(default_factory=list)

    def counts(self) -> Dict[str, int]:
        out = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asset": self.asset, "started_at": self.started_at,
            "finished_at": self.finished_at,
            "engine": ENGINE_NAME, "engine_version": ENGINE_VERSION,
            "findings": [f.to_dict() for f in self.findings],
            "checked": self.checked, "errors": self.errors,
            "requests_made": self.requests_made + self.extra_requests,
            "bytes_read": self.bytes_read,
            "scope_denied": self.scope_denied, "counts": self.counts(),
            "resolved_ips": self.resolved_ips,
        }


# ------------------------------------------------------------ validation
_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def _reject_unknown_keys(obj: Dict[str, Any], allowed: set, where: str) -> None:
    for key in obj:
        if key in FORBIDDEN_KEYS:
            raise TemplateError(
                "%s: key %r is not permitted (%s)" % (where, key, FORBIDDEN_KEYS[key])
            )
        if key not in allowed:
            raise TemplateError(
                "%s: unknown key %r. Allowed: %s"
                % (where, key, ", ".join(sorted(allowed)))
            )


def _check_no_code(value: Any, where: str) -> None:
    """Reject templating/expression syntax anywhere in a string value.

    A tiny engine still must not become a template *language*. ``{{ }}`` and ``{% %}``
    are the shapes that invite server-side evaluation, and ``os.system``-style strings
    are the shape that invites interpolation into code.
    """
    if isinstance(value, str):
        if "{{" in value or "}}" in value or "{%" in value or "%}" in value:
            raise TemplateError(
                "%s: template/expression syntax is not permitted in a value" % where
            )
        return
    if isinstance(value, dict):
        for k, v in value.items():
            _check_no_code(k, where)
            _check_no_code(v, where)
    elif isinstance(value, list):
        for item in value:
            _check_no_code(item, where)


def validate_template(raw: Dict[str, Any]) -> Template:
    """Validate a template dict and return a Template, or raise TemplateError.

    Strict on purpose. An unknown key is rejected rather than ignored: a template that
    does not do what its author believes is worse than one that fails to load.
    """
    if not isinstance(raw, dict):
        raise TemplateError("template must be a mapping")

    _reject_unknown_keys(raw, ALLOWED_TEMPLATE_KEYS, "template")
    _check_no_code(raw, "template")

    tid = str(raw.get("id") or "").strip()
    if not tid:
        raise TemplateError("template requires an 'id'")
    if not re.match(r"^[a-z0-9][a-z0-9._-]{2,80}$", tid):
        raise TemplateError(
            "id %r must be lowercase alphanumeric with . _ - and 3-80 chars" % tid
        )

    info = raw.get("info") or {}
    if not isinstance(info, dict):
        raise TemplateError("info must be a mapping")
    _reject_unknown_keys(info, ALLOWED_INFO_KEYS, "info")

    name = str(info.get("name") or "").strip()
    if not name:
        raise TemplateError("info.name is required")

    # SEVERITY IS REQUIRED, not defaulted.
    #
    # This used to fall back to "info" when the key was absent. For a security scanner that
    # is a real defect, not a convenience: an unclassified detection would run, match, and
    # be filed as informational -- the quietest possible place for a genuine vulnerability to
    # hide. A template author must state the classification, and an API client creating a
    # custom check is told immediately if they forgot.
    # SAFETY IS AN ENFORCED INVARIANT, not descriptive metadata. The old parser
    # carried arbitrary `safety` values into Template objects while the GET/HEAD
    # method allowlist was treated as sufficient protection. Reject unsafe labels
    # here so both shipped and tenant-authored templates fail before selection/run.
    declared_safety = str(raw.get("safety") or "read_only").strip().lower()
    if declared_safety != "read_only":
        raise TemplateError(
            "safety %r is not permitted; only safety: read_only templates may run"
            % declared_safety
        )

    raw_severity = info.get("severity")
    if raw_severity is None or not str(raw_severity).strip():
        raise TemplateError("info.severity is required (critical/high/medium/low/info)")

    severity = str(raw_severity).strip().lower()
    if severity not in _SEVERITIES:
        raise TemplateError(
            "info.severity %r must be one of %s" % (severity, ", ".join(sorted(_SEVERITIES)))
        )

    cvss = info.get("cvss")
    if cvss is not None:
        try:
            cvss = float(cvss)
        except (TypeError, ValueError):
            raise TemplateError("info.cvss must be a number")
        if not (0.0 <= cvss <= 10.0):
            raise TemplateError("info.cvss must be between 0 and 10")

    http = raw.get("http") or []
    if not isinstance(http, list) or not http:
        raise TemplateError("template requires a non-empty 'http' list")
    if len(http) > MAX_REQUESTS_PER_RUN:
        raise TemplateError(
            "template requests %d requests; the cap is %d" % (len(http), MAX_REQUESTS_PER_RUN)
        )

    requests: List[Request] = []
    for i, spec in enumerate(http):
        where = "http[%d]" % i
        if not isinstance(spec, dict):
            raise TemplateError("%s must be a mapping" % where)
        _reject_unknown_keys(spec, ALLOWED_REQUEST_KEYS, where)

        method = str(spec.get("method") or "GET").strip().upper()
        if method not in ALLOWED_METHODS:
            raise TemplateError(
                "%s: method %r is not permitted; only %s"
                % (where, method, ", ".join(sorted(ALLOWED_METHODS)))
            )

        path = str(spec.get("path") or "/").strip() or "/"
        if not path.startswith("/"):
            raise TemplateError("%s: path must start with '/', got %r" % (where, path))
        # A path must not smuggle a full URL or an authority -- that would let a
        # template choose its own destination, which is the one thing it may not do.
        if "://" in path or path.startswith("//"):
            raise TemplateError(
                "%s: path must be relative to the authorised target, got %r" % (where, path)
            )

        matchers: List[Matcher] = []
        for j, m in enumerate(spec.get("match") or []):
            mwhere = "%s.match[%d]" % (where, j)
            if not isinstance(m, dict):
                raise TemplateError("%s must be a mapping" % mwhere)
            kind = str(m.get("kind") or "").strip().lower()
            if kind not in ALLOWED_MATCHERS:
                raise TemplateError(
                    "%s: matcher %r not permitted; only %s"
                    % (mwhere, kind, ", ".join(sorted(ALLOWED_MATCHERS)))
                )
            matcher = Matcher(kind=kind, negate=bool(m.get("negate")))
            if kind == "status":
                try:
                    matcher.status = int(m.get("status") or 0)
                except (TypeError, ValueError):
                    raise TemplateError("%s: status must be an integer" % mwhere)
            elif kind == "header_absent":
                matcher.name = str(m.get("name") or "")
                if not matcher.name:
                    raise TemplateError("%s: header_absent needs a header name" % mwhere)
            else:
                matcher.value = str(m.get("value") or "")
                matcher.name = str(m.get("name") or "")
                if not matcher.value:
                    raise TemplateError("%s: matcher %r needs a value" % (mwhere, kind))
                if kind == "regex":
                    try:
                        re.compile(matcher.value)
                    except re.error as exc:
                        raise TemplateError("%s: invalid regex: %s" % (mwhere, exc))
                    # Catastrophic backtracking guard: nested quantifiers are the
                    # classic ReDoS shape and have no place in a detection matcher.
                    if re.search(r"\([^)]*[+*][^)]*\)[+*]", matcher.value):
                        raise TemplateError(
                            "%s: regex contains nested quantifiers (ReDoS risk)" % mwhere
                        )
            matchers.append(matcher)

        if not matchers:
            raise TemplateError("%s needs at least one matcher" % where)

        extractors: List[Extractor] = []
        for j, e in enumerate(spec.get("extract") or []):
            ewhere = "%s.extract[%d]" % (where, j)
            if not isinstance(e, dict):
                raise TemplateError("%s must be a mapping" % ewhere)
            ename = str(e.get("name") or "").strip()
            eregex = str(e.get("regex") or "").strip()
            if not ename or not eregex:
                raise TemplateError("%s needs name and regex" % ewhere)
            try:
                re.compile(eregex)
            except re.error as exc:
                raise TemplateError("%s: invalid regex: %s" % (ewhere, exc))
            extractors.append(Extractor(name=ename, regex=eregex))

        # Request headers are allowed but restricted: a template must not set Host
        # (scope bypass) or carry credentials.
        headers: Dict[str, str] = {}
        for hk, hv in (spec.get("headers") or {}).items():
            hk_low = str(hk).lower()
            if hk_low in ("host", "authorization", "cookie", "x-forwarded-for", "x-real-ip"):
                raise TemplateError(
                    "%s: header %r is not permitted (scope/credential bypass)" % (where, hk)
                )
            headers[str(hk)] = str(hv)[:200]

        requests.append(Request(method=method, path=path, match=matchers,
                                extract=extractors, headers=headers))

    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"))
    integrity = hashlib.sha256(canonical.encode()).hexdigest()

    return Template(
        id=tid, name=name, severity=severity,
        description=str(info.get("description") or ""),
        category=str(info.get("category") or ""),
        cve=[str(c).upper() for c in (info.get("cve") or [])],
        edb=[str(e) for e in (info.get("edb") or [])],
        cvss=cvss,
        tags=[str(t) for t in (info.get("tags") or [])],
        controls=[str(c) for c in (raw.get("controls") or [])],
        remediation=str(raw.get("remediation") or ""),
        references=[str(r) for r in (raw.get("references") or [])],
        safety=declared_safety,
        author=str(raw.get("author") or ""),
        source=str(raw.get("source") or ""),
        version=str(raw.get("version") or "1"),
        requests=requests, integrity=integrity,
    )


# ---------------------------------------------------------------- execution
# ------------------------------------------------------------------- corpus
#
# The read-only corpus ships inside the package. It is the DEFAULT detection set,
# so the engine must be able to find it with no environment variable, no download
# and no third-party install. `COMPLIANCE_VULN_TEMPLATE_DIR` exists for operators
# who mount a reviewed pack instead, and the packaged directory stays the fallback
# so a bad override cannot leave the product with nothing to run.
PACKAGE_TEMPLATE_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data", "vuln_templates"
)
CORPUS_DIR_ENV = "COMPLIANCE_VULN_TEMPLATE_DIR"
CORPUS_CACHE_TTL = 60.0

_corpus_lock = threading.Lock()
_corpus_cache: Dict[str, Any] = {
    "key": None, "templates": [], "problems": [], "at": 0.0,
}


def templates_root(override: str = "") -> str:
    """Where the read-only corpus lives: explicit arg, env override, then packaged.

    CONTAINMENT IS ENFORCED, NOT ASSUMED.

    An earlier version returned any existing directory, so `templates_root("/etc")`,
    `"/root"`, `"/"` and `"/tmp"` all resolved -- a caller who could influence that path
    could point the scanner's corpus at the filesystem and have it parse arbitrary YAML as
    detection logic. Returning a truthy path made the failure silent: the scan would run,
    against the wrong corpus, and report nothing found.

    A candidate is accepted only when its realpath is the packaged corpus or lies INSIDE an
    operator-declared root (`COMPLIANCE_VULN_TEMPLATE_DIR`) or inside this package's own
    data directory. `realpath` is applied before the comparison, so `..` cannot climb out.
    A rejected override falls through to the packaged corpus rather than raising, so a bad
    environment variable degrades to the safe default instead of taking the scanner down.
    """
    packaged = os.path.realpath(PACKAGE_TEMPLATE_DIR)
    allowed_roots = [packaged]

    env_root = os.environ.get(CORPUS_DIR_ENV, "").strip()
    if env_root and os.path.isdir(env_root):
        allowed_roots.append(os.path.realpath(env_root))

    def contained(path: str) -> str:
        """realpath of `path` if it sits inside an allowed root, else ''."""
        try:
            real = os.path.realpath(path)
        except (OSError, ValueError):
            return ""
        if not os.path.isdir(real):
            return ""
        for root in allowed_roots:
            if real == root or real.startswith(root + os.sep):
                return real
        return ""

    for candidate in (override, env_root, packaged):
        if not candidate:
            continue
        resolved = contained(candidate)
        if resolved:
            return resolved
    return ""


def _corpus_key(root: str) -> Tuple[str, Tuple[Tuple[str, int, int], ...]]:
    """Cache key that changes when a TEMPLATE changes, not merely when time passes.

    TTL alone would let a just-edited template be served stale for a minute; the
    per-file (name, mtime_ns, size) tuple costs a `scandir` and makes an edit
    visible immediately.
    """
    entries: List[Tuple[str, int, int]] = []
    try:
        for dirpath, _dirnames, filenames in os.walk(root):
            for fn in sorted(filenames):
                if not fn.endswith((".yaml", ".yml")):
                    continue
                full = os.path.join(dirpath, fn)
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                entries.append((full, int(st.st_mtime_ns), int(st.st_size)))
    except OSError:
        return root, ()
    entries.sort()
    return root, tuple(entries)


def load_corpus(root: str = "", *, use_cache: bool = True) -> Tuple[List[Template], List[str]]:
    """Load AND validate every template in the corpus. Returns (templates, problems).

    A template that fails validation is reported in ``problems`` and left out of the
    run, rather than aborting the whole corpus or being half-executed. The caller is
    expected to surface the problems; a scan that silently ran 101 of 102 templates
    and said nothing is the failure mode this signature exists to prevent.
    """
    directory = templates_root(root)
    if not directory:
        return [], ["no template corpus found (looked at %s)" % PACKAGE_TEMPLATE_DIR]

    key = _corpus_key(directory)
    if use_cache:
        with _corpus_lock:
            fresh = (_corpus_cache["key"] == key
                     and (time.monotonic() - _corpus_cache["at"]) < CORPUS_CACHE_TTL)
            if fresh:
                return (list(_corpus_cache["templates"]),
                        list(_corpus_cache["problems"]))

    try:
        import yaml
    except Exception as exc:                              # pragma: no cover - dep gap
        return [], ["PyYAML is not installed, so the corpus cannot be read: %s" % exc]

    templates: List[Template] = []
    problems: List[str] = []
    seen: Set[str] = set()
    for _full, _mtime, _size in key[1]:
        try:
            with open(_full, encoding="utf-8") as fh:
                raw = yaml.safe_load(fh)
        except Exception as exc:
            problems.append("%s: does not parse: %s" % (os.path.basename(_full), exc))
            continue
        try:
            template = validate_template(raw)
        except TemplateError as exc:
            problems.append("%s: %s" % (os.path.basename(_full), exc))
            continue
        if template.id in seen:
            # A duplicate id would make one template silently shadow another and the
            # finding's template_id would stop meaning one thing.
            problems.append("%s: duplicate template id %r" % (os.path.basename(_full),
                                                              template.id))
            continue
        seen.add(template.id)
        templates.append(template)

    templates.sort(key=lambda t: (t.id,))
    with _corpus_lock:
        _corpus_cache["key"], _corpus_cache["at"] = key, time.monotonic()
        _corpus_cache["templates"], _corpus_cache["problems"] = templates, problems
    return list(templates), list(problems)


def invalidate_corpus_cache() -> None:
    """Drop the cached corpus, so the next load re-reads every file."""
    with _corpus_lock:
        _corpus_cache["key"], _corpus_cache["at"] = None, 0.0


def corpus_stats(root: str = "") -> Dict[str, Any]:
    """Counts the status endpoint reports. Derived from the real set, never a guess."""
    templates, problems = load_corpus(root)
    by_severity: Dict[str, int] = {}
    by_category: Dict[str, int] = {}
    for t in templates:
        by_severity[t.severity] = by_severity.get(t.severity, 0) + 1
        category = t.category or "uncategorised"
        by_category[category] = by_category.get(category, 0) + 1
    return {
        "engine": ENGINE_NAME,
        "engine_version": ENGINE_VERSION,
        "root": templates_root(root),
        "count": len(templates),
        "by_severity": by_severity,
        "by_category": by_category,
        "problems": problems,
        "requests": sum(len(t.requests) for t in templates),
        # A digest over every template's own integrity hash: one value that proves
        # which corpus revision actually ran.
        "corpus_integrity": hashlib.sha256(
            "".join(t.integrity for t in templates).encode()
        ).hexdigest()[:32] if templates else "",
    }


# --------------------------------------------------------------- DNS pinning
@dataclass(frozen=True)
class PinnedTarget:
    """A hostname resolved ONCE, with the literal address every socket must use.

    ``host`` stays the caller's hostname: it is what goes in the ``Host`` header and
    what TLS validates against, because a certificate is issued to a name, not to an
    address. ``ip`` is the already-validated address the socket connects to. Nothing
    below this point performs a DNS lookup, which is what closes the rebinding
    window that "resolve, check, then let the client resolve again" leaves open.

    ``allow_loopback`` is only ever true when :func:`run` was handed the
    :data:`LAB_LOOPBACK` sentinel; it exists so the isolated scanner lab can point the
    real code path at a server on 127.0.0.1. See :func:`_pinned_socket`.
    """

    host: str
    ip: str
    port: int
    scheme: str = "https"
    addresses: Tuple[str, ...] = ()
    allow_loopback: bool = False

    @property
    def netloc(self) -> str:
        default = 443 if self.scheme == "https" else 80
        return self.host if self.port == default else "%s:%d" % (self.host, self.port)


class PinningError(Exception):
    """The host could not be pinned to a validated address."""


def pin_target(host: str, *, scheme: str = "https", port: Optional[int] = None,
               allow_loopback: bool = False) -> PinnedTarget:
    """Resolve `host` once through the SSRF gate and pin the first validated IP.

    Every address the name resolves to is validated by
    :func:`compliance_os.ssrf.resolve_and_validate`; if ANY of them is non-public the
    whole name is refused, because accepting the public subset lets an attacker put
    ``169.254.169.254`` second in the answer list and hope the client tries it.
    """
    scheme = (scheme or "https").strip().lower()
    if scheme not in ("http", "https"):
        raise PinningError("scheme must be http or https, got %r" % scheme)
    effective_port = int(port) if port not in (None, 0) else (443 if scheme == "https" else 80)
    try:
        addresses = ssrf.resolve_and_validate(host, effective_port,
                                              allow_loopback=allow_loopback)
    except ssrf.SSRFBlocked as exc:
        raise PinningError(str(exc))
    return PinnedTarget(host=host, ip=addresses[0], port=effective_port, scheme=scheme,
                        addresses=tuple(addresses), allow_loopback=allow_loopback)


def _pinned_socket(target: PinnedTarget,
                   timeout: float = REQUEST_TIMEOUT):
    """A TCP socket already connected to the PINNED literal IP. No lookup here.

    Returns ``(socket, release)``. ``release`` must be called when the caller is done
    with the socket; it exits the pinned context manager, which owns the fd. Returning
    the pair rather than just the socket is what lets the connection close the socket
    exactly once instead of leaking the manager.

    PRODUCTION PATH -- :class:`compliance_os.ssrf.pinned_connection`, which also
    re-validates the literal address as a last belt-and-braces check, so even a bug
    upstream of this call cannot turn into a connection to a denied range.

    LAB PATH (``allow_loopback``, reachable only via the unguessable
    :data:`LAB_LOOPBACK` sentinel) -- the same literal-IP connect, because
    ``pinned_connection`` deliberately refuses loopback unconditionally and the lab
    server lives on 127.0.0.1. The address is still validated through
    :func:`compliance_os.ssrf.is_public_ip` with the documented test-only allowance,
    which permits loopback and nothing else: private ranges, link-local and cloud
    metadata stay denied. The pin is identical -- only the address policy differs.
    """
    if not target.allow_loopback:
        manager = ssrf.pinned_connection(target.host, target.ip, target.port,
                                         timeout=timeout)
        return manager.__enter__(), manager.__exit__

    ok, reason = ssrf.is_public_ip(target.ip, allow_loopback=True)
    if not ok:
        raise PinningError("refusing to connect to %s: %s" % (target.ip, reason))
    family = socket.AF_INET6 if ":" in target.ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((target.ip, target.port))
    return sock, sock.close


def _tls_wrap(sock: socket.socket, target: PinnedTarget,
              context: Optional[ssl.SSLContext] = None) -> socket.socket:
    """TLS over the pinned socket, with SNI/certificate validation on the HOSTNAME.

    ``server_hostname`` is the caller's hostname, never the IP: sending the IP would
    both break virtual hosting and fail certificate validation for every normal site.
    """
    ctx = context or ssl.create_default_context()
    return ctx.wrap_socket(sock, server_hostname=target.host)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """`http.client.HTTPConnection` whose socket is the pinned one, not a fresh lookup.

    ``http.client`` builds its socket with ``socket.create_connection((self.host, port))``,
    which resolves the name AGAIN -- the second lookup a rebinding attack needs. Only
    ``connect`` is replaced here; request framing, chunked decoding and header
    parsing stay the stdlib's, so the wire behaviour does not drift from urllib's.
    """

    def __init__(self, target: PinnedTarget, timeout: float = REQUEST_TIMEOUT):
        super().__init__(target.host, target.port, timeout=timeout)
        self._target = target
        self._release = None

    def connect(self) -> None:
        sock, release = _pinned_socket(self._target, timeout=self.timeout)
        self._release = release
        if self._target.scheme == "https":
            sock = _tls_wrap(sock, self._target)
        self.sock = sock

    def close(self) -> None:
        """Close the pinned socket AND release the context manager that owns it.

        ``ssrf.pinned_connection`` is a context manager: entering it hands back the
        socket, and only ``__exit__`` closes it. Calling ``__enter__`` alone -- which
        is all a ``connect()`` override can do -- would leave the manager's own handle
        dangling after ``http.client`` had closed the socket underneath it. The handle
        is kept here and drained on close, so the socket is closed exactly once and no
        reference outlives the connection.
        """
        try:
            super().close()
        finally:
            release, self._release = self._release, None
            if release is not None:
                release()


class _PinnedHTTPSConnection(_PinnedHTTPConnection):
    """HTTPS variant; the TLS handshake happens on the pinned socket in `connect`."""

    default_port = 443


def _connection_for(target: PinnedTarget, timeout: float):
    cls = _PinnedHTTPSConnection if target.scheme == "https" else _PinnedHTTPConnection
    return cls(target, timeout=timeout)


def _http_once(
    url: str,
    method: str,
    headers: Dict[str, str],
    max_bytes: int = MAX_BODY_BYTES,
    *,
    target: Optional[PinnedTarget] = None,
    allow_loopback: bool = False,
    follow_redirects: bool = False,
    allowed_hosts: Optional[Iterable[str]] = None,
    charges: Optional[List[int]] = None,
    timeout: float = REQUEST_TIMEOUT,
) -> Tuple[int, Dict[str, str], str]:
    """One request over a PINNED socket. Redirects are refused unless asked for.

    ``target`` is the pre-resolved address to connect to. When it is omitted the URL
    is pinned here, which keeps the function usable stand-alone (and keeps a caller
    that forgets from silently getting an unpinned request).

    Redirect policy, stated plainly:
      * default -- a 30x is returned as an observation and nothing else is fetched.
        Following a redirect is how an authorised host becomes a request to an
        unauthorised one.
      * ``follow_redirects=True`` -- each hop is re-resolved, re-validated through the
        same SSRF gate, re-pinned, and must stay inside ``allowed_hosts``. At most
        :data:`MAX_REDIRECTS` hops; a longer chain is reported, not chased.

    ``charges`` receives the number of EXTRA requests a redirect chain cost, so the
    caller's request budget stays honest.
    """
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    if parsed.query:
        path = "%s?%s" % (path, parsed.query)

    if target is None:
        target = pin_target(host, scheme=scheme, port=parsed.port,
                            allow_loopback=allow_loopback)
    allowed = {(h or "").strip().lower() for h in (allowed_hosts or [target.host])}

    hops = 0
    while True:
        request_headers = dict(headers or {})
        # A template may not set Host (that is a scope bypass); the engine sets it to
        # the authorized hostname so virtual hosting and the pinned socket agree.
        lowered = {k.lower() for k in request_headers}
        if "host" not in lowered:
            request_headers["Host"] = target.netloc
        if "user-agent" not in lowered:
            request_headers["User-Agent"] = DEFAULT_USER_AGENT

        status, response_headers, body = _single_request(
            target, method, path, request_headers, max_bytes, timeout=timeout)

        location = ""
        for key, value in (response_headers or {}).items():
            if str(key).lower() == "location":
                location = str(value)
                break
        if not (follow_redirects and status in (301, 302, 303, 307, 308) and location):
            return status, response_headers, body

        if hops >= MAX_REDIRECTS:
            return status, response_headers, body

        nxt = urllib.parse.urljoin(url, location)
        nparsed = urllib.parse.urlsplit(nxt)
        nhost = (nparsed.hostname or "").lower()
        if nhost not in allowed:
            # Out of the authorised set: report the 30x rather than fetch elsewhere.
            return status, response_headers, body
        nscheme = (nparsed.scheme or scheme).lower()
        if nscheme not in ("http", "https"):
            return status, response_headers, body
        try:
            target = pin_target(nhost, scheme=nscheme, port=nparsed.port,
                                allow_loopback=allow_loopback)
        except PinningError:
            return status, response_headers, body

        url = nxt
        path = (nparsed.path or "/") + (("?" + nparsed.query) if nparsed.query else "")
        hops += 1
        if charges is not None:
            charges[0] = charges[0] + 1


def _single_request(target: PinnedTarget, method: str, path: str,
                    headers: Dict[str, str], max_bytes: int,
                    timeout: float = REQUEST_TIMEOUT) -> Tuple[int, Dict[str, str], str]:
    """Send one request on a pinned connection and read at most `max_bytes`."""
    conn = _connection_for(target, timeout)
    try:
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        raw = b"" if method == "HEAD" else _read_body(response, max_bytes)
        return response.status, dict(response.getheaders()), raw.decode("utf-8", "replace")
    finally:
        try:
            conn.close()
        except Exception:                                    # pragma: no cover - defensive
            pass


def _read_body(response: Any, max_bytes: int) -> bytes:
    """Read at most `max_bytes` of a response body, under any framing.

    WHY THIS IS NOT ``response.read(max_bytes)``
    -------------------------------------------
    ``HTTPResponse.read()`` is unreliable for chunked responses on the Python 3.12
    series this deployment pins. Measured here, against both a real chunked server
    and a plain ``http.client.HTTPSConnection`` with none of this module involved:

        HTTPResponse.read()  ->  IncompleteRead(0 bytes read)

    even though the whole body arrived, because chunk-size parsing starts at the
    wrong offset. That is not cosmetic: HEAD reads nothing and succeeded while every
    GET failed, so a scan looked like it ran and found nothing.

    The transport in this image also PRE-BUFFERS -- the response ``fp`` is a
    ``BytesIO`` and ``length`` is populated even when ``Transfer-Encoding: chunked``
    is present. So neither "trust `chunked`" nor "trust `length`" is valid on its own.

    Hence three cases, all bounded:

      1. ``length`` known -- read that many bytes straight from ``fp``. Correct whether
         the transport already de-chunked or not, and it never over-reads.
      2. ``chunked`` with no ``length`` -- decode chunk sizes here, stopping at
         `max_bytes` or the zero-length terminator. A hostile endless stream cannot
         exhaust memory.
      3. neither -- read until `max_bytes` or end of stream (close-delimited body).

    ``IncompleteRead`` carrying partial data is returned rather than raised: a
    truncated body is still evidence a matcher may legitimately want.
    """
    headers = {str(k).lower(): str(v) for k, v in (response.getheaders() or [])}
    chunked = "chunked" in headers.get("transfer-encoding", "").lower()
    length = getattr(response, "length", None)
    fp = response.fp
    if fp is None:
        return b""

    # 1. A declared length is the only framing that needs no interpretation.
    if length:
        try:
            return fp.read(min(int(length), max_bytes)) or b""
        except Exception:                                    # pragma: no cover - defensive
            pass

    # 2. Chunked with no declared length: decode the framing here.
    if chunked:
        return _read_chunked_body(fp, max_bytes)

    # 3. Close-delimited: read until the stream ends or the budget is spent.
    parts: List[bytes] = []
    read_bytes = 0
    while read_bytes < max_bytes:
        try:
            piece = fp.read(min(65536, max_bytes - read_bytes))
        except http.client.IncompleteRead as exc:
            parts.append(exc.partial or b"")
            break
        except Exception:                                    # pragma: no cover - defensive
            break
        if not piece:
            break
        parts.append(piece)
        read_bytes += len(piece)
    return b"".join(parts)[:max_bytes]


def _read_chunked_body(fp: Any, max_bytes: int) -> bytes:
    """Bounded decoder for ``Transfer-Encoding: chunked`` on a raw stream."""
    parts: List[bytes] = []
    read_bytes = 0
    while read_bytes < max_bytes:
        line = fp.readline(64)
        if not line:
            break                      # stream ended mid-framing
        try:
            size = int(line.split(b";", 1)[0].strip() or b"0", 16)
        except ValueError:
            break                      # malformed framing: keep what we have
        if size <= 0:
            break                      # terminating chunk
        piece = fp.read(min(size, max_bytes - read_bytes))
        if not piece:
            break
        parts.append(piece)
        read_bytes += len(piece)
        if len(piece) < size:
            break                      # truncated chunk
        fp.read(2)                     # discard the CRLF closing the chunk
    return b"".join(parts)[:max_bytes]


def _bounded_body_excerpt(body: str) -> str:
    """A short, single-line excerpt of the response body for the evidence string.

    DELIBERATELY SMALL. Evidence is stored with the finding, rendered in the UI and
    often pasted into a ticket, so the body must not be copied wholesale: an exposed
    .env is a credential dump, and storing all of it would put live secrets into a
    second place. The caller redacts whatever this returns.
    """
    text = " ".join((body or "").split())          # collapse all whitespace
    return text[:EVIDENCE_EXCERPT_CHARS]


def _bounded_json_evidence(body: str) -> str:
    """Summarise a JSON body as ``key=value`` pairs of LEAF names, redacted by the caller.

    Leaf name, not the full dotted path, on purpose:
      * the evidence stays inside the 400-char budget instead of being consumed by
        ``propertySources[0].properties.`` prefixes before the interesting value;
      * the redactor recognises a labelled secret by its immediate name, so
        ``SPRING_DATASOURCE_PASSWORD=...`` is scrubbed while
        ``...SPRING_DATASOURCE_PASSWORD.value=...`` is not. Emitting the dotted path
        silently defeated the redaction -- the value survived in clear text. Caught by
        the corpus redaction test, which asserts no raw lab secret reaches the evidence.
    """
    try:
        parsed = json.loads(body or "")
    except (ValueError, TypeError):
        return ""
    pairs: List[str] = []

    def _walk(node: Any, name: str, depth: int) -> None:
        if len(pairs) >= MAX_EVIDENCE_JSON_PAIRS or depth > 6:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if len(pairs) >= MAX_EVIDENCE_JSON_PAIRS:
                    return
                # Actuator's shape is {"NAME": {"value": "..."}}. Collapsing that to
                # `NAME=value` keeps the label next to the value, which is both smaller
                # and what the redactor needs in order to recognise a secret.
                if isinstance(value, dict) and "value" in value and \
                        not isinstance(value["value"], (dict, list)):
                    pairs.append("%s=%s" % (key, value["value"]))
                    continue
                _walk(value, str(key), depth + 1)
        elif isinstance(node, list):
            for value in node[:4]:
                _walk(value, name, depth + 1)
        else:
            pairs.append("%s=%s" % (name, node))

    _walk(parsed, "root", 0)
    return "; ".join(pairs)[:EVIDENCE_EXCERPT_CHARS * 2]


def build_evidence(
    status: int, host: str, path: str, headers: Dict[str, str], body: str,
    extracted: Optional[Dict[str, str]] = None,
) -> Tuple[str, int]:
    """Compose the redacted evidence string for a finding. Returns (text, redactions).

    WHY THIS IS REDACTED, NOT JUST TRUNCATED
    ----------------------------------------
    Most templates here exist to prove that a *secret* is publicly readable. Storing
    the raw body would copy the secret into the findings table, the UI and every
    export -- a second disclosure created by the thing that detects the first one.
    It reuses :mod:`compliance_os.redaction`, the same deterministic scrubber that
    runs before any content leaves the deployment for an LLM, so there is one
    redaction implementation to audit rather than two that can drift apart.

    The excerpt is also bounded, and the JSON summary is capped, so a hostile or
    enormous response cannot inflate the stored finding.
    """
    parts = ["HTTP %d on %s%s" % (status, host, path)]

    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    for name in ("server", "x-powered-by", "content-type", "access-control-allow-origin",
                 "set-cookie"):
        if name in lowered:
            parts.append("%s: %s" % (name, lowered[name][:120]))

    excerpt = _bounded_json_evidence(body) or _bounded_body_excerpt(body)
    if excerpt:
        parts.append("body: %s" % excerpt)
    for key, value in (extracted or {}).items():
        parts.append("extracted %s: %s" % (key, str(value)[:MAX_EXTRACT_CHARS]))

    raw = " | ".join(parts)
    if _redaction is None:                       # pragma: no cover - defensive
        return raw[:400], 0
    result = _redaction.redact(raw)
    if not result.total:
        # Nothing was scrubbed: show a bounded WINDOW of the response instead of only
        # its first few keys. A JSON summary that stops at "name=systemEnvironment"
        # proves the response was JSON but not that it disclosed anything useful.
        # Redaction still runs on the window, so a secret caught here is scrubbed.
        window = _bounded_body_excerpt(body)
        if window:
            raw = " | ".join(parts[:-1] + ["body: %s" % window]) if len(parts) > 1 else window
            result = _redaction.redact(raw)
    return result.text[:400], result.total


def _match(m: Matcher, status: int, headers: Dict[str, str], body: str) -> bool:
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    result = False
    if m.kind == "status":
        result = status == m.status
    elif m.kind == "header":
        value = lowered.get(m.name.lower(), "") if m.name else ""
        if m.name:
            result = bool(m.value.lower() in value.lower())
        else:
            # No name given: search every header value. Useful for a broad sniff
            # but a template should prefer naming the header.
            result = any(m.value.lower() in v.lower() for v in lowered.values())
    elif m.kind == "header_absent":
        result = m.name.lower() not in lowered
    elif m.kind == "body_contains":
        result = m.value.lower() in (body or "").lower()
    elif m.kind == "word":
        # Word boundary match, case-insensitive.
        result = bool(re.search(r"\b%s\b" % re.escape(m.value), body or "", re.I))
    elif m.kind == "regex":
        try:
            result = bool(re.search(m.value, body or "", re.I))
        except re.error:
            result = False
    return (not result) if m.negate else result


def run(
    asset: str,
    templates: List[Template],
    *,
    allowed_hosts: Optional[List[str]] = None,
    scheme: str = "https",
    fetcher: Optional[Any] = None,
    port: Optional[int] = None,
    lab_loopback: Optional[Any] = None,
    follow_redirects: bool = False,
    rate_limit_rps: float = 5.0,
    wall_clock_budget_s: float = 300.0,
    request_timeout_s: float = REQUEST_TIMEOUT,
) -> RunResult:
    """Run templates against one authorised asset.

    ``allowed_hosts`` is mandatory in spirit: when omitted, the single ``asset`` is
    used. A template can never expand that set. ``fetcher`` is injectable so the
    engine is fully testable without network access.

    ``port`` is for callers whose authorised asset is not on the scheme default
    (the scanner lab test uses an ephemeral loopback port). It is caller-supplied,
    never template-supplied, so it cannot widen scope.

    ``lab_loopback`` must be the module sentinel :data:`LAB_LOOPBACK` to unblock
    loopback targets. Production callers omit it; see the note on ``LAB_LOOPBACK``.

    ``follow_redirects`` -- see :func:`_http_once`. Off by default: a 30x is an
    observation, not an instruction. When on, every hop is re-validated against the
    SSRF gate and must stay inside ``allowed_hosts``.

    DNS IS PINNED HERE, ONCE. The target is resolved and every address validated a
    single time, before the first template runs; the resulting literal IP is passed
    to every request, so a rebind between validation and connect cannot move the
    scan. ``result.resolved_ips`` records what was validated so a reviewer can see
    it.
    """
    import datetime as _dt

    allow_loopback = lab_loopback is LAB_LOOPBACK

    try:
        effective_rps = float(rate_limit_rps)
        effective_budget = float(wall_clock_budget_s)
        effective_request_timeout = float(request_timeout_s)
    except (TypeError, ValueError) as exc:
        raise ValueError("scan limits must be numeric") from exc
    if not (0.1 <= effective_rps <= 5.0):
        raise ValueError("rate_limit_rps must be between 0.1 and 5")
    if not (1.0 <= effective_budget <= 600.0):
        raise ValueError("wall_clock_budget_s must be between 1 and 600")
    if not (0.1 <= effective_request_timeout <= REQUEST_TIMEOUT):
        raise ValueError("request_timeout_s must be between 0.1 and %s" % REQUEST_TIMEOUT)

    result = RunResult(asset=asset)
    run_started = time.monotonic()
    request_interval = 1.0 / effective_rps
    last_request_started: Optional[float] = None
    result.started_at = _dt.datetime.now(_dt.timezone.utc).isoformat()

    # Scope: normalise and validate the target once, up front.
    host = (asset or "").strip().lower()
    if not host:
        result.errors.append("no asset to scan")
        return result
    try:
        ssrf.validate_hostname(host, allow_loopback=allow_loopback)
    except ssrf.SSRFBlocked as exc:
        result.errors.append("target refused: %s" % exc)
        return result
    except Exception as exc:
        result.errors.append("target resolution failed: %s: %s" % (type(exc).__name__, exc))
        return result

    allow = {(h or "").strip().lower() for h in (allowed_hosts or [host])}
    if host not in allow:
        result.errors.append("target is not in the authorised host set")
        return result

    effective_scheme = (scheme or "https").strip().lower()
    if fetcher is None:
        try:
            target = pin_target(host, scheme=effective_scheme, port=port,
                                allow_loopback=allow_loopback)
        except PinningError as exc:
            result.errors.append("target refused: %s" % exc)
            return result
        except Exception as exc:
            result.errors.append("target resolution failed: %s: %s" % (type(exc).__name__, exc))
            return result
        result.resolved_ips = list(target.addresses)

        def do_fetch(url: str, method: str, headers: Dict[str, str]):
            charges = [0]
            remaining = effective_budget - (time.monotonic() - run_started)
            bounded_timeout = max(0.05, min(effective_request_timeout, remaining))
            out = _http_once(url, method, headers, target=target,
                             allow_loopback=allow_loopback,
                             follow_redirects=follow_redirects,
                             allowed_hosts=sorted(allow), charges=charges,
                             timeout=bounded_timeout)
            # A redirect chain costs real requests; count them against the budget so
            # `requests_made` never understates the traffic a scan generated.
            result.extra_requests += charges[0]
            return out
    else:
        do_fetch = fetcher
        # An injected transport owns its own networking; it is used for deterministic
        # tests and offline analysis, never by the HTTP scanner endpoint.
        effective_port = int(port) if port not in (None, 0) else (443 if effective_scheme == "https" else 80)
        target = PinnedTarget(host=host, ip="", port=effective_port, scheme=effective_scheme)

    netloc = target.netloc

    for template in templates[:MAX_TEMPLATES_PER_RUN]:
        result.checked.append(template.id)

        for request in template.requests:
            elapsed = time.monotonic() - run_started
            remaining = effective_budget - elapsed
            if remaining <= 0:
                result.errors.append(
                    "wall-clock budget exhausted after %d seconds" % int(effective_budget)
                )
                result.finished_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
                return result

            # Pace real network traffic so a template pack cannot burst against one
            # customer's service. Offline injected fetchers are deterministic and
            # deliberately bypass sleeping while still respecting the wall budget.
            if fetcher is None and last_request_started is not None:
                wait_s = max(0.0, request_interval - (time.monotonic() - last_request_started))
                if wait_s >= remaining:
                    time.sleep(max(0.0, remaining))
                    result.errors.append(
                        "wall-clock budget exhausted while waiting for request pacing"
                    )
                    result.finished_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
                    return result
                if wait_s > 0:
                    time.sleep(wait_s)

            if result.requests_made >= MAX_REQUESTS_PER_RUN:
                result.errors.append("request budget exhausted at template %s" % template.id)
                return result
            if result.bytes_read >= MAX_TOTAL_BYTES:
                result.errors.append("byte budget exhausted at template %s" % template.id)
                return result

            url = "%s://%s%s" % (effective_scheme, netloc, request.path)

            # Re-check scope immediately before the request. A template cannot
            # change the host, but a redirect or a bug could; this is the guard.
            try:
                ssrf.validate_hostname(host, allow_loopback=allow_loopback)
            except ssrf.SSRFBlocked as exc:
                result.scope_denied.append("%s: %s" % (template.id, exc))
                continue

            last_request_started = time.monotonic()
            try:
                status, headers, body = do_fetch(url, request.method, request.headers)
            except Exception as exc:
                result.errors.append(
                    "%s: request failed: %s: %s" % (template.id, type(exc).__name__, exc)
                )
                continue

            result.requests_made += 1
            result.bytes_read += len(body or "")

            if all(_match(m, status, headers, body) for m in request.match):
                extracted: Dict[str, str] = {}
                for ex in request.extract:
                    try:
                        m = re.search(ex.regex, body or "", re.I)
                        if m:
                            value = (m.group(1) if m.groups() else m.group(0))
                            extracted[ex.name] = value[:MAX_EXTRACT_CHARS]
                    except re.error:
                        continue

                evidence_text, redactions = build_evidence(
                    status, host, request.path, headers, body, extracted)

                result.findings.append(Finding(
                    template_id=template.id,
                    name=template.name,
                    severity=template.severity,
                    asset=host,
                    matched_on="%s %s" % (request.method, request.path),
                    evidence=evidence_text,
                    extracted=extracted,
                    cve=list(template.cve),
                    edb=list(template.edb),
                    remediation=template.remediation,
                    controls=list(template.controls),
                    cvss=template.cvss,
                    category=template.category,
                    tags=list(template.tags),
                    references=list(template.references),
                    redactions=redactions,
                ))
                break  # one finding per template is enough

    result.finished_at = _dt.datetime.now(_dt.timezone.utc).isoformat()
    return result


# ============================================================ priority scoring
#
# A 0-100 heuristic, and explicitly NOT a probability of compromise.
#
# The design constraint: CVSS, EPSS, KEV and exploit availability measure four
# different things and must stay separable. A customer has to be able to see that a
# finding scored 82 *because* it is on KEV, not because some opaque model said so --
# and to disagree with the weight without losing the underlying data.
#
# THE DOUBLE-COUNTING PROBLEM, AND HOW IT IS AVOIDED
# KEV membership and "a public exploit exists" are correlated: KEV entries almost
# always have public exploits. Summing both would count the same evidence twice and
# inflate every KEV finding. So the exploitation signal is computed as the
# **maximum** of the two, not the sum, and the factor that won is reported.

PRIORITY_MODEL_VERSION = "kratos-priority/1.0"

# Factor weights, summing to 100. Published in the response so the arithmetic is
# auditable rather than asserted.
WEIGHTS = {
    "severity": 30,          # CVSS-derived, normalised
    "exploitation": 40,      # max(KEV, public exploit, EPSS)
    "exposure": 20,          # internet-facing and reachable
    "confidence": 10,        # how sure we are the match is real
}


def _cvss_component(cvss: Optional[float], severity: str) -> Tuple[float, str]:
    """Map severity to a 0..1 factor.

    Prefers a real CVSS score. Falls back to the qualitative band, which is what NVD
    supplies for older records, and says so in the returned basis string.
    """
    if cvss is not None:
        return max(0.0, min(1.0, float(cvss) / 10.0)), "cvss=%.1f" % cvss
    band = {"critical": 0.95, "high": 0.75, "medium": 0.5, "low": 0.25, "info": 0.05}
    return band.get((severity or "info").lower(), 0.05), "severity_band=%s" % (severity or "unknown")


def _exploitation_component(
    kev: bool, epss: Optional[float], has_public_exploit: bool
) -> Tuple[float, str]:
    """Exploitation likelihood as the MAX of three correlated signals.

    Returns (factor 0..1, which signal won). Max rather than sum because KEV entries
    almost always have public exploits; summing would count one fact twice.
    """
    candidates: List[Tuple[float, str]] = []

    if kev:
        # KEV means exploitation has been OBSERVED. It dominates on purpose: this is
        # the only signal that is a fact rather than an estimate.
        candidates.append((1.0, "kev"))

    if epss is not None:
        # EPSS is a probability, so it is used as-is. Note it never exceeds KEV:
        # a 0.99 EPSS is still an estimate, while KEV is observation.
        candidates.append((max(0.0, min(1.0, float(epss))), "epss"))

    if has_public_exploit:
        # Presence of a public PoC is meaningful but not proof of exploitability in
        # this environment; 0.7 reflects "code exists" without claiming "works here".
        candidates.append((0.7, "public_exploit"))

    if not candidates:
        return 0.0, "none"

    best = max(candidates, key=lambda c: c[0])
    return best[0], best[1]


def _exposure_component(internet_facing: bool, reachable: bool) -> Tuple[float, str]:
    """Internet exposure.

    Internet-facing AND reachable is the only combination that scores full marks.
    "Internet-facing" without observed reachability is an assumption, so it gets
    partial credit rather than the full factor.
    """
    if internet_facing and reachable:
        return 1.0, "internet_facing+reachable"
    if internet_facing:
        return 0.6, "internet_facing, reachability unconfirmed"
    if reachable:
        return 0.4, "reachable from an internal scope only"
    return 0.1, "not observed as exposed"


def _confidence_component(confidence: str) -> Tuple[float, str]:
    """Match confidence, reusing the fingerprint tiers so there is one vocabulary."""
    rank = {
        "confirmed": 1.0, "confirmed_by_version": 1.0,
        "probable": 0.7, "possible": 0.4, "product_only": 0.25,
        "unknown": 0.1,
    }
    return rank.get((confidence or "unknown").lower(), 0.1), "match=%s" % (confidence or "unknown")


def priority_score(
    *,
    severity: str = "info",
    cvss: Optional[float] = None,
    kev: bool = False,
    epss: Optional[float] = None,
    has_public_exploit: bool = False,
    internet_facing: bool = False,
    reachable: bool = False,
    confidence: str = "probable",
    weights: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """Compute the explainable KratoSsec Priority Score (0-100).

    Returns the score, every factor's raw value and contribution, the model version,
    and the untouched upstream inputs. The caller can show all of it; nothing is
    hidden inside the number.

    This is a prioritisation heuristic. It is NOT a probability that an asset will be
    compromised, and it must never be presented as one.
    """
    w = dict(WEIGHTS)
    if weights:
        # A customer may tune weights. Unknown keys are ignored rather than silently
        # changing the total; the effective weights are returned so the change is
        # visible.
        for k in w:
            if k in weights:
                w[k] = float(weights[k])

    sev_f, sev_basis = _cvss_component(cvss, severity)
    exp_f, exp_basis = _exploitation_component(kev, epss, has_public_exploit)
    exposure_f, exposure_basis = _exposure_component(internet_facing, reachable)
    conf_f, conf_basis = _confidence_component(confidence)

    contributions = {
        "severity": round(sev_f * w["severity"], 2),
        "exploitation": round(exp_f * w["exploitation"], 2),
        "exposure": round(exposure_f * w["exposure"], 2),
        "confidence": round(conf_f * w["confidence"], 2),
    }

    total = round(sum(contributions.values()), 1)
    total = max(0.0, min(100.0, total))

    # A band for sorting, not a severity restatement.
    if total >= 80:
        band = "immediate"
    elif total >= 60:
        band = "this_week"
    elif total >= 40:
        band = "this_month"
    elif total >= 20:
        band = "scheduled"
    else:
        band = "monitor"

    return {
        "score": total,
        "band": band,
        "model_version": PRIORITY_MODEL_VERSION,
        "weights": w,
        "factors": {
            "severity": {"value": round(sev_f, 3), "contribution": contributions["severity"],
                         "basis": sev_basis},
            "exploitation": {"value": round(exp_f, 3), "contribution": contributions["exploitation"],
                             "basis": exp_basis},
            "exposure": {"value": round(exposure_f, 3), "contribution": contributions["exposure"],
                         "basis": exposure_basis},
            "confidence": {"value": round(conf_f, 3), "contribution": contributions["confidence"],
                           "basis": conf_basis},
        },
        # Upstream metrics, untouched. A customer must be able to compare our number
        # against the raw data and disagree.
        "inputs": {
            "severity": severity,
            "cvss": cvss,
            "kev": bool(kev),
            "epss": epss,
            "has_public_exploit": bool(has_public_exploit),
            "internet_facing": bool(internet_facing),
            "reachable": bool(reachable),
            "confidence": confidence,
        },
        "disclaimer": (
            "A prioritisation heuristic, not a probability of compromise. "
            "CVSS, EPSS and KEV measure different things and are reported separately; "
            "exploitation likelihood uses the maximum of KEV/EPSS/exploit-availability "
            "to avoid counting correlated signals twice."
        ),
    }
