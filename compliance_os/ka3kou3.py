"""Ka3kou3 — KratoSsec's first-party vulnerability scanner.

WHAT KA3KOU3 IS
A native, read-only, template-driven HTTP detector. It is NOT a wrapper around a third-party
binary: every detection runs in this process against the first-party corpus in
`compliance_os/data/vuln_templates/`. No subprocess. No external scanner. No vendor runtime
dependency.

TWO LAYERS, DELIBERATELY SEPARATE
  `vuln_engine`  the interpreter: template parsing, primitive allowlist, DNS pinning,
                 bounded HTTP, matching, evidence capture. Low-level and stable.
  `ka3kou3`      the PRODUCT surface: the names a customer, an auditor and an API consumer
                 see, plus the filtering and orchestration on top.

The split means the interpreter can be refactored without moving a public symbol, and the
product vocabulary never has to be explained in terms of an internal module.

SAFETY IS INHERITED, NOT REIMPLEMENTED
This module adds no network capability of its own. Every request goes through
`vuln_engine.run`, which enforces: GET/HEAD only; a matcher/extractor allowlist; DNS pinning
via `ssrf`, so a validated host cannot be rebound to an internal address between check and
connect; bounded response reads and a bounded request count; and `safety: read_only` on every
corpus template. Duplicating any of that here would create a second path to get wrong.

PROVENANCE
Earlier revisions shipped an adapter that shelled out to a third-party scanner. It has been
removed: the product no longer depends on, invokes, or names one. The native engine was
already the default; this release makes it the only path.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import vuln_engine

log = logging.getLogger(__name__)

ENGINE_NAME = "ka3kou3"
ENGINE_VERSION = vuln_engine.ENGINE_VERSION

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


def severity_rank(severity: str) -> int:
    """Sort key, 0 most severe.

    Unknown sorts LAST, not first: a typo in a custom template must not make an
    informational finding jump the remediation queue.
    """
    return {
        "critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5,
    }.get((severity or "").lower(), 5)


class Ka3kou3Error(Exception):
    """Base error with a message safe to return to a user."""


class Ka3kou3TemplateError(Ka3kou3Error):
    """A template failed structural validation or violated the safety allowlist."""


class Ka3kou3TargetError(Ka3kou3Error):
    """A scan target failed SSRF validation or was not scannable."""


#: A validated, compiled template.
Ka3kou3Template = vuln_engine.Template
#: One detection.
Ka3kou3Finding = vuln_engine.Finding
#: The result of one scan.
Ka3kou3RunResult = vuln_engine.RunResult


# ─────────────────────────────────────────────────────────────── templates


def validate_template(raw: Any) -> Ka3kou3Template:
    """Validate and compile one template.

    Accepts EITHER a YAML/JSON string (what an author pastes into the editor, and what an API
    client POSTs) or an already-parsed mapping. The string form matters: a customer creating
    a custom check has text, not a dict, and making them parse it client-side would put the
    quoting rules on the wrong side of the boundary.

    A parse failure is the author's error and is reported as such (Ka3kou3TemplateError),
    not as an internal fault -- otherwise a stray bracket looks like a server bug.

    Raising at CREATION time rather than scan time means an author learns immediately, and a
    broken template can never sit in a tenant corpus waiting to fail silently mid-audit.
    """
    doc = raw
    if isinstance(raw, (str, bytes)):
        try:
            import yaml as _yaml
            doc = _yaml.safe_load(raw)
        except Exception as exc:  # noqa: BLE001 - any YAML error is the author's
            raise Ka3kou3TemplateError("template is not valid YAML: %s" % exc) from exc
        if not isinstance(doc, dict):
            raise Ka3kou3TemplateError(
                "template must be a YAML mapping with id, info and http keys"
            )
    try:
        return vuln_engine.validate_template(doc)
    except vuln_engine.TemplateError as exc:
        raise Ka3kou3TemplateError(str(exc)) from exc


def load_templates() -> tuple[List[Ka3kou3Template], List[str]]:
    """The built-in corpus. Returns (templates, problems).

    `problems` is surfaced rather than swallowed: a corpus that failed to parse half its
    files would otherwise report a healthy count and silently scan less than advertised.
    """
    return vuln_engine.load_corpus()


def corpus_metadata() -> List[Dict[str, Any]]:
    """Flat, serialisable metadata for the template picker.

    Built from the COMPILED templates, so what the picker lists is exactly what can run. A
    settings row read from the YAML directly could advertise a template the engine refuses.
    """
    templates, _ = load_templates()
    out: List[Dict[str, Any]] = []
    for t in templates:
        out.append({
            "id": t.id,
            "name": t.name,
            "severity": t.severity,
            "category": t.category or "",
            "description": t.description,
            "tags": list(getattr(t, "tags", ()) or ()),
            "controls": list(getattr(t, "controls", ()) or ()),
            "requests": len(t.requests),
            "source": getattr(t, "source", "first-party"),
            "safety": getattr(t, "safety", "read_only"),
            "remediation": getattr(t, "remediation", ""),
            "integrity": getattr(t, "integrity", ""),
        })
    out.sort(key=lambda r: (severity_rank(r["severity"]), r["id"]))
    return out


def list_templates(tags: Optional[Sequence[str]] = None,
                   severity: Optional[str] = None,
                   search: str = "") -> List[Dict[str, Any]]:
    """The corpus, filtered for the workbench."""
    want_tags = {str(t).lower() for t in (tags or []) if t}
    want_sev = (severity or "").lower()
    needle = (search or "").strip().lower()

    out: List[Dict[str, Any]] = []
    for row in corpus_metadata():
        if want_sev and row["severity"].lower() != want_sev:
            continue
        row_tags = {str(t).lower() for t in row["tags"]}
        if want_tags and not (want_tags & row_tags):
            continue
        if needle:
            blob = " ".join([row["id"], row["name"], row["description"], " ".join(row_tags)]).lower()
            if needle not in blob:
                continue
        out.append(row)
    return out


def select_templates(template_ids: Optional[Iterable[str]] = None,
                     tags: Optional[Iterable[str]] = None) -> List[Ka3kou3Template]:
    """Resolve ids/tags to compiled templates.

    An unknown id is an ERROR, not an empty selection: silently scanning nothing would look
    like a clean target, which is the most dangerous possible failure for a scanner.
    """
    templates, _ = load_templates()
    by_id = {t.id: t for t in templates}

    ids = [i for i in (template_ids or []) if i]
    if ids:
        missing = [i for i in ids if i not in by_id]
        if missing:
            raise Ka3kou3TemplateError(
                "unknown template id(s): %s" % ", ".join(sorted(missing)[:8])
            )
        chosen = [by_id[i] for i in ids]
    else:
        chosen = list(templates)

    want_tags = {str(t).lower() for t in (tags or []) if t}
    if want_tags:
        chosen = [
            t for t in chosen
            if want_tags & {str(x).lower() for x in (getattr(t, "tags", ()) or ())}
        ]
        if not chosen:
            raise Ka3kou3TemplateError("no template matched the requested tag(s)")

    if not chosen:
        raise Ka3kou3TemplateError("the corpus is empty; nothing can be scanned")
    return chosen


def corpus_stats() -> Dict[str, Any]:
    """Counts for the workbench summary strip, derived from the real set."""
    stats = vuln_engine.corpus_stats()
    return {"engine": ENGINE_NAME, "version": ENGINE_VERSION, **stats}


def engine_status() -> Dict[str, Any]:
    """Always available: the engine ships with the product.

    No `available: false` branch, deliberately. The old adapter had one because a missing
    external binary was a real deployment state. A first-party interpreter is present
    whenever the package imports, so reporting it as optional would mislead an operator into
    looking for an install step that does not exist.
    """
    return {
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "available": True,
        "kind": "first-party",
        "network": "read-only (GET/HEAD)",
        "note": "Detections run in-process against the built-in template corpus.",
    }


def scan(asset: str,
         templates: List[Ka3kou3Template],
         *,
         allowed_hosts: Optional[List[str]] = None,
         scheme: str = "https",
         port: Optional[int] = None,
         lab_loopback: Any = None,
         follow_redirects: bool = False,
         fetcher: Any = None,
         rate_limit_rps: float = 2.0,
         wall_clock_budget_s: float = 120.0,
         request_timeout_s: float = 8.0) -> Ka3kou3RunResult:
    """Run compiled templates against one authorised asset.

    Maps engine errors onto product errors so the API can answer meaningfully instead of
    returning a stack trace.
    """
    kwargs: Dict[str, Any] = {
        "allowed_hosts": allowed_hosts,
        "scheme": scheme,
        "port": port,
        "follow_redirects": follow_redirects,
        "fetcher": fetcher,
        "rate_limit_rps": rate_limit_rps,
        "wall_clock_budget_s": wall_clock_budget_s,
        "request_timeout_s": request_timeout_s,
    }
    if lab_loopback is not None:
        kwargs["lab_loopback"] = lab_loopback
    try:
        return vuln_engine.run(asset, templates, **kwargs)
    except vuln_engine.PinningError as exc:
        raise Ka3kou3TargetError(str(exc)) from exc
    except vuln_engine.TemplateError as exc:
        raise Ka3kou3TemplateError(str(exc)) from exc
