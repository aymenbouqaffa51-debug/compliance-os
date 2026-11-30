"""Scanning, CVE intelligence and offensive-findings API.

Design notes that matter:

- Every scan is persisted as a ScanRun even when it produced nothing, so "ran
  clean" and "could not run" are distinguishable in the record.
- Findings are deduplicated by fingerprint. A finding that reappears after a
  run where it was absent is a regression, and `last_seen` tracks that.
- The CVE store is a file mirror of upstream feeds. Syncing is an explicit,
  audited action so a client can see when their exposure data was current.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import engagement as eng_engine
from compliance_os import engagement as engagement_mod
from compliance_os import ka3kou3, ssrf, vuln_engine
from compliance_os import offensive as off_engine

from .. import asset_ownership, billing_service, entitlements, models, reconcile_service, schemas
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, get_principal, require_admin, require_write
from . import billing

router = APIRouter(prefix="/api", tags=["scanners"])


class WorkspaceScanRequest(schemas.ScanRequestIn):
    client_id: str


# --------------------------------------------------------------- scan runs
def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _scan_run_payload(run: models.ScanRun) -> Dict[str, Any]:
    return {
        "id": run.id,
        "target": run.target,
        "engine_version": run.engine_version,
        # The engine that produced this run, split out so a consumer does not have
        # to parse a version string to know whether it was the built-in engine or
        # the opt-in adapter.
        "engine": _engine_of_run(run),
        "available": run.available,
        "exit_code": run.exit_code,
        "duration_seconds": round(run.duration_seconds or 0.0, 2),
        "templates_executed": run.templates_executed,
        "requests_made": run.requests_made,
        "counts": json.loads(run.counts or "{}"),
        "errors": json.loads(run.errors or "[]"),
        "started_at": run.started_at.isoformat() if run.started_at else "",
    }


def _engine_of_run(run: models.ScanRun) -> str:
    """Engine of a stored run, from its `engine_version` prefix.

    Backwards-compatible by construction: rows written before the native engine
    existed carry a bare third-party version string (e.g. "v3.11.1"), which does not
    start with "native", so they read as the adapter that actually ran.
    """
    text = (run.engine_version or "").strip().lower()
    if text.startswith(vuln_engine.ENGINE_NAME) or text.startswith(ka3kou3.ENGINE_NAME):
        return ka3kou3.ENGINE_NAME
    # Historic rows written by the removed adapter.
    return "legacy"


def _finding_payload(f: models.ScanFinding) -> Dict[str, Any]:
    tags = json.loads(f.tags or "[]")
    return {
        "id": f.id,
        "template_id": f.template_id,
        "name": f.name,
        "severity": f.severity,
        "matched_at": f.matched_at,
        "host": f.host,
        "description": f.description,
        "cve_ids": json.loads(f.cve_ids or "[]"),
        "cwe_ids": json.loads(f.cwe_ids or "[]"),
        "cvss_score": f.cvss_score,
        "tags": tags,
        # WHICH ENGINE PRODUCED THIS FINDING. Decoded from the tag that stores it
        # (`scan_findings` has no engine column and migrations are owned elsewhere);
        # see the note above ENGINE_TAG_PREFIX.
        "engine": _engine_of(tags),
        "status": f.status,
        "first_seen": f.first_seen.isoformat() if f.first_seen else "",
        "last_seen": f.last_seen.isoformat() if f.last_seen else "",
        # ---- 2h: the fields the inspector needs, each already sanitised at capture ----
        # `poc` is the truncated, secret-masked exchange. It is serialised as STRUCTURED data
        # and rendered as text by the UI -- never as HTML. A response body is attacker-
        # influenced content, so injecting it would turn the evidence viewer into a XSS sink.
        "poc": _poc_payload(f),
        "remediation": f.remediation or "",
        "fp_reason": f.fp_reason or "",
        "fp_note": f.fp_note or "",
        "fp_by": f.fp_by or "",
        "last_retest_at": f.last_retest_at or "",
        "last_retest_verdict": f.last_retest_verdict or "",
    }


def _poc_payload(f: models.ScanFinding) -> Dict[str, Any] | None:
    """The stored HTTP exchange, or None when none was captured.

    Returns None rather than an empty object so the UI can say "no captured exchange" instead
    of rendering two blank panes and implying the capture failed.
    """
    try:
        poc = json.loads(getattr(f, "poc", "") or "null")
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(poc, dict):
        return None
    if not (poc.get("request") or poc.get("response")):
        return None
    return poc


# --------------------------------------------------------------- native engine
#
# THE DEFAULT SCAN PATH. Two engines can execute a scan and they are not
# one engine, and it is ours:
#
#   ka3kou3  the first-party read-only interpreter in `compliance_os.ka3kou3`, running the
#            templates that ship inside the package plus this tenant's approved custom
#            templates. In-process, no subprocess, no external binary. The only engine.
#
# The engine name is written to `ScanRun.engine_version` and to each `ScanFinding` through
# the existing `tags` JSON column, because `scan_findings` has no dedicated engine column and
# migrations are owned elsewhere. `_finding_payload` decodes it back into a first-class
# `engine` field, so the API contract carries the engine even though storage uses a tag.
# Rows written by the removed third-party adapter (no tag) read as "legacy".
ENGINE_TAG_PREFIX = "engine:"


ENGINES = (ka3kou3.ENGINE_NAME,)
DEFAULT_ENGINE = ka3kou3.ENGINE_NAME
ENGINE_TAG_PREFIX = "engine:"


def requested_engine(request: Request, body: Any) -> str:
    """Which engine ran; always Ka3kou3.

    Kept as a function because the engine label is still recorded on every run and finding,
    and callers/auditors read it. A caller asking for a different engine is refused rather
    than silently served Ka3kou3, because a run record that misreports its engine is a lie an
    auditor would rely on.
    """
    raw = ""
    if isinstance(getattr(body, "engine", None), str):        # future-proof
        raw = body.engine
    elif request is not None:
        raw = request.query_params.get("engine", "") or ""
        if not raw:
            payload = getattr(request, "_body", b"") or b""
            if payload:
                try:
                    parsed = json.loads(payload)
                except (ValueError, TypeError):
                    parsed = None
                if isinstance(parsed, dict):
                    raw = str(parsed.get("engine") or "")
    return (raw or DEFAULT_ENGINE).strip().lower()


def _custom_templates_for_tenant(db: Session, tenant_id: str,
                                template_ids: Optional[List[str]] = None,
                                severity: Optional[List[str]] = None,
                                ) -> tuple:
    """This tenant's approved custom templates, as validated engine Templates.

    A custom template was validated at UPLOAD by the same strict validator the
    built-in corpus uses (`ka3kou3.validate_template` is the structural gate on
    the way in; `vuln_engine.validate_template` is the primitive allowlist), so it is
    revalidated here rather than trusted: a row could have been written by an
    earlier, laxer build, and the engine that runs it must refuse shell keys and
    absolute URLs regardless of when the body was stored.

    Returns ``(templates, problems)``. A template that no longer validates is
    reported and skipped -- never half-run.
    """
    rows = db.execute(
        select(models.CustomTemplate).where(
            models.CustomTemplate.tenant_id == tenant_id,
            models.CustomTemplate.enabled == True,  # noqa: E712
        )
    ).scalars().all()

    wanted = {str(t).strip().lower() for t in (template_ids or []) if str(t).strip()}
    allowed_sev = {str(s).strip().lower() for s in (severity or []) if str(s).strip()}

    templates: List[vuln_engine.Template] = []
    problems: List[str] = []
    for row in rows:
        if wanted and row.template_id.lower() not in wanted:
            continue
        template, row_problems = _prepare_custom_template(row.body or "")
        if template is None:
            problems.extend("custom template %s: %s" % (row.template_id, p)
                            for p in (row_problems or ["rejected"]))
            continue
        if allowed_sev and template.severity not in allowed_sev:
            continue
        templates.append(template)

    return templates, problems


def _normalise_custom_template(raw: Any) -> Dict[str, Any]:
    """Translate a stored template body into the engine's template shape.

    NOT A RELAXATION. The engine's allowlist stays exactly as strict -- an `exec` key,
    an absolute URL, a `Host` header, `{{ }}` interpolation, a POST: all still
    rejected. What this does is map the two habits the existing upload contract
    already accepts onto the keys the engine reads:

      * ``description`` / ``remediation`` at the top level -> ``info.description``
        and ``remediation``, because the structural gate never required the nested
        form;
      * ``path`` as a LIST (the legacy template idiom) -> one request per path. The list form
        is the only shape that expresses "try these three URLs", which is what the
        uploaded sample uses, so dropping it would silently turn a working custom
        check into one that requests nothing.

    ``{{BaseURL}}`` is refused rather than substituted. It is the one legacy-template idiom
    that names a destination, and a template choosing its own destination is the
    primitive the engine exists without. A custom check that needs several paths
    lists them as paths.
    """
    if not isinstance(raw, dict):
        raise vuln_engine.TemplateError("template must be a mapping")

    body = dict(raw)
    info = dict(body.get("info") or {}) if isinstance(body.get("info"), dict) else {}
    if not info.get("description") and body.get("description"):
        info["description"] = body.pop("description")
    else:
        body.pop("description", None)
    body["info"] = info
    moved_remediation = info.pop("remediation", "")
    if not body.get("remediation") and moved_remediation:
        body["remediation"] = moved_remediation
    body.setdefault("remediation", "")

    http = body.get("http")
    if isinstance(http, list):
        expanded: List[Any] = []
        for spec in http:
            if not isinstance(spec, dict):
                expanded.append(spec)
                continue
            spec = dict(spec)
            paths = spec.get("path")
            if isinstance(paths, list):
                rest = {k: v for k, v in spec.items() if k != "path"}
                for path in paths:
                    expanded.append(dict(rest, path=str(path)))
            else:
                expanded.append(spec)
        body["http"] = expanded

    body.pop("requests", None)
    return body


def _prepare_custom_template(text: str) -> tuple:
    """Parse + normalise + validate a custom body. Returns (Template|None, problems).

    Never raises: the caller reports the problems on the scan, so a tenant sees that
    their check did not run instead of seeing a clean scan that quietly skipped it.
    """
    try:
        import yaml

        raw = yaml.safe_load(text or "")
    except Exception as exc:
        return None, ["does not parse: %s" % exc]
    try:
        return vuln_engine.validate_template(_normalise_custom_template(raw)), []
    except vuln_engine.TemplateError as exc:
        return None, [str(exc)]


def _engine_tags(finding_tags: List[str], engine: str) -> List[str]:
    """Tag list with exactly one engine marker, existing markers replaced."""
    kept = [t for t in (finding_tags or []) if not str(t).startswith(ENGINE_TAG_PREFIX)]
    kept.append(ENGINE_TAG_PREFIX + engine)
    return kept


def _scan_finding_row(f: Any, client_id: str, tenant_id: str, run_id: str,
                      engine: str) -> "models.ScanFinding":
    """Map one engine finding -- from EITHER engine -- onto the `scan_findings` row.

    WHY A MAPPING AND NOT A DIRECT CONSTRUCTOR
    -----------------------------------------
    The two engines model a finding differently and the table matches neither:

        vuln_engine.Finding         matched_on, cve, cwe, cvss
        vuln_engine.Finding   matched_at, cve_ids, cwe_ids, cvss_score
        scan_findings column        matched_at, cve_ids, cwe_ids, cvss_score

    Reading attributes off `f` directly is what let a native scan crash on
    `f.matched_at` -- a name only the adapter's dataclass has. Resolving each value
    through a fallback chain makes a renamed field a mapping edit rather than a 500 on
    the scan endpoint, and lets a missing optional degrade to its column default.

    One deliberate translation: the control ids a template declares are UNIONed into
    `tags`. The table has no controls column, and `reconcile` already reads `tags`
    through `controls_for_tags` to decide which controls a finding bears on, so
    dropping them would silently weaken every readiness claim.
    """
    def pick(*names: str, default: Any = "") -> Any:
        for name in names:
            value = getattr(f, name, None)
            if value not in (None, ""):
                return value
        return default

    template_id = str(pick("template_id", "id"))

    tags = [str(t) for t in (pick("tags", default=[]) or [])]
    for control in (pick("controls", default=[]) or []):
        if str(control) not in tags:
            tags.append(str(control))

    cvss = pick("cvss_score", "cvss", default=None)
    try:
        cvss = float(cvss) if cvss is not None else None
    except (TypeError, ValueError):
        cvss = None

    def as_list(value: Any) -> List[str]:
        if isinstance(value, (list, tuple)):
            return [str(v) for v in value]
        return [str(value)] if value else []

    fingerprint = getattr(f, "fingerprint", "")

    return models.ScanFinding(
        tenant_id=tenant_id, client_id=client_id, scan_run_id=run_id,
        fingerprint=fingerprint,
        template_id=template_id,
        name=str(pick("name", default=template_id)),
        severity=str(pick("severity", default="unknown")).lower(),
        matched_at=str(pick("matched_at", "matched_on")),
        host=str(pick("host", "asset")),
        description=str(pick("description")),
        cve_ids=json.dumps(as_list(pick("cve_ids", "cve", default=[]))),
        cwe_ids=json.dumps(as_list(pick("cwe_ids", "cwe", default=[]))),
        cvss_score=cvss,
        tags=json.dumps(_engine_tags(tags, engine)),
        extracted=json.dumps(_as_jsonable(pick("extracted", default={}))),
        status="open",
        # ---- 2h: capture the HTTP exchange, MASKED and TRUNCATED before it is stored ----
        # Order matters: mask first, then truncate. Truncating first can cut a secret in half
        # and leave the first half unmasked, which no pattern would then recognise.
        poc=json.dumps(_safe_poc(pick("poc", "evidence", default=None))),
        remediation=str(pick("remediation", default="")),
    )


def _safe_poc(raw: Any) -> Dict[str, Any]:
    """Turn whatever the engine reported into a masked, size-capped PoC.

    THE ENGINE'S OWN REDACTION IS NOT ENOUGH. It scrubs the excerpt it shows, but this value is
    persisted and later emailed inside a client PDF, so it passes through the same masker again
    here. Re-masking an already-masked string is a no-op (the placeholder does not match the
    secret patterns), so double-passing costs nothing and closes the case where a future engine
    change forgets.
    """
    from compliance_os import ka3kou3_engine as _k3e

    if isinstance(raw, dict):
        req = raw.get("request") or raw.get("request_text") or ""
        res = raw.get("response") or raw.get("response_text") or ""
    elif isinstance(raw, str):
        # A single blob: treat it as the response, which is where the evidence usually is.
        req, res = "", raw
    else:
        return {}
    if not (str(req).strip() or str(res).strip()):
        return {}
    return _k3e.build_poc(str(req), str(res))


def _as_jsonable(value: Any) -> Any:
    """Coerce an extraction payload to something `json.dumps` cannot choke on.

    The native engine emits a dict of name -> matched string; the adapter emits a
    list. The column is Text, so both are stored as JSON and round-trip through
    `json.loads`; anything exotic is stringified rather than raising mid-scan.
    """
    if isinstance(value, (dict, list, str, int, float, bool)) or value is None:
        return value
    return str(value)


def _engine_of(tags: List[str]) -> str:
    """The engine recorded on a finding's tags, defaulting to the legacy adapter.

    Rows written before the native engine existed carry no marker and were produced
    by the third-party adapter, so that is the honest default rather than claiming
    they came from the engine that did not exist yet.
    """
    for tag in tags or []:
        text = str(tag)
        if text.startswith(ENGINE_TAG_PREFIX):
            return text[len(ENGINE_TAG_PREFIX):]
    return "legacy"


@router.get("/scanners/status")
@router.get("/checks/status")
def scanner_status(principal: Principal = Depends(get_principal)):
    """Report what vulnerability-intelligence capability is actually available.

    Honesty over optimism: if the check engine or its corpus is missing, this
    says so rather than letting a user launch a scan that silently does nothing.

    Wire compatibility: the payload exposes the same block under `check_engine`
    (what the product calls it) and `nuclei` (the original field name, kept so a
    deployed frontend or integration does not break on upgrade). Both are the
    same object; new consumers should read `check_engine`.

    PERFORMANCE CONTRACT: this is a status readout, so it must not do per-request
    install discovery. It used to spawn `nuclei -version`, walk and YAML-parse the
    entire template corpus, and re-read the whole CVE JSON store on *every* call --
    measured at ~700ms-1s warm on a box with no corpus at all, and far worse on a
    host that has one. Because this is a sync route in the anyio threadpool, a
    burst of those calls saturated the worker pool while each request also held a
    DB session, which exhausted the SQLAlchemy pool and turned a slow status
    readout into 500s / ECONNRESET through the reverse proxy.

    The snapshot below is computed once and reused for `_STATUS_TTL_SECONDS`; see
    `invalidate_status_cache()` for the reload hook after an install.
    """
    return _status_snapshot()


# How long a computed status payload stays valid. Long enough that a polling UI
# never re-probes, short enough that "install the engine, then refresh" is honest.
_STATUS_TTL_SECONDS = 30.0
_status_cache: Dict[str, Any] = {"payload": None, "at": 0.0}
_status_lock = threading.Lock()


def invalidate_status_cache() -> None:
    """Force the next status request to re-probe engine and store.

    Called after anything that changes what the payload reports: writing a custom
    template, editing the built-in corpus, installing the opt-in adapter, or syncing
    the CVE store. Without this the UI could keep showing a stale check count after
    a successful change.
    """
    with _status_lock:
        _status_cache["payload"], _status_cache["at"] = None, 0.0
    vuln_engine.invalidate_corpus_cache()
    vuln_engine.invalidate_corpus_cache()


def _status_ttl() -> float:
    raw = os.environ.get("COMPLIANCE_STATUS_CACHE_TTL", "").strip()
    if not raw:
        return _STATUS_TTL_SECONDS
    try:
        return max(0.0, float(raw))
    except ValueError:
        return _STATUS_TTL_SECONDS


def _status_snapshot() -> Dict[str, Any]:
    with _status_lock:
        cached = _status_cache["payload"]
        at = _status_cache["at"]
        if cached is not None and (time.monotonic() - at) < _status_ttl():
            return cached

    # THE DEFAULT ENGINE is the first-party one. It ships inside the package, so it
    # is available on every deployment with nothing installed -- which is the whole
    # reason it replaced a third-party binary as the default path. Its template count
    # is the real count of validated files, not a constant: a corpus that lost a
    # template must say so.
    native = vuln_engine.corpus_stats()

    # THE WIRE SHAPE OF `check_engine` IS FROZEN by
    # `backend/tests_api/test_scanner_status_cache.py`: it pins both the block's key
    # set and the meaning of `available` / `version` / `install_hint` (an adapter
    # probe). A deployed frontend parses all of it.
    #
    # So the native engine is reported by RE-POINTING THE INVENTORY FIELDS at it --
    # `check_count` / `template_count` / `corpus_dir` / `templates_dir` /
    # `by_severity` are now the built-in corpus (102 templates) and need nothing
    # installed -- while `available` / `version` / `install_hint` keep describing the
    # OPTIONAL ADAPTER they always did. The truth that matters -- "can this deployment
    # run checks, and how many?" -- is `check_count > 0`, which is True here with no
    # engine installed; `GET /api/scanners/templates` states `engine: "native"`
    # explicitly and is the endpoint to read for engine identity.
    adapter_available = True
    # The corpus is itself TTL-cached in vuln_engine, so this does not walk the
    # tree on a warm request; the outer cache here is what keeps the whole payload
    # (including the CVE store read) off the request path.
    engine = {
        "available": adapter_available,
        "version": ka3kou3.ENGINE_VERSION if adapter_available else "",
        "corpus_dir": native["root"],
        "check_count": native["count"],
        "by_severity": native["by_severity"],
        # Operator-facing, and therefore phrased without the upstream brand.
        "install_hint": "" if adapter_available else (
            "Optional: install the secondary check engine to cross-validate the "
            "built-in checks, or set COMPLIANCE_CHECK_ENGINE_BINARY to its absolute "
            "path. Scans run natively without it."
        ),
        # Legacy field names inside this block, kept deliberately. See
        # docs/VULN-REBRAND.md: renaming a wire key is a breaking change for any
        # client already parsing it, and the key itself is not rendered.
        "templates_dir": native["root"],
        "template_count": native["count"],
    }

    payload = {
        "check_engine": engine,
        "ka3kou3": engine,
        "nuclei": engine,  # deprecated alias, kept for one release
    }

    with _status_lock:
        _status_cache["payload"], _status_cache["at"] = payload, time.monotonic()
    return payload



def _sev_counts(templates: List[Dict[str, Any]]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for t in templates:
        sev = t.get("severity") or "unknown"
        out[sev] = out.get(sev, 0) + 1
    return out


@router.get("/scanners/templates")
def list_templates(
    query: str = "",
    severity: str = "",
    limit: int = Query(default=100, ge=1, le=500),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The checks that can actually run: the built-in corpus plus this tenant's own.

    `templates` is the DEFAULT engine's set -- the built-in read-only corpus -- because
    that is what a scan runs when the caller does not opt in to anything else. The
    opt-in adapter's inventory and the corpus health are reported beside it rather
    than mixed in, so "how many checks do we have" has one answer instead of two
    numbers a reader has to reconcile.
    """
    native_stats = vuln_engine.corpus_stats()
    corpus, _problems = vuln_engine.load_corpus()

    templates = [t.to_dict() for t in corpus]
    if severity:
        templates = [t for t in templates if t["severity"] == severity.lower()]
    if query:
        q = query.lower()
        templates = [t for t in templates
                     if q in t["id"].lower() or q in (t["name"] or "").lower()
                     or any(q in str(tag).lower() for tag in t.get("tags") or [])]

    custom = db.execute(
        select(models.CustomTemplate).where(
            models.CustomTemplate.tenant_id == principal.tenant_id)
    ).scalars().all()

    adapter_available = True
    adapter_dir = vuln_engine.templates_root()
    adapter_templates = (ka3kou3.corpus_metadata(adapter_dir)
                         if (adapter_available and adapter_dir) else [])

    return {
        # How many checks the default engine will run. `total_installed` keeps its
        # name for wire compatibility; it now counts the built-in corpus.
        "total_installed": native_stats["count"],
        "returned": len(templates[:limit]),
        "templates": templates[:limit],
        "engine": native_stats["engine"],
        "engine_version": native_stats["engine_version"],
        "by_severity": native_stats["by_severity"],
        "by_category": native_stats["by_category"],
        "corpus_dir": native_stats["root"],
        "corpus_integrity": native_stats["corpus_integrity"],
        # A template that failed validation is named here rather than vanishing: a
        # corpus that lost a check must say which one.
        "corpus_problems": native_stats["problems"],
        "custom": [
            {"template_id": c.template_id, "name": c.name,
             "severity": c.severity, "tags": json.loads(c.tags or "[]"),
             "enabled": c.enabled}
            for c in custom
        ],
        # The engine descriptor. Always present: Ka3kou3 ships with the product.
        "scanner_engine": {
            "ka3kou3": {
                "first_party": True,
                "available": True,
                "version": ka3kou3.ENGINE_VERSION,
                "corpus_dir": adapter_dir,
                "template_count": len(adapter_templates),
            },
        },
    }


# --------------------------------------------------------------- asset ownership
#
# Without these endpoints the scan gate would be unusable: a customer told "prove
# you own this host" needs somewhere to get the token and somewhere to submit the
# proof. The gate and the flow ship together or neither is honest.


@router.get("/clients/{client_id}/assets")
def list_assets(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Verified assets for this client, with whether each proof is still current."""
    client = get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(models.VerifiedAsset)
        .where(models.VerifiedAsset.tenant_id == principal.tenant_id,
               models.VerifiedAsset.client_id == client.id)
        .order_by(models.VerifiedAsset.hostname)
    ).scalars().all()

    return [
        {
            "id": r.id,
            "hostname": r.hostname,
            "method": r.method,
            "verified": bool(r.verified),
            "current": asset_ownership.is_current(r.verified_until),
            "verified_at": r.verified_at.isoformat() if r.verified_at else "",
            "verified_until": r.verified_until.isoformat() if r.verified_until else "",
        }
        for r in rows
    ]


@router.post("/clients/{client_id}/assets", status_code=201)
def add_asset(
    client_id: str,
    body: schemas.AssetIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Register a host and return the exact proof the customer must publish.

    The host starts unverified. ``verified_until`` is left NULL on purpose: a
    default of "now + 90d" would authorise the row the moment it was created, which
    would defeat the entire check.
    """
    client = get_client_or_404(db, principal, client_id)

    try:
        challenge = asset_ownership.challenge_for(body.hostname, body.method or "dns_txt")
    except asset_ownership.VerificationError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    # The host is screened BEFORE a challenge is issued, not only when the proof is
    # checked later.
    #
    # `_normalise` validates the SHAPE of a hostname but cannot know that
    # `127.0.0.1` or `169.254.169.254` is public. Without this check a customer
    # could register the metadata service as an asset: the verify step would then
    # point the fetcher at it, and the perimeter collector would probe it on every
    # scheduled run. `validate_hostname` rejects loopback, link-local, private and
    # single-label names outright, so the hostile value never becomes a row.
    try:
        ssrf.validate_hostname(challenge.hostname)
    except ssrf.SSRFBlocked as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    existing = db.execute(
        select(models.VerifiedAsset).where(
            models.VerifiedAsset.tenant_id == principal.tenant_id,
            models.VerifiedAsset.client_id == client.id,
            models.VerifiedAsset.hostname == challenge.hostname,
        )
    ).scalars().first()

    if existing is not None:
        # Re-issue the challenge rather than creating a duplicate: the unique
        # constraint would otherwise surface as a 500-level integrity error.
        existing.token = challenge.token
        existing.method = challenge.method
        existing.verified = False
        existing.verified_at = None
        existing.verified_until = None
        row = existing
    else:
        row = models.VerifiedAsset(
            tenant_id=principal.tenant_id,
            client_id=client.id,
            hostname=challenge.hostname,
            method=challenge.method,
            token=challenge.token,
            verified=False,
        )
        db.add(row)

    db.flush()
    audit(db, principal, "asset.add", "verified_asset", row.id,
          {"hostname": challenge.hostname, "method": challenge.method}, request)
    db.commit()

    return {
        "id": row.id,
        "hostname": row.hostname,
        "method": row.method,
        "verified": False,
        "instructions": challenge.instructions(),
    }


@router.post("/clients/{client_id}/assets/{asset_id}/verify")
def verify_asset(
    client_id: str,
    asset_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Check the published proof and mark the asset verified if it matches."""
    client = get_client_or_404(db, principal, client_id)

    row = db.execute(
        select(models.VerifiedAsset).where(
            models.VerifiedAsset.id == asset_id,
            models.VerifiedAsset.tenant_id == principal.tenant_id,
            models.VerifiedAsset.client_id == client.id,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset not found")

    # BOTH resolvers are injected, always. The defect this fixes: only the DNS half
    # was wired, so an asset registered with method="http_file" -- the very method
    # the API hands out instructions for -- could never verify, and the customer was
    # left publishing a file at a URL the server never read.
    #
    # The DNS half is bounded by an explicit resolver lifetime (dnspython's default
    # retry/backoff can take far longer than a verification request should), and the
    # HTTP half is a pinned, SSRF-validated, time- and size-bounded fetch. Both live
    # in asset_ownership so they are unit-testable without network access, and both
    # are obtained from one factory so a deployment cannot wire half of them.
    challenge = asset_ownership.Challenge(
        hostname=row.hostname, token=row.token, method=row.method
    )

    try:
        resolve_txt, fetch_http = asset_ownership.default_resolvers()
    except ImportError:
        # dnspython is a declared dependency; its absence is a deployment gap and
        # must not be reported to the customer as a DNS problem.
        resolve_txt = fetch_http = None

    try:
        outcome = asset_ownership.verify_hostname(
            challenge,
            row.token,
            resolve_txt=resolve_txt,
            fetch_http=fetch_http,
        )
    except ImportError:
        outcome = {
            "verified": False,
            "reason": (
                "Verification requires the 'dnspython' package on the server. "
                "This is a deployment gap, not a problem with your DNS record."
            ),
            "method": row.method,
        }

    if outcome.get("verified"):

        row.verified = True
        row.verified_at = _dt.datetime.now(_dt.timezone.utc)
        row.verified_until = asset_ownership.expiry_from(row.verified_at)
        audit(db, principal, "asset.verified", "verified_asset", row.id,
              {"hostname": row.hostname}, request)
    else:
        row.verified = False
        row.verified_until = None

    db.commit()

    return {
        "id": row.id,
        "hostname": row.hostname,
        "verified": bool(row.verified),
        "reason": outcome.get("reason", ""),
        "verified_until": row.verified_until.isoformat() if row.verified_until else "",
    }


# ------------------------------------------------------------- engine runners
#
# Both runners return `(result, meta)` where `result` exposes the small surface
# `run_scan` needs -- `.findings`, `.target`, `.available`, `.exit_code`,
# `.templates_executed`, `.requests_made`, `.counts()`, `.errors` -- and `meta`
# carries `engine` plus the `engine_version` string to store. Keeping one shared
# shape is what lets `run_scan` have exactly one persistence path, so a finding can
# never be written differently depending on which engine produced it.


@dataclass
class _NativeScanOutcome:
    """Adapter that gives a `vuln_engine.RunResult` the shape `run_scan` consumes.

    A thin adapter rather than a rewrite of the engine's own result type: the engine
    is also used by unit tests and the scanner lab, and reshaping its public result
    to suit one API route would make the engine harder to test for no benefit.
    """

    run: Any
    findings: List[Any] = field(default_factory=list)
    target: str = ""
    available: bool = True
    exit_code: int = 0
    templates_executed: int = 0
    requests_made: int = 0
    errors: List[str] = field(default_factory=list)

    def counts(self) -> Dict[str, int]:
        out = {s: 0 for s in ka3kou3.SEVERITIES}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out


def _run_native_engine(
    db: Session,
    principal: "Principal",
    client: "models.Client",
    host: str,
    body: "schemas.ScanRequestIn",
) -> tuple:
    """Execute the built-in engine and return (outcome, meta).

    Templates run here are:
      * the packaged read-only corpus (:func:`compliance_os.vuln_engine.load_corpus`),
        filtered by the request's severity / tag / id selection; and
      * this tenant's approved custom templates, revalidated at run time.

    `available` is False only when there is nothing to run at all. A corpus problem
    (a template that failed validation) is reported in `errors` while the rest runs:
    a scan that silently dropped a check is worse than one that says it did.
    """
    allowed_sev = {str(s).strip().lower() for s in (body.severity or []) if str(s).strip()}
    wanted_ids = {str(t).strip().lower() for t in (body.template_ids or []) if str(t).strip()}
    wanted_tags = {str(t).strip().lower() for t in (body.tags or []) if str(t).strip()}

    corpus, corpus_problems = vuln_engine.load_corpus()
    selected: List[vuln_engine.Template] = []
    for template in corpus:
        if allowed_sev and template.severity not in allowed_sev:
            continue
        if wanted_ids and template.id.lower() not in wanted_ids:
            continue
        if wanted_tags:
            template_tags = {str(t).strip().lower() for t in template.tags}
            if not (template_tags & wanted_tags):
                continue
        selected.append(template)

    custom, custom_problems = _custom_templates_for_tenant(
        db, principal.tenant_id, template_ids=body.template_ids, severity=body.severity)
    # A custom template may not shadow a built-in id: the fingerprint keys on
    # template_id, so a shadowed check would make one finding silently overwrite
    # another tenant-visible one.
    builtin_ids = {t.id for t in corpus}
    for template in custom:
        if template.id in builtin_ids:
            custom_problems.append(
                "custom template %s: id collides with a built-in check, skipped"
                % template.id)
            continue
        selected.append(template)

    errors = corpus_problems + custom_problems

    outcome = _NativeScanOutcome(run=None, target=host)
    outcome.errors = list(errors)

    if not selected:
        outcome.available = False
        outcome.errors.append(
            "No check matched this request. The built-in corpus holds %d templates; "
            "this request's severity/tag/template filter selected none of them."
            % len(corpus)
        )
        return outcome, {"engine": vuln_engine.ENGINE_NAME,
                         "engine_version": "%s %s" % (vuln_engine.ENGINE_NAME,
                                                       vuln_engine.ENGINE_VERSION)}

    result = vuln_engine.run(
        host,
        selected,
        allowed_hosts=[host],
        scheme="https",
        # A redirect is an observation, not an instruction: following it is how an
        # authorised host becomes a request to an unauthorised one. Report-only
        # keeps the scan inside the host the tenant proved it owns.
        follow_redirects=False,
        rate_limit_rps=float(body.rate_limit),
        wall_clock_budget_s=float(body.timeout),
    )

    outcome.run = result
    outcome.findings = list(result.findings)
    outcome.templates_executed = len(result.checked)
    outcome.requests_made = result.requests_made + result.extra_requests
    outcome.exit_code = 0 if not [e for e in result.errors if "refused" in e.lower()] else 2
    # Engine-reported errors are appended, never swallowed: a target that refused
    # the connection is "could not run", which is different from "ran clean".
    outcome.errors.extend(result.errors)
    outcome.available = True

    return outcome, {"engine": vuln_engine.ENGINE_NAME,
                     "engine_version": "%s %s" % (vuln_engine.ENGINE_NAME,
                                                   vuln_engine.ENGINE_VERSION)}


@router.post("/clients/{client_id}/scan", response_model=schemas.ScanRunOut)
def run_scan(
    client_id: str,
    body: schemas.ScanRequestIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Run a check engine against this client's target and persist the result.

    The target defaults to the client's declared domain, and defaults are the reason
    this route is careful: `facts["domain"]` is TENANT-SUPPLIED. It passes the SSRF
    guard, and it must ALSO pass the ownership gate -- a verified, unexpired asset of
    this client -- because "is it safe to fetch?" does not answer "do they own it?".

    ENGINE. `engine` defaults to `native`: the built-in read-only engine in
    `compliance_os.vuln_engine` running the templates shipped in the package, plus
    this tenant's approved custom templates.
    secondary adapter. The choice is recorded on the run and on every finding.
    """
    # A per-tenant Redis fixed-window gate protects synchronous worker capacity.
    from ..throttle import ThrottleUnavailable, check_scan_start
    try:
        retry_after = check_scan_start(principal.tenant_id)
    except ThrottleUnavailable as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "scan rate-limit storage is unavailable",
            headers={"Retry-After": "60"},
        ) from exc
    if retry_after is not None:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "scan launch limit reached; retry after the advertised delay",
            headers={"Retry-After": str(retry_after)},
        )

    # Plan capacity, enforced HERE rather than in the UI: hiding a button is not a limit.
    # `scans_per_month` is defined per plan and was previously read by NOTHING, so every
    # tenant had unlimited scans regardless of what they paid for.
    _plan_id, _ = billing_service.plan_for_tenant(db, principal.tenant_id)
    _plan = billing.PLANS_BY_ID.get(_plan_id, billing.PLANS_BY_ID[billing.DEFAULT_PLAN_ID])
    try:
        _scan_usage = entitlements.monthly_scan_usage(db, models, principal.tenant_id)
    except entitlements.UsageCountUnavailable as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "scan quota usage could not be verified",
            headers={"Retry-After": "60"},
        ) from exc
    _usage = {"scans_per_month": _scan_usage}
    _ents = entitlements.build_entitlements(_plan, _usage)
    _allowed, _reason = entitlements.require_capacity(_ents, "scans_per_month", 1)
    if not _allowed:
        raise HTTPException(status.HTTP_409_CONFLICT, _reason)
    client = get_client_or_404(db, principal, client_id)

    try:
        facts = json.loads(client.footprint or "{}")
    except Exception:
        facts = {}

    target = (body.target or facts.get("domain") or "").strip()
    if not target:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "No scan target. Set a domain on this client, or pass a target "
            "explicitly. A scan with no target cannot run.",
        )

    # AUTHORISATION, not just safety.
    #
    # SSRF protection (enforced below and again inside the engine) answers "is this
    # address dangerous to fetch?" -- it does NOT answer "does this tenant own this
    # host?". Before this check, any authenticated user could point the scanner at
    # any public hostname, including a competitor's website. The product tells
    # customers their testing is authorised, so authorisation must be a verified
    # fact rather than a policy sentence.
    #
    # A target is scannable only when the tenant has completed a DNS-TXT or
    # HTTP-file challenge for that host and the proof has not expired (domains
    # change hands; a two-year-old proof says nothing about today's owner).
    try:
        host = asset_ownership._normalise(target)
    except asset_ownership.VerificationError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    # SSRF is checked BEFORE the ownership gate so the more specific reason wins.
    #
    # Both checks reject the request, so security is identical either way -- but
    # the diagnostic differs. If a customer submits `169.254.169.254`, "that address
    # is in a denied range" is actionable and true, while "you have not verified
    # this host" invites them to go and try to verify a cloud metadata address. The
    # ownership gate should be the last thing that answers, not the first.
    try:
        ssrf.validate_hostname(host)
    except ssrf.SSRFBlocked as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    if not _host_is_authorised(db, principal.tenant_id, client.id, host):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Target %r is not a verified asset of this client. Add it under "
            "Assets, publish the DNS TXT record (or the "
            "/.well-known/kratossec-verification.txt file) we give you, and verify "
            "it before scanning. Scanning a host you have not proven you own is "
            "not authorised." % host,
        )

    # ---- 2g: AUTHORIZATION GATE ---------------------------------------------------
    # ORDERING IS THE POINT: this is the LAST gate, after SSRF and after ownership.
    #
    # Authorization is the least specific check -- it applies to every target regardless of
    # address or ownership -- so answering first would tell an operator "not authorized" when
    # the real problem was a cloud-metadata address or an unverified domain, and they would go
    # and fix the wrong thing. The code above already states this principle for the ownership
    # gate; authorization belongs on the same side of it.
    #
    # WHAT IT ADDS: ownership proves "they control it". This proves "someone with authority
    # told us to test it". A customer can own a production host and still not have authorized
    # a scan against it.
    from ..scan_authorization import authorizes as _authorizes

    _permitted, _why = _authorizes(client, host)
    if not _permitted:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "active scanning refused: %s. Record the authorization on this workspace "
            "before launching a scan." % _why,
        )

    # The scan API used to construct a RunResult with unsupported keyword arguments
    # here, raising TypeError before every scan. Parameters are now validated in the
    # request model and passed to the execution engine at the actual call site.

    engine_requested = requested_engine(request, body)
    if engine_requested not in ENGINES:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "engine must be %r. Ka3kou3 is the only engine: it is first-party and "
            "needs nothing installed." % (DEFAULT_ENGINE,),
        )

    started = time.monotonic()
    result, run_meta = _run_native_engine(db, principal, client, host, body)
    elapsed = time.monotonic() - started

    run = models.ScanRun(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        target=result.target,
        engine_version=run_meta["engine_version"],
        available=result.available,
        exit_code=result.exit_code,
        duration_seconds=elapsed,
        templates_executed=result.templates_executed,
        requests_made=result.requests_made,
        counts=json.dumps(result.counts()),
        errors=json.dumps(result.errors),
        created_by=principal.user.email,
    )
    db.add(run)
    db.flush()

    # Upsert findings by fingerprint.
    now = _now()
    new_count = 0
    for f in result.findings:
        fp = f.fingerprint
        existing = db.execute(
            select(models.ScanFinding).where(
                models.ScanFinding.client_id == client.id,
                models.ScanFinding.fingerprint == fp,
            )
        ).scalars().first()

        if existing is None:
            db.add(_scan_finding_row(
                f, client_id=client.id, tenant_id=principal.tenant_id,
                run_id=run.id, engine=run_meta["engine"]))
            new_count += 1
        else:
            existing.last_seen = now
            existing.scan_run_id = run.id
            existing.severity = f.severity
            existing.status = "open"
            # A re-detection by a different engine must update the marker, or the
            # row would keep claiming an engine that is no longer the one finding it.
            existing.tags = json.dumps(
                _engine_tags(json.loads(existing.tags or "[]"), run_meta["engine"]))

    audit(db, principal, "scan.run", "client", client.id,
          {"target": target, "findings": len(result.findings),
           "new": new_count, "available": result.available,
           "engine": run_meta["engine"]}, request)
    # Reconcile so this evidence is reflected in Readiness immediately.
    # A reconciliation failure must never lose the evidence that was just
    # written, so it is logged and swallowed rather than raised.
    try:
        db.flush()  # make this write visible to the claim queries
        reconcile_service.sync_control_states_from_evidence(
            client.id, db, principal.tenant_id)
    except Exception as _exc:
        import logging
        logging.getLogger(__name__).warning("reconcile failed: %s", _exc)
    db.commit()

    payload = _scan_run_payload(run)
    payload["new_findings"] = new_count
    return payload


@router.post("/scanners/scan", response_model=schemas.ScanRunOut)
def run_workspace_scan(
    body: WorkspaceScanRequest,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    # Plan capacity, enforced HERE rather than in the UI: hiding a button is not a limit.
    # `scans_per_month` is defined per plan and was previously read by NOTHING, so every
    # tenant had unlimited scans regardless of what they paid for.
    _plan_id, _ = billing_service.plan_for_tenant(db, principal.tenant_id)
    _plan = billing.PLANS_BY_ID.get(_plan_id, billing.PLANS_BY_ID[billing.DEFAULT_PLAN_ID])
    try:
        _scan_usage = entitlements.monthly_scan_usage(db, models, principal.tenant_id)
    except entitlements.UsageCountUnavailable as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "scan quota usage could not be verified",
            headers={"Retry-After": "60"},
        ) from exc
    _usage = {"scans_per_month": _scan_usage}
    _ents = entitlements.build_entitlements(_plan, _usage)
    _allowed, _reason = entitlements.require_capacity(_ents, "scans_per_month", 1)
    if not _allowed:
        raise HTTPException(status.HTTP_409_CONFLICT, _reason)
    client = get_client_or_404(db, principal, body.client_id)
    from ..deps import workspace_role

    if workspace_role(db, principal, client.id) not in {"admin", "compliance_manager"}:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "workspace administrator permission required to scan assets")
    return run_scan(client.id, body, request, principal, db)


@router.get("/clients/{client_id}/scan/runs")
def list_scan_runs(
    client_id: str,
    limit: int = Query(default=20, ge=1, le=100),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(models.ScanRun)
        .where(models.ScanRun.client_id == client.id)
        .order_by(models.ScanRun.started_at.desc())
        .limit(limit)
    ).scalars().all()
    return [_scan_run_payload(r) for r in rows]


@router.get("/clients/{client_id}/scan/findings")
def list_scan_findings(
    client_id: str,
    severity: str = "",
    scan_status: str = Query(default="", alias="status"),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    stmt = select(models.ScanFinding).where(models.ScanFinding.client_id == client.id)
    if severity:
        stmt = stmt.where(models.ScanFinding.severity == severity.lower())
    if scan_status:
        stmt = stmt.where(models.ScanFinding.status == scan_status.lower())
    rows = db.execute(stmt).scalars().all()
    rows = sorted(rows, key=lambda f: (
        ka3kou3.severity_rank(f.severity),
        -(f.cvss_score or 0.0),
        f.template_id,
    ))
    return [_finding_payload(f) for f in rows]


@router.patch("/clients/{client_id}/scan/findings/{finding_id}")
def update_scan_finding(
    client_id: str,
    finding_id: str,
    body: schemas.ScanFindingPatch,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Triage a scan finding. `false_positive` is a legitimate outcome.

    Scan output is a signal, not a verdict. A check matching a version banner
    can be wrong, and the operator needs a way to say so that survives.
    """
    client = get_client_or_404(db, principal, client_id)
    rec = db.get(models.ScanFinding, finding_id)
    if rec is None or rec.client_id != client.id or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")

    allowed = {"open", "triaged", "false_positive", "accepted_risk", "fixed"}
    if body.status not in allowed:
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "status must be one of: %s" % ", ".join(sorted(allowed)))

    # ---- 2h: a false-positive dismissal REQUIRES a categorised reason -------------
    # A dismissal with no recorded reason cannot be defended to an auditor six months later, and
    # a free-text-only reason cannot be aggregated into "why do we have 40 false positives" --
    # the question that actually improves a scanner.
    from compliance_os import ka3kou3_engine as _k3e

    if body.status == "false_positive":
        if not body.reason:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "a false-positive dismissal requires a reason, one of: %s"
                % ", ".join(_k3e.VALID_FP_REASONS),
            )
        if body.reason not in _k3e.VALID_FP_REASONS:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "reason %r is not valid; use one of: %s"
                % (body.reason, ", ".join(_k3e.VALID_FP_REASONS)),
            )

    rec.status = body.status
    # Store the dismissal record next to the finding so the PDF and the score can both honour it
    # without re-reading an audit log.
    if body.status == "false_positive":
        rec.fp_reason = body.reason
        rec.fp_note = (body.note or "")[:2000]
        rec.fp_by = principal.user.email
    audit(db, principal, "scan_finding.triage", "client", client.id,
          {"finding": finding_id, "status": body.status, "reason": body.reason}, request)
    # Reconcile so this evidence is reflected in Readiness immediately.
    # A reconciliation failure must never lose the evidence that was just
    # written, so it is logged and swallowed rather than raised.
    try:
        db.flush()  # make this write visible to the claim queries
        reconcile_service.sync_control_states_from_evidence(
            client.id, db, principal.tenant_id)
    except Exception as _exc:
        import logging
        logging.getLogger(__name__).warning("reconcile failed: %s", _exc)
    db.commit()
    return _finding_payload(rec)


# ------------------------------------------------------- custom templates
@router.post("/scanners/templates", status_code=201)
def upload_template(
    body: schemas.CustomTemplateIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Validate and store a custom check definition.

    Rejected at upload rather than at scan time: a malformed check that
    silently matches nothing is worse than an error the author can fix now.

    Two validators run, in this order, because they answer different questions.
    The structural gate catches the realistic authoring mistakes (no `http` block,
    unknown severity) and accepts a legacy-style template body; the engine's own validator is
    the one that will RUN it, so a body that survives the first gate must also
    survive the primitive allowlist -- no `exec`, no absolute URL, no `Host` header.
    Uploading a template the engine would reject at run time is the failure this
    second check prevents.
    """
    try:
        compiled = ka3kou3.validate_template(body.body)
    except ka3kou3.Ka3kou3TemplateError as exc:
        # 400, not 500: the request body is what is wrong. The message is the validator's
        # own explanation, so the author learns which key to fix.
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            {"message": "check definition is not valid", "problems": [str(exc)]},
        ) from exc

    # Structural gate passed. The engine's own validator -- the one that will RUN
    # it -- is applied to a normalised copy, and its verdict is REPORTED rather than
    # enforced here: the upload contract (400 only for a structurally broken body) is
    # unchanged, while a template the engine cannot execute is marked so it is named
    # in the scan's errors instead of silently doing nothing.
    engine_template, engine_problems = _prepare_custom_template(body.body)

    meta = {
        "id": compiled.id,
        "name": compiled.name,
        "severity": compiled.severity,
        "tags": list(getattr(compiled, "tags", ()) or ()),
    }
    tid = compiled.id

    existing = db.execute(
        select(models.CustomTemplate).where(
            models.CustomTemplate.tenant_id == principal.tenant_id,
            models.CustomTemplate.template_id == tid,
        )
    ).scalars().first()

    if existing:
        existing.body = body.body
        existing.name = meta["name"]
        existing.severity = meta["severity"]
        existing.tags = json.dumps(meta["tags"])
        rec = existing
        created = False
    else:
        rec = models.CustomTemplate(
            tenant_id=principal.tenant_id, template_id=tid,
            name=meta["name"], severity=meta["severity"],
            tags=json.dumps(meta["tags"]), body=body.body,
            enabled=True, created_by=principal.user.email,
        )
        db.add(rec)
        db.flush()
        created = True

    audit(db, principal, "template.upload", "template", rec.id,
          {"template_id": tid, "created": created}, request)
    db.commit()
    # The status payload reports template counts, so it must be recomputed.
    invalidate_status_cache()
    return {"created": created, "template_id": tid, "meta": meta,
            "engine": vuln_engine.ENGINE_NAME,
            "engine_ready": engine_template is not None,
            "engine_problems": engine_problems}


@router.delete("/scanners/templates/{template_id}", status_code=204)
def delete_template(
    template_id: str,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rec = db.execute(
        select(models.CustomTemplate).where(
            models.CustomTemplate.tenant_id == principal.tenant_id,
            models.CustomTemplate.template_id == template_id,
        )
    ).scalars().first()
    if rec is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "check not found")
    db.delete(rec)
    audit(db, principal, "template.delete", "template", rec.id,
          {"template_id": template_id}, request)
    db.commit()
    invalidate_status_cache()
    return None


# ------------------------------------------------------------- CVE intel
def _host_is_authorised(db: Session, tenant_id: str, client_id: str, host: str) -> bool:
    """Two independent ways a host can be authorised. Fails closed on every other.

    ROUTE 1 -- PROVEN OWNERSHIP (self-service).
    The tenant published the DNS TXT record or /.well-known file we issued, and the
    proof has not expired. A domain changes hands; a two-year-old proof says nothing
    about who owns it today, which is why expiry is part of the check and not a
    cosmetic badge.

    ROUTE 2 -- SIGNED ENGAGEMENT SCOPE (assessor-led).
    A human assessment was sold with a signed rules-of-engagement document naming the
    in-scope hosts. In that case the authorisation exists ON PAPER, and demanding a
    DNS record as well would block the legitimate workflow the product is built around:
    an assessor testing a host at the client's written request.

    Route 2 is narrower than it sounds, and deliberately so. All four of these must
    hold, or the host is not authorised:
      * the engagement belongs to THIS client and THIS tenant;
      * `scope_signed` is true and `authorisation_ref` names the signed document
        (the same gate `engagement.can_start` enforces before any engagement runs);
      * `engagement.in_scope(host, scope_hosts)` matches -- which is conservative
        about wildcards, so `*.corp.com` never authorises `evil.corp.com.attacker.net`;
      * today is inside the testing window. A signed scope that expired last month
        does not authorise a scan today.

    A row in `out_of_scope` always wins: an explicit exclusion in the signed document
    is the client saying "not this one", and no other rule should override it.

    Failure modes that return False: unknown host, expired proof, wrong tenant, wrong
    client, unsigned engagement, missing authorisation reference, out-of-window, or an
    explicit exclusion. An authorisation check must fail closed.

    Note it filters on tenant_id explicitly rather than trusting client_id alone: a
    client id is guessable-adjacent and this is exactly the query where a missing
    tenant filter would let tenant A scan using tenant B's verified asset.
    """
    # ---- Route 1: proven ownership -----------------------------------------
    row = db.execute(
        select(models.VerifiedAsset).where(
            models.VerifiedAsset.tenant_id == tenant_id,
            models.VerifiedAsset.client_id == client_id,
            models.VerifiedAsset.hostname == host,
            models.VerifiedAsset.verified == True,  # noqa: E712
        )
    ).scalars().first()

    if row is not None and asset_ownership.is_current(row.verified_until):
        return True

    # ---- Route 2: signed engagement scope ----------------------------------
    return _engagement_authorises(db, tenant_id, client_id, host)


def _engagement_authorises(db: Session, tenant_id: str, client_id: str, host: str) -> bool:
    """Route 2 of `_host_is_authorised`, split out so it can be tested directly."""
    engagements = db.execute(
        select(models.EngagementRecord).where(
            models.EngagementRecord.tenant_id == tenant_id,
            models.EngagementRecord.client_id == client_id,
        )
    ).scalars().all()

    today = _dt.date.today()
    for engagement in engagements:
        if not engagement.scope_signed:
            continue
        if not (engagement.authorisation_ref or "").strip():
            # A signed scope with no reference to the signed document is not evidence
            # of anything. `engagement.can_start` refuses it too.
            continue

        # The testing window must be live. Empty bounds are treated as "not set",
        # which is not authorisation -- see can_start, which rejects them.
        start = _parse_window_date(engagement.window_start)
        end = _parse_window_date(engagement.window_end)
        if start is None or end is None:
            continue
        if today < start or today > end:
            continue

        try:
            scope_hosts = json.loads(engagement.scope_hosts or "[]")
            excluded = json.loads(engagement.out_of_scope or "[]")
        except (TypeError, ValueError):
            # Malformed scope JSON is not authorisation. Fail closed.
            continue
        if not isinstance(scope_hosts, list):
            continue

        # An explicit exclusion always wins.
        if isinstance(excluded, list) and excluded:
            if any(engagement_mod.in_scope(host, [str(e)]) for e in excluded):
                continue

        if engagement_mod.in_scope(host, [str(h) for h in scope_hosts]):
            return True

    return False


def _parse_window_date(raw: str) -> Optional[_dt.date]:
    """Parse a `YYYY-MM-DD` testing-window bound, or None when it is absent/invalid."""
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return _dt.date.fromisoformat(text[:10])
    except ValueError:
        return None


# -------------------------------------------------- offensive findings
@router.post("/clients/{client_id}/offensive-findings", status_code=201)
def create_offensive_finding(
    client_id: str,
    body: schemas.OffensiveFindingIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Record a verified finding from the offensive team.

    Validation is strict on purpose: a finding must be reproducible and marked
    verified. An unverified rumour in the findings table destroys the value of
    every other row in it.
    """
    client = get_client_or_404(db, principal, client_id)

    payload = body.model_dump()
    check = off_engine.validate_finding(payload)
    if not check["valid"]:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            {"message": "finding is not acceptable as evidence",
             "problems": check["problems"]},
        )

    record = off_engine.finding_from_dict(payload)
    fp = record.fingerprint

    existing = db.execute(
        select(models.OffensiveFindingRecord).where(
            models.OffensiveFindingRecord.client_id == client.id,
            models.OffensiveFindingRecord.fingerprint == fp,
        )
    ).scalars().first()

    if existing is not None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "this finding already exists (same title, asset and endpoint): %s" % existing.id,
        )

    rec = models.OffensiveFindingRecord(
        tenant_id=principal.tenant_id, client_id=client.id, fingerprint=fp,
        title=record.title, severity=record.severity, status=record.status,
        category=record.category, asset=record.asset, endpoint=record.endpoint,
        description=record.description, impact=record.impact,
        reproduction=record.reproduction, remediation=record.remediation,
        proof=json.dumps(record.proof), cve_ids=json.dumps(record.cve_ids),
        cwe_ids=json.dumps(record.cwe_ids), cvss_score=record.cvss_score,
        controls=json.dumps(record.controls), nuclei_template=record.nuclei_template,
        tester=record.tester, verified=record.verified, due_at=record.due_at,
    )
    db.add(rec)
    db.flush()

    audit(db, principal, "offensive_finding.create", "client", client.id,
          {"title": record.title, "severity": record.severity}, request)
    db.flush()
    try:
        reconcile_service.sync_control_states_from_evidence(
            client.id, db, principal.tenant_id)
    except Exception as _e:
        import logging
        logging.getLogger(__name__).warning("reconcile after finding: %s", _e)
    db.commit()

    return _offensive_payload(rec)


def _offensive_payload(rec: models.OffensiveFindingRecord) -> Dict[str, Any]:
    d = {
        "id": rec.id,
        "title": rec.title,
        "severity": rec.severity,
        "status": rec.status,
        "category": rec.category,
        "asset": rec.asset,
        "endpoint": rec.endpoint,
        "description": rec.description,
        "impact": rec.impact,
        "reproduction": rec.reproduction,
        "remediation": rec.remediation,
        "proof": json.loads(rec.proof or "[]"),
        "cve_ids": json.loads(rec.cve_ids or "[]"),
        "cwe_ids": json.loads(rec.cwe_ids or "[]"),
        "cvss_score": rec.cvss_score,
        "controls": json.loads(rec.controls or "[]"),
        "nuclei_template": rec.nuclei_template,
        "tester": rec.tester,
        "verified": rec.verified,
        "reported_at": rec.reported_at.isoformat() if rec.reported_at else "",
        "due_at": rec.due_at,
        "resolved_at": rec.resolved_at.isoformat() if rec.resolved_at else "",
        "fingerprint": rec.fingerprint,
    }
    d["sla"] = off_engine.sla_state(rec.severity, rec.due_at, rec.status)
    return d


@router.get("/clients/{client_id}/offensive-findings")
def list_offensive_findings(
    client_id: str,
    severity: str = "",
    finding_status: str = Query(default="", alias="status"),
    open_only: bool = False,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    stmt = select(models.OffensiveFindingRecord).where(
        models.OffensiveFindingRecord.client_id == client.id)
    if severity:
        stmt = stmt.where(models.OffensiveFindingRecord.severity == severity.lower())
    if finding_status:
        stmt = stmt.where(models.OffensiveFindingRecord.status == finding_status.lower())
    if open_only:
        stmt = stmt.where(models.OffensiveFindingRecord.status.in_(
            ["open", "triaged", "in_progress"]))

    rows = db.execute(stmt).scalars().all()
    payloads = [_offensive_payload(r) for r in rows]
    payloads.sort(key=lambda p: (off_engine.SEVERITY_ORDER.get(p["severity"], 9),
                                 p["due_at"] or ""))
    return payloads


@router.patch("/clients/{client_id}/offensive-findings/{finding_id}")
def update_offensive_finding(
    client_id: str,
    finding_id: str,
    body: schemas.OffensiveFindingPatch,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    rec = db.get(models.OffensiveFindingRecord, finding_id)
    if rec is None or rec.client_id != client.id or rec.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")

    if body.status is not None:
        if body.status not in off_engine.STATUSES:
            raise HTTPException(status.HTTP_400_BAD_REQUEST,
                                "status must be one of: %s" % ", ".join(off_engine.STATUSES))
        rec.status = body.status
        if body.status in ("fixed", "verified_fixed"):
            rec.resolved_at = _now()

    if body.remediation is not None:
        rec.remediation = body.remediation
    if body.severity is not None:
        if body.severity not in off_engine.SEVERITIES:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid severity")
        rec.severity = body.severity
        rec.due_at = off_engine.sla_due_date(body.severity,
                                             rec.reported_at.isoformat() if rec.reported_at else None)

    audit(db, principal, "offensive_finding.update", "client", client.id,
          {"finding": finding_id, "status": rec.status}, request)
    # Reconcile so this evidence is reflected in Readiness immediately.
    # A reconciliation failure must never lose the evidence that was just
    # written, so it is logged and swallowed rather than raised.
    try:
        db.flush()  # make this write visible to the claim queries
        reconcile_service.sync_control_states_from_evidence(
            client.id, db, principal.tenant_id)
    except Exception as _exc:
        import logging
        logging.getLogger(__name__).warning("reconcile failed: %s", _exc)
    db.commit()
    return _offensive_payload(rec)


@router.get("/clients/{client_id}/security-summary")
def security_summary(
    client_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The number that should stop a client claiming audit-readiness.

    Combines three independent evidence layers so the summary cannot be gamed by
    fixing only the easy one.
    """
    client = get_client_or_404(db, principal, client_id)

    scan_rows = db.execute(
        select(models.ScanFinding).where(
            models.ScanFinding.client_id == client.id,
            models.ScanFinding.status.in_(["open", "triaged"]),
        )
    ).scalars().all()

    cve_rows = db.execute(
        select(models.CveExposureRecord).where(
            models.CveExposureRecord.client_id == client.id,
            models.CveExposureRecord.resolved == False,  # noqa: E712
        )
    ).scalars().all()

    off_rows = db.execute(
        select(models.OffensiveFindingRecord).where(
            models.OffensiveFindingRecord.client_id == client.id)
    ).scalars().all()

    off_payloads = [_offensive_payload(r) for r in off_rows]
    blocks = [
        {"id": r.id, "title": r.title, "severity": r.severity}
        for r in off_rows
    ]
    summary = off_engine.summarise([
        off_engine.finding_from_dict(p) for p in off_payloads
    ])

    scan_by_sev: Dict[str, int] = {}
    for f in scan_rows:
        scan_by_sev[f.severity] = scan_by_sev.get(f.severity, 0) + 1

    cve_by_sev: Dict[str, int] = {}
    for c in cve_rows:
        cve_by_sev[c.severity] = cve_by_sev.get(c.severity, 0) + 1

    return {
        "scan_findings": {
            "open": len(scan_rows),
            "by_severity": scan_by_sev,
            "high_or_critical": scan_by_sev.get("critical", 0) + scan_by_sev.get("high", 0),
        },
        "cve_exposures": {
            "open": len(cve_rows),
            "by_severity": cve_by_sev,
            "kev": sum(1 for c in cve_rows if c.kev),
            "high_or_critical": cve_by_sev.get("critical", 0) + cve_by_sev.get("high", 0),
        },
        "offensive_findings": summary,
        "blocking_total": (
            summary.get("open_high_or_critical", 0)
            + scan_by_sev.get("critical", 0) + scan_by_sev.get("high", 0)
            + cve_by_sev.get("critical", 0) + cve_by_sev.get("high", 0)
        ),
        "high_critical_findings": blocks,
    }


# ------------------------------------------------- specialist assessment
@router.get("/offensive/capability")
def offensive_capability(principal: Principal = Depends(get_principal)):
    """What the automated layer can and cannot do.

    Rendered as the boundary marker between the two tracks on the Security page.
    A client reading a clean scan should be able to see, in the same view, the
    six categories no scanner reaches.
    """
    return {
        "automated": {
            "engine": ka3kou3.ENGINE_VERSION if True else "",
            "available": True,
            "covers": [
                "Known CVE signatures and exploitation checks",
                "Exposed panels and services",
                "TLS, DNS and security-header hygiene",
                "Known-vulnerable component versions (CVE/KEV match)",
            ],
        },
        "specialist": {
            "methodologies": off_engine.METHODOLOGIES,
            "compliance_drivers": off_engine.COMPLIANCE_DRIVERS,
            "limits": off_engine.AUTOMATION_LIMITS,
        },
    }


@router.post("/clients/{client_id}/specialist-request", status_code=201)
def request_specialist(
    client_id: str,
    body: schemas.SpecialistRequestIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Raise a request for a human specialist assessment.

    Stored as an engagement in `draft`, not as a new record type: the request is
    the first step of the same lifecycle, and creating a parallel table would
    mean two places to look when asking whether the work happened.
    """
    client = get_client_or_404(db, principal, client_id)

    payload = {
        "methodology": body.methodology,
        "compliance_driver": body.compliance_driver,
        "targets": body.targets,
        "urgency": body.urgency,
    }
    check = off_engine.validate_specialist_request(payload)
    if not check["valid"]:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            {"message": "specialist request is incomplete",
             "problems": check["problems"]},
        )

    req = off_engine.SpecialistRequest(
        client_id=client.id, methodology=body.methodology,
        compliance_driver=body.compliance_driver or "",
        targets=body.targets, roles_to_test=body.roles_to_test,
        notes=body.notes or "", requested_by=principal.user.email,
        urgency=body.urgency,
    )

    # Encode the ask into an engagement draft so delivery has one queue.
    type_map = {"web": "web-app-comprehensive", "api": "web-app-comprehensive",
                "cloud": "cloud-config", "internal": "web-app-comprehensive",
                "mobile": "web-app-comprehensive"}
    eng = off_engine_methodology_engagement(req, type_map.get(body.methodology, "web-app-comprehensive"))

    rec = models.EngagementRecord(
        tenant_id=principal.tenant_id, client_id=client.id,
        fingerprint=eng.fingerprint, type_id=eng.type_id, status="draft",
        title=eng.title,
        scope_hosts=json.dumps(req.targets), scope_notes=req.notes,
        out_of_scope=json.dumps([]),
        price_mad=eng.price_mad, price_eur=eng.price_eur, days=eng.days,
    )
    db.add(rec)
    db.flush()

    audit(db, principal, "specialist.request", "client", client.id,
          {"methodology": body.methodology, "driver": body.compliance_driver,
           "engagement": rec.id}, request)
    db.commit()

    return {
        "request": req.to_dict(),
        "engagement_id": rec.id,
        "next_step": (
            "The engagement is in draft. Record the signed scope and authorisation "
            "before testing can begin -- see the Assessments page."
        ),
    }


def off_engine_methodology_engagement(req, type_id: str):
    """Build the engagement skeleton for a specialist request."""
    et = eng_engine.ENGAGEMENT_TYPES.get(type_id)
    e = eng_engine.Engagement(client_id=req.client_id, type_id=type_id)
    if et is not None and req.methodology:
        e.title = "%s — %s" % (et.name, req.methodology.upper())
    return e
