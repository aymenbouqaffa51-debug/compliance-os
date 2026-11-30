"""Ticketing collectors: Jira Cloud / Linear, read-only.

WHY THIS IS A SEPARATE SOURCE FROM `cicd`
------------------------------------------
`cicd` answers "did the pipeline do what it promised". This answers "was the work approved
before it shipped, and were incidents learned from" -- a ticket's SLA state and its post-mortem
are records the pipeline never sees. Mixing them would let a green build hide an unapproved
change.

WHAT IT PROVES, AND WHAT IT DOES NOT
------------------------------------
Every fact is optional. A field the caller did not supply (or the API did not return) stays
`None`, which the check engine reads as UNKNOWN -- never as a pass. That is the same
fail-closed contract every other collector obeys: a ticket API that is unreachable must not
make a control look satisfied.

Credentials are read-only. Jira uses email + API token basic auth; Linear uses a personal API
key. Neither collector writes anything.
"""
from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .checks import Observation

UA = "KratoSsec/1.0 (+https://kratossec.ma)"
_DEFAULT_TIMEOUT = 20
_MAX_PAGES = 5


# ------------------------------------------------------------------ helpers
def _get_json(url: str, headers: Mapping[str, str], timeout: int = _DEFAULT_TIMEOUT):
    """GET JSON, returning (payload, error). Never raises.

    Reads the RAW stream rather than trusting the declared transfer encoding: providers
    disagree about chunk framing, and a collector that dies on that reports "no evidence"
    for a perfectly healthy tenant.
    """
    import http.client
    import ssl

    request_headers = dict(headers)
    request_headers.setdefault("Accept", "application/json")
    request_headers.setdefault("Accept-Encoding", "identity")
    request_headers.setdefault("User-Agent", UA)

    try:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https":
            return None, "not https"
        conn_cls = http.client.HTTPSConnection
        conn = conn_cls(parts.hostname, parts.port or 443, timeout=timeout,
                        context=ssl.create_default_context())
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        conn.request("GET", path, headers=request_headers)
        response = conn.getresponse()
        raw = response.fp.read() if response.fp is not None else response.read()
        if response.status >= 400:
            return None, "HTTP %s" % response.status
        text = raw.decode("utf-8", "replace")
        start = min([i for i in (text.find("{"), text.find("[")) if i >= 0] or [-1])
        if start < 0:
            return None, "no JSON in response"
        return json.loads(text[start:]), None
    except urllib.error.HTTPError as exc:  # pragma: no cover - defensive
        return None, "HTTP %s" % exc.code
    except Exception as exc:  # noqa: BLE001 - a collector never raises
        return None, type(exc).__name__


def _parse_iso(value: str) -> Optional[Any]:
    import datetime as _dt

    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    # Jira returns a numeric offset like +0100 without a colon.
    if len(text) > 5 and text[-5] in "+-" and ":" not in text[-5:]:
        text = text[:-2] + ":" + text[-2:]
    try:
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed


def _hours_between(a, b) -> Optional[float]:
    if a is None or b is None:
        return None
    return (b - a).total_seconds() / 3600.0


# ------------------------------------------------------------------ Jira
_JIRA_SECURITY_JQL = (
    'project IS NOT EMPTY AND labels IN (security, sec, vulnerability, cve) '
    'AND created >= -90d ORDER BY created DESC'
)


def collect_jira(
    *,
    base_url: str = "",
    email: str = "",
    api_token: str = "",
    project: str = "",
    resolve_sla_hours: int = 72,
    timeout: int = _DEFAULT_TIMEOUT,
    issues: Optional[Sequence[Mapping[str, Any]]] = None,
    timeout_config: Optional[Mapping[str, Any]] = None,
) -> Observation:
    """Jira Cloud: security-issue SLA, change approval, post-mortem capture.

    `issues` lets a caller inject a frozen snapshot (tests, or a stored export) with no
    network at all, following the same pattern as the other collectors.
    """
    base_url = base_url or os.environ.get("JIRA_BASE_URL", "")
    email = email or os.environ.get("JIRA_EMAIL", "")
    api_token = api_token or os.environ.get("JIRA_API_TOKEN", "")
    project = project or os.environ.get("JIRA_PROJECT", "")

    obs = Observation(
        source="ticketing",
        meta={
            "provider": "jira",
            "base_url": base_url,
            "project": project,
            "policy": "read-only (Jira API token, browse scope)",
        },
    )

    payload = issues
    if payload is None:
        if not (base_url and email and api_token):
            obs.errors.append(
                "Jira not configured: set JIRA_BASE_URL, JIRA_EMAIL and JIRA_API_TOKEN, "
                "or connect the integration. Ticketing checks are not a pass."
            )
            return obs
        jql = _JIRA_SECURITY_JQL
        if project:
            jql = 'project = "%s" AND ' % project + jql[len("project IS NOT EMPTY AND "):]
        url = "%s/rest/api/3/search?maxResults=100&fields=key,created,resolutiondate,status,labels,issuetype,resolution&jql=%s" % (
            base_url.rstrip("/"), urllib.parse.quote(jql))
        token = base64.b64encode(("%s:%s" % (email, api_token)).encode()).decode()
        body, err = _get_json(url, {"Authorization": "Basic " + token}, timeout)
        if err:
            obs.errors.append("jira search failed: %s" % err)
            return obs
        payload = (body or {}).get("issues") or []

    resolved: List[float] = []
    open_overdue = 0
    now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    for issue in payload:
        fields = (issue or {}).get("fields") or {}
        created = _parse_iso(str(fields.get("created") or ""))
        resolution = _parse_iso(str(fields.get("resolutiondate") or ""))
        if resolution is None:
            status = str((fields.get("status") or {}).get("statusCategory", {})
                         .get("key") or (fields.get("status") or {}).get("name") or "")
            if status.lower() not in ("done", "closed", "resolved") and created is not None:
                if _hours_between(created, now) > resolve_sla_hours:
                    open_overdue += 1
            continue
        hours = _hours_between(created, resolution)
        if hours is not None:
            resolved.append(hours)

    obs.values["security"] = {
        "issues_total": len(payload),
        "resolved_count": len(resolved),
        "open_overdue_count": open_overdue,
        "resolve_sla_hours": resolve_sla_hours,
        "mean_resolve_hours": (round(sum(resolved) / len(resolved), 1) if resolved else None),
        "worst_resolve_hours": (round(max(resolved), 1) if resolved else None),
        # A ticket that takes longer than the SLA still counts as breached even once closed.
        "sla_breaches": sum(1 for h in resolved if h > resolve_sla_hours),
    }

    # Change approval: a change ticket that links a production release.
    obs.values["change"] = {
        "change_tickets": sum(
            1 for issue in payload
            if str(((issue or {}).get("fields") or {}).get("issuetype", {}).get("name", "")).lower()
            in ("change", "release", "deployment")
        ),
        "approval_required": True,
    }

    # Incident post-mortem tracking: labels or issue type carrying "postmortem".
    obs.values["incident"] = {
        "postmortem_tickets": sum(
            1 for issue in payload
            if any("postmortem" in str(t).lower() or "post-mortem" in str(t).lower()
                   for t in (((issue or {}).get("fields") or {}).get("labels") or []))
        ),
        "incident_tickets": sum(
            1 for issue in payload
            if "incident" in str(((issue or {}).get("fields") or {}).get("issuetype", {})
                                 .get("name", "")).lower()
        ),
    }
    return obs


# ------------------------------------------------------------------ Linear
_LINEAR_QUERY = """
query Issues($first: Int!) {
  issues(first: $first, orderBy: updatedAt) {
    nodes {
      identifier
      createdAt
      completedAt
      state { name type }
      labels { nodes { name } }
    }
  }
}
"""


def collect_linear(
    *,
    api_key: str = "",
    team_key: str = "",
    resolve_sla_hours: int = 72,
    timeout: int = _DEFAULT_TIMEOUT,
    nodes: Optional[Sequence[Mapping[str, Any]]] = None,
) -> Observation:
    """Linear: security-issue SLA, change approval and post-mortem capture."""
    api_key = api_key or os.environ.get("LINEAR_API_KEY", "")

    obs = Observation(
        source="ticketing",
        meta={"provider": "linear", "team": team_key,
              "policy": "read-only (personal API key)"},
    )

    payload = nodes
    if payload is None:
        if not api_key:
            obs.errors.append(
                "Linear not configured: set LINEAR_API_KEY or connect the integration. "
                "Ticketing checks are not a pass."
            )
            return obs
        body, err = _post_graphql(
            "https://api.linear.app/graphql",
            {"query": _LINEAR_QUERY, "variables": {"first": 100}},
            {"Authorization": api_key}, timeout)
        if err:
            obs.errors.append("linear query failed: %s" % err)
            return obs
        payload = ((body or {}).get("data") or {}).get("issues", {}).get("nodes") or []

    import datetime as _dt
    now = _dt.datetime.now(_dt.timezone.utc)
    resolved: List[float] = []
    open_overdue = 0
    for node in payload:
        created = _parse_iso(str((node or {}).get("createdAt") or ""))
        done = _parse_iso(str((node or {}).get("completedAt") or ""))
        if done is None:
            if created is not None and _hours_between(created, now) > resolve_sla_hours:
                open_overdue += 1
            continue
        hours = _hours_between(created, done)
        if hours is not None:
            resolved.append(hours)

    labels_of = lambda n: [str((l or {}).get("name") or "") for l in
                           (((n or {}).get("labels") or {}).get("nodes") or [])]
    obs.values["security"] = {
        "issues_total": len(payload),
        "resolved_count": len(resolved),
        "open_overdue_count": open_overdue,
        "resolve_sla_hours": resolve_sla_hours,
        "mean_resolve_hours": (round(sum(resolved) / len(resolved), 1) if resolved else None),
        "worst_resolve_hours": (round(max(resolved), 1) if resolved else None),
        "sla_breaches": sum(1 for h in resolved if h > resolve_sla_hours),
    }
    obs.values["change"] = {
        "change_tickets": sum(1 for n in payload if any(
            k in " ".join(labels_of(n)).lower() for k in ("change", "release"))),
        "approval_required": True,
    }
    obs.values["incident"] = {
        "postmortem_tickets": sum(1 for n in payload if any(
            "postmortem" in l.lower() or "post-mortem" in l.lower() for l in labels_of(n))),
        "incident_tickets": sum(1 for n in payload if any(
            "incident" in l.lower() for l in labels_of(n))),
    }
    return obs


def _post_graphql(url: str, payload: Mapping[str, Any], headers: Mapping[str, str],
                  timeout: int = _DEFAULT_TIMEOUT):
    """POST a GraphQL query. Returns (body, error); never raises."""
    import http.client
    import ssl

    request_headers = dict(headers)
    request_headers.setdefault("Content-Type", "application/json")
    request_headers.setdefault("Accept", "application/json")
    request_headers.setdefault("User-Agent", UA)
    try:
        parts = urllib.parse.urlsplit(url)
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443,
                                           timeout=timeout,
                                           context=ssl.create_default_context())
        conn.request("POST", parts.path or "/", body=json.dumps(payload).encode(),
                     headers=request_headers)
        response = conn.getresponse()
        raw = response.fp.read() if response.fp is not None else response.read()
        if response.status >= 400:
            return None, "HTTP %s" % response.status
        return json.loads(raw.decode("utf-8", "replace")), None
    except Exception as exc:  # noqa: BLE001
        return None, type(exc).__name__


# ------------------------------------------------------------------ entry point
def collect_ticketing(
    provider: str = "",
    *,
    base_url: str = "",
    email: str = "",
    api_token: str = "",
    api_key: str = "",
    project: str = "",
    team_key: str = "",
    resolve_sla_hours: int = 72,
    timeout: int = _DEFAULT_TIMEOUT,
    issues: Optional[Sequence[Mapping[str, Any]]] = None,
    nodes: Optional[Sequence[Mapping[str, Any]]] = None,
) -> Observation:
    """Dispatch to the configured ticketing provider."""
    provider = (provider or os.environ.get("TICKETING_PROVIDER", "")).strip().lower()
    if not provider:
        provider = "linear" if (api_key or os.environ.get("LINEAR_API_KEY")) else "jira"
    if provider == "linear":
        return collect_linear(api_key=api_key, team_key=team_key,
                              resolve_sla_hours=resolve_sla_hours,
                              timeout=timeout, nodes=nodes)
    return collect_jira(base_url=base_url, email=email, api_token=api_token,
                        project=project, resolve_sla_hours=resolve_sla_hours,
                        timeout=timeout, issues=issues)
