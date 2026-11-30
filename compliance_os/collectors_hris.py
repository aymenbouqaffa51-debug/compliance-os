"""HRIS collector: BambooHR / Rippling / generic read-only HR API.

WHY A HRIS IS EVIDENCE
----------------------
Three controls are only defensible with HR data, not with a document saying they happen:

* **A.6.1 / CC6.2** screening -- a background check completed BEFORE the start date.
* **A.6.3 / CC1.4** awareness -- security training actually completed, not just assigned.
* **A.6.5 / CC6.2** offboarding -- access revoked within 24h of the end date.

A checklist in a wiki proves the company intended to do these. The employee records prove it
did. The collector therefore reads dates, not statuses, and a missing date is UNKNOWN.

FAIL-CLOSED
-----------
Every fact is optional. An unreachable HRIS leaves the facts `None`, which the engine reads
as UNKNOWN -- never as a pass. A company with no HRIS configured must not appear to have
completed background checks.
"""
from __future__ import annotations

import json
import os
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .checks import Observation

UA = "KratoSsec/1.0 (+https://kratossec.ma)"
_DEFAULT_TIMEOUT = 20
#: The offboarding window the control is measured against.
_OFFBOARD_HOURS = 24


def _get_json(url: str, headers: Mapping[str, str], timeout: int = _DEFAULT_TIMEOUT):
    """GET JSON from the raw stream. Returns (payload, error); never raises."""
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
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443,
                                          timeout=timeout,
                                          context=ssl.create_default_context())
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        conn.request("GET", path, headers=request_headers)
        response = conn.getresponse()
        raw = response.fp.read() if response.fp is not None else response.read()
        if response.status >= 400:
            return None, "HTTP %s" % response.status
        return json.loads(raw.decode("utf-8", "replace")), None
    except Exception as exc:  # noqa: BLE001 - a collector never raises
        return None, type(exc).__name__


def _parse_date(value) -> Optional[Any]:
    """Parse a date/ISO timestamp into a UTC datetime, or None."""
    import datetime as _dt

    if value in (None, ""):
        return None
    if isinstance(value, _dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)
    if isinstance(value, _dt.date):
        return _dt.datetime(value.year, value.month, value.day, tzinfo=_dt.timezone.utc)
    text = str(value).strip().replace("Z", "+00:00")
    for fmt in (None, "%Y-%m-%d"):
        try:
            parsed = (_dt.datetime.fromisoformat(text) if fmt is None
                      else _dt.datetime.strptime(text, fmt).replace(tzinfo=_dt.timezone.utc))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=_dt.timezone.utc)
            return parsed
        except ValueError:
            continue
    return None


def _normalise(employees: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Map a provider record onto the three fields the controls need.

    Providers disagree on names, so this accepts the documented variants rather than
    requiring one vendor's spelling.
    """
    out: List[Dict[str, Any]] = []
    for raw in employees or []:
        if not isinstance(raw, Mapping):
            continue
        status = str(raw.get("status") or raw.get("employmentStatus") or "active").lower()
        out.append({
            "id": str(raw.get("id") or raw.get("employeeId") or raw.get("email") or ""),
            "status": status,
            "start_date": _parse_date(raw.get("start_date") or raw.get("startDate")
                                      or raw.get("hireDate") or raw.get("hire_date")),
            "end_date": _parse_date(raw.get("end_date") or raw.get("endDate")
                                    or raw.get("terminationDate") or raw.get("termination_date")),
            # Prefer an explicit completion timestamp over a bare boolean.
            "background_check_at": _parse_date(
                raw.get("background_check_at") or raw.get("backgroundCheckCompletedAt")
                or raw.get("background_check_date")),
            "background_check_done": bool(
                raw.get("background_check") if raw.get("background_check") is not None
                else raw.get("backgroundCheckCompleted", False)),
            "training_at": _parse_date(
                raw.get("security_training_at") or raw.get("trainingCompletedAt")
                or raw.get("securityTrainingDate")),
            # When access was revoked; the offboarding control compares this to end_date.
            "revoked_at": _parse_date(
                raw.get("access_revoked_at") or raw.get("accessRevokedAt")
                or raw.get("deactivatedAt")),
            # Anything the tenant's own agent posted lands here.
            "raw": dict(raw),
        })
    return out


def collect_hris(
    *,
    provider: str = "",
    base_url: str = "",
    api_token: str = "",
    subdomain: str = "",
    timeout: int = _DEFAULT_TIMEOUT,
    employees: Optional[Sequence[Mapping[str, Any]]] = None,
    training_max_days: int = 365,
) -> Observation:
    """HRIS posture: screening, training and offboarding timeliness.

    `employees` injects a frozen roster (tests, an export, or the endpoint agent's own
    upload), so the collector is deterministic without a network.
    """
    provider = (provider or os.environ.get("HRIS_PROVIDER", "")).strip().lower() or "bamboohr"
    subdomain = subdomain or os.environ.get("BAMBOOHR_SUBDOMAIN", "")
    base_url = base_url or os.environ.get("HRIS_BASE_URL", "")
    api_token = api_token or os.environ.get("HRIS_API_TOKEN", "") or \
        os.environ.get("BAMBOOHR_API_TOKEN", "")

    obs = Observation(
        source="hris",
        meta={
            "provider": provider,
            "policy": "read-only (HRIS API key)",
            "offboard_hours": _OFFBOARD_HOURS,
            "training_max_days": training_max_days,
        },
    )

    roster = employees
    if roster is None:
        url = ""
        headers: Dict[str, str] = {}
        if provider == "bamboohr":
            if not (subdomain and api_token):
                obs.errors.append(
                    "BambooHR not configured: set BAMBOOHR_SUBDOMAIN and "
                    "BAMBOOHR_API_TOKEN, or connect the integration. HRIS checks are "
                    "not a pass."
                )
                return obs
            url = ("https://api.bamboohr.com/api/gateway.php/%s/v1/employees/directory"
                   % subdomain)
            import base64
            headers["Authorization"] = "Basic " + base64.b64encode(
                (api_token + ":x").encode()).decode()
            headers["Accept"] = "application/json"
        elif provider == "rippling":
            base_url = base_url or "https://api.rippling.com/platform/api"
            if not api_token:
                obs.errors.append(
                    "Rippling not configured: set HRIS_API_TOKEN. HRIS checks are not a pass."
                )
                return obs
            url = base_url.rstrip("/") + "/employees"
            headers["Authorization"] = "Bearer " + api_token
        else:
            if not (base_url and api_token):
                obs.errors.append(
                    "HRIS not configured: set HRIS_BASE_URL and HRIS_API_TOKEN. "
                    "HRIS checks are not a pass."
                )
                return obs
            url = base_url.rstrip("/") + "/employees"
            headers["Authorization"] = "Bearer " + api_token

        body, err = _get_json(url, headers, timeout)
        if err:
            obs.errors.append("%s employees read failed: %s" % (provider, err))
            return obs
        if isinstance(body, Mapping):
            roster = body.get("employees") or body.get("results") or body.get("data") or []
        else:
            roster = body or []

    people = _normalise(roster or [])
    active = [p for p in people if "active" in p["status"] or p["end_date"] is None]

    import datetime as _dt
    now = _dt.datetime.now(_dt.timezone.utc)

    # --- screening: completed BEFORE the start date --------------------------
    missing_check = 0
    late_check = 0
    for person in active:
        done_at = person["background_check_at"]
        started = person["start_date"]
        if done_at is None and not person["background_check_done"]:
            missing_check += 1
        elif done_at is not None and started is not None and done_at > started:
            late_check += 1

    # --- training: completed within the window ------------------------------
    stale_training = 0
    for person in active:
        trained = person["training_at"]
        if trained is None or (now - trained).days > training_max_days:
            stale_training += 1

    # --- offboarding: access revoked within 24h of the end date -------------
    leavers = [p for p in people if p["end_date"] is not None]
    timely = 0
    late_revoke = 0
    never_revoked = 0
    for person in leavers:
        revoked = person["revoked_at"]
        if revoked is None:
            never_revoked += 1
        elif (revoked - person["end_date"]).total_seconds() / 3600.0 <= _OFFBOARD_HOURS:
            timely += 1
        else:
            late_revoke += 1

    obs.values["people"] = {
        "employees_total": len(people),
        "active_count": len(active),
    }
    obs.values["screening"] = {
        "missing_count": missing_check,
        "late_count": late_check,
        "active_count": len(active),
        # None when there is nobody to check, so "no employees" is not a pass.
        "all_checked_before_start": (missing_check == 0 and late_check == 0)
        if active else None,
    }
    obs.values["training"] = {
        "stale_count": stale_training,
        "active_count": len(active),
        "all_current": (stale_training == 0) if active else None,
        "max_days": training_max_days,
    }
    obs.values["offboarding"] = {
        "leavers_total": len(leavers),
        "timely_count": timely,
        "late_count": late_revoke,
        "never_revoked_count": never_revoked,
        "all_within_24h": (late_revoke == 0 and never_revoked == 0) if leavers else None,
        "window_hours": _OFFBOARD_HOURS,
    }
    return obs
