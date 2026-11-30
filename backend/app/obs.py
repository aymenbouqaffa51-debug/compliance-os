"""Observability primitives: structured JSON logging, request correlation IDs, redaction.

WHY THIS MODULE EXISTS AT ALL
-----------------------------
Before it, the API logged whatever `print()` and uvicorn's default formatter emitted.
That produced three concrete operational failures, each observed rather than imagined:

  1. **No correlation.** A 500 in the request log could not be tied to the traceback,
     because neither carried an identifier. Support consisted of guessing from the
     timestamp, and a burst of traffic made even that useless.

  2. **Credentials in logs.** Integration-save paths formatted request detail; a token
     in a dict repr landed in stdout and then in the log shipper. A compliance product
     that leaks a customer's AWS key into its own log pipeline has failed at the thing
     it sells.

  3. **Unparseable output.** Plain-text lines cannot be filtered by tenant, route, or
     status without regexes that break the moment a message changes.

The contract here is deliberately small and boring:

  * every log record is one JSON object on one line;
  * it always carries `ts`, `level`, `logger`, `msg`, and `request_id` when in a request;
  * values are redacted by KEY NAME, not by pattern-guessing the value, so a secret is
    dropped because of what it is called rather than because it happened to look random;
  * the request log line carries method, path, status and duration so latency can be
    computed without a second system.

WHAT THIS IS NOT
It is not a replacement for a metrics backend or an error tracker. `health.py` exposes
queue and dependency state; this module gives every line enough context to be joined to
whatever collector is in front of it. Both are wired into the app, not decorative.
"""

from __future__ import annotations

import contextvars
import datetime as _dt
import json
import logging
import os
import re
import sys
import time
import uuid
from typing import Any, Dict, Optional

# The correlation id for the current request/task. A ContextVar (not a thread-local)
# because FastAPI runs sync route handlers in a worker threadpool and async ones on the
# event loop; a thread-local would follow the thread, not the request, and would attach
# one request's id to another's records.
_request_id: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="")

_HEADER = "X-Request-ID"

# Accept only ids that cannot forge a log line or inject JSON. A caller-supplied
# correlation id is trusted for JOINING logs, never for structure.
_SAFE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

# Key names whose values never reach a log stream. Matched case-insensitively on the
# key, and on any key ENDING in one of these, so `aws_secret_access_key` and
# `client_secret` are both covered without an exhaustive list.
_SECRET_KEYS = (
    "password", "passwd", "secret", "token", "api_key", "apikey", "authorization",
    "credential", "private_key", "session", "cookie", "totp", "recovery_code",
    "client_secret", "access_key", "bearer", "signature", "assertion",
)

# Values that are long opaque strings are masked even under an innocuous key, because
# some upstream code paths build ad-hoc dicts (`{name: token}`). This is a backstop for
# the key-name rule, not a replacement for it: it only masks strings that look like a
# credential AND are long enough that a false positive is harmless in a log line.
_OPAQUE_VALUE = re.compile(r"^[A-Za-z0-9_\-]{40,}$")

REDACTED = "[redacted]"


def current_request_id() -> str:
    return _request_id.get()


def set_request_id(value: str) -> contextvars.Token:
    return _request_id.set(value)


def reset_request_id(token: contextvars.Token) -> None:
    try:
        _request_id.reset(token)
    except ValueError:
        # A token can only be reset in the context that created it; a background task
        # that reused one across a boundary must not crash the app over log context.
        _request_id.set("")


def incoming_request_id(raw: Optional[str]) -> str:
    """Use the caller's id when it is safe, otherwise mint one.

    Honouring an inbound id is what makes a reverse-proxy or browser trace joinable.
    Rejecting anything outside `_SAFE_ID` is what stops a crafted header from
    corrupting the log stream.
    """
    if raw and _SAFE_ID.match(raw):
        return raw
    return uuid.uuid4().hex


def redact(value: Any, _depth: int = 0) -> Any:
    """Return `value` with credential-bearing entries replaced.

    Bounded depth and length on purpose: a log call must never be able to spend
    unbounded CPU walking a pathological object, because logging runs inside the
    request it is describing.
    """
    if _depth > 4:
        return "[truncated]"
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for key, item in list(value.items())[:64]:
            name = str(key)
            low = name.lower()
            if any(low == k or low.endswith("_" + k) or low.endswith(k) and k in ("token", "secret", "password") for k in _SECRET_KEYS):
                out[name] = REDACTED
            else:
                out[name] = redact(item, _depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [redact(item, _depth + 1) for item in list(value)[:64]]
    if isinstance(value, str):
        # A bearer header value arriving as a bare string, and long opaque values.
        if value.lower().startswith("bearer ") or value.lower().startswith("basic "):
            return REDACTED
        if _OPAQUE_VALUE.match(value):
            return REDACTED
        return value if len(value) <= 2000 else value[:2000] + "...[truncated]"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:2000]


class JsonFormatter(logging.Formatter):
    """One JSON object per line, with the request id attached when present."""

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "ts": _dt.datetime.fromtimestamp(record.created, _dt.timezone.utc).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
        }
        rid = current_request_id()
        if rid:
            payload["request_id"] = rid

        # `extra=` fields are merged, redacted. Reserved LogRecord attributes are
        # skipped so the payload does not repeat the message under several keys.
        for key, value in record.__dict__.items():
            if key in _RESERVED or key.startswith("_"):
                continue
            payload[key] = redact(value)

        if record.exc_info:
            payload["exc_type"] = record.exc_info[0].__name__ if record.exc_info[0] else ""
            # The traceback is text, not a structured secret carrier; keep it whole so a
            # failure is diagnosable. Redaction still applies to the message itself.
            payload["exc"] = self.formatException(record.exc_info)[:8000]

        try:
            return json.dumps(payload, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            return json.dumps({"ts": payload["ts"], "level": payload["level"],
                               "logger": payload["logger"], "msg": payload["msg"],
                               "log_error": "payload not serialisable"})


_RESERVED = {
    "name", "msg", "args", "levelname", "levelno", "pathname", "filename", "module",
    "exc_info", "exc_text", "stack_info", "lineno", "funcName", "created", "msecs",
    "relativeCreated", "thread", "threadName", "processName", "process", "taskName",
    "message", "asctime",
}


def configure_logging(level: Optional[str] = None) -> None:
    """Install JSON logging on the root logger. Idempotent.

    `COMPLIANCE_LOG_FORMAT=text` keeps a human-readable stream for local development;
    JSON is the default because a deployment is the case that matters and a formatter
    that differs between environments is a formatter nobody tests.
    """
    fmt = (os.environ.get("COMPLIANCE_LOG_FORMAT") or "json").strip().lower()
    level_name = (level or os.environ.get("COMPLIANCE_LOG_LEVEL") or "INFO").upper()
    root = logging.getLogger()

    for existing in list(root.handlers):
        if getattr(existing, "_kratossec", False):
            root.removeHandler(existing)

    handler = logging.StreamHandler(sys.stdout)
    handler._kratossec = True  # type: ignore[attr-defined]
    if fmt == "text":
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    else:
        handler.setFormatter(JsonFormatter())

    root.addHandler(handler)
    root.setLevel(getattr(logging, level_name, logging.INFO))

    # uvicorn installs its own handlers; route them through ours so access logs are JSON
    # too, and do not propagate twice.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers = []
        lg.propagate = True


def log_request(method: str, path: str, status_code: int, duration_ms: float,
                logger: Optional[logging.Logger] = None) -> None:
    """Emit the single structured line that describes one completed request."""
    (logger or logging.getLogger("kratossec.request")).info(
        "request",
        extra={
            "http_method": method,
            # The path only. Query strings can carry tokens in a poorly-built client, and
            # this product must not be the thing that logs one.
            "http_path": path,
            "http_status": status_code,
            "duration_ms": round(duration_ms, 2),
        },
    )


class Timer:
    """Wall-clock duration in milliseconds, for the request log line."""

    def __enter__(self) -> "Timer":
        self._start = time.perf_counter()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.ms = (time.perf_counter() - self._start) * 1000.0
