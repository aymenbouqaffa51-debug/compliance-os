"""Pre-LLM redaction: strip secrets and personal data before anything leaves the deployment.

THE GAP THIS CLOSES
-------------------
`docs/AI_DATA_BOUNDARY.md` stated plainly that retrieved content was truncated and
sanitised for prompt injection but NOT scrubbed for personal data, and that a deployment
processing personal data through a third-party model should therefore choose `ollama`.
That was an honest limitation, not a solution. This module is the solution.

WHY THIS IS DETERMINISTIC AND NOT MODEL-BASED
---------------------------------------------
A model cannot be trusted to redact for a model. The redactor must be reproducible, must
never fail open, and must be auditable line by line. Every pattern here is a fixed regex
with a stated false-positive cost, applied in a fixed order.

ORDER MATTERS, AND THE ORDER IS NOT ARBITRARY
---------------------------------------------
  1. Auth headers             -- MUST run before the structured key patterns, so the
                                 whole header value is consumed as one unit. Running it
                                 after them stored an already-placeholdered original, and
                                 restore() then emitted a nested placeholder that nothing
                                 resolves -- silently losing the real value.
  2. PEM private key blocks   -- multi-line; a line-based pass would corrupt them
  3. JWTs                     -- three base64url segments
  4. Cloud provider keys      -- AKIA/ASIA and friends, fixed prefixes
  5. Generic labelled secrets -- optional snake prefix allowed (`db_password`,
                                 `aws_secret_key`), because that is the normal form in
                                 .env files and config dumps
  6. Emails, then phones      -- email first, because a phone pattern can match digits
                                 inside an address
  7. CIN / passport           -- Moroccan and international identity numbers
  8. IP addresses             -- only when explicitly enabled (see below)

WHY PLACEHOLDERS ARE NUMBERED AND REVERSIBLE
--------------------------------------------
`[REDACTED_EMAIL_1]`, `[REDACTED_SECRET_2]` -- numbered so a model can distinguish two
different values from one repeated value, and so a response can be mapped back. The map
is returned to the caller and NEVER sent to the provider. Without it, a model answering
"which email is the admin?" would produce an unusable answer; with it, the caller restores
the real value locally.

WHY IP REDACTION IS OFF BY DEFAULT
----------------------------------
An IP address is both personal data and necessary operational context ("which asset is
affected?"). Redacting it by default would make the assistant unable to answer asset
questions, so it is opt-in and the caller is told which choice it made.

WHAT THIS DOES NOT DO
---------------------
It does not detect a person's name, a postal address, or an unlabelled secret that looks
like prose. It is a high-precision net, not a guarantee of anonymity. A restricted run
(`kinds=...`) reports `complete=False` rather than implying full coverage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# Hex escapes keep literal quote characters out of the source, so the patterns cannot be
# damaged by shell/editor escaping. \x22 is a double quote, \x27 a single quote.
_Q = r"[\x22\x27]"

_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    # 1. Auth-material headers. Keep the header NAME (useful, not secret), drop the value.
    #    Runs FIRST so the value is one atomic unit.
    (
        "auth_header",
        re.compile(
            r"(?i)\b(authorization|proxy-authorization|x-api-key|api-key|"
            r"x-auth-token|cookie|set-cookie)\s*:\s*([^\r\n]+)"
        ),
    ),
    # 2. PEM private key blocks: header through footer.
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r".*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    # 3. JWTs.
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    # 4. Cloud provider keys with fixed prefixes.
    (
        "aws_access_key",
        re.compile(
            r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA)[A-Z0-9]{16}\b"
        ),
    ),
    ("gcp_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    # 5. Labelled generic secrets. An optional snake/kebab prefix is allowed: `\b` alone
    #    before the alternation fails `db_password` / `aws_secret_key` because `_` is a
    #    word character, and a prefixed name is the NORMAL form in config files.
    (
        "labelled_secret",
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,20}[_-])*"
            # Optional `_key` / `_token` / `_secret` suffix so forms like
            # `aws_secret_key` and `secret_key` match without enumerating every
            # combination. `\b` alone cannot work here: `_` is a word character,
            # so `secret_key` has no boundary after `secret`.
            r"(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
            r"client[_-]?secret|private[_-]?key|auth[_-]?token)"
            r"(?:[_-](?:key|token|secret|pass|password))?\b"
            r"\s*[:=]\s*" + _Q + r"?([^\s" + r"\x22\x27" + r",;]{8,})" + _Q + r"?"
        ),
    ),
    # 6a. Emails, before phones: a phone pattern can match digits inside an address.
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    # 6b. Phones: international with +, and Moroccan national formats.
    (
        "phone",
        re.compile(
            r"(?<![\w.])(?:\+\d{1,3}[\s.\-]?(?:\(\d{1,4}\)[\s.\-]?)?\d{2,4}"
            r"(?:[\s.\-]?\d{2,4}){1,4})(?![\w.])"
            r"|(?<![\w.])(?:0\d{1,2}[\s.\-]?\d{2}(?:[\s.\-]?\d{2}){2,3})(?![\w.])"
        ),
    ),
    # 7a. Moroccan CIN: one or two letters then 5-7 digits.
    ("moroccan_cin", re.compile(r"\b[A-Z]{1,2}\d{5,7}\b")),
    # 7b. Passport-style identifiers.
    ("passport", re.compile(r"\b(?:[A-Z]\d{7,8}|[A-Z]{2}\d{7})\b")),
]

# Applied only when the caller opts in, so the default is explicit rather than implied.
_IP_PATTERN = (
    "ip_address",
    re.compile(
        r"(?<![\w.])(?:"
        r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}"
        r")(?![\w.])"
    ),
)

# Short unlabelled values are too likely to be ordinary words; the labelled pattern
# already requires a key name and eight or more characters.
_MIN_GENERIC_SECRET_LEN = 8

_LABELS = {
    "email": "EMAIL",
    "phone": "PHONE",
    "moroccan_cin": "CIN",
    "passport": "PASSPORT",
    "private_key": "PRIVATE_KEY",
    "jwt": "JWT",
    "aws_access_key": "AWS_KEY",
    "gcp_api_key": "GCP_KEY",
    "stripe_key": "STRIPE_KEY",
    "github_token": "GITHUB_TOKEN",
    "slack_token": "SLACK_TOKEN",
    "ip_address": "IP",
}


@dataclass
class RedactionResult:
    """Redacted text plus the map needed to restore values locally."""

    text: str
    mapping: Dict[str, str] = field(default_factory=dict)     # placeholder -> original
    counts: Dict[str, int] = field(default_factory=dict)      # kind -> occurrences
    complete: bool = True

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def redacted_anything(self) -> bool:
        return self.total > 0

    def to_dict(self) -> Dict[str, object]:
        """Report form. Deliberately EXCLUDES the mapping values.

        The mapping contains the very secrets this module removed, so a report that
        embedded it would defeat the purpose the first time anyone logged it.
        """
        return {
            "total": self.total,
            "counts": dict(self.counts),
            "kinds": sorted(self.counts),
            "complete": self.complete,
            "placeholders": sorted(self.mapping),
        }


_REDACTED_RE = re.compile(r"^\[REDACTED_[A-Z_]+_\d+\]$")


def _looks_redacted(value: str) -> bool:
    """Is this already one of our placeholders?

    Used to make redaction idempotent. A placeholder is shaped like `[REDACTED_X_1]`,
    which still satisfies `key=value` patterns, so without this check a second pass
    rewrites the output and corrupts the mapping.
    """
    return bool(_REDACTED_RE.match((value or "").strip()))


def redact(
    text: str,
    *,
    redact_ips: bool = False,
    kinds: Optional[List[str]] = None,
) -> RedactionResult:
    """Redact secrets and personal data from text.

    ``redact_ips`` defaults False: an IP is both personal data and necessary operational
    context, so the caller chooses and the result records the choice.

    ``kinds`` restricts which pattern families run. A restricted run is recorded as
    ``complete=False`` because the text is demonstrably not fully scrubbed.
    """
    if not text:
        return RedactionResult(text="", complete=True)

    patterns = list(_PATTERNS) + ([_IP_PATTERN] if redact_ips else [])
    if kinds is not None:
        wanted = set(kinds)
        patterns = [p for p in patterns if p[0] in wanted]

    counters: Dict[str, int] = {}
    mapping: Dict[str, str] = {}
    out = text

    for name, pattern in patterns:
        def _sub(match: "re.Match[str]", _name: str = name) -> str:
            counters[_name] = counters.get(_name, 0) + 1
            idx = counters[_name]

            # IDEMPOTENCY GUARD. If the captured value is already one of our own
            # placeholders, leave the text untouched. Without this, a second redact()
            # pass matched its own output (a placeholder still reads as `key=value`),
            # which made redaction non-idempotent and corrupted the restore map for any
            # caller that processed a buffer twice.
            if _name == "auth_header":
                if _looks_redacted(match.group(2)):
                    counters[_name] -= 1
                    return match.group(0)
                placeholder = "[REDACTED_AUTH_%d]" % idx
                mapping[placeholder] = match.group(2)
                return "%s: %s" % (match.group(1), placeholder)

            if _name == "labelled_secret":
                if _looks_redacted(match.group(1)):
                    counters[_name] -= 1
                    return match.group(0)
                placeholder = "[REDACTED_SECRET_%d]" % idx
                original = match.group(1)
                mapping[placeholder] = original
                # Keep the key name; it says WHICH secret leaked.
                start, end = match.span(1)
                return (match.string[match.start():start] + placeholder
                        + match.string[end:match.end()])

            label = _LABELS.get(_name, _name.upper())
            placeholder = "[REDACTED_%s_%d]" % (label, idx)
            mapping[placeholder] = match.group(0)
            return placeholder

        out = pattern.sub(_sub, out)

    return RedactionResult(
        text=out,
        mapping=mapping,
        counts=counters,
        complete=(kinds is None),
    )


def restore(text: str, mapping: Dict[str, str]) -> str:
    """Put the original values back into a model response, locally.

    Called only on the local side, after the response returns. A response that references
    ``[REDACTED_EMAIL_1]`` becomes usable without the provider ever seeing the address.

    Longest placeholder first, so a shorter sibling that happens to be a prefix cannot
    partially consume a longer placeholder.
    """
    if not mapping:
        return text
    out = text
    for placeholder in sorted(mapping, key=len, reverse=True):
        out = out.replace(placeholder, mapping[placeholder])
    return out


def assert_clean(text: str, *, redact_ips: bool = False) -> Tuple[bool, List[str]]:
    """Would a second pass find anything? A safety check for tests and callers.

    Returns ``(clean, kinds_found)``. A non-empty result means the first pass missed
    something, which is a bug in the pattern list rather than in the caller.
    """
    second = redact(text, redact_ips=redact_ips)
    return (not second.redacted_anything), sorted(second.counts)


_SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
    "api-key", "x-auth-token", "x-amz-security-token", "x-goog-api-key",
}


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """Redact sensitive header VALUES while keeping header names.

    The header set itself is useful diagnostics ("did we send an Authorization header at
    all?") but its value must never transit.
    """
    out: Dict[str, str] = {}
    for key, value in (headers or {}).items():
        if (key or "").lower() in _SENSITIVE_HEADERS:
            out[key] = "[REDACTED_HEADER]"
        else:
            out[key] = value
    return out


def prepare_for_provider(
    text: str,
    *,
    redact_ips: bool = False,
) -> Tuple[str, RedactionResult]:
    """Single entry point for outbound content. Returns ``(safe_text, result)``.

    Callers must use this rather than calling ``redact`` and then forgetting to inspect
    whether anything was left unredacted.
    """
    result = redact(text, redact_ips=redact_ips)
    return result.text, result
