"""Trust Center NDA clickwrap: gated access with an evidence-grade acceptance record.

WHY A CLICKWRAP NEEDS THIS MUCH CARE
------------------------------------
A vendor's Trust Center is a public page. Some of what a buyer wants to see — pen-test
summaries, subprocessor contracts, detailed control evidence — is exactly the material a
competitor would like to read. NDA gating is the usual answer, and the usual
implementation is a checkbox that sets a session cookie. That is not a record of
anything: there is no proof of what text the reader agreed to, no timestamp a third party
can rely on, and no way to answer "who has seen our report".

So the acceptance record here captures the five facts that make a clickwrap defensible:

1. **who** — email plus optional organisation and name
2. **what** — the SHA-256 of the exact agreement text shown, not a version label
3. **when** — server timestamp with timezone
4. **how** — the client IP and user agent at acceptance
5. **which** — the document revision that was in force at that moment

Point 2 is the one most implementations miss. Storing "agreement v3" is worthless if v3
is later edited: you can no longer prove what the signer read. Storing the hash means any
later claim about the text can be checked against bytes you can reproduce.

WHAT THIS MODULE DOES NOT DO
----------------------------
It does not decide legal enforceability. A clickwrap's validity depends on the text, the
jurisdiction, the notice given, and whether the signer had authority. This module makes
the *record* reliable; counsel decides whether the record is enough.

Nor does it replace authentication. It gates a public page for a reader who is not a
user. Access tokens are unguessable and time-bounded, and a token is scoped to one
client's page — an NDA signed for one vendor must not unlock another's.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# An accepted NDA grants access for this long before re-acceptance is required.
DEFAULT_NDA_SESSION_HOURS = 72

# Minimum agreement length. A 40-character "NDA" that says nothing is not an agreement,
# and a Trust Center that gates evidence behind it is worse than one that does not gate.
MIN_AGREEMENT_CHARS = 200


class NdaError(Exception):
    """Raised when an acceptance cannot be recorded honestly."""


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def agreement_hash(text: str) -> str:
    """SHA-256 of the exact agreement text shown to the reader.

    Line endings are normalised so the hash is reproducible regardless of how the text
    was transported. Everything else — spacing, punctuation, capitalisation — is
    preserved, because those are part of what the reader agreed to.
    """
    normalised = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(normalised.encode("utf-8")).hexdigest()


@dataclass
class NdaAcceptance:
    """One clickwrap acceptance — the record, not the session.

    ``agreement_sha256`` rather than ``agreement_version`` is deliberate: a version
    label stops being proof the moment the text is edited, while the hash can always be
    re-checked against the stored text.
    """

    id: str = field(default_factory=lambda: secrets.token_hex(16))
    tenant_id: str = ""
    client_id: str = ""
    email: str = ""
    full_name: str = ""
    organisation: str = ""
    agreement_sha256: str = ""
    agreement_title: str = ""
    accepted_at: str = field(default_factory=lambda: _now().isoformat())
    ip_address: str = ""
    user_agent: str = ""
    # Evidence of the act, kept so a disputed acceptance can be reconstructed.
    checkbox_label: str = ""
    # Where the access token lives; set by the caller after minting.
    access_token_hash: str = ""
    expires_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "tenant_id": self.tenant_id, "client_id": self.client_id,
            "email": self.email, "full_name": self.full_name,
            "organisation": self.organisation,
            "agreement_sha256": self.agreement_sha256,
            "agreement_title": self.agreement_title,
            "accepted_at": self.accepted_at,
            "ip_address": self.ip_address, "user_agent": self.user_agent,
            "checkbox_label": self.checkbox_label,
            "expires_at": self.expires_at,
        }


def validate_agreement_text(text: str) -> str:
    """Refuse to gate evidence behind something that is not an agreement.

    A Trust Center that hides a pen-test report behind a two-line "I agree" is not
    protecting anything; it is creating the appearance of a control. Requiring real text
    also means the hash is meaningful.
    """
    body = (text or "").strip()
    if len(body) < MIN_AGREEMENT_CHARS:
        raise NdaError(
            "agreement text is %d characters; at least %d are required for a gated page "
            "to constitute a meaningful agreement" % (len(body), MIN_AGREEMENT_CHARS)
        )
    return body


def record_acceptance(
    *,
    tenant_id: str,
    client_id: str,
    email: str,
    agreement_text: str,
    agreement_title: str = "",
    full_name: str = "",
    organisation: str = "",
    ip_address: str = "",
    user_agent: str = "",
    checkbox_label: str = "",
    session_hours: int = DEFAULT_NDA_SESSION_HOURS,
) -> NdaAcceptance:
    """Build an acceptance record. Returns the record and its plaintext token.

    The caller is responsible for storing ``access_token_hash`` and returning the raw
    token to the reader exactly once. Keeping the raw token out of this object means it
    cannot be accidentally logged by a serializer.
    """
    if not (tenant_id and client_id):
        raise NdaError("an acceptance must be scoped to a tenant and a client")
    if not (email or "").strip():
        raise NdaError("an acceptance requires an email address")
    if "@" not in email:
        raise NdaError("%r is not an email address" % email)

    body = validate_agreement_text(agreement_text)

    hours = max(1, int(session_hours))
    return NdaAcceptance(
        tenant_id=tenant_id,
        client_id=client_id,
        email=email.strip().lower(),
        full_name=(full_name or "").strip()[:200],
        organisation=(organisation or "").strip()[:200],
        agreement_sha256=agreement_hash(body),
        agreement_title=(agreement_title or "").strip()[:200],
        ip_address=(ip_address or "")[:64],
        user_agent=(user_agent or "")[:400],
        checkbox_label=(checkbox_label or "").strip()[:200],
        expires_at=(_now() + _dt.timedelta(hours=hours)).isoformat(),
    )


def mint_access_token() -> str:
    """A fresh, unguessable token for gated reading."""
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()


def access_is_live(acceptance: NdaAcceptance, now: Optional[_dt.datetime] = None) -> bool:
    """Is this acceptance still valid?

    Fails closed: no expiry, unparseable expiry, or a past expiry all return False. A
    missing expiry reading as "forever" is exactly the bug that turns a temporary grant
    into a permanent leak.
    """
    if not acceptance.expires_at:
        return False
    try:
        expires = _dt.datetime.fromisoformat(acceptance.expires_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    now = now or _now()
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=_dt.timezone.utc)
    return now < expires


def acceptance_matches_agreement(acceptance: NdaAcceptance, current_text: str) -> bool:
    """Did the reader agree to the text that is in force NOW?

    If the agreement has been edited since acceptance, the old acceptance no longer
    covers the current text, and re-acceptance is required. Reporting this honestly is
    the difference between a clickwrap and a checkbox.
    """
    try:
        current = agreement_hash(validate_agreement_text(current_text))
    except NdaError:
        return False
    return acceptance.agreement_sha256 == current


def visible_sections(nda_required: bool, accepted: bool) -> Dict[str, bool]:
    """What a reader may see, given the gate state.

    Returns a per-section map rather than a boolean so the page can be useful before
    acceptance (show the security overview, hide the evidence) instead of a bare wall.
    Public marketing content is never gated; only material whose disclosure is a
    commercial risk is.
    """
    public = {
        "overview": True,
        "frameworks": True,
        "certifications_summary": True,
        "subprocessors_summary": True,
    }
    gated = {
        "detailed_evidence": bool(accepted) or not nda_required,
        "penetration_test_summary": bool(accepted) or not nda_required,
        "subprocessor_contracts": bool(accepted) or not nda_required,
        "control_implementation_detail": bool(accepted) or not nda_required,
        "download_reports": bool(accepted) or not nda_required,
    }
    return {**public, **gated}


# ---------------------------------------------------------- subprocessor sync
LOGIC_ACTIVITIES = (
    "hosting", "backup", "monitoring", "email", "analytics", "support",
    "payment", "identity", "logging", "ci_cd", "cdn", "other",
)


def subprocessor_from_vendor(vendor: Any) -> Dict[str, Any]:
    """Project a vendor register row into a public subprocessor entry.

    Why derive rather than duplicate: a subprocessor list that is maintained separately
    from the vendor register drifts, and a stale subprocessor list on a Trust Center is a
    misrepresentation to every buyer who reads it. One source of truth, projected.

    Fields that a vendor row may not carry are emitted as empty strings rather than
    invented. An empty ``data_categories`` is honest; a guessed one is not.
    """
    def _get(name: str, default: str = "") -> str:
        value = getattr(vendor, name, default)
        return "" if value is None else str(value)

    name = _get("name") or _get("legal_name")
    if not name:
        raise NdaError("cannot project a vendor with no name into a subprocessor")

    return {
        "name": name,
        "purpose": _get("purpose") or _get("service_type"),
        "data_categories": _get("data_categories"),
        "location": _get("location") or _get("country"),
        "website": _get("website"),
        "risk_tier": _get("risk_tier") or _get("criticality"),
        # Provenance: the reader can see this came from the vendor register, which is
        # also where a correction must be made.
        "source": "vendor_register",
        "vendor_id": _get("id"),
    }


def sync_subprocessors(vendors: List[Any], active_only: bool = True) -> List[Dict[str, Any]]:
    """Build the public subprocessor list from the vendor register.

    Sorted by name so the published list is stable between reads -- a list that reorders
    on every page load looks like it changed and undermines trust in it.
    """
    out: List[Dict[str, Any]] = []
    for vendor in vendors:
        if active_only:
            status = str(getattr(vendor, "status", "") or "").lower()
            # Treat only explicit inactive states as excluded. An unknown status is
            # included, because omitting a live subprocessor is worse than listing one
            # that has just been retired.
            if status in ("retired", "terminated", "inactive", "archived"):
                continue
        try:
            out.append(subprocessor_from_vendor(vendor))
        except NdaError:
            continue
    return sorted(out, key=lambda v: v["name"].lower())


def diff_subprocessors(previous: List[Dict[str, Any]],
                       current: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """What changed between two published lists.

    A buyer who subscribed to change notifications needs to know what moved, and a
    vendor needs to see the change before it becomes visible. Comparing names only is
    enough for added/removed; a material change to purpose or location on an existing
    subprocessor is reported separately because it is the more common real-world event.
    """
    prev_by_name = {p["name"].lower(): p for p in previous}
    curr_by_name = {c["name"].lower(): c for c in current}

    added = sorted(set(curr_by_name) - set(prev_by_name))
    removed = sorted(set(prev_by_name) - set(curr_by_name))

    changed = []
    for key in sorted(set(prev_by_name) & set(curr_by_name)):
        a, b = prev_by_name[key], curr_by_name[key]
        if (a.get("purpose") != b.get("purpose")
                or a.get("location") != b.get("location")
                or a.get("data_categories") != b.get("data_categories")):
            changed.append(b["name"])

    return {"added": added, "removed": removed, "changed": changed}
