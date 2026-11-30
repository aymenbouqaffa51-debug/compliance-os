"""2g: active scanning requires recorded authorization.

WHY THIS IS A HARD 403 AND NOT A WARNING
Sending attack traffic at a host nobody authorized is unauthorized access in most jurisdictions,
including Morocco (Law 07-03 on information systems). A product that lets an operator click
"scan" without a recorded confirmation is a product that can make its user a criminal by
accident. The gate is therefore a refusal, not a notice.

WHY SCOPE IS MATCHED, NOT JUST FLAGGED
A boolean says "someone authorized something". An operator who authorized `staging.acme.ma` did
NOT authorize `acme.ma`, and the difference is exactly the kind of mistake that becomes an
incident. `authorizes()` therefore checks the target against the recorded scope, and an empty
scope authorizes nothing.
"""

from __future__ import annotations

import datetime as _dt
from typing import Tuple

#: Reasons a scan is refused, mapped to the HTTP status the caller should see.
NOT_CONFIRMED = "authorization not confirmed"
OUT_OF_SCOPE = "target is not within the authorized scope"


def authorizes(client, target_host: str) -> Tuple[bool, str]:
    """Whether `target_host` is covered by this workspace's recorded authorization.

    SCOPE FORMAT: one entry per line, or comma separated. A leading `.` matches subdomains
    (`.acme.ma` covers `app.acme.ma`), and an exact entry matches only itself. Wildcarding the
    bare domain would silently authorize every subdomain including ones the customer forgot
    existed, so a bare domain matches ONLY itself.
    """
    if client is None:
        return False, NOT_CONFIRMED
    if not getattr(client, "authorization_confirmed", False):
        return False, NOT_CONFIRMED

    host = (target_host or "").strip().lower().rstrip(".")
    if not host:
        return False, OUT_OF_SCOPE

    raw = getattr(client, "authorized_scope", "") or ""
    entries = [e.strip().lower().rstrip(".") for e in raw.replace(",", "\n").splitlines()]
    entries = [e for e in entries if e]
    # An empty scope after confirmation authorizes nothing: "I confirmed" without saying what is
    # not an authorization, and treating it as a wildcard would make the field decorative.
    if not entries:
        return False, OUT_OF_SCOPE

    for entry in entries:
        if entry.startswith("."):
            # Subdomain form: `.acme.ma` covers `app.acme.ma` and `acme.ma` itself.
            suffix = entry[1:]
            if host == suffix or host.endswith("." + suffix):
                return True, ""
        elif host == entry:
            return True, ""
    return False, OUT_OF_SCOPE


def confirm_authorization(client, user_email: str, scope: str) -> None:
    """Record a human confirmation. Caller owns the commit.

    `confirmed_by_user_id` holds the EMAIL, matching how the rest of the audit chain identifies
    actors; a bare uuid would make the audit log unreadable without a join.
    """
    client.authorization_confirmed = True
    client.authorization_confirmed_at = (
        _dt.datetime.now(_dt.timezone.utc).isoformat()[:40]
    )
    client.confirmed_by_user_id = user_email or ""
    client.authorized_scope = (scope or "")[:4000]


def revoke_authorization(client) -> None:
    """Withdraw authorization without erasing the history of who granted it.

    The timestamp and actor are KEPT: "who authorized this last quarter" must remain answerable
    after a scope is withdrawn, and clearing them would destroy that evidence.
    """
    client.authorization_confirmed = False
    client.authorized_scope = ""
