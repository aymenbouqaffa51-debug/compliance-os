"""Outbound-mail capture for the API suite.

WHY THIS EXISTS
Registration and password reset no longer return a session. They send a single-use link,
and the token in that link is the only way to complete the flow -- by design, because a
token the API hands back in its response is a token an attacker can read.

That makes the real flow untestable unless the tests can see what was mailed. Rather than
plaster a bypass into the product (a "test mode" that skips verification, or an endpoint
that returns the token), the suite captures the outbound message. The tests then walk
exactly the path a customer walks, which is the point of an API test.

HOW
`conftest` installs the capture once per session by replacing `app.mailer.send` with a
recorder. Nothing in `backend/app` knows this exists, so there is no production branch to
get wrong.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

# Every message the suite has "sent", newest last.
_MESSAGES: List[Dict[str, str]] = []


def record(to: str, subject: str, body: str) -> None:
    _MESSAGES.append({"to": to, "subject": subject, "body": body})


def reset() -> None:
    _MESSAGES.clear()


def messages_for(email: str) -> List[Dict[str, str]]:
    wanted = (email or "").lower()
    return [m for m in _MESSAGES if m["to"].lower() == wanted]


def count() -> int:
    """Number of messages captured so far, for scoping a search to one call."""
    return len(_MESSAGES)


def latest_token(email: str, path_fragment: str, since: int = 0) -> Optional[str]:
    """Return the token from the most recent message to `email` whose link matches.

    `path_fragment` distinguishes the two flows ("verify-email" vs "reset-password"), so a
    test can ask for the reset link even when a verification mail is also in the box.

    `since` restricts the search to messages appended after that count, so a re-registration
    cannot resolve to an older, already-consumed link.
    """
    pattern = re.compile(
        r"https?://[^\s\"'<>]+/" + re.escape(path_fragment) + r"\?token=([A-Za-z0-9_\-]+)"
    )
    for message in reversed(messages_for(email)[since:] if since else messages_for(email)):
        found = pattern.search(message["body"])
        if found:
            return found.group(1)
    return None


def last_subject(email: str) -> str:
    msgs = messages_for(email)
    return msgs[-1]["subject"] if msgs else ""
