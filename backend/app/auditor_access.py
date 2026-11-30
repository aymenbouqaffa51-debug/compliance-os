"""Auditor access: exchange a token once, then use a scoped server-side session.

WHY THIS MODULE EXISTS
A token in a URL path is written to access logs, browser history, the `Referer` of any
third-party asset, and every proxy in between. For a token that reads a client's entire
control and evidence register, that is a credential leak by construction, and revoking it later
does not un-write the logs.

So the token is used exactly ONCE, at a POST endpoint, to mint a server-side session. From
then on the browser carries an `auditor_session` cookie and no request contains the token.

THREE PROPERTIES THAT ARE EASY TO GET WRONG, AND ARE DELIBERATELY ENFORCED HERE
1. REVOCATION IS CHECKED ON EVERY CALL, not just at exchange. The session row is joined to its
   share on each request, so revoking the share kills live sessions too -- otherwise "revoke"
   would only stop new exchanges, which is not what an operator means by the word.
2. THE COOKIE IS `SameSite=Strict`, not `Lax`. An auditor session has no cross-site flow to
   support, and `Strict` removes CSRF as a category rather than mitigating it.
3. A TOKEN IN A QUERY STRING IS REFUSED WITH 400, NOT IGNORED. Silently ignoring it would let
   a client keep putting the secret in the URL and believe it works, which is the exact habit
   this change exists to break.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import logging
import secrets
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import models
from .db import get_db

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/auditor", tags=["auditor"])

COOKIE_NAME = "auditor_session"
#: Shorter than the share's own lifetime: an auditor who legitimately needs a full day
#: re-exchanges, and a stolen laptop stops being useful sooner.
SESSION_HOURS = 8


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _aware(value: Optional[_dt.datetime]) -> Optional[_dt.datetime]:
    """Normalise a datetime for comparison.

    SQLite returns naive datetimes; PostgreSQL returns aware ones. Comparing them directly
    raises `TypeError: can't compare offset-naive and offset-aware datetimes`, and the failure
    would appear only on the database the production system does not use. Normalising here is
    cheaper than discovering it in production.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=_dt.timezone.utc)
    return value


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def resolve_session(db: Session, raw_session: str) -> Optional[models.AuditorSession]:
    """Return a LIVE session for this opaque id, or None.

    "Live" means: the session exists, is not revoked, has not expired, AND its parent share is
    neither revoked nor expired. Any of those failing means the caller gets nothing.
    """
    if not raw_session:
        return None
    sess = db.execute(
        select(models.AuditorSession).where(
            models.AuditorSession.session_hash == _hash(raw_session)
        )
    ).scalars().first()
    if sess is None or sess.revoked:
        return None
    exp = _aware(sess.expires_at)
    if exp is not None and exp < _now():
        return None
    # The share is the operator's kill switch; a live session must not outlive it.
    if sess.share_id:
        share = db.get(models.AuditorShare, sess.share_id)
        if share is None or share.revoked:
            return None
        share_exp = _aware(share.expires_at)
        if share_exp is not None and share_exp < _now():
            return None
    sess.last_seen_at = _now()
    return sess


def _token_from_request(request: Request, body_token: str = "") -> str:
    """Extract a token, refusing any URL-borne carrier.

    Order: explicit body field, then the `X-Auditor-Token` header. Query and path are REFUSED
    rather than ignored, because a caller who is still putting the secret in a URL needs to be
    told, not silently migrated.
    """
    if request.query_params.get("token") or request.query_params.get("access_token"):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Do not pass an auditor token in the URL. POST it in the request body as "
            '{"token": "..."} or send the X-Auditor-Token header.',
        )
    if body_token:
        return body_token
    header = request.headers.get("X-Auditor-Token", "")
    return header.strip()


@router.post("/exchange")
def exchange(
    payload: Dict[str, Any],
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """Trade an auditor token for a scoped session cookie. The token is used once."""
    token = _token_from_request(request, str(payload.get("token") or ""))
    if not token:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            'A token is required: POST {"token": "..."} or send X-Auditor-Token.',
        )

    share = db.execute(
        select(models.AuditorShare).where(models.AuditorShare.token_hash == _hash(token))
    ).scalars().first()
    if share is None:
        # One message for "unknown" and "wrong" alike: distinguishing them would let an
        # attacker confirm a guessed token existed.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "link not valid")
    if share.revoked:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "link revoked")
    exp = _aware(share.expires_at)
    if exp is not None and exp < _now():
        raise HTTPException(status.HTTP_410_GONE, "link expired")

    raw_session = secrets.token_urlsafe(32)
    session_expiry = _now() + _dt.timedelta(hours=SESSION_HOURS)
    # Never outlive the share itself.
    if exp is not None and exp < session_expiry:
        session_expiry = exp

    sess = models.AuditorSession(
        tenant_id=share.tenant_id,
        client_id=share.client_id,
        share_id=share.id,
        session_hash=_hash(raw_session),
        expires_at=session_expiry,
        revoked=False,
    )
    db.add(sess)
    db.commit()

    response.set_cookie(
        key=COOKIE_NAME,
        value=raw_session,
        httponly=True,
        secure=True,
        samesite="strict",
        max_age=int((session_expiry - _now()).total_seconds()),
        path="/",
    )
    return {
        "client_id": share.client_id,
        "expires_at": session_expiry.isoformat(),
        "scope": "read_only",
    }


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """Revoke the current auditor session server-side and clear the cookie."""
    raw = request.cookies.get(COOKIE_NAME, "")
    if raw:
        sess = db.execute(
            select(models.AuditorSession).where(
                models.AuditorSession.session_hash == _hash(raw)
            )
        ).scalars().first()
        if sess is not None:
            sess.revoked = True
            db.commit()
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"revoked": True}
