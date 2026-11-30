"""Account lifecycle: verification and reset tokens, SMS one-time codes.

WHY THIS IS A SERVICE AND NOT ROUTE CODE
Three routes touch these rules (register, resend, reset-request, reset-confirm, plus SMS
verification), and each of them must enforce the same five properties:

  1. The plaintext token never touches the database -- only its SHA-256.
  2. A token is single-use, and consumption is recorded so a replay is visible.
  3. A token expires on a clock, not on "whenever we remember".
  4. Issuing a new token invalidates older ones of the same purpose, so a user who clicks
     the newest link is never told the oldest one was used.
  5. Consumption is atomic: two requests presenting the same token cannot both succeed.

Property 5 is the one that is easy to get wrong. The consume path performs a conditional
UPDATE (`WHERE used_at IS NULL`) and checks the affected row count, so the database decides
the winner rather than a read-then-write in Python. On SQLite that is serialised by the
write lock; on PostgreSQL it is a row lock. Both give one winner.

WHY SMS CODES ARE HASHED
An OTP stored in plaintext means a database read -- or a backup, or a replica handed to a
contractor -- hands over a live second factor for every account with an SMS code in flight.
The code is short (6 digits), so the hash alone is weak; the defence is the 5-minute expiry
and the attempt counter, both enforced here.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import secrets

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from . import models

# Purposes. Kept as constants because a typo in a string literal would silently create a
# parallel namespace where tokens never expire the way the caller expects.
PURPOSE_VERIFY = "email_verify"
PURPOSE_RESET = "password_reset"

VERIFY_TTL = _dt.timedelta(hours=24)
RESET_TTL = _dt.timedelta(minutes=60)

SMS_TTL = _dt.timedelta(minutes=5)
SMS_MAX_ATTEMPTS = 5
SMS_CODE_LENGTH = 6


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _as_utc(value: _dt.datetime) -> _dt.datetime:
    """SQLite returns naive datetimes. Treat them as UTC rather than local."""
    if value.tzinfo is None:
        return value.replace(tzinfo=_dt.timezone.utc)
    return value


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ email tokens

def issue_token(db: Session, user: models.User, purpose: str, ip: str = "") -> str:
    """Create a single-use token and return the PLAINTEXT.

    The plaintext is returned so the caller can put it in an email; it is never stored and
    cannot be recovered afterwards. Any previous unconsumed token of the same purpose is
    invalidated first, because otherwise a user with two links and one successful click
    leaves the other live.
    """
    ttl = VERIFY_TTL if purpose == PURPOSE_VERIFY else RESET_TTL
    now = _now()

    db.execute(
        update(models.AccountToken)
        .where(
            models.AccountToken.user_id == user.id,
            models.AccountToken.purpose == purpose,
            models.AccountToken.used_at.is_(None),
        )
        .values(used_at=now)
    )

    raw = secrets.token_urlsafe(32)
    db.add(models.AccountToken(
        user_id=user.id,
        purpose=purpose,
        token_hash=hash_token(raw),
        expires_at=now + ttl,
        requested_ip=(ip or "")[:64],
    ))
    db.flush()
    return raw


class TokenError(Exception):
    """The token is unknown, expired, already used, or of the wrong purpose."""


def consume_token(db: Session, raw: str, purpose: str) -> models.AccountToken:
    """Consume a token exactly once, or raise TokenError.

    The UPDATE is conditional on `used_at IS NULL`, and the row count decides success.
    A read-then-write would let two concurrent requests both observe the token as unused
    and both proceed -- which, for a reset token, means two password changes from one link.
    """
    if not raw or not raw.strip():
        raise TokenError("no token supplied")

    digest = hash_token(raw.strip())
    now = _now()

    row = db.execute(
        select(models.AccountToken).where(
            models.AccountToken.token_hash == digest,
            models.AccountToken.purpose == purpose,
        )
    ).scalars().first()

    if row is None:
        raise TokenError("this link is not valid")

    if row.used_at is not None:
        raise TokenError("this link has already been used")

    if _as_utc(row.expires_at) <= now:
        raise TokenError("this link has expired")

    result = db.execute(
        update(models.AccountToken)
        .where(
            models.AccountToken.id == row.id,
            models.AccountToken.used_at.is_(None),
        )
        .values(used_at=now)
    )

    if result.rowcount != 1:
        # Another request won the race between our SELECT and this UPDATE.
        raise TokenError("this link has already been used")

    db.flush()
    return row


def purge_expired(db: Session) -> int:
    """Delete tokens that can no longer be consumed. Returns the count removed."""
    now = _now()
    stale = db.execute(
        select(models.AccountToken).where(models.AccountToken.expires_at <= now)
    ).scalars().all()
    for row in stale:
        db.delete(row)
    db.flush()
    return len(stale)


# -------------------------------------------------------------------- SMS codes

def normalise_phone(raw: str) -> str:
    """Return an E.164-ish number or raise ValueError.

    Deliberately conservative: it strips separators and requires a leading `+` and 8-15
    digits. Guessing a country code would turn a typo into a working second factor pointed
    at somebody else's phone.
    """
    if not raw:
        raise ValueError("a phone number is required")
    cleaned = "".join(ch for ch in raw.strip() if ch.isdigit() or ch == "+")
    if not cleaned.startswith("+"):
        raise ValueError("the number must start with + and the country code, e.g. +212612345678")
    digits = cleaned[1:]
    if not digits.isdigit() or not (8 <= len(digits) <= 15):
        raise ValueError("that number does not look valid")
    return "+" + digits


def issue_sms_code(db: Session, user: models.User) -> str:
    """Generate, store (hashed) and return a plaintext SMS code.

    The plaintext exists only long enough to be handed to the SMS provider.
    """
    code = "".join(secrets.choice("0123456789") for _ in range(SMS_CODE_LENGTH))
    user.sms_code_hash = hash_token(code)
    user.sms_code_expires_at = _now() + SMS_TTL
    user.sms_code_attempts = 0
    db.flush()
    return code


def verify_sms_code(db: Session, user: models.User, submitted: str) -> bool:
    """Check an SMS code, enforcing expiry and an attempt ceiling.

    Five wrong attempts invalidate the code outright. Without that cap a 6-digit code is
    brute-forceable in a few minutes by a script that never sleeps.
    """
    if not user.sms_code_hash or not user.sms_code_expires_at:
        return False

    if user.sms_code_attempts >= SMS_MAX_ATTEMPTS:
        return False

    if _as_utc(user.sms_code_expires_at) <= _now():
        return False

    candidate = (submitted or "").strip().replace(" ", "")
    if not candidate.isdigit():
        return False

    if not hmac.compare_digest(hash_token(candidate), user.sms_code_hash):
        user.sms_code_attempts = (user.sms_code_attempts or 0) + 1
        if user.sms_code_attempts >= SMS_MAX_ATTEMPTS:
            # Burn the code rather than leaving it one guess from success.
            user.sms_code_hash = ""
            user.sms_code_expires_at = None
        db.flush()
        return False

    # Success: consume it so the same code cannot be replayed.
    user.sms_code_hash = ""
    user.sms_code_expires_at = None
    user.sms_code_attempts = 0
    db.flush()
    return True


def mask_phone(number: str) -> str:
    """A phone number safe to show back to the user (and to put in a log)."""
    if not number or len(number) < 5:
        return ""
    return number[:3] + "*" * max(0, len(number) - 5) + number[-2:]
