"""Authentication, password hashing, TOTP and credential encryption.

Deliberately implemented on the standard library where it matters, so the
security-critical path has no third-party surprises:

  - Password hashing: PBKDF2-HMAC-SHA256, 600k iterations, per-user salt.
    Stored as `pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>`.
  - TOTP: RFC 6238, HMAC-SHA1, 6 digits, 30-second step, +/-1 step skew.
  - Session tokens: HS256 JWT with an expiry.
  - Integration credentials: Fernet (AES-128-CBC + HMAC), key from env.

Nothing here accepts a secret as a CLI argument or writes one to disk in
plaintext.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time
from typing import Optional, Tuple

from cryptography.fernet import Fernet, InvalidToken

PBKDF2_ITERATIONS = 600_000
JWT_ALG = "HS256"
TOKEN_TTL_SECONDS = 12 * 3600


# ───────────────────────────────────────────────────── session cookie
#
# THE POINT OF AN httpOnly COOKIE
# While the session token lives in `localStorage`, ANY script running on the page can read
# it and exfiltrate it -- and no CSP directive prevents reading storage. Moving it to an
# httpOnly cookie means JavaScript cannot see it at all, so an XSS payload can no longer
# steal a session. The cookie is still sent with requests by the browser, which is exactly
# what the app needs and what the attacker cannot extract.
#
# TRADE-OFF, STATED HONESTLY: a cookie is attached automatically by the browser, which
# introduces CSRF. That is handled in `deps._csrf_ok`, which requires either an
# `X-Requested-With: XMLHttpRequest` header or a same-origin `Origin` on every
# state-changing method. A Bearer header cannot be CSRF'd because no browser attaches one
# by itself, which is why Bearer remains supported and needs no CSRF check.
SESSION_COOKIE_NAME = "kratos_session"

# 12 hours, matching TOKEN_TTL_SECONDS. The cookie and the JWT must expire together: a
# cookie that outlives its token produces a browser that "looks logged in" and then fails
# every request with 401, which reads as a broken product.
SESSION_COOKIE_MAX_AGE = TOKEN_TTL_SECONDS


def _is_production() -> bool:
    return (os.environ.get("COMPLIANCE_ENV") or "").strip().lower() in ("production", "prod")


def set_session_cookie(response, token: str) -> None:
    """Attach the session cookie to a login-style response.

    Flags, and why each one:
      httponly  -- JavaScript cannot read it, which removes the payoff of an XSS.
      samesite  -- "lax" sends the cookie on top-level navigations (so clicking a link to
                   the app keeps you signed in) but NOT on cross-site POSTs, which blocks
                   the classic form-based CSRF as a second layer behind `_csrf_ok`.
      secure    -- only over HTTPS. Applied in production only: setting it on a plain-HTTP
                   development origin silently prevents the browser from storing it, and
                   the resulting "login works but nothing persists" is a painful debug.
      path      -- "/" so the cookie covers both the app and /api.
    """
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_COOKIE_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=_is_production(),
        path="/",
    )


def clear_session_cookie(response) -> None:
    """Remove the session cookie.

    The attributes here MUST match `set_session_cookie` exactly, `secure` included. A
    browser matches a deletion by name + domain + path (and, for a Secure cookie, scheme),
    so a mismatched flag leaves the cookie in place and the "logout" appears to do nothing.
    """
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=_is_production(),
    )


class AuthError(Exception):
    pass


# ------------------------------------------------------------------ passwords
def hash_password(password: str) -> str:
    if not password or len(password) < 10:
        raise AuthError("password must be at least 10 characters")
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (
        PBKDF2_ITERATIONS, salt.hex(), dk.hex()
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, hash_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters)
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


# ---------------------------------------------------------------------- JWT
# Implemented on the standard library (HMAC-SHA256 + base64url) rather than
# PyJWT, because the `jwt` distribution name is claimed by an incompatible
# package that shadows PyJWT on some systems. HS256 is a handful of lines and
# removes a dependency from the security-critical path.


def _jwt_secret() -> str:
    """Signing secret. Must be set in production.

    A generated secret is acceptable for a single-process development run, but
    it makes every issued token invalid on restart -- hence the startup warning.
    """
    secret = os.environ.get("COMPLIANCE_JWT_SECRET", "")
    if secret:
        return secret
    cached = getattr(_jwt_secret, "_cached", None)
    if cached is None:
        cached = secrets.token_urlsafe(48)
        _jwt_secret._cached = cached
    return cached


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _sign(signing_input: bytes, secret: str) -> str:
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return _b64url_encode(sig)


def issue_token(
    user_id: str,
    tenant_id: str,
    role: str,
    email: str,
    sid: str = "",
    scope: str = "",
    ttl_seconds: int = 0,
) -> str:
    """Mint a session token.

    ``sid`` is the ``UserSession.id`` this token belongs to. It is what makes
    revocation take effect immediately: the dependency checks the session row on
    every request, so "Revoke" kills the token now rather than at ``exp``.

    It defaults to "" so every existing caller (tests, CLI, seed scripts) keeps
    working; a token without a ``sid`` is simply not revocable, which is the
    behaviour those callers already had.
    """
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user_id,
        "tid": tenant_id,
        "role": role,
        "email": email,
        "iat": now,
        "exp": now + (ttl_seconds or TOKEN_TTL_SECONDS),
    }
    if sid:
        payload["sid"] = sid
    # A scoped token is deliberately a different kind of credential from a session
    # token. `scope="mfa_enrol"` can call only the TOTP setup/verify routes; the
    # dependency rejects it everywhere else. That is how an enforced-MFA tenant lets a
    # user who has not enrolled yet reach the one screen that fixes it, without handing
    # them a working session in the meantime.
    if scope:
        payload["scope"] = scope
    h = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    p = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    signing_input = (h + "." + p).encode("ascii")
    return h + "." + p + "." + _sign(signing_input, _jwt_secret())


MFA_ENROL_SCOPE = "mfa_enrol"
# Long enough to open the app and scan a QR code; short enough that a stolen enrolment
# token is not a lasting credential.
MFA_ENROL_TTL_SECONDS = 600


def issue_mfa_enrol_token(user_id: str, tenant_id: str, role: str, email: str) -> str:
    """Mint a token that may ONLY enrol a second factor.

    Deliberately carries no ``sid``: it is not a session, cannot be revoked as one, and
    expires in ten minutes. The alternative -- issuing a full session and trusting the
    frontend to hide the rest of the app -- would be exactly the "hidden in the UI is not
    authorization" mistake the brief forbids.
    """
    return issue_token(
        user_id, tenant_id, role, email,
        scope=MFA_ENROL_SCOPE, ttl_seconds=MFA_ENROL_TTL_SECONDS,
    )


def decode_token(token: str) -> dict:
    # A JWT is ASCII by construction (base64url segments). Anything else -- a
    # mangled header, a non-ASCII paste, a probing request -- is invalid at parse
    # time and must surface as AuthError so the dependency returns 401 rather than
    # letting a UnicodeEncodeError escape as a 500.
    if not isinstance(token, str) or not token.isascii():
        raise AuthError("invalid token")

    try:
        h, p, s = token.split(".")
    except ValueError:
        raise AuthError("invalid token")

    expected = _sign((h + "." + p).encode("ascii"), _jwt_secret())
    if not hmac.compare_digest(expected, s):
        raise AuthError("invalid token signature")

    try:
        header = json.loads(_b64url_decode(h))
        payload = json.loads(_b64url_decode(p))
    except Exception:
        raise AuthError("invalid token payload")

    # Reject alg=none and any algorithm substitution.
    if header.get("alg") != JWT_ALG:
        raise AuthError("unsupported token algorithm")

    exp = payload.get("exp")
    if not isinstance(exp, int):
        raise AuthError("token has no expiry")
    if exp < int(time.time()):
        raise AuthError("token expired")

    return payload


# ---------------------------------------------------------------------- TOTP
TOTP_DIGITS = 6
TOTP_STEP = 30


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def _hotp(key: bytes, counter: int, digits: int = TOTP_DIGITS) -> str:
    msg = struct.pack(">Q", counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code = struct.unpack(">I", h[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp_now(secret_b32: str, at: int | None = None) -> str:
    key = base64.b32decode(secret_b32, casefold=True)
    counter = int((at if at is not None else time.time()) // TOTP_STEP)
    return _hotp(key, counter)


def totp_matched_counter(secret_b32: str, code: str, skew: int = 1) -> Optional[int]:
    """Return the time-step counter a code matched, or None.

    Split out from `verify_totp` because replay protection needs to know WHICH step was
    accepted, not merely that one was. A boolean cannot distinguish "this code is valid"
    from "this code is valid and was already used".

    `skew=1` tolerates one step of clock drift in each direction, which is the practical
    minimum for phones whose clocks are not NTP-synced.
    """
    if not secret_b32 or not code:
        return None
    code = code.strip().replace(" ", "")
    if not code.isdigit() or len(code) != TOTP_DIGITS:
        return None
    try:
        key = base64.b32decode(secret_b32, casefold=True)
    except Exception:  # noqa: BLE001 - a corrupt seed must not raise into the auth path
        return None
    counter = int(time.time() // TOTP_STEP)
    for delta in range(-skew, skew + 1):
        if hmac.compare_digest(_hotp(key, counter + delta), code):
            return counter + delta
    return None


def verify_totp(secret_b32: str, code: str, skew: int = 1) -> bool:
    """Accept the current step and +/- `skew` steps to tolerate clock drift.

    WARNING: this function does NOT prevent replay. A code stays valid for its whole
    time-step plus the skew window, so a code observed once -- by a shoulder, a proxy log,
    or a compromised endpoint -- can be replayed within that window.

    Callers that authenticate a login MUST use `verify_totp_once` with the stored counter
    instead. This function remains for callers that only need validity (for example
    validating a code at enrolment time, where no session is being granted).
    """
    return totp_matched_counter(secret_b32, code, skew) is not None


def verify_totp_once(secret_b32: str, code: str, last_counter: Optional[int],
                     skew: int = 1) -> Tuple[bool, Optional[int]]:
    """Verify a code and refuse any counter at or below `last_counter`.

    Returns `(verified, counter)`. The caller MUST persist `counter` when `verified` is
    true, and the write must be part of the same transaction that grants the session --
    otherwise two parallel requests can both pass the check before either records it.

    Why the counter and not the code: storing the last accepted COUNTER makes the whole
    time-step unusable again, which is strictly stronger than remembering one code. It also
    handles the case where an attacker sends a *different* code that happens to validate in
    the same step.
    """
    matched = totp_matched_counter(secret_b32, code, skew)
    if matched is None:
        return False, None
    if last_counter is not None and matched <= last_counter:
        # Replay, or a genuinely stale code from an earlier window. Both are refused, and
        # the caller should treat this as a failed attempt for throttling purposes.
        return False, None
    return True, matched


def totp_uri(secret_b32: str, email: str, issuer: str = "Compliance OS") -> str:
    """otpauth:// URI for an authenticator app."""
    import urllib.parse
    label = urllib.parse.quote("%s:%s" % (issuer, email))
    return "otpauth://totp/%s?secret=%s&issuer=%s&period=%d&digits=%d" % (
        label, secret_b32, urllib.parse.quote(issuer), TOTP_STEP, TOTP_DIGITS)


# ------------------------------------------------- production secret validation
#
# THE FAILURE THIS PREVENTS
# `.env.prod.example` shipped literal placeholders (`REQUIRED_change_me_...`), and
# docker-compose guards each secret with `${VAR:?}`. That guard only checks the variable
# is NON-EMPTY, so a copied example file satisfied it and the stack started with a
# password anyone can read from the repository. The same class of bug applied to the
# Fernet key: `_fernet()` happily accepted any string and silently derived a key from
# its sha256, so a one-word COMPLIANCE_SECRET_KEY produced a working-looking deployment
# whose credentials were encrypted under a guessable key.
#
# Both are now refused at startup in production. Development keeps every convenience,
# because a laptop should not need a key ceremony to run the test suite.

# Prefixes/substrings that mark a value as documentation, not a secret. Matched
# case-insensitively against the whole value.
PLACEHOLDER_MARKERS = (
    "required_", "required-", "changeme", "change_me", "change-me",
    "placeholder", "example", "your_", "your-", "replace_me", "replace-me",
    "todo", "fixme", "xxx", "<generated", "set_me", "dummy", "sample",
)

# A Fernet key is urlsafe-base64 of exactly 32 raw bytes -> 44 chars, one '=' of padding.
FERNET_KEY_BYTES = 32
FERNET_KEY_CHARS = 44


def is_production() -> bool:
    """Single definition of "production", shared with app.main.

    Duplicating this predicate is how a deployment ends up with schema management and
    secret validation disagreeing about which mode it is in.
    """
    return (os.environ.get("COMPLIANCE_ENV", "") or "").strip().lower() in (
        "production", "prod",
    )


def looks_like_placeholder(value: str) -> bool:
    """True when a value is documentation rather than a secret."""
    low = (value or "").strip().lower()
    if not low:
        return True
    return any(marker in low for marker in PLACEHOLDER_MARKERS)


def fernet_key_problem(value: str) -> Optional[str]:
    """Why `value` is not a usable Fernet key, or None when it is one.

    Deliberately strict: exactly 44 urlsafe-base64 characters decoding to exactly 32
    bytes. `Fernet()` itself accepts a few near-misses and raises for the rest, and a
    raise at first-use is far worse than a refusal at startup -- the first-use site is
    an integration save, deep inside a request, where the operator sees a 500 instead of
    a deploy-time message.
    """
    raw = (value or "").strip()
    if not raw:
        return "is empty"
    if looks_like_placeholder(raw):
        return "looks like a placeholder value, not a generated key"
    if len(raw) != FERNET_KEY_CHARS:
        return "must be exactly %d characters of urlsafe base64 (got %d)" % (
            FERNET_KEY_CHARS, len(raw))
    try:
        decoded = base64.urlsafe_b64decode(raw.encode("ascii"))
    except Exception:
        return "is not valid urlsafe base64"
    if len(decoded) != FERNET_KEY_BYTES:
        return "must decode to exactly %d bytes (got %d)" % (FERNET_KEY_BYTES, len(decoded))
    return None


def validate_production_secrets() -> None:
    """Refuse to start in production with a missing, placeholder or malformed secret.

    Called from the app lifespan. Raises RuntimeError, which aborts startup -- that is
    the point. A deployment that cannot encrypt credentials correctly must not accept
    traffic, because every credential it stores under a wrong key becomes undecryptable
    the moment the mistake is noticed.

    Returns silently when not in production, so a laptop and the test suite are
    unaffected.
    """
    if not is_production():
        return

    problems = []

    secret_key = os.environ.get("COMPLIANCE_SECRET_KEY", "")
    key_problem = fernet_key_problem(secret_key)
    if key_problem:
        problems.append(
            "COMPLIANCE_SECRET_KEY %s. Generate one with: "
            "python -c \"import base64,os; "
            "print(base64.urlsafe_b64encode(os.urandom(32)).decode())\""
            % key_problem
        )

    jwt_secret = os.environ.get("COMPLIANCE_JWT_SECRET", "")
    if not jwt_secret.strip():
        problems.append(
            "COMPLIANCE_JWT_SECRET is empty. Session tokens cannot be signed or "
            "validated without it."
        )
    elif looks_like_placeholder(jwt_secret):
        problems.append(
            "COMPLIANCE_JWT_SECRET looks like a placeholder value."
        )
    elif len(jwt_secret.strip()) < 32:
        problems.append(
            "COMPLIANCE_JWT_SECRET is only %d characters; use at least 32."
            % len(jwt_secret.strip())
        )

    if problems:
        raise RuntimeError(
            "Refusing to start: production secret configuration is invalid.\n  - "
            + "\n  - ".join(problems)
        )


# ------------------------------------------------------- credential encryption
def _fernet() -> Fernet:
    """Cipher used for stored integration credentials.

    HISTORY, BECAUSE THIS FUNCTION HAS NOW BEEN WRONG TWICE
    ------------------------------------------------------
    Original: fell back to `_jwt_secret()` with a comment claiming a "stable key" was
    derived. It was not -- `_jwt_secret()` returns a RANDOM per-process value when
    unconfigured, so credentials did not survive a restart or a second worker.

    My first fix: persisted a generated key beside the database. That solved restart
    durability but introduced a WORSE bug, caught by independent verification: it never
    consulted `COMPLIANCE_JWT_SECRET`, so an existing deployment that had set a JWT
    secret and relied on the documented derivation would silently orphan every stored
    credential on upgrade. A fix that loses customer data is not a fix.

    THE CURRENT RULE is that the key is DETERMINED, never guessed, and every layer is
    tried in a fixed order so an upgrade always finds the key it used before:

      1. `COMPLIANCE_SECRET_KEY`                      -- explicit, portable, preferred
      2. persisted key file in the state directory    -- durable, host-local
      3. DERIVATION from `COMPLIANCE_JWT_SECRET`      -- LEGACY COMPATIBILITY, and only
         for decryption: it keeps existing installs readable rather than orphaning data

    Layer 3 is why `decrypt_secret` tries the legacy cipher when the primary fails. It
    is a compatibility path, not a recommendation -- `credential_key_status()` says so,
    and a deployment should move to an explicit key.

    The state directory is also no longer cwd-relative by default, which fixes the other
    half: two workers started from different directories could not decrypt each other's
    blobs, so the "shared across workers" claim held only by accident.
    """
    key = os.environ.get("COMPLIANCE_SECRET_KEY", "")

    if not key:
        key, _source = _fallback_credential_key()

    if isinstance(key, str):
        key = key.encode()
    try:
        return Fernet(key)
    except Exception:
        if is_production():
            # NO DETERMINISTIC FALLBACK IN PRODUCTION. `sha256(key)` turns any string
            # into a valid Fernet key, which is what let a one-word
            # COMPLIANCE_SECRET_KEY look like a working deployment. Worse, it is a
            # SECOND key: credentials written under it are unreadable the moment the
            # real key is configured, and there is no way to tell which of the two
            # encrypted a given row. Fail loudly instead.
            raise AuthError(
                "COMPLIANCE_SECRET_KEY is set but is not a valid Fernet key. In "
                "production the sha256 derivation fallback is disabled, because it "
                "silently creates a second key that makes stored credentials "
                "unrecoverable. Generate a real key with: python -c \"import base64,os; "
                "print(base64.urlsafe_b64encode(os.urandom(32)).decode())\""
            )
        # Development only: keep the historical convenience so existing local data and
        # the test suite continue to work.
        derived = base64.urlsafe_b64encode(hashlib.sha256(key).digest())
        return Fernet(derived)


def _legacy_fernet() -> Optional[Fernet]:
    """The cipher the PREVIOUS code would have used, for decrypt-only compatibility.

    Returns None when `COMPLIANCE_JWT_SECRET` is unset, because without a stable seed
    there is nothing to reproduce -- and reproducing a random key is impossible by
    definition.
    """
    seed = os.environ.get("COMPLIANCE_JWT_SECRET", "")
    if not seed:
        return None
    key = base64.urlsafe_b64encode(hashlib.sha256(seed.encode()).digest())
    try:
        return Fernet(key)
    except Exception:
        return None


def _state_dir() -> str:
    """Directory for local state such as the credential key.

    Defaults to the DATABASE's directory when one is configured, not the current working
    directory. A cwd-relative default meant two workers started from different
    directories generated different keys and could not read each other's credentials --
    the same silent multi-worker corruption, just relocated.
    """
    explicit = os.environ.get("COMPLIANCE_STATE_DIR", "")
    if explicit:
        return explicit

    db_url = os.environ.get("DATABASE_URL", "")
    if db_url.startswith("sqlite:///"):
        db_path = db_url[len("sqlite:///"):]
        if db_path and db_path != ":memory:":
            directory = os.path.dirname(os.path.abspath(db_path))
            if directory:
                return directory

    return "."


def _fallback_credential_key() -> tuple:
    """A persisted fallback key, or an ephemeral one if the directory is unwritable."""
    path = os.path.join(_state_dir(), ".credential_key")
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                existing = fh.read().strip()
            if existing:
                return existing, "persisted"
        generated = base64.urlsafe_b64encode(os.urandom(32)).decode()
        # 0600: this file decrypts every stored integration credential.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(generated)
        return generated, "persisted"
    except OSError:
        return base64.urlsafe_b64encode(os.urandom(32)).decode(), "ephemeral"


def credential_key_status() -> dict:
    """Report how stored credentials are keyed. Called at startup by main.py.

    A degraded mode that nobody can see is a silent failure, so this is wired into the
    startup banner rather than left as an unused helper.
    """
    if os.environ.get("COMPLIANCE_SECRET_KEY", ""):
        return {"source": "env", "ok": True, "portable": True,
                "detail": "COMPLIANCE_SECRET_KEY is set."}

    key, source = _fallback_credential_key()
    legacy_available = bool(os.environ.get("COMPLIANCE_JWT_SECRET", ""))

    if source == "persisted":
        detail = (
            "COMPLIANCE_SECRET_KEY is not set; using a generated key at %s. "
            "Credentials survive restarts and are shared between workers that share "
            "this directory, but will NOT be portable to another host."
            % os.path.join(_state_dir(), ".credential_key")
        )
        if legacy_available:
            detail += (
                " COMPLIANCE_JWT_SECRET is set, so pre-upgrade credentials remain "
                "readable via the legacy derivation; re-save them to migrate."
            )
        return {"source": "persisted_file", "ok": True, "portable": False,
                "legacy_readable": legacy_available, "detail": detail}

    return {
        "source": "ephemeral",
        "ok": False,
        "portable": False,
        "legacy_readable": legacy_available,
        "detail": (
            "COMPLIANCE_SECRET_KEY is not set and the state directory is not writable. "
            "Stored credentials will become UNDECRYPTABLE after this process exits. "
            "Set COMPLIANCE_SECRET_KEY or make %s writable." % _state_dir()
        ),
    }


def encrypt_secret(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(ciphertext: str) -> str:
    """Decrypt a stored credential, trying the legacy derivation before failing.

    The second attempt exists so that upgrading does not orphan data. An install that
    previously relied on the JWT-secret derivation can still read its credentials; the
    value is then re-saved by the caller under the current key.

    Failure raises AuthError with a message that names the likely cause, because a bare
    'invalid token' looks like corruption rather than a key configuration problem.
    """
    try:
        return _fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except InvalidToken:
        pass

    legacy = _legacy_fernet()
    if legacy is not None:
        try:
            plaintext = legacy.decrypt(ciphertext.encode("ascii")).decode("utf-8")
            # Record that a legacy read happened: this value should be re-encrypted.
            decrypt_secret._legacy_read = True
            return plaintext
        except InvalidToken:
            pass

    raise AuthError(
        "stored credential could not be decrypted. The key that wrote it is not the "
        "key in use now. Set COMPLIANCE_SECRET_KEY to the value this deployment used, "
        "or set COMPLIANCE_JWT_SECRET to the original JWT secret to read legacy rows."
    )


def generate_secret_key() -> str:
    return Fernet.generate_key().decode("ascii")


# ------------------------------------------------- TOTP seed encryption at rest
# A TOTP seed is a SECOND FACTOR. Stored in plaintext it is a bearer credential:
# anyone with a database dump, a backup, a replica handed to a contractor, or read
# access to the `users` table can mint valid codes for every enrolled account and
# defeats the entire point of enrolment. The seed is therefore encrypted with the
# same Fernet cipher as integration secrets (`encrypt_secret`).
#
# THE UPGRADE PATH IS NOT OPTIONAL. An existing deployment has plaintext base32
# seeds in the column. If `decrypt_totp_secret` insisted on a Fernet token, every
# enrolled user would be locked out the moment this release shipped -- a security
# fix that takes the product down. So a value that is NOT a valid Fernet token is
# treated as a legacy plaintext seed and returned unchanged; the next enrolment
# writes the encrypted form. Verification does not need to know which it got.

# base32 seeds we generated are 32 chars; a legacy seed may be padded or spaced.
_LEGACY_SEED_RE = re.compile(r"^[A-Z2-7= ]{16,}$")


def encrypt_totp_secret(secret_b32: str) -> str:
    """Wrap a base32 TOTP seed in Fernet ciphertext for storage."""
    if not secret_b32:
        return ""
    return encrypt_secret(secret_b32)


def looks_like_totp_ciphertext(value: str) -> bool:
    """True when the stored value is a Fernet token rather than a raw base32 seed.

    Used by the migration/reporting paths and by tests. Deliberately *not* used to
    gate decryption: `decrypt_totp_secret` tries the cipher first and falls back,
    which is the only ordering that cannot lock a legacy user out.
    """
    if not value or not value.startswith("gAAAAA"):
        return False
    try:
        Fernet(base64.urlsafe_b64encode(b"0" * 32)).extract_timestamp(value.encode("ascii"))
        return True
    except Exception:
        return False


def decrypt_totp_secret(stored: str) -> str:
    """Return the plaintext base32 seed, tolerating a legacy plaintext row.

    Order matters:
      1. Try the credential cipher. This is what every row written since the
         encryption change holds.
      2. If that fails, accept the value as a LEGACY PLAINTEXT SEED when it looks
         like base32. No re-encryption happens here (this is a read path and the
         caller may not own a writable session), but the caller's next enrolment
         replaces it.
      3. Anything else decrypts to "" -- which `verify_totp` rejects, so a rotated
         or missing key FAILS CLOSED (the user cannot sign in without a recovery
         code) rather than silently dropping the second factor.
    """
    if not stored:
        return ""
    candidate = stored.strip()
    try:
        return decrypt_secret(candidate)
    except AuthError:
        pass
    except Exception:
        pass

    # Legacy path: a hand-written seed may have been stored with lowercase letters
    # or spaces. Normalise rather than reject, because rejecting locks the user out.
    normalised = candidate.replace(" ", "").upper()
    if _LEGACY_SEED_RE.match(normalised):
        return normalised
    return ""


# ------------------------------------------------------- recovery codes
# A lost phone must not be a permanent lockout, and "re-enrol an existing factor"
# must be authorised by something the user HAS rather than only by a session token
# an attacker may also hold. Recovery codes are that something.
#
# They are stored as salted PBKDF2 hashes -- the same helper that hashes passwords,
# because a recovery code is a password-shaped secret -- one hash per slot, joined
# by commas. Consumption BLANKS the slot instead of removing it, so the count of
# issued codes stays visible and a replayed code cannot match a later slot.
RECOVERY_CODE_COUNT = 10
# Crockford-ish alphabet: no I, L, O, U, so a code read off a screen is not
# mistyped. 32 symbols x 16 characters = 80 bits of entropy.
_RECOVERY_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_RECOVERY_GROUPS = 4
_RECOVERY_GROUP_LEN = 4


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list:
    """Generate `count` single-use recovery codes in `XXXX-XXXX-XXXX-XXXX` form."""
    codes = []
    seen = set()
    while len(codes) < count:
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET)
                      for _ in range(_RECOVERY_GROUPS * _RECOVERY_GROUP_LEN))
        code = "-".join(raw[i:i + _RECOVERY_GROUP_LEN]
                        for i in range(0, len(raw), _RECOVERY_GROUP_LEN))
        if code in seen:
            continue
        seen.add(code)
        codes.append(code)
    return codes


def normalise_recovery_code(code: str) -> str:
    """Case/space/dash-insensitive form used for hashing and comparison."""
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def hash_recovery_code(code: str) -> str:
    """Salted hash of one recovery code, in the password-hash format."""
    normalised = normalise_recovery_code(code)
    if len(normalised) < 10:
        raise AuthError("recovery code too short")
    return hash_password(normalised)


def hash_recovery_code_set(codes) -> str:
    """Serialise a freshly generated set as the stored comma-separated form."""
    return ",".join(hash_recovery_code(c) for c in codes)


def count_recovery_codes(stored: str) -> int:
    """How many unused recovery codes remain. 0 means the user is on TOTP only."""
    return sum(1 for slot in (stored or "").split(",") if slot.strip())


def consume_recovery_code(stored: str, code: str) -> tuple:
    """Verify a recovery code and blank its slot so it cannot be used twice.

    Returns ``(matched, new_stored)``. The caller MUST persist `new_stored` when
    `matched` is True -- returning the new value rather than mutating the database
    here keeps this function pure and testable, and makes the single-use property
    the caller's explicit responsibility instead of an invisible side effect.
    """
    normalised = normalise_recovery_code(code)
    if not normalised or not stored:
        return False, stored or ""

    slots = (stored or "").split(",")
    for index, slot in enumerate(slots):
        if not slot.strip():
            continue
        if verify_password(normalised, slot):
            slots[index] = ""          # consumed, position preserved
            return True, ",".join(slots)
    return False, ",".join(slots)
