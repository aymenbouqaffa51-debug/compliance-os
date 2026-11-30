"""A TOTP code must be usable exactly once.

THE VULNERABILITY THIS PREVENTS
`verify_totp` accepted any code inside the current time-step plus one step of drift, and
recorded nothing. A code therefore stayed valid for up to ~90 seconds after it was
observed -- through a shoulder, a screen recording, a proxy log, or a compromised endpoint
-- and could be replayed to obtain a second session.

WHY THE COUNTER AND NOT THE CODE
Remembering the last accepted CODE would refuse that exact string again but still accept a
different code valid in the same step (there is only one per step, but the skew window
means up to three steps are live at once). Remembering the last accepted COUNTER refuses
every step at or below it, which closes the whole window rather than one value.

WHAT IS ASSERTED
  1. The same code cannot be used twice.
  2. A code from the NEXT step still works (the fix must not lock users out).
  3. A code from an OLDER step is refused.
  4. The counter is persisted, so the protection survives a process restart.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import sys
import time
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app import security  # noqa: E402

SECRET = base64.b32encode(b"0123456789abcdef0123456789abcdef").decode()


def _hotp(key: bytes, counter: int, digits: int = 6) -> str:
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10 ** digits)).zfill(digits)


def _code_for_counter(counter: int) -> str:
    return _hotp(base64.b32decode(SECRET), counter)


def _step() -> int:
    return int(time.time() // security.TOTP_STEP)


# ───────────────────────────────────────────────────────────── unit behaviour

def test_matched_counter_returns_the_step():
    counter = _step()
    code = _code_for_counter(counter)
    assert security.totp_matched_counter(SECRET, code) == counter


def test_verify_totp_once_accepts_first_use():
    counter = _step()
    ok, matched = security.verify_totp_once(SECRET, _code_for_counter(counter), None)
    assert ok is True
    assert matched == counter


def test_verify_totp_once_refuses_the_same_code_twice():
    """The core assertion: replay must fail."""
    counter = _step()
    code = _code_for_counter(counter)

    ok1, matched = security.verify_totp_once(SECRET, code, None)
    assert ok1 is True

    ok2, _ = security.verify_totp_once(SECRET, code, matched)
    assert ok2 is False, "the same code was accepted twice"


def test_verify_totp_once_accepts_the_next_step():
    """
    The fix must not lock a legitimate user out on their next login. Without this, a
    replay defence is indistinguishable from a denial of service.
    """
    counter = _step()
    ok1, matched = security.verify_totp_once(SECRET, _code_for_counter(counter), None)
    assert ok1

    ok2, matched2 = security.verify_totp_once(SECRET, _code_for_counter(counter + 1), matched)
    assert ok2 is True
    assert matched2 == counter + 1


def test_verify_totp_once_refuses_an_older_step():
    """A code from a previous window must not be usable after a newer one was consumed."""
    counter = _step()
    next_code = _code_for_counter(counter + 1)
    ok, matched = security.verify_totp_once(SECRET, next_code, None)
    assert ok and matched == counter + 1

    older = _code_for_counter(counter)
    ok2, _ = security.verify_totp_once(SECRET, older, matched)
    assert ok2 is False


def test_skew_still_tolerates_clock_drift():
    """
    One step of drift in each direction must remain accepted, or phones whose clocks are
    slightly off cannot log in at all.
    """
    counter = _step()
    prev_code = _code_for_counter(counter - 1)
    ok, matched = security.verify_totp_once(SECRET, prev_code, None, skew=1)
    assert ok is True
    assert matched == counter - 1


def test_garbage_codes_are_refused():
    for bad in ("", "12345", "abcdef", "000000000", None):
        ok, matched = security.verify_totp_once(SECRET, bad, None)  # type: ignore[arg-type]
        assert ok is False
        assert matched is None


# ─────────────────────────────────────────────────────── persisted behaviour

@pytest.fixture()
def app_client():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        yield c


def _register_and_enrol(c) -> tuple[dict[str, str], str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": "Replay Co", "email": "replay@acme.ma",
        "password": "averylongpassword123",
    })
    assert r.status_code == 201, r.text
    h = {"Authorization": "Bearer " + r.json()["access_token"]}

    setup = c.post("/api/auth/totp/setup", headers=h)
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]

    counter = int(time.time() // security.TOTP_STEP)
    code = _hotp(base64.b32decode(secret), counter)
    verify = c.post("/api/auth/totp/verify", headers=h, json={"code": code})
    assert verify.status_code in (200, 204), verify.text
    return h, secret, code


def test_login_rejects_a_replayed_code(app_client):
    """
    End to end: the first login with a code succeeds, the second with the SAME code must
    fail. This is the assertion the audit asked for.
    """
    _h, secret, code = _register_and_enrol(app_client)

    first = app_client.post("/api/auth/login", json={
        "email": "replay@acme.ma", "password": "averylongpassword123", "totp_code": code,
    })
    assert first.status_code == 200, first.text
    assert first.json().get("access_token")

    second = app_client.post("/api/auth/login", json={
        "email": "replay@acme.ma", "password": "averylongpassword123", "totp_code": code,
    })
    assert second.status_code in (401, 403), (
        "the same TOTP code authenticated twice; replay protection is not active"
    )
    assert "access_token" not in second.json()


def test_counter_persists_across_requests(app_client):
    """
    The counter must be written to the database, not held in memory: a new process or a
    second worker must still refuse the replay.
    """
    _h, secret, code = _register_and_enrol(app_client)

    app_client.post("/api/auth/login", json={
        "email": "replay@acme.ma", "password": "averylongpassword123", "totp_code": code,
    })

    from app import db as _db
    from app import models

    session = _db.SessionLocal()
    try:
        user = session.query(models.User).filter_by(email="replay@acme.ma").first()
        assert user is not None
        assert user.totp_last_counter is not None, (
            "the accepted TOTP counter was not persisted, so a second worker could "
            "accept the same code"
        )
    finally:
        session.close()
