"""Profile and avatar endpoints.

WHAT IS WORTH ASSERTING HERE
The profile itself is simple CRUD. The properties that actually matter are the ones that
bite in production, and each has a test:

  * MAGIC BYTES decide the type, not the filename or Content-Type. Both are attacker
    controlled, so a `.png` that is really a script must be refused.
  * THE SIZE LIMIT IS MEASURED ON BYTES READ, not the declared Content-Length, which a
    client can lie about.
  * AVATARS ARE TENANT-SCOPED. Another tenant's avatar is 404, not 403.
  * A PARTIAL UPDATE does not blank the fields it did not mention -- Pydantic's "unset
    means None" default would otherwise silently wipe six fields.
  * AN UNKNOWN LOCALE OR TIMEZONE is refused, because a silently-ignored setting looks
    like a bug to the user forever after.
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

#: A real 1x1 PNG. Bytes matter here: the endpoint sniffs them, so a fake would be refused
#: by the very check under test.
PNG_1PX = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06"
    b"\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00"
    b"\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)

JPEG_PREFIX = b"\xff\xd8\xff\xe0\x00\x10JFIF" + b"\x00" * 40
WEBP = b"RIFF\x24\x00\x00\x00WEBPVP8 " + b"\x00" * 20


def _reg(c: TestClient, email: str, tenant: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123",
    })
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


# ─────────────────────────────────────────────────────────────── profile read


def test_me_returns_the_authenticated_users_profile():
    with TestClient(app) as c:
        h = _reg(c, "prof-a@acme.ma", "Prof A")
        r = c.get("/api/users/me", headers=h)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["email"] == "prof-a@acme.ma"
        assert body["locale"] == "en"
        assert body["timezone"] == "UTC"
        assert body["has_avatar"] is False
        assert body["avatar_url"] == "", "no avatar means no URL, not a broken one"


def test_me_requires_authentication():
    with TestClient(app) as c:
        assert c.get("/api/users/me").status_code == 401


# ────────────────────────────────────────────────────────────── profile write


def test_partial_update_does_not_blank_untouched_fields():
    """A form that submits three fields must not wipe the other six.

    Pydantic's default of "unset means None" would silently do exactly that, which is the
    difference between a partial update and a destructive one.
    """
    with TestClient(app) as c:
        h = _reg(c, "prof-b@acme.ma", "Prof B")
        first = c.patch("/api/users/me", headers=h, json={
            "first_name": "Nadia", "last_name": "Fassi",
            "job_title": "CISO", "department": "Security",
            "bio": "Long enough bio for the field.",
        })
        assert first.status_code == 200, first.text

        # Now change ONE field.
        second = c.patch("/api/users/me", headers=h, json={"job_title": "Head of Security"})
        assert second.status_code == 200, second.text
        body = second.json()
        assert body["job_title"] == "Head of Security"
        assert body["first_name"] == "Nadia", "the untouched first_name was blanked"
        assert body["department"] == "Security", "the untouched department was blanked"
        assert body["bio"] == "Long enough bio for the field."


def test_unknown_locale_is_refused():
    with TestClient(app) as c:
        h = _reg(c, "prof-c@acme.ma", "Prof C")
        r = c.patch("/api/users/me", headers=h, json={"locale": "klingon"})
        assert r.status_code == 400, r.text
        assert "locale" in r.text.lower()


def test_supported_locales_are_accepted():
    with TestClient(app) as c:
        h = _reg(c, "prof-d@acme.ma", "Prof D")
        for loc in ("en", "fr", "ar"):
            r = c.patch("/api/users/me", headers=h, json={"locale": loc})
            assert r.status_code == 200, r.text
            assert r.json()["locale"] == loc


def test_unknown_timezone_is_refused():
    """A wrong timezone makes every rendered timestamp wrong for that user, and wrong times
    in an audit trail are worse than none."""
    with TestClient(app) as c:
        h = _reg(c, "prof-e@acme.ma", "Prof E")
        r = c.patch("/api/users/me", headers=h, json={"timezone": "Mars/Olympus"})
        assert r.status_code == 400, r.text
        assert "timezone" in r.text.lower()


def test_a_real_timezone_is_accepted():
    with TestClient(app) as c:
        h = _reg(c, "prof-f@acme.ma", "Prof F")
        r = c.patch("/api/users/me", headers=h, json={"timezone": "Africa/Casablanca"})
        assert r.status_code == 200, r.text
        assert r.json()["timezone"] == "Africa/Casablanca"


def test_security_handles_round_trip():
    with TestClient(app) as c:
        h = _reg(c, "prof-g@acme.ma", "Prof G")
        handles = {"github": "nadia", "pgp": "ABCD1234"}
        r = c.patch("/api/users/me", headers=h, json={"security_handles": handles})
        assert r.status_code == 200, r.text
        assert r.json()["security_handles"] == handles


# ────────────────────────────────────────────────────────────────── avatars


def _upload(c: TestClient, h: dict, name: str, raw: bytes, mime: str = "image/png"):
    return c.post("/api/users/me/avatar", headers=h,
                  files={"file": (name, io.BytesIO(raw), mime)})


def test_a_real_png_is_accepted_and_served():
    with TestClient(app) as c:
        h = _reg(c, "av-a@acme.ma", "Av A")
        up = _upload(c, h, "me.png", PNG_1PX)
        assert up.status_code == 200, up.text
        body = up.json()
        assert body["has_avatar"] is True
        assert body["avatar_url"].endswith("/avatar")

        got = c.get(body["avatar_url"], headers=h)
        assert got.status_code == 200, got.text
        assert got.content == PNG_1PX, "the served bytes must be the uploaded bytes"
        assert got.headers["content-type"].startswith("image/png")
        assert got.headers["x-content-type-options"] == "nosniff"
        assert "private" in got.headers.get("cache-control", "")


def test_jpeg_and_webp_are_accepted():
    with TestClient(app) as c:
        h = _reg(c, "av-b@acme.ma", "Av B")
        assert _upload(c, h, "a.jpg", JPEG_PREFIX, "image/jpeg").status_code == 200
        assert _upload(c, h, "b.webp", WEBP, "image/webp").status_code == 200


def test_a_non_image_is_refused_even_when_named_png():
    """THE check. The name and the declared type are both attacker-controlled, so only the
    bytes can be trusted."""
    with TestClient(app) as c:
        h = _reg(c, "av-c@acme.ma", "Av C")
        r = _upload(c, h, "totally.png", b"<?php system($_GET['c']); ?>", "image/png")
        assert r.status_code == 400, r.text
        assert "png" in r.text.lower() or "image" in r.text.lower()
        assert c.get("/api/users/me", headers=h).json()["has_avatar"] is False


def test_svg_is_refused_because_it_can_carry_script():
    payload = b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'
    with TestClient(app) as c:
        h = _reg(c, "av-d@acme.ma", "Av D")
        r = _upload(c, h, "x.svg", payload, "image/svg+xml")
        assert r.status_code == 400, r.text


def test_an_oversized_avatar_is_refused():
    """Measured on the bytes read, not the declared Content-Length."""
    big = PNG_1PX + b"\x00" * (2 * 1024 * 1024)
    with TestClient(app) as c:
        h = _reg(c, "av-e@acme.ma", "Av E")
        r = _upload(c, h, "big.png", big)
        assert r.status_code == 413, r.text


def test_an_empty_upload_is_refused():
    with TestClient(app) as c:
        h = _reg(c, "av-f@acme.ma", "Av F")
        r = _upload(c, h, "empty.png", b"")
        assert r.status_code == 400, r.text


def test_deleting_the_avatar_returns_to_initials():
    with TestClient(app) as c:
        h = _reg(c, "av-g@acme.ma", "Av G")
        assert _upload(c, h, "me.png", PNG_1PX).status_code == 200
        assert c.get("/api/users/me", headers=h).json()["has_avatar"] is True

        d = c.delete("/api/users/me/avatar", headers=h)
        assert d.status_code == 204, d.text
        after = c.get("/api/users/me", headers=h).json()
        assert after["has_avatar"] is False
        assert after["avatar_url"] == ""

        # Deleting again is a no-op, not an error.
        assert c.delete("/api/users/me/avatar", headers=h).status_code == 204


def test_replacing_an_avatar_changes_the_served_bytes():
    """A re-upload must not leave the browser showing the previous photo."""
    with TestClient(app) as c:
        h = _reg(c, "av-h@acme.ma", "Av H")
        assert _upload(c, h, "a.png", PNG_1PX).status_code == 200
        assert _upload(c, h, "b.jpg", JPEG_PREFIX, "image/jpeg").status_code == 200
        got = c.get(c.get("/api/users/me", headers=h).json()["avatar_url"], headers=h)
        assert got.content == JPEG_PREFIX
        assert got.headers["content-type"].startswith("image/jpeg")


def test_another_tenants_avatar_is_404():
    """404 not 403: confirming the id exists is itself a leak."""
    with TestClient(app) as c:
        h_a = _reg(c, "av-i@acme.ma", "Av I")
        _upload(c, h_a, "me.png", PNG_1PX)
        mine = c.get("/api/users/me", headers=h_a).json()

        h_b = _reg(c, "av-j@acme.ma", "Av J")
        r = c.get("/api/users/%s/avatar" % mine["id"], headers=h_b)
        assert r.status_code == 404, f"cross-tenant avatar read returned {r.status_code}"


def test_avatar_requires_authentication():
    """A photo behind a login must not be fetchable without one.

    NOTE: an earlier version of this test used the SAME TestClient and therefore carried the
    session cookie set at registration -- it was authenticated, so 200 was correct and the
    test proved nothing. A genuinely anonymous caller needs a client that never logged in.
    """
    with TestClient(app) as owner:
        h = _reg(owner, "av-k@acme.ma", "Av K")
        _upload(owner, h, "me.png", PNG_1PX)
        uid = owner.get("/api/users/me", headers=h).json()["id"]

    with TestClient(app) as anon:
        r = anon.get("/api/users/%s/avatar" % uid)
        assert r.status_code == 401, (
            "an avatar was served to an unauthenticated caller: %d" % r.status_code
        )
        assert PNG_1PX not in r.content, "an auth failure leaked the image bytes"
        assert r.headers.get("content-type", "").startswith("application/json")
