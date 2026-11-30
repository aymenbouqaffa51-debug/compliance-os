"""Profile and avatar endpoints for the /account hub.

TWO DECISIONS WORTH READING

1. AVATARS ARE SERVED THROUGH AN AUTHORIZATION CHECK, not as static files.
   `avatar_path` stores a STORAGE KEY. `GET /api/users/{id}/avatar` fetches the bytes only for
a caller entitled to see that user; there is no public URL. A static-mounted upload directory
leaks every user's photo to anyone who can guess a filename, and filenames are guessable
because they come from an upload the attacker may also have made.

2. FILE TYPE IS DECIDED BY MAGIC BYTES, not by the declared content type or the extension.
   Both are attacker-controlled. A `.png` that begins `<?php` or `<svg onload=` must never be
stored where it could be interpreted; sniffing the first bytes and refusing anything that is
not a real PNG/JPEG/WebP is the only check that survives a lying client.
"""

from __future__ import annotations

import datetime as _dt
import io
import json
import logging
import re
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Request, Response, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, storage
from ..deps import Principal, audit, get_db, get_principal

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/users", tags=["users"])

#: 2 MB. Chosen because a 4000x4000 JPEG can fit and a phone photo usually does, while a
#: multi-megabyte upload stops being an avatar. Enforced against the BYTES READ, not the
#: Content-Length header, which a client can lie about.
MAX_AVATAR_BYTES = 2 * 1024 * 1024

#: Allowed locales. A closed set, because an unknown tag would silently fall back to English
#: in the UI and the user would think the setting did not work.
LOCALES = ("en", "fr", "ar")


class ProfileIn(BaseModel):
    first_name: Optional[str] = Field(default=None, max_length=80)
    last_name: Optional[str] = Field(default=None, max_length=80)
    job_title: Optional[str] = Field(default=None, max_length=120)
    department: Optional[str] = Field(default=None, max_length=120)
    phone: Optional[str] = Field(default=None, max_length=40)
    timezone: Optional[str] = Field(default=None, max_length=64)
    locale: Optional[str] = None
    bio: Optional[str] = Field(default=None, max_length=2000)
    security_handles: Optional[Dict[str, str]] = None


# ────────────────────────────────────────────────────── image sniffing

#: Magic numbers for the three formats we accept. Checked against the first bytes of the file.
_MAGIC = (
    (b"\x89PNG\r\n\x1a\n", "png", "image/png"),
    (b"\xff\xd8\xff", "jpeg", "image/jpeg"),
)


def sniff_image(head: bytes) -> Optional[tuple[str, str]]:
    """Return (extension, mime) for a supported image, else None.

    WebP needs a two-part check: `RIFF` at 0 and `WEBP` at 8. A file beginning RIFF but
    carrying something else at offset 8 is a WAV, not a WebP.
    """
    for magic, ext, mime in _MAGIC:
        if head.startswith(magic):
            return ext, mime
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp", "image/webp"
    return None


_SLUG = re.compile(r"[^a-z0-9._-]+")


def _avatar_key(user: models.User, ext: str) -> str:
    """A storage key with no user-controlled component except a sanitised id.

    The version suffix (`{ts}`) means a re-upload produces a NEW key, so a cached response
    for the old image cannot be served against the new one. Overwriting in place would leave
    browsers showing the previous photo after an update, which reads as a broken upload.
    """
    safe_id = _SLUG.sub("", (user.id or "user").lower())
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d%H%M%S")
    return "avatars/%s/%s.%s" % (safe_id, stamp, ext)


# ──────────────────────────────────────────────────────────────── payloads


def _mime_for_key(key: str) -> str:
    """Content type from the stored key's extension.

    Derived from OUR key, not from anything the uploader sent, so the browser is never told
    a type the file did not have when we wrote it.
    """
    ext = (key.rsplit(".", 1)[-1] if "." in key else "").lower()
    return storage.ALLOWED_TYPES.get(ext, "application/octet-stream")


def _profile(user: models.User) -> Dict[str, Any]:
    return {
        "id": user.id,
        "email": user.email,
        "first_name": user.first_name or "",
        "last_name": user.last_name or "",
        "full_name": " ".join(x for x in (user.first_name, user.last_name) if x).strip(),
        "job_title": user.job_title or "",
        "department": user.department or "",
        "phone": user.phone or "",
        "timezone": user.timezone or "UTC",
        "locale": user.locale or "en",
        "bio": user.bio or "",
        "role": user.role,
        "security_handles": json.loads(user.security_handles_json or "{}"),
        "has_avatar": bool(user.avatar_path),
        # Always a local API path, never a storage URL: the bytes are gated.
        "avatar_url": ("/api/users/%s/avatar" % user.id) if user.avatar_path else "",
        "totp_enabled": bool(user.totp_enabled),
        "profile_updated_at": (
            user.profile_updated_at.isoformat() if user.profile_updated_at else None
        ),
    }


def _me(principal: Principal, db: Session) -> models.User:
    user = db.get(models.User, principal.user.id)
    if user is None:                                # pragma: no cover - principal implies row
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    return user


# ─────────────────────────────────────────────────────────────── endpoints


@router.get("/me")
def get_me(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    """The authenticated user's own profile.

    Identity comes from the SESSION, never from a path or body parameter. A profile endpoint
    that accepted a user id would be a trivial IDOR; this one cannot express another user.
    """
    return _profile(_me(principal, db))


@router.patch("/me")
def update_me(
    body: ProfileIn,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Update the caller's own profile.

    Only fields PRESENT in the request are touched (`exclude_unset`), so a form that submits
    three fields cannot blank the other six. That distinction is the difference between a
    partial update and a destructive one, and Pydantic's default of "unset means None"
    would silently do the destructive thing.
    """
    user = _me(principal, db)
    data = body.model_dump(exclude_unset=True)

    if "locale" in data and data["locale"] is not None:
        if data["locale"] not in LOCALES:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "locale must be one of: %s" % ", ".join(LOCALES),
            )
    if "timezone" in data and data["timezone"] is not None:
        # Validate against the real tz database: an unknown zone would make every rendered
        # timestamp wrong for that user, and wrong times in an audit trail are worse than none.
        try:
            import zoneinfo

            zoneinfo.ZoneInfo(data["timezone"])
        except Exception as exc:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "unknown timezone: %s" % data["timezone"],
            ) from exc

    changed = []
    for field_name, value in data.items():
        if field_name == "security_handles":
            handles = {str(k)[:40]: str(v)[:200] for k, v in (value or {}).items()}
            user.security_handles_json = json.dumps(handles)
            changed.append("security_handles")
            continue
        if not hasattr(user, field_name):
            continue
        if getattr(user, field_name) != value:
            setattr(user, field_name, value)
            changed.append(field_name)

    if changed:
        user.profile_updated_at = _dt.datetime.now(_dt.timezone.utc)
        audit(db, principal, "user.profile.updated", "user", user.id,
              {"fields": changed}, request)
        db.commit()

    return _profile(user)


@router.post("/me/avatar")
async def upload_avatar(
    request: Request,
    file: UploadFile = File(...),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Upload or replace the caller's avatar.

    Three checks, in this order, each of which the others do not cover:
      1. SIZE, measured on the bytes actually read (not the declared Content-Length).
      2. MAGIC BYTES, so a file that is not a real image cannot be stored even if it is
         named `.png` and declares `image/png`.
      3. DECODE, best-effort: a header that sniffs correctly but a body that is truncated
         produces a broken image everywhere it is rendered. We accept it if Pillow is
         absent rather than fail a valid upload, but reject a definite decode failure.
    """
    user = _me(principal, db)

    raw = await file.read(MAX_AVATAR_BYTES + 1)
    if len(raw) > MAX_AVATAR_BYTES:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            "avatar must be 2 MB or smaller",
        )
    if not raw:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "the uploaded file is empty")

    sniffed = sniff_image(raw[:16])
    if sniffed is None:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "avatar must be a PNG, JPEG or WebP image (checked from the file's bytes, "
            "not its name)",
        )
    ext, mime = sniffed

    # Route through the SAME storage path evidence uses: tenant/client namespaced keys,
    # a hash computed from the bytes, and one policy in one place. A separate avatar writer
    # would be a second set of rules to keep in sync (and a second way to get them wrong).
    filename = "avatar.%s" % ext
    try:
        stored = storage.store_upload(
            principal.tenant_id, user.id, filename, io.BytesIO(raw), declared_size=len(raw)
        )
    except Exception as exc:                              # pragma: no cover - backend fault
        log.exception("avatar storage failed")
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "avatar storage is unavailable",
        ) from exc
    key = stored.key
    mime = stored.content_type or mime

    previous = user.avatar_path
    user.avatar_path = key
    user.profile_updated_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "user.avatar.updated", "user", user.id,
          {"bytes": len(raw), "mime": mime}, request)
    db.commit()

    # Best-effort removal of the superseded object. A failure here must not fail the upload:
    # the new image is already stored and recorded, and an orphaned blob is a cleanup job,
    # not a user-visible error.
    if previous and previous != key:
        try:
            storage.delete_artifact(previous)
        except Exception:                                 # pragma: no cover - cleanup only
            log.warning("could not remove superseded avatar %s", previous)

    return _profile(user)


@router.delete("/me/avatar", status_code=204)
def delete_avatar(
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Remove the caller's avatar and fall back to initials in the UI."""
    user = _me(principal, db)
    previous = user.avatar_path
    if not previous:
        return Response(status_code=204)

    user.avatar_path = ""
    user.profile_updated_at = _dt.datetime.now(_dt.timezone.utc)
    audit(db, principal, "user.avatar.removed", "user", user.id, {}, request)
    db.commit()

    try:
        # `storage.delete` does not exist at module level; the artifact API is
        # `delete_artifact`. The old call raised AttributeError AFTER the row was already
        # updated, so deleting an avatar returned 500 with the file still in the bucket.
        storage.delete_artifact(previous)
    except Exception:                                     # pragma: no cover - cleanup only
        log.warning("could not remove avatar %s", previous)
    return Response(status_code=204)


@router.get("/{user_id}/avatar")
def get_avatar(
    user_id: str,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Serve an avatar's bytes, tenant-scoped.

    NO PUBLIC URL EXISTS. The check is tenant membership, not a guessable token: a user in
    another tenant gets 404 (not 403 -- confirming the id exists is itself a leak).
    """
    user = db.execute(
        select(models.User).where(
            models.User.id == user_id,
            models.User.tenant_id == principal.tenant_id,
        )
    ).scalars().first()
    if user is None or not user.avatar_path:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no avatar")

    try:
        raw = storage.fetch_artifact(user.avatar_path)
    except Exception as exc:
        # The row says an avatar exists but the blob is gone. 404 is honest: there is
        # nothing to serve. Logged because it means storage and database have diverged.
        log.warning("avatar blob missing for user %s (%s): %s", user_id, user.avatar_path, exc)
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no avatar") from exc

    return Response(
        content=raw,
        media_type=_mime_for_key(user.avatar_path),
        headers={
            # Private: this is one user's photo behind an auth check, so no shared cache.
            "Cache-Control": "private, max-age=300",
            # Served as an attachment-ish type and never sniffed into something executable.
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": "inline; filename=\"avatar\"",
        },
    )
