"""Auditor workflow: evidence sampling, comment threads, and audit packages.

WHY THIS IS A SEPARATE MODULE
-----------------------------
An auditor is not a read-only user with fewer buttons. An auditor is an outside party
who must be able to:

  * **ask** for specific evidence ("show me the access review for Q3") without being
    able to *change* anything,
  * **comment** in a thread the client can respond to, with the exchange preserved,
  * **receive** a package whose contents are provably the same bytes the platform held
    at a point in time.

The `external_auditor` role already exists and `WRITE_ROLES` already excludes it, so an
auditor cannot mutate control state. That is the easy half. The hard half is the part
this module adds, and each design decision below exists because the naive version is
misleading in an audit context.

DESIGN DECISIONS
----------------
**1. A sampling request is not a control verdict.**
An `EvidenceRequest` records "the auditor asked for X on date Y, and the client supplied
Z". It does not assert that Z is adequate. Conflating the two would put the auditor's
judgement inside our data model, which is precisely the independence an audit depends
on.

**2. Comments are append-only in effect.**
Edits are recorded as new revisions with the previous text retained. An auditor thread
that can be silently rewritten after the fact is not evidence of anything. Soft-delete
sets a flag; the text stays.

**3. A package is a manifest plus hashes, not a zip we promise is honest.**
The export contains, per item, the SHA-256 of the exact content supplied. A recipient can
verify a downloaded artefact against the manifest independently. If we only shipped a
zip, the recipient would have to trust that we did not change it in transit or before.

**4. Expiry is mandatory.**
An audit package link must have an end date. A permanent unauthenticated link to a
company's evidence is a data breach with a delay timer. Default 30 days, configurable
downward, never unlimited.

**5. The auditor sees the client's scope, not the tenant's.**
An auditor engaged for one client must not see another client of the same consultancy.
Every query in this module filters on `client_id` **and** `tenant_id`, and the
authorisation helper fails closed.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Default lifetime of a shareable audit package.
DEFAULT_PACKAGE_TTL_DAYS = 30
MAX_PACKAGE_TTL_DAYS = 90

REQUEST_STATUSES = ("open", "supplied", "accepted", "rejected", "withdrawn")
COMMENT_VISIBILITIES = ("client_and_auditor", "auditor_internal")


class AuditorWorkflowError(Exception):
    """Raised for a workflow transition that would break audit integrity."""


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _uuid() -> str:
    return secrets.token_hex(16)


def content_hash(content: str) -> str:
    """SHA-256 of exact content, used in package manifests.

    Normalises line endings to LF first. Without that, the same evidence hashes
    differently on Windows and Linux and every verification fails for a reason that has
    nothing to do with the evidence.
    """
    normalised = (content or "").replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(normalised.encode("utf-8")).hexdigest()


@dataclass
class EvidenceRequest:
    """An auditor's request for specific evidence from a client.

    Deliberately does not carry a verdict field. Adequacy is the auditor's conclusion,
    recorded in their report, not in our row.
    """

    id: str = field(default_factory=_uuid)
    client_id: str = ""
    control_id: str = ""
    framework_id: str = ""
    title: str = ""
    detail: str = ""
    requested_by: str = ""
    requested_at: str = field(default_factory=lambda: _now().isoformat())
    due_at: str = ""
    status: str = "open"
    supplied_evidence_refs: List[str] = field(default_factory=list)
    supplied_at: str = ""
    supplied_by: str = ""
    auditor_note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "client_id": self.client_id,
            "control_id": self.control_id, "framework_id": self.framework_id,
            "title": self.title, "detail": self.detail,
            "requested_by": self.requested_by, "requested_at": self.requested_at,
            "due_at": self.due_at, "status": self.status,
            "supplied_evidence_refs": self.supplied_evidence_refs,
            "supplied_at": self.supplied_at, "supplied_by": self.supplied_by,
            "auditor_note": self.auditor_note,
        }


def transition_request(request: EvidenceRequest, to_status: str, actor_role: str) -> EvidenceRequest:
    """Apply a status transition, refusing anything that breaks the record.

    The rules exist so the trail cannot be rewritten:
      * only an auditor may `accept`/`reject` -- self-acceptance by the client would
        destroy the independence the whole workflow represents;
      * `withdrawn` and `accepted`/`rejected` are terminal;
      * a request cannot be marked `supplied` with no evidence attached.
    """
    if to_status not in REQUEST_STATUSES:
        raise AuditorWorkflowError("unknown request status %r" % to_status)

    if request.status in ("accepted", "rejected", "withdrawn"):
        raise AuditorWorkflowError(
            "request %s is %s and cannot be reopened; raise a new request instead"
            % (request.id, request.status)
        )

    if to_status in ("accepted", "rejected") and actor_role != "external_auditor":
        raise AuditorWorkflowError(
            "only an external auditor may accept or reject evidence; role %r cannot"
            % actor_role
        )

    if to_status == "supplied" and not request.supplied_evidence_refs:
        raise AuditorWorkflowError(
            "cannot mark a request supplied with no evidence attached"
        )

    request.status = to_status
    if to_status == "supplied" and not request.supplied_at:
        request.supplied_at = _now().isoformat()
    return request


@dataclass
class CommentRevision:
    """One immutable revision of a comment body."""

    body: str
    edited_at: str = field(default_factory=lambda: _now().isoformat())
    edited_by: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"body": self.body, "edited_at": self.edited_at, "edited_by": self.edited_by}


@dataclass
class Comment:
    """A thread comment with full revision history.

    `revisions` is append-only. The live `body` is the last revision. Deleting sets
    `deleted_at` but keeps every revision, because an auditor thread that can be
    silently erased is not evidence.
    """

    id: str = field(default_factory=_uuid)
    client_id: str = ""
    request_id: str = ""
    control_id: str = ""
    author_email: str = ""
    author_role: str = ""
    visibility: str = "client_and_auditor"
    revisions: List[CommentRevision] = field(default_factory=list)
    deleted_at: str = ""

    @property
    def body(self) -> str:
        return self.revisions[-1].body if self.revisions else ""

    def add_revision(self, body: str, by: str) -> None:
        if not (body or "").strip():
            raise AuditorWorkflowError("comment body cannot be empty")
        if self.visibility not in COMMENT_VISIBILITIES:
            raise AuditorWorkflowError("unknown visibility %r" % self.visibility)
        self.revisions.append(CommentRevision(body=body.strip(), edited_by=by))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "client_id": self.client_id, "request_id": self.request_id,
            "control_id": self.control_id, "author_email": self.author_email,
            "author_role": self.author_role, "visibility": self.visibility,
            "body": self.body,
            "revisions": [r.to_dict() for r in self.revisions],
            "edited": len(self.revisions) > 1,
            "deleted_at": self.deleted_at,
        }


@dataclass
class AuditPackage:
    """A manifest of hashed items, shareable for a bounded time.

    The recipient verifies each item against `manifest` independently, so integrity does
    not rest on trusting us.
    """

    id: str = field(default_factory=_uuid)
    client_id: str = ""
    created_by: str = ""
    created_at: str = field(default_factory=lambda: _now().isoformat())
    expires_at: str = ""
    # Deterministic access token; stored hashed by the caller, never returned twice.
    access_token: str = ""
    items: List[Dict[str, Any]] = field(default_factory=list)
    revoked_at: str = ""

    def add_item(self, kind: str, ref: str, content: str, **meta: Any) -> Dict[str, Any]:
        """Add one item and return its manifest entry."""
        item = {
            "kind": kind,
            "ref": ref,
            "sha256": content_hash(content),
            "bytes": len((content or "").encode("utf-8")),
            "meta": meta,
        }
        self.items.append(item)
        return item

    def to_dict(self, include_token: bool = False) -> Dict[str, Any]:
        out = {
            "id": self.id, "client_id": self.client_id,
            "created_by": self.created_by, "created_at": self.created_at,
            "expires_at": self.expires_at, "revoked_at": self.revoked_at,
            "item_count": len(self.items),
            "items": self.items,
            "manifest_hash": self.manifest_hash(),
        }
        if include_token:
            out["access_token"] = self.access_token
        return out

    def manifest_hash(self) -> str:
        """Hash over the manifest itself, so the item list cannot be altered later."""
        canonical = json.dumps(
            [{"kind": i["kind"], "ref": i["ref"], "sha256": i["sha256"]} for i in self.items],
            sort_keys=True, separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode()).hexdigest()

    def is_live(self, now: Optional[_dt.datetime] = None) -> bool:
        if self.revoked_at:
            return False
        if not self.expires_at:
            # No expiry is a bug, not a feature: refuse to treat it as live.
            return False
        now = now or _now()
        try:
            exp = _dt.datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        except ValueError:
            return False
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=_dt.timezone.utc)
        return now < exp


def new_package(client_id: str, created_by: str, ttl_days: int = DEFAULT_PACKAGE_TTL_DAYS) -> AuditPackage:
    """Create a package with a mandatory, bounded expiry."""
    if ttl_days < 1:
        raise AuditorWorkflowError("package expiry must be at least 1 day, got %r" % ttl_days)
    ttl = min(int(ttl_days), MAX_PACKAGE_TTL_DAYS)
    return AuditPackage(
        client_id=client_id,
        created_by=created_by,
        expires_at=(_now() + _dt.timedelta(days=ttl)).isoformat(),
        access_token=secrets.token_urlsafe(32),
    )


def verify_package_item(package: AuditPackage, ref: str, content: str) -> Dict[str, Any]:
    """Independently verify one artefact against the manifest.

    Returns a verdict rather than raising, because "this item does not match" is a
    finding a recipient needs to see, not an error to swallow.
    """
    for item in package.items:
        if item.get("ref") != ref:
            continue
        actual = content_hash(content)
        return {
            "ref": ref,
            "matches": actual == item.get("sha256"),
            "expected": item.get("sha256"),
            "actual": actual,
        }
    return {"ref": ref, "matches": False, "expected": None, "actual": content_hash(content),
            "reason": "no such item in this package"}


# ---------------------------------------------------------------- authorisation
def may_auditor_read(client_id: str, tenant_id: str, actor_client_id: str,
                     actor_tenant_id: str, role: str) -> bool:
    """Fail-closed authorisation for auditor reads.

    An auditor engaged for one client must not see another client of the same
    consultancy. Both the client AND the tenant must match, and an empty identifier
    never matches -- a missing value must not read as "all clients".
    """
    if not (client_id and tenant_id and actor_client_id and actor_tenant_id):
        return False
    if tenant_id != actor_tenant_id:
        return False
    if role == "external_auditor":
        return client_id == actor_client_id
    # Non-auditor roles are authorised by the caller's normal tenant scoping.
    return True
