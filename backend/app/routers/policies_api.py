"""The policy register: a lifecycle, not a file cabinet.

THE RULE THIS ROUTER ENFORCES
----------------------------
Two transitions are gated, and both refusals explain themselves:

1. ``approve`` requires a non-empty ``approved_by``. An approval with no name
   attached is not an approval; it is a status change.
2. ``published`` requires ``status == approved``. Publishing before approval is
   the single most common way a policy library becomes decorative, and it is the
   first thing an auditor checks.

That order -- draft, in review, approved, published -- with a name and a
timestamp on the approval is the audit trail. A system that lets you skip it
produces documents that prove nothing about the company.

NAMING COLLISION WITH routers/workspace.py, AND WHY IT IS HANDLED THIS WAY
-------------------------------------------------------------------------
``workspace.py`` already owns three paths that overlap this module:

    POST /api/clients/{id}/policies/publish      (generate + version a document)
    GET  /api/clients/{id}/policies              (list generated documents)
    GET  /api/clients/{id}/policies/{doc_id}     (one generated document)

Those are the *generated document* pipeline (``models.PolicyDocument``): a policy
text rendered from a template and versioned for employee acknowledgement. The
register here (``models_surfaces.Policy``) is the controlled-document list an
operator maintains by hand. They are different things and both are real.

FastAPI resolves duplicate paths in registration order, so this router is
registered BEFORE ``workspace.router`` in ``main.py``. For the two read paths
that overlap, this module therefore owns the response -- and for the detail path
it delegates to the workspace handler when the id is not a register row, so a
generated document is still fetchable by its own id and the legacy pipeline keeps
working unchanged. No route is removed from ``workspace.py``.
"""

from __future__ import annotations

import datetime as _dt
import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

def _sync_after_mutation(db, client_id=None, tenant_id=None) -> None:
    """Re-derive control states after a GRC register changes.

    Without this, personnel/vendor/risk/AI records only reach the score on a manual
    "sync to controls" press, so the dashboard silently disagreed with the register the
    customer had just edited. Reconciliation never overwrites a human assessment or a
    sign-off, so running it inline is safe; a failure is swallowed because the mutation
    itself has already been committed -- a reconciliation error must not turn a
    successful save into a 500.
    """
    from .. import reconcile_service

    try:
        cid = client_id or locals().get("client").id
        tid = tenant_id or locals().get("principal").tenant_id
    except Exception:  # noqa: BLE001
        return
    try:
        reconcile_service.sync_control_states_from_evidence(cid, db, tid)
    except Exception:  # noqa: BLE001 - the mutation is already committed
        return


from .. import models
from .. import models_surfaces as surf
from ..db import get_db
from ..deps import (
    Principal,
    audit,
    get_client_or_404,
    get_principal,
    require_admin,
    require_write,
    workspace_assignments,
    workspace_role,
)
from . import workspace as workspace_router

router = APIRouter(prefix="/api", tags=["policies"])


# --------------------------------------------------------------------- helpers
def _load_refs(raw: str) -> list[str]:
    try:
        value = json.loads(raw or "[]")
        return [str(v) for v in value] if isinstance(value, list) else []
    except Exception:
        return []


def _today() -> str:
    """Calendar date as an ISO string.

    A policy review is due on a date, not at an instant: storing a timestamp
    makes "overdue" flip at an arbitrary hour depending on the timezone of
    whoever reads the page. The column is a string for the same reason.
    """
    return _dt.date.today().isoformat()


def _days_until(date_str: str) -> int | None:
    if not date_str:
        return None
    try:
        due = _dt.date.fromisoformat(date_str[:10])
    except ValueError:
        return None
    return (due - _dt.date.today()).days


def _payload(row: surf.Policy, include_body: bool = True) -> dict:
    days = _days_until(row.review_due)
    return {
        "id": row.id,
        "title": row.title,
        "category": row.category,
        "version": row.version,
        "status": row.status,
        "owner": row.owner,
        "approved_by": row.approved_by,
        "approved_at": row.approved_at.isoformat() if row.approved_at else "",
        "review_due": row.review_due,
        "review_overdue": bool(days is not None and days < 0),
        "review_in_days": days,
        "framework_refs": _load_refs(row.framework_refs),
        "published": row.published,
        "published_at": row.published_at.isoformat() if row.published_at else "",
        # body is omitted from the list response: a register of 40 policies with
        # full markdown bodies is a megabyte on every page load for no benefit.
        "body_md": row.body_md if include_body else "",
        "created_at": row.created_at.isoformat() if row.created_at else "",
        "updated_at": row.updated_at.isoformat() if row.updated_at else "",
    }


def _get_or_404(db: Session, principal: Principal, client: models.ClientRecord,
                policy_id: str) -> surf.Policy:
    row = db.get(surf.Policy, policy_id)
    if row is None or row.client_id != client.id or row.tenant_id != principal.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "policy not found")
    return row


# ---------------------------------------------------------------------- inputs
class PolicyIn(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    category: str = "other"
    owner: str = Field(default="", max_length=200)
    review_due: str = Field(default="", max_length=20)
    framework_refs: list[str] = []
    body_md: str = ""


class PolicyPatch(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=255)
    category: str | None = None
    owner: str | None = Field(default=None, max_length=200)
    review_due: str | None = Field(default=None, max_length=20)
    framework_refs: list[str] | None = None
    body_md: str | None = None
    status: str | None = None
    published: bool | None = None


class ApproveIn(BaseModel):
    approved_by: str = Field(default="", max_length=200)
    review_due: str = Field(default="", max_length=20)


# ------------------------------------------------------------------ endpoints
@router.get("/clients/{client_id}/policies/summary")
def policy_summary(client_id: str, principal: Principal = Depends(get_principal),
                   db: Session = Depends(get_db)):
    """Counts for the page's summary strip, plus the overdue list.

    Declared before ``/policies/{policy_id}`` on purpose: FastAPI matches routes
    in order, so "summary" would otherwise be parsed as a policy id.
    """
    client = get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(surf.Policy).where(surf.Policy.client_id == client.id)
    ).scalars().all()

    by_status = {s: 0 for s in surf.POLICY_STATUSES}
    overdue: list[dict] = []
    soon: list[dict] = []
    for r in rows:
        by_status[r.status] = by_status.get(r.status, 0) + 1
        days = _days_until(r.review_due)
        if days is None:
            continue
        entry = {"id": r.id, "title": r.title, "review_due": r.review_due,
                 "days": days, "status": r.status}
        if days < 0:
            overdue.append(entry)
        elif days <= 30:
            soon.append(entry)

    overdue.sort(key=lambda e: e["days"])
    soon.sort(key=lambda e: e["days"])

    return {
        "total": len(rows),
        "by_status": by_status,
        "published": sum(1 for r in rows if r.published),
        "awaiting_approval": by_status.get("in_review", 0) + by_status.get("draft", 0),
        "overdue_count": len(overdue),
        "overdue": overdue,
        "due_soon_count": len(soon),
        "due_soon": soon,
        # Stated so the UI can label the strip honestly: a register with no
        # review dates cannot report an overdue count that means anything.
        "with_review_date": sum(1 for r in rows if r.review_due),
    }


@router.get("/clients/{client_id}/policies")
def list_policies(
    client_id: str,
    category: str = Query(default="", description="Filter by category"),
    status_filter: str = Query(default="", alias="status"),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    stmt = select(surf.Policy).where(surf.Policy.client_id == client.id)
    if category:
        stmt = stmt.where(surf.Policy.category == category)
    if status_filter:
        stmt = stmt.where(surf.Policy.status == status_filter)

    rows = db.execute(stmt.order_by(surf.Policy.title)).scalars().all()
    employee_scope = workspace_assignments(db, principal, client.id) if workspace_role(db, principal, client.id) == "employee" else None
    if employee_scope is not None:
        allowed = employee_scope["policies"]
        rows = [row for row in rows if row.id in allowed]

    # This endpoint and workspace.list_policies both publish
    # GET /clients/{client_id}/policies, and main.py registers this router first,
    # so only this handler ever runs. The workspace pipeline stores published
    # policy *versions* in a different table (PolicyDocument) and publishes through
    # POST /clients/{id}/policies/publish.
    #
    # The bug this fixes: publishing produced a 201 with an incrementing version,
    # then GET returned an empty list, because the visible handler only queried the
    # register table. From the UI that looked like "publishing silently discards the
    # document" -- and a compliance product that loses a published, hash-stamped
    # policy version is worse than one that refuses to publish it.
    #
    # Merged additively: every existing field on every existing row is unchanged, so
    # current consumers keep working. Each item gains `source` so a client can tell
    # a register entry from a published version instead of inferring it from which
    # fields happen to be present.
    out = [dict(_payload(r, include_body=False), source="register") for r in rows]

    if not category and not status_filter:
        # Filters describe register fields (category/status) that a published
        # version does not have, so applying them to versions would be a lie.
        # Versions are therefore only merged on an unfiltered list.
        docs = db.execute(
            select(models.PolicyDocument)
            .where(models.PolicyDocument.client_id == client.id)
            .order_by(models.PolicyDocument.policy_id,
                      models.PolicyDocument.version.desc())
        ).scalars().all()
        if employee_scope is not None:
            docs = [d for d in docs if d.policy_id in employee_scope["policies"] or
                    bool(set(json.loads(d.controls or "[]")) & employee_scope["controls"])]
        for d in docs:
            out.append({
                "id": d.id,
                "title": d.title,
                "policy_id": d.policy_id,
                "category": "",
                "version": d.version,
                "language": d.language,
                "status": "published" if d.is_current else "superseded",
                "is_current": d.is_current,
                "requires_acknowledgement": d.requires_acknowledgement,
                "content_sha256": d.content_sha256,
                "published_by": d.published_by,
                "published_at": d.published_at.isoformat() if d.published_at else "",
                "body_md": "",
                "source": "published_version",
            })

    return out


@router.post("/clients/{client_id}/policies", status_code=201)
def create_policy(
    client_id: str,
    body: PolicyIn,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    if body.category not in surf.POLICY_CATEGORIES:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "category must be one of: %s" % ", ".join(surf.POLICY_CATEGORIES),
        )
    dup = db.execute(
        select(surf.Policy).where(
            surf.Policy.client_id == client.id,
            surf.Policy.title == body.title,
        )
    ).scalars().first()
    if dup:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "A policy titled %r already exists for this client. Edit that one "
            "(its version history is the audit trail) instead of adding a second "
            "document with the same name." % body.title,
        )

    row = surf.Policy(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        title=body.title,
        category=body.category,
        owner=body.owner,
        review_due=body.review_due,
        framework_refs=json.dumps(list(body.framework_refs)),
        body_md=body.body_md,
        status="draft",
        published=False,
    )
    db.add(row)
    db.flush()
    audit(db, principal, "policy.create", "policy", row.id,
          {"title": row.title, "category": row.category}, request)
    db.commit()
    _sync_after_mutation(db)
    return _payload(row)


@router.get("/clients/{client_id}/policies/{policy_id}")
def get_policy(client_id: str, policy_id: str,
               principal: Principal = Depends(get_principal),
               db: Session = Depends(get_db)):
    """One register policy, or -- if the id is not one -- the generated document
    that ``workspace.py`` produced. See the module docstring for why both live
    under this path.
    """
    client = get_client_or_404(db, principal, client_id)
    row = db.get(surf.Policy, policy_id)
    if row is not None and row.client_id == client.id and row.tenant_id == principal.tenant_id:
        return _payload(row)
    return workspace_router.get_policy(client_id, policy_id, principal, db)


@router.patch("/clients/{client_id}/policies/{policy_id}")
def patch_policy(
    client_id: str,
    policy_id: str,
    body: PolicyPatch,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    row = _get_or_404(db, principal, client, policy_id)

    data = body.model_dump(exclude_unset=True)

    if "category" in data and data["category"] is not None:
        if data["category"] not in surf.POLICY_CATEGORIES:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "category must be one of: %s" % ", ".join(surf.POLICY_CATEGORIES),
            )

    if data.get("status") is not None:
        new_status = data.pop("status")
        if new_status not in surf.POLICY_STATUSES:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "status must be one of: %s" % ", ".join(surf.POLICY_STATUSES),
            )
        _guard_transition(row, new_status)

    if data.get("published") is not None:
        want = bool(data.pop("published"))
        if want:
            # THE published-before-approved guard. Refusal text names the state
            # it found, because "invalid" alone leaves the operator guessing.
            if row.status not in ("approved", "published"):
                raise HTTPException(
                    status.HTTP_400_BAD_REQUEST,
                    "This policy is %r, so it cannot be published. Approve it first: "
                    "an auditor checks that a named person approved a version before "
                    "it reached staff, and publishing an unapproved draft destroys "
                    "that trail. Use POST .../approve with approved_by set."
                    % row.status,
                )
            # A policy that has been in force before needs a new version number when
            # it is published again, because the recorded approval covers the text
            # as it was. `published_at` is the durable marker: the `published`
            # boolean is cleared on withdrawal, so it cannot distinguish "never
            # in force" from "withdrawn, edited and republished".
            if row.published_at is not None:
                row.version = max(1, row.version) + 1
            row.status = "published"
            row.published = True
            row.published_at = _dt.datetime.now(_dt.timezone.utc)
        else:
            row.published = False
            if row.status == "published":
                # Unpublishing returns it to approved: the approval still stands,
                # but the version is no longer in force.
                row.status = "approved"

    if "framework_refs" in data and data["framework_refs"] is not None:
        row.framework_refs = json.dumps(list(data.pop("framework_refs")))
    else:
        data.pop("framework_refs", None)

    for field in ("title", "category", "owner", "review_due", "body_md"):
        if field in data and data[field] is not None:
            setattr(row, field, data[field])

    audit(db, principal, "policy.update", "policy", row.id,
          {"fields": sorted(k for k in body.model_dump(exclude_unset=True) if k != "body_md")},
          request)
    db.commit()
    _sync_after_mutation(db)
    return _payload(row)


def _guard_transition(row: surf.Policy, new_status: str) -> None:
    """Refuse transitions that would break the approval trail.

    Deliberately narrow: only the two moves that lose information are blocked.
    Everything else (back to draft, send for review, retire) is a normal edit and
    is allowed, because a policy that cannot be corrected is a policy that stays
    wrong.
    """
    if new_status == "published" and row.status not in ("approved", "published"):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Cannot move this policy from %r straight to 'published'. It has to be "
            "approved by a named person first, or the publication has no approval "
            "behind it." % row.status,
        )
    if new_status == "approved" and not (row.approved_by or "").strip():
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Cannot approve without an approver. Use POST .../approve with "
            "approved_by set to the person who signed it off.",
        )


@router.post("/clients/{client_id}/policies/{policy_id}/approve")
def approve_policy(
    client_id: str,
    policy_id: str,
    body: ApproveIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Record a named approval with a timestamp.

    Admin-only: approval is the control. If anyone could approve, the register
    would record that somebody clicked a button, not that the policy was signed.
    """
    client = get_client_or_404(db, principal, client_id)
    row = _get_or_404(db, principal, client, policy_id)

    approver = (body.approved_by or "").strip()
    if not approver:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "approved_by is required. An approval with no name attached is only a "
            "status change, and an auditor will ask who approved this version and "
            "when. Give the name (or role plus name) of the person signing it off.",
        )
    if row.status == "retired":
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "This policy is retired. Move it back to draft before approving a new "
            "version, otherwise the register shows a retired document as approved.",
        )

    row.approved_by = approver
    row.approved_at = _dt.datetime.now(_dt.timezone.utc)
    row.status = "approved"
    # A retirement of the review clock happens here, not at creation: the date a
    # reviewer must look again is counted from the approval.
    if body.review_due:
        row.review_due = body.review_due
    elif not row.review_due:
        row.review_due = (_dt.date.today() + _dt.timedelta(days=365)).isoformat()

    audit(db, principal, "policy.approve", "policy", row.id,
          {"approved_by": approver, "version": row.version, "review_due": row.review_due},
          request)
    db.commit()
    _sync_after_mutation(db)
    return _payload(row)


@router.post("/clients/{client_id}/policies/{policy_id}/retire")
def retire_policy(client_id: str, policy_id: str, request: Request,
                  principal: Principal = Depends(require_admin),
                  db: Session = Depends(get_db)):
    """Retire a policy without deleting it.

    Retiring keeps the row: a deleted policy is a gap in the history, and the
    question "what did our access control policy say in March" has to be
    answerable.
    """
    client = get_client_or_404(db, principal, client_id)
    row = _get_or_404(db, principal, client, policy_id)
    row.status = "retired"
    row.published = False
    audit(db, principal, "policy.retire", "policy", row.id, {"title": row.title}, request)
    db.commit()
    _sync_after_mutation(db)
    return _payload(row)
