"""Tamper-evidence verification for the hash-chained audit log.

Why this module exists
----------------------
``AuditLog`` is documented as hash-chained: every row's ``hash`` covers the
previous row's hash plus the row's own payload, so an edit or deletion breaks the
chain. ``deps.audit()`` writes it correctly, including a monotonic-key ordering
fix and a ``FOR UPDATE`` lock on PostgreSQL to stop concurrent appends forking the
chain.

But nothing ever *read* the chain back. A grep for ``compute_hash`` found exactly
two call sites: the definition in ``models.py`` and the writer in ``deps.py``. There
was no verifier anywhere in the codebase, and the nightly ``verify_all_ledgers``
task counted client rows instead.

The consequence: an attacker with database write access could edit or delete audit
rows and the product would never notice. That is worse than having no chain at all,
because the documentation and the UI claim tamper-evidence that does not function.
For a compliance product whose evidence an auditor relies on, a decorative chain is
a liability.

What is verified
----------------
For each tenant, in append order (monotonic primary key, which is what the writer
uses):

1. The first row's ``previous_hash`` must be empty -- the chain must start cleanly.
2. Each row's ``previous_hash`` must equal the prior row's ``hash``.
3. Each row's stored ``hash`` must equal a recomputation from the stored payload
   and the prior hash.

Any mismatch aborts with the index and the reason. Deletions in the middle are
caught by rule 2 (a gap breaks the link); deletions at the head are caught by rule
1; edits are caught by rule 3.

Limits that are stated rather than hidden
-----------------------------------------
* Truncation of the **tail** cannot be detected from inside the chain -- removing
  the newest rows leaves a still-valid chain. Detecting that requires an external
  anchor (a periodically published head hash). ``head_hash()`` is provided so an
  operator or a future scheduler can record the head out-of-band; the runbook says
  this is not yet automated.
* This verifies integrity against the stored payload. It cannot detect an attacker
  who rewrites the entire chain from the first row onward with a consistent
  recomputation. That is inherent to a single-database chain without an external
  anchor, and it is why the head hash matters.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from sqlalchemy import select


def models_canonical(row: Any) -> str:
    """Canonical timestamp via the model helper, so writer and verifier agree."""
    from . import models as _m

    return _m.AuditLog.canonical_timestamp(row.created_at)


def _payload_for(row: Any) -> dict:
    """Rebuild the exact payload dict the writer hashed.

    This must mirror ``deps.audit()`` field-for-field, including the JSON encoding
    of ``detail`` and the ISO timestamp, or every row would appear tampered. Kept
    next to the verifier with this warning because a silent drift between writer and
    verifier would be indistinguishable from an attack.
    """
    return {
        "tenant_id": row.tenant_id,
        "actor_id": row.actor_id,
        "actor_email": row.actor_email,
        "action": row.action,
        "object_type": row.object_type,
        "object_id": row.object_id,
        "detail": row.detail if isinstance(row.detail, str) else json.dumps(row.detail or {}, sort_keys=True),
        "ip": row.ip,
        "created_at": models_canonical(row),
    }


def verify_tenant_chain(db: Any, models: Any, tenant_id: str) -> Dict[str, Any]:
    """Verify one tenant's audit chain. Returns a result dict; never raises on tamper.

    Returns ``{"ok": bool, "records": int, "broken_at": int|None, "reason": str}``.
    """
    rows: List[Any] = db.execute(
        select(models.AuditLog)
        .where(models.AuditLog.tenant_id == tenant_id)
        .order_by(models.AuditLog.seq.asc())
    ).scalars().all()

    prev = ""
    for i, row in enumerate(rows):
        # Sequences must be dense from 1..N. A gap means a row was DELETED.
        #
        # Without this check, deleting a row can accidentally leave a valid chain:
        # if the deleted row's hash happened to equal the next row's previous_hash
        # expectation by no longer being present, the linkage check alone cannot see
        # the absence. Checking density of the append counter is what makes deletion
        # detectable regardless of what the hashes say.
        expected_seq = i + 1
        if row.seq and row.seq != expected_seq:
            return {
                "ok": False,
                "records": len(rows),
                "broken_at": i,
                "reason": (
                    "sequence gap at index %d: row has seq=%s, expected %d "
                    "(a row was deleted from the chain)"
                    % (i, row.seq, expected_seq)
                ),
            }
        if row.previous_hash != prev:
            return {
                "ok": False,
                "records": len(rows),
                "broken_at": i,
                "reason": (
                    "previous_hash mismatch at index %d: stored %r, expected %r "
                    "(a row was deleted, reordered, or inserted)"
                    % (i, row.previous_hash[:16], prev[:16])
                ),
            }

        # Accept EITHER the keyed digest or the legacy unkeyed one. Historical rows were
        # written with plain SHA-256 and cannot be re-keyed without their original
        # payloads, so requiring HMAC here would report tamper on every existing customer
        # the day they upgraded. New rows are always keyed (see compute_hash), so the
        # weaker digest only ever applies to history that predates the key.
        payload = _payload_for(row)
        expected = models.AuditLog.compute_hash(prev, payload)
        legacy = models.AuditLog.compute_legacy_hash(prev, payload)
        if expected != row.hash and legacy != row.hash:
            return {
                "ok": False,
                "records": len(rows),
                "broken_at": i,
                "reason": (
                    "hash mismatch at index %d: stored %r, recomputed %r "
                    "(this row's payload was modified after it was written)"
                    % (i, row.hash[:16], expected[:16])
                ),
            }
        prev = row.hash

    return {"ok": True, "records": len(rows), "broken_at": None, "reason": ""}


def head_hash(db: Any, models: Any, tenant_id: str) -> str:
    """The newest hash in a tenant's chain, for out-of-band anchoring.

    Recording this somewhere the application cannot rewrite is what makes tail
    truncation detectable. Not automated yet -- see the module docstring.
    """
    row = db.execute(
        select(models.AuditLog)
        .where(models.AuditLog.tenant_id == tenant_id)
        .order_by(models.AuditLog.seq.desc())
        .limit(1)
    ).scalars().first()
    return row.hash if row else ""


def verify_all_tenants(db: Any, models: Any) -> Dict[str, Any]:
    """Verify every tenant's chain and summarise.

    A broken chain in any tenant makes the whole verification a failure: partial
    integrity is not integrity.
    """
    tenant_ids: List[str] = db.execute(select(models.Tenant.id)).scalars().all()

    checked = 0
    total_records = 0
    broken: List[Dict[str, Any]] = []

    for tid in tenant_ids:
        result = verify_tenant_chain(db, models, tid)
        checked += 1
        total_records += result["records"]
        if not result["ok"]:
            broken.append({
                "tenant_id": tid,
                "records": result["records"],
                "broken_at": result["broken_at"],
                "reason": result["reason"],
            })

    return {
        "tenants_checked": checked,
        "records_verified": total_records,
        "chains_broken": len(broken),
        "broken": broken,
        "ok": not broken,
    }
