"""Audit-chain tamper evidence.

These tests exist because the chain was written but never verified. A hash chain
that nothing reads is decoration, and worse than no chain at all: it makes the
product's tamper-evidence claim false while looking implemented.

Each test performs a real attack against a real SQLite database -- edit a row,
delete a row, rewrite a row's hash -- and asserts the verifier notices. Negative
control included: an untouched chain must verify clean, or the verifier is useless
(everything would look broken and operators would ignore it).
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, delete, select, update
from sqlalchemy.orm import sessionmaker

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app import audit_chain  # noqa: E402
from app import models  # noqa: E402


@pytest.fixture()
def db():
    """An isolated in-memory database with the real schema."""
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, future=True
    )
    models.Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, future=True)
    session = Session()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _tenant(db, name="t"):
    t = models.Tenant(id=uuid.uuid4().hex[:32], name=name, slug="%s-%s" % (name, uuid.uuid4().hex[:6]))
    db.add(t)
    db.flush()
    return t.id


def _append(db, tenant_id, action, prev=""):
    """Append one audit row using the production writer.

    Deliberately NOT a hand-rolled copy: an earlier version of this test built its
    own payload and timestamp, which meant it validated my reconstruction instead of
    the application's behaviour -- and it masked the real bug, where the writer
    hashed a timestamp it never stored.
    """
    from app.deps import audit

    audit(db, None, action, object_type="client", object_id="c1",
          detail={}, tenant_id=tenant_id)
    db.flush()

    row = db.execute(
        select(models.AuditLog)
        .where(models.AuditLog.tenant_id == tenant_id)
        .order_by(models.AuditLog.id.desc())
        .limit(1)
    ).scalars().first()
    return row.hash


def _chain(db, tenant_id, n=4):
    for i in range(n):
        _append(db, tenant_id, "action.%d" % i)
    db.commit()
    # Read the tail back rather than trusting the loop variable: head_hash queries
    # the database, so the assertion is only meaningful against persisted state.
    row = db.execute(
        select(models.AuditLog)
        .where(models.AuditLog.tenant_id == tenant_id)
        .order_by(models.AuditLog.seq.desc())
        .limit(1)
    ).scalars().first()
    return row.hash if row else ""


class TestCleanChainVerifies:
    def test_untouched_chain_passes(self, db):
        """Negative control. Without this, a verifier that always fails would look
        like it was catching everything."""
        tid = _tenant(db)
        _chain(db, tid, 5)

        result = audit_chain.verify_tenant_chain(db, models, tid)
        assert result["ok"] is True, result["reason"]
        assert result["records"] == 5

    def test_empty_tenant_passes(self, db):
        tid = _tenant(db)
        result = audit_chain.verify_tenant_chain(db, models, tid)
        assert result["ok"] is True
        assert result["records"] == 0


class TestTamperIsDetected:
    def test_edited_payload_breaks_the_chain(self, db):
        """The core attack: someone changes what an audit row says."""
        tid = _tenant(db)
        _chain(db, tid, 4)

        rows = db.execute(
            select(models.AuditLog).where(models.AuditLog.tenant_id == tid)
            .order_by(models.AuditLog.seq.asc())
        ).scalars().all()
        victim = rows[2]
        victim.action = "action.2.forged"
        db.commit()

        result = audit_chain.verify_tenant_chain(db, models, tid)
        assert result["ok"] is False
        assert result["broken_at"] is not None
        assert "hash mismatch" in result["reason"]

    def test_deleted_middle_row_breaks_the_chain(self, db):
        """Deleting a row must not leave a silently valid shorter chain."""
        tid = _tenant(db)
        _chain(db, tid, 4)

        rows = db.execute(
            select(models.AuditLog).where(models.AuditLog.tenant_id == tid)
            .order_by(models.AuditLog.seq.asc())
        ).scalars().all()
        db.execute(delete(models.AuditLog).where(models.AuditLog.id == rows[1].id))
        db.commit()

        result = audit_chain.verify_tenant_chain(db, models, tid)
        assert result["ok"] is False
        # Either mechanism is acceptable; both prove the row is gone. The exact
        # index depends on where the gap lands, so it is not asserted.
        assert ("sequence gap" in result["reason"]
                or "previous_hash mismatch" in result["reason"]), result["reason"]
        assert result["broken_at"] is not None

    def test_deleted_first_row_breaks_the_chain(self, db):
        """Removing the head leaves a non-empty first row with a non-empty
        previous_hash, which must be rejected."""
        tid = _tenant(db)
        _chain(db, tid, 3)

        rows = db.execute(
            select(models.AuditLog).where(models.AuditLog.tenant_id == tid)
            .order_by(models.AuditLog.seq.asc())
        ).scalars().all()
        db.execute(delete(models.AuditLog).where(models.AuditLog.id == rows[0].id))
        db.commit()

        result = audit_chain.verify_tenant_chain(db, models, tid)
        assert result["ok"] is False
        assert result["broken_at"] is not None
        assert ("sequence gap" in result["reason"]
                or "previous_hash mismatch" in result["reason"]), result["reason"]

    def test_forged_hash_without_payload_change_is_detected(self, db):
        """An attacker who rewrites the hash but not the payload must also fail,
        because the stored hash will not match a recomputation."""
        tid = _tenant(db)
        _chain(db, tid, 3)

        rows = db.execute(
            select(models.AuditLog).where(models.AuditLog.tenant_id == tid)
            .order_by(models.AuditLog.seq.asc())
        ).scalars().all()
        db.execute(
            update(models.AuditLog)
            .where(models.AuditLog.id == rows[1].id)
            .values(hash="0" * 64)
        )
        db.commit()

        result = audit_chain.verify_tenant_chain(db, models, tid)
        assert result["ok"] is False


class TestTenantScoping:
    def test_one_broken_chain_fails_the_whole_verification(self, db):
        """Partial integrity is not integrity. verify_all_tenants must not report
        success because most tenants were fine."""
        good = _tenant(db, "good")
        bad = _tenant(db, "bad")
        _chain(db, good, 3)
        _chain(db, bad, 3)

        rows = db.execute(
            select(models.AuditLog).where(models.AuditLog.tenant_id == bad)
            .order_by(models.AuditLog.seq.asc())
        ).scalars().all()
        rows[1].action = "tampered"
        db.commit()

        summary = audit_chain.verify_all_tenants(db, models)
        assert summary["ok"] is False
        assert summary["chains_broken"] == 1
        assert summary["broken"][0]["tenant_id"] == bad

    def test_all_clean_tenants_pass(self, db):
        for name in ("a", "b", "c"):
            _chain(db, _tenant(db, name), 2)
        summary = audit_chain.verify_all_tenants(db, models)
        assert summary["ok"] is True
        assert summary["tenants_checked"] == 3
        assert summary["records_verified"] == 6


class TestHeadHashForAnchoring:
    def test_head_hash_is_the_newest_link(self, db):
        """Tail truncation cannot be detected from inside the chain, so the head
        hash must be available to record out-of-band."""
        tid = _tenant(db)
        last = _chain(db, tid, 3)
        assert audit_chain.head_hash(db, models, tid) == last

    def test_head_hash_empty_for_no_records(self, db):
        tid = _tenant(db)
        assert audit_chain.head_hash(db, models, tid) == ""
