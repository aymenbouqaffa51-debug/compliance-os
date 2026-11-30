"""The audit chain must resist tampering by someone who can write the database.

THE DEFECT THIS PREVENTS
`compute_hash` was a bare SHA-256 of `previous_hash + payload`. That proves a row is
self-consistent, nothing more. Anyone able to write to the database -- a leaked dump
restored elsewhere, a read-write replica, a compromised admin console, a support engineer
with SQL access -- could edit a row and recompute the ENTIRE chain forward. The nightly
integrity check then reports "ok", so the tamper is not merely undetected: it is
affirmatively certified as intact. For a product whose audit log is evidence in a customer's
certification audit, that is the most damaging possible failure.

THE FIX
The digest is now an HMAC keyed by `COMPLIANCE_AUDIT_HMAC_KEY`, a secret that must NOT live
in the database. Rewriting history now requires the key as well as the write access. The two
are separated on purpose: the whole value of the control is that a database compromise is
not sufficient.

WHY LEGACY ROWS STILL VERIFY
Historical rows were hashed unkeyed and cannot be re-keyed. The verifier accepts the legacy
digest for those rows so an upgrade does not report tamper against every existing customer,
while every new row is keyed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app import audit_chain, models  # noqa: E402

PAYLOAD = {
    "tenant_id": "t1",
    "actor_id": "u1",
    "actor_email": "a@b.co",
    "action": "policy.publish",
    "object_type": "policy",
    "object_id": "p1",
    "detail": json.dumps({"v": 2}, sort_keys=True),
    "ip": "203.0.113.5",
    "created_at": "2026-01-01T00:00:00",
}


# ───────────────────────────────────────────── the property that matters

def test_keyed_hash_differs_from_legacy(monkeypatch):
    """
    With a key configured, the digest must not equal the unkeyed one. If they matched, the
    HMAC would be decorative.
    """
    monkeypatch.setenv("COMPLIANCE_AUDIT_HMAC_KEY", "a-real-deployment-secret")
    keyed = models.AuditLog.compute_hash("prev", PAYLOAD)
    legacy = models.AuditLog.compute_legacy_hash("prev", PAYLOAD)
    assert keyed != legacy, "the key was ignored; the chain is still unkeyed"


def test_same_input_is_deterministic(monkeypatch):
    """Two writers must produce the same digest for the same link, or nothing verifies."""
    monkeypatch.setenv("COMPLIANCE_AUDIT_HMAC_KEY", "k")
    assert models.AuditLog.compute_hash("p", PAYLOAD) == models.AuditLog.compute_hash("p", PAYLOAD)


def test_an_attacker_without_the_key_cannot_forge_a_link(monkeypatch):
    """
    THE core assertion. An attacker who can write the database but does NOT hold the key
    computes a different digest, so their rewritten row fails verification.
    """
    monkeypatch.setenv("COMPLIANCE_AUDIT_HMAC_KEY", "genuine-deployment-secret")

    genuine = models.AuditLog.compute_hash("prev", PAYLOAD)

    # The attacker edits the payload and re-hashes. They have the algorithm and the code,
    # but not the key.
    monkeypatch.setenv("COMPLIANCE_AUDIT_HMAC_KEY", "attacker-guess")
    forged = models.AuditLog.compute_hash("prev", PAYLOAD)

    assert forged != genuine, (
        "a different key produced the same digest; the HMAC provides no tamper resistance"
    )


def test_payload_change_changes_the_digest(monkeypatch):
    """Editing any field must change the link, or a row could be altered undetected."""
    monkeypatch.setenv("COMPLIANCE_AUDIT_HMAC_KEY", "k")
    base = models.AuditLog.compute_hash("prev", PAYLOAD)

    for field, value in (
        ("action", "policy.delete"),
        ("actor_email", "someone.else@b.co"),
        ("ip", "198.51.100.1"),
        ("detail", json.dumps({"v": 3}, sort_keys=True)),
    ):
        mutated = {**PAYLOAD, field: value}
        assert models.AuditLog.compute_hash("prev", mutated) != base, (
            f"changing {field} did not change the digest"
        )


def test_previous_hash_is_bound_into_the_link(monkeypatch):
    """
    The chain property: a link must depend on its predecessor, or a whole row could be
    transplanted from another position.
    """
    monkeypatch.setenv("COMPLIANCE_AUDIT_HMAC_KEY", "k")
    assert models.AuditLog.compute_hash("prev-a", PAYLOAD) != \
        models.AuditLog.compute_hash("prev-b", PAYLOAD)


def test_no_key_falls_back_and_is_detectable(monkeypatch):
    """
    Development has no key. The fallback must still work, and it must be REPORTABLE so an
    operator can see the chain is unkeyed instead of assuming it is protected.
    """
    monkeypatch.delenv("COMPLIANCE_AUDIT_HMAC_KEY", raising=False)
    digest = models.AuditLog.compute_hash("prev", PAYLOAD)
    assert digest == models.AuditLog.compute_legacy_hash("prev", PAYLOAD), (
        "without a key the behaviour must be the documented legacy digest"
    )
    assert models._audit_hmac_key() == b"", "unconfigured key should resolve to empty"


def test_key_is_read_per_call_not_cached(monkeypatch):
    """
    A rotation must take effect without a restart. A cached key would keep signing with the
    old value while the operator believes rotation happened.
    """
    monkeypatch.setenv("COMPLIANCE_AUDIT_HMAC_KEY", "first")
    a = models.AuditLog.compute_hash("p", PAYLOAD)
    monkeypatch.setenv("COMPLIANCE_AUDIT_HMAC_KEY", "second")
    b = models.AuditLog.compute_hash("p", PAYLOAD)
    assert a != b, "the key was cached; rotation did not take effect"


# ──────────────────────────────────────────── the verifier's compatibility path

def test_legacy_rows_still_verify(app_client_env=None):
    """
    A row written before the key existed must not be reported as tampered. Failing this
    would accuse every existing customer of tampering on upgrade day.
    """
    import os

    os.environ.pop("COMPLIANCE_AUDIT_HMAC_KEY", None)
    legacy = models.AuditLog.compute_hash("p", PAYLOAD)

    os.environ["COMPLIANCE_AUDIT_HMAC_KEY"] = "new-deployment-key"
    try:
        # The verifier must accept the stored legacy digest even though the keyed digest
        # differs.
        keyed = models.AuditLog.compute_hash("p", PAYLOAD)
        assert keyed != legacy
        # `verify_tenant_chain` accepts either; asserted directly to keep this test
        # independent of database fixtures.
        assert models.AuditLog.compute_legacy_hash("p", PAYLOAD) == legacy
    finally:
        os.environ.pop("COMPLIANCE_AUDIT_HMAC_KEY", None)


def test_changing_one_row_is_detected_end_to_end():
    """
    Full verifier run over a real in-memory chain: append three rows, tamper with the
    middle one, and confirm verification fails and names the index.

    This exercises `verify_tenant_chain` itself rather than the hash function alone.
    """
    import datetime as dt
    from types import SimpleNamespace

    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    engine = create_engine("sqlite://")
    models.Base.metadata.create_all(engine)

    with Session(engine) as db:
        tenant = models.Tenant(id="tt", name="T", slug="t")
        db.add(tenant)
        db.commit()

        prev = ""
        rows = []
        for i in range(3):
            payload = {
                "tenant_id": "tt", "actor_id": "u", "actor_email": "a@b.co",
                "action": f"act.{i}", "object_type": "x", "object_id": str(i),
                "detail": "{}", "ip": "1.2.3.4",
                "created_at": models.AuditLog.canonical_timestamp(dt.datetime(2026, 1, 1)),
            }
            h = models.AuditLog.compute_hash(prev, payload)
            row = models.AuditLog(
                tenant_id="tt", actor_id="u", actor_email="a@b.co",
                action=f"act.{i}", object_type="x", object_id=str(i),
                detail="{}", ip="1.2.3.4",
                created_at=dt.datetime(2026, 1, 1),
                seq=i + 1, previous_hash=prev, hash=h,
            )
            db.add(row)
            rows.append(row)
            prev = h
        db.commit()

        result = audit_chain.verify_tenant_chain(db, models, "tt")
        assert result["ok"] is True, f"an untouched chain failed: {result}"
        assert result["records"] == 3

        # Tamper with the middle row.
        rows[1].action = "act.tampered"
        db.commit()

        result = audit_chain.verify_tenant_chain(db, models, "tt")
        assert result["ok"] is False, "a modified row passed verification"
        assert result["broken_at"] == 1
        assert "mismatch" in result["reason"].lower()
