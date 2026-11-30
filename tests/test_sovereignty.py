"""WS6: sovereignty posture, auditor engagement metadata, and release versioning.

THE INVARIANT UNDER TEST
------------------------
An UNKNOWN posture value must never be counted as verified. A SQLite deployment with no
compliance region configured cannot claim "all checks green" -- that is the flattering-claim
bug this suite pins.
"""
from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
for entry in (str(ROOT), str(ROOT / "backend")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from compliance_os import sovereignty as S  # noqa: E402


# ------------------------------------------------------------- honest scoring
def test_unknown_dimensions_are_never_counted_as_verified():
    """The exact regression: SQLite + no region must NOT report all-green."""
    out = S.build_sovereignty_posture(db=None, models=None)
    assert out["all_verified"] is False, "unknown posture must not be claimed as verified"
    assert "data_residency" in out["unknown_checks"]
    assert out["verified_checks"] < out["total_checks"]
    assert out["failed_checks"] == []


def test_a_broken_audit_chain_is_a_failure_not_an_unknown():
    out = S.build_sovereignty_posture(
        db=None, models=None, audit_chain={"ok": False, "records": 3, "broken_at": 1})
    assert out["audit_chain"]["continuity"] == "broken"
    assert "audit_chain" in out["failed_checks"]
    assert out["all_verified"] is False


def test_every_dimension_appears_in_the_detail_list():
    out = S.build_sovereignty_posture(db=None, models=None)
    names = {d["check"] for d in out["verification_detail"]}
    assert names == {"postgres_rls", "audit_chain", "data_residency",
                     "procurement_documents"}
    for row in out["verification_detail"]:
        assert row["status"] in ("verified", "failed", "unknown")


def test_residency_compliance_requires_both_values(monkeypatch):
    monkeypatch.delenv("COMPLIANCE_REGION", raising=False)
    monkeypatch.delenv("COMPLIANCE_REGION_REQUIRED", raising=False)
    out = S.build_sovereignty_posture(db=None, models=None)
    assert out["data_residency"]["compliant"] is None

    monkeypatch.setenv("COMPLIANCE_REGION", "ma-casablanca-1")
    monkeypatch.setenv("COMPLIANCE_REGION_REQUIRED", "ma-casablanca-1")
    out = S.build_sovereignty_posture(db=None, models=None)
    assert out["data_residency"]["compliant"] is True

    monkeypatch.setenv("COMPLIANCE_REGION_REQUIRED", "eu-west-1")
    out = S.build_sovereignty_posture(db=None, models=None)
    assert out["data_residency"]["compliant"] is False
    assert "data_residency" in out["failed_checks"]


def test_unset_flags_are_unknown_not_off(monkeypatch):
    monkeypatch.delenv("CLAMAV_ENABLED", raising=False)
    out = S.build_sovereignty_posture(db=None, models=None)
    assert out["platform_controls"]["clamav_malware_gate"] is None

    monkeypatch.setenv("CLAMAV_ENABLED", "1")
    out = S.build_sovereignty_posture(db=None, models=None)
    assert out["platform_controls"]["clamav_malware_gate"] is True


def test_both_procurement_documents_ship():
    out = S.build_sovereignty_posture(db=None, models=None)
    docs = {d["key"]: d for d in out["procurement_documents"]}
    assert docs["cndp_declaration"]["available"] is True
    assert docs["dpa"]["available"] is True
    assert docs["cndp_declaration"]["bytes"] > 0


def test_rls_is_reported_unsupported_on_sqlite_rather_than_zero():
    """SQLite has no RLS; claiming "0 policies" would look like a configuration error."""
    out = S.build_sovereignty_posture(db=None, models=None)
    assert out["postgres_rls"]["supported"] is False
    assert out["postgres_rls"]["policies"] is None
    assert out["postgres_rls"]["reason"]


# ------------------------------------------------------------------- wiring
def test_endpoint_is_at_the_documented_path():
    from app.main import app

    paths = {r.path for r in app.routes}
    assert "/api/system/sovereignty-posture" in paths
    assert "/api/auditor/observation-window" in paths


def test_release_version_is_20():
    from app.main import APP_VERSION

    assert APP_VERSION == "20.0.0"
    package = (ROOT / "frontend/package.json").read_text()
    assert '"version": "20.0.0"' in package
    pyproject = (ROOT / "pyproject.toml").read_text()
    assert 'version = "20.0.0"' in pyproject
