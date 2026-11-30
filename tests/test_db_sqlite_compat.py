"""Compatibility guard for SQLite files created before additive model columns."""

from sqlalchemy import create_engine, inspect, text

from backend.app import db


def test_sqlite_column_guard_adds_missing_columns_and_is_idempotent(monkeypatch):
    legacy = create_engine("sqlite:///:memory:")
    with legacy.begin() as connection:
        connection.execute(text("CREATE TABLE personnel (id TEXT PRIMARY KEY)"))
        connection.execute(text("CREATE TABLE scan_findings (id TEXT PRIMARY KEY, poc TEXT)"))

    monkeypatch.setattr(db, "engine", legacy)
    db._ensure_sqlite_columns()
    db._ensure_sqlite_columns()

    inspector = inspect(legacy)
    personnel = {column["name"] for column in inspector.get_columns("personnel")}
    findings = {column["name"] for column in inspector.get_columns("scan_findings")}
    assert "security_training_at" in personnel
    assert {"evidence", "remediation"}.issubset(findings)

    with legacy.begin() as connection:
        connection.execute(text("INSERT INTO personnel (id) VALUES ('p1')"))
        connection.execute(text("INSERT INTO scan_findings (id, poc) VALUES ('f1', '{}')"))
        personnel_value = connection.execute(
            text("SELECT security_training_at FROM personnel WHERE id='p1'")
        ).scalar_one()
        evidence, remediation = connection.execute(
            text("SELECT evidence, remediation FROM scan_findings WHERE id='f1'")
        ).one()

    assert personnel_value == ""
    assert evidence == "{}"
    assert remediation == ""
    legacy.dispose()
