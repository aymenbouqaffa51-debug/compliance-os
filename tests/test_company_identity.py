"""Company identity must never use demo data in a production container."""

from backend.app import company


def test_compliance_production_overrides_unset_app_env(monkeypatch):
    monkeypatch.delenv("APP_ENV", raising=False)
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    assert company.is_development() is False
    assert company.identity()["COMPANY_NAME"] == ""


def test_explicit_development_environment_keeps_local_defaults(monkeypatch):
    monkeypatch.delenv("COMPLIANCE_ENV", raising=False)
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("COMPANY_NAME", raising=False)
    assert company.is_development() is True
    assert company.identity()["COMPANY_NAME"] == "KratoSsec Dev SARL"
