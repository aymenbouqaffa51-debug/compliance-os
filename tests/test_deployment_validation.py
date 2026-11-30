"""Deployment validation must refuse to publish incomplete or invented legal facts.

These tests exist because the *behaviour* of the legal page was already correct — it
renders bracketed placeholders instead of inventing an ICE number — but nothing stopped a
production deployment that still had them. The gate is now the missing half, so the tests
concentrate on the ways a gate can be wrong: too permissive, or so eager it fabricates a
value to make itself pass.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "validate_deployment.py"

_spec = importlib.util.spec_from_file_location("validate_deployment", SCRIPT)
assert _spec and _spec.loader
vd = importlib.util.module_from_spec(_spec)
sys.modules["validate_deployment"] = vd
_spec.loader.exec_module(vd)


COMPLETE = {
    "registered_name": "KratoSsec SARL",
    "legal_form": "SARL",
    "share_capital_mad": "100000 MAD",
    "rc_number": "123456",
    "rc_city": "Casablanca",
    "ice": "001234567000089",
    "fiscal_if": "40212345",
    "registered_address": "12 Rue Example, Casablanca 20000",
    "publisher_name": "A. Publisher",
    "publisher_contact": "legal@kratossec.example",
    "dpo_email": "dpo@kratossec.example",
    "hosting_provider": "OVHcloud",
    "data_processing_region": "gra",
    "data_processing_region_source": "signed hosting contract clause 4.2",
    "data_processing_region_confirmed_by": "ops-lead",
    "data_processing_region_confirmed_at": "2026-11-20",
    "legal_review_approved": "true",
    "COMPLIANCE_SMTP_HOST": "smtp.kratossec.ma",
    "COMPLIANCE_SMTP_PORT": "587",
    "COMPLIANCE_SMTP_USER": "mailer",
    "COMPLIANCE_SMTP_PASSWORD": "test-only-placeholder-password",
    "COMPLIANCE_SMTP_FROM": "KratoSsec <no-reply@kratossec.ma>",
    "COMPLIANCE_SMTP_TLS": "true",
    "COMPLIANCE_SMTP_SSL": "false",
    "COMPLIANCE_SMTP_TIMEOUT": "15",
    "COMPLIANCE_PUBLIC_URL": "https://kratossec.ma",
    "PUBLIC_DOMAIN": "kratossec.ma",
    "CADDY_INTERNAL_IP": "172.29.250.10",
    "COMPOSE_NETWORK_SUBNET": "172.29.250.0/24",
    "COMPLIANCE_AV_SCAN_MODE": "required",
    "COMPLIANCE_AV_SCANNER_HOST": "clamd.internal",
    "COMPLIANCE_AV_SCANNER_PORT": "3310",
    "BILLING_PROVIDER": "virement",
    "COMPANY_BANK_NAME": "Example Bank",
    "COMPANY_RIB": "123456789012345678901234",
    "COMPANY_IBAN": "MA64011519000001205000534921",
    "COMPANY_SWIFT": "EXAMPLEM",
}


STRIPE_COMPLETE = {
    **COMPLETE,
    "BILLING_PROVIDER": "hybrid",
    "STRIPE_MERCHANT_COUNTRY": "US",
    "STRIPE_MERCHANT_ELIGIBLE": "true",
    "STRIPE_SECRET_KEY": "sk_live_example",
    "STRIPE_LIVE_READY": "true",
    "STRIPE_WEBHOOK_SECRET": "whsec_example",
    "COMPLIANCE_PUBLIC_ORIGIN": "https://app.example.ma",
}


def test_complete_configuration_passes():
    report = vd.validate(dict(COMPLETE))
    assert report.ok, [f.message for f in report.errors]




def test_hybrid_configuration_requires_genuinely_supported_merchant_country():
    config = dict(STRIPE_COMPLETE)
    config["STRIPE_MERCHANT_COUNTRY"] = "MA"
    report = vd.validate(config)
    assert not report.ok
    assert any(f.key == "STRIPE_MERCHANT_COUNTRY" for f in report.errors)


def test_hybrid_configuration_requires_operator_eligibility_attestation():
    config = dict(STRIPE_COMPLETE)
    config.pop("STRIPE_MERCHANT_ELIGIBLE")
    report = vd.validate(config)
    assert not report.ok
    assert any(f.key == "STRIPE_MERCHANT_ELIGIBLE" for f in report.errors)


def test_hybrid_configuration_requires_valid_public_https_origin():
    config = dict(STRIPE_COMPLETE)
    config["COMPLIANCE_PUBLIC_ORIGIN"] = "https://app.example.ma/path"
    report = vd.validate(config)
    assert not report.ok
    assert any(f.key == "COMPLIANCE_PUBLIC_ORIGIN" for f in report.errors)


def test_valid_hybrid_configuration_passes():
    report = vd.validate(dict(STRIPE_COMPLETE))
    assert report.ok, [f.message for f in report.errors]



def test_production_requires_private_upload_scanner():
    config = dict(COMPLETE)
    config.pop("COMPLIANCE_AV_SCAN_MODE")
    config.pop("COMPLIANCE_AV_SCANNER_HOST")
    report = vd.validate(config)
    assert not report.ok
    missing = {finding.key for finding in report.errors}
    assert "COMPLIANCE_AV_SCAN_MODE" in missing
    assert "COMPLIANCE_AV_SCANNER_HOST" in missing


def test_staging_can_omit_upload_scanner_but_warns():
    config = dict(COMPLETE)
    config.pop("COMPLIANCE_AV_SCAN_MODE")
    config.pop("COMPLIANCE_AV_SCANNER_HOST")
    report = vd.validate(config, staging=True)
    assert report.ok
    assert any(item.key == "COMPLIANCE_AV_SCANNER_HOST" for item in report.warnings)

def test_empty_configuration_fails_and_names_every_field():
    """The operator should get the whole list, not one field per deploy."""
    report = vd.validate({})
    assert not report.ok
    missing = {f.key for f in report.errors}
    for key in vd.REQUIRED_COMPANY_FIELDS:
        assert key in missing, f"{key} was not reported as missing"


@pytest.mark.parametrize("placeholder", [
    "[Registered name]", "<fill>", "", "   ", "TBD", "TODO", "changeme", "N/A", "XXX",
])
def test_placeholders_are_rejected(placeholder):
    config = dict(COMPLETE)
    config["registered_name"] = placeholder
    report = vd.validate(config)
    assert not report.ok
    assert any(f.key == "registered_name" for f in report.errors)


def test_staging_relaxes_identity_but_still_warns():
    report = vd.validate({}, staging=True)
    assert report.ok, "staging must not hard-fail on legal identity"
    assert report.warnings, "staging must still surface what is missing"


def test_legal_review_is_required_in_production():
    """Publication without human counsel review is a claim software cannot verify."""
    config = dict(COMPLETE)
    config.pop("legal_review_approved")
    report = vd.validate(config)
    assert not report.ok
    assert any(f.key == "legal_review_approved" for f in report.errors)


def test_region_present_without_source_is_rejected():
    """
    A region with no recorded source is an inferred fact presented as verified. The brief
    is explicit that an unknown region stays unknown; a stated one must be sourced.
    """
    config = dict(COMPLETE)
    config.pop("data_processing_region_source")
    report = vd.validate(config)
    assert not report.ok
    assert any(f.key == "data_processing_region" for f in report.errors)


def test_region_from_a_default_is_rejected():
    """`eu-west-3` with source 'default' is the exact failure mode named in the brief."""
    config = dict(COMPLETE)
    config["data_processing_region"] = "eu-west-3"
    config["data_processing_region_source"] = "framework default"
    report = vd.validate(config)
    assert not report.ok
    assert any(f.key == "data_processing_region" for f in report.errors)


def test_absent_region_is_a_warning_not_an_error():
    """
    Unknown must be an acceptable state. If a missing region were a hard error, the
    pressure would be to fill it with a default — which is how false facts get published.
    """
    config = dict(COMPLETE)
    for key in ("data_processing_region", "data_processing_region_source"):
        config.pop(key)
    report = vd.validate(config)
    assert report.ok, [f.message for f in report.errors]
    assert any(f.key == "data_processing_region" and f.severity == "warning"
               for f in report.findings)


def test_cloud_region_identifier_is_not_a_country():
    config = dict(COMPLETE)
    config["data_processing_country"] = "eu-west-3"
    report = vd.validate(config)
    assert not report.ok
    assert any(f.key == "data_processing_country" for f in report.errors)


def test_confirmer_without_date_is_inconsistent():
    config = dict(COMPLETE)
    config.pop("data_processing_region_confirmed_at")
    report = vd.validate(config)
    assert not report.ok
    assert any(f.key == "data_processing_region_confirmed_at" for f in report.errors)


def test_validator_never_invents_a_value():
    """
    The single most important property: after a failed validation, no required key has
    acquired a fabricated value. A validator that fills gaps is worse than none.
    """
    config: dict[str, str] = {}
    report = vd.validate(config)
    assert not report.ok
    assert config == {}, "validate() must not mutate the configuration it was given"
    assert report.present == {}, "nothing may be reported as present when nothing was"


def test_cli_exit_codes(tmp_path, monkeypatch, capsys):
    env_file = tmp_path / "deploy.env"
    lines = "\n".join(f"KRATOSSEC_DEPLOY_{k.upper()}={v}" for k, v in {} .items())
    env_file.write_text(lines)

    # Empty config -> exit 1.
    monkeypatch.setattr(sys, "argv", ["v", "--env-file", str(env_file)])
    for key in [k for k in list(__import__("os").environ) if k.startswith("KRATOSSEC_DEPLOY_")]:
        monkeypatch.delenv(key, raising=False)

    # HERMETIC AGAINST THE AMBIENT ENVIRONMENT.
    #
    # `backend/tests_api/conftest.py` pops DATABASE_URL/REDIS_URL at import time so the API
    # suite talks to SQLite. `validate_deployment.main()` merges the env file with
    # `environ.setdefault`, so an ambient COMPLIANCE_CVE_STORE left by another module, and a
    # *missing* DATABASE_URL (which switches the validator into "managed-service mode" and
    # then demands connection strings), both changed this test's outcome depending on which
    # modules happened to run first. The assertions here are about the CLI's exit codes, not
    # about the caller's shell, so the environment they run in is pinned explicitly.
    for key in ("COMPLIANCE_CVE_STORE", "COMPLIANCE_DATA_DIR", "KRATOSSEC_DEPLOY_DATABASE_URL",
                "KRATOSSEC_DEPLOY_REDIS_URL", "KRATOSSEC_DEPLOY_COMPLIANCE_THROTTLE_REDIS_URL"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@db:5432/app")
    monkeypatch.setenv("REDIS_URL", "redis://redis:6379/0")
    monkeypatch.setenv("COMPLIANCE_THROTTLE_REDIS_URL", "redis://redis:6379/1")

    assert vd.main(["--env-file", str(env_file)]) == 1

    # Complete config -> exit 0.
    complete_file = tmp_path / "complete.env"
    complete_file.write_text(
        "\n".join(f"KRATOSSEC_DEPLOY_{k.upper()}={v}" for k, v in COMPLETE.items())
    )
    assert vd.main(["--env-file", str(complete_file)]) == 0


def test_json_output_is_valid_and_shaped(tmp_path, capsys, monkeypatch):
    import json

    # Same hermetic pin as test_cli_exit_codes: an ambient COMPLIANCE_CVE_STORE, or a
    # DATABASE_URL popped by the API suite's conftest, changes whether this config reads as
    # "complete" -- which made the assertion depend on module order rather than on the code.
    monkeypatch.delenv("COMPLIANCE_CVE_STORE", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@db:5432/app")
    monkeypatch.setenv("REDIS_URL", "redis://redis:6379/0")
    monkeypatch.setenv("COMPLIANCE_THROTTLE_REDIS_URL", "redis://redis:6379/1")

    complete_file = tmp_path / "c.env"
    complete_file.write_text(
        "\n".join(f"KRATOSSEC_DEPLOY_{k.upper()}={v}" for k, v in COMPLETE.items())
    )
    rc = vd.main(["--env-file", str(complete_file), "--json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert rc == 0
    assert payload["ok"] is True
    assert payload["environment"] == "production"
    assert payload["errors"] == []


def test_actual_application_environment_names_are_read():
    env = {
        "COMPANY_NAME": "Acme SARL", "COMPANY_LEGAL_FORM": "SARL",
        "COMPANY_CAPITAL_MAD": "100000", "COMPANY_RC": "123",
        "COMPANY_RC_CITY": "Rabat", "COMPANY_ICE": "ICE-123",
        "COMPANY_IF": "IF-123", "COMPANY_ADDRESS": "Rabat, Morocco",
        "PUBLISHER_NAME": "Publisher", "PUBLISHER_CONTACT": "legal@example.test",
        "DPO_EMAIL": "dpo@example.test", "HOSTING_PROVIDER": "Provider",
        "LEGAL_REVIEW_APPROVED": "true",
    }
    config = vd.read_config(env)
    assert config["registered_name"] == "Acme SARL"
    assert config["share_capital_mad"] == "100000"
    assert config["dpo_email"] == "dpo@example.test"
    assert config["hosting_provider"] == "Provider"


def test_explicit_deploy_keys_override_application_aliases():
    config = vd.read_config({
        "COMPANY_NAME": "Alias SARL",
        "KRATOSSEC_DEPLOY_REGISTERED_NAME": "Pinned SARL",
    })
    assert config["registered_name"] == "Pinned SARL"


def test_prefixed_integration_keys_keep_case_for_deployment_aliases():
    config = vd.read_config({
        "KRATOSSEC_DEPLOY_SENTRY_DSN": "https://example.invalid/1",
        "KRATOSSEC_DEPLOY_AZURE_STORAGE_ACCOUNT_URL": "https://example.blob.core.windows.net/",
        "KRATOSSEC_DEPLOY_DD_API_KEY": "test-only-value",
    })
    assert config["SENTRY_DSN"] == "https://example.invalid/1"
    assert config["AZURE_STORAGE_ACCOUNT_URL"] == "https://example.blob.core.windows.net/"
    assert config["DD_API_KEY"] == "test-only-value"


def test_public_footers_use_server_supplied_company_identity_without_public_env_leaks():
    root = pathlib.Path(__file__).resolve().parents[1]
    home_page = (root / "frontend/app/page.tsx").read_text()
    home_client = (root / "frontend/app/LandingPageClient.tsx").read_text()
    legal_page = (root / "frontend/app/legal/page.tsx").read_text()
    legal_client = (root / "frontend/app/legal/LegalClient.tsx").read_text()
    identity_reader = (root / "frontend/lib/company-identity.ts").read_text()
    footer = (root / "frontend/components/MarketingFooter.tsx").read_text()
    assert "readCompanyIdentity()" in home_page and "readCompanyIdentity()" in legal_page
    assert "process.env[name]" in identity_reader and 'env("COMPANY_NAME"' in identity_reader
    assert "legalIdentity={legalIdentity}" in home_client
    assert "legalIdentity={identity}" in legal_client
    assert "legalIdentity.dpo_email" in footer
    assert "legalIdentity.publisher_contact" in footer
    assert "NEXT_PUBLIC_COMPANY" not in home_page + home_client + legal_page + legal_client + identity_reader + footer


def test_azure_blob_requires_container_sdk_extra_and_workload_identity():
    config = dict(COMPLETE)
    config["AZURE_STORAGE_ACCOUNT_URL"] = "https://kratossec.blob.core.windows.net"
    report = vd.validate(config)
    errors = {f.key for f in report.errors}
    assert {"AZURE_STORAGE_CONTAINER", "INSTALL_AZURE_EXTRAS", "AZURE_CLIENT_ID"} <= errors
    config.update({"AZURE_STORAGE_CONTAINER":"kratossec-evidence-backups",
                   "INSTALL_AZURE_EXTRAS":"1", "AZURE_CLIENT_ID":"00000000-0000-0000-0000-000000000001"})
    assert vd.validate(config).ok


@pytest.mark.parametrize(("key", "value", "expected"), [
    ("COMPLIANCE_SMTP_HOST", "", "COMPLIANCE_SMTP_HOST"),
    ("COMPLIANCE_SMTP_FROM", "ops@localhost", "COMPLIANCE_SMTP_FROM"),
    ("COMPLIANCE_SMTP_PORT", "70000", "COMPLIANCE_SMTP_PORT"),
    ("COMPLIANCE_SMTP_TLS", "false", "COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL"),
    ("COMPLIANCE_PUBLIC_URL", "http://kratossec.ma", "COMPLIANCE_PUBLIC_URL"),
    ("CADDY_INTERNAL_IP", "10.0.0.5", "CADDY_INTERNAL_IP/COMPOSE_NETWORK_SUBNET"),
])
def test_production_runtime_configuration_fails_closed(key, value, expected):
    config = dict(COMPLETE)
    config[key] = value
    report = vd.validate(config)
    assert not report.ok
    assert any(f.key == expected for f in report.errors), [f.key for f in report.errors]


def test_implicit_tls_default_is_valid_for_port_465():
    config = dict(COMPLETE)
    config.update({"COMPLIANCE_SMTP_PORT": "465", "COMPLIANCE_SMTP_TLS": "false",
                   "COMPLIANCE_SMTP_SSL": "true"})
    report = vd.validate(config)
    assert report.ok, [f.message for f in report.errors]


def test_smtp_auth_must_be_a_pair():
    config = dict(COMPLETE)
    config.pop("COMPLIANCE_SMTP_PASSWORD")
    report = vd.validate(config)
    assert not report.ok
    assert any("COMPLIANCE_SMTP_USER/COMPLIANCE_SMTP_PASSWORD" == f.key for f in report.errors)


def test_production_rejects_an_iban_with_a_bad_mod97_checksum():
    config = dict(COMPLETE)
    config["COMPANY_IBAN"] = "MA64011519000001205000534922"
    report = vd.validate(config)
    assert not report.ok
    assert any(f.key == "COMPANY_IBAN" and "checksum" in f.message.lower() for f in report.errors)


def test_production_accepts_valid_moroccan_iban_checksum():
    report = vd.validate(dict(COMPLETE))
    assert report.ok, [f.message for f in report.errors]


def test_smtp_port_465_requires_implicit_tls():
    config = dict(COMPLETE, COMPLIANCE_SMTP_PORT="465",
                  COMPLIANCE_SMTP_TLS="true", COMPLIANCE_SMTP_SSL="false")
    report = vd.validate(config)
    assert any(f.key == "COMPLIANCE_SMTP_PORT/COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL"
               for f in report.errors)


def test_smtp_port_587_requires_starttls():
    config = dict(COMPLETE, COMPLIANCE_SMTP_PORT="587",
                  COMPLIANCE_SMTP_TLS="false", COMPLIANCE_SMTP_SSL="true")
    report = vd.validate(config)
    assert any(f.key == "COMPLIANCE_SMTP_PORT/COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL"
               for f in report.errors)
