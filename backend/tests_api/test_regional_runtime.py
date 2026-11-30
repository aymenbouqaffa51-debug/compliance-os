import pytest

from app.regional_runtime import (
    ResidencyConfigurationError,
    validate_data_residency_config,
)


def _complete(country="MA"):
    result = {"COMPLIANCE_DATA_RESIDENCY_MODE": "required",
              "COMPLIANCE_DATA_RESIDENCY_COUNTRY": country}
    for boundary in (
        "DATABASE", "EVIDENCE", "BACKUP", "LOG", "QUEUE", "AI_PROCESSING",
        "EMAIL", "SUPPORT", "ANALYTICS", "EDGE", "IDENTITY", "PAYMENT_PROCESSING",
    ):
        result["COMPLIANCE_%s_COUNTRY" % boundary] = country
    return result


def test_residency_off_is_non_blocking():
    assert validate_data_residency_config({})["mode"] == "off"


def test_required_residency_accepts_complete_matching_boundary_declarations():
    result = validate_data_residency_config(_complete())
    assert result["mode"] == "required"
    assert result["country"] == "MA"
    assert result["configuration_complete"] == "true"
    # The config checker does not pretend to independently verify cloud geography.
    assert result["verified"] == "false"
    assert result["attestation_required"] == "true"


def test_required_residency_fails_closed_on_missing_boundary():
    config = _complete()
    del config["COMPLIANCE_BACKUP_COUNTRY"]
    with pytest.raises(ResidencyConfigurationError, match="COMPLIANCE_BACKUP_COUNTRY"):
        validate_data_residency_config(config)


def test_required_residency_fails_closed_on_country_mismatch():
    config = _complete()
    config["COMPLIANCE_AI_PROCESSING_COUNTRY"] = "US"
    with pytest.raises(ResidencyConfigurationError, match="must equal MA"):
        validate_data_residency_config(config)


def test_invalid_residency_mode_is_rejected():
    with pytest.raises(ResidencyConfigurationError, match="must be 'off' or 'required'"):
        validate_data_residency_config({"COMPLIANCE_DATA_RESIDENCY_MODE": "best-effort"})
