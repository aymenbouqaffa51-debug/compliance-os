"""Fail-closed configuration checks for declared regional data-residency boundaries.

This validates deployment metadata supplied by infrastructure outputs. It cannot
independently prove a cloud provider's physical location; production operators must
bind these values to signed/cloud-attested deployment outputs and audit them.
"""
from __future__ import annotations

import os
import re
from typing import Mapping


# Boundaries include the operational services that may process personal data, not
# merely the primary database and evidence bucket. A provider's region declaration
# must be sourced from its actual tenant configuration/attestation.
_RESIDENCY_BOUNDARIES = (
    "DATABASE", "EVIDENCE", "BACKUP", "LOG", "QUEUE", "AI_PROCESSING",
    "EMAIL", "SUPPORT", "ANALYTICS", "EDGE", "IDENTITY", "PAYMENT_PROCESSING",
)
_COUNTRY_CODE = re.compile(r"^[A-Z]{2}$")


class ResidencyConfigurationError(RuntimeError):
    """Raised when a required regional boundary is absent or inconsistent."""


def validate_data_residency_config(env: Mapping[str, str] | None = None) -> dict[str, str]:
    values = os.environ if env is None else env
    mode = (values.get("COMPLIANCE_DATA_RESIDENCY_MODE", "off") or "off").strip().lower()
    if mode not in {"off", "required"}:
        raise ResidencyConfigurationError(
            "COMPLIANCE_DATA_RESIDENCY_MODE must be 'off' or 'required'"
        )
    if mode == "off":
        return {"mode": "off", "verified": "false"}

    expected = (values.get("COMPLIANCE_DATA_RESIDENCY_COUNTRY", "") or "").strip().upper()
    if not _COUNTRY_CODE.fullmatch(expected):
        raise ResidencyConfigurationError(
            "COMPLIANCE_DATA_RESIDENCY_COUNTRY must be a two-letter ISO country code"
        )

    missing: list[str] = []
    mismatched: list[str] = []
    reported: dict[str, str] = {}
    for boundary in _RESIDENCY_BOUNDARIES:
        key = "COMPLIANCE_%s_COUNTRY" % boundary
        country = (values.get(key, "") or "").strip().upper()
        if not country:
            missing.append(key)
            continue
        if not _COUNTRY_CODE.fullmatch(country):
            mismatched.append(key)
            continue
        reported[boundary.lower()] = country
        if country != expected:
            mismatched.append(key)

    if missing or mismatched:
        details = []
        if missing:
            details.append("missing: " + ", ".join(missing))
        if mismatched:
            details.append("must equal %s: %s" % (expected, ", ".join(mismatched)))
        raise ResidencyConfigurationError(
            "regional data-residency configuration is incomplete (" + "; ".join(details) + ")"
        )

    return {
        "mode": "required",
        "country": expected,
        "verified": "false",
        "configuration_complete": "true",
        "boundaries": ",".join(sorted(reported)),
        "attestation_required": "true",
    }
