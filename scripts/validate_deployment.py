#!/usr/bin/env python3
"""Pre-launch deployment validation.

WHY THIS EXISTS
The legal pages deliberately render bracketed placeholders rather than inventing an ICE
number or a share capital. That is correct behaviour and must not change. What was
missing is the other half: nothing stopped a production deployment that still had those
placeholders, no hosting facts, or an inferred region from going live to customers.

This script is that gate. It is deliberately a *separate* executable rather than an
import-time assertion, because a build should still succeed for staging; it is the
release step that must refuse.

WHAT IT WILL NOT DO
It never supplies a value. A validator that defaults `hosting_region` to "eu-west-3" would
manufacture exactly the false fact the brief forbids. Unset means unset, and the exit code
says so.

Usage:
    python scripts/validate_deployment.py                # human-readable
    python scripts/validate_deployment.py --json         # machine-readable
    python scripts/validate_deployment.py --staging      # relax legal-identity checks

Exit codes:
    0  every required fact is present
    1  at least one required fact is missing
    2  the configuration is internally inconsistent
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
from urllib.parse import urlsplit

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from compliance_os.payment_countries import STRIPE_DIRECT_ACCOUNT_COUNTRIES  # noqa: E402
from dataclasses import dataclass, field
from typing import Dict, List, Optional

# Legal identity of the publishing entity. All are required before a public launch.
# The names match the keys in frontend/app/legal/page.tsx so a reviewer can compare them
# by eye rather than through a mapping table that can itself drift.
REQUIRED_COMPANY_FIELDS = (
    "registered_name",
    "legal_form",
    "share_capital_mad",
    "rc_number",
    "rc_city",
    "ice",
    "fiscal_if",
    "registered_address",
    "publisher_name",
    "publisher_contact",
    "dpo_email",
)

# Deployment facts that must always be present. Only the provider is unconditional.
# The region-provenance fields are deliberately NOT here: a region may legitimately be
# unknown, and requiring its source unconditionally would force an operator to invent
# one. They are enforced conditionally, in validate(), only when a region is stated.
REQUIRED_DEPLOYMENT_FIELDS = (
    "hosting_provider",
)

# A value that looks like an unfilled template. Any of these in a required field means the
# deployment is still a draft, whatever the operator intended.
PLACEHOLDER_PATTERNS = (
    re.compile(r"^\[.*\]$"),          # [Registered name]
    re.compile(r"^<.*>$"),            # <fill me>
    re.compile(r"^\s*$"),             # empty / whitespace
    re.compile(r"^(tbd|todo|changeme|placeholder|example|n/?a)$", re.I),
    re.compile(r"xxx", re.I),         # document-style redaction
)

# A region that is merely the common default is not evidence of where data is processed.
SUSPECT_REGION_DEFAULTS = {
    "eu-west-3", "eu-west-1", "us-east-1", "us-west-2", "eu-central-1",
}

ENV_PREFIX = "KRATOSSEC_DEPLOY_"


@dataclass
class Finding:
    key: str
    severity: str          # "error" | "warning"
    message: str


@dataclass
class Report:
    environment: str
    findings: List[Finding] = field(default_factory=list)
    present: Dict[str, str] = field(default_factory=dict)

    @property
    def errors(self) -> List[Finding]:
        return [f for f in self.findings if f.severity == "error"]

    @property
    def warnings(self) -> List[Finding]:
        return [f for f in self.findings if f.severity == "warning"]

    @property
    def ok(self) -> bool:
        return not self.errors


def is_placeholder(value: Optional[str]) -> bool:
    """True when a value carries no real information."""
    if value is None:
        return True
    text = value.strip()
    if not text:
        return True
    return any(p.search(text) for p in PLACEHOLDER_PATTERNS)


def read_config(environ: Dict[str, str]) -> Dict[str, str]:
    """Collect deployment facts from the environment without inventing defaults.

    Explicit KRATOSSEC_DEPLOY_* values take precedence. The aliases mirror the actual
    server-side names consumed by frontend/app/legal/page.tsx and the compose file, so
    validating a sourced .env.prod validates the values the application will render.
    """
    out: Dict[str, str] = {}
    uppercase_env_keys = {
        "COMPLIANCE_SMTP_HOST", "COMPLIANCE_SMTP_PORT", "COMPLIANCE_SMTP_USER",
        "COMPLIANCE_SMTP_PASSWORD", "COMPLIANCE_SMTP_FROM", "COMPLIANCE_SMTP_TLS",
        "COMPLIANCE_SMTP_SSL", "COMPLIANCE_SMTP_TIMEOUT", "COMPLIANCE_PUBLIC_URL",
        "PUBLIC_DOMAIN", "CADDY_INTERNAL_IP", "COMPOSE_NETWORK_SUBNET",
        "COMPLIANCE_OUTBOUND_WEBHOOK_SECRET", "TESTMAIL_APIKEY", "TESTMAIL_NAMESPACE",
        "SENTRY_DSN", "SENTRY_ENVIRONMENT", "SENTRY_RELEASE", "SENTRY_TRACES_SAMPLE_RATE",
        "DD_API_KEY", "DD_SITE", "DD_AGENT_HOST", "DD_ENV", "DD_SERVICE",
        "DOPPLER_PROJECT", "DOPPLER_CONFIG", "AZURE_STORAGE_ACCOUNT_URL",
        "AZURE_STORAGE_CONTAINER", "AZURE_KEY_VAULT_URI", "AZURE_CLIENT_ID",
        "AZURE_REDIS_ENTRA_ENABLED", "INSTALL_AZURE_EXTRAS",
        "DATABASE_URL", "REDIS_URL", "COMPLIANCE_THROTTLE_REDIS_URL",
        "BILLING_PROVIDER", "COMPANY_RIB", "COMPANY_IBAN", "COMPANY_SWIFT",
        "COMPANY_BANK_NAME", "BILLING_TVA_BPS", "BILLING_INVOICE_DUE_DAYS",
        "BILLING_MAD_PER_EUR", "BILLING_MAD_PER_USD",
        "STRIPE_SECRET_KEY", "STRIPE_LIVE_READY", "STRIPE_WEBHOOK_SECRET",
        "STRIPE_MERCHANT_COUNTRY", "STRIPE_MERCHANT_ELIGIBLE",
        "STRIPE_CURRENCY", "STRIPE_PORTAL_RETURN_URL", "STRIPE_ALLOWED_REDIRECT_HOSTS",
        "COMPLIANCE_PUBLIC_ORIGIN", "COMPLIANCE_AV_SCAN_MODE",
        "COMPLIANCE_AV_SCANNER_HOST", "COMPLIANCE_AV_SCANNER_PORT",
    }
    for key, value in environ.items():
        if key.startswith(ENV_PREFIX):
            name = key[len(ENV_PREFIX):]
            out[name if name in uppercase_env_keys else name.lower()] = value

    integration_keys = (
        "COMPLIANCE_SMTP_HOST", "COMPLIANCE_SMTP_PORT", "COMPLIANCE_SMTP_USER",
        "COMPLIANCE_SMTP_PASSWORD", "COMPLIANCE_SMTP_FROM", "COMPLIANCE_SMTP_TLS",
        "COMPLIANCE_SMTP_SSL", "COMPLIANCE_SMTP_TIMEOUT", "COMPLIANCE_PUBLIC_URL",
        "PUBLIC_DOMAIN", "CADDY_INTERNAL_IP", "COMPOSE_NETWORK_SUBNET",
        "COMPLIANCE_OUTBOUND_WEBHOOK_SECRET",
        "TESTMAIL_APIKEY", "TESTMAIL_NAMESPACE", "SENTRY_DSN", "SENTRY_ENVIRONMENT",
        "SENTRY_RELEASE", "SENTRY_TRACES_SAMPLE_RATE", "DD_API_KEY", "DD_SITE",
        "DD_AGENT_HOST", "DD_ENV", "DD_SERVICE", "DOPPLER_PROJECT", "DOPPLER_CONFIG",
        "DATABASE_URL", "REDIS_URL", "COMPLIANCE_THROTTLE_REDIS_URL",
        "AZURE_STORAGE_ACCOUNT_URL", "AZURE_STORAGE_CONTAINER", "AZURE_KEY_VAULT_URI", "AZURE_CLIENT_ID",
        "AZURE_REDIS_ENTRA_ENABLED", "INSTALL_AZURE_EXTRAS", "BILLING_PROVIDER",
        "COMPANY_RIB", "COMPANY_IBAN", "COMPANY_SWIFT", "COMPANY_BANK_NAME",
        "BILLING_TVA_BPS", "BILLING_INVOICE_DUE_DAYS", "BILLING_MAD_PER_EUR", "BILLING_MAD_PER_USD",
        "STRIPE_SECRET_KEY", "STRIPE_LIVE_READY", "STRIPE_WEBHOOK_SECRET",
        "STRIPE_MERCHANT_COUNTRY", "STRIPE_MERCHANT_ELIGIBLE",
        "STRIPE_CURRENCY", "STRIPE_PORTAL_RETURN_URL", "STRIPE_ALLOWED_REDIRECT_HOSTS",
        "COMPLIANCE_PUBLIC_ORIGIN", "COMPLIANCE_AV_SCAN_MODE",
        "COMPLIANCE_AV_SCANNER_HOST", "COMPLIANCE_AV_SCANNER_PORT",
    )
    for key in integration_keys:
        if key in environ:
            out[key] = environ[key]

    aliases = {
        "registered_name": ("COMPANY_NAME", "LEGAL_REGISTERED_NAME"),
        "legal_form": ("COMPANY_LEGAL_FORM", "LEGAL_LEGAL_FORM"),
        "share_capital_mad": ("COMPANY_CAPITAL_MAD", "LEGAL_SHARE_CAPITAL_MAD"),
        "rc_number": ("COMPANY_RC",),
        "rc_city": ("COMPANY_RC_CITY", "COMPANY_CITY"),
        "ice": ("COMPANY_ICE",),
        "fiscal_if": ("COMPANY_IF",),
        "registered_address": ("COMPANY_ADDRESS",),
        "publisher_name": ("PUBLISHER_NAME",),
        "publisher_contact": ("PUBLISHER_CONTACT",),
        "dpo_email": ("DPO_EMAIL",),
        "hosting_provider": ("COMPANY_HOSTING_PROVIDER", "HOSTING_PROVIDER"),
        "hosting_address": ("COMPANY_HOSTING_ADDRESS", "HOSTING_REGION"),
        "data_processing_region": ("HOSTING_REGION",),
        "data_processing_country": ("HOSTING_COUNTRY",),
        "data_processing_region_source": ("HOSTING_REGION_SOURCE",),
        "data_processing_region_confirmed_by": ("HOSTING_REGION_CONFIRMED_BY",),
        "data_processing_region_confirmed_at": ("HOSTING_REGION_CONFIRMED_AT",),
        "legal_review_approved": ("LEGAL_REVIEW_APPROVED",),
    }
    for target, names in aliases.items():
        if target in out:
            continue
        for name in names:
            value = environ.get(name)
            if value is not None:
                out[target] = value
                break
    # Preserve the exact application env names for the bank-transfer validator,
    # while accepting the documented KRATOSSEC_DEPLOY_ prefix used by CI.
    for key in ("COMPANY_BANK_NAME", "COMPANY_RIB", "COMPANY_IBAN", "COMPANY_SWIFT"):
        if key not in out and key.lower() in out:
            out[key] = out[key.lower()]
    return out


def validate(
    config: Dict[str, str],
    *,
    environment: str = "production",
    staging: bool = False,
) -> Report:
    """Return every finding, without short-circuiting on the first.

    An operator fixing one field at a time over five deploys is a worse experience than
    being handed the complete list once.
    """
    report = Report(environment=environment)

    # ---------------------------------------------------- company identity
    if not staging:
        for key in REQUIRED_COMPANY_FIELDS:
            value = config.get(key)
            if is_placeholder(value):
                report.findings.append(Finding(
                    key,
                    "error",
                    f"{key} is missing or still a placeholder; the public legal notice "
                    f"cannot be published without it",
                ))
            else:
                report.present[key] = value  # non-secret by definition
    else:
        for key in REQUIRED_COMPANY_FIELDS:
            if is_placeholder(config.get(key)):
                report.findings.append(Finding(
                    key, "warning", f"{key} is unset (permitted in staging)",
                ))

    # ----------------------------------------------------- deployment facts
    for key in REQUIRED_DEPLOYMENT_FIELDS:
        if is_placeholder(config.get(key)):
            report.findings.append(Finding(
                key,
                "error" if not staging else "warning",
                f"{key} is missing; the data-processing disclosure cannot state where "
                f"customer data is processed without it",
            ))

    # --------------------------------- hosting region: unknown is legitimate
    # The brief requires that an unknown region stays unknown. So a MISSING region is not
    # an error -- but a region that is present must not be a bare default with no stated
    # source, because that is an inferred fact wearing a verified fact's clothes.
    region = config.get("data_processing_region")
    if region and not is_placeholder(region):
        # A stated region carries an obligation: it must be sourced, confirmed by a named
        # person, and dated. Without all three it is an assertion, not a fact.
        for required in (
            "data_processing_region_source",
            "data_processing_region_confirmed_by",
            "data_processing_region_confirmed_at",
        ):
            if is_placeholder(config.get(required)):
                report.findings.append(Finding(
                    required,
                    "error",
                    f"a data-processing region is stated but {required} is missing; record "
                    f"where the fact came from, or leave the region unset (unknown is a "
                    f"correct value until a real one is confirmed)",
                ))
        source = config.get("data_processing_region_source")
        if is_placeholder(source):
            report.findings.append(Finding(
                "data_processing_region",
                "error",
                "a region is stated but no source is recorded; either record where the "
                "fact came from or leave the region unset (unknown is an acceptable value)",
            ))
        elif region.strip() in SUSPECT_REGION_DEFAULTS and "default" in (source or "").lower():
            report.findings.append(Finding(
                "data_processing_region",
                "error",
                f"region {region!r} is documented as arising from a default rather than a "
                f"verified deployment fact; remove it or record the real confirmation",
            ))
    else:
        report.findings.append(Finding(
            "data_processing_region",
            "warning",
            "no data-processing region is stated; legal pages will render it as unknown, "
            "which is correct until a real value is confirmed",
        ))

    # The region must not be a country. Conflating them produces a disclosure that says
    # "processed in eu-west-3" (an AWS region) in a field asking for a jurisdiction.
    country = config.get("data_processing_country")
    if country and re.match(r"^[a-z]{2}-[a-z]+-\d$", country.strip()):
        report.findings.append(Finding(
            "data_processing_country",
            "error",
            f"{country!r} looks like a cloud region identifier, not a country",
        ))

    # --------------------------------------------------------- integrations
    smtp_host = (config.get("COMPLIANCE_SMTP_HOST") or "").strip()
    smtp_from = (config.get("COMPLIANCE_SMTP_FROM") or "").strip()
    smtp_user = (config.get("COMPLIANCE_SMTP_USER") or "").strip()
    smtp_password = config.get("COMPLIANCE_SMTP_PASSWORD", "")
    severity = "warning" if staging else "error"

    if not smtp_host:
        report.findings.append(Finding(
            "COMPLIANCE_SMTP_HOST", severity,
            "a real SMTP relay is required before production signup can deliver verification links",
        ))
    else:
        if len(smtp_host) > 253 or any(ch.isspace() for ch in smtp_host) or any(ch in smtp_host for ch in "\r\n/@"):
            report.findings.append(Finding("COMPLIANCE_SMTP_HOST", "error", "SMTP host is not a valid hostname or IP literal"))
        try:
            smtp_port = int(config.get("COMPLIANCE_SMTP_PORT", "587"))
            if not 1 <= smtp_port <= 65535:
                raise ValueError
        except (TypeError, ValueError):
            smtp_port = 587
            report.findings.append(Finding("COMPLIANCE_SMTP_PORT", "error", "SMTP port must be an integer from 1 to 65535"))

        if (not smtp_from or "\r" in smtp_from or "\n" in smtp_from):
            report.findings.append(Finding("COMPLIANCE_SMTP_FROM", "error", "SMTP host is set but a safe sender address is required"))
        else:
            from email.utils import parseaddr
            sender = parseaddr(smtp_from)[1]
            sender_domain = sender.rsplit("@", 1)[-1].lower() if sender.count("@") == 1 else ""
            if (not sender_domain or "." not in sender_domain or any(ch.isspace() for ch in sender) or
                    sender_domain in {"localhost", "example", "invalid", "test", "local"} or
                    sender_domain.endswith((".localhost", ".example", ".invalid", ".test", ".local"))):
                report.findings.append(Finding("COMPLIANCE_SMTP_FROM", "error", "SMTP sender must be a valid non-placeholder internet email address"))

        if bool(smtp_user) != bool(smtp_password):
            report.findings.append(Finding("COMPLIANCE_SMTP_USER/COMPLIANCE_SMTP_PASSWORD", "error",
                                           "SMTP username and password must be supplied together"))

        def smtp_flag(key: str, default: bool) -> Optional[bool]:
            raw = config.get(key)
            if raw is None or not raw.strip():
                return default
            value = raw.strip().lower()
            if value in ("1", "true", "yes", "on"):
                return True
            if value in ("0", "false", "no", "off"):
                return False
            return None

        smtp_tls = smtp_flag("COMPLIANCE_SMTP_TLS", smtp_port != 465)
        smtp_ssl = smtp_flag("COMPLIANCE_SMTP_SSL", smtp_port == 465)
        if smtp_tls is None:
            report.findings.append(Finding("COMPLIANCE_SMTP_TLS", "error", "SMTP TLS flag must be a boolean"))
        if smtp_ssl is None:
            report.findings.append(Finding("COMPLIANCE_SMTP_SSL", "error", "SMTP SSL flag must be a boolean"))
        if smtp_tls is True and smtp_ssl is True:
            report.findings.append(Finding("COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL", "error",
                                           "Choose STARTTLS or implicit TLS, not both"))
        if smtp_port == 465 and (smtp_ssl is not True or smtp_tls is not False):
            report.findings.append(Finding("COMPLIANCE_SMTP_PORT/COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL", "error",
                                           "port 465 requires implicit TLS (SSL=true, TLS=false)"))
        if smtp_port == 587 and (smtp_tls is not True or smtp_ssl is not False):
            report.findings.append(Finding("COMPLIANCE_SMTP_PORT/COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL", "error",
                                           "port 587 requires STARTTLS (TLS=true, SSL=false)"))
        if not staging and smtp_tls is False and smtp_ssl is False:
            report.findings.append(Finding("COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL", "error",
                                           "production SMTP must use STARTTLS or implicit TLS"))

        try:
            smtp_timeout = float(config.get("COMPLIANCE_SMTP_TIMEOUT", "15"))
            if not 1 <= smtp_timeout <= 60:
                raise ValueError
        except (TypeError, ValueError):
            report.findings.append(Finding("COMPLIANCE_SMTP_TIMEOUT", "error", "SMTP timeout must be between 1 and 60 seconds"))

    if not staging:
        public_url = (config.get("COMPLIANCE_PUBLIC_URL") or "").strip()
        public_domain = (config.get("PUBLIC_DOMAIN") or "").strip().lower()
        try:
            from urllib.parse import urlsplit
            parsed_public_url = urlsplit(public_url)
            valid_public_url = (parsed_public_url.scheme == "https" and bool(parsed_public_url.hostname) and
                                parsed_public_url.username is None and parsed_public_url.password is None and
                                parsed_public_url.path in ("", "/") and not parsed_public_url.query and
                                not parsed_public_url.fragment and parsed_public_url.port in (None, 443))
        except ValueError:
            valid_public_url = False
            parsed_public_url = None
        if not valid_public_url:
            report.findings.append(Finding("COMPLIANCE_PUBLIC_URL", "error",
                                           "verification/reset links require an absolute HTTPS origin without credentials, query or fragment"))
        elif not public_domain or parsed_public_url.hostname.lower() != public_domain:
            report.findings.append(Finding("PUBLIC_DOMAIN/COMPLIANCE_PUBLIC_URL", "error",
                                           "COMPLIANCE_PUBLIC_URL host must match the Caddy PUBLIC_DOMAIN"))

    # Keep the Caddy source address static and scoped to the internal Docker network.
    caddy_ip = (config.get("CADDY_INTERNAL_IP") or "172.29.250.10").strip()
    network_cidr = (config.get("COMPOSE_NETWORK_SUBNET") or "172.29.250.0/24").strip()
    try:
        parsed_network = ipaddress.ip_network(network_cidr, strict=True)
        parsed_caddy_ip = ipaddress.ip_address(caddy_ip)
        if parsed_caddy_ip not in parsed_network:
            raise ValueError
    except ValueError:
        report.findings.append(Finding("CADDY_INTERNAL_IP/COMPOSE_NETWORK_SUBNET", "error",
                                       "Caddy's static IPv4 address must be inside the configured Docker IPv4 subnet"))

    webhook_secret = config.get("COMPLIANCE_OUTBOUND_WEBHOOK_SECRET", "")
    if webhook_secret and len(webhook_secret) < 32:
        report.findings.append(Finding("COMPLIANCE_OUTBOUND_WEBHOOK_SECRET", "error",
                                       "outbound webhook signing secret must be at least 32 characters"))

    testmail_key = config.get("TESTMAIL_APIKEY", "")
    testmail_namespace = config.get("TESTMAIL_NAMESPACE", "")
    if bool(testmail_key) != bool(testmail_namespace):
        report.findings.append(Finding("TESTMAIL_APIKEY/TESTMAIL_NAMESPACE", "error",
                                       "Testmail API key and namespace must be supplied together"))

    sentry_dsn = config.get("SENTRY_DSN", "").strip()
    if sentry_dsn and not sentry_dsn.startswith("https://"):
        report.findings.append(Finding("SENTRY_DSN", "error", "Sentry DSN must use HTTPS"))

    if bool(config.get("DOPPLER_PROJECT", "").strip()) != bool(config.get("DOPPLER_CONFIG", "").strip()):
        report.findings.append(Finding("DOPPLER_PROJECT/DOPPLER_CONFIG", "error",
                                       "Doppler project and config must be supplied together"))

    managed_urls = [config.get("DATABASE_URL", "").strip(),
                    config.get("REDIS_URL", "").strip(),
                    config.get("COMPLIANCE_THROTTLE_REDIS_URL", "").strip()]
    if any(managed_urls) and not all(managed_urls):
        report.findings.append(Finding("DATABASE_URL/REDIS_URL/COMPLIANCE_THROTTLE_REDIS_URL", "error",
                                       "managed-service mode requires database, broker and throttle Redis URLs"))

    azure_redis_entra = config.get("AZURE_REDIS_ENTRA_ENABLED", "").lower() in ("1", "true", "yes")
    if azure_redis_entra:
        throttle_url = config.get("COMPLIANCE_THROTTLE_REDIS_URL", "").strip()
        if not throttle_url.startswith("rediss://"):
            report.findings.append(Finding("COMPLIANCE_THROTTLE_REDIS_URL", "error",
                                           "Azure Managed Redis Entra mode requires a TLS rediss:// endpoint"))
        if config.get("INSTALL_AZURE_EXTRAS", "0").strip() != "1":
            report.findings.append(Finding("INSTALL_AZURE_EXTRAS", "error",
                                           "Azure Redis Entra mode requires INSTALL_AZURE_EXTRAS=1 at image build time"))
        if not config.get("AZURE_CLIENT_ID", "").strip():
            report.findings.append(Finding("AZURE_CLIENT_ID", "error",
                                           "Azure Redis Entra mode requires the assigned workload identity client ID"))

    if config.get("AZURE_STORAGE_ACCOUNT_URL", "").strip() and not \
            config["AZURE_STORAGE_ACCOUNT_URL"].strip().startswith("https://"):
        report.findings.append(Finding("AZURE_STORAGE_ACCOUNT_URL", "error",
                                       "Azure Blob Storage URL must use HTTPS"))
    if config.get("AZURE_STORAGE_ACCOUNT_URL", "").strip():
        if is_placeholder(config.get("AZURE_STORAGE_CONTAINER")):
            report.findings.append(Finding("AZURE_STORAGE_CONTAINER", "error" if not staging else "warning",
                                           "Azure Blob Storage requires a pre-provisioned container"))
        if config.get("INSTALL_AZURE_EXTRAS", "0").strip() != "1":
            report.findings.append(Finding("INSTALL_AZURE_EXTRAS", "error" if not staging else "warning",
                                           "Azure Blob Storage requires INSTALL_AZURE_EXTRAS=1 at image build time"))
        if not config.get("AZURE_CLIENT_ID", "").strip():
            report.findings.append(Finding("AZURE_CLIENT_ID", "error" if not staging else "warning",
                                           "Azure Blob Storage requires the assigned workload identity client id"))
    if config.get("DD_API_KEY", "").strip() and not config.get("DD_AGENT_HOST", "").strip():
        report.findings.append(Finding("DD_AGENT_HOST", "warning",
                                       "Datadog API key is present but no agent host is configured"))

    # ---------------------------------------------------------- B2B billing
    billing_provider = (config.get("BILLING_PROVIDER") or "virement").strip().lower()
    if billing_provider not in {"virement", "hybrid", "stripe"}:
        report.findings.append(Finding("BILLING_PROVIDER", "error", "must be virement, hybrid or stripe"))
    if billing_provider in {"hybrid", "stripe"}:
        merchant_country = (config.get("STRIPE_MERCHANT_COUNTRY") or "").strip().upper()
        if is_placeholder(merchant_country):
            report.findings.append(Finding(
                "STRIPE_MERCHANT_COUNTRY", "error" if not staging else "warning",
                "set the legal merchant entity's ISO country code; this is not the customer's country",
            ))
        elif merchant_country not in STRIPE_DIRECT_ACCOUNT_COUNTRIES:
            report.findings.append(Finding(
                "STRIPE_MERCHANT_COUNTRY", "error",
                "Stripe direct merchant accounts are not listed for country %s; keep bank transfer enabled or use a genuinely eligible entity in a currently supported country" % merchant_country,
            ))

        merchant_eligible = (config.get("STRIPE_MERCHANT_ELIGIBLE") or "").strip().lower()
        if merchant_eligible not in {"1", "true", "yes", "on"}:
            report.findings.append(Finding(
                "STRIPE_MERCHANT_ELIGIBLE", "error" if not staging else "warning",
                "operator attestation is required: the legal entity, tax ID, physical presence and local bank account meet Stripe's requirements in the configured country",
            ))

        stripe_key = (config.get("STRIPE_SECRET_KEY") or "").strip()
        if is_placeholder(stripe_key):
            report.findings.append(Finding(
                "STRIPE_SECRET_KEY", "error" if not staging else "warning",
                "Stripe secret key is required when BILLING_PROVIDER is hybrid or stripe",
            ))
        elif not staging and not stripe_key.startswith(("sk_live_", "rk_live_")):
            report.findings.append(Finding(
                "STRIPE_SECRET_KEY", "error",
                "production card payments require a live Stripe API key; test keys must never be used in production",
            ))
        elif staging and not stripe_key.startswith(("sk_test_", "rk_test_", "sk_live_", "rk_live_")):
            report.findings.append(Finding(
                "STRIPE_SECRET_KEY", "warning",
                "key prefix is not a recognised Stripe test/live secret-key prefix; verify it with Stripe",
            ))

        if not staging and (config.get("STRIPE_LIVE_READY") or "").strip().lower() not in {"1", "true", "yes", "on"}:
            report.findings.append(Finding(
                "STRIPE_LIVE_READY", "error",
                "production Stripe activation requires an explicit operator approval after test checkout and webhook verification",
            ))

        webhook_secret = (config.get("STRIPE_WEBHOOK_SECRET") or "").strip()
        if is_placeholder(webhook_secret):
            report.findings.append(Finding(
                "STRIPE_WEBHOOK_SECRET", "error" if not staging else "warning",
                "the webhook signing secret is required so subscription state is only changed by authenticated Stripe events",
            ))
        elif not webhook_secret.startswith("whsec_"):
            report.findings.append(Finding(
                "STRIPE_WEBHOOK_SECRET", "error" if not staging else "warning",
                "webhook secret must use the Stripe whsec_ signing-secret format",
            ))

        origin = (config.get("COMPLIANCE_PUBLIC_ORIGIN") or "").strip()
        try:
            parsed_origin = urlsplit(origin)
            origin_port = parsed_origin.port
            valid_origin = (
                parsed_origin.scheme == "https"
                and bool(parsed_origin.hostname)
                and bool(parsed_origin.netloc)
                and parsed_origin.username is None
                and parsed_origin.password is None
                and parsed_origin.path in {"", "/"}
                and not parsed_origin.query
                and not parsed_origin.fragment
                and origin_port in (None, 443)
            )
        except ValueError:
            valid_origin = False
        if not valid_origin:
            report.findings.append(Finding(
                "COMPLIANCE_PUBLIC_ORIGIN", "error" if not staging else "warning",
                "Stripe checkout requires a bare HTTPS application origin without a path, query or fragment",
            ))

    if billing_provider in {"virement", "hybrid"}:
        bank_fields = {"COMPANY_BANK_NAME": config.get("COMPANY_BANK_NAME", ""),
                       "COMPANY_RIB": config.get("COMPANY_RIB", ""),
                       "COMPANY_IBAN": config.get("COMPANY_IBAN", ""),
                       "COMPANY_SWIFT": config.get("COMPANY_SWIFT", "")}
        for key, value in bank_fields.items():
            if is_placeholder(value):
                report.findings.append(Finding(key, "error" if not staging else "warning",
                    "bank-transfer billing requires this issuer payment detail"))
        rib = (bank_fields["COMPANY_RIB"] or "").replace(" ", "")
        if rib and not re.fullmatch(r"\d{24}", rib):
            report.findings.append(Finding("COMPANY_RIB", "error", "Moroccan RIB must contain exactly 24 digits"))
        iban = re.sub(r"\s+", "", bank_fields["COMPANY_IBAN"] or "").upper()
        if iban and not re.fullmatch(r"MA[0-9]{26}", iban):
            report.findings.append(Finding("COMPANY_IBAN", "error", "Moroccan IBAN must be 28 characters: MA followed by 26 digits"))
        elif iban:
            # ISO 13616 MOD-97 checksum; do not accept a shape-valid but mistyped
            # beneficiary IBAN into invoice PDFs or payment instructions.
            rearranged = iban[4:] + iban[:4]
            expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
            remainder = 0
            for digit in expanded:
                remainder = (remainder * 10 + int(digit)) % 97
            if remainder != 1:
                report.findings.append(Finding("COMPANY_IBAN", "error", "Moroccan IBAN checksum is invalid (ISO 13616 MOD-97)"))
        swift = (bank_fields["COMPANY_SWIFT"] or "").replace(" ", "").upper()
        if swift and not re.fullmatch(r"[A-Z0-9]{8}([A-Z0-9]{3})?", swift):
            report.findings.append(Finding("COMPANY_SWIFT", "error", "SWIFT/BIC must be 8 or 11 alphanumeric characters"))
        try:
            if not 0 <= int(config.get("BILLING_TVA_BPS", "2000")) <= 3000: raise ValueError()
            if not 1 <= int(config.get("BILLING_INVOICE_DUE_DAYS", "30")) <= 365: raise ValueError()
        except ValueError:
            report.findings.append(Finding("BILLING_TVA_BPS/BILLING_INVOICE_DUE_DAYS", "error", "tax basis points and invoice due days must be valid positive integers"))

    # ----------------------------------------------------------- upload safety
    av_mode = (config.get("COMPLIANCE_AV_SCAN_MODE") or "").strip().lower()
    if av_mode != "required":
        report.findings.append(Finding(
            "COMPLIANCE_AV_SCAN_MODE", "warning" if staging else "error",
            "production uploads must use required antivirus scanning; optional/off is not release-safe",
        ))
    av_host = (config.get("COMPLIANCE_AV_SCANNER_HOST") or "").strip()
    if is_placeholder(av_host):
        report.findings.append(Finding(
            "COMPLIANCE_AV_SCANNER_HOST", "warning" if staging else "error",
            "configure a private ClamAV-compatible scanner endpoint; production uploads fail closed without it",
        ))
    try:
        av_port = int(config.get("COMPLIANCE_AV_SCANNER_PORT", "3310"))
        if not 1 <= av_port <= 65535:
            raise ValueError()
    except ValueError:
        report.findings.append(Finding(
            "COMPLIANCE_AV_SCANNER_PORT", "error",
            "scanner port must be an integer between 1 and 65535",
        ))

    # --------------------------------------------------------- consistency
    if config.get("data_processing_region_confirmed_by") and not \
            config.get("data_processing_region_confirmed_at"):
        report.findings.append(Finding(
            "data_processing_region_confirmed_at",
            "error",
            "a confirmer is recorded without a confirmation date",
        ))

    # Legal review is a human act. A deployment claiming publication without it is
    # claiming something the software cannot verify.
    if not staging and config.get("legal_review_approved", "").lower() not in ("true", "yes", "1"):
        report.findings.append(Finding(
            "legal_review_approved",
            "error",
            "legal_review_approved is not set; legal and privacy disclosures require human "
            "counsel review before publication",
        ))

    return report


def render(report: Report) -> str:
    lines = [f"deployment validation: {report.environment}"]
    if not report.findings:
        lines.append("  all required facts present")
        return "\n".join(lines)

    for f in report.errors:
        lines.append(f"  ERROR  {f.key}: {f.message}")
    for f in report.warnings:
        lines.append(f"  WARN   {f.key}: {f.message}")

    lines.append("")
    lines.append(f"  {len(report.errors)} error(s), {len(report.warnings)} warning(s)")
    if report.errors:
        lines.append("  RESULT: refusing to publish. No value was defaulted or invented.")
    else:
        lines.append("  RESULT: publishable, with the warnings above acknowledged.")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Validate deployment facts before launch.")
    parser.add_argument("--json", action="store_true", help="emit machine-readable output")
    parser.add_argument("--staging", action="store_true",
                        help="relax legal-identity requirements for a non-public environment")
    parser.add_argument("--env-file", help="read KEY=VALUE lines from this file too")
    args = parser.parse_args(argv)

    environ = dict(os.environ)
    if args.env_file:
        try:
            with open(args.env_file, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, _, v = line.partition("=")
                    environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
        except OSError as exc:
            print(f"cannot read env file: {exc}", file=sys.stderr)
            return 2

    config = read_config(environ)
    report = validate(
        config,
        environment="staging" if args.staging else "production",
        staging=args.staging,
    )

    if args.json:
        print(json.dumps({
            "environment": report.environment,
            "ok": report.ok,
            "errors": [{"key": f.key, "message": f.message} for f in report.errors],
            "warnings": [{"key": f.key, "message": f.message} for f in report.warnings],
        }, indent=2))
    else:
        print(render(report))

    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
