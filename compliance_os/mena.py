"""Regional market and integration capability catalogue for MENA.

The catalogue is intentionally honest about implementation maturity. A brand in this
file is not automatically a live connector: only `native_read_only` entries are wired
into the shipped collector dispatcher. Payment rails marked `commercial_enablement`
require a merchant contract, provider credentials, certification and country-specific
settlement validation before they can be activated.

Legal coverage is a product navigation aid, not a legal opinion or a substitute for
country-specific counsel. Morocco is the only country in this release with a
source-linked CNDP transfer assessment helper (see :mod:`compliance_os.cndp`).
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any

CATALOG_VERSION = "2026-11-28"

# Market metadata deliberately avoids asserting a complete legal-framework mapping.
# Countries can be enabled commercially without pretending their legal rulebooks have
# been reviewed or encoded in a production-ready way.
MARKETS: tuple[dict[str, Any], ...] = (
    {"code": "MA", "name": "Morocco", "currency": "MAD", "locales": ["fr-MA", "ar-MA", "en"], "timezone": "Africa/Casablanca", "coverage": "source_linked_foundation", "regulators": ["CNDP", "DGSSI", "Bank Al-Maghrib"], "frameworks": ["loi-09-08", "loi-05-20", "morocco-dnssi", "bam-circulaire-40-g-2007", "bam-crowdfunding-internal-control-4-w-2022", "bam-intrusion-testing-3-w-16", "morocco-cloud-decree-2-24-921"], "framework_coverage_note": "Catalogue assets exist; each customer applicability and legal interpretation still requires qualified Moroccan review."},
    {"code": "AE", "name": "United Arab Emirates", "currency": "AED", "locales": ["ar-AE", "en"], "timezone": "Asia/Dubai", "coverage": "catalogue_assets_only", "regulators": ["UAE Data Office", "CBUAE", "TDRA"], "frameworks": ["uae-pdpl", "uae-ia-regulation"], "framework_coverage_note": "Reference catalogue assets only; no operational UAE legal workflow or counsel-approved mapping is shipped."},
    {"code": "SA", "name": "Saudi Arabia", "currency": "SAR", "locales": ["ar-SA", "en"], "timezone": "Asia/Riyadh", "coverage": "catalogue_assets_only", "regulators": ["SDAIA", "NCA", "SAMA"], "frameworks": ["saudi-pdpl", "saudi-nca-cscc-1-2019", "saudi-nca-dcc-1-2022", "saudi-nca-ecc-1-2018", "saudi-nca-ecc-2-2020", "saudi-nca-otcc-1-2022"], "framework_coverage_note": "Reference catalogue assets only; no operational SAMA/NCA regulatory workflow or counsel-approved mapping is shipped."},
    {"code": "BH", "name": "Bahrain", "currency": "BHD", "locales": ["ar-BH", "en"], "timezone": "Asia/Bahrain", "coverage": "catalogue_assets_only", "regulators": ["Personal Data Protection Authority", "CBB"], "frameworks": ["bahrain-pdpl-2018"], "framework_coverage_note": "Reference catalogue asset only; no operational Bahrain legal workflow or counsel-approved mapping is shipped."},
    {"code": "KW", "name": "Kuwait", "currency": "KWD", "locales": ["ar-KW", "en"], "timezone": "Asia/Kuwait", "coverage": "market_profile_only", "regulators": ["CITRA", "CBK"], "frameworks": []},
    {"code": "QA", "name": "Qatar", "currency": "QAR", "locales": ["ar-QA", "en"], "timezone": "Asia/Qatar", "coverage": "catalogue_assets_only", "regulators": ["National Cyber Security Agency", "QCB"], "frameworks": ["qatar-nia-2"], "framework_coverage_note": "Reference catalogue asset only; no operational Qatar legal workflow or counsel-approved mapping is shipped."},
    {"code": "OM", "name": "Oman", "currency": "OMR", "locales": ["ar-OM", "en"], "timezone": "Asia/Muscat", "coverage": "catalogue_assets_only", "regulators": ["MTCIT", "CBO"], "frameworks": ["oman-pdpl-2022"], "framework_coverage_note": "Reference catalogue asset only; no operational Oman legal workflow or counsel-approved mapping is shipped."},
    {"code": "EG", "name": "Egypt", "currency": "EGP", "locales": ["ar-EG", "en"], "timezone": "Africa/Cairo", "coverage": "catalogue_assets_only", "regulators": ["Data Protection Center", "CBE"], "frameworks": ["egypt-pdpl-2020"], "framework_coverage_note": "Reference catalogue asset only; no operational Egypt legal workflow or counsel-approved mapping is shipped."},
    {"code": "JO", "name": "Jordan", "currency": "JOD", "locales": ["ar-JO", "en"], "timezone": "Asia/Amman", "coverage": "catalogue_assets_only", "regulators": ["Personal Data Protection Directorate", "CBJ"], "frameworks": ["jordan-pdpl-2023"], "framework_coverage_note": "Reference catalogue asset only; no operational Jordan legal workflow or counsel-approved mapping is shipped."},
    {"code": "TN", "name": "Tunisia", "currency": "TND", "locales": ["ar-TN", "fr-TN"], "timezone": "Africa/Tunis", "coverage": "market_profile_only", "regulators": ["INPDP", "BCT"], "frameworks": []},
    {"code": "DZ", "name": "Algeria", "currency": "DZD", "locales": ["ar-DZ", "fr-DZ"], "timezone": "Africa/Algiers", "coverage": "market_profile_only", "regulators": ["ANPDP", "Bank of Algeria"], "frameworks": []},
    {"code": "LB", "name": "Lebanon", "currency": "LBP", "locales": ["ar-LB", "fr-LB", "en"], "timezone": "Asia/Beirut", "coverage": "market_profile_only", "regulators": ["Special Investigation Commission", "Banque du Liban"], "frameworks": []},
    {"code": "IQ", "name": "Iraq", "currency": "IQD", "locales": ["ar-IQ", "ku-IQ"], "timezone": "Asia/Baghdad", "coverage": "market_profile_only", "regulators": ["Iraqi Communications and Media Commission", "Central Bank of Iraq"], "frameworks": []},
    {"code": "LY", "name": "Libya", "currency": "LYD", "locales": ["ar-LY"], "timezone": "Africa/Tripoli", "coverage": "market_profile_only", "regulators": [], "frameworks": []},
    {"code": "MR", "name": "Mauritania", "currency": "MRU", "locales": ["ar-MR", "fr-MR"], "timezone": "Africa/Nouakchott", "coverage": "market_profile_only", "regulators": [], "frameworks": []},
    {"code": "SD", "name": "Sudan", "currency": "SDG", "locales": ["ar-SD", "en"], "timezone": "Africa/Khartoum", "coverage": "market_profile_only", "regulators": [], "frameworks": []},
    {"code": "PS", "name": "Palestine", "currency": "ILS", "locales": ["ar-PS"], "timezone": "Asia/Hebron", "coverage": "market_profile_only", "regulators": [], "frameworks": []},
    {"code": "YE", "name": "Yemen", "currency": "YER", "locales": ["ar-YE"], "timezone": "Asia/Aden", "coverage": "market_profile_only", "regulators": [], "frameworks": []},
    {"code": "SY", "name": "Syria", "currency": "SYP", "locales": ["ar-SY"], "timezone": "Asia/Damascus", "coverage": "market_profile_only", "regulators": [], "frameworks": []},
)

# A provider is tagged native only if it is represented in the existing integration
# catalogue AND its collector is dispatched by backend/app/monitor_dispatch.py.
NATIVE_SECURITY_CONNECTORS: tuple[str, ...] = (
    "aws", "gcp", "azure", "google_workspace", "entra", "okta",
    "cloudflare", "kubernetes", "database", "mdm", "github", "cicd", "perimeter",
    "ticketing", "hris",
)

# Ecosystem extensions important to enterprise customers in MENA. These are surfaced
# as planned/partner entries and are not shown as connected without an adapter.
PLANNED_SECURITY_CONNECTORS: tuple[str, ...] = (
    "microsoft_365", "atlassian_jira", "servicenow", "gitlab", "bitbucket",
    "slack", "microsoft_teams", "salesforce", "oracle_cloud", "huawei_cloud",
    "alibaba_cloud", "crowdstrike", "sentinelone", "microsoft_defender",
    "wiz", "snyk", "tenable", "qualys", "rapid7", "splunk", "elastic",
    "datadog", "jumpcloud", "onelogin", "jamf_pro", "kandji",
    # Regional hosting/provider APIs are not present in the current collector dispatcher.
    "maroc_telecom_cloud", "ovhcloud", "orange_business_cloud", "inwi_cloud",
)

# Payment processors/rails are commercial integrations, not generic public APIs.
# Merchant-country availability, scheme membership, acquirer setup, KYC and settlement
# must be contracted and tested per legal entity before enabling live payments.
REGIONAL_PAYMENT_CONNECTORS: tuple[dict[str, Any], ...] = (
    {"id": "morocco_bank_transfer", "name": "Moroccan bank transfer / Virement", "target_markets": ["MA"], "state": "shipped_first_class", "mode": "invoice_reference_and_manual_reconciliation"},
    {"id": "cmi", "name": "CMI", "target_markets": ["MA"], "state": "commercial_enablement", "mode": "acquirer_contract_and_certification"},
    {"id": "hps", "name": "HPS / PowerCARD ecosystem", "target_markets": ["MA", "AE", "SA", "BH", "KW", "QA", "OM", "EG", "TN", "DZ"], "state": "commercial_enablement", "mode": "partner_contract_and_scope_validation"},
    {"id": "payzone_ma", "name": "Payzone Morocco", "target_markets": ["MA"], "state": "commercial_enablement", "mode": "merchant_contract_and_api_credentials"},
    {"id": "naps", "name": "NAPS", "target_markets": ["MA"], "state": "commercial_enablement", "mode": "merchant_contract_and_api_credentials"},
    {"id": "paytabs", "name": "PayTabs", "target_markets": ["AE", "SA", "EG", "JO", "KW", "OM", "BH"], "state": "commercial_enablement", "mode": "merchant_contract_and_country_onboarding"},
    {"id": "amazon_payment_services", "name": "Amazon Payment Services", "target_markets": ["AE", "SA", "EG", "JO", "LB", "QA", "BH", "KW", "OM"], "state": "commercial_enablement", "mode": "merchant_contract_and_country_onboarding"},
    {"id": "tap_payments", "name": "Tap Payments", "target_markets": ["AE", "SA", "KW", "BH", "QA", "OM"], "state": "commercial_enablement", "mode": "merchant_contract_and_country_onboarding"},
    {"id": "hyperpay", "name": "HyperPay", "target_markets": ["SA", "AE", "EG", "JO", "BH", "OM", "IQ"], "state": "commercial_enablement", "mode": "merchant_contract_and_country_onboarding"},
    {"id": "paymob", "name": "Paymob", "target_markets": ["EG", "SA", "AE", "OM"], "state": "commercial_enablement", "mode": "merchant_contract_and_country_onboarding"},
    {"id": "fawry", "name": "Fawry", "target_markets": ["EG"], "state": "commercial_enablement", "mode": "merchant_contract_and_local_rail_validation"},
    {"id": "mada", "name": "mada", "target_markets": ["SA"], "state": "scheme_and_acquirer_required", "mode": "local_acquirer_and_certification"},
    {"id": "benefit", "name": "BENEFIT", "target_markets": ["BH"], "state": "scheme_and_acquirer_required", "mode": "local_acquirer_and_certification"},
    {"id": "knet", "name": "KNET", "target_markets": ["KW"], "state": "scheme_and_acquirer_required", "mode": "local_acquirer_and_certification"},
    {"id": "oman_net", "name": "OmanNet", "target_markets": ["OM"], "state": "scheme_and_acquirer_required", "mode": "local_acquirer_and_certification"},
    {"id": "qpay", "name": "QPay", "target_markets": ["QA"], "state": "commercial_enablement", "mode": "merchant_contract_and_local_rail_validation"},
    {"id": "myfatoorah", "name": "MyFatoorah", "target_markets": ["KW", "SA", "AE", "BH", "QA", "OM", "EG"], "state": "commercial_enablement", "mode": "merchant_contract_and_country_onboarding"},
    {"id": "moyasar", "name": "Moyasar", "target_markets": ["SA"], "state": "commercial_enablement", "mode": "merchant_contract_and_country_onboarding"},
)


def market_catalog() -> list[dict[str, Any]]:
    return deepcopy(list(MARKETS))


def integration_catalog() -> dict[str, Any]:
    return {
        "catalog_version": CATALOG_VERSION,
        "security_connectors": {
            "native_read_only": list(NATIVE_SECURITY_CONNECTORS),
            "planned_or_partner": list(PLANNED_SECURITY_CONNECTORS),
            "note": "Only native_read_only entries are dispatched by the shipped monitor engine. Other entries require a separately tested adapter or manual evidence workflow.",
        },
        "payments": deepcopy(list(REGIONAL_PAYMENT_CONNECTORS)),
        "commercial_enablement_required": True,
        "payment_coverage_note": "target_markets are indicative commercial targets, not a representation of current merchant eligibility or a live payment integration. Verify provider country onboarding, licensing, acquiring, settlement currencies and scheme certification directly with each provider.",
    }


def country_profile(country_code: str) -> dict[str, Any] | None:
    key = (country_code or "").strip().upper()
    for market in MARKETS:
        if market["code"] == key:
            return deepcopy(market)
    return None
