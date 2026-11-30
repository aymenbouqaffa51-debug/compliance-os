"""Country availability for direct Stripe merchant accounts.

This is deliberately separate from customer geography: a Moroccan customer may
pay an eligible foreign merchant, but a Moroccan legal entity must not be
configured as a direct Stripe merchant unless Stripe adds Morocco to its official
supported-country list.

Source of truth checked 2026-11-28:
https://stripe.com/global

Extended-network markets and preview-only markets are excluded because they are
not the same as direct Stripe merchant-account availability.
"""

STRIPE_DIRECT_ACCOUNT_COUNTRIES = frozenset({
    "AE",  # United Arab Emirates
    "AT",  # Austria
    "AU",  # Australia
    "BE",  # Belgium
    "BG",  # Bulgaria
    "BR",  # Brazil
    "CA",  # Canada
    "CH",  # Switzerland
    "CY",  # Cyprus
    "CZ",  # Czech Republic
    "DE",  # Germany
    "DK",  # Denmark
    "EE",  # Estonia
    "ES",  # Spain
    "FI",  # Finland
    "FR",  # France
    "GB",  # United Kingdom
    "GI",  # Gibraltar
    "GR",  # Greece
    "HK",  # Hong Kong
    "HR",  # Croatia
    "HU",  # Hungary
    "IE",  # Ireland
    "IT",  # Italy
    "JP",  # Japan
    "LI",  # Liechtenstein
    "LT",  # Lithuania
    "LU",  # Luxembourg
    "LV",  # Latvia
    "MT",  # Malta
    "MX",  # Mexico
    "MY",  # Malaysia
    "NL",  # Netherlands
    "NO",  # Norway
    "NZ",  # New Zealand
    "PL",  # Poland
    "PT",  # Portugal
    "RO",  # Romania
    "SE",  # Sweden
    "SG",  # Singapore
    "SI",  # Slovenia
    "SK",  # Slovakia
    "TH",  # Thailand
    "US",  # United States
})
