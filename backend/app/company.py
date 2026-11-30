"""Legal identity read from the environment at RENDER TIME.

WHY ENVIRONMENT AND NOT A DATABASE ROW
These eight values identify the legal entity that publishes the product. They are not
per-tenant configuration: every customer of this deployment is contracting with the SAME
publisher, and a per-tenant copy would let two customers see two different legal identities for
one company. They also must be settable without a migration, because a registered address changes
more often than a schema should.

WHY NOT `NEXT_PUBLIC_`
A `NEXT_PUBLIC_*` variable is inlined into the JAVASCRIPT BUNDLE at build time. These values are
read by the server and rendered into HTML, so inlining them would ship the publisher's ICE/RC
numbers and DPO address in a static chunk to every visitor, including anonymous ones who never
load a legal page. They stay server-side.

WHY DEV DEFAULTS ARE SAFE BUT PLACEHOLDERS ARE NOT
The defaults exist so `npm run dev` and the test suite show a readable page instead of "—". They
are recognisably fake ("KratoSsec Dev SARL"). In production `validate_deployment.py` refuses to
publish ANY value that still contains `[` or `]`, so a leftover template placeholder cannot reach
a customer. A missing value is a deployment error, not a rendering problem.
"""

from __future__ import annotations

import os
from typing import Dict

#: The eight server-side variables. Order matters for the validation message.
COMPANY_VARS = (
    "COMPANY_NAME",
    "COMPANY_ICE",
    "COMPANY_RC",
    "COMPANY_IF",
    "COMPANY_ADDRESS",
    "PUBLISHER_NAME",
    "PUBLISHER_CONTACT",
    "DPO_EMAIL",
)

#: Development-only fallbacks. Deliberately marked as dev so a screenshot cannot be mistaken
#: for a real legal identity.
_DEV_DEFAULTS: Dict[str, str] = {
    "COMPANY_NAME": "KratoSsec Dev SARL",
    "COMPANY_ICE": "DEV-ICE-000000000000000",
    "COMPANY_RC": "DEV-RC-Casablanca",
    "COMPANY_IF": "DEV-IF-00000000",
    "COMPANY_ADDRESS": "Dev address, Casablanca, Morocco",
    "PUBLISHER_NAME": "KratoSsec Dev",
    "PUBLISHER_CONTACT": "dev@localhost",
    "DPO_EMAIL": "dpo@localhost",
}


def is_development() -> bool:
    """Enable fake identity fallbacks only in an explicitly non-production runtime.

    Production compose sets COMPLIANCE_ENV (the backend's canonical setting), not
    APP_ENV. Treating an unset APP_ENV as development used to expose the dev identity
    in PDF/report output inside a production container.
    """
    compliance_env = (os.environ.get("COMPLIANCE_ENV") or "").strip().lower()
    if compliance_env in {"production", "prod", "live"}:
        return False

    app_env = (os.environ.get("APP_ENV") or "").strip().lower()
    if app_env:
        return app_env in {"development", "dev", "local", "test", "testing"}
    if compliance_env:
        return compliance_env in {"development", "dev", "local", "test", "testing"}
    return True


def identity() -> Dict[str, str]:
    """The eight values, with dev fallbacks applied only outside production.

    In production an unset value is returned as an EMPTY STRING, never as a placeholder and
    never as a dev default. An empty string renders as a visible gap that an operator will
    notice; a plausible-looking fake would ship unnoticed. `validate_deployment.py` is what
    actually blocks the release -- this function must not paper over a missing value.
    """
    dev = is_development()
    out: Dict[str, str] = {}
    for key in COMPANY_VARS:
        raw = (os.environ.get(key) or "").strip()
        if not raw and dev:
            raw = _DEV_DEFAULTS[key]
        out[key] = raw
    return out


def placeholder_problems() -> Dict[str, str]:
    """Variables that are unusable: unset, empty, or still a `[...]` template placeholder.

    Returns a map of variable -> reason so a validation script can print every problem at once
    rather than making the operator fix them one deploy at a time.
    """
    problems: Dict[str, str] = {}
    for key in COMPANY_VARS:
        raw = (os.environ.get(key) or "").strip()
        if not raw:
            problems[key] = "unset or empty"
        elif "[" in raw or "]" in raw:
            problems[key] = "contains a template placeholder ([ or ])"
    return problems
