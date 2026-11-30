"""Stripe gateway: the one place the SDK is imported.

WHY A SEPARATE MODULE
--------------------
`billing.py` is a 950-line router that must import cleanly on a self-hosted install
with no `stripe` package installed and no key configured. Importing `stripe` at module
scope there would make every deployment that does not take cards fail at import time
with `ModuleNotFoundError` -- the exact defect the packaging audit (finding #9) was
raised to prevent. So the SDK is imported lazily, inside the functions that need it,
and every failure path returns a typed result instead of raising into the router.

CURRENCY: MAD IS NOT UNIVERSALLY SETTLEABLE
-------------------------------------------
Stripe settles in a fixed list of presentment currencies per account country. A
Moroccan entity commonly cannot create MAD-denominated prices, and attempting it
returns a Stripe error at session-creation time -- which a customer experiences as
"checkout is broken". So the currency is a *decision with a stated reason*, not a
constant:

  * `STRIPE_CURRENCY` set explicitly -> use it (operator has confirmed with Stripe
    that the account can settle that currency).
  * otherwise MAD, and if Stripe rejects the session we retry once in EUR and record
    that the tenant was billed in EUR, with the reason in `last_error` and in the
    returned message. We never swap currency silently: the amount, the currency and
    the note all travel together, and the audit row records which one was used.

The prices themselves stay MAD-denominated (the contract currency). Converting to EUR
reuses the same `MAD_PER_EUR` indicator the price list already publishes, so the euro
figure a customer is charged matches the euro figure the page showed them.

IDEMPOTENCY
-----------
Stripe accepts an `Idempotency-Key` header. Every checkout and portal call passes one
derived from (tenant, plan, interval, minute), so a double-clicked button or a retried
request returns the SAME session instead of creating two subscriptions. This is the
cheapest possible defence against the most common real-world billing incident.
"""

from __future__ import annotations

import os
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

from compliance_os.payment_countries import STRIPE_DIRECT_ACCOUNT_COUNTRIES

#: Presentment currency override. Unset means "try MAD, fall back to EUR".
CURRENCY_ENV = "STRIPE_CURRENCY"
WEBHOOK_SECRET_ENV = "STRIPE_WEBHOOK_SECRET"
#: Where Stripe sends the customer back. Must be an absolute URL registered with
#: Stripe; a relative path produces a session whose redirect 404s.
PUBLIC_ORIGIN_ENV = "COMPLIANCE_PUBLIC_ORIGIN"
MERCHANT_COUNTRY_ENV = "STRIPE_MERCHANT_COUNTRY"
MERCHANT_ELIGIBLE_ENV = "STRIPE_MERCHANT_ELIGIBLE"

MAD = "mad"
EUR = "eur"

#: Indicator rate, mirroring `billing.MAD_PER_EUR`. Duplicated as a literal rather
#: than imported to keep this module free of router imports (the router imports us).
MAD_PER_EUR = 10.8


class StripeNotConfigured(Exception):
    """The SDK or the key is absent. Callers degrade to the invoice path."""


class StripeCallError(Exception):
    """A provider call failed. Carries a redacted, operator-readable reason."""

    def __init__(self, message: str, *, code: str = "", currency: str = ""):
        self.code = code
        self.currency = currency
        super().__init__(message)


def _sdk():
    """Import `stripe` lazily, with a clear error when it is absent."""
    try:
        import stripe  # noqa: PLC0415
    except ModuleNotFoundError as exc:  # pragma: no cover - depends on install
        raise StripeNotConfigured(
            "The `stripe` package is not installed. Install backend/requirements.txt, "
            "or leave STRIPE_SECRET_KEY unset to keep the invoice-request path."
        ) from exc
    return stripe


def secret_key() -> str:
    return (os.environ.get("STRIPE_SECRET_KEY") or "").strip()


def webhook_secret() -> str:
    return (os.environ.get(WEBHOOK_SECRET_ENV) or "").strip()


def public_origin() -> str:
    """Return a validated public app origin, or '' when it is not configured.

    Only an origin is accepted: path, query, fragment and userinfo are rejected so
    callers cannot accidentally compose redirect URLs from attacker-controlled parts.
    Production requires HTTPS; local HTTP is limited to loopback hosts.
    """
    raw = (os.environ.get(PUBLIC_ORIGIN_ENV) or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
        port = parsed.port  # Forces malformed ports to raise ValueError.
    except ValueError as exc:
        raise ValueError(f"{PUBLIC_ORIGIN_ENV} is not a valid absolute origin") from exc
    production = (os.environ.get("COMPLIANCE_ENV") or "").strip().lower() in {"prod", "production"}
    loopback = (parsed.hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.netloc
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or (production and parsed.scheme.lower() != "https")
        or (parsed.scheme.lower() == "http" and (production or not loopback))
        or (port is not None and not (1 <= port <= 65535))
    ):
        raise ValueError(
            f"{PUBLIC_ORIGIN_ENV} must be a bare HTTPS origin (HTTP is allowed only on local development loopback)"
        )
    return f"{parsed.scheme.lower()}://{parsed.netloc}"


def validate_provider_redirect(url: str, purpose: str) -> str:
    """Validate a URL returned by Stripe before handing it to a browser.

    Custom Stripe domains are supported through STRIPE_ALLOWED_REDIRECT_HOSTS. The
    non-production `.stripe.test` names exist only for deterministic SDK test doubles.
    """
    value = (url or "").strip()
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Stripe returned a malformed redirect URL") from exc
    allowed = {host.strip().lower().rstrip(".") for host in
               (os.environ.get("STRIPE_ALLOWED_REDIRECT_HOSTS") or "").split(",") if host.strip()}
    if not allowed:
        allowed = {"checkout.stripe.com", "buy.stripe.com", "billing.stripe.com"}
        if (os.environ.get("COMPLIANCE_ENV") or "").strip().lower() not in {"prod", "production"}:
            allowed.update({"checkout.stripe.test", "billing.stripe.test"})
    host = (parsed.hostname or "").lower().rstrip(".")
    valid = (
        parsed.scheme.lower() == "https"
        and bool(host)
        and host in allowed
        and parsed.username is None
        and parsed.password is None
        and port in (None, 443)
        and not parsed.fragment
    )
    if not valid:
        raise ValueError(f"Stripe returned a redirect URL outside the configured {purpose} host allowlist")
    return value


def validate_same_origin_return_url(url: str, origin: str) -> str:
    """Ensure the billing portal returns to this application's configured origin."""
    try:
        target = urlsplit(url)
        base = urlsplit(origin)
        target_port = target.port
        base_port = base.port
    except ValueError as exc:
        raise ValueError("STRIPE_PORTAL_RETURN_URL is malformed") from exc
    if (
        target.scheme.lower() != base.scheme.lower()
        or target.netloc.casefold() != base.netloc.casefold()
        or target.username is not None
        or target.password is not None
        or target_port != base_port
        or not target.path.startswith("/")
        or target.fragment
    ):
        raise ValueError("STRIPE_PORTAL_RETURN_URL must stay on COMPLIANCE_PUBLIC_ORIGIN")
    return url


def merchant_eligibility_blocker() -> str:
    """Return the missing/invalid merchant-country gate for Stripe.

    A customer country is not a merchant country. This check only enables the
    optional Stripe path when the legal merchant is registered in a country that
    Stripe currently lists for direct accounts and the operator has attested that
    the entity, tax ID, physical presence and local bank account are valid there.
    """
    country = (os.environ.get(MERCHANT_COUNTRY_ENV) or "").strip().upper()
    if not country or country not in STRIPE_DIRECT_ACCOUNT_COUNTRIES:
        return MERCHANT_COUNTRY_ENV
    eligible = (os.environ.get(MERCHANT_ELIGIBLE_ENV) or "").strip().lower()
    if eligible not in {"1", "true", "yes", "on"}:
        return MERCHANT_ELIGIBLE_ENV
    return ""


def merchant_eligibility_message(blocker: str = "") -> str:
    """Safe and actionable customer/operator-facing explanation of the gate."""
    country = (os.environ.get(MERCHANT_COUNTRY_ENV) or "").strip().upper()
    if blocker == MERCHANT_COUNTRY_ENV or not country:
        if country == "MA":
            return (
                "Stripe direct merchant accounts are not currently available in Morocco. "
                "Moroccan customers can continue using the bank-transfer workflow. "
                "Card checkout is only enabled for a real merchant entity in a country "
                "Stripe currently supports."
            )
        if country:
            return (
                "Stripe direct merchant onboarding is not currently available for the "
                "configured merchant country. Bank transfer remains available."
            )
        return (
            "Card checkout is disabled until STRIPE_MERCHANT_COUNTRY is set to the "
            "legal merchant entity's Stripe-supported country. This is not the customer's country."
        )
    if blocker == MERCHANT_ELIGIBLE_ENV:
        return (
            "Card checkout is disabled until the operator confirms STRIPE_MERCHANT_ELIGIBLE. "
            "The merchant must have a genuine eligible legal entity, tax ID, physical "
            "presence and local bank account in the configured country."
        )
    return "Stripe merchant eligibility could not be established; bank transfer remains available."


def configured_currency() -> str:
    """The operator-declared presentment currency, lowercased. '' = auto."""
    return (os.environ.get(CURRENCY_ENV) or "").strip().lower()


def _client():
    """A configured `stripe` module, or raise StripeNotConfigured."""
    key = secret_key()
    if not key:
        raise StripeNotConfigured("STRIPE_SECRET_KEY is not set.")
    stripe = _sdk()
    stripe.api_key = key
    # Bounded retries: the SDK's default is 0, and a transient 500 at checkout is
    # worth exactly one retry and no more. A long retry chain holds the request
    # thread while the customer stares at a spinner.
    stripe.max_network_retries = 1
    return stripe


def eur_from_mad(amount_mad: int) -> int:
    """Whole euros for a MAD amount, using the same indicator rate the page shows."""
    return int(round(int(amount_mad) / MAD_PER_EUR))


def amount_in_currency(amount_mad: int, amount_eur: int, currency: str) -> int:
    return int(amount_mad) if currency == MAD else int(amount_eur)


def _minor_units(amount: int) -> int:
    """Whole currency units -> Stripe minor units.

    MAD and EUR both have two decimal places, so this is a *100. Kept as a named
    function because the assumption must be visible: a zero-decimal currency (JPY)
    would need a different factor, and silently multiplying would charge 100x.
    """
    return int(amount) * 100


# --------------------------------------------------------------------- checkout
def create_checkout_session(
    *,
    tenant_id: str,
    plan: Dict[str, Any],
    interval: str,
    amount_mad: int,
    amount_eur: int,
    customer_email: str,
    customer_id: str = "",
    idempotency_key: str = "",
    success_url: str = "",
    cancel_url: str = "",
) -> Tuple[Dict[str, Any], str]:
    """Create a subscription Checkout Session.

    Returns `(session_dict, currency_used)`. Raises StripeNotConfigured or
    StripeCallError; the caller turns both into an honest response, never a 500.

    The one retry is deliberate and narrow: MAD rejected by the account -> retry in
    EUR. Any other error propagates, because retrying a card decline or a bad key
    just produces the same error twice.
    """
    stripe = _client()

    declared = configured_currency()
    attempts = [declared] if declared else [MAD, EUR]

    last_error: Optional[Exception] = None
    for currency in attempts:
        amount = amount_in_currency(amount_mad, amount_eur, currency)
        params: Dict[str, Any] = {
            "mode": "subscription",
            "line_items": [
                {
                    "price_data": {
                        "currency": currency,
                        "unit_amount": _minor_units(amount),
                        "recurring": {"interval": interval},
                        "product_data": {"name": str(plan.get("name") or plan.get("id"))},
                    },
                    "quantity": 1,
                }
            ],
            "client_reference_id": tenant_id,
            "metadata": {
                "tenant_id": tenant_id,
                "plan_id": str(plan.get("id") or ""),
                "interval": interval,
                "currency": currency,
            },
            "success_url": success_url,
            "cancel_url": cancel_url,
            "allow_promotion_codes": True,
        }
        # Reuse the existing customer when we have one, so the portal and the
        # subscription history stay on a single Stripe customer object. Otherwise let
        # Stripe create one, which is what makes `customer_id` persistable later.
        if customer_id:
            params["customer"] = customer_id
        else:
            params["customer_email"] = customer_email

        try:
            kwargs = {"idempotency_key": idempotency_key} if idempotency_key else {}
            session = stripe.checkout.Session.create(**params, **kwargs)
            return dict(session), currency
        except Exception as exc:  # noqa: BLE001 - normalised below
            last_error = exc
            code = _error_code(exc)
            # Only a currency-not-supported rejection is worth retrying.
            if code in ("currency_not_supported", "invalid_currency") and currency == MAD:
                continue
            raise StripeCallError(
                _error_message(exc), code=code, currency=currency
            ) from exc

    raise StripeCallError(
        _error_message(last_error) if last_error else "checkout session could not be created",
        code=_error_code(last_error) if last_error else "",
        currency=attempts[-1] if attempts else "",
    )


# ----------------------------------------------------------------------- portal
def create_portal_session(
    *, customer_id: str, return_url: str, idempotency_key: str = ""
) -> Dict[str, Any]:
    """Create a Stripe-hosted billing portal session for an existing customer."""
    stripe = _client()
    if not customer_id:
        raise StripeCallError(
            "No Stripe customer is stored for this workspace yet. Complete a checkout "
            "first; the portal manages an existing subscription, it cannot create one."
        )
    try:
        kwargs = {"idempotency_key": idempotency_key} if idempotency_key else {}
        session = stripe.billing_portal.Session.create(
            customer=customer_id, return_url=return_url, **kwargs
        )
        return dict(session)
    except Exception as exc:  # noqa: BLE001
        raise StripeCallError(_error_message(exc), code=_error_code(exc)) from exc


# ---------------------------------------------------------------------- webhook
def verify_webhook(payload: bytes, signature_header: str) -> Dict[str, Any]:
    """Verify a Stripe signature and return the event.

    Raises StripeNotConfigured when no webhook secret is set, and StripeCallError when
    the signature does not verify. Both must become a 400 at the router: processing an
    unverified payload is how an attacker sets their own plan to Sovereign.
    """
    secret = webhook_secret()
    if not secret:
        raise StripeNotConfigured(
            "%s is not set, so webhook payloads cannot be authenticated and are "
            "refused. Set it to the endpoint's signing secret from the Stripe "
            "dashboard." % WEBHOOK_SECRET_ENV
        )
    if not signature_header:
        raise StripeCallError("Missing Stripe-Signature header.")
    # Stripe's v1 signature scheme is HMAC-SHA256(timestamp + "." + raw_body).
    # Implement the small verification primitive locally so a Virement-only install
    # never needs the optional Stripe SDK just to import or test its webhook route.
    # Checkout/customer-portal operations still use the SDK lazily in _client().
    import hashlib
    import hmac
    import json
    import time
    try:
        parts = {}
        for item in signature_header.split(","):
            key, sep, value = item.partition("=")
            if sep:
                parts.setdefault(key.strip(), []).append(value.strip())
        timestamp = int((parts.get("t") or [""])[0])
        signatures = parts.get("v1") or []
        tolerance = int(os.environ.get("STRIPE_WEBHOOK_TOLERANCE_SECONDS", "300"))
        if not signatures or tolerance < 0 or abs(int(time.time()) - timestamp) > tolerance:
            raise ValueError("missing signature or timestamp outside tolerance")
        signed_payload = str(timestamp).encode("ascii") + b"." + payload
        expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
        if not any(hmac.compare_digest(expected, candidate) for candidate in signatures):
            raise ValueError("signature mismatch")
        event = json.loads(payload.decode("utf-8"))
        if not isinstance(event, dict) or not event.get("type") or not event.get("id"):
            raise ValueError("event payload is not a valid Stripe event object")
        return event
    except Exception as exc:  # noqa: BLE001 - signature/format failures all map to 400
        raise StripeCallError("Webhook signature verification failed: %s" % str(exc)[:200]) from exc


# ---------------------------------------------------------------------- helpers
def _error_code(exc: Optional[BaseException]) -> str:
    """Stripe's machine-readable error code, when the exception carries one."""
    if exc is None:
        return ""
    for attr in ("code", "error_code"):
        value = getattr(exc, attr, None)
        if isinstance(value, str) and value:
            return value
    # Stripe errors expose `.error` as a dict-like object.
    err = getattr(exc, "error", None)
    if err is not None:
        code = getattr(err, "code", None) or (err.get("code") if hasattr(err, "get") else None)
        if isinstance(code, str):
            return code
    return ""


def _error_message(exc: Optional[BaseException]) -> str:
    """A short, secret-free description of a provider failure.

    The API key is never in these messages, but a full Stripe repr can be long, so it
    is truncated and the key is stripped defensively.
    """
    if exc is None:
        return "unknown provider error"
    text = str(exc) or type(exc).__name__
    key = secret_key()
    if key and key in text:
        text = text.replace(key, "[redacted]")
    return text if len(text) <= 300 else text[:300] + "..."


def webhook_idempotency_key(event_id: str) -> str:
    """Stable key for applying one event exactly once."""
    return "evt:%s" % (event_id or "")
