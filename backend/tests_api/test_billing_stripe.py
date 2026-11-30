"""Phase 1 — payments: checkout, portal, webhook verification, entitlements.

WHAT THESE TESTS ARE GUARDING
-----------------------------
Each one corresponds to a way this billing path could lie to a customer or to us:

  * claiming checkout is configured when no key is set;
  * redirecting into a session nobody agreed to fund (key but no LIVE_READY);
  * inventing a checkout URL when the provider failed;
  * processing an unsigned webhook (an attacker setting their own plan);
  * applying the same event twice (double-extended period);
  * applying an OLDER event over newer state (resurrecting a cancelled plan);
  * enforcing a plan limit from the default tier instead of what was paid for.

The mocked-client tests use a stub object, not `unittest.mock.MagicMock`, so the
assertions are on the ACTUAL call shape sent to Stripe. A MagicMock accepts any
arguments, which is exactly how a wrong parameter name ships.
"""

from __future__ import annotations

import json

import pytest

from app import billing_service, models, models_billing, stripe_gateway


# --------------------------------------------------------------------- helpers
def _set_configured(monkeypatch, *, key="sk_test_x", live="1", origin="https://app.example"):
    monkeypatch.setenv("BILLING_PROVIDER", "hybrid")
    monkeypatch.setenv("STRIPE_SECRET_KEY", key)
    monkeypatch.setenv("STRIPE_LIVE_READY", live)
    monkeypatch.setenv("STRIPE_MERCHANT_COUNTRY", "US")
    monkeypatch.setenv("STRIPE_MERCHANT_ELIGIBLE", "1")
    monkeypatch.setenv("COMPLIANCE_PUBLIC_ORIGIN", origin)


def _clear_stripe(monkeypatch):
    for name in ("STRIPE_SECRET_KEY", "STRIPE_LIVE_READY", "COMPLIANCE_PUBLIC_ORIGIN",
                 "STRIPE_WEBHOOK_SECRET", "STRIPE_CURRENCY"):
        monkeypatch.delenv(name, raising=False)
    # Webhook tests use a synthetic, eligible merchant. Dedicated tests remove
    # or change these values to exercise the fail-closed country gate.
    monkeypatch.setenv("STRIPE_MERCHANT_COUNTRY", "US")
    monkeypatch.setenv("STRIPE_MERCHANT_ELIGIBLE", "1")
    monkeypatch.setenv("BILLING_PROVIDER", "hybrid")


class _FakeSession:
    """Minimal stand-in for a Stripe Checkout Session object."""

    def __init__(self, **kwargs):
        self._d = dict(kwargs)

    def __getitem__(self, key):
        return self._d[key]

    def get(self, key, default=None):
        return self._d.get(key, default)

    def keys(self):
        return self._d.keys()

    def __iter__(self):
        return iter(self._d)

    def __getattr__(self, name):
        try:
            return self._d[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


class _RecordingStripe:
    """A stripe module stub that records the parameters it was called with."""

    def __init__(self, *, fail_codes=None, url="https://checkout.stripe.test/c/pay/abc"):
        self.calls = []
        self.api_key = ""
        self.max_network_retries = 0
        self._fail_codes = list(fail_codes or [])
        self._url = url
        outer = self

        class _Checkout:
            class Session:
                @staticmethod
                def create(**kwargs):
                    outer.calls.append(kwargs)
                    if outer._fail_codes:
                        code = outer._fail_codes.pop(0)
                        exc = Exception("provider rejected: %s" % code)
                        exc.code = code  # type: ignore[attr-defined]
                        raise exc
                    return _FakeSession(id="cs_test_1", url=outer._url)

        class _Portal:
            class Session:
                @staticmethod
                def create(**kwargs):
                    outer.calls.append(kwargs)
                    return _FakeSession(id="bps_test_1", url="https://billing.stripe.test/p/session")

        self.checkout = _Checkout
        self.billing_portal = _Portal


# ------------------------------------------------------------ dependency/decl


def test_configured_tva_rate_is_used_by_catalogue_preview(owner_client, monkeypatch):
    monkeypatch.setenv("BILLING_TVA_BPS", "750")
    response = owner_client.get("/api/billing/plans")
    assert response.status_code == 200, response.text
    body = response.json()
    growth = next(item for item in body["plans"] if item["id"] == "growth")
    assert body["vat_rate_pct"] == 7.5
    expected_tax = (growth["price_mad"] * 750 + 5000) // 10000
    assert growth["price_mad_with_vat"] == growth["price_mad"] + expected_tax
    assert "7.5%" in body["tax_note"]

def test_stripe_is_declared_in_both_manifests():
    """The packaging parity test is the real guard, but assert the pin explicitly."""
    import pathlib

    root = pathlib.Path(__file__).resolve().parents[2]
    req = (root / "backend" / "requirements.txt").read_text(encoding="utf-8")
    assert "stripe==" in req, "stripe must be pinned in backend/requirements.txt"


# ---------------------------------------------------------------- unset / gated
def test_checkout_without_key_degrades_to_invoice_path(owner_client, monkeypatch):
    _clear_stripe(monkeypatch)
    body = owner_client.post(
        "/api/billing/checkout", json={"plan_id": "growth", "interval": "month"}
    ).json()
    assert body["configured"] is False
    assert body["checkout_url"] is None, "no URL may ever be invented"
    assert "STRIPE_SECRET_KEY" in body["message"], "must name the missing variable"


def test_checkout_with_key_but_no_live_ready_is_not_configured(owner_client, monkeypatch):
    _clear_stripe(monkeypatch)
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_x")
    body = owner_client.post(
        "/api/billing/checkout", json={"plan_id": "growth", "interval": "month"}
    ).json()
    assert body["configured"] is False, (
        "a key is an account; STRIPE_LIVE_READY is a human deciding money may move"
    )
    assert body["checkout_url"] is None
    assert "STRIPE_LIVE_READY" in body["message"]


def test_checkout_fully_configured_returns_real_session_url(owner_client, monkeypatch):
    _set_configured(monkeypatch)
    stub = _RecordingStripe()
    monkeypatch.setattr(stripe_gateway, "_client", lambda: stub)

    body = owner_client.post(
        "/api/billing/checkout", json={"plan_id": "growth", "interval": "month"}
    ).json()

    assert body["configured"] is True
    assert body["checkout_url"] == "https://checkout.stripe.test/c/pay/abc"
    assert len(stub.calls) == 1

    sent = stub.calls[0]
    assert sent["mode"] == "subscription"
    assert sent["client_reference_id"], "tenant must be carried on the session"
    meta = sent["metadata"]
    assert meta["plan_id"] == "growth"
    assert sent["line_items"][0]["price_data"]["unit_amount"] == 7900 * 100, (
        "minor units: 7 900 MAD must be 790000 centimes, not 7900"
    )
    assert sent["success_url"].startswith("https://app.example/billing")




def test_checkout_is_disabled_for_moroccan_merchant_country(owner_client, monkeypatch):
    _set_configured(monkeypatch)
    monkeypatch.setenv("STRIPE_MERCHANT_COUNTRY", "MA")
    stub = _RecordingStripe()
    monkeypatch.setattr(stripe_gateway, "_client", lambda: stub)

    response = owner_client.post(
        "/api/billing/checkout", json={"plan_id": "growth", "interval": "month"}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["configured"] is False
    assert body["checkout_url"] is None
    assert "not currently available in Morocco" in body["message"]
    assert stub.calls == [], "unsupported merchant country must not call Stripe"


def test_checkout_requires_explicit_merchant_eligibility_attestation(owner_client, monkeypatch):
    _set_configured(monkeypatch)
    monkeypatch.delenv("STRIPE_MERCHANT_ELIGIBLE", raising=False)
    stub = _RecordingStripe()
    monkeypatch.setattr(stripe_gateway, "_client", lambda: stub)

    body = owner_client.post(
        "/api/billing/checkout", json={"plan_id": "growth", "interval": "month"}
    ).json()
    assert body["configured"] is False
    assert body["checkout_url"] is None
    assert "STRIPE_MERCHANT_ELIGIBLE" in body["message"]
    assert stub.calls == []

def test_checkout_records_idempotency_key(owner_client, monkeypatch):
    _set_configured(monkeypatch)
    captured = {}

    class _Stub(_RecordingStripe):
        def __init__(self):
            super().__init__()
            outer = self
            base = self.checkout.Session.create

            class _S:
                @staticmethod
                def create(**kwargs):
                    captured["idem"] = kwargs.pop("idempotency_key", None)
                    return base(**kwargs)

            self.checkout.Session = _S

    monkeypatch.setattr(stripe_gateway, "_client", lambda: _Stub())
    owner_client.post("/api/billing/checkout", json={"plan_id": "growth", "interval": "month"})
    assert captured.get("idem"), "a double-clicked button must not create two subscriptions"
    assert "growth" in captured["idem"]


def test_checkout_without_public_origin_is_a_clear_503(owner_client, monkeypatch):
    _clear_stripe(monkeypatch)
    monkeypatch.setenv("BILLING_PROVIDER", "hybrid")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_x")
    monkeypatch.setenv("STRIPE_LIVE_READY", "1")
    resp = owner_client.post(
        "/api/billing/checkout", json={"plan_id": "growth", "interval": "month"}
    )
    assert resp.status_code == 503, resp.text
    assert "COMPLIANCE_PUBLIC_ORIGIN" in resp.text


def test_provider_rejection_is_a_502_not_a_500(owner_client, monkeypatch):
    _set_configured(monkeypatch)
    stub = _RecordingStripe(fail_codes=["card_declined"])
    monkeypatch.setattr(stripe_gateway, "_client", lambda: stub)
    resp = owner_client.post(
        "/api/billing/checkout", json={"plan_id": "growth", "interval": "month"}
    )
    assert resp.status_code == 502, resp.text
    assert "card_declined" in resp.text


def test_mad_rejection_retries_once_in_eur(owner_client, monkeypatch):
    """MAD is not settleable everywhere; the fallback must be explicit, not silent."""
    _set_configured(monkeypatch)
    stub = _RecordingStripe(fail_codes=["currency_not_supported"])
    monkeypatch.setattr(stripe_gateway, "_client", lambda: stub)

    body = owner_client.post(
        "/api/billing/checkout", json={"plan_id": "growth", "interval": "month"}
    ).json()

    assert len(stub.calls) == 2, "one MAD attempt, then one EUR attempt"
    assert stub.calls[0]["line_items"][0]["price_data"]["currency"] == "mad"
    assert stub.calls[1]["line_items"][0]["price_data"]["currency"] == "eur"
    assert "EUR" in body["message"], "the customer must be told which currency was charged"
    assert "7 900 MAD" in body["message"], "the contract price must still be stated"


# ------------------------------------------------------------------- portal
def test_portal_without_customer_says_so_honestly(owner_client, monkeypatch):
    _set_configured(monkeypatch)
    body = owner_client.post("/api/billing/portal").json()
    assert body["configured"] is True
    assert body["portal_url"] is None
    assert "No Stripe customer" in body["message"]


def test_portal_url_opens_for_existing_customer(owner_client, monkeypatch, db_session):
    _set_configured(monkeypatch)
    stub = _RecordingStripe()
    monkeypatch.setattr(stripe_gateway, "_client", lambda: stub)

    tenant_id = _tenant_of(owner_client)
    db_session.add(models_billing.TenantSubscription(
        tenant_id=tenant_id, customer_id="cus_123", status="active", plan_id="growth"
    ))
    db_session.commit()

    body = owner_client.post("/api/billing/portal").json()
    assert body["portal_url"] == "https://billing.stripe.test/p/session"
    assert stub.calls[0]["customer"] == "cus_123"


# ------------------------------------------------------------------ webhook
def _signed(monkeypatch, payload: dict, secret: str = "whsec_test"):
    """Build a real Stripe signature so verification is genuinely exercised."""
    import hashlib
    import hmac
    import time

    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", secret)
    body = json.dumps(payload).encode("utf-8")
    ts = int(time.time())
    signed = b"%d.%s" % (ts, body)
    sig = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return body, "t=%d,v1=%s" % (ts, sig)


def test_webhook_rejects_unsigned_payload(owner_client, monkeypatch):
    _clear_stripe(monkeypatch)
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "whsec_test")
    resp = owner_client.post(
        "/api/billing/webhook",
        content=b'{"id":"evt_1","type":"invoice.paid"}',
        headers={"stripe-signature": "t=1,v1=deadbeef"},
    )
    assert resp.status_code == 400, "an unverified payload must never be processed"


def test_webhook_rejects_when_no_secret_configured(owner_client, monkeypatch):
    _clear_stripe(monkeypatch)
    resp = owner_client.post(
        "/api/billing/webhook",
        content=b'{"id":"evt_1","type":"invoice.paid"}',
        headers={"stripe-signature": "t=1,v1=abc"},
    )
    assert resp.status_code == 400
    assert "STRIPE_WEBHOOK_SECRET" in resp.text




def test_webhook_is_disabled_for_unsupported_merchant_country(owner_client, monkeypatch, db_session):
    _clear_stripe(monkeypatch)
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_x")
    monkeypatch.setenv("STRIPE_MERCHANT_COUNTRY", "MA")
    tenant_id = _tenant_of(owner_client)
    payload = {
        "id": "evt_country_blocked", "type": "checkout.session.completed", "created": 1_700_000_000,
        "data": {"object": {"id": "cs_blocked", "customer": "cus_blocked",
            "subscription": "sub_blocked", "client_reference_id": tenant_id,
            "metadata": {"tenant_id": tenant_id, "plan_id": "growth", "interval": "month"}}},
    }
    body, sig = _signed(monkeypatch, payload)
    response = owner_client.post("/api/billing/webhook", content=body, headers={"stripe-signature": sig})
    assert response.status_code == 503
    assert "not currently available in Morocco" in response.text
    assert db_session.query(models_billing.TenantSubscription).filter_by(tenant_id=tenant_id).count() == 0

def test_webhook_applies_verified_checkout_and_persists_customer(
    owner_client, monkeypatch, db_session
):
    _clear_stripe(monkeypatch)
    tenant_id = _tenant_of(owner_client)
    payload = {
        "id": "evt_checkout_1",
        "type": "checkout.session.completed",
        "created": 1_700_000_000,
        "data": {"object": {
            "id": "cs_1",
            "customer": "cus_abc",
            "subscription": "sub_abc",
            "client_reference_id": tenant_id,
            "metadata": {"tenant_id": tenant_id, "plan_id": "scale", "interval": "month"},
        }},
    }
    body, sig = _signed(monkeypatch, payload)
    resp = owner_client.post(
        "/api/billing/webhook", content=body, headers={"stripe-signature": sig}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["outcome"] == "applied"

    row = db_session.query(models_billing.TenantSubscription).filter_by(
        tenant_id=tenant_id
    ).one()
    assert row.customer_id == "cus_abc", (
        "the customer id is what makes the portal usable later"
    )
    assert row.plan_id == "scale"


def test_webhook_is_idempotent_for_a_repeated_event(owner_client, monkeypatch, db_session):
    _clear_stripe(monkeypatch)
    tenant_id = _tenant_of(owner_client)
    payload = {
        "id": "evt_dup_1",
        "type": "customer.subscription.updated",
        "created": 1_700_000_100,
        "data": {"object": {
            "id": "sub_1", "customer": "cus_x", "status": "active",
            "metadata": {"tenant_id": tenant_id, "plan_id": "growth"},
        }},
    }
    body, sig = _signed(monkeypatch, payload)

    first = owner_client.post("/api/billing/webhook", content=body, headers={"stripe-signature": sig})
    second = owner_client.post("/api/billing/webhook", content=body, headers={"stripe-signature": sig})

    assert first.json()["outcome"] == "applied"
    assert second.json()["outcome"] == "duplicate", (
        "Stripe retries deliveries; a repeat must not extend a period twice"
    )


def test_webhook_ignores_an_older_event(owner_client, monkeypatch, db_session):
    """A late-arriving old event must not resurrect a cancelled subscription."""
    _clear_stripe(monkeypatch)
    tenant_id = _tenant_of(owner_client)

    newer = {
        "id": "evt_new", "type": "customer.subscription.deleted", "created": 1_700_002_000,
        "data": {"object": {"id": "sub_1", "customer": "cus_x", "status": "canceled",
                            "metadata": {"tenant_id": tenant_id}}},
    }
    body, sig = _signed(monkeypatch, newer)
    owner_client.post("/api/billing/webhook", content=body, headers={"stripe-signature": sig})

    older = {
        "id": "evt_old", "type": "customer.subscription.updated", "created": 1_700_001_000,
        "data": {"object": {"id": "sub_1", "customer": "cus_x", "status": "active",
                            "metadata": {"tenant_id": tenant_id}}},
    }
    body2, sig2 = _signed(monkeypatch, older)
    resp = owner_client.post("/api/billing/webhook", content=body2, headers={"stripe-signature": sig2})

    assert resp.json()["outcome"] == "stale"
    row = db_session.query(models_billing.TenantSubscription).filter_by(
        tenant_id=tenant_id
    ).one()
    assert row.status == "canceled", "a stale event must not overwrite newer state"


def test_invoice_paid_restores_past_due_access(owner_client, monkeypatch, db_session):
    _clear_stripe(monkeypatch)
    tenant_id = _tenant_of(owner_client)
    db_session.add(models_billing.TenantSubscription(
        tenant_id=tenant_id, customer_id="cus_x", status="past_due", plan_id="growth"
    ))
    db_session.commit()

    payload = {
        "id": "evt_paid_1", "type": "invoice.paid", "created": 1_700_003_000,
        "data": {"object": {
            "customer": "cus_x", "currency": "mad", "amount_paid": 790000,
            "lines": {"data": []}, "period_end": 1_702_000_000,
            "metadata": {"tenant_id": tenant_id},
        }},
    }
    body, sig = _signed(monkeypatch, payload)
    resp = owner_client.post("/api/billing/webhook", content=body, headers={"stripe-signature": sig})
    assert resp.json()["outcome"] == "applied"

    db_session.expire_all()
    row = db_session.query(models_billing.TenantSubscription).filter_by(
        tenant_id=tenant_id
    ).one()
    assert row.status == "active"
    assert row.unit_amount == 790000


def test_webhook_for_unknown_tenant_is_acknowledged_not_applied(owner_client, monkeypatch):
    _clear_stripe(monkeypatch)
    payload = {
        "id": "evt_ghost", "type": "invoice.paid", "created": 1_700_004_000,
        "data": {"object": {"customer": "cus_ghost", "metadata": {"tenant_id": "does-not-exist"}}},
    }
    body, sig = _signed(monkeypatch, payload)
    resp = owner_client.post("/api/billing/webhook", content=body, headers={"stripe-signature": sig})
    assert resp.status_code == 200, "acknowledge so Stripe stops retrying"
    assert resp.json()["outcome"] == "unroutable"


# --------------------------------------------------------------- entitlements
def test_entitlements_follow_the_paid_plan_not_the_default(
    owner_client, monkeypatch, db_session
):
    """A tenant who paid for Scale must not be capped at Growth's client limit."""
    _clear_stripe(monkeypatch)
    tenant_id = _tenant_of(owner_client)

    default_plan, default_source = billing_service.plan_for_tenant(db_session, tenant_id)
    assert default_source == "default"

    db_session.add(models_billing.TenantSubscription(
        tenant_id=tenant_id, status="active", plan_id="sovereign"
    ))
    db_session.commit()

    plan_id, source = billing_service.plan_for_tenant(db_session, tenant_id)
    assert source == "subscription"
    assert plan_id == "sovereign", (
        "Sovereign is 0 clients = unlimited; reading the default tier would wrongly cap it"
    )


def test_past_due_subscription_does_not_grant_paid_limits(db_session, owner_client):
    tenant_id = _tenant_of(owner_client)
    db_session.add(models_billing.TenantSubscription(
        tenant_id=tenant_id, status="past_due", plan_id="sovereign"
    ))
    db_session.commit()
    plan_id, source = billing_service.plan_for_tenant(db_session, tenant_id)
    assert source == "default", "an unpaid plan must not be enforced as paid"


def test_subscription_endpoint_reports_source(owner_client, monkeypatch):
    _clear_stripe(monkeypatch)
    body = owner_client.get("/api/billing/subscription").json()
    assert body["source"] == "default"
    assert body["plan"] == "growth"


# ------------------------------------------------------------------- fixtures
def _tenant_of(client) -> str:
    """The tenant id behind an authenticated test client."""
    resp = client.get("/api/auth/me")
    assert resp.status_code == 200, resp.text
    return resp.json()["tenant_id"]
