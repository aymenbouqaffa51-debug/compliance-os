"""Redirects handed to browsers must remain on explicit trusted origins."""

import pytest

from app import stripe_gateway


def test_public_origin_requires_https_in_production(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_PUBLIC_ORIGIN", "https://app.example.ma")
    assert stripe_gateway.public_origin() == "https://app.example.ma"
    monkeypatch.setenv("COMPLIANCE_PUBLIC_ORIGIN", "http://app.example.ma")
    with pytest.raises(ValueError):
        stripe_gateway.public_origin()


def test_public_origin_rejects_path_query_userinfo_and_bad_schemes(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_ENV", "development")
    for origin in (
        "https://user:pass@app.example.ma",
        "https://app.example.ma/path",
        "https://app.example.ma/?next=https://evil.example",
        "javascript://app.example.ma",
    ):
        monkeypatch.setenv("COMPLIANCE_PUBLIC_ORIGIN", origin)
        with pytest.raises(ValueError):
            stripe_gateway.public_origin()


def test_provider_redirect_allowlist(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    assert stripe_gateway.validate_provider_redirect(
        "https://checkout.stripe.com/c/pay/session", "checkout"
    ).startswith("https://checkout.stripe.com/")
    for url in (
        "http://checkout.stripe.com/pay",
        "https://checkout.stripe.com.evil.example/pay",
        "https://user@checkout.stripe.com/pay",
        "https://evil.example/pay",
    ):
        with pytest.raises(ValueError):
            stripe_gateway.validate_provider_redirect(url, "checkout")


def test_custom_provider_domain_must_be_explicitly_allowed(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("STRIPE_ALLOWED_REDIRECT_HOSTS", "pay.kratossec.ma,billing.stripe.com")
    assert stripe_gateway.validate_provider_redirect("https://pay.kratossec.ma/session", "checkout")
    with pytest.raises(ValueError):
        stripe_gateway.validate_provider_redirect("https://checkout.stripe.com/session", "checkout")


def test_portal_return_url_cannot_leave_application_origin():
    assert stripe_gateway.validate_same_origin_return_url(
        "https://app.example.ma/billing?result=done", "https://app.example.ma"
    ) == "https://app.example.ma/billing?result=done"
    with pytest.raises(ValueError):
        stripe_gateway.validate_same_origin_return_url(
            "https://evil.example/billing", "https://app.example.ma"
        )
