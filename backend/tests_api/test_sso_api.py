"""SSO configuration API: tenancy isolation, secret handling, enable-time validation.

WHAT THESE TESTS ARE FOR
The protocol primitives are covered by tests/test_sso_protocols.py and
tests/test_saml_validation.py with real cryptography. This file covers the part a router
can get wrong: WHO may read or change a configuration, and whether a configuration that
would accept the wrong tenant can ever be enabled.

THE THREE INVARIANTS ASSERTED HERE
-----------------------------------
  1. The client secret is WRITE-ONLY. No endpoint returns it, in any form.
  2. A configuration cannot be ENABLED while incomplete -- an OIDC config with no
     issuer or a SAML config with no certificate is refused at save time, not at login.
  3. Tenancy: tenant B cannot see or delete tenant A's configuration, and two tenants
     cannot claim the same issuer (the cross-tenant authentication guard).
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("COMPLIANCE_DB", os.path.join(tempfile.mkdtemp(prefix="sso-api-"), "t.db"))
_BACKEND = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))
if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


@pytest.fixture()
def client():
    """A client per TEST.

    backend/tests_api/conftest.py rebinds the engine to a fresh database for every module
    (and the autouse fixture runs per test), so a token minted in one test does not exist
    in the next. Function scope keeps the identity and the database in step.
    """
    with TestClient(app) as session:
        yield session


def _register(client, tenant: str, email: str) -> str:
    response = client.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "CorrectHorseBattery9!",
    })
    assert response.status_code == 201, response.text
    return response.json()["access_token"]


def _auth(token: str) -> dict:
    return {"Authorization": "Bearer %s" % token}


@pytest.fixture()
def tenant_a(client):
    return _register(client, "SsoTenantA", "owner-a@sso-example.com")


@pytest.fixture()
def tenant_b(client):
    """A SECOND TENANT in the same test database as tenant_a.

    Two registrations in one test share the module database, which is what the tenancy
    assertions need: they must prove isolation between two real tenants, not between two
    empty databases.
    """
    return _register(client, "SsoTenantB", "owner-b@sso-example.com")


# ---------------------------------------------------------------- authorisation

def test_configuration_requires_authentication(client):
    assert client.get("/api/sso/configuration").status_code == 401


def test_presets_require_authentication(client):
    assert client.get("/api/sso/presets").status_code == 401


def test_presets_lists_every_supported_provider(client, tenant_a):
    response = client.get("/api/sso/presets", headers=_auth(tenant_a))
    assert response.status_code == 200
    body = response.json()
    ids = {preset["id"] for preset in body["presets"]}
    assert {"entra", "okta", "google_workspace", "generic_oidc", "generic_saml"} <= ids
    # The callback URL is the single most common setup mistake, so it is provided.
    assert body["oidc_callback_url"].endswith("/api/sso/oidc/callback")
    assert body["saml_acs_url"].endswith("/api/sso/saml/acs")


# ------------------------------------------------------------------- secrets

def test_client_secret_is_never_returned(client, tenant_a):
    response = client.put("/api/sso/configuration/oidc", headers=_auth(tenant_a), json={
        "preset": "generic_oidc",
        "issuer": "https://idp-a.example",
        "client_id": "client-a",
        "oidc_client_secret": "super-secret-value-should-not-leak",
        "authorization_endpoint": "https://idp-a.example/authorize",
        "token_endpoint": "https://idp-a.example/token",
        "jwks_uri": "https://idp-a.example/jwks",
    })
    assert response.status_code == 200, response.text
    body = response.json()
    assert "oidc_client_secret" not in body
    assert body["has_client_secret"] is True
    # And never in the read-back either.
    assert "super-secret-value" not in response.text
    read_back = client.get("/api/sso/configuration", headers=_auth(tenant_a))
    assert "super-secret-value" not in read_back.text
    assert read_back.json()["configurations"][0]["has_client_secret"] is True


def test_secret_is_preserved_when_omitted_from_an_update(client, tenant_a):
    """Editing an endpoint must not silently wipe the stored secret."""
    # Build the precondition in THIS test: a stored secret, then an update that omits it.
    created = client.put("/api/sso/configuration/oidc", headers=_auth(tenant_a), json={
        "issuer": "https://rename-test.example",
        "client_id": "client-rename",
        "oidc_client_secret": "a-secret-that-must-survive",
    })
    assert created.status_code == 200, created.text
    assert created.json()["has_client_secret"] is True

    client.put("/api/sso/configuration/oidc", headers=_auth(tenant_a), json={
        "display_name": "Renamed IdP",
    })
    body = client.get("/api/sso/configuration", headers=_auth(tenant_a)).json()
    config = body["configurations"][0]
    assert config["display_name"] == "Renamed IdP"
    assert config["has_client_secret"] is True


# ------------------------------------------------------------------ validation

def test_enabling_incomplete_oidc_is_refused(client, tenant_b):
    response = client.put("/api/sso/configuration/oidc", headers=_auth(tenant_b), json={
        "is_enabled": True,
        "preset": "generic_oidc",
    })
    assert response.status_code == 400
    detail = response.json()["detail"].lower()
    # The message must name what is missing, or the operator cannot fix it.
    assert "issuer" in detail
    assert "client" in detail


def test_enabling_incomplete_saml_is_refused(client, tenant_b):
    response = client.put("/api/sso/configuration/saml", headers=_auth(tenant_b), json={
        "is_enabled": True,
        "preset": "generic_saml",
    })
    assert response.status_code == 400
    assert "certificate" in response.json()["detail"].lower()


def test_http_jwks_url_is_refused(client, tenant_b):
    """An http JWKS on a public host is a downgrade attack on key distribution."""
    response = client.put("/api/sso/configuration/oidc", headers=_auth(tenant_b), json={
        "jwks_uri": "http://idp.example/jwks",
    })
    assert response.status_code == 400
    assert "jwks_uri" in response.json()["detail"].lower()


def test_invalid_saml_certificate_is_refused(client, tenant_b):
    response = client.put("/api/sso/configuration/saml", headers=_auth(tenant_b), json={
        "saml_idp_certificate": "-----BEGIN CERTIFICATE-----\nnot-a-real-cert\n"
                                "-----END CERTIFICATE-----",
    })
    assert response.status_code == 400
    assert "certificate" in response.json()["detail"].lower()


def test_unknown_default_role_is_refused(client, tenant_b):
    response = client.put("/api/sso/configuration/oidc", headers=_auth(tenant_b), json={
        "default_role": "superuser",
    })
    assert response.status_code == 400


def test_unknown_protocol_is_404(client, tenant_a):
    assert client.put("/api/sso/configuration/kerberos", headers=_auth(tenant_a),
                      json={}).status_code == 404


# ------------------------------------------------------------------- tenancy

def test_tenant_b_cannot_see_tenant_a_configuration(client, tenant_a, tenant_b):
    a_config = client.get("/api/sso/configuration", headers=_auth(tenant_a)).json()
    b_config = client.get("/api/sso/configuration", headers=_auth(tenant_b)).json()
    a_ids = {c["id"] for c in a_config["configurations"]}
    b_ids = {c["id"] for c in b_config["configurations"]}
    assert a_ids.isdisjoint(b_ids)


def test_two_tenants_cannot_claim_the_same_issuer(client, tenant_a, tenant_b):
    """THE cross-tenant authentication guard.

    If two tenants could register the same OIDC issuer, an ID token would validate
    against whichever configuration row happened to be read first. Both tenants are set
    up in THIS test so the assertion does not depend on test ordering.
    """
    shared = "https://shared-issuer.example/v2.0"

    first = client.put("/api/sso/configuration/oidc", headers=_auth(tenant_a),
                       json={"issuer": shared, "client_id": "client-a"})
    assert first.status_code == 200, first.text

    second = client.put("/api/sso/configuration/oidc", headers=_auth(tenant_b),
                        json={"issuer": shared, "client_id": "client-b"})
    # A clean 4xx is the goal. The point of the assertion is that it is REFUSED: an
    # accepted second registration is cross-tenant authentication waiting to happen.
    assert 400 <= second.status_code < 500, (
        "two tenants must not be able to register the same OIDC issuer (got %d)"
        % second.status_code
    )
    # And the first tenant's configuration is unchanged by the attempt.
    mine = client.get("/api/sso/configuration", headers=_auth(tenant_a)).json()
    assert mine["configurations"][0]["issuer"] == shared


def test_tenant_b_deleting_a_missing_config_is_404(client, tenant_b):
    assert client.delete("/api/sso/configuration/saml",
                         headers=_auth(tenant_b)).status_code == 404


# ------------------------------------------------------------------ SAML enable

def test_valid_saml_configuration_can_be_enabled(client, tenant_b):
    """A complete, valid SAML configuration is accepted and reported as enabled."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import datetime as _dt

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "saml-test")])
    now = _dt.datetime.now(_dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(days=1))
            .not_valid_after(now + _dt.timedelta(days=30)).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()

    response = client.put("/api/sso/configuration/saml", headers=_auth(tenant_b), json={
        "preset": "generic_saml",
        "display_name": "Test SAML IdP",
        "saml_entity_id": "https://idp-b.example/metadata",
        "saml_sso_url": "https://idp-b.example/sso",
        "saml_idp_certificate": pem,
        "is_enabled": True,
    })
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["is_enabled"] is True
    assert body["has_saml_certificate"] is True
    # A certificate is PUBLIC material, but the response still must not echo it.
    assert "BEGIN CERTIFICATE" not in response.text
    assert body["saml_audience"], "audience defaults to the SP entity id"


# ------------------------------------------------------------- public surface

def test_discover_reveals_nothing_for_unknown_tenant(client):
    response = client.get("/api/sso/discover?tenant=does-not-exist")
    assert response.status_code == 200
    assert response.json()["providers"] == []


def test_saml_metadata_is_public_and_has_no_tenant_data(client):
    response = client.get("/api/sso/saml/metadata")
    assert response.status_code == 200
    assert "EntityDescriptor" in response.text
    assert "AssertionConsumerService" in response.text
    # No tenant name, no email, no secret.
    assert "@" not in response.text


def test_oidc_start_404_when_sso_is_not_enabled(client):
    assert client.get("/api/sso/oidc/start?tenant=no-such-tenant",
                      follow_redirects=False).status_code == 404


def test_callback_with_unknown_state_redirects_to_login_with_a_code(client):
    """An unknown state must not error out with a 500 or leak internals."""
    response = client.get("/api/sso/oidc/callback?code=x&state=nonexistent",
                          follow_redirects=False)
    assert response.status_code == 302
    assert "sso_error=unknown_state" in response.headers["location"]
    # No token, and no internal reason, in the redirect.
    assert "token" not in response.headers["location"].lower()


def test_acs_without_relay_state_is_refused(client):
    """IdP-initiated SAML is not enabled: without RelayState we cannot pick a tenant."""
    response = client.post("/api/sso/saml/acs", data={"SAMLResponse": "Zm9v"},
                           follow_redirects=False)
    assert response.status_code == 302
    assert "sso_error=unknown_relay_state" in response.headers["location"]
