"""API contract tests for the route-level integration catalogue.

`GET /api/integrations` is the endpoint the integrations screen renders. It is
separate from the per-client credential routes on purpose: the catalogue is a
property of the product (what can this build collect?), while connection state is
a property of one engagement.

The invariants under test:
  * all 13 wired providers are present, with counts derived from the YAML
    catalogues (sum 369) rather than hardcoded;
  * `client_id` is optional and, when absent, nothing is reported as connected --
    the endpoint must never borrow another client's state;
  * when a credential exists, exactly that provider reports connected and carries
    `last_used_at`;
  * a catalogued provider is only ever advertised as connectable when the monitor
    can actually dispatch it (collector_available), which is the silent-zero-
    evidence trap;
  * a client belonging to another tenant cannot be probed for connection state.
"""

from __future__ import annotations

import json
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c


def _register(c, email: str = "", tenant: str = "Acme Consulting"):
    # Unique per call: the API test suite shares one on-disk SQLite database, so a
    # fixed address collides with any earlier run or sibling test that used it.
    email = email or f"catalog-{uuid.uuid4().hex[:12]}@acme.example"
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123"})
    assert r.status_code == 201, r.text
    body = r.json()
    return {"Authorization": "Bearer " + body["access_token"]}, body


def _new_client(c, headers, name: str = "Acme Corp") -> str:
    r = c.post("/api/clients", json={
        "legal_name": name, "sector": "tech", "country": "MA"}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()["id"]


EXPECTED = {
    "aws": 89, "gcp": 52, "azure": 36, "google_workspace": 34, "cloudflare": 30,
    "entra": 25, "kubernetes": 24, "okta": 20, "database": 18, "mdm": 16,
    "perimeter": 13, "github": 8, "cicd": 4,
    "ticketing": 4, "hris": 4,
}


def test_catalog_endpoint_returns_all_fifteen_providers(client):
    headers, _ = _register(client)
    r = client.get("/api/integrations", headers=headers)
    assert r.status_code == 200, r.text

    body = r.json()
    providers = body["providers"]
    assert len(providers) == 15, sorted(p["id"] for p in providers)
    assert {p["id"] for p in providers} == set(EXPECTED)


def test_check_counts_are_live_and_total_377(client):
    headers, _ = _register(client)
    body = client.get("/api/integrations", headers=headers).json()

    counts = {p["id"]: p["check_count"] for p in body["providers"]}
    assert counts == EXPECTED, (
        f"advertised counts drifted from the YAML catalogues: {counts}"
    )
    assert body["total_check_count"] == 377 == sum(counts.values())


def test_every_provider_carries_guidance_template_and_category(client):
    headers, _ = _register(client)
    body = client.get("/api/integrations", headers=headers).json()

    for p in body["providers"]:
        assert p["name"], f"{p['id']} has no display name"
        assert p["category"] in body["categories"], (
            f"{p['id']} has category {p['category']!r} outside the declared set"
        )
        assert isinstance(p["permissions"], str) and len(p["permissions"]) > 80, (
            f"{p['id']} permission guidance is missing or too short to act on"
        )
        # A JSON object, not a string blob -- the UI renders it as editable JSON.
        assert isinstance(p["config_template"], dict) and p["config_template"], (
            f"{p['id']} config_template must be a non-empty dict"
        )
        assert isinstance(p["value"], str) and p["value"]
        assert isinstance(p["collector_available"], bool)


def test_no_provider_is_connectable_without_a_collector(client):
    headers, _ = _register(client)
    body = client.get("/api/integrations", headers=headers).json()

    unwired = [p["id"] for p in body["providers"] if not p["collector_available"]]
    assert not unwired, (
        f"{unwired} have a check catalogue but no registered collector. They would "
        f"be advertised, connected, and then collect nothing -- silently."
    )

    # And the reverse: the writable allow-list must not contain anything the
    # catalogue does not advertise (the legacy `workspace` alias is the documented
    # exception, and it is not catalogued).
    advertised = {p["id"] for p in body["providers"]}
    assert set(body["writable"]) - {"workspace"} == advertised


def test_without_client_id_nothing_is_connected(client):
    headers, _ = _register(client)
    body = client.get("/api/integrations", headers=headers).json()

    assert body["client_id"] is None
    for p in body["providers"]:
        assert p["connected"] is False
        assert p["last_used_at"] is None
        assert p["status"] == "awaiting_source", (
            "an unconnected provider must read as awaiting a source, never as a "
            "verdict"
        )


def test_connected_provider_is_reported_for_that_client_only(client):
    headers, _ = _register(client)
    cid = _new_client(client, headers, "Connected Co")

    r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": "okta", "secret": "00-super-secret-token",
        "config": {"org_url": "https://acme.okta.com"},
    })
    assert r.status_code == 201, r.text

    body = client.get(f"/api/integrations?client_id={cid}", headers=headers).json()
    by_id = {p["id"]: p for p in body["providers"]}
    assert by_id["okta"]["connected"] is True
    assert by_id["okta"]["status"] == "connected"
    assert by_id["okta"]["config"]["org_url"] == "https://acme.okta.com"

    others = [p["id"] for p in body["providers"] if p["id"] != "okta" and p["connected"]]
    assert not others, f"only the connected provider may report connected: {others}"

    # A different client of the same tenant sees an unconnected catalogue.
    other_cid = _new_client(client, headers, "Other Co")
    other = client.get(f"/api/integrations?client_id={other_cid}", headers=headers).json()
    assert all(not p["connected"] for p in other["providers"])

    # And with no client_id, nothing is connected even though a row exists.
    bare = client.get("/api/integrations", headers=headers).json()
    assert all(not p["connected"] for p in bare["providers"])


def test_catalogue_kpis_and_connected_sources_share_one_client_scope(client):
    """Catalogue summary and the connected panel describe the same workspace."""
    headers, _ = _register(client)
    cid = _new_client(client, headers, "Consistent Integrations Co")
    for provider, config in (
        ("github", {"org": "customer-org", "account_type": "auto", "repos": []}),
        ("cloudflare", {"zone_id": "zone-customer-001", "domain": "customer.example.ma"}),
    ):
        response = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
            "provider": provider, "secret": f"test-secret-{provider}", "config": config,
        })
        assert response.status_code == 201, response.text

    catalogue = client.get(f"/api/integrations?client_id={cid}", headers=headers)
    connections = client.get(f"/api/clients/{cid}/integrations", headers=headers)
    assert catalogue.status_code == 200, catalogue.text
    assert connections.status_code == 200, connections.text
    connected_in_catalogue = {p["id"] for p in catalogue.json()["providers"] if p["connected"]}
    connected_in_panel = {row["provider"] for row in connections.json()}
    assert connected_in_catalogue == connected_in_panel == {"github", "cloudflare"}
    assert sum(bool(p["connected"]) for p in catalogue.json()["providers"]) == len(connections.json()) == 2


def test_the_secret_is_never_returned_by_the_catalog(client):
    headers, _ = _register(client)
    cid = _new_client(client, headers, "Secret Co")
    client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": "github", "secret": "ghp_do_not_leak_me",
        "config": {"org": "acme"},
    })

    text = client.get(f"/api/integrations?client_id={cid}", headers=headers).text
    assert "ghp_do_not_leak_me" not in text, "the catalog leaked a credential"
    assert "ciphertext" not in text


def test_all_credentialed_providers_are_accepted_and_perimeter_requires_domain_proof(client):
    """Credentialed connectors accept credentials; Perimeter uses its own proof flow."""
    headers, _ = _register(client)
    cid = _new_client(client, headers, "All Providers Co")

    for provider in EXPECTED:
        payload = {
            "provider": provider,
            "secret": f"secret-for-{provider}",
            "config": {},
        }
        r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json=payload)
        if provider == "perimeter":
            assert r.status_code == 400, r.text
            assert "verify a domain" in r.text.lower()
            continue
        assert r.status_code == 201, (
            f"{provider} is catalogued and has a collector but the API rejected the "
            f"credential: {r.status_code} {r.text}"
        )

    listed = client.get(f"/api/clients/{cid}/integrations", headers=headers).json()
    assert {row["provider"] for row in listed} == set(EXPECTED) - {"perimeter"}


def test_unknown_provider_is_rejected_with_the_allowed_list(client):
    headers, _ = _register(client)
    cid = _new_client(client, headers, "Reject Co")

    r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": "not-a-real-provider", "secret": "x", "config": {}})
    assert r.status_code == 400
    assert "aws" in r.text.lower(), "the error should name the accepted providers"


def test_another_tenants_client_id_is_not_readable(client):
    """A guessed client id must not disclose another tenant's connection state."""
    headers_a, _ = _register(client, tenant="Tenant A")
    cid_a = _new_client(client, headers_a, "Tenant A Client")
    client.post(f"/api/clients/{cid_a}/integrations", headers=headers_a, json={
        "provider": "aws", "secret": "a-secret", "config": {}})

    headers_b, _ = _register(client, tenant="Tenant B")
    r = client.get(f"/api/integrations?client_id={cid_a}", headers=headers_b)
    assert r.status_code == 404, (
        f"tenant B read tenant A's client in the catalog: {r.status_code} {r.text}"
    )


# --------------------------------------------------------------------------- #
# Finding #10.1 -- `config` is a public field. It is stored as plain JSON and
# returned verbatim by the GET, so a secret pasted into it is a plaintext secret
# at rest AND on the wire, while looking "configured" to the operator.
#
# The contract is a per-provider allow-list derived from the documented
# `config_template`, plus a substring/key-token screen for secret-shaped names.
# Policy chosen: REJECT with a 400 that names the offending key and lists what is
# accepted. A silent strip would leave the operator believing the key was stored,
# and a value that has to be guessed at is worse than a named error.
# --------------------------------------------------------------------------- #

SECRET_KEYS = [
    "credentials_json",
    "service_account_json",
    "private_key",
    "private_key_id",
    "client_secret",
    "token",
    "password",
    "api_key",
    "secret",
    "access_key",
    "session_token",
    "authorization",
]


@pytest.mark.parametrize("key", SECRET_KEYS)
def test_a_secret_like_config_key_is_refused(client, key):
    """Each documented secret-shaped key is a 400, never a stored plaintext value."""
    headers, _ = _register(client)
    cid = _new_client(client, headers, "Secret Config Co")

    r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": "gcp",
        "secret": "the-real-secret",
        "config": {"project_id": "acme-prod", key: "LEAK-ME-PLEASE"},
    })
    assert r.status_code == 400, (
        f"config key {key!r} was accepted, so it was persisted in plaintext: "
        f"{r.status_code} {r.text}"
    )
    assert key in r.text, f"the 400 must name the offending key {key!r}: {r.text}"

    # Nothing was stored, so nothing can be returned.
    listed = client.get(f"/api/clients/{cid}/integrations", headers=headers)
    assert listed.json() == [], listed.text
    assert "LEAK-ME-PLEASE" not in listed.text


def test_dsn_is_kept_but_its_password_is_the_secret(client):
    """`dsn` is the one secret-CAPABLE key that is legitimately allow-listed.

    The `database` collector genuinely needs host/db/user, so a DSN cannot simply
    be rejected. It is therefore accepted with its password removed -- the
    password travels only in the encrypted `secret` field. This is the "strip"
    half of the reject-vs-strip decision, applied to the one key where rejecting
    would make the provider unusable.

    On a provider whose contract has no DSN at all (gcp), a stray `dsn` is not
    allow-listed, so it is dropped -- and its password must not survive that drop.
    """
    headers, _ = _register(client)
    cid = _new_client(client, headers, "DSN Policy Co")

    # database: kept, password redacted.
    r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": "database", "secret": "hunter2-db",
        "config": {"dsn": "postgresql://ro:hunter2-db@db.internal:5432/app"}})
    assert r.status_code == 201, r.text
    assert "hunter2-db" not in r.json()["config"]["dsn"], r.json()
    assert r.json()["config"]["dsn"] == "postgresql://ro@db.internal:5432/app"

    # gcp: not part of its contract, so dropped -- and never stored.
    r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": "gcp", "secret": "svc-account",
        "config": {"project_id": "acme-prod",
                   "dsn": "postgresql://ro:gcp-stray-pw@db.internal:5432/app"}})
    assert r.status_code == 201, r.text
    assert "dsn" not in r.json()["config"], r.json()
    assert "gcp-stray-pw" not in json.dumps(r.json()), r.json()


@pytest.mark.parametrize("key", [
    "credentialsJson",      # camelCase
    "CREDENTIALS_JSON",     # screaming snake
    "AwsAccessKey",         # camelCase with a secret token inside
    "db_Password",          # mixed case, embedded token
    "x-api-key",            # hyphenated
    "AuthorizationHeader",  # compound
])
def test_casing_and_separators_cannot_smuggle_a_secret_key(client, key):
    """A nested or re-cased variant must not slip past the screen."""
    headers, _ = _register(client)
    cid = _new_client(client, headers, "Case Co")

    r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": "gcp", "secret": "s", "config": {"project_id": "p", key: "v"}})
    assert r.status_code == 400, (
        f"{key!r} bypassed the secret-key screen: {r.status_code} {r.text}")


def test_a_nested_secret_is_refused_and_named_by_path(client):
    """A secret buried in a sub-object is still plaintext in the same column."""
    headers, _ = _register(client)
    cid = _new_client(client, headers, "Nested Co")

    r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": "gcp",
        "secret": "s",
        "config": {
            "project_id": "acme",
            "labels": {"env": "prod", "private_key": "-----BEGIN PRIVATE KEY-----"},
        },
    })
    assert r.status_code == 400, r.text
    assert "private_key" in r.text, f"the nested key path must be named: {r.text}"


def test_the_400_names_the_accepted_keys_for_that_provider(client):
    """A named error is only actionable if it also says what IS allowed."""
    headers, _ = _register(client)
    cid = _new_client(client, headers, "Helpful Co")

    r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": "aws", "secret": "s",
        "config": {"region": "eu-west-3", "client_secret": "leak"}})
    assert r.status_code == 400, r.text
    # `region` is a legitimate AWS key and must be advertised as acceptable.
    assert "region" in r.text, f"the error must list the allowed keys: {r.text}"


def test_the_documented_template_is_always_accepted(client):
    """The allow-list is derived from the template the operator is shown.

    If a template key were rejected, the screen would pre-fill a form the API
    refuses -- a dead end with no way forward for the user.
    """
    headers, _ = _register(client)
    # One client reused for every provider: the default plan caps client count, and
    # this test is about config acceptance, not tenancy.
    cid = _new_client(client, headers, "Template Co")
    catalogue = client.get("/api/integrations", headers=headers).json()

    for provider in catalogue["providers"]:
        template = dict(provider["config_template"])
        r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
            "provider": provider["id"], "secret": "s", "config": template})
        if provider["id"] == "perimeter":
            # Domain monitoring is credentialless: its only valid connect path is
            # a verified ownership proof followed by the explicit workspace action.
            assert r.status_code == 400, r.text
            assert "explicit perimeter connect" in r.text.lower()
            continue
        assert r.status_code == 201, (
            f"{provider['id']}: its own documented template was rejected: "
            f"{r.status_code} {r.text}")
        # The stored shape must equal the template's allow-listed keys: a template
        # key silently dropped would show as "configured" while doing nothing.
        stored = r.json()["config"]
        missing = set(template) - set(stored)
        assert not missing, (
            f"{provider['id']}: template keys {sorted(missing)} were dropped on "
            f"store, so the operator's config did not survive: {stored}")


def test_an_undocumented_non_secret_key_is_stripped_not_stored(client):
    """Allow-list means allow-list: unknown noise is dropped, not persisted.

    Rejecting unknown NON-secret keys would also be defensible, but it would break
    older clients that send extras. Stripping keeps them working while still
    guaranteeing the stored shape is the documented one.
    """
    headers, _ = _register(client)
    cid = _new_client(client, headers, "Noise Co")

    r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": "okta", "secret": "tok",
        "config": {"org_url": "https://acme.okta.com", "scratch_note": "call Bob"}})
    assert r.status_code == 201, r.text
    stored = r.json()["config"]
    assert stored.get("org_url") == "https://acme.okta.com"
    assert "scratch_note" not in stored, (
        f"an undocumented key was persisted: {stored}")


def test_the_catalogue_publishes_the_allowlist_per_provider(client):
    """The screen must be able to show the accepted keys before the user types."""
    headers, _ = _register(client)
    body = client.get("/api/integrations", headers=headers).json()

    for p in body["providers"]:
        allow = p["config_allowlist"]
        assert isinstance(allow, list) and allow, (
            f"{p['id']} publishes no allow-list, so a 400 could not be anticipated")
        assert set(allow) >= set(p["config_template"]), (
            f"{p['id']} allow-list omits keys from its own template: "
            f"{sorted(set(p['config_template']) - set(allow))}")
        assert allow == sorted(allow)
        # No advertised key may itself look secret, or the UI would invite a leak.
        from app.integration_catalog import is_secret_key
        leaked = [k for k in allow if is_secret_key(k)]
        assert not leaked, f"{p['id']} advertises secret-shaped keys: {leaked}"


def test_a_dsn_password_is_redacted_in_storage_and_response(client):
    """A DSN is the one allow-listed value that can embed a credential.

    It is kept (the collector needs host/db/user) but its password is removed: the
    real password travels only in the encrypted `secret` field and is re-injected
    in memory at dispatch time.
    """
    headers, _ = _register(client)
    cid = _new_client(client, headers, "DSN Co")

    r = client.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": "database", "secret": "hunter2-db",
        "config": {"engine": "postgresql",
                   "dsn": "postgresql://ro:hunter2-db@db.internal:5432/app"}})
    assert r.status_code == 201, r.text

    stored = r.json()["config"]
    assert "hunter2-db" not in stored["dsn"], f"DSN password persisted: {stored}"
    assert stored["dsn"] == "postgresql://ro@db.internal:5432/app", stored

    # And the password is nowhere in the DB column either, not just the response.
    from sqlalchemy import select

    from app import models
    from app.db import SessionLocal

    db = SessionLocal()
    try:
        rows = db.execute(select(models.IntegrationCredential).where(
            models.IntegrationCredential.client_id == cid)).scalars().all()
        assert rows, "the credential was not stored"
        assert all("hunter2-db" not in (row.config or "") for row in rows), (
            "a plaintext DSN password reached the config column: %r"
            % [row.config for row in rows])
    finally:
        db.close()

    text = client.get(f"/api/clients/{cid}/integrations", headers=headers).text
    assert "hunter2-db" not in text, "the GET returned the DSN password"


def test_a_legacy_row_with_a_plaintext_secret_is_filtered_on_read(client):
    """Rows written before the allow-list existed must stop leaking on read.

    The write path cannot retroactively clean them, so the GET re-filters. Without
    this, "we fixed the leak" would be true only for new rows -- and every existing
    customer would keep serving their old plaintext config.
    """
    headers, _ = _register(client)
    cid = _new_client(client, headers, "Legacy Co")

    import json

    from app import models
    from app.db import SessionLocal

    db = SessionLocal()
    try:
        rec = db.get(models.ClientRecord, cid)
        db.add(models.IntegrationCredential(
            tenant_id=rec.tenant_id,
            client_id=cid,
            provider="gcp",
            ciphertext="x",
            config=json.dumps({
                "project_id": "acme",
                "service_account_json": {"private_key": "OLD-PLAINTEXT-LEAK"},
            }),
        ))
        db.commit()
    finally:
        db.close()

    text = client.get(f"/api/clients/{cid}/integrations", headers=headers).text
    assert "OLD-PLAINTEXT-LEAK" not in text, (
        "a pre-allow-list row still serves its plaintext secret: %s" % text)

    catalogue = client.get(f"/api/integrations?client_id={cid}", headers=headers).text
    assert "OLD-PLAINTEXT-LEAK" not in catalogue, (
        "the catalogue route still serves the pre-allow-list secret: %s" % catalogue)
