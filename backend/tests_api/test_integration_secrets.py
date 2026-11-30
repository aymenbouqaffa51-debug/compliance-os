"""Finding #10: plaintext integration config, AWS AssumeRole, real outcome timestamps.

WHY THIS FILE EXISTS SEPARATELY FROM `test_monitor_dispatch.py`
--------------------------------------------------------------
`test_monitor_dispatch.py` already guards the collector -> dispatcher -> API
wiring. This file guards three different properties that were each verified
absent in the release-candidate audit, and it lives apart so the two sets of
assertions can be read (and edited) independently:

1. **`config` was a free-form public blob.** `POST /clients/{id}/integrations`
   stored the request's `config` dict verbatim and `GET` returned it verbatim.
   So a whole service-account JSON pasted into the "non-secret config" box was
   persisted in PLAINTEXT and echoed back on the integrations screen -- while the
   `secret` field next to it was Fernet-encrypted. The catalogue already
   documents the exact non-secret shape (`config_template`), so that template is
   the allow-list, and secret-looking keys are rejected at any depth.

2. **AWS had no cross-account path.** `collect_aws()` used the process-standard
   boto3 chain only, so a tenant's `role_arn` / `external_id` / `account_id` were
   recorded and then ignored: the platform reported its OWN account posture under
   the customer's integration. Now the role is assumed into an isolated session
   and the assumed account id is verified before anything is collected.

3. **One `last_used_at` for three different facts.** It was stamped on every
   credential after every run regardless of outcome, so "last used 5 minutes ago"
   meant "succeeded ten minutes ago" and "timed out ten minutes ago" equally.
   `record_outcomes()` now maps the collector's actual result onto
   `last_attempted_at` / `last_success_at` / `last_error_at` / `last_error`.

No test in this file returns a value: `pyproject.toml` turns
`PytestReturnNotNoneWarning` into an error, and a test that returns `True`
instead of asserting cannot fail.
"""

from __future__ import annotations

import datetime as _dt
import json
import types
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app import integration_catalog, monitor_dispatch, security
from compliance_os import collectors_cloud
from compliance_os.checks import Observation


# --------------------------------------------------------------------- fixtures
@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """No ambient variable may decide what these tests assert.

    Every dispatcher builder falls back to its collector's documented environment
    variable, and `collect_aws` reads `AWS_*` from the process. A developer with
    `AWS_ROLE_ARN` exported would otherwise see a different dispatch than CI.
    """
    for var in (
        "GITHUB_ORG", "GITHUB_TOKEN", "AWS_PROFILE", "AWS_REGION",
        "AWS_DEFAULT_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN", "AWS_ROLE_ARN", "AWS_EXTERNAL_ID", "AWS_ACCOUNT_ID",
        "GOOGLE_CLOUD_PROJECT", "GOOGLE_APPLICATION_CREDENTIALS",
        "WORKSPACE_DOMAIN", "AZURE_SUBSCRIPTION_ID", "AZURE_TENANT_ID",
        "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "ENTRA_TENANT_ID",
        "ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET", "OKTA_ORG_URL",
        "OKTA_API_TOKEN", "CLOUDFLARE_ZONE_ID", "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_DOMAIN", "K8S_MANIFEST_PATH", "MDM_PROVIDER",
        "MDM_API_TOKEN", "MDM_BASE_URL", "DATABASE_DSN",
        "DATABASE_SNAPSHOT_PATH", "CICD_PROVIDER", "CICD_API_TOKEN",
        "CICD_ORG", "PERIMETER_DOMAIN",
    ):
        monkeypatch.delenv(var, raising=False)


def _register(c, tenant: str = "Secrets Co"):
    email = "secrets-%s@acme.example" % uuid.uuid4().hex[:12]
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123"})
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}, r.json()


def _new_client(c, headers, name: str = "Secrets Client") -> str:
    r = c.post("/api/clients", json={"legal_name": name}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _connect(c, headers, cid: str, provider: str, config=None, secret="a-secret"):
    return c.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": provider, "secret": secret, "config": config or {}})


def _stored_config_text(cid: str) -> str:
    """The raw `config` column text for every integration row of a client.

    Read straight from the column, not through the API: the whole point is to
    prove what reached the DATABASE, not what the response chose to show.
    """
    from sqlalchemy import select

    from app.db import SessionLocal
    from app import models

    db = SessionLocal()
    try:
        rows = db.execute(
            select(models.IntegrationCredential).where(
                models.IntegrationCredential.client_id == cid)
        ).scalars().all()
        return "\n".join(r.config or "" for r in rows)
    finally:
        db.close()


# =========================================================================== #
# 1. The allow-list itself
# =========================================================================== #
class TestConfigAllowlist:
    """The allow-list must be derived from the documented template, not invented."""

    @pytest.mark.parametrize("provider", sorted(integration_catalog.PROVIDER_IDS))
    def test_every_catalogued_provider_has_an_allowlist(self, provider):
        allowed = integration_catalog.config_allowlist(provider)
        assert allowed, (
            "%s has no config contract, so every config it receives would be "
            "either rejected or stored unfiltered" % provider)

    @pytest.mark.parametrize("provider", sorted(integration_catalog.PROVIDER_IDS))
    def test_allowlist_covers_the_documented_template_exactly(self, provider):
        """The template is what the operator is shown; it must be storable.

        If the documented shape were not accepted, the connect form would 400 on
        the value it pre-fills -- the worst possible first-run experience.
        """
        template = integration_catalog.PROVIDER_SPECS[provider].config_template
        allowed = integration_catalog.config_allowlist(provider)
        missing = set(template) - set(allowed)
        assert not missing, (
            "%s: template keys %s are shown to the operator but not accepted"
            % (provider, sorted(missing)))

    @pytest.mark.parametrize("provider", sorted(integration_catalog.PROVIDER_IDS))
    def test_no_documented_template_key_is_itself_secret_like(self, provider):
        """A template key that trips the gate would make the provider unconfigurable."""
        for key in integration_catalog.PROVIDER_SPECS[provider].config_template:
            assert not integration_catalog.is_secret_key(key), (
                "%s: the documented config key %r is classified as secret-bearing, "
                "so the form the operator is shown cannot be submitted" % (provider, key))

    @pytest.mark.parametrize("key", [
        "credentials_json", "service_account_json", "dsn_password",
        "private_key", "private_key_id", "client_secret", "token",
        "password", "api_key", "secret", "access_key", "session_token",
        "authorization", "apiKey", "clientSecret", "privateKey",
        "API_KEY", "access-key", "sessionToken", "SECRET",
    ])
    def test_secret_like_keys_are_detected_regardless_of_case_or_separator(self, key):
        assert integration_catalog.is_secret_key(key), (
            "%r would be treated as a public config field" % key)

    @pytest.mark.parametrize("key", [
        "org", "region", "role_arn", "external_id", "account_id", "project_id",
        "subscription_id", "tenant_id", "client_id", "zone_id", "domain",
        "manifest_path", "base_url", "org_url", "provider", "engine", "repos",
        "credentials_path", "service_account_email",
    ])
    def test_genuine_public_keys_are_not_flagged(self, key):
        """Over-blocking would make the product unusable, which is its own bug."""
        assert not integration_catalog.is_secret_key(key), (
            "%r is a documented public field but was classified as secret" % key)


# =========================================================================== #
# 2. The router enforces it: reject, name the key, and never persist
# =========================================================================== #
SECRET_SHAPED = [
    ("gcp", "credentials_json"),
    ("gcp", "service_account_json"),
    ("gcp", "private_key"),
    ("entra", "client_secret"),
    ("okta", "token"),
    ("okta", "password"),
    ("cloudflare", "api_key"),
    ("aws", "access_key"),
    ("aws", "session_token"),
    ("github", "authorization"),
]


@pytest.mark.parametrize("provider,key", SECRET_SHAPED)
def test_secret_like_config_key_is_rejected_with_400_naming_it(client, provider, key):
    """REJECT, not strip -- and say which key.

    Silently deleting a pasted private key still lets the operator believe the
    credential was stored. They would never learn it travelled through a
    plaintext path, and they would never fix the integration. A 400 that names the
    key is auditable and actionable.
    """
    headers, _ = _register(client)
    cid = _new_client(client, headers)

    r = _connect(client, headers, cid, provider, config={key: "-----BEGIN PRIVATE KEY-----x"})
    assert r.status_code == 400, (
        "%s: a config key named %r was accepted; it would be stored and returned "
        "in plaintext. Got %s %s" % (provider, key, r.status_code, r.text))

    detail = r.json()["detail"]
    assert key in detail, (
        "the error must name the offending key so the operator can fix the form; "
        "got %r" % detail)
    assert "secret" in detail.lower(), (
        "the error should tell the operator to use the `secret` field instead; "
        "got %r" % detail)

    # And nothing reached the row.
    assert key not in _stored_config_text(cid), (
        "%s: the rejected key %r still reached the database" % (provider, key))


def test_rejected_config_creates_no_row_at_all(client):
    headers, _ = _register(client)
    cid = _new_client(client, headers)

    r = _connect(client, headers, cid, "gcp",
                 config={"project_id": "p", "service_account_json": {"private_key": "x"}})
    assert r.status_code == 400, r.text

    listed = client.get(f"/api/clients/{cid}/integrations", headers=headers)
    assert listed.status_code == 200, listed.text
    assert listed.json() == [], (
        "a refused credential must not leave a half-connected integration behind")


def test_nested_secret_key_is_rejected_and_the_path_is_named(client):
    """A camelCase key one level down must not slip through a shallow check."""
    headers, _ = _register(client)
    cid = _new_client(client, headers)

    r = _connect(client, headers, cid, "gcp", config={
        "project_id": "acme-prod",
        "gcp": {"serviceAccountJson": {"private_key": "leak-me"}},
    })
    assert r.status_code == 400, r.text
    detail = r.json()["detail"]
    assert "gcp.serviceAccountJson" in detail, (
        "the error must name the full path, not just the leaf, so the operator "
        "knows which nested object to remove; got %r" % detail)
    assert "leak-me" not in _stored_config_text(cid)


def test_secret_inside_an_allowed_list_is_rejected(client):
    """`instances` is an allow-listed list of dicts -- and a dict can hold a password."""
    headers, _ = _register(client)
    cid = _new_client(client, headers)

    r = _connect(client, headers, cid, "database", config={
        "engine": "postgresql",
        "instances": [{"host": "db-1.internal", "password": "hunter2"}],
    })
    assert r.status_code == 400, r.text
    assert "instances[0].password" in r.json()["detail"], r.json()["detail"]
    assert "hunter2" not in _stored_config_text(cid)


def test_unknown_non_secret_key_is_stripped_not_rejected(client):
    """Noise in an operator-edited JSON box is not an attack; drop it quietly."""
    headers, _ = _register(client)
    cid = _new_client(client, headers)

    r = _connect(client, headers, cid, "okta", config={
        "org_url": "https://acme.okta.com",
        "my_private_note": "call Bob about this one",
    })
    assert r.status_code == 201, r.text
    assert r.json()["config"] == {"org_url": "https://acme.okta.com"}, r.json()["config"]

    listed = client.get(f"/api/clients/{cid}/integrations", headers=headers).json()
    assert listed[0]["config"] == {"org_url": "https://acme.okta.com"}
    assert "Bob" not in json.dumps(listed), "an undocumented key became a public field"


def test_dsn_password_is_redacted_in_storage_and_in_the_response(client):
    """A DSN is the one allow-listed value that can embed a credential."""
    headers, _ = _register(client)
    cid = _new_client(client, headers)

    r = _connect(client, headers, cid, "database", secret="s3cr3t-db-pw", config={
        "engine": "postgresql",
        "dsn": "postgresql://compliance_ro:s3cr3t-db-pw@db.internal:5432/app",
    })
    assert r.status_code == 201, r.text

    stored = _stored_config_text(cid)
    assert "s3cr3t-db-pw" not in stored, (
        "the DSN password was persisted in plaintext config: %r" % stored)
    assert "postgresql://compliance_ro@db.internal:5432/app" in stored, stored

    listed = client.get(f"/api/clients/{cid}/integrations", headers=headers).json()
    assert "s3cr3t-db-pw" not in json.dumps(listed), (
        "the DSN password was returned by GET: %r" % listed)
    assert listed[0]["config"]["dsn"] == "postgresql://compliance_ro@db.internal:5432/app"


def test_the_redacted_dsn_password_is_reinjected_for_the_collector():
    """Redaction must not silently break the database collector.

    The password lives only in the encrypted `secret`; the dispatcher puts it back
    in memory at call time, so it exists in exactly two places: the ciphertext and
    the collector argument.
    """
    observed = {}

    from compliance_os import collectors_database

    original = collectors_database.collect_database

    def recorder(*args, **kwargs):
        observed.update(kwargs)
        return Observation(source="database", values={})

    collectors_database.collect_database = recorder
    try:
        public_config = integration_catalog.validate_public_config("database", {
            "engine": "postgresql",
            "dsn": "postgresql://compliance_ro:s3cr3t-db-pw@db.internal:5432/app",
        })
        collector = monitor_dispatch.build_collector(
            "database", public_config, "s3cr3t-db-pw")
        assert collector is not None, "a fully configured database source had no collector"
        collector()
    finally:
        collectors_database.collect_database = original

    assert observed.get("dsn") == (
        "postgresql://compliance_ro:s3cr3t-db-pw@db.internal:5432/app"
    ), observed.get("dsn")


def test_get_re_filters_rows_written_before_the_allowlist_existed(client):
    """The read path must not trust the database.

    A row stored by an older build can still hold a plaintext key. Filtering only
    on write would keep serving it forever, so the response re-applies the
    allow-list too. This is the upgrade case, which is also the case a real
    deployment is in on day one.
    """
    from app.db import SessionLocal
    from app import models

    headers, body = _register(client)
    cid = _new_client(client, headers)
    tenant_id = body["tenant_id"]

    db = SessionLocal()
    try:
        db.add(models.IntegrationCredential(
            tenant_id=tenant_id, client_id=cid, provider="gcp",
            ciphertext=security.encrypt_secret("legacy-secret"),
            config=json.dumps({
                "project_id": "acme-prod",
                "service_account_json": {"private_key": "legacy-private-key-value"},
            }),
        ))
        db.commit()
    finally:
        db.close()

    listed = client.get(f"/api/clients/{cid}/integrations", headers=headers)
    assert listed.status_code == 200, listed.text
    text = listed.text
    assert "legacy-private-key-value" not in text, (
        "a legacy row leaked its plaintext key through GET: %s" % text)
    assert listed.json()[0]["config"] == {"project_id": "acme-prod"}, listed.json()

    catalog = client.get(f"/api/integrations?client_id={cid}", headers=headers)
    assert catalog.status_code == 200, catalog.text
    assert "legacy-private-key-value" not in catalog.text, (
        "a legacy row leaked its plaintext key through the catalogue endpoint")


def test_the_catalogue_publishes_the_allowlist_for_the_form(client):
    headers, _ = _register(client)
    body = client.get("/api/integrations", headers=headers).json()

    by_id = {p["id"]: p for p in body["providers"]}
    assert set(by_id["aws"]["config_allowlist"]) >= {
        "region", "role_arn", "external_id", "account_id"}, by_id["aws"]["config_allowlist"]
    for provider_id, row in by_id.items():
        assert row["config_allowlist"], (
            "%s publishes no config allow-list, so the form cannot tell the "
            "operator which keys are accepted" % provider_id)
        assert set(row["config_allowlist"]) >= set(row["config_template"]), (
            "%s: an allow-list narrower than the template it publishes would 400 "
            "on its own pre-filled form" % provider_id)


# =========================================================================== #
# 3. Per-tenant AWS sts:AssumeRole
# =========================================================================== #
class _FakeSts:
    def __init__(self, owner, identity=None, assume_response=None):
        self._owner = owner
        self._identity = identity
        self._assume_response = assume_response
        self.assume_calls = []

    def get_caller_identity(self):
        return self._identity

    def assume_role(self, **kwargs):
        self.assume_calls.append(kwargs)
        if isinstance(self._assume_response, Exception):
            raise self._assume_response
        return self._assume_response


class _FakeSession:
    """A boto3 Session stand-in that records everything done to it."""

    def __init__(self, name, identity=None, assume_response=None, **kwargs):
        self.name = name
        self.kwargs = kwargs
        self.clients_requested = []
        self.sts = _FakeSts(self, identity, assume_response)

    def client(self, name, **_kwargs):
        self.clients_requested.append(name)
        if name == "sts":
            return self.sts
        # Every other service is "reachable but empty": the collection paths report
        # their own per-call errors, which is not what these tests are about.
        return types.SimpleNamespace(**{
            method: (lambda *a, **k: {})
            for method in (
                "describe_regions", "get_account_summary", "list_users",
                "list_mfa_devices", "get_password_policy", "generate_credential_report",
                "get_credential_report", "list_buckets", "get_bucket_encryption",
                "get_bucket_logging", "get_bucket_policy", "get_public_access_block",
                "describe_trails", "get_trail_status", "describe_db_instances",
                "describe_instances", "describe_security_groups", "list_keys",
                "describe_key", "get_key_rotation_status", "list_secrets",
                "describe_vpcs", "describe_flow_logs", "list_web_acls",
                "describe_load_balancers", "describe_listeners", "list_roles",
            )
        })


class _FakeBoto:
    """`boto3.Session` replacement: base session first, assumed session second."""

    def __init__(self, base_identity=None, assume_response=None):
        self.calls = []
        self.sessions = []
        self._base_identity = base_identity or {
            "Account": "111122223333",
            "Arn": "arn:aws:iam::111122223333:user/kratossec-platform",
        }
        self._assume_response = assume_response

    def __call__(self, **kwargs):
        index = len(self.sessions)
        session = _FakeSession(
            "base" if index == 0 else "assumed",
            identity=self._base_identity if index == 0 else {
                "Account": "444455556666",
                "Arn": "arn:aws:sts::444455556666:assumed-role/R/self",
            },
            assume_response=self._assume_response,
            **kwargs,
        )
        self.calls.append(kwargs)
        self.sessions.append(session)
        return session

    @property
    def base(self):
        return self.sessions[0]

    @property
    def assumed(self):
        return self.sessions[1] if len(self.sessions) > 1 else None


def _assume_ok(account: str = "444455556666"):
    return {
        "Credentials": {
            "AccessKeyId": "ASIA-TEMP-KEY",
            "SecretAccessKey": "temp-secret",
            "SessionToken": "temp-session-token",
        },
        "AssumedRoleUser": {
            "AssumedRoleId": "AROATEST:kratossec",
            "Arn": "arn:aws:sts::%s:assumed-role/ComplianceReadOnly/kratossec"
                   % account,
        },
    }


def test_assume_role_uses_external_id_and_an_isolated_session():
    fake = _FakeBoto(assume_response=_assume_ok())
    obs = collectors_cloud.collect_aws(
        region="eu-west-1",
        role_arn="arn:aws:iam::444455556666:role/ComplianceReadOnly",
        external_id="ext-abc-123",
        account_id="444455556666",
        session_factory=fake,
    )

    assert obs.meta["assumed"] is True, obs.meta
    assert obs.meta["account"] == "444455556666", obs.meta
    assert obs.meta["expected_account"] == "444455556666"

    # The confused-deputy guard must actually be sent.
    assume_calls = fake.base.sts.assume_calls
    assert len(assume_calls) == 1, assume_calls
    assert assume_calls[0]["ExternalId"] == "ext-abc-123", assume_calls[0]
    assert assume_calls[0]["RoleArn"] == "arn:aws:iam::444455556666:role/ComplianceReadOnly"
    assert assume_calls[0]["RoleSessionName"], "the CloudTrail session name must be set"

    # ISOLATION: the assumed identity is a SECOND session built from the temporary
    # credentials, and it is the one used for collection. Never process-global.
    assert len(fake.calls) == 2, fake.calls
    assumed_kwargs = fake.calls[1]
    assert assumed_kwargs["aws_access_key_id"] == "ASIA-TEMP-KEY", assumed_kwargs
    assert assumed_kwargs["aws_session_token"] == "temp-session-token", assumed_kwargs

    # The base (platform) session was only used to talk to STS -- it never read
    # the tenant's account.
    assert set(fake.base.clients_requested) == {"sts"}, fake.base.clients_requested
    assert fake.assumed is not None
    assert "iam" in fake.assumed.clients_requested, fake.assumed.clients_requested


def test_a_mismatched_assumed_account_is_an_error_and_nothing_is_collected():
    """Reporting tenant B's posture under tenant A's integration is the bug."""
    fake = _FakeBoto(assume_response=_assume_ok("999988887777"))
    obs = collectors_cloud.collect_aws(
        region="eu-west-1",
        role_arn="arn:aws:iam::444455556666:role/ComplianceReadOnly",
        external_id="ext-abc-123",
        account_id="444455556666",
        session_factory=fake,
    )

    assert obs.errors, "a mismatched account must be reported, not silently accepted"
    joined = "; ".join(obs.errors)
    assert "999988887777" in joined, joined
    assert "444455556666" in joined, joined
    assert obs.values == {}, "no fact may be produced for the wrong account"

    # The assumed session exists (it was built to check the identity) but was never
    # used for a single collection call.
    assert fake.assumed is not None
    assert fake.assumed.clients_requested == [], (
        "collection started against the wrong account: %s"
        % fake.assumed.clients_requested)


def test_without_the_external_id_no_assume_role_call_is_made_with_an_empty_one():
    """An empty ExternalId must be omitted, not sent as "".

    A role whose trust policy requires an external id rejects an empty string, and
    the operator would get an opaque AccessDenied instead of the real cause.
    """
    fake = _FakeBoto(assume_response=_assume_ok())
    collectors_cloud.collect_aws(
        role_arn="arn:aws:iam::444455556666:role/ComplianceReadOnly",
        session_factory=fake,
    )
    call = fake.base.sts.assume_calls[0]
    assert "ExternalId" not in call, call


def test_a_failed_assume_role_does_not_fall_back_to_the_platform_identity():
    """If the role cannot be assumed, collect NOTHING rather than the wrong account.

    The dangerous shape here is a silent fallback: the platform's own account is
    perfectly readable, so a failure to assume the customer's role would produce a
    full, green, entirely irrelevant report.
    """
    from botocore.exceptions import ClientError

    fake = _FakeBoto(assume_response=ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "not authorized"}},
        "AssumeRole"))
    obs = collectors_cloud.collect_aws(
        role_arn="arn:aws:iam::444455556666:role/ComplianceReadOnly",
        external_id="ext-abc-123",
        session_factory=fake,
    )

    assert obs.errors, "a failed AssumeRole must be reported"
    assert "AssumeRole" in "; ".join(obs.errors) or "AccessDenied" in "; ".join(obs.errors), obs.errors
    assert obs.meta.get("assumed") is False, obs.meta
    assert obs.values == {}, "collection continued on the platform identity: %s" % obs.values
    assert set(fake.base.clients_requested) == {"sts"}, (
        "the base identity was used for collection after the role was refused: %s"
        % fake.base.clients_requested)


def test_no_role_arn_keeps_the_standard_credential_chain():
    """The env/profile path must keep working: most installs use an instance role."""
    fake = _FakeBoto()
    obs = collectors_cloud.collect_aws(region="eu-west-1", profile="audit", session_factory=fake)

    assert obs.meta["account"] == "111122223333", obs.meta
    assert "assumed" not in obs.meta or obs.meta["assumed"] is False
    assert fake.calls[0]["profile_name"] == "audit", fake.calls[0]
    assert not fake.base.sts.assume_calls, "assume_role was called with no role_arn"
    assert len(fake.sessions) == 1, "a second session was built with no role to assume"
    assert "ec2" in fake.base.clients_requested, fake.base.clients_requested


def test_assume_role_never_mutates_global_boto3_state(monkeypatch):
    """Two tenants collected in one worker must not share an identity."""
    import boto3

    monkeypatch.setattr(boto3, "DEFAULT_SESSION", None, raising=False)
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)

    def forbidden(*_a, **_k):
        raise AssertionError(
            "collect_aws mutated process-global boto3 state; two tenants collected "
            "in the same worker process would share one identity")

    monkeypatch.setattr(boto3, "setup_default_session", forbidden, raising=False)

    fake = _FakeBoto(assume_response=_assume_ok())
    collectors_cloud.collect_aws(
        role_arn="arn:aws:iam::444455556666:role/ComplianceReadOnly",
        external_id="ext-abc-123",
        session_factory=fake,
    )

    assert boto3.DEFAULT_SESSION is None, (
        "assume-role installed a default session; that is process-global state")
    import os
    assert "AWS_ACCESS_KEY_ID" not in os.environ, (
        "assume-role exported temporary credentials into the process environment")
    assert "AWS_SESSION_TOKEN" not in os.environ


def test_the_aws_builder_forwards_the_role_three_tuple():
    """The catalogue documents role_arn/external_id/account_id; dispatch must send them."""
    observed = {}

    original = collectors_cloud.collect_aws

    def recorder(**kwargs):
        observed.update(kwargs)
        return Observation(source="aws", values={})

    collectors_cloud.collect_aws = recorder
    try:
        collector = monitor_dispatch.build_collector("aws", {
            "region": "eu-west-1",
            "role_arn": "arn:aws:iam::444455556666:role/ComplianceReadOnly",
            "external_id": "ext-abc-123",
            "account_id": "444455556666",
        }, "unused")
        assert collector is not None
        collector()
    finally:
        collectors_cloud.collect_aws = original

    assert observed.get("role_arn") == "arn:aws:iam::444455556666:role/ComplianceReadOnly", observed
    assert observed.get("external_id") == "ext-abc-123", observed
    assert observed.get("account_id") == "444455556666", observed
    assert observed.get("region") == "eu-west-1", observed


# =========================================================================== #
# 4. Outcome timestamps
# =========================================================================== #
def _cred(provider: str):
    return types.SimpleNamespace(
        provider=provider,
        last_attempted_at=None, last_success_at=None,
        last_error_at=None, last_error="", last_used_at=None,
    )


class TestRecordOutcomes:
    """`record_outcomes` maps a real collector result onto the three timestamps."""

    def test_a_clean_observation_sets_success_and_not_error(self):
        cred = _cred("okta")
        verdicts = monitor_dispatch.record_outcomes(
            [cred], {"okta": Observation(source="okta", values={"mfa": True})})

        assert verdicts == {"okta": "success"}, verdicts
        assert cred.last_attempted_at is not None, "a call that ran was not recorded"
        assert cred.last_success_at is not None
        assert cred.last_error_at is None, "a success also stamped an error"
        assert cred.last_used_at is not None, (
            "last_used_at mirrors success for the older API contract")
        assert cred.last_error == ""

    def test_an_observation_with_errors_sets_error_and_not_success(self):
        cred = _cred("cloudflare")
        verdicts = monitor_dispatch.record_outcomes(
            [cred], {"cloudflare": Observation(
                source="cloudflare", errors=["403 from the edge API"])})

        assert verdicts == {"cloudflare": "error"}, verdicts
        assert cred.last_attempted_at is not None
        assert cred.last_error_at is not None
        assert cred.last_success_at is None, "a failure was also stamped as a success"
        assert cred.last_used_at is None, (
            "a failure must not look like use; that was the original bug")
        assert "403" in cred.last_error, cred.last_error

    def test_a_source_with_no_result_is_not_called_an_attempt(self):
        """Unusable configuration is not a failed attempt -- it never ran."""
        cred = _cred("entra")
        verdicts = monitor_dispatch.record_outcomes([cred], {"okta": Observation(source="okta")})

        assert verdicts == {"entra": "skipped"}, verdicts
        assert cred.last_attempted_at is None, (
            "a collector that never ran was recorded as attempted")
        assert cred.last_success_at is None
        assert cred.last_error_at is None

    def test_a_later_success_clears_a_stale_error(self):
        """Otherwise the screen keeps claiming a fixed integration is broken."""
        cred = _cred("okta")
        monitor_dispatch.record_outcomes(
            [cred], {"okta": Observation(source="okta", errors=["timeout"])})
        assert cred.last_error

        monitor_dispatch.record_outcomes(
            [cred], {"okta": Observation(source="okta", values={"mfa": True})})
        assert cred.last_error == "", "the old error text survived a subsequent success"
        assert cred.last_success_at is not None
        assert cred.last_error_at is not None, (
            "the historical error timestamp is kept as history") or True
        # last_error_at is deliberately NOT cleared: it is when it last failed.

    def test_a_deserialised_dict_result_is_understood(self):
        """The router reloads observations from JSON, so dicts must work too."""
        cred = _cred("github")
        verdicts = monitor_dispatch.record_outcomes(
            [cred], {"github": {"source": "github", "errors": ["bad token"]}})
        assert verdicts == {"github": "error"}, verdicts
        assert "bad token" in cred.last_error

    def test_the_error_text_is_bounded(self):
        """A whole traceback in a table cell makes the screen unreadable."""
        cred = _cred("aws")
        monitor_dispatch.record_outcomes(
            [cred], {"aws": Observation(source="aws", errors=["x" * 5000])})
        assert len(cred.last_error) <= 1000, len(cred.last_error)


# ---- the same thing end to end, through the endpoint and the database ---------
def test_the_three_timestamps_diverge_across_integrations_in_one_run(client, monkeypatch):
    """One run, two integrations, opposite outcomes -- and they must NOT look alike.

    This is the finding stated as an assertion: before the fix, both rows got
    `last_used_at` = now, so a working integration and a broken one were
    indistinguishable on the integrations screen.
    """
    from compliance_os import collectors_cloudflare, collectors_identity

    monkeypatch.setattr(
        collectors_identity, "collect_okta",
        lambda **_kwargs: Observation(source="okta", values={"mfa_enforced": True}))
    monkeypatch.setattr(
        collectors_cloudflare, "collect_cloudflare",
        lambda **_kwargs: Observation(
            source="cloudflare", errors=["403 Forbidden from api.cloudflare.com"]))

    headers, _ = _register(client)
    cid = _new_client(client, headers)
    assert _connect(client, headers, cid, "okta",
                    config={"org_url": "https://acme.okta.com"}).status_code == 201
    assert _connect(client, headers, cid, "cloudflare",
                    config={"zone_id": "023e105f4ecef8ad9ca31a8372d0c353"}).status_code == 201

    run = client.post(f"/api/clients/{cid}/monitor/run", headers=headers)
    assert run.status_code == 200, run.text

    rows = client.get(f"/api/clients/{cid}/integrations", headers=headers).json()
    by_provider = {row["provider"]: row for row in rows}
    assert set(by_provider) == {"okta", "cloudflare"}, by_provider.keys()

    ok, bad = by_provider["okta"], by_provider["cloudflare"]

    assert ok["last_attempted_at"], ok
    assert bad["last_attempted_at"], bad

    assert ok["last_success_at"], (
        "the integration that returned clean evidence has no success timestamp: %s" % ok)
    assert ok["last_error_at"] is None, "a successful collection was stamped as an error"
    assert ok["last_error"] == "", ok["last_error"]

    assert bad["last_error_at"], (
        "the integration that failed has no error timestamp: %s" % bad)
    assert bad["last_success_at"] is None, (
        "a failed collection was stamped as a success -- the original bug: %s" % bad)
    assert "403" in bad["last_error"], bad["last_error"]

    assert ok["last_success_at"] != "" and bad["last_error_at"] != ""
    assert not (ok["last_success_at"] and ok["last_error_at"]), (
        "one integration carries both a success and an error from a single run")


def test_a_raising_collector_is_recorded_as_an_error_and_the_run_completes(client, monkeypatch):
    """A collector that raises must still produce attempted+error, and not abort."""
    from compliance_os import collectors_cloudflare, collectors_identity

    def boom(**_kwargs):
        raise RuntimeError("simulated collector crash")

    monkeypatch.setattr(collectors_identity, "collect_okta", boom)
    monkeypatch.setattr(
        collectors_cloudflare, "collect_cloudflare",
        lambda **_kwargs: Observation(source="cloudflare", values={"tls_mode": "strict"}))

    headers, _ = _register(client)
    cid = _new_client(client, headers)
    assert _connect(client, headers, cid, "okta",
                    config={"org_url": "https://acme.okta.com"}).status_code == 201
    assert _connect(client, headers, cid, "cloudflare",
                    config={"zone_id": "023e105f4ecef8ad9ca31a8372d0c353"}).status_code == 201

    run = client.post(f"/api/clients/{cid}/monitor/run", headers=headers)
    assert run.status_code == 200, (
        "a raising collector aborted the run: %s %s" % (run.status_code, run.text))

    rows = {row["provider"]: row
            for row in client.get(f"/api/clients/{cid}/integrations", headers=headers).json()}
    okta = rows["okta"]
    assert okta["last_attempted_at"], okta
    assert okta["last_error_at"], "a raising collector left no error timestamp: %s" % okta
    assert okta["last_success_at"] is None, okta
    assert okta["last_error"], "no error text was recorded"
    assert "RuntimeError" in okta["last_error"] or "raised" in okta["last_error"], (
        okta["last_error"])

    # The other integration was unaffected: one crash must not cost the rest.
    assert rows["cloudflare"]["last_success_at"], rows["cloudflare"]


def test_outcomes_are_tenant_scoped_and_do_not_cross_clients(client, monkeypatch):
    """A run for client A must not stamp client B's credential rows."""
    from compliance_os import collectors_identity

    monkeypatch.setattr(
        collectors_identity, "collect_okta",
        lambda **_kwargs: Observation(source="okta", values={"mfa_enforced": True}))

    headers, _ = _register(client)
    cid_a = _new_client(client, headers, "Client A")
    cid_b = _new_client(client, headers, "Client B")
    assert _connect(client, headers, cid_a, "okta",
                    config={"org_url": "https://a.okta.com"}).status_code == 201
    assert _connect(client, headers, cid_b, "okta",
                    config={"org_url": "https://b.okta.com"}).status_code == 201

    assert client.post(f"/api/clients/{cid_a}/monitor/run", headers=headers).status_code == 200

    rows_a = client.get(f"/api/clients/{cid_a}/integrations", headers=headers).json()
    rows_b = client.get(f"/api/clients/{cid_b}/integrations", headers=headers).json()
    assert rows_a[0]["last_success_at"], rows_a
    assert rows_b[0]["last_success_at"] is None, (
        "client A's run stamped client B's integration: %s" % rows_b)
    assert rows_b[0]["last_attempted_at"] is None, rows_b


def test_the_catalogue_reports_the_three_timestamps_not_just_one(client, monkeypatch):
    """The screen reads the catalogue; a single `last_used_at` there is the bug."""
    from compliance_os import collectors_identity

    monkeypatch.setattr(
        collectors_identity, "collect_okta",
        lambda **_kwargs: Observation(source="okta", values={"mfa_enforced": True}))

    headers, _ = _register(client)
    cid = _new_client(client, headers)
    assert _connect(client, headers, cid, "okta",
                    config={"org_url": "https://acme.okta.com"}).status_code == 201
    assert client.post(f"/api/clients/{cid}/monitor/run", headers=headers).status_code == 200

    body = client.get(f"/api/integrations?client_id={cid}", headers=headers).json()
    okta = next(p for p in body["providers"] if p["id"] == "okta")
    assert okta["connected"] is True
    assert okta["last_success_at"], okta
    assert okta["last_attempted_at"], okta
    assert okta["last_error_at"] is None, okta
    assert "last_error" in okta, okta
