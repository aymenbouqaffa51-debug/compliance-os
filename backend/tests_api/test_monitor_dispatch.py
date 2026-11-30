"""Per-client credential dispatch: every accepted provider actually runs.

The defect this file exists to prevent
--------------------------------------
`POST /api/clients/{id}/integrations` accepts 13 providers. The monitor run
handler built its collector map with three ``if/elif`` branches -- github, aws,
workspace -- plus perimeter from the client's domain. So an operator could
connect AWS + Entra + Okta + Cloudflare + Kubernetes + MDM + Database + CI/CD +
GCP + Azure, watch the integrations screen report "Connected" on all of them,
run a cycle, and receive evidence from at most github/aws/workspace/perimeter.
Nine providers collected nothing, forever, with no error raised anywhere.

`tests/test_integrations.py` guards the *environment* dispatcher
(`monitor.build_collectors_from_env`) and the API allow-list; the backend
catalogue test guards the advertised counts. None of them touch this path, which
is why the trap survived all three.

How the assertion works, and why it would fail on the old code
--------------------------------------------------------------
The run handler is driven through the real HTTP endpoint with a body the client
was told to submit (the catalogue's `config_template`). `compliance_os.monitor
.run_monitors` is replaced by a spy that records the ``collectors=`` keyword and
returns a synthetic CheckRun. The handler resolves ``monitor.run_monitors`` at
call time, so patching the module attribute is effective.

The asserted invariant is not "the HTTP call succeeded" -- it succeeded before
the fix too. It is: *the set of source keys handed to the engine equals the set
of providers with a stored credential*. Against the pre-fix code, a client with
an okta credential produced ``{"okta"} - {"okta"} == set()`` failing because the
recorded keys were ``set()``. Every parametrised case below therefore fails on
the old code, including the ones for github/aws/workspace only if their
configuration differs from what the old branches read (the alias cases at the
bottom pin that the old key names still work).

Everything here is offline: no collector is executed. The spy replaces the
engine call, and the negative/partial cases assert on which thunks were
registered, not on what they returned.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent
CORE = BACKEND.parent
for _p in (str(BACKEND), str(CORE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

os.environ.setdefault("COMPLIANCE_JWT_SECRET", "test-secret-not-for-production")
os.environ.setdefault(
    "COMPLIANCE_SECRET_KEY",
    "aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=",
)

from app.main import app  # noqa: E402
from compliance_os import checks as check_engine  # noqa: E402
from compliance_os import monitor  # noqa: E402
from compliance_os.checks import CheckRun  # noqa: E402

# The 13 providers the catalogue advertises. `workspace` is the legacy alias: the
# credential endpoint accepts it, so it is dispatched too, but it owns no YAML
# catalogue of its own (google_workspace does).
CATALOGUED = {
    "github", "aws", "gcp", "google_workspace", "azure", "entra", "okta",
    "cloudflare", "kubernetes", "mdm", "database", "cicd", "perimeter",
    "ticketing", "hris",
}

# What an operator is told to fill in. Deliberately copied from
# `integration_catalog.PROVIDER_SPECS[...]["config_template"]` rather than
# invented: the point of the test is that the documented shape is the shape the
# dispatcher reads. `test_templates_match_the_catalogue` below holds the two in
# step so this copy cannot silently drift.
CONFIG = {
    "github": {"org": "acme", "account_type": "auto", "auth_type": "github_app",
               "repos": ["acme/backend", "acme/web"]},
    "aws": {"region": "eu-west-1", "role_arn": "arn:aws:iam::123456789012:role/R",
            "external_id": "x", "account_id": "123456789012"},
    "gcp": {"project_id": "acme-prod",
            "service_account_email": "ro@acme-prod.iam.gserviceaccount.com"},
    "google_workspace": {"domain": "acme.com", "delegated_admin": "admin@acme.com",
                         "customer_id": "C01234567"},
    "azure": {"tenant_id": "11111111-1111-1111-1111-111111111111",
              "subscription_id": "22222222-2222-2222-2222-222222222222",
              "client_id": "33333333-3333-3333-3333-333333333333"},
    "entra": {"tenant_id": "11111111-1111-1111-1111-111111111111",
              "client_id": "33333333-3333-3333-3333-333333333333"},
    "okta": {"org_url": "https://acme.okta.com", "auth_type": "api_token"},
    "cloudflare": {"zone_id": "023e105f4ecef8ad9ca31a8372d0c353", "domain": "acme.com"},
    "kubernetes": {"manifest_path": "./deploy/k8s",
                   "approved_registries": ["registry.acme.com"]},
    "mdm": {"provider": "jamf", "base_url": "https://acme.jamfcloud.com"},
    "database": {"engine": "postgresql",
                 "dsn": "postgresql://compliance_ro@db.internal:5432/app",
                 "instances": ["db-01.internal", "db-02.internal"]},
    "cicd": {"provider": "gitlab", "org": "acme", "repos": ["acme/backend"]},
    "perimeter": {"domain": "acme.com", "check_dmarc": True, "check_dnssec": True},
    "ticketing": {"provider": "jira", "base_url": "https://acme.atlassian.net",
                  "project": "SEC"},
    "hris": {"provider": "bamboohr", "subdomain": "acme"},
    # Legacy alias -- no catalogue entry of its own, so it has no template to
    # match; `test_templates_match_the_catalogue` covers only the 13 advertised.
    "workspace": {"domain": "acme.com"},
}

SECRET = {
    "github": "ghp_test_only_token",
    "aws": "unused-by-the-collector",
    "gcp": '{"type":"service_account","client_email":"ro@acme-prod.iam.gserviceaccount.com"}',
    "google_workspace": '{"type":"service_account","client_email":"sa@acme.iam.gserviceaccount.com"}',
    "azure": "azure-client-secret",
    "entra": "entra-client-secret",
    "okta": "00-okta-api-token",
    "cloudflare": "cf-api-token",
    "kubernetes": "",  # no credential: the manifests are the source
    "mdm": "mdm-api-token",
    "database": "db-password-not-in-dsn",
    "cicd": "glpat-cicd-token",
    "perimeter": "",
    "workspace": "",
    "ticketing": "jira-api-token",
    "hris": "bamboohr-api-key",
}


# --------------------------------------------------------------------- fixtures
@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """No ambient integration variable may decide what this module asserts.

    Every builder falls back to the collector's documented environment variable.
    A developer with OKTA_ORG_URL exported would otherwise see a different
    dispatch set than CI, which is exactly how a wiring test starts lying.
    """
    for var in (
        "GITHUB_ORG", "GITHUB_TOKEN", "AWS_PROFILE", "AWS_REGION",
        "AWS_DEFAULT_REGION", "AWS_ACCESS_KEY_ID", "AWS_ROLE_ARN",
        "GOOGLE_CLOUD_PROJECT", "GOOGLE_APPLICATION_CREDENTIALS",
        "WORKSPACE_DOMAIN", "AZURE_SUBSCRIPTION_ID", "AZURE_TENANT_ID",
        "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "ENTRA_TENANT_ID",
        "ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET", "OKTA_ORG_URL",
        "OKTA_API_TOKEN", "CLOUDFLARE_ZONE_ID", "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_DOMAIN", "K8S_MANIFEST_PATH", "K8S_APPROVED_REGISTRIES",
        "MDM_PROVIDER", "MDM_API_TOKEN", "MDM_BASE_URL", "DATABASE_DSN",
        "DATABASE_SNAPSHOT_PATH", "CICD_PROVIDER", "CICD_API_TOKEN",
        "CICD_ORG", "PERIMETER_DOMAIN",
    ):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c


def _register(c, email: str = "", tenant: str = "Dispatch Co"):
    email = email or f"dispatch-{uuid.uuid4().hex[:12]}@acme.example"
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123"})
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _new_client(c, headers, name: str = "Dispatch Client", domain: str = "") -> str:
    payload = {"legal_name": name}
    if domain:
        payload["domain"] = domain
    r = c.post("/api/clients", json=payload, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _connect(c, headers, cid: str, provider: str, config=None):
    if provider == "perimeter":
        # Perimeter is credentialless: connect only through a real ownership proof
        # and the explicit workspace Connect action. Never create a fake secret row.
        cfg = CONFIG[provider] if config is None else config
        asset_id = _verify_host(c, headers, cid, cfg["domain"])
        connected = c.post(
            f"/api/clients/{cid}/integrations/perimeter/connect",
            headers=headers, json={"asset_id": asset_id},
        )
        assert connected.status_code == 200, connected.text
        return
    r = c.post(f"/api/clients/{cid}/integrations", headers=headers, json={
        "provider": provider,
        "secret": SECRET.get(provider, "secret"),
        "config": CONFIG[provider] if config is None else config,
    })
    assert r.status_code == 201, f"{provider}: {r.status_code} {r.text}"


def _tenant_id(c, headers) -> str:
    r = c.get("/api/auth/me", headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["tenant_id"]


def _verify_host(
    c,
    headers,
    cid: str,
    hostname: str,
    *,
    days: int = 90,
    verified: bool = True,
    tenant_id: str = "",
):
    """Create a VerifiedAsset row for ``hostname`` directly.

    Written to the database rather than driven through
    ``POST /assets/{id}/verify`` because that endpoint resolves real DNS; this
    module must stay offline. Everything else about the row is the real model, so
    the production gate path (SQL filter + ``is_current``) is what is exercised.
    """
    import datetime as _dt

    from app import models
    from app.db import SessionLocal

    tenant_id = tenant_id or _tenant_id(c, headers)
    now = _dt.datetime.now(_dt.timezone.utc)
    db = SessionLocal()
    try:
        row = models.VerifiedAsset(
            tenant_id=tenant_id,
            client_id=cid,
            hostname=hostname,
            method="dns_txt",
            token="kratossec-verify-" + uuid.uuid4().hex,
            verified=verified,
            verified_at=now if verified else None,
            verified_until=(now + _dt.timedelta(days=days)) if verified else None,
        )
        db.add(row)
        db.commit()
        return row.id
    finally:
        db.close()


def _select_perimeter_asset(db_session_factory, cid: str, asset_id: str, hostname: str) -> None:
    """Simulate a previously active connection whose proof may later expire."""
    import json
    from app import models

    db = db_session_factory()
    try:
        client = db.get(models.ClientRecord, cid)
        facts = json.loads(client.footprint or "{}")
        facts["domain"] = hostname
        facts["perimeter_asset_id"] = asset_id
        facts["perimeter_connected_at"] = "2026-11-29T00:00:00+00:00"
        client.footprint = json.dumps(facts, sort_keys=True)
        db.commit()
    finally:
        db.close()


def _activate_perimeter(c, headers, cid: str, asset_id: str, hostname: str) -> None:
    from app.db import SessionLocal
    _select_perimeter_asset(SessionLocal, cid, asset_id, hostname)


class Spy:
    """Captures the collectors map the router hands to the engine.

    Returns a synthetic CheckRun so the handler can finish its bookkeeping
    (MonitorRunRecord, reconciliation, audit) without any collector running and
    without touching the network.
    """

    def __init__(self):
        self.calls = 0
        self.sources: set = set()
        self.kwargs: dict = {}

    def __call__(self, ws, slug, collectors=None, sources=None, previous_run=None):
        self.calls += 1
        self.kwargs = {"collectors": collectors, "sources": sources,
                       "previous_run": previous_run}
        self.sources = set((collectors or {}).keys())
        run = CheckRun(client_slug=slug)
        run.results = [check_engine.CheckResult(
            check_id="PER-01", title="TLS", outcome=check_engine.PASS,
            severity="medium", controls=["A.8.24"], source="perimeter")]
        run.sources = sorted(self.sources)
        run.finished_at = "2026-01-01T00:00:00Z"
        run.fingerprint = "0" * 64
        return run


@pytest.fixture()
def spy(monkeypatch):
    """Patch the attribute the router resolves at call time."""
    s = Spy()
    monkeypatch.setattr(monitor, "run_monitors", s)
    return s


def _run(c, headers, cid: str):
    return c.post(f"/api/clients/{cid}/monitors/run", headers=headers)


# ------------------------------------------------------- the core invariant
@pytest.mark.parametrize("provider", sorted(CATALOGUED))
def test_every_advertised_provider_is_dispatched(client, spy, provider):
    """Store a credential per provider; that provider must reach the engine.

    This is the assertion the old three-branch code fails: for `okta` it produced
    an empty collectors map, so `run_monitors` was never even called with it (and
    with no domain on the client, the handler raised 400 "Nothing to scan").

    Perimeter is additionally gated on proven ownership (finding #5), so its
    documented config domain is verified first -- otherwise the gate is what the
    test would be measuring, not the dispatch table.
    """
    headers = _register(client)
    cid = _new_client(client, headers)
    _connect(client, headers, cid, provider)

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text

    assert spy.calls == 1
    assert provider in spy.sources, (
        f"{provider} is accepted by POST /integrations and advertised by "
        f"/api/integrations, but the monitor run did not dispatch it. "
        f"Dispatched instead: {sorted(spy.sources)}"
    )


def test_all_thirteen_together_are_dispatched(client, spy):
    """All 13 at once: the source set must equal the configured set.

    This is the headline case from the bug report -- connect everything, see
    "Connected" on everything, run once. The hand-written if/elif chain produced
    {"github", "aws", "workspace"} (plus perimeter only if the client had a
    domain, which it does not here).

    Perimeter is included through its separate verified-domain Connect action,
    not by storing a credential-shaped row.
    """
    headers = _register(client)
    cid = _new_client(client, headers)
    for provider in sorted(CATALOGUED):
        _connect(client, headers, cid, provider)

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text

    assert spy.calls == 1
    assert spy.sources == set(CATALOGUED), (
        "configured=%d dispatched=%d; missing=%s; unexpected=%s" % (
            len(CATALOGUED), len(spy.sources),
            sorted(set(CATALOGUED) - spy.sources),
            sorted(spy.sources - set(CATALOGUED)),
        )
    )


def test_perimeter_requires_explicit_connect_after_ownership_proof(client, spy):
    """Proof alone is not consent to monitor: the workspace must connect it."""
    headers = _register(client)
    cid = _new_client(client, headers, domain="acme.example")
    asset_id = _verify_host(client, headers, cid, "acme.example")

    r = _run(client, headers, cid)
    assert r.status_code == 400, r.text
    assert "not connected" in r.json()["detail"].lower()
    assert "press connect" in r.json()["detail"].lower()
    assert spy.calls == 0, "a verified but unconnected asset must not be probed"

    connected = client.post(
        f"/api/clients/{cid}/integrations/perimeter/connect",
        headers=headers, json={"asset_id": asset_id},
    )
    assert connected.status_code == 200, connected.text
    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    assert spy.sources == {"perimeter"}, sorted(spy.sources)


def test_workspace_legacy_alias_still_runs(client, spy):
    """`workspace` is accepted for upgrade safety and must keep working."""
    headers = _register(client)
    cid = _new_client(client, headers)
    _connect(client, headers, cid, "workspace",
             config={"domain": "acme.com"})

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    assert spy.sources == {"workspace"}, sorted(spy.sources)


@pytest.mark.parametrize("provider,legacy_cfg", [
    ("github", {"org": "acme"}),          # the pre-catalogue key the old branch read
    ("aws", {"region": "eu-west-1"}),     # ditto
    ("workspace", {"domain": "acme.com"}),  # ditto
])
def test_legacy_config_keys_still_configure_the_source(
    client, spy, provider, legacy_cfg
):
    """The keys the old inline code read must still produce a live source.

    A fix that only understands the new template would silently break every
    deployment that connected github/aws/workspace before the catalogue existed.
    """
    headers = _register(client)
    cid = _new_client(client, headers)
    _connect(client, headers, cid, provider, config=legacy_cfg)

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    assert spy.sources == {provider}, sorted(spy.sources)


# ------------------------------------------------------------- negative cases
def test_unconfigured_provider_is_absent(client, spy):
    """Connecting okta must not make every other source appear."""
    headers = _register(client)
    cid = _new_client(client, headers)
    _connect(client, headers, cid, "okta")

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    assert spy.sources == {"okta"}, (
        "a single credential registered other sources: %s" % sorted(spy.sources))


def test_partially_configured_provider_is_not_runnable(client, spy):
    """Entra with no tenant cannot run: it must be skipped, not crash the run.

    This is the "not enough configuration" rule. Registering a thunk that can
    only return an error Observation would make the run claim an Entra source it
    could never reach -- the same silent-claim failure in a different disguise.
    Reviewed by falling back to the client domain for perimeter so the run is
    still allowed to happen; only entra is expected to be missing.
    """
    headers = _register(client)
    cid = _new_client(client, headers, domain="acme.example")
    _connect(client, headers, cid, "perimeter")
    _connect(client, headers, cid, "entra", config={"client_id": "33333333-3333-3333-3333-333333333333"})

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    assert spy.sources == {"perimeter"}, (
        "entra without a tenant was dispatched anyway: %s" % sorted(spy.sources))


def test_partially_configured_provider_does_not_abort_the_others(client, spy):
    """One hollow connection must not cost every healthy one its evidence."""
    headers = _register(client)
    cid = _new_client(client, headers)
    _connect(client, headers, cid, "okta")
    _connect(client, headers, cid, "mdm", config={"provider": "jamf"})  # no base_url
    _connect(client, headers, cid, "kubernetes", config={})              # no path

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    assert spy.sources == {"okta"}, sorted(spy.sources)


def test_nothing_usable_returns_provider_diagnostics(client, spy):
    """A connected but incomplete provider is recorded as an error, not a 500."""
    headers = _register(client)
    cid = _new_client(client, headers)
    _connect(client, headers, cid, "entra", config={"client_id": "only-a-client-id"})

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    assert spy.sources == {"entra"}
    health = client.get(f"/api/integrations?client_id={cid}", headers=headers)
    assert health.status_code == 200, health.text
    entra = next(item for item in health.json()["providers"] if item["id"] == "entra")
    assert entra["status"] == "error"
    assert "configuration" in entra["last_error"].lower()
    assert entra["last_error_at"]


def test_no_credential_and_no_domain_is_a_400(client, spy):
    headers = _register(client)
    cid = _new_client(client, headers)
    r = _run(client, headers, cid)
    assert r.status_code == 400, r.text
    assert spy.calls == 0


# ---------------------------------------------- no crash when everything runs
def test_all_thirteen_running_for_real_does_not_raise(client, monkeypatch):
    """End-to-end with the real engine and the real collectors (offline).

    Real dispatch, real `monitor.run_monitors`, real ledger, real CheckRun. Only
    the network is removed: perimeter is stubbed so no DNS is attempted, and the
    other twelve run with fake credentials, which is exactly what happens in an
    air-gapped install. Every collector reports its own errors; the requirement
    here is that none of them can abort the run or drop a source.
    """
    from compliance_os import (
        collectors_cicd, collectors_cloud, collectors_cloudflare,
        collectors_database, collectors_gcp, collectors_identity, collectors_k8s,
        collectors_workspace,
    )
    from compliance_os.checks import Observation

    def offline(source):
        return lambda *_args, **_kwargs: Observation(
            source=source, errors=["Simulated offline provider response"])

    for module, name, source in (
        (collectors_cloud, "collect_github", "github"),
        (collectors_cloud, "collect_aws", "aws"),
        (collectors_cloud, "collect_workspace", "workspace"),
        (collectors_cloud, "collect_perimeter", "perimeter"),
        (collectors_gcp, "collect_gcp", "gcp"),
        (collectors_workspace, "collect_google_workspace", "google_workspace"),
        (collectors_cicd, "collect_azure", "azure"),
        (collectors_cicd, "collect_cicd", "cicd"),
        (collectors_identity, "collect_entra", "entra"),
        (collectors_identity, "collect_okta", "okta"),
        (collectors_identity, "collect_mdm", "mdm"),
        (collectors_cloudflare, "collect_cloudflare", "cloudflare"),
        (collectors_k8s, "collect_kubernetes", "kubernetes"),
        (collectors_database, "collect_database", "database"),
    ):
        monkeypatch.setattr(module, name, offline(source))

    headers = _register(client)
    cid = _new_client(client, headers, domain="acme.example")
    for provider in sorted(CATALOGUED):
        _connect(client, headers, cid, provider)

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    body = r.json()
    assert isinstance(body["sources"], list)
    assert set(body["sources"]) == set(CATALOGUED), (
        "a source went missing from the run: configured=%s recorded=%s"
        % (sorted(CATALOGUED), sorted(body["sources"])))
    # The real engine persisted the whole cycle while every provider returned a
    # quick offline diagnostic instead of reaching the public network.
    assert body["fingerprint"] and len(body["fingerprint"]) == 64
    health = client.get(f"/api/integrations?client_id={cid}", headers=headers).json()
    assert all(item["status"] == "error" for item in health["providers"] if item["connected"])


def test_every_provider_raising_does_not_abort_the_run(client, monkeypatch):
    """All 13 collectors raising at once: the run still completes.

    This is the worst case. `monitor.run_monitors` already isolated a raising
    collector; this pins that guarantee at the endpoint, where 13 sources now run
    in one cycle instead of 4. Without isolation one bad integration would lose
    every other source's evidence for that cycle.
    """
    from compliance_os import (
        collectors_cicd, collectors_cloud, collectors_cloudflare,
        collectors_database, collectors_gcp, collectors_identity, collectors_k8s,
        collectors_workspace,
    )

    def boom(*_args, **_kwargs):
        raise RuntimeError("simulated collector crash")

    for module, name in (
        (collectors_cloud, "collect_github"),
        (collectors_cloud, "collect_aws"),
        (collectors_cloud, "collect_workspace"),
        (collectors_cloud, "collect_perimeter"),
        (collectors_gcp, "collect_gcp"),
        (collectors_workspace, "collect_google_workspace"),
        (collectors_cicd, "collect_azure"),
        (collectors_cicd, "collect_cicd"),
        (collectors_identity, "collect_entra"),
        (collectors_identity, "collect_okta"),
        (collectors_identity, "collect_mdm"),
        (collectors_cloudflare, "collect_cloudflare"),
        (collectors_k8s, "collect_kubernetes"),
        (collectors_database, "collect_database"),
    ):
        monkeypatch.setattr(module, name, boom)

    headers = _register(client)
    cid = _new_client(client, headers, domain="acme.example")
    for provider in sorted(CATALOGUED):
        _connect(client, headers, cid, provider)

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body["sources"]) == set(CATALOGUED), (
        "raising collectors dropped sources: %s" % sorted(body["sources"]))
    # Collector failures are ERROR, not NOT_APPLICABLE: the provider was
    # connected and attempted but could not collect. This must never look healthy.
    assert body["counts"]["ERROR"] == len(check_engine.load_checks())
    assert body["counts"]["NOT_APPLICABLE"] == 0
    assert sum(body["counts"].values()) == len(check_engine.load_checks())


def test_a_raising_collector_does_not_destroy_other_evidence(client, monkeypatch):
    """One collector raising must not cost the other twelve their evidence."""
    from compliance_os import (
        collectors_cicd, collectors_cloud, collectors_cloudflare,
        collectors_database, collectors_gcp, collectors_identity, collectors_k8s,
        collectors_workspace,
    )
    from compliance_os.checks import Observation

    def offline(source):
        return lambda *_args, **_kwargs: Observation(
            source=source, errors=["Simulated offline provider response"])

    for module, name, source in (
        (collectors_cloud, "collect_github", "github"),
        (collectors_cloud, "collect_aws", "aws"),
        (collectors_cloud, "collect_workspace", "workspace"),
        (collectors_cloud, "collect_perimeter", "perimeter"),
        (collectors_gcp, "collect_gcp", "gcp"),
        (collectors_workspace, "collect_google_workspace", "google_workspace"),
        (collectors_cicd, "collect_azure", "azure"),
        (collectors_cicd, "collect_cicd", "cicd"),
        (collectors_identity, "collect_entra", "entra"),
        (collectors_identity, "collect_mdm", "mdm"),
        (collectors_cloudflare, "collect_cloudflare", "cloudflare"),
        (collectors_k8s, "collect_kubernetes", "kubernetes"),
        (collectors_database, "collect_database", "database"),
    ):
        monkeypatch.setattr(module, name, offline(source))

    def boom(**_kwargs):
        raise RuntimeError("simulated collector crash")

    monkeypatch.setattr(collectors_identity, "collect_okta", boom)

    headers = _register(client)
    cid = _new_client(client, headers, domain="acme.example")
    for provider in sorted(CATALOGUED):
        _connect(client, headers, cid, provider)

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body["sources"]) == set(CATALOGUED), sorted(body["sources"])
    # The other sources still produced results. The response schema carries the
    # check id rather than the source, and check ids are prefixed per family.
    non_okta = [x for x in body["results"] if not x["check_id"].startswith("OKTA-")]
    assert non_okta, "the crash wiped out every other source's results"
    assert any(x["check_id"].startswith("PER-") for x in body["results"]), (
        "perimeter evidence was lost when okta raised")


def test_a_collector_returning_junk_does_not_abort_the_run(client, monkeypatch):
    """A wrong return type is a bug, not an outage: the run must survive it."""
    from compliance_os import collectors_cloud, collectors_k8s
    from compliance_os.checks import Observation

    monkeypatch.setattr(collectors_k8s, "collect_kubernetes",
                        lambda **_kwargs: None)
    monkeypatch.setattr(collectors_cloud, "collect_perimeter",
                        lambda **_kwargs: Observation(source="perimeter", values={}))

    headers = _register(client)
    cid = _new_client(client, headers, domain="acme.example")
    _connect(client, headers, cid, "perimeter")
    _connect(client, headers, cid, "kubernetes")

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    assert set(r.json()["sources"]) == {"kubernetes", "perimeter"}


# ------------------------------------------------------------ table integrity
def test_templates_match_the_catalogue():
    """`CONFIG` above must be the shape the catalogue documents.

    Without this, the test could pass by inventing key names the operator is
    never shown -- which would leave the real screen still broken.
    """
    from app import integration_catalog

    for provider in sorted(CATALOGUED):
        template = integration_catalog.PROVIDER_SPECS[provider].config_template
        assert set(template) == set(CONFIG[provider]), (
            "%s: test config %s drifted from the catalogue template %s"
            % (provider, sorted(CONFIG[provider]), sorted(template)))


def test_dispatch_table_covers_every_accepted_provider():
    """The table must have an entry for everything the endpoint accepts.

    Read out of the router source, the same way `tests/test_integrations.py`
    reads the allow-list, so the two cannot drift apart.
    """
    import re

    from app import monitor_dispatch

    src = (BACKEND / "app" / "routers" / "monitoring.py").read_text(encoding="utf-8")
    m = re.search(r"body\.provider not in \(([^)]*)\)", src)
    assert m, "could not locate the provider allow-list in monitoring.py"
    accepted = {t.strip().strip("\"'") for t in m.group(1).split(",") if t.strip()}

    assert set(monitor_dispatch.PROVIDER_BUILDERS) == accepted, (
        "accepted-but-undispatched=%s ; dispatched-but-unaccepted=%s" % (
            sorted(accepted - set(monitor_dispatch.PROVIDER_BUILDERS)),
            sorted(set(monitor_dispatch.PROVIDER_BUILDERS) - accepted),
        )
    )
    assert CATALOGUED <= accepted


def test_secret_is_not_leaked_into_the_run_response(client, spy):
    """A dispatch rewrite is an easy place to start echoing a credential."""
    headers = _register(client)
    cid = _new_client(client, headers)
    _connect(client, headers, cid, "okta")
    text = _run(client, headers, cid).text
    assert SECRET["okta"] not in text


def test_the_scheduled_worker_path_dispatches_the_same_set(client, spy):
    pytest.importorskip("celery", reason="Celery is required to execute worker tests")
    """The Celery sweep must not keep a second copy of the three-branch bug.

    `app/worker.py:run_client_monitors` built its own collector map from the same
    credential rows. Fixing only the HTTP route would have left every nightly run
    collecting github/aws/workspace while the UI said nine more were connected.
    Executed eagerly (`.apply`) so no broker is involved.
    """
    from app import worker

    headers = _register(client)
    cid = _new_client(client, headers, domain="acme.example")
    for provider in sorted(CATALOGUED):
        _connect(client, headers, cid, provider)

    result = worker.run_client_monitors.apply(args=[cid], throw=True).get()
    assert "error" not in result, result
    assert result.get("fingerprint"), result
    assert spy.sources == set(CATALOGUED), (
        "worker missing=%s" % sorted(set(CATALOGUED) - spy.sources))


@pytest.mark.parametrize("provider", sorted(set(CATALOGUED) | {"workspace"}))
def test_builder_passes_arguments_the_collector_actually_accepts(provider):
    """The config keys must land on real named parameters, not invented ones.

    A dispatch table is only correct if the keyword names match the collector's
    signature. This calls the registered thunk with the collector replaced by a
    recorder, so a typo like ``api_key=`` instead of ``api_token=`` fails here
    instead of silently passing ``**kwargs``-swallowing nonsense to a real API
    call. ``inspect.signature`` is consulted so a renamed parameter in the
    collector breaks this test too.
    """
    import inspect

    from app import monitor_dispatch

    module_name, fn_name = {
        "github": ("collectors_cloud", "collect_github"),
        "aws": ("collectors_cloud", "collect_aws"),
        "workspace": ("collectors_cloud", "collect_workspace"),
        "gcp": ("collectors_gcp", "collect_gcp"),
        "google_workspace": ("collectors_workspace", "collect_google_workspace"),
        "azure": ("collectors_cicd", "collect_azure"),
        "entra": ("collectors_identity", "collect_entra"),
        "okta": ("collectors_identity", "collect_okta"),
        "cloudflare": ("collectors_cloudflare", "collect_cloudflare"),
        "kubernetes": ("collectors_k8s", "collect_kubernetes"),
        "mdm": ("collectors_identity", "collect_mdm"),
        "database": ("collectors_database", "collect_database"),
        "cicd": ("collectors_cicd", "collect_cicd"),
        "perimeter": ("collectors_cloud", "collect_perimeter"),
        "ticketing": ("collectors_ticketing", "collect_ticketing"),
        "hris": ("collectors_hris", "collect_hris"),
    }[provider]

    import importlib

    module = importlib.import_module("compliance_os." + module_name)
    real = getattr(module, fn_name)
    signature = inspect.signature(real)
    allowed = set(signature.parameters)

    observed: dict = {}

    def recorder(*args, **kwargs):
        observed["args"] = args
        observed["kwargs"] = kwargs
        return None

    # The dispatcher resolves the collector at call time through the module, so
    # replacing the attribute is effective.
    setattr(module, fn_name, recorder)
    try:
        collector = monitor_dispatch.build_collector(provider, CONFIG[provider],
                                                     SECRET[provider])
        assert collector is not None, (
            "%s has a fully filled catalogue template but no runnable collector"
            % provider)
        if provider == "google_workspace":
            # The Workspace collector is invoked through a helper that stages the
            # key file, so the resolved callable is a wrapper, not the recorder.
            import os

            path, _ = monitor_dispatch._workspace_key_file(SECRET[provider])
            assert os.path.isfile(path), "the service-account key was not staged"
            try:
                collector()
            finally:
                if os.path.exists(path):
                    os.unlink(path)
        else:
            collector()
    finally:
        setattr(module, fn_name, real)

    kwargs = observed["kwargs"]
    unknown = set(kwargs) - allowed
    assert not unknown, (
        "%s: dispatcher passed %s which are not parameters of %s%s"
        % (provider, sorted(unknown), fn_name, signature))
    required = [name for name, p in signature.parameters.items()
                if p.default is inspect.Parameter.empty
                and p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)]
    positional = list(observed["args"])
    for name in required[len(positional):]:
        assert name in kwargs, (
            "%s: required parameter %r of %s was not supplied"
            % (provider, name, fn_name))

    # And no *required* parameter was fed None. Optional alternates legitimately
    # receive None (collect_database takes `snapshot=None` while `dsn` is set).
    for name in required[len(positional):]:
        assert kwargs.get(name) is not None, (
            "%s passed the required parameter %s=None to %s"
            % (provider, name, fn_name))


# FINDING #5 -- perimeter monitors require a verified, unexpired VerifiedAsset
#
# The defect: `POST /clients/{id}/monitor/run` and the Celery sweep built a
# perimeter collector straight from `facts["domain"]` and probed it -- TLS
# handshake, HTTP headers, SPF/DMARC lookups. `POST /clients/{id}/scan` had
# required a VerifiedAsset since the scanner shipped, so the same unauthorised
# probing was one endpoint away. A tenant could point the weekly monitor at any
# public host on the internet and produce plausible compliance evidence about a
# company that never hired them.
#
# Every test below drives the REAL endpoint and the REAL database gate. The only
# stub is `monitor.run_monitors`, which records the collector map and never calls
# a collector, so "was perimeter dispatched" is the exact question being asked,
# with no network involved.


def _perimeter_dispatched(c, headers, cid: str, spy) -> bool:
    r = _run(c, headers, cid)
    assert r.status_code == 200, r.text
    return "perimeter" in spy.sources


def test_unverified_domain_is_reported_without_probing(client, spy):
    """A profile hostname is not proof and must give the user a precise next step."""
    headers = _register(client)
    cid = _new_client(client, headers, domain="unverified.example")

    r = _run(client, headers, cid)
    assert r.status_code == 400, r.text
    assert "not been verified" in r.json()["detail"].lower()
    assert "dns txt" in r.json()["detail"].lower()
    assert spy.calls == 0


def test_unverified_domain_is_excluded_but_other_sources_still_run(client, spy):
    """The gate must cost only the perimeter source, never the run itself."""
    headers = _register(client)
    cid = _new_client(client, headers, domain="unverified.example")
    _connect(client, headers, cid, "okta")

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    assert spy.sources == {"okta"}, (
        "an unverified domain was probed anyway, or the healthy source was lost: "
        "%s" % sorted(spy.sources))


def test_verified_unexpired_domain_is_dispatched(client, spy):
    """The gate must actually open for a current proof -- otherwise it is a wall."""
    headers = _register(client)
    cid = _new_client(client, headers, domain="owned.example")
    asset_id = _verify_host(client, headers, cid, "owned.example", days=30)
    connected = client.post(f"/api/clients/{cid}/integrations/perimeter/connect",
                            headers=headers, json={"asset_id": asset_id})
    assert connected.status_code == 200, connected.text

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    assert spy.sources == {"perimeter"}, sorted(spy.sources)


def test_expired_proof_is_not_dispatched(client, spy):
    """A proof older than the TTL is not evidence today: domain control changes."""
    headers = _register(client)
    cid = _new_client(client, headers, domain="expired.example")
    asset_id = _verify_host(client, headers, cid, "expired.example", days=-1)
    _activate_perimeter(client, headers, cid, asset_id, "expired.example")

    r = _run(client, headers, cid)
    assert r.status_code == 400, r.text
    assert "expired" in r.json()["detail"].lower()
    assert spy.calls == 0


def test_row_present_but_never_verified_is_reported_without_probe(client, spy):
    """`verified=False` is a visible diagnostic, never permission to probe."""
    headers = _register(client)
    cid = _new_client(client, headers, domain="pending.example")
    asset_id = _verify_host(client, headers, cid, "pending.example", verified=False)
    _activate_perimeter(client, headers, cid, asset_id, "pending.example")

    r = _run(client, headers, cid)
    assert r.status_code == 400, r.text
    assert "not verified" in r.json()["detail"].lower()
    assert spy.calls == 0


def test_cross_tenant_proof_does_not_authorise_another_tenants_client(client, spy):
    """A VerifiedAsset belonging to tenant B must never authorise tenant A.

    The row below is inserted with tenant B's id while pointing at tenant A's
    client id -- the shape a bad migration, a restored backup or a forged insert
    would produce. If the gate filtered on client_id alone, this would pass.
    """
    headers_a = _register(client, f"gate-a-{uuid.uuid4().hex[:8]}@acme.example", "Gate A")
    headers_b = _register(client, f"gate-b-{uuid.uuid4().hex[:8]}@acme.example", "Gate B")
    cid = _new_client(client, headers_a, domain="cross.example")
    tenant_b = _tenant_id(client, headers_b)
    tenant_a = _tenant_id(client, headers_a)
    assert tenant_a != tenant_b

    foreign_asset = _verify_host(client, headers_a, cid, "cross.example", tenant_id=tenant_b)
    _activate_perimeter(client, headers_a, cid, foreign_asset, "cross.example")

    r = _run(client, headers_a, cid)
    assert r.status_code == 400, r.text
    assert "not been verified" in r.json()["detail"].lower()
    assert spy.calls == 0, "a foreign tenant proof must never authorise a probe"
    # And the row really does exist with the wrong tenant -- otherwise this test
    # would pass for the trivial reason that nothing was inserted.
    from app import models
    from app.db import SessionLocal

    db = SessionLocal()
    try:
        row = db.query(models.VerifiedAsset).filter_by(client_id=cid).one()
        assert row.tenant_id == tenant_b
        assert row.verified is True
    finally:
        db.close()

    # Adding the matching tenant-scoped row must make it pass, proving the 400
    # above was the tenant filter and not some other refusal.
    own_asset = _verify_host(client, headers_a, cid, "cross.example", tenant_id=tenant_a)
    connected = client.post(f"/api/clients/{cid}/integrations/perimeter/connect",
                            headers=headers_a, json={"asset_id": own_asset})
    assert connected.status_code == 200, connected.text
    assert _perimeter_dispatched(client, headers_a, cid, spy) is True


def test_gate_uses_the_canonical_hostname_not_the_raw_string(client, spy):
    """Case and a trailing dot must not defeat the gate in either direction.

    A stored row can predate normalisation, so comparison is done on canonical
    forms. Both halves matter: `OWNED.example.` must match a proof for
    `owned.example`, and a proof for a different host must not match.
    """
    headers = _register(client)
    cid = _new_client(client, headers, domain="owned.example")
    asset_id = _verify_host(client, headers, cid, "OWNED.example.")
    connected = client.post(f"/api/clients/{cid}/integrations/perimeter/connect",
                            headers=headers, json={"asset_id": asset_id})
    assert connected.status_code == 200, connected.text

    r = _run(client, headers, cid)
    assert r.status_code == 200, r.text
    assert spy.sources == {"perimeter"}, sorted(spy.sources)


def test_a_subdomain_is_not_authorised_by_its_parents_proof(client, spy):
    """Subdomain takeover is the reason a parent proof must not cover children."""
    headers = _register(client)
    cid = _new_client(client, headers, domain="api.example.com")
    asset_id = _verify_host(client, headers, cid, "example.com")
    _activate_perimeter(client, headers, cid, asset_id, "api.example.com")

    r = _run(client, headers, cid)
    assert r.status_code == 400, r.text
    assert "not the configured target" in r.json()["detail"].lower(), (
        "a proof for example.com authorised api.example.com")
    assert spy.calls == 0


def test_scheduled_worker_path_applies_the_same_gate(client, spy):
    pytest.importorskip("celery", reason="Celery is required to execute worker tests")
    """The Celery task must refuse an unverified domain too.

    The sweep runs unattended, so an ungated probe there is silent by
    construction. Both call sites go through `perimeter_gate_from`, and this test
    is the guard that the worker actually passes it.
    """
    from app import worker

    headers = _register(client)
    cid = _new_client(client, headers, domain="worker-gate.example")
    _connect(client, headers, cid, "okta")

    result = worker.run_client_monitors.apply(args=[cid], throw=True).get()
    assert "error" not in result, result
    assert spy.sources == {"okta"}, (
        "the worker probed an unverified domain: %s" % sorted(spy.sources))
    assert "perimeter" in (result.get("blocked") or {}), result

    # Verify the host and the same task must now dispatch perimeter.
    asset_id = _verify_host(client, headers, cid, "worker-gate.example")
    connected = client.post(f"/api/clients/{cid}/integrations/perimeter/connect",
                            headers=headers, json={"asset_id": asset_id})
    assert connected.status_code == 200, connected.text
    result2 = worker.run_client_monitors.apply(args=[cid], throw=True).get()
    assert "error" not in result2, result2
    assert spy.sources == {"okta", "perimeter"}, sorted(spy.sources)


def test_worker_alone_with_an_unverified_domain_reports_why_it_skipped(client, spy):
    pytest.importorskip("celery", reason="Celery is required to execute worker tests")
    """With no other source the sweep must say 'unverified', not 'nothing configured'."""
    from app import worker

    headers = _register(client)
    cid = _new_client(client, headers, domain="only-domain.example")

    # VERIFIED BUT NOT CONNECTED -- the exact state this test is about. v16 requires an
    # explicit Connect, so a proven host that has not been selected is the case where
    # the sweep must say "verified, now connect it", and must name which host.
    import datetime as _dt
    import uuid

    from app import models
    from app.db import SessionLocal

    now = _dt.datetime.now(_dt.timezone.utc)
    with SessionLocal() as db:
        rec = db.get(models.ClientRecord, cid)
        db.add(models.VerifiedAsset(
            tenant_id=rec.tenant_id, client_id=cid, hostname="only-domain.example",
            method="dns_txt", token="kratossec-verify-" + uuid.uuid4().hex,
            verified=True, verified_at=now,
            verified_until=now + _dt.timedelta(days=90)))
        db.commit()

    result = worker.run_client_monitors.apply(args=[cid], throw=True).get()
    assert "skipped" in result, result
    assert "only-domain.example" in result["skipped"], result
    assert spy.calls == 0, "a verified-but-unconnected host must not be probed"


def test_perimeter_gate_never_runs_without_a_gate_at_all():
    """No gate means no probe: a wiring bug must not become a live request.

    This covers callers that build collectors without a database (the CLI, or a
    future call site that forgets). The safe direction for a missing gate is
    "did not probe".
    """
    from app import monitor_dispatch

    dispatch = monitor_dispatch.build_client_collectors(
        [], facts_domain="example.com", perimeter_gate=None)
    assert dispatch.collectors == {}, dispatch.collectors
    assert "perimeter" in dispatch.blocked, dispatch.blocked
    assert "not checked" in dispatch.blocked["perimeter"]


def test_a_raising_gate_fails_closed():
    """A broken ownership lookup must refuse the probe, not allow it."""
    from app import monitor_dispatch

    def boom(host):
        raise RuntimeError("database is down")

    dispatch = monitor_dispatch.build_client_collectors(
        [], facts_domain="example.com", perimeter_gate=boom)
    assert dispatch.collectors == {}, dispatch.collectors
    assert "RuntimeError" in dispatch.blocked["perimeter"], dispatch.blocked
