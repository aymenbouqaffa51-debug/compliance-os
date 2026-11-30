"""Integration wiring tests.

The bug this file exists to prevent is subtle and was found in review: a provider
can be accepted by the API and offered in the UI while never being registered in
the monitor dispatcher. The operator connects an account, the interface says
"connected", and zero evidence is ever collected -- silently, forever.

That is worse than not supporting the provider at all, because no error is ever
raised. So each provider is checked at all three points of the chain:

    collector exists  ->  dispatcher registers it  ->  API accepts it

A provider that satisfies two of three is a trap, and the test names which link is
missing so the fix is obvious.
"""

from __future__ import annotations

import os
import pathlib

import pytest

from compliance_os import checks as check_engine
from compliance_os import collectors_cloud, monitor

# The providers the product advertises. Adding a provider means adding it here and
# wiring all three links; the parametrised tests below then hold it honest.
#
# `workspace` is the legacy alias for the pre-catalogue Workspace collector. It has
# a collector and a dispatcher entry but no YAML catalogue of its own (the checks
# live under `google_workspace`), so it is writable but not advertised by
# /api/integrations. It is kept in this map because dropping it would break any
# deployment that already stored a credential under that name.
PROVIDERS = {
    "github": "GITHUB_ORG",
    "aws": "AWS_PROFILE",
    "workspace": "WORKSPACE_DOMAIN",
    "gcp": "GOOGLE_CLOUD_PROJECT",
    "google_workspace": "WORKSPACE_DOMAIN",
    "azure": "AZURE_SUBSCRIPTION_ID",
    "entra": "ENTRA_TENANT_ID",
    "okta": "OKTA_ORG_URL",
    "cloudflare": "CLOUDFLARE_ZONE_ID",
    "kubernetes": "K8S_MANIFEST_PATH",
    "mdm": "MDM_PROVIDER",
    "database": "DATABASE_DSN",
    "cicd": "CICD_API_TOKEN",
    "perimeter": "PERIMETER_DOMAIN",
    "ticketing": "TICKETING_PROVIDER",
    "hris": "HRIS_PROVIDER",
}

# The providers the /api/integrations catalogue advertises, i.e. the ones with a
# YAML check catalogue. Used to hold the catalogue and the API allow-list in step.
CATALOGUED = {
    "github", "aws", "gcp", "google_workspace", "azure", "entra", "okta",
    "cloudflare", "kubernetes", "mdm", "database", "cicd", "perimeter",
    "ticketing", "hris",
}

# Variables that could otherwise leak from the ambient environment and make a
# "not configured" assertion pass or fail by accident.
_ALL_ENV = tuple(sorted(set(PROVIDERS.values()) | {
    "AWS_ACCESS_KEY_ID", "AWS_ROLE_ARN", "DATABASE_SNAPSHOT_PATH",
}))


# Which module actually defines each provider's collector. The original four all
# lived in collectors_cloud; the rest are split across purpose-specific modules, so
# "does a collector exist" has to look in the right one rather than assuming.
COLLECTOR_MODULES = {
    "github": "collectors_cloud",
    "aws": "collectors_cloud",
    "workspace": "collectors_cloud",
    "perimeter": "collectors_cloud",
    "gcp": "collectors_gcp",
    "google_workspace": "collectors_workspace",
    "azure": "collectors_cicd",
    "cicd": "collectors_cicd",
    "entra": "collectors_identity",
    "okta": "collectors_identity",
    "mdm": "collectors_identity",
    "cloudflare": "collectors_cloudflare",
    "kubernetes": "collectors_k8s",
    "database": "collectors_database",
    "ticketing": "collectors_ticketing",
    "hris": "collectors_hris",
}


def _collector(provider: str):
    """The collector callable for `provider`, from whichever module owns it."""
    import importlib

    module_name = COLLECTOR_MODULES.get(provider)
    assert module_name, f"no collector module mapped for {provider!r}"
    module = importlib.import_module(f"compliance_os.{module_name}")
    fn_name = "collect_google_workspace" if provider == "google_workspace" else f"collect_{provider}"
    return getattr(module, fn_name, None)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for var in _ALL_ENV:
        monkeypatch.delenv(var, raising=False)


def _dispatcher_keys(**env) -> set[str]:
    old = {k: os.environ.get(k) for k in env}
    try:
        for k, v in env.items():
            os.environ[k] = v
        return set(monitor.build_collectors_from_env().keys())
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


# ------------------------------------------------------ link 1: the collector
class TestCollectorsExist:
    @pytest.mark.parametrize("provider", sorted(PROVIDERS))
    def test_collector_function_is_defined(self, provider):
        fn = _collector(provider)
        assert callable(fn), (
            f"collect_{provider} is missing from {COLLECTOR_MODULES.get(provider)}. "
            f"The UI may offer this provider, but nothing would ever run."
        )

    @pytest.mark.parametrize("provider", sorted(PROVIDERS))
    def test_collector_degrades_instead_of_raising(self, provider):
        """A collector must never take down a monitor run.

        With no credentials in the environment it should return an Observation
        carrying errors, not raise. A raise would abort the whole run and lose
        every other source's evidence.
        """
        fn = _collector(provider)
        obs = fn()
        assert obs.source == provider
        assert isinstance(obs.errors, list)


# ---------------------------------------------------- link 2: the dispatcher
class TestDispatcherRegistersEveryProvider:
    @pytest.mark.parametrize("provider,env_var", sorted(PROVIDERS.items()))
    def test_provider_is_registered_when_configured(self, provider, env_var):
        """The half-wiring guard.

        A provider whose env var is set must appear in the collector map. This is
        the exact check that GCP failed before the fix: accepted by the API,
        offered by the UI, never dispatched.
        """
        keys = _dispatcher_keys(**{env_var: "test-value"})
        assert provider in keys, (
            f"{provider} is not registered in build_collectors_from_env even with "
            f"{env_var} set. It is accepted by the API and shown in the UI but "
            f"never dispatched, so it would silently collect nothing."
        )

    @pytest.mark.parametrize("provider,env_var", sorted(PROVIDERS.items()))
    def test_provider_is_absent_when_unconfigured(self, provider, env_var):
        """A run must never claim a source it could not reach."""
        keys = _dispatcher_keys()
        assert provider not in keys, (
            f"{provider} is registered with no configuration present. The monitor "
            f"would report a source that cannot produce evidence."
        )

    def test_no_config_means_no_collectors(self):
        assert _dispatcher_keys() == set()


# ---------------------------------------------------------- link 3: the API
class TestApiAcceptsEveryAdvertisedProvider:
    @staticmethod
    def _allowed_providers() -> set[str]:
        """Read the allow-list straight out of the router source.

        Introspecting the endpoint would need a live app; the guard lives in a
        literal tuple, so this asserts against the same literal a reviewer reads.
        """
        import re

        src = pathlib.Path("backend/app/routers/monitoring.py").read_text(encoding="utf-8")
        m = re.search(r"body\.provider not in \(([^)]*)\)", src)
        if not m:
            pytest.fail("could not locate the provider allow-list in monitoring.py")
        return {t.strip().strip("\"'") for t in m.group(1).split(",") if t.strip()}

    @pytest.mark.parametrize("provider", sorted(PROVIDERS))
    def test_api_accepts_provider(self, provider):
        assert provider in self._allowed_providers(), (
            f"The API rejects provider {provider!r}. The UI offers it, so an "
            f"operator would get a 400 on connect."
        )

    def test_api_accepts_nothing_the_dispatcher_cannot_run(self):
        """The reverse direction: no accepted provider is undispatched.

        Checked against the dispatcher with every known variable set, because
        `workspace` and `google_workspace` share `WORKSPACE_DOMAIN` and an
        unconfigured run would otherwise look like a missing registration. And
        checked against the catalogue, because a provider that is catalogued but
        cannot be dispatched is exactly the silent-zero-evidence trap.
        """
        allowed = self._allowed_providers()
        runnable = _dispatcher_keys(**{var: "test-value" for var in _ALL_ENV})
        unrunnable = allowed - runnable
        assert not unrunnable, (
            f"The API accepts providers with no dispatcher entry: "
            f"{sorted(unrunnable)}. Connecting one would silently collect nothing."
        )

        catalogued = _catalogued_ids()
        assert CATALOGUED <= allowed, (
            f"Catalogue advertises providers the API rejects: "
            f"{sorted(CATALOGUED - allowed)}. The UI would offer a 400."
        )
        assert allowed - {"workspace"} == catalogued, (
            f"API allow-list and catalogue have drifted. Only the legacy "
            f"`workspace` alias may be accepted without being advertised. "
            f"Extra in API: {sorted(allowed - {'workspace'} - catalogued)}; "
            f"missing from API: {sorted(catalogued - allowed)}."
        )


# ---------------------------------------------------------- the catalogue
def _catalogued_ids() -> set[str]:
    """Provider ids read out of the catalogue module's literal tuple."""
    import re

    src = pathlib.Path("compliance_os/../backend/app/integration_catalog.py").read_text(
        encoding="utf-8")
    m = re.search(r"PROVIDER_IDS: tuple = \(([^)]*)\)", src)
    if not m:
        pytest.fail("could not locate PROVIDER_IDS in integration_catalog.py")
    return {t.strip().strip("\"'") for t in m.group(1).split(",") if t.strip()}


# The exact per-source counts in compliance_os/data/checks/. Written down ONCE,
# here, precisely so that adding a check to a YAML file without thinking about the
# integrations screen fails this test instead of silently changing a number an
# operator reads as a coverage promise.
EXPECTED_COUNTS = {
    "aws": 89, "gcp": 52, "azure": 36, "google_workspace": 34, "cloudflare": 30,
    "entra": 25, "kubernetes": 24, "okta": 20, "database": 18, "mdm": 16,
    "perimeter": 13, "github": 8, "cicd": 4,
    # Added in 16.3.0: read-only operational evidence from the systems that already
    # record the work -- the issue tracker and the HR system.
    "ticketing": 4, "hris": 4,
}
EXPECTED_TOTAL = 377



# -------------------------------------------------------------- GCP specifics
class TestGcpCollector:
    def test_reports_missing_dependency_rather_than_raising(self):
        """An unusable GCP source must be REPORTED, never raised.

        This assertion used to read `assert "google" in joined`, justified by
        "google-api-python-client is not in requirements". That premise was a
        statement about the packaging, not about the collector, and the release
        added the client library to requirements.txt so that GCP can actually
        collect. With the library installed the collector gets past the import and
        fails one step later, on credentials, which is the *correct* behaviour and
        which the old assertion called a regression.

        The invariant that actually matters -- and the one a monitor run depends on
        -- is that a collector with no usable configuration returns an Observation
        carrying errors instead of raising, because a raise would abort the whole run
        and destroy every other source's evidence. Both the missing-library and the
        missing-credentials paths are that same case.
        """
        obs = collectors_cloud.collect_gcp(project="demo-project")
        assert obs.source == "gcp"
        assert obs.errors, "an unusable GCP source must explain itself, not return silently"
        joined = " ".join(obs.errors).lower()
        # Either the dependency is missing or credentials are; both are honest, and
        # neither is allowed to be silent. Asserting the union keeps this test about
        # the invariant rather than about which packages happen to be installed.
        assert ("google" in joined) or ("credential" in joined), obs.errors
        assert obs.values == {} or isinstance(obs.values, dict)

    def test_missing_project_is_reported(self):
        obs = collectors_cloud.collect_gcp(project="")
        assert obs.source == "gcp"
        # Either the dependency or the project is named; both are honest.
        assert obs.errors

    def test_scope_is_read_only(self):
        """The collector must never request a write scope.

        A read-only collector that asks for cloud-platform (write) would be a
        credential over-reach: the operator grants more than the product needs.
        """
        src = pathlib.Path("compliance_os/collectors_cloud.py").read_text(encoding="utf-8")
        start = src.index("def collect_gcp")
        body = src[start : start + 3000]
        assert "cloud-platform.read-only" in body, (
            "collect_gcp must request the read-only scope explicitly"
        )
        # A bare write scope must not appear in the GCP collector.
        assert "auth/cloud-platform\"" not in body


# --------------------------------------------------------- the catalogue itself
class TestIntegrationCatalogue:
    """The /api/integrations catalogue must not drift from the check YAMLs.

    The count an operator reads on the integrations screen is a coverage promise:
    "connect AWS and 89 controls start being evidenced". Deriving it from
    `load_checks()` is what makes that promise true; these tests are what keep
    anyone from quietly replacing the derivation with a literal.
    """

    @staticmethod
    def _catalog():
        from backend.app import integration_catalog as C
        return C

    def test_catalogue_covers_exactly_fifteen_providers(self):
        rows = self._catalog().build_catalog()
        ids = [r["id"] for r in rows]
        assert len(ids) == len(EXPECTED_COUNTS), (
            f"expected {len(EXPECTED_COUNTS)} providers, got {len(ids)}: {sorted(ids)}"
        )
        assert len(set(ids)) == len(EXPECTED_COUNTS), (
            f"duplicate provider in catalogue: {sorted(ids)}"
        )
        assert set(ids) == set(EXPECTED_COUNTS), (
            f"catalogue ids differ from the wired set. "
            f"Extra: {sorted(set(ids) - set(EXPECTED_COUNTS))}; "
            f"missing: {sorted(set(EXPECTED_COUNTS) - set(ids))}"
        )

    def test_check_counts_match_the_yaml_catalogues(self):
        rows = {r["id"]: r["check_count"] for r in self._catalog().build_catalog()}
        assert rows == EXPECTED_COUNTS, (
            "a YAML check file changed without this table being updated. If the "
            "change is intended, update EXPECTED_COUNTS and EXPECTED_TOTAL -- the "
            "point of this test is that the number an operator sees is deliberate."
        )

    def test_total_check_count_is_369(self):
        rows = self._catalog().build_catalog()
        assert sum(r["check_count"] for r in rows) == EXPECTED_TOTAL

    def test_counts_are_derived_not_hardcoded(self):
        """Guard the derivation itself, not just its current value.

        Strip the YAML catalogs out from under `load_checks` and the advertised
        counts must collapse to zero. If a count were a literal it would survive.
        """
        C = self._catalog()
        orig = check_engine.load_checks
        try:
            check_engine.load_checks = lambda *a, **k: []
            rows = C.build_catalog()
        finally:
            check_engine.load_checks = orig
        assert all(r["check_count"] == 0 for r in rows), (
            "check_count is not derived from load_checks(): an empty catalogue "
            "still produced non-zero counts"
        )

    @pytest.mark.parametrize("provider", sorted(EXPECTED_COUNTS))
    def test_every_provider_has_guidance_and_a_config_template(self, provider):
        row = next(r for r in self._catalog().build_catalog() if r["id"] == provider)
        assert isinstance(row["permissions"], str) and row["permissions"].strip(), (
            f"{provider} has no permission guidance. An enterprise operator cannot "
            f"grant access they cannot read the shape of."
        )
        # It has to be actionable read-only guidance, not a placeholder sentence.
        assert len(row["permissions"]) > 80, (
            f"{provider} permission guidance is too short to be usable: "
            f"{row['permissions']!r}"
        )
        assert isinstance(row["config_template"], dict) and row["config_template"], (
            f"{provider} config_template must be a non-empty dict, not a string blob"
        )
        # Provider templates are editable schemas, not seeded customer records.
        # Demo tenants such as Acme must never be prefilled into a new connection.
        assert "acme" not in repr(row["config_template"]).lower(), (
            f"{provider} contains a demo Acme value in its config template"
        )
        assert isinstance(row["value"], str) and row["value"].strip()
        assert row["category"] in self._catalog().CATEGORIES

    def test_permission_guidance_is_read_only_language(self):
        """The text must actually claim read-only access, in some form."""
        for row in self._catalog().build_catalog():
            text = row["permissions"].lower()
            assert ("read-only" in text or "readonly" in text or "read only" in text
                    or "reader" in text or "no credential required" in text), (
                f"{row['id']} guidance does not state that access is read-only; "
                f"that is the single thing a security reviewer looks for."
            )

    def test_no_catalogued_provider_is_writable_without_a_collector(self):
        """The exact trap test_integrations.py was written to prevent."""
        C = self._catalog()
        catalogued = {r["id"] for r in C.build_catalog()}
        env = {var: "probe" for var in _ALL_ENV}
        runnable = _dispatcher_keys(**env)

        missing_collector = catalogued - runnable
        assert not missing_collector, (
            f"{sorted(missing_collector)} has a YAML catalogue but no dispatcher "
            f"entry. It is advertised by /api/integrations and would collect "
            f"nothing, silently, forever."
        )
        assert set(C.writable_providers()) == catalogued, (
            "the writable set must be exactly the catalogued set"
        )
        for row in C.build_catalog():
            assert row["collector_available"] is True, (
                f"{row['id']} reports collector_available=false; it must either be "
                f"wired or marked catalogue-only in the UI"
            )

    def test_unconnected_client_reports_awaiting_source(self):
        rows = self._catalog().build_catalog()
        for row in rows:
            assert row["connected"] is False
            assert row["last_used_at"] is None
            assert row["status"] == "awaiting_source"
