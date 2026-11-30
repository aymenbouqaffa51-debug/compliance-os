"""Credential -> collector dispatch for a monitor run.

Why this module exists
----------------------
`POST /api/clients/{id}/integrations` accepts 13 providers and
`GET /api/integrations` advertises 13 providers with 369 checks behind them. The
run path, however, used to build its collector map with three ``if/elif``
branches -- github, aws, workspace -- plus perimeter from the client domain. So
an operator could connect AWS + Entra + Okta + Cloudflare + Kubernetes + MDM +
Database + CI/CD + GCP + Azure, see "Connected" on every one of them, run a
monitor cycle and receive evidence from at most github/aws/workspace/perimeter.
The other nine collected nothing, forever, with no error anywhere.

`tests/test_integrations.py` guards the three links collector -> dispatcher ->
API for the *environment* dispatcher (`monitor.build_collectors_from_env`), and
`tests/test_integrations_api.py` guards the catalogue and the allow-list. Neither
covers this path: the per-client credential dispatch. That is the gap this module
closes, and `backend/tests_api/test_monitor_dispatch.py` is the guard.

Design
------
One explicit table, `PROVIDER_BUILDERS`, keyed by provider id. Each entry is
``(cfg, secret) -> Callable[[], Observation] | None``.

* ``cfg`` is the non-secret ``config`` JSON stored on the credential row. The
  key names are the ones in ``integration_catalog.PROVIDER_SPECS[...]
  .config_template`` -- that template is what the operator is shown and asked to
  fill in, so it is the documented shape. Older keys the previous inline code
  read (``org``, ``region``, ``domain``) are accepted as aliases so nothing that
  already works breaks.
* ``secret`` is the decrypted secret. A provider whose collector takes no
  credential (kubernetes, perimeter) ignores it.
* ``None`` means "there is not enough configuration to run this source". A thunk
  that is guaranteed to fail is not registered: `monitor.run_monitors` would call
  it, it would return an Observation full of errors, and the run would claim a
  source it could never reach. Absent configuration therefore falls back to the
  collector's own default (each collector reads its documented environment
  variable) and, failing that, the source is simply not run.
"""

from __future__ import annotations

import os
from typing import Any, Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Tuple

from compliance_os import (
    collectors_cicd,
    collectors_cloud,
    collectors_cloudflare,
    collectors_hris,
    collectors_ticketing,
    collectors_database,
    collectors_gcp,
    collectors_identity,
    collectors_k8s,
    collectors_workspace,
)
from compliance_os.checks import Observation

__all__ = [
    "Collector",
    "Dispatch",
    "PROVIDER_BUILDERS",
    "blocked_reasons",
    "build_client_collectors",
    "build_collector",
    "perimeter_gate_from",
    "record_outcomes",
    "unusable_providers",
]

Collector = Callable[[], Observation]
Builder = Callable[[Dict[str, Any], str], Optional[Collector]]
# ``hostname -> anything with .ok/.reason`` (an OwnershipVerdict). Injected so this
# module needs no database and the gate stays testable on its own.
Gate = Callable[[str], Any]


# --------------------------------------------------------------------- helpers
def _value(cfg: Dict[str, Any], *keys: str) -> str:
    """First non-empty string value among ``keys`` in the stored config.

    Numbers are rendered as strings (``subscription_id`` is sometimes stored as a
    bare integer by a script), booleans are skipped -- ``True`` is not a tenant
    id, and stringifying it would send ``"True"`` to a token endpoint.
    """
    for key in keys:
        raw = cfg.get(key)
        if raw is None or isinstance(raw, bool):
            continue
        if isinstance(raw, str):
            text = raw.strip()
            if text:
                return text
        elif isinstance(raw, (int, float)):
            return str(raw)
    return ""


def _env(*names: str) -> str:
    """First non-empty environment variable among ``names``.

    This is the collector's own documented fallback, not a value invented here:
    every collector in ``compliance_os/collectors_*.py`` reads the same variable.
    """
    for name in names:
        value = (os.environ.get(name) or "").strip()
        if value:
            return value
    return ""


def _as_list(value: Any) -> Optional[List[str]]:
    if isinstance(value, (list, tuple)):
        items = [str(v).strip() for v in value if str(v).strip()]
        return items or None
    if isinstance(value, str) and value.strip():
        return [p for p in value.replace(",", " ").split() if p]
    return None


def _service_account_json(credentials: str) -> str:
    """The service-account key as JSON *text*.

    ``collectors_gcp.collect_gcp`` parses this argument with ``json.loads``, but
    an operator may equally have stored the path to the key file (which is what
    the sibling Workspace collector wants). Accept both rather than making one of
    them fail confusingly.
    """
    text = (credentials or "").strip()
    if not text or text.startswith("{"):
        return text
    if os.path.isfile(text):
        try:
            with open(text, encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            return ""
    return text


def _workspace_key_file(credentials: str) -> Tuple[str, Optional[str]]:
    """``(path, tempfile_to_remove)`` for the Workspace delegated key.

    ``collect_google_workspace`` wants a key *file* path. A stored secret is more
    naturally the key JSON itself, so it is written to a 0600 temp file for the
    duration of the call and removed afterwards. The key never appears in the
    Observation, the ledger or a log.
    """
    text = (credentials or "").strip()
    if not text.startswith("{"):
        return text, None

    import tempfile

    fd, path = tempfile.mkstemp(prefix="workspace-key-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(path, 0o600)
    except OSError:
        try:
            os.unlink(path)
        except OSError:
            pass
        return "", None
    return path, path


def _run_google_workspace(domain: str, credentials: str) -> Observation:
    path, tmp = _workspace_key_file(credentials)
    try:
        return collectors_workspace.collect_google_workspace(
            domain=domain, credentials_json=path)
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


# -------------------------------------------------------------------- builders
def _build_github(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    """GitHub collector for an ORGANISATION or a PERSONAL ACCOUNT.

    `org` is whichever login the operator connected -- GitHub uses the same namespace for both.
    The account TYPE is passed through so the collector can pick the right endpoints; leaving it
    empty means "detect" (GET /users/{login} reports `type`). Previously the type was assumed to be
    organisation, so a personal account 404'd every call and scored nothing.
    """
    org = _value(cfg, "org", "organisation", "organization", "account", "login") or _env("GITHUB_ORG")
    token = secret.strip() or _env("GITHUB_TOKEN")
    account = _value(cfg, "account_type", "github_account_type") or _env("GITHUB_ACCOUNT_TYPE")
    if not org:
        # collect_github reports "no account configured" and returns nothing;
        # registering it would claim a source that cannot produce a fact.
        return None
    return lambda: collectors_cloud.collect_github(org=org, token=token, account=account)


def _build_aws(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    # AWS authenticates through the standard boto3 chain, so a stored credential
    # row is itself enough: the collector reports an error Observation when no
    # credentials are reachable, which is honest and does not abort the run.
    #
    # CROSS-ACCOUNT is the normal case in an audit: the platform's own identity
    # cannot read a customer's account, so the operator supplies a role to assume.
    # `role_arn` + `external_id` + `account_id` come straight from the documented
    # catalogue template, and `account_id` is verified against the assumed identity
    # inside the collector -- one tenant's posture can never be filed as another's.
    region = _value(cfg, "region") or _env("AWS_REGION", "AWS_DEFAULT_REGION")
    profile = _value(cfg, "profile") or _env("AWS_PROFILE")
    role_arn = _value(cfg, "role_arn") or _env("AWS_ROLE_ARN")
    external_id = _value(cfg, "external_id") or _env("AWS_EXTERNAL_ID")
    account_id = _value(cfg, "account_id") or _env("AWS_ACCOUNT_ID")
    return lambda: collectors_cloud.collect_aws(
        region=region, profile=profile, role_arn=role_arn,
        external_id=external_id, account_id=account_id)


def _build_workspace(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    """Legacy `workspace` alias -- the pre-catalogue two-fact Workspace collector.

    Kept dispatchable because a deployment that stored a credential under this
    name must not silently stop collecting on upgrade.
    """
    domain = _value(cfg, "domain", "workspace_domain") or _env("WORKSPACE_DOMAIN")
    if not domain:
        return None
    credentials = secret.strip() or _value(
        cfg, "credentials_json", "credentials_path", "key_path")
    return lambda: collectors_cloud.collect_workspace(
        domain=domain, credentials_json=credentials)


def _build_gcp(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    project = _value(cfg, "project_id", "project") or _env("GOOGLE_CLOUD_PROJECT")
    if not project:
        return None
    credentials = _value(cfg, "credentials_json", "service_account_json") or secret
    credentials = _service_account_json(credentials)
    return lambda: collectors_gcp.collect_gcp(
        project=project, credentials_json=credentials)


def _build_google_workspace(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    domain = _value(cfg, "domain", "primary_domain") or _env("WORKSPACE_DOMAIN")
    if not domain:
        return None
    credentials = secret.strip() or _value(
        cfg, "credentials_json", "credentials_path", "key_path")
    credentials = credentials or _env("GOOGLE_APPLICATION_CREDENTIALS")
    return lambda: _run_google_workspace(domain, credentials)


def _build_azure(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    subscription_id = _value(cfg, "subscription_id") or _env("AZURE_SUBSCRIPTION_ID")
    tenant_id = _value(cfg, "tenant_id") or _env("AZURE_TENANT_ID")
    client_id = _value(cfg, "client_id", "application_id") or _env("AZURE_CLIENT_ID")
    client_secret = secret.strip() or _env("AZURE_CLIENT_SECRET")
    if not (subscription_id and tenant_id and client_id and client_secret):
        # collect_azure needs all four for its client-credentials token; without
        # them it returns an empty Observation with an error, i.e. a source that
        # can only ever be NOT_APPLICABLE.
        return None
    return lambda: collectors_cicd.collect_azure(
        subscription_id=subscription_id, tenant_id=tenant_id,
        client_id=client_id, client_secret=client_secret)


def _build_entra(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    tenant_id = _value(cfg, "tenant_id") or _env("ENTRA_TENANT_ID")
    client_id = _value(cfg, "client_id", "application_id") or _env("ENTRA_CLIENT_ID")
    client_secret = secret.strip() or _env("ENTRA_CLIENT_SECRET")
    if not (tenant_id and client_id and client_secret):
        return None
    return lambda: collectors_identity.collect_entra(
        tenant_id=tenant_id, client_id=client_id, client_secret=client_secret)


def _build_okta(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    org_url = _value(cfg, "org_url", "url") or _env("OKTA_ORG_URL")
    api_token = secret.strip() or _env("OKTA_API_TOKEN")
    if not (org_url and api_token):
        return None
    return lambda: collectors_identity.collect_okta(org_url=org_url, api_token=api_token)


def _build_cloudflare(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    zone_id = _value(cfg, "zone_id") or _env("CLOUDFLARE_ZONE_ID")
    api_token = secret.strip() or _env("CLOUDFLARE_API_TOKEN")
    domain = _value(cfg, "domain", "zone") or _env("CLOUDFLARE_DOMAIN")
    if not (zone_id and api_token):
        return None
    return lambda: collectors_cloudflare.collect_cloudflare(
        zone_id=zone_id, api_token=api_token, domain=domain)


def _build_ticketing(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    provider = _value(cfg, "provider") or _env("TICKETING_PROVIDER")
    base_url = _value(cfg, "base_url", "url") or _env("JIRA_BASE_URL")
    project = _value(cfg, "project") or _env("JIRA_PROJECT")
    email = _value(cfg, "email") or _env("JIRA_EMAIL")
    token = secret.strip() or _env("JIRA_API_TOKEN") or _env("LINEAR_API_KEY")
    if not token:
        return None
    return lambda: collectors_ticketing.collect_ticketing(
        provider=provider, base_url=base_url, email=email,
        api_token=token, api_key=token, project=project)


def _build_hris(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    provider = _value(cfg, "provider") or _env("HRIS_PROVIDER")
    subdomain = _value(cfg, "subdomain") or _env("BAMBOOHR_SUBDOMAIN")
    base_url = _value(cfg, "base_url", "url") or _env("HRIS_BASE_URL")
    token = secret.strip() or _env("HRIS_API_TOKEN") or _env("BAMBOOHR_API_TOKEN")
    if not token:
        return None
    return lambda: collectors_hris.collect_hris(
        provider=provider, base_url=base_url, subdomain=subdomain, api_token=token)


def _build_kubernetes(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    # No credential: the source is the manifest set, which is the point of a
    # manifest evaluator -- it can run before anything is deployed.
    path = _value(cfg, "manifest_path", "path") or _env("K8S_MANIFEST_PATH")
    if not path:
        return None
    approved = _as_list(cfg.get("approved_registries"))
    return lambda: collectors_k8s.collect_kubernetes(
        path=path, approved_registries=approved)


def _build_mdm(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    provider = (_value(cfg, "provider", "mdm_provider") or _env("MDM_PROVIDER")).lower()
    base_url = _value(cfg, "base_url", "url") or _env("MDM_BASE_URL")
    api_token = secret.strip() or _env("MDM_API_TOKEN")
    if not (provider and base_url and api_token):
        return None
    return lambda: collectors_identity.collect_mdm(
        provider=provider, api_token=api_token, base_url=base_url)


def _build_database(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    from . import integration_catalog

    dsn = _value(cfg, "dsn")
    candidate = secret.strip()
    if candidate and "://" in candidate:
        # A whole DSN pasted into the encrypted field is the older, still-supported
        # shape -- and it is complete, so it wins.
        dsn = candidate
    elif dsn and candidate:
        # The stored DSN is password-redacted, because a DSN is the one allow-listed
        # config value that can embed a credential. The password lives only in the
        # Fernet ciphertext, so it is re-injected here, in memory. It therefore
        # exists in exactly two places: the ciphertext, and this one argument.
        dsn = integration_catalog.inject_dsn_password(dsn, candidate)
    dsn = dsn or _env("DATABASE_DSN")
    snapshot_path = _value(cfg, "snapshot_path") or _env("DATABASE_SNAPSHOT_PATH")
    raw_instances = cfg.get("instances")
    instances = None
    if (isinstance(raw_instances, (list, tuple)) and raw_instances
            and all(isinstance(i, dict) for i in raw_instances)):
        # The template shows a list of hostnames; only fully described instance
        # dicts can answer the posture questions, so bare names are not passed on
        # as if they were an inventory.
        instances = [dict(i) for i in raw_instances]

    if not (dsn or snapshot_path or instances):
        return None
    return lambda: collectors_database.collect_database(
        dsn=dsn, snapshot=snapshot_path or None, instances=instances)


def _build_cicd(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    provider = _value(cfg, "provider") or _env("CICD_PROVIDER")
    org = _value(cfg, "org", "organisation", "organization") or _env(
        "CICD_ORG", "GITHUB_ORG")
    api_token = secret.strip() or _env("CICD_API_TOKEN", "GITHUB_TOKEN")
    repos = _as_list(cfg.get("repos"))
    if not (org and api_token):
        return None
    # An empty provider is left empty: collect_cicd defaults it to "github"
    # itself, and re-deciding that here would be a second source of truth.
    return lambda: collectors_cicd.collect_cicd(
        provider=provider, api_token=api_token, org=org, repos=repos)


def _build_perimeter(cfg: Dict[str, Any], secret: str) -> Optional[Collector]:
    domain = _value(cfg, "domain") or _env("PERIMETER_DOMAIN")
    if not domain:
        return None
    return lambda: collectors_cloud.collect_perimeter(domain=domain)


# The table. One entry per id the credential endpoint accepts (`workspace` is the
# legacy alias: accepted, dispatched, not advertised by the catalogue because the
# YAML checks live under `google_workspace`).
PROVIDER_BUILDERS: Dict[str, Builder] = {
    "github": _build_github,
    "aws": _build_aws,
    "workspace": _build_workspace,
    "gcp": _build_gcp,
    "google_workspace": _build_google_workspace,
    "azure": _build_azure,
    "entra": _build_entra,
    "okta": _build_okta,
    "cloudflare": _build_cloudflare,
    "kubernetes": _build_kubernetes,
    "mdm": _build_mdm,
    "database": _build_database,
    "cicd": _build_cicd,
    "perimeter": _build_perimeter,
    "ticketing": _build_ticketing,
    "hris": _build_hris,
}


# --------------------------------------------------------------------- public
class Dispatch(NamedTuple):
    """Outcome of building one client's collector map.

    ``unusable`` names providers that have a stored credential but could not be
    turned into a runnable source (missing config). It is reported to the caller
    so the "nothing to scan" error can say *which* connections are hollow instead
    of making the operator guess.

    ``blocked`` maps a provider id to the reason it was refused for a reason other
    than missing configuration. Perimeter is the only one that can land here today
    (an unverified or expired host), and it is reported separately because
    "connect the integration properly" is the wrong advice for a domain nobody has
    proven they own. A provider in ``blocked`` is never in ``collectors``.
    """

    collectors: Dict[str, Collector]
    unusable: List[str]
    blocked: Dict[str, str] = {}


def build_collector(provider: str, cfg: Optional[Dict[str, Any]],
                    secret: str = "") -> Optional[Collector]:
    """The runnable collector for one credential row, or ``None``."""
    builder = PROVIDER_BUILDERS.get((provider or "").strip().lower())
    if builder is None:
        return None
    return builder(dict(cfg or {}), secret or "")


def perimeter_gate_from(*, db, tenant_id: str, client_id: str) -> Gate:
    """A gate callable backed by the VerifiedAsset table.

    Kept here (rather than in each caller) so the HTTP route and the Celery task
    cannot implement the check differently. The import is deferred because
    ``monitor_dispatch`` is imported by modules that have no database session.
    """
    import json

    from . import asset_ownership, models

    def gate(hostname: str):
        client = db.get(models.ClientRecord, client_id)
        if client is None or client.tenant_id != tenant_id:
            return asset_ownership.OwnershipVerdict(
                ok=False, hostname=hostname, reason="Workspace ownership could not be verified."
            )
        try:
            facts = json.loads(client.footprint or "{}")
            if not isinstance(facts, dict):
                facts = {}
        except (TypeError, ValueError):
            facts = {}
        selected_asset_id = str(facts.get("perimeter_asset_id") or "").strip()
        selected_domain = asset_ownership.canonical(str(facts.get("domain") or ""))
        candidate = asset_ownership.canonical(hostname)
        if not selected_asset_id or not selected_domain or selected_domain != candidate:
            # NAME THE HOST. The scheduled path reports into the run summary a customer
            # reads, and a message that says only "connect the verified asset" is
            # unactionable for a workspace with more than one domain. The API path
            # already names it; this one now does too, and it stays honest about the
            # two different causes (nothing selected vs a selection that points elsewhere).
            verified_hosts = [
                a.hostname for a in db.execute(
                    select(models.VerifiedAsset).where(
                        models.VerifiedAsset.tenant_id == tenant_id,
                        models.VerifiedAsset.client_id == client_id,
                        models.VerifiedAsset.verified == True,  # noqa: E712
                    ).order_by(models.VerifiedAsset.hostname)
                ).scalars().all()
            ]
            if verified_hosts:
                reason = (
                    "%s is verified for this workspace but is not connected. "
                    "Open Integrations -> Internet Perimeter and press Connect beside "
                    "%s, then run the checks again."
                    % (candidate or verified_hosts[0], candidate or verified_hosts[0])
                )
            else:
                reason = (
                    "%s has not been verified for this workspace. Add it under "
                    "Integrations -> Internet Perimeter, publish the DNS TXT or HTTP "
                    "proof, then press Verify ownership and Connect."
                    % (candidate or "The configured domain")
                )
            return asset_ownership.OwnershipVerdict(
                ok=False, hostname=candidate, reason=reason,
            )
        proof = db.execute(
            select(models.VerifiedAsset).where(
                models.VerifiedAsset.id == selected_asset_id,
                models.VerifiedAsset.tenant_id == tenant_id,
                models.VerifiedAsset.client_id == client_id,
                models.VerifiedAsset.verified == True,  # noqa: E712
            )
        ).scalars().first()
        if proof is None or asset_ownership.canonical(proof.hostname) != candidate:
            return asset_ownership.OwnershipVerdict(
                ok=False, hostname=candidate,
                reason="The selected perimeter domain proof is missing or no longer valid. Verify it again and reconnect.",
            )
        return asset_ownership.require_verified_host(db, tenant_id, client_id, candidate)

    # Imported lazily to keep the dispatcher usable in CLI-only contexts.
    from sqlalchemy import select
    return gate


def build_client_collectors(
    entries: Iterable[Tuple[str, Dict[str, Any], str]],
    facts_domain: str = "",
    *,
    perimeter_gate: Optional[Gate] = None,
) -> Dispatch:
    """Build the collector map for one client from its stored credentials.

    ``entries`` is an iterable of ``(provider, config, decrypted_secret)``; the
    caller owns decryption so a broken credential can be skipped without this
    function ever touching ciphertext.

    ``facts_domain`` is the client's own public domain from its footprint. It is
    authoritative for perimeter: the client record is the engagement's source of
    truth for "what host do we scan", so it wins over a domain stored on a
    perimeter credential. Perimeter still needs no credential at all, which is
    why 13 checks can run for a client that has connected nothing.

    ``perimeter_gate`` answers "has this tenant proven it owns that host?". It
    receives the candidate hostname and returns anything with ``.ok``/``.reason``.
    Two deliberate behaviours:

    * **No gate means no perimeter run.** Perimeter probes a live host, so it is
      refused unless a caller supplies a gate. A missing gate is a wiring bug; the
      safe direction for a wiring bug is "did not probe", not "probed anyway".
      Callers that genuinely have no database (the CLI) pass
      ``perimeter_gate=lambda host: ...`` explicitly.
    * A refusal lands in ``Dispatch.blocked``, not ``unusable``, so the operator is
      told to verify a domain rather than to fill in a configuration template.
    """
    collectors: Dict[str, Collector] = {}
    unusable: List[str] = []
    blocked: Dict[str, str] = {}
    entry_rows = list(entries)
    failed_builders: Dict[str, str] = {}

    for provider, cfg, secret in entry_rows:
        key = (provider or "").strip().lower()
        if not key:
            continue
        try:
            collector = build_collector(key, cfg, secret)
        except Exception as exc:
            from compliance_os.redaction import redact
            message = redact(str(exc)).text
            failed_builders[key] = ("Provider setup failed: " + (message or type(exc).__name__))[:500]
            continue
        if collector is None:
            unusable.append(key)
            continue
        collectors[key] = collector

    domain = (facts_domain or "").strip()
    if domain:
        verdict = None
        if perimeter_gate is not None:
            try:
                verdict = perimeter_gate(domain)
            except Exception as exc:  # a broken gate must never authorise a probe
                blocked["perimeter"] = (
                    "Ownership could not be checked (%s), so %s was not probed."
                    % (type(exc).__name__, domain)
                )
        if perimeter_gate is None:
            blocked["perimeter"] = (
                "Ownership of %s was not checked by this caller, so the perimeter "
                "checks did not run." % domain
            )
        elif verdict is not None and getattr(verdict, "ok", bool(verdict)):
            # Use the same provider builder as credential-backed connectors. This
            # keeps perimeter configuration, test seams and runtime behaviour in
            # one dispatch table rather than bypassing it with a hard-coded call.
            perimeter_collector = build_collector("perimeter", {"domain": domain}, "")
            if perimeter_collector is not None:
                collectors["perimeter"] = perimeter_collector
            if "perimeter" in unusable:
                unusable = [p for p in unusable if p != "perimeter"]
        elif verdict is not None:
            blocked["perimeter"] = getattr(verdict, "reason", "") or (
                "Ownership of %s is not verified, so the perimeter checks did not "
                "run." % domain
            )

    # A credential-only perimeter entry (no facts domain) is also a live probe, so
    # it is gated on its own configured domain rather than trusted.
    if "perimeter" in collectors and "perimeter" not in collectors.get("__skip", {}):
        if domain:
            pass  # already built above from the client's authoritative domain
        else:
            cfg_domain = ""
            for provider, cfg, _secret in entry_rows:
                if (provider or "").strip().lower() == "perimeter":
                    cfg_domain = _value(dict(cfg or {}), "domain") or _env("PERIMETER_DOMAIN")
                    break
            if cfg_domain:
                verdict = perimeter_gate(cfg_domain) if perimeter_gate else None
                if verdict is not None and not getattr(verdict, "ok", bool(verdict)):
                    collectors.pop("perimeter", None)
                    blocked["perimeter"] = getattr(verdict, "reason", "") or (
                        "Ownership of %s is not verified." % cfg_domain)

    return Dispatch(collectors=collectors, unusable=unusable, blocked={**blocked, **failed_builders})


def unusable_providers(dispatch: Dispatch) -> List[str]:
    """Sorted list of connected-but-not-runnable provider ids."""
    return sorted(set(dispatch.unusable))


def blocked_reasons(dispatch: Dispatch) -> Dict[str, str]:
    """Sorted mapping of provider id -> why it was refused (not configuration)."""
    return {k: dispatch.blocked[k] for k in sorted(dispatch.blocked)}


# --------------------------------------------------------------- outcomes
def _observation_errors(result: Any) -> Optional[List[str]]:
    """The errors a collector outcome carries, or ``None`` if it never ran.

    Accepts an ``Observation``, a plain dict (a deserialised observation), or the
    ``None`` a caller uses for "no result for this source". Normalising here keeps
    the caller from having to repeat the same three-way type check.
    """
    if result is None:
        return None
    errors = getattr(result, "errors", None)
    if errors is None and isinstance(result, dict):
        errors = result.get("errors")
    if errors is None:
        return []
    return [str(e) for e in errors if str(e).strip()]


def record_outcomes(
    creds: Iterable[Any],
    results_by_source: Optional[Mapping[str, Any]],
    now: Optional[Any] = None,
) -> Dict[str, str]:
    """Stamp each credential with what its collector ACTUALLY did.

    Why a helper rather than four lines in the router
    -------------------------------------------------
    The run path stamped ``last_used_at`` on every credential after every cycle,
    whatever happened. So a provider that authenticated and returned evidence was
    indistinguishable, on screen, from one that timed out -- both read "last used
    five minutes ago". The three facts are now separate columns, and this is the
    one place that maps a collector's outcome onto them:

      ``last_attempted_at``  the collector was invoked (a result exists for it)
      ``last_success_at``    it returned an Observation with no errors
      ``last_error_at``      it returned errors, or raised (the engine records a
                             raise as an error Observation, so both are covered)
      ``last_error``         the first error, bounded -- why it failed
      ``last_used_at``       mirrors last_success_at, for the older API contract

    A provider with NO result was never invoked (its configuration was unusable,
    or its credential could not be decrypted), so nothing is stamped: calling that
    an attempt would be the same lie in a new column.

    Returns a per-provider verdict (``success`` / ``error`` / ``skipped``) so a
    caller or a test can assert the mapping without reading ORM state.
    """
    import datetime as _dt_local

    stamp = now or _dt_local.datetime.now(_dt_local.timezone.utc)
    verdicts: Dict[str, str] = {}
    results = results_by_source or {}

    for cred in creds:
        provider = (getattr(cred, "provider", "") or "").strip().lower()
        if not provider:
            continue

        errors = _observation_errors(results.get(provider))
        if errors is None:
            verdicts[provider] = "skipped"
            continue

        verdicts[provider] = "error" if errors else "success"
        cred.last_attempted_at = stamp
        if errors:
            cred.last_error_at = stamp
            # Bounded and joined: the column is a diagnostic, not a log sink, and
            # a whole traceback in a list row makes the screen unreadable.
            cred.last_error = "; ".join(errors)[:1000]
        else:
            cred.last_success_at = stamp
            cred.last_used_at = stamp
            # A later success must not leave a stale error on screen claiming the
            # integration is still failing.
            cred.last_error = ""

    return verdicts
