"""Monitoring runs, drift, integrations and the audit log."""

from __future__ import annotations

import datetime as _dt
import json

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from compliance_os import checks as check_engine
from compliance_os import monitor

from .. import asset_ownership, integration_catalog, models, monitor_dispatch, reconcile_service, schemas, security
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, get_principal, require_admin, require_write

router = APIRouter(prefix="/api", tags=["monitoring"])


def _safe_json_object(raw: str) -> dict:
    """Parse a stored JSON object column, tolerating legacy/empty values."""
    try:
        value = json.loads(raw or "{}")
    except Exception:
        return {}
    return value if isinstance(value, dict) else {}


def _iso(value) -> str | None:
    return value.isoformat() if value else None


@router.get("/checks")
def list_checks(source: str = "", principal: Principal = Depends(get_principal)):
    pool = check_engine.load_checks()
    if source:
        pool = [c for c in pool if c.source == source]
    return [
        {"id": c.id, "title": c.title, "source": c.source, "severity": c.severity,
         "field": c.field, "operator": c.operator, "value": c.value,
         "controls": c.controls, "maps_to": c.maps_to,
         "frameworks": c.frameworks, "remediation": c.remediation}
        for c in pool
    ]


@router.post("/clients/{client_id}/monitors/run", response_model=schemas.MonitorRunOut)
@router.post("/clients/{client_id}/monitor/run", response_model=schemas.MonitorRunOut)
def run_monitors(
    client_id: str,
    request: Request,
    principal: Principal = Depends(require_write),
    db: Session = Depends(get_db),
):
    """Execute the configured collectors for this client.

    Credentials are decrypted in memory only. If a provider has no stored
    credential, its checks resolve NOT_APPLICABLE rather than failing.

    Every provider the credential endpoint accepts is dispatched through
    `app.monitor_dispatch`, so "Connected" on the integrations screen means a
    collector actually runs. Before that table existed this function knew only
    github/aws/workspace: nine advertised providers were connectable, reported
    connected, and collected nothing for the life of the engagement.

    PERIMETER IS GATED ON PROVEN OWNERSHIP. The perimeter collector fetches a
    live host, so it runs only when this tenant has an active, unexpired
    VerifiedAsset for the canonical hostname of this client. An unverified or
    expired domain is reported as not-runnable rather than probed: the product
    tells customers their testing is authorised, which has to be a verified fact.
    """
    client = get_client_or_404(db, principal, client_id)
    facts = {}
    try:
        facts = json.loads(client.footprint or "{}")
    except Exception:
        pass

    creds = db.execute(
        select(models.IntegrationCredential).where(
            models.IntegrationCredential.tenant_id == principal.tenant_id,
            models.IntegrationCredential.client_id == client.id,
        )
    ).scalars().all()

    # Decrypt here, not in the dispatcher: a credential encrypted under a key
    # this process no longer holds must be skipped, not crash the run.
    entries = []
    undecryptable = []
    for cred in creds:
        try:
            secret = security.decrypt_secret(cred.ciphertext)
        except security.AuthError:
            undecryptable.append(cred.provider)
            continue
        cfg = {}
        try:
            cfg = json.loads(cred.config or "{}")
        except Exception:
            pass
        entries.append((cred.provider, cfg, secret))

    # Ownership proof and connection intent are distinct. A verified asset only
    # becomes a runnable perimeter source after an administrator presses Connect.
    # `_active_perimeter_connection` validates the exact selected asset, tenant,
    # client and expiry before the domain is handed to the collector dispatcher.
    active_perimeter = _active_perimeter_connection(db, client, principal.tenant_id)
    dispatch = monitor_dispatch.build_client_collectors(
        entries,
        facts_domain=(active_perimeter or {}).get("config", {}).get("domain", ""),
        # FINDING #5. The perimeter collector probes a live host (TLS, headers,
        # SPF/DMARC). `POST /clients/{id}/scan` has always required a verified
        # VerifiedAsset for its target; this run path did not, so the same
        # unauthorised probing was one endpoint away. The gate is injected rather
        # than applied afterwards because a collector that is built but never
        # called is still a claim that the source ran.
        perimeter_gate=monitor_dispatch.perimeter_gate_from(
            db=db, tenant_id=principal.tenant_id, client_id=client.id),
    )
    collectors = dict(dispatch.collectors)
    from compliance_os.checks import Observation

    diagnostics = {
        provider: Observation(
            source=provider,
            errors=["Provider configuration is incomplete; review its required settings."],
        )
        for provider in dispatch.unusable
    }
    diagnostics.update({
        provider: Observation(
            source=provider,
            errors=[reason or "Provider was blocked by a safety check."],
        )
        for provider, reason in dispatch.blocked.items()
    })
    diagnostics.update({
        provider: Observation(
            source=provider,
            errors=["Stored integration secret could not be decrypted; reconnect this provider."],
        )
        for provider in undecryptable
    })
    if not collectors and diagnostics:
        collectors.update({
            provider: (lambda result=result: result)
            for provider, result in diagnostics.items()
        })

    # If nothing is runnable, say which connection is hollow instead of silently
    # returning a run full of NOT_APPLICABLE results with no explanation. The
    # status code stays 400: the request is well-formed but this client has no
    # usable source.
    if not collectors:
        detail = ""
        if active_perimeter is None:
            facts_now = _safe_json_object(client.footprint)
            selected_asset_id = str(facts_now.get("perimeter_asset_id") or "").strip()
            configured_domain = asset_ownership.canonical(str(facts_now.get("domain") or ""))
            workspace_assets = db.execute(
                select(models.VerifiedAsset).where(
                    models.VerifiedAsset.tenant_id == principal.tenant_id,
                    models.VerifiedAsset.client_id == client.id,
                ).order_by(models.VerifiedAsset.hostname)
            ).scalars().all()
            selected = next((a for a in workspace_assets if a.id == selected_asset_id), None)
            current_verified = [
                asset for asset in workspace_assets
                if asset.verified and asset_ownership.is_current(asset.verified_until)
            ]
            if selected is not None and not selected.verified:
                detail += (
                    " Ownership of %s is not verified yet. Publish the DNS TXT "
                    "record or HTTP proof and press Verify ownership before connecting."
                    % selected.hostname
                )
            elif selected is not None and not asset_ownership.is_current(selected.verified_until):
                detail += (
                    " The ownership proof for %s has expired. Verify the domain again "
                    "and reconnect it from Integrations → Internet Perimeter."
                    % selected.hostname
                )
            elif selected is not None and configured_domain != asset_ownership.canonical(selected.hostname):
                detail += (
                    " The selected proof covers %s, not the configured target %s. "
                    "Verify the exact hostname that you intend to monitor."
                    % (selected.hostname, configured_domain or "(none)")
                )
            elif current_verified:
                detail += (
                    " Verified domain proof exists for %s but is not connected. "
                    "Open Integrations → Internet Perimeter and press Connect "
                    "beside the verified domain before running the posture cycle."
                    % ", ".join(asset.hostname for asset in current_verified[:5])
                )
            elif configured_domain:
                detail += (
                    " %s has not been verified for this workspace. Add it under "
                    "Integrations → Internet Perimeter, publish the DNS TXT or HTTP "
                    "proof, then press Verify ownership and Connect."
                    % configured_domain
                )
        if dispatch.unusable:
            detail = (
                " Connected but unusable (missing configuration): %s."
                % ", ".join(monitor_dispatch.unusable_providers(dispatch))
            )
        for provider, reason in monitor_dispatch.blocked_reasons(dispatch).items():
            detail += " %s was not run: %s" % (provider, reason)
        if undecryptable:
            detail += (
                " Stored credentials that could not be decrypted: %s."
                % ", ".join(sorted(set(undecryptable)))
            )
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Nothing to scan: no source has usable configuration for this "
            "client.%s Add a public domain to this client and verify ownership of "
            "it under Assets -- 13 perimeter checks need nothing but that -- or "
            "connect an integration with its configuration filled in (the config "
            "template on the integrations screen names every required key). "
            "Without a source every check is not-applicable, which is not the same "
            "as passing." % detail,
        )

    # The monitor engine needs a workspace for applicability evaluation, but a
    # temp workspace has no run history -- so drift would never fire. Fetch the
    # last MonitorRunRecord from the database and hand it in explicitly.
    import shutil
    import tempfile

    from compliance_os import registry as core_registry

    prior = db.execute(
        select(models.MonitorRunRecord)
        .where(models.MonitorRunRecord.client_id == client.id)
        .order_by(models.MonitorRunRecord.started_at.desc())
        .limit(1)
    ).scalars().first()

    previous_run = None
    if prior is not None:
        try:
            previous_run = {
                "fingerprint": prior.fingerprint,
                "results": json.loads(prior.results or "[]"),
            }
        except Exception:
            previous_run = None

    tmp = tempfile.mkdtemp(prefix="compliance-api-")
    try:
        ws = core_registry.Workspace(tmp)
        ws.init()
        # Build a minimal core client for applicability evaluation
        ws.create_client(client.legal_name, slug=client.slug, **{
            k: v for k, v in facts.items()
            if k in {"sector","headcount","rc","ice","if_number","address",
                     "contact_name","contact_email","export_markets",
                     "handles_sensitive_data","handles_cin","is_public_entity",
                     "is_iiv","hosting_region","hosting_country"}
        })
        run = monitor.run_monitors(
            ws, client.slug, collectors=collectors, previous_run=previous_run)
        # THE LEDGER INTEGRITY RESULT MUST NOT BE DISCARDED.
        #
        # `verify_ledger` recomputes the whole evidence hash chain and returns
        # {ok, records, broken_at, reason}. It was called and the answer thrown away, so a
        # run whose chain was BROKEN was reported to the customer as a successful
        # collection. For a product whose evidence ledger is the audit artefact, silently
        # collecting into a corrupted ledger is the worst possible outcome: the numbers on
        # screen come from records that may have been tampered with.
        #
        # The chain is verified here and the result is carried into the audit record and
        # the response. A broken chain does NOT abort the run -- the collection itself is
        # still real data -- but it must be visible and it must be auditable.
        ledger_check = monitor.verify_ledger(ws, client.slug)
        # Captured before the temp workspace is removed: the per-source outcomes are
        # what decides which timestamp each integration row gets.
        observations = monitor.load_observations(ws, client.slug)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # Record what each collector ACTUALLY did (attempted / success / error), so
    # "connected" stops implying "working". See monitor_dispatch.record_outcomes.
    outcomes = dict(observations)
    outcomes.update(diagnostics)
    monitor_dispatch.record_outcomes(creds, outcomes)

    rec = models.MonitorRunRecord(
        tenant_id=principal.tenant_id,
        client_id=client.id,
        fingerprint=run.fingerprint,
        previous_fingerprint=run.previous_fingerprint,
        score=run.score(),
        counts=json.dumps(run.counts()),
        results=json.dumps([r.to_dict() for r in run.results]),
        sources=json.dumps(run.sources),
        started_at=_dt.datetime.now(_dt.timezone.utc),
        finished_at=_dt.datetime.now(_dt.timezone.utc),
    )
    db.add(rec)
    # Generate one redacted, hashed evidence snapshot for each decisive or errored
    # check/control pair. A broken source ledger is never promoted into customer
    # evidence; its run remains visible with the failed integrity fact instead.
    evidence_manifest = {"created": 0, "manifest_sha256": "", "items": []}
    if ledger_check.get("ok"):
        evidence_manifest = reconcile_service.create_monitor_evidence(
            db, client, principal.tenant_id, rec
        )
    audit(db, principal, "monitor.run", "client", client.id,
          {
              "fingerprint": run.fingerprint,
              "score": run.score(),
              "evidence_records_created": evidence_manifest.get("created", 0),
              "evidence_manifest_sha256": evidence_manifest.get("manifest_sha256", ""),
              # Recorded on every run, so an investigation can tell whether the ledger was
              # intact at collection time without re-verifying history.
              "ledger_ok": bool(ledger_check.get("ok")),
              "ledger_records": int(ledger_check.get("records") or 0),
              "ledger_broken_at": ledger_check.get("broken_at"),
              **({} if ledger_check.get("ok") else {
                  "ledger_reason": str(ledger_check.get("reason") or "")[:300],
              }),
          }, request)
    if not ledger_check.get("ok"):
        import logging as _logging
        _logging.getLogger(__name__).error(
            "evidence ledger integrity failure for client %s: %s",
            client.id, ledger_check.get("reason"),
        )
    # Reconcile control states so Readiness reflects this run immediately.
    try:
        db.flush()  # make this write visible to the claim queries
        reconcile_service.sync_control_states_from_evidence(client.id, db, principal.tenant_id)
    except Exception as exc:  # never fail the run because reconciliation failed
        import logging
        logging.getLogger(__name__).warning("reconcile after monitor failed: %s", exc)

    db.commit()

    return schemas.MonitorRunOut(
        fingerprint=rec.fingerprint, score=rec.score,
        counts=json.loads(rec.counts), sources=json.loads(rec.sources),
        started_at=rec.started_at.isoformat(),
        finished_at=rec.finished_at.isoformat(),
        results=[schemas.MonitorResultOut(**r) for r in json.loads(rec.results)],
    )


@router.get("/clients/{client_id}/monitor/latest", response_model=schemas.MonitorRunOut)
def latest_monitor(client_id: str, principal: Principal = Depends(get_principal),
                   db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    rec = db.execute(
        select(models.MonitorRunRecord)
        .where(models.MonitorRunRecord.client_id == client.id)
        .order_by(models.MonitorRunRecord.started_at.desc())
        .limit(1)
    ).scalars().first()
    if rec is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no monitoring run yet")
    return schemas.MonitorRunOut(
        fingerprint=rec.fingerprint, score=rec.score,
        counts=json.loads(rec.counts), sources=json.loads(rec.sources),
        started_at=rec.started_at.isoformat(),
        finished_at=rec.finished_at.isoformat() if rec.finished_at else "",
        results=[schemas.MonitorResultOut(**r) for r in json.loads(rec.results)],
    )


@router.get("/clients/{client_id}/monitor/status")
def monitor_status(client_id: str, principal: Principal = Depends(get_principal),
                   db: Session = Depends(get_db)):
    """Whether this workspace has ever been scanned, without a failing request.

    WHY THIS EXISTS AS WELL AS /monitor/latest
    `/monitor/latest` correctly answers 404 when there is no run -- that is the right REST
    semantics for "this resource does not exist yet", and callers that WANT to distinguish
    absence rely on it. But a browser fetch of a 404 ALWAYS logs to the console, and no
    amount of `.catch()` in the client can suppress that network-level message.

    A dashboard that loads cleanly must therefore not request the missing resource. This
    endpoint answers 200 with `has_run: false`, so the shell can decide whether to fetch the
    run at all. The console stays clean on a healthy new workspace, and `/monitor/latest`
    keeps its contract for every existing caller.
    """
    client = get_client_or_404(db, principal, client_id)
    rec = db.execute(
        select(models.MonitorRunRecord)
        .where(models.MonitorRunRecord.client_id == client.id)
        .order_by(models.MonitorRunRecord.started_at.desc())
        .limit(1)
    ).scalars().first()
    return {
        "has_run": rec is not None,
        "started_at": rec.started_at.isoformat() if rec is not None else None,
    }




@router.get("/system/integrations")
def system_integrations(principal: Principal = Depends(require_admin)):
    """Expose configuration presence only; never return credentials or connection strings."""
    import importlib.util
    import os

    smtp_host = bool((os.environ.get("COMPLIANCE_SMTP_HOST") or "").strip())
    smtp_from = bool((os.environ.get("COMPLIANCE_SMTP_FROM") or "").strip())
    smtp_ready = smtp_host and smtp_from
    sentry_dsn = bool((os.environ.get("SENTRY_DSN") or "").strip())
    sentry_sdk = importlib.util.find_spec("sentry_sdk") is not None
    datadog_key = bool((os.environ.get("DD_API_KEY") or "").strip())
    datadog_agent = bool((os.environ.get("DD_AGENT_HOST") or "").strip())
    doppler_context = bool((os.environ.get("DOPPLER_PROJECT") or "").strip() and
                           (os.environ.get("DOPPLER_CONFIG") or "").strip())
    webhook_secret = (os.environ.get("COMPLIANCE_OUTBOUND_WEBHOOK_SECRET") or "")
    azure_storage = bool((os.environ.get("AZURE_STORAGE_ACCOUNT_URL") or "").strip())
    testmail_configured = bool((os.environ.get("TESTMAIL_APIKEY") or "").strip() and
                               (os.environ.get("TESTMAIL_NAMESPACE") or "").strip())

    def item(key, label, configured, detail, *, ready=None):
        is_ready = configured if ready is None else ready
        return {"id": key, "label": label,
                "status": "configured" if is_ready else ("partial" if configured else "missing"),
                "detail": detail}

    return {"integrations": [
        item("smtp", "Outbound email", smtp_host,
             "SMTP host and sender are present" if smtp_ready else
             ("SMTP sender address is missing" if smtp_host else "SMTP host/credentials are missing"),
             ready=smtp_ready),
        item("testmail", "Testmail inbox capture", testmail_configured,
             "API and SMTP are configured; use a tagged inbox for delivery tests" if testmail_configured and smtp_ready else
             ("Testmail API is configured; outbound SMTP is still missing" if testmail_configured else
              "Set TESTMAIL_APIKEY and TESTMAIL_NAMESPACE; Testmail receives mail and is not an SMTP relay"),
             ready=testmail_configured and smtp_ready),
        item("webhooks", "Signed outbound webhooks", len(webhook_secret) >= 32,
             "Tenant-scoped HMAC signing enabled" if len(webhook_secret) >= 32 else
             "A 32+ character signing secret is required"),
        item("stripe", "Stripe billing", bool(os.environ.get("STRIPE_SECRET_KEY")) and
             bool(os.environ.get("STRIPE_WEBHOOK_SECRET")),
             "Secret and webhook signing key present" if os.environ.get("STRIPE_SECRET_KEY") and
             os.environ.get("STRIPE_WEBHOOK_SECRET") else "Stripe keys are not fully configured"),
        item("sentry", "Sentry error monitoring", sentry_dsn,
             "SDK active" if sentry_dsn and sentry_sdk else
             ("DSN set but sentry-sdk is not installed" if sentry_dsn else "SENTRY_DSN is missing"),
             ready=sentry_dsn and sentry_sdk),
        item("datadog", "Datadog monitoring", datadog_key,
             "API key and agent host present" if datadog_key and datadog_agent else
             "Set DD_API_KEY and DD_AGENT_HOST for agent-based telemetry",
             ready=datadog_key and datadog_agent),
        item("doppler", "Doppler secrets", doppler_context,
             "Doppler project/config context present" if doppler_context else
             "Secrets may be injected externally; no Doppler runtime context detected"),
        item("azure-storage", "Azure Blob Storage", azure_storage,
             "Storage account URL present" if azure_storage else "Azure storage is not configured"),
    ]}


@router.post("/system/integrations/smtp/test", status_code=202)
def test_smtp_integration(principal: Principal = Depends(require_admin)):
    """Send a real test message to the authenticated administrator; never echo secrets."""
    from .. import mailer
    if not mailer.is_configured():
        raise HTTPException(status_code=503, detail="SMTP is not configured")
    recipient = (principal.user.email or "").strip()
    if not recipient:
        raise HTTPException(status_code=400, detail="Your account has no email address")
    try:
        mailer.send(recipient, "KratoSsec SMTP integration test",
                    "This is a test message initiated from the KratoSsec integrations console.")
    except mailer.MailError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    return {"status": "accepted", "recipient": recipient}




@router.post("/system/integrations/testmail/test", status_code=202)
def test_testmail_integration(principal: Principal = Depends(require_admin)):
    """Verify Testmail API access and send a tagged test message to its inbox."""
    import json as _json
    import os
    import secrets
    import urllib.error
    import urllib.request
    from .. import mailer

    api_key = (os.environ.get("TESTMAIL_APIKEY") or "").strip()
    namespace = (os.environ.get("TESTMAIL_NAMESPACE") or "").strip()
    if not api_key or not namespace:
        raise HTTPException(status_code=503, detail="TESTMAIL_APIKEY and TESTMAIL_NAMESPACE are required")
    if not mailer.is_configured():
        raise HTTPException(status_code=503, detail="SMTP must be configured to send a Testmail message")
    import re
    if not re.fullmatch(r"[a-zA-Z0-9_-]{2,80}", namespace):
        raise HTTPException(status_code=400, detail="TESTMAIL_NAMESPACE has an invalid format")
    query = '{ inbox(namespace: "%s") { result message count } }' % namespace
    request = urllib.request.Request(
        "https://api.testmail.app/api/graphql",
        data=_json.dumps({"query": query}).encode("utf-8"),
        headers={"Authorization": "Bearer " + api_key, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            result = _json.loads(response.read(65536).decode("utf-8"))
        if result.get("errors") or result.get("data", {}).get("inbox", {}).get("result") != "success":
            raise ValueError("Testmail API rejected the namespace")
    except Exception as exc:  # noqa: BLE001 - never include API key or raw response in error
        raise HTTPException(status_code=502, detail="Testmail API check failed: %s" % type(exc).__name__)
    tag = "kratossec-" + secrets.token_hex(6)
    recipient = "%s.%s@inbox.testmail.app" % (namespace, tag)
    try:
        mailer.send(recipient, "KratoSsec Testmail delivery test",
                    "Testmail delivery test. Tag: %s" % tag)
    except mailer.MailError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    return {"status": "accepted", "recipient": recipient, "tag": tag}

def _active_perimeter_connection(db: Session, client, tenant_id: str) -> dict | None:
    """Return the verified perimeter connection for this exact workspace, if any."""
    facts = _safe_json_object(client.footprint)
    # The asset can be verified for ownership without being active for monitoring.
    # This explicit reference is written only by the Connect action. Requiring it
    # prevents a profile-domain field or an old verification record from silently
    # turning on public-host probes.
    asset_id = str(facts.get("perimeter_asset_id") or "").strip()
    domain = asset_ownership.canonical(str(facts.get("domain") or ""))
    if not asset_id or not domain:
        return None
    proof = db.execute(
        select(models.VerifiedAsset).where(
            models.VerifiedAsset.id == asset_id,
            models.VerifiedAsset.tenant_id == tenant_id,
            models.VerifiedAsset.client_id == client.id,
            models.VerifiedAsset.verified == True,  # noqa: E712
        )
    ).scalars().first()
    if (proof is None or asset_ownership.canonical(proof.hostname) != domain
            or not asset_ownership.is_current(proof.verified_until)):
        return None
    verdict = asset_ownership.require_verified_host(db, tenant_id, client.id, domain)
    if not verdict.ok or verdict.asset_id != proof.id:
        return None

    latest = db.execute(
        select(models.MonitorRunRecord).where(
            models.MonitorRunRecord.tenant_id == tenant_id,
            models.MonitorRunRecord.client_id == client.id,
        ).order_by(models.MonitorRunRecord.started_at.desc()).limit(1)
    ).scalars().first()
    last_attempted = last_success = last_error_at = None
    last_error = ""
    if latest is not None:
        try:
            sources = json.loads(latest.sources or "[]")
            results = json.loads(latest.results or "[]")
        except Exception:
            sources, results = [], []
        perimeter_results = [r for r in results if (r.get("source") or "") == "perimeter"]
        if "perimeter" in sources or perimeter_results:
            last_attempted = _iso(latest.started_at)
            if any((r.get("outcome") or "").upper() in {"PASS", "FAIL"} for r in perimeter_results):
                last_success = _iso(latest.finished_at)
            errors = [r for r in perimeter_results if (r.get("outcome") or "").upper() == "ERROR"]
            if errors:
                last_error_at = _iso(latest.finished_at)
                last_error = str(errors[0].get("message") or "Perimeter collection reported an error")[:500]
    return {
        "provider": "perimeter",
        "config": {"domain": proof.hostname},
        "asset_id": proof.id,
        "ownership_method": proof.method,
        "verified_until": _iso(proof.verified_until),
        "created_at": _iso(proof.verified_at) or _iso(proof.created_at),
        "last_used_at": last_success,
        "last_attempted_at": last_attempted,
        "last_success_at": last_success,
        "last_error_at": last_error_at,
        "last_error": last_error,
    }


# ------------------------------------------------------------- integrations
@router.get("/integrations")
def integrations_catalog(
    client_id: str = "",
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The integration catalogue: every provider this build can actually collect.

    Route-level, not nested under a client, because the catalogue is a property of
    the product, not of one engagement. `client_id` is optional and only decides
    which rows report `connected: true` -- with it absent every provider reports
    `connected: false` rather than borrowing another client's state.

    Check counts come from the YAML catalogues at call time, so the number on
    screen is the number of checks that will actually run. `collector_available`
    reports whether the monitor dispatcher can register the source; a provider
    with `collector_available: false` is catalogue-only and must be shown as such,
    never as connectable.
    """
    connected: dict = {}
    if client_id:
        # Tenant-scoped lookup: `get_client_or_404` enforces that this client
        # belongs to the caller before any credential row is read, so a guessed
        # client id cannot disclose another tenant's connection state.
        client = get_client_or_404(db, principal, client_id)
        rows = db.execute(
            select(models.IntegrationCredential).where(
                models.IntegrationCredential.client_id == client.id,
                models.IntegrationCredential.tenant_id == principal.tenant_id,
            )
        ).scalars().all()
        for row in rows:
            connected[row.provider] = {
                "last_used_at": _iso(row.last_used_at),
                "last_attempted_at": _iso(row.last_attempted_at),
                "last_success_at": _iso(row.last_success_at),
                "last_error_at": _iso(row.last_error_at),
                "last_error": row.last_error or "",
                # Re-filtered on read: a row written before the allow-list existed
                # must not leak a plaintext key through the catalogue either.
                "config": integration_catalog.strip_secret_config(
                    row.provider, _safe_json_object(row.config)),
            }
        perimeter = _active_perimeter_connection(db, client, principal.tenant_id)
        if perimeter:
            connected["perimeter"] = {k: v for k, v in perimeter.items() if k != "provider"}

    providers = integration_catalog.build_catalog(connected)

    return {
        "providers": providers,
        "total_check_count": sum(p["check_count"] for p in providers),
        "categories": list(integration_catalog.CATEGORIES),
        # The derived allow-list, so the UI can grey out anything not writable
        # instead of offering a button that returns 400.
        "writable": integration_catalog.writable_providers(),
        "client_id": client_id or None,
    }


@router.post("/clients/{client_id}/integrations", response_model=schemas.IntegrationOut, status_code=201)
def set_integration(
    client_id: str,
    body: schemas.IntegrationIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    client = get_client_or_404(db, principal, client_id)
    if body.provider == "perimeter":
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Perimeter has no credential. Verify a domain under Assets, then use the explicit perimeter connect action.",
        )
    # The allow-list is spelled out as a literal because tests/test_integrations.py
    # reads it straight out of this file with a regex (introspecting the endpoint
    # needs a live app). It is not free-floating, though: a test asserts this exact
    # set equals integration_catalog.writable_providers() plus the legacy
    # `workspace` alias, so a provider added to the catalogue without being added
    # here -- or accepted here without a collector -- fails the suite.
    #
    # `workspace` is kept for upgrade safety: it is the legacy alias for the
    # older two-fact Workspace collector. It has a dispatcher entry and a
    # collector but no separate YAML catalogue (google_workspace owns those
    # checks), so it is accepted but not advertised in the catalogue.
    if body.provider not in ("github", "aws", "workspace", "gcp", "google_workspace", "azure", "entra", "okta", "cloudflare", "kubernetes", "mdm", "database", "cicd", "perimeter",
                              "ticketing", "hris"):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "provider must be one of: " + ", ".join(integration_catalog.writable_providers()),
        )

    # PUBLIC CONFIG IS AN ALLOW-LIST, NOT A FREE-FORM BLOB.
    #
    # `config` is stored in plaintext and returned verbatim by GET, while `secret`
    # is Fernet-encrypted and never returned. Accepting arbitrary keys meant a
    # service-account JSON pasted into the config box was persisted in the clear
    # and echoed back on the integrations screen -- the exact credential the
    # encryption layer exists to protect. Reject (400, naming the key) rather than
    # strip: silently deleting a pasted private key would still look like success
    # to the operator, and they would never learn their credential had travelled
    # through a plaintext path.
    try:
        public_config = integration_catalog.validate_public_config(
            body.provider, body.config)
    except integration_catalog.PublicConfigError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))

    ciphertext = security.encrypt_secret(body.secret)
    row = db.execute(
        select(models.IntegrationCredential).where(
            models.IntegrationCredential.tenant_id == principal.tenant_id,
            models.IntegrationCredential.client_id == client.id,
            models.IntegrationCredential.provider == body.provider,
        )
    ).scalars().first()
    if row is None:
        row = models.IntegrationCredential(
            tenant_id=principal.tenant_id, client_id=client.id, provider=body.provider,
        )
        db.add(row)
    row.ciphertext = ciphertext
    row.config = json.dumps(public_config)

    # The audit record deliberately records only that a credential was set.
    audit(db, principal, "integration.set", "integration", body.provider, {}, request)
    db.commit()
    return schemas.IntegrationOut(
        provider=row.provider, config=json.loads(row.config or "{}"),
        created_at=row.created_at.isoformat(),
    )


@router.post("/clients/{client_id}/integrations/perimeter/connect")
def connect_perimeter(
    client_id: str,
    body: schemas.PerimeterConnectIn,
    request: Request,
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Attach a successfully verified, unexpired domain proof to this workspace.

    Domain verification proves ownership; this explicit action selects the target
    for the perimeter collector. A verified asset is never silently made active.
    """
    client = get_client_or_404(db, principal, client_id)
    proof = db.execute(
        select(models.VerifiedAsset).where(
            models.VerifiedAsset.id == body.asset_id,
            models.VerifiedAsset.tenant_id == principal.tenant_id,
            models.VerifiedAsset.client_id == client.id,
        )
    ).scalars().first()
    if proof is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "verified domain proof not found")
    verdict = asset_ownership.require_verified_host(
        db, principal.tenant_id, client.id, proof.hostname
    )
    if not proof.verified or not verdict.ok:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            verdict.reason or "Domain ownership proof is not current; verify the domain again.",
        )

    facts = _safe_json_object(client.footprint)
    facts["domain"] = proof.hostname
    facts["perimeter_asset_id"] = proof.id
    facts["perimeter_connected_at"] = _dt.datetime.now(_dt.timezone.utc).isoformat()
    client.footprint = json.dumps(facts, sort_keys=True)
    audit(
        db, principal, "integration.perimeter.connect", "integration", "perimeter",
        {"asset_id": proof.id, "hostname": proof.hostname, "method": proof.method}, request,
    )
    db.commit()
    return {"provider": "perimeter", "connected": True, "verified": True,
            "asset_id": proof.id, "domain": proof.hostname}


@router.get("/clients/{client_id}/integrations")
def list_integrations(client_id: str, principal: Principal = Depends(get_principal),
                     db: Session = Depends(get_db)):
    """The non-secret view of every stored integration for this client.

    Returns dicts rather than the shared `IntegrationOut` schema because the
    three outcome timestamps (`last_attempted_at` / `last_success_at` /
    `last_error_at`) must be visible here: "connected, last used 5 minutes ago"
    was ambiguous between a successful collection and a timeout, which is the
    whole point of recording them separately. `last_used_at` is retained so older
    clients keep working.
    """
    client = get_client_or_404(db, principal, client_id)
    rows = db.execute(
        select(models.IntegrationCredential).where(
            models.IntegrationCredential.client_id == client.id,
            models.IntegrationCredential.tenant_id == principal.tenant_id,
        )
    ).scalars().all()
    # Never returns the secret. The config is re-filtered on the way OUT as well,
    # not only on the way in: rows written before the allow-list existed can still
    # hold a plaintext key, and a read path that trusts the database would keep
    # serving it forever.
    serialized = [
        {
            "provider": r.provider,
            "config": integration_catalog.strip_secret_config(
                r.provider, _safe_json_object(r.config)),
            "created_at": r.created_at.isoformat(),
            "last_used_at": _iso(r.last_used_at),
            "last_attempted_at": _iso(r.last_attempted_at),
            "last_success_at": _iso(r.last_success_at),
            "last_error_at": _iso(r.last_error_at),
            "last_error": r.last_error or "",
        }
        for r in rows
    ]
    perimeter = _active_perimeter_connection(db, client, principal.tenant_id)
    if perimeter:
        serialized.append(perimeter)
    return serialized


@router.delete("/clients/{client_id}/integrations/{provider}", status_code=204)
def delete_integration(client_id: str, provider: str, request: Request,
                     principal: Principal = Depends(require_admin),
                     db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    if provider == "perimeter":
        facts = _safe_json_object(client.footprint)
        if not facts.get("perimeter_asset_id") and not facts.get("domain"):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "perimeter integration not connected")
        facts.pop("domain", None)
        facts.pop("perimeter_asset_id", None)
        facts.pop("perimeter_connected_at", None)
        client.footprint = json.dumps(facts, sort_keys=True)
        audit(db, principal, "integration.perimeter.disconnect", "integration", "perimeter", {}, request)
        db.commit()
        return None
    row = db.execute(
        select(models.IntegrationCredential).where(
            models.IntegrationCredential.tenant_id == principal.tenant_id,
            models.IntegrationCredential.client_id == client.id,
            models.IntegrationCredential.provider == provider,
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "integration not found")
    db.delete(row)
    audit(db, principal, "integration.delete", "integration", provider, {}, request)
    db.commit()
    return None


# ---------------------------------------------------------------- audit log
@router.get("/audit-log", response_model=list[schemas.AuditLogOut])
def get_audit_log(limit: int = 100, principal: Principal = Depends(get_principal),
                  db: Session = Depends(get_db)):
    rows = db.execute(
        select(models.AuditLog)
        .where(models.AuditLog.tenant_id == principal.tenant_id)
        .order_by(models.AuditLog.created_at.desc())
        .limit(min(limit, 500))
    ).scalars().all()
    return [
        schemas.AuditLogOut(
            action=r.action, object_type=r.object_type, object_id=r.object_id,
            actor_email=r.actor_email, created_at=r.created_at.isoformat(),
        ) for r in rows
    ]


@router.get("/monitors")
def workspace_monitors(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """The latest monitoring cycle for every client in this tenant.

    WHY A PORTFOLIO ROUTE, RATHER THAN N CALLS The monitors screen and the
    dashboard both open on a workspace view: which client is drifting, which has
    never run, and what the aggregate pass rate is. Reading
    `/clients/{id}/monitor/latest` in a loop would make the page's cost linear in
    the number of clients, produce a 404 storm for every client that has never
    been run (which is the normal state of a new workspace), and let the browser
    decide what "latest" means.

    ONE ROW PER CLIENT, ALWAYS. A client with no run is reported with
    `has_run: false` and null run fields instead of being omitted. Omission is the
    dangerous shape here: a portfolio strip that silently lists four of six
    clients reads as a complete, healthy coverage claim.

    TENANCY The join is filtered by `principal.tenant_id` in the query, not after
    the fetch, because a cross-tenant monitor summary would disclose another
    customer's control failures.
    """
    clients = db.execute(
        select(models.ClientRecord)
        .where(models.ClientRecord.tenant_id == principal.tenant_id)
        .order_by(models.ClientRecord.legal_name)
    ).scalars().all()
    if not clients:
        return {"clients": [], "total": 0, "with_run": 0, "without_run": 0,
                "aggregate": {"score": 0.0, "passing": 0, "failing": 0,
                              "not_applicable": 0, "drift": 0}}

    # Newest first, then keep the first row per client in Python. A correlated
    # subquery or a window function would be one query instead of one scan, but
    # SQLite and PostgreSQL disagree about window support in older versions and
    # this table is small by construction (one row per run).
    records = db.execute(
        select(models.MonitorRunRecord)
        .where(
            models.MonitorRunRecord.tenant_id == principal.tenant_id,
            models.MonitorRunRecord.client_id.in_([c.id for c in clients]),
        )
        .order_by(models.MonitorRunRecord.started_at.desc())
    ).scalars().all()

    latest: dict = {}
    runs_per_client: dict = {}
    for rec in records:
        latest.setdefault(rec.client_id, rec)
        runs_per_client[rec.client_id] = runs_per_client.get(rec.client_id, 0) + 1

    rows = []
    aggregate = {"score": 0.0, "passing": 0, "failing": 0,
                 "not_applicable": 0, "drift": 0}
    scored = 0
    with_run = 0

    for client in clients:
        rec = latest.get(client.id)
        if rec is None:
            rows.append({
                "client_id": client.id,
                "legal_name": client.legal_name,
                "slug": client.slug,
                "sector": client.sector,
                "has_run": False,
                "runs": 0,
                "fingerprint": None,
                "score": None,
                "counts": None,
                "sources": [],
                "started_at": None,
                "finished_at": None,
                "drift": 0,
            })
            continue

        with_run += 1
        try:
            counts = json.loads(rec.counts or "{}")
        except Exception:
            counts = {}
        try:
            sources = json.loads(rec.sources or "[]")
        except Exception:
            sources = []
        try:
            results = json.loads(rec.results or "[]")
        except Exception:
            results = []

        drifted = sum(1 for r in results if isinstance(r, dict) and r.get("drift"))

        aggregate["passing"] += counts.get("PASS", 0)
        aggregate["failing"] += counts.get("FAIL", 0)
        aggregate["not_applicable"] += counts.get("NOT_APPLICABLE", 0)
        aggregate["drift"] += drifted
        if rec.score:
            aggregate["score"] += rec.score
            scored += 1

        rows.append({
            "client_id": client.id,
            "legal_name": client.legal_name,
            "slug": client.slug,
            "sector": client.sector,
            "has_run": True,
            "runs": runs_per_client.get(client.id, 1),
            "fingerprint": rec.fingerprint,
            "score": rec.score,
            "counts": counts,
            "sources": sources,
            "started_at": rec.started_at.isoformat(),
            "finished_at": rec.finished_at.isoformat() if rec.finished_at else None,
            "drift": drifted,
        })

    # The mean of per-client scores, not a pooled pass ratio: pooling would let a
    # client with 1,800 controls outvote five clients with 200, which is not what
    # "portfolio posture" means to an operator.
    aggregate["score"] = round(aggregate["score"] / scored, 1) if scored else 0.0

    rows.sort(key=lambda r: (r["has_run"], -(r["score"] or 0.0)))
    return {
        "clients": rows,
        "total": len(rows),
        "with_run": with_run,
        "without_run": len(rows) - with_run,
        "aggregate": aggregate,
    }
