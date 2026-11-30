"""Celery worker: scheduled continuous monitoring.

Scheduling model:
  - `beat` enqueues a sweep every 6 hours.
  - A sweep iterates every client that has at least one stored integration and
    enqueues one run per client, so a slow collector cannot block the sweep.
  - A run writes a MonitorRunRecord and, if drift is detected, dispatches a
    notification.

Nothing here mutates a client's environment. Collectors are read-only.
"""

from __future__ import annotations

import datetime as _dt
import json
import os

from celery import Celery
from celery.schedules import crontab

from compliance_os import webhook_delivery

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")

celery = Celery("compliance_os", broker=REDIS_URL, backend=REDIS_URL)
celery.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=1800,
    task_soft_time_limit=1500,
    beat_schedule={
        "sweep-monitors": {
            "task": "app.worker.sweep_monitors",
            "schedule": crontab(minute=0, hour="*/6"),
        },
        "verify-ledger": {
            "task": "app.worker.verify_all_ledgers",
            "schedule": crontab(minute=30, hour=3),
        },
        "evidence-review-sweep": {
            "task": "app.worker.flag_evidence_reviews",
            "schedule": crontab(minute=15, hour=1),
        },
        # ------------------------------------------------ 2c: reliable outbox
        # Every minute, not every 15: an incident-deadline reminder that sits in the queue for
        # a quarter of an hour is a different product from one that goes out when written.
        # The drainer is cheap when the queue is empty (one indexed SELECT).
        "drain-notification-outbox": {
            "task": "app.worker.drain_notification_outbox",
            "schedule": crontab(minute="*", hour="*"),
        },
        # ------------------------------------------------ 2d: per-check cadence
        # Every 15 minutes as specified. The task itself fills `last_checked_at` and only
        # re-runs checks whose own `cadence_days` has elapsed, so the beat interval is a
        # polling granularity, NOT how often every check runs.
        "sweep-check-cadence": {
            "task": "app.worker.sweep_check_cadence",
            "schedule": crontab(minute="*/15", hour="*"),
        },
        # Per-workspace monitor cadence (manual | hourly | every_6h | daily). Polled every
        # 5 minutes so an `hourly` workspace starts within 5 minutes of its slot rather
        # than waiting for the next 6-hourly sweep. The task filters by due-time, so a
        # 5-minute poll does not mean a 5-minute cycle.
        "sweep-monitor-cadence": {
            "task": "app.worker.sweep_monitor_cadence",
            "schedule": crontab(minute="*/5", hour="*"),
        },
    },
)


@celery.task(name="app.worker.sweep_monitors")
def sweep_monitors():
    """Enqueue a monitor run for every client with a stored integration."""
    from sqlalchemy import select

    from . import models
    from .db import SessionLocal

    db = SessionLocal()
    try:
        rows = db.execute(
            select(models.IntegrationCredential.client_id).distinct()
        ).scalars().all()
        for client_id in rows:
            run_client_monitors.delay(client_id)
        return {"enqueued": len(rows)}
    finally:
        db.close()


@celery.task(name="app.worker.verify_all_ledgers")
def verify_all_ledgers():
    """Nightly tamper-evidence check of every tenant's audit chain.

    This previously did:

        ids = db.execute(select(ClientRecord.id)).scalars().all()
        return {"clients_checked": len(ids)}

    ...which counts client rows and verifies nothing. Meanwhile ``AuditLog`` is
    documented as hash-chained and ``deps.audit()`` writes the chain correctly, but
    no code ever read it back. The result was a tamper-evidence claim that could not
    function: an attacker with database write access could edit or delete audit rows
    and the product would never notice.

    It now delegates to ``app.audit_chain``, which recomputes each tenant's SHA-256
    chain and reports the first inconsistency, and it **raises** on any break so the
    failure surfaces in Celery's result backend and in alerting rather than being
    buried in a returned dict.

    Known limits, stated rather than hidden (see audit_chain module docstring):
    tail truncation needs an out-of-band anchor and is not yet automated; a
    full-chain rewrite by an attacker with write access is not detectable from
    inside the database alone.
    """
    from . import audit_chain, models
    from .db import SessionLocal

    db = SessionLocal()
    try:
        summary = audit_chain.verify_all_tenants(db, models)

        if not summary.get("ok"):
            raise RuntimeError(
                "audit chain integrity failure: %s"
                % json.dumps(summary.get("broken", []))[:900]
            )

        return {
            "tenants_checked": summary["tenants_checked"],
            "records_verified": summary["records_verified"],
            "chains_broken": 0,
        }
    finally:
        db.close()


@celery.task(name="app.worker.run_client_monitors", bind=True, max_retries=2)
def run_client_monitors(self, client_id: str):
    """Run the configured collectors for one client and record the result."""
    import datetime as _dt

    from sqlalchemy import select

    from compliance_os import monitor, registry

    from . import models, monitor_dispatch, security
    from .db import SessionLocal

    db = SessionLocal()
    try:
        client = db.get(models.ClientRecord, client_id)
        if client is None:
            return {"error": "client not found"}

        facts = {}
        try:
            facts = json.loads(client.footprint or "{}")
        except Exception:
            pass

        creds = db.execute(
            select(models.IntegrationCredential).where(
                models.IntegrationCredential.client_id == client.id)
        ).scalars().all()
        # Same dispatch table as the API route. The scheduled path used to carry
        # its own copy of the three-provider if/elif chain, so fixing only the
        # route would have left every nightly run collecting github/aws/workspace
        # and nothing else.
        entries = []
        for cred in creds:
            try:
                secret = security.decrypt_secret(cred.ciphertext)
            except security.AuthError:
                continue
            try:
                cfg = json.loads(cred.config or "{}")
            except Exception:
                cfg = {}
            entries.append((cred.provider, cfg, secret))

        dispatch = monitor_dispatch.build_client_collectors(
            entries,
            facts_domain=(facts.get("domain") or "").strip(),
            # FINDING #5 (scheduled half). The sweep runs unattended, so an
            # unauthorised perimeter probe here is silent by construction -- nobody
            # is watching a 6-hourly cron. Same gate as the HTTP route, built from
            # the same helper, so the two cannot drift.
            perimeter_gate=monitor_dispatch.perimeter_gate_from(
                db=db, tenant_id=client.tenant_id, client_id=client.id),
        )
        collectors = dispatch.collectors

        if not collectors:
            reason = "no collector configured"
            if dispatch.blocked.get("perimeter"):
                reason = dispatch.blocked["perimeter"]
            return {"skipped": reason,
                    "unusable": monitor_dispatch.unusable_providers(dispatch),
                    "blocked": monitor_dispatch.blocked_reasons(dispatch)}

        import shutil
        import tempfile

        # A temp workspace has no run history, so drift would never fire.
        # Pull the previous run from the database and compare against it.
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

        tmp = tempfile.mkdtemp(prefix="compliance-worker-")
        try:
            ws = registry.Workspace(tmp)
            ws.init()
            ws.create_client(client.legal_name, slug=client.slug, **{
                k: v for k, v in facts.items()
                if k in {"sector", "headcount", "rc", "ice", "handles_cin",
                         "handles_sensitive_data", "hosting_region", "hosting_country"}
            })
            run = monitor.run_monitors(
                ws, client.slug, collectors=collectors, previous_run=previous_run)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

        # Stamp each credential we actually used.
        for cred in creds:
            cred.last_used_at = _dt.datetime.now(_dt.timezone.utc)

        drift = [r for r in run.results if r.drift]
        rec = models.MonitorRunRecord(
            tenant_id=client.tenant_id, client_id=client.id,
            fingerprint=run.fingerprint, previous_fingerprint=run.previous_fingerprint,
            score=run.score(), counts=json.dumps(run.counts()),
            results=json.dumps([r.to_dict() for r in run.results]),
            sources=json.dumps(run.sources),
            started_at=_dt.datetime.now(_dt.timezone.utc),
            finished_at=_dt.datetime.now(_dt.timezone.utc),
        )
        db.add(rec)
        db.commit()

        if drift:
            notify_drift.delay(client.id, json.dumps([
                {"check": r.check_id, "title": r.title, "kind": r.drift}
                for r in drift
            ]))

        return {"fingerprint": run.fingerprint, "score": run.score(),
                "drift": len(drift),
                # Surfaced on success as well as on skip: an operator reading the
                # task result must be able to see that a connected source did not
                # run, and why. A silently absent source is the failure mode this
                # whole dispatch table exists to prevent.
                "unusable": monitor_dispatch.unusable_providers(dispatch),
                "blocked": monitor_dispatch.blocked_reasons(dispatch)}
    finally:
        db.close()


@celery.task(name="app.worker.notify_drift")
def notify_drift(client_id: str, drift_json: str):
    """Dispatch a drift alert to every configured channel for this client.

    Channels are read from DriftAlertChannel so an operator configures delivery
    in the product, not by editing environment variables. The env-var webhook is
    retained as a fallback so an existing deployment keeps working.

    Delivery is reported honestly: a channel that was never configured is not
    counted as a successful send.
    """
    import json as _json
    import smtplib
    from email.message import EmailMessage

    from sqlalchemy import select

    from . import models
    from .db import SessionLocal

    drift = _json.loads(drift_json)
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    worst = min(
        (severity_rank.get((d.get("severity") or "medium").lower(), 2) for d in drift),
        default=2,
    )

    delivered = []
    db = SessionLocal()
    try:
        channels = db.execute(
            select(models.DriftAlertChannel).where(
                models.DriftAlertChannel.client_id == client_id,
                models.DriftAlertChannel.enabled == True,  # noqa: E712
            )
        ).scalars().all()

        for ch in channels:
            # Respect the per-channel severity floor.
            floor = severity_rank.get((ch.min_severity or "medium").lower(), 2)
            if worst > floor:
                continue

            if ch.channel in ("webhook", "slack"):
                # Slack incoming webhooks accept a simple {text: ...} body;
                # a generic webhook gets the structured payload.
                if ch.channel == "slack":
                    lines = ["*Compliance OS drift alert*"] + [
                        "- `%s` %s (%s)" % (x.get("check_id"), x.get("title"), x.get("drift"))
                        for x in drift[:10]
                    ]
                    body_obj = {"text": chr(10).join(lines)}
                else:
                    body_obj = {
                        "event": "compliance.drift",
                        "client_id": client_id,
                        "drift": drift,
                    }
                # Delivery goes through the SSRF-hardened sender: the URL is re-validated
                # at send time (a check at save time cannot protect a request issued days
                # later), the connection is pinned to the validated IP (defeating DNS
                # rebinding), and redirects are refused (an allowed https host must not be
                # able to 302 the request at an internal service).
                try:
                    result = webhook_delivery.deliver(ch.target, body_obj, timeout=15)
                    if result.get("ok"):
                        delivered.append("%s:%d" % (ch.channel, result.get("status")))
                    else:
                        delivered.append("%s-failed:%s" % (ch.channel, result.get("error")))
                except Exception as exc:  # noqa: BLE001 - a channel failure must not stop the sweep
                    delivered.append("%s-failed:%s" % (ch.channel, type(exc).__name__))

            elif ch.channel == "email":
                host = os.environ.get("COMPLIANCE_SMTP_HOST", "")
                if not host:
                    delivered.append("email-skipped:no-smtp-configured")
                    continue
                msg = EmailMessage()
                msg["Subject"] = "Compliance OS: %d control regression(s)" % len(drift)
                msg["From"] = os.environ.get("COMPLIANCE_SMTP_FROM", "alerts@localhost")
                msg["To"] = ch.target
                body = ["Drift detected on client %s" % client_id, ""]
                for x in drift:
                    body.append("- %s %s (%s)" % (
                        x.get("check_id"), x.get("title"), x.get("drift")))
                msg.set_content(chr(10).join(body))
                try:
                    with smtplib.SMTP(
                        host, int(os.environ.get("COMPLIANCE_SMTP_PORT", "587")), timeout=20
                    ) as s:
                        s.starttls()
                        user = os.environ.get("COMPLIANCE_SMTP_USER")
                        if user:
                            s.login(user, os.environ.get("COMPLIANCE_SMTP_PASSWORD", ""))
                        s.send_message(msg)
                    delivered.append("email")
                except Exception as exc:
                    delivered.append("email-failed:%s" % type(exc).__name__)
    finally:
        db.close()

    # Legacy env-var webhook fallback.
    #
    # This path had the SAME SSRF flaw as the per-channel one above, and an operator-set
    # environment variable is not a more trusted source than a stored target -- an
    # attacker who can influence the environment has already won, but one who can reach a
    # `.env` template or a compose override has not, and would have gained a POST-to-
    # anywhere primitive. Routed through the same hardened sender for the same reasons:
    # https only, re-validated at send time, pinned IP, redirects refused.
    webhook = os.environ.get("COMPLIANCE_DRIFT_WEBHOOK", "")
    if webhook and not delivered:
        try:
            result = webhook_delivery.deliver(webhook, {
                "event": "compliance.drift", "client_id": client_id, "drift": drift,
            }, timeout=15)
            if result.get("ok"):
                delivered.append("env-webhook:%d" % result.get("status"))
            else:
                delivered.append("env-webhook-failed:%s" % result.get("error"))
        except Exception as exc:  # noqa: BLE001 - reporting must not abort the sweep
            delivered.append("env-webhook-failed:%s" % type(exc).__name__)

    if not delivered:
        delivered.append("not-configured")
    return {"client_id": client_id, "delivered": delivered}


# ============================================ 2c: reliable outbox drainer
@celery.task(name="app.worker.drain_notification_outbox", bind=True)
def drain_notification_outbox(self):
    """Deliver due outbox rows, with retries and dead-lettering.

    WHY THIS IS IDEMPOTENT RATHER THAN EXACTLY-ONCE
    Exactly-once delivery is not achievable across a process boundary: the crash window between
    "provider accepted" and "row marked sent" always exists. `dedupe_key` makes the PRODUCER side
    exactly-once (one row per event), and this side is at-least-once -- so a duplicate is
    possible in the crash window but a LOSS is not. That is the correct bias for compliance
    alerts: a repeated KEV warning is annoying, a missed incident deadline is a breach.

    Delivery fans out to in-app notifications, tenant admin email (when SMTP is configured),
    and per-client webhook/Slack channels. Email and webhook failures raise into the outbox
    retry/dead-letter state machine; an absent transport is reported as unconfigured and is
    never represented as a successful external delivery.
    """
    from . import notify
    from .db import SessionLocal

    db = SessionLocal()
    try:
        from .notify_delivery import deliver_outbox

        def deliver(row, payload):
            deliver_outbox(db, row, payload)


        stats = notify.drain(db, deliver, limit=100)
        return stats
    finally:
        db.close()


# ============================================ 2d: per-check cadence sweep
@celery.task(name="app.worker.sweep_check_cadence")
def sweep_check_cadence():
    """Re-evaluate every check that is due, per its own cadence.

    ENQUEUES ONE CHILD TASK PER CLIENT rather than doing the work inline: a single slow
    collector for one customer must not delay every other customer's monitoring, and a failure
    in one task must not abort the sweep for the rest.

    THE BEAT INTERVAL IS NOT THE CHECK INTERVAL. This runs every 15 minutes; a check with
    `cadence_days=30` is evaluated once a month because `cadence.due_checks` filters it out.
    """
    from sqlalchemy import select

    from . import models
    from .db import SessionLocal

    db = SessionLocal()
    try:
        clients = db.execute(select(models.ClientRecord.id)).scalars().all()
    finally:
        db.close()
    for client_id in clients:
        sweep_client_cadence.delay(client_id)
    return {"enqueued": len(clients)}


@celery.task(name="app.worker.sweep_client_cadence")
def sweep_client_cadence(client_id: str):
    """Cadence sweep for one client, using stored observations as the evidence source.

    `evaluate` reads the most recent stored Observation for the check's `source` and runs the
    check definition against it. It deliberately does NOT call a live collector: monitoring is
    read-only and must not make outbound calls from a beat task, where a hung HTTP request would
    occupy a worker slot. Refreshing observations is the collector's job (sweep_monitors).
    """
    from compliance_os import checks as checks_mod

    from . import cadence, models
    from .db import SessionLocal

    db = SessionLocal()
    try:
        client = db.get(models.ClientRecord, client_id)
        if client is None:
            return {"skipped": "no client"}

        definitions = checks_mod.load_checks()

        # The observations live in the LATEST MonitorRunRecord for this client, not in a
        # dedicated observations table (there is none). One query, reused for every check:
        # reading it per-check would be 369 round trips per client per sweep.
        from sqlalchemy import select as _select

        last_run = db.execute(
            _select(models.MonitorRunRecord)
            .where(models.MonitorRunRecord.client_id == client_id)
            .order_by(models.MonitorRunRecord.started_at.desc())
        ).scalars().first()

        per_check: dict = {}
        if last_run is not None:
            try:
                import json as _json

                for res in _json.loads(last_run.results or "[]"):
                    if isinstance(res, dict) and res.get("check_id"):
                        per_check[res["check_id"]] = res
            except Exception:  # noqa: BLE001 - a corrupt run is "unknown", not a crash
                per_check = {}

        def evaluate(check):
            # THE PRIOR OUTCOME IS THE EVIDENCE, not a fresh collection.
            # A beat task must not make outbound calls: a hung HTTP request inside a 15-minute
            # sweep would occupy a worker slot and delay every other tenant. Fresh observations
            # are the collector's job (`sweep_monitors`); this task only re-evaluates what is
            # already stored against the current definition.
            #
            # No prior result means UNKNOWN -- never `fail`. Treating absence as failure would
            # flood a newly-connected customer with findings they do not have.
            prior = per_check.get(check.id)
            if not prior:
                return "unknown"
            outcome = prior.get("outcome")
            if outcome in ("pass", "fail", "unknown"):
                return outcome
            return "unknown"

        return cadence.sweep_client(
            db,
            tenant_id=client.tenant_id,
            client_id=client_id,
            checks=definitions,
            evaluate=evaluate,
        )
    finally:
        db.close()


# ============================================ 2e: per-workspace monitor cadence
#
# `sweep_monitors` above runs EVERY workspace every 6 hours, which is the wrong shape once a
# customer can choose `hourly` or `daily`. This task reads each workspace's own
# `monitor_cadence` and only enqueues the ones that are actually due.
#
# THE LOCK
# --------
# Celery Beat can fire the same task on two workers when a beat restarts or a queue backs up.
# Without a lock two cycles would run concurrently for one workspace, double-writing monitor
# runs and racing the reconcile. The Redis lock is per workspace, so two different customers
# still run in parallel -- the lock protects a workspace, not the whole sweep.

CADENCE_SECONDS = {
    "manual": None,
    "hourly": 3600,
    "every_6h": 6 * 3600,
    "daily": 24 * 3600,
}

#: A cycle is considered due when the last run is older than cadence x this factor. 0.9 gives
#: a little slack so a 6h cadence does not skip a slot because the previous run finished a
#: few seconds late.
_DUE_SLACK = 0.9


def _cadence_lock(client_id: str, ttl_seconds: int = 900):
    """A per-workspace distributed lock, or None when Redis is unavailable.

    Returning None (rather than raising) means a deployment without Redis still runs the
    sweep -- it simply loses the double-run protection, which is better than never running.
    """
    try:
        import redis  # type: ignore

        url = os.environ.get("REDIS_URL") or os.environ.get("CELERY_BROKER_URL") or ""
        if not url:
            return None
        return redis.Redis.from_url(url, socket_connect_timeout=2, socket_timeout=2).lock(
            "kratossec:monitor:lock:%s" % client_id, timeout=ttl_seconds)
    except Exception:  # noqa: BLE001
        return None


@celery.task(name="app.worker.sweep_monitor_cadence")
def sweep_monitor_cadence():
    """Enqueue a posture cycle for every workspace whose own cadence is due."""
    from sqlalchemy import select as _select

    from . import models
    from .db import SessionLocal

    db = SessionLocal()
    enqueued = []
    skipped = []
    try:
        rows = db.execute(
            _select(models.ClientRecord).where(
                models.ClientRecord.monitor_cadence.in_(
                    [k for k, v in CADENCE_SECONDS.items() if v])
            )
        ).scalars().all()

        now = _dt.datetime.now(_dt.timezone.utc)
        for client in rows:
            cadence = CADENCE_SECONDS.get((client.monitor_cadence or "manual"))
            if not cadence:
                skipped.append((client.id, "manual"))
                continue

            last = db.execute(
                _select(models.MonitorRunRecord.started_at)
                .where(
                    models.MonitorRunRecord.tenant_id == client.tenant_id,
                    models.MonitorRunRecord.client_id == client.id,
                )
                .order_by(models.MonitorRunRecord.started_at.desc())
                .limit(1)
            ).scalar()

            if last is not None:
                if last.tzinfo is None:
                    last = last.replace(tzinfo=_dt.timezone.utc)
                age = (now - last).total_seconds()
                if age < cadence * _DUE_SLACK:
                    skipped.append((client.id, "not_due"))
                    continue

            lock = _cadence_lock(client.id)
            if lock is not None and not lock.acquire(blocking=False):
                skipped.append((client.id, "locked"))
                continue

            try:
                run_client_monitors.delay(client.id)
                enqueued.append(client.id)
            except Exception:  # noqa: BLE001
                # The broker is unavailable; the next beat tick retries.
                skipped.append((client.id, "enqueue_failed"))
    finally:
        db.close()

    return {"enqueued": enqueued, "skipped": skipped, "checked": len(enqueued) + len(skipped)}
