"""2d: per-check cadence scheduling, and the 2c drainer task.

WHY THE SCHEDULER NEEDS ITS OWN TESTS
The failure mode here is silent: a scheduler that re-runs everything every sweep looks
identical to one that respects cadence (both produce results) -- it just costs 369x the work and
produces noise. So the assertions are on WHICH checks are due, not merely that a sweep ran.
"""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

import datetime as _dt  # noqa: E402

from app import cadence  # noqa: E402

UTCNOW = _dt.datetime(2026, 6, 1, 12, 0, tzinfo=_dt.timezone.utc)


class _Chk:
    """Minimal stand-in for a Check definition."""

    def __init__(self, cid, cadence_days=30, title=None, severity="medium"):
        self.id = cid
        self.cadence_days = cadence_days
        self.title = title or cid
        self.severity = severity




def _tenant_and_client(s, slug):
    """Create a tenant + client for a sweep test.

    NOT a skip-on-missing fixture: a skipped test proves nothing, and these three cover the
    core persistence behaviour of the scheduler (state written, drift detected, alert deduped).
    """
    import uuid

    from app import models

    tid = uuid.uuid4().hex
    s.add(models.Tenant(id=tid, name="Cad " + slug, slug=(slug + tid)[:80], is_active=True))
    s.flush()
    rec = models.ClientRecord(tenant_id=tid, slug=slug[:60], legal_name="Cadence " + slug)
    s.add(rec)
    s.commit()
    return tid, rec.id


# ------------------------------------------------------------------ is_due
def test_never_checked_is_always_due():
    """A new integration must be evaluated on its first sweep, not after a month."""
    assert cadence.is_due(None, 30, now=UTCNOW) is True


def test_not_due_before_cadence_elapses():
    last = UTCNOW - _dt.timedelta(days=10)
    assert cadence.is_due(last, 30, now=UTCNOW) is False


def test_due_after_cadence_elapses():
    last = UTCNOW - _dt.timedelta(days=31)
    assert cadence.is_due(last, 30, now=UTCNOW) is True


def test_exactly_at_boundary_is_due():
    """>= not >: a 30-day cadence must fire ON day 30, not day 31."""
    last = UTCNOW - _dt.timedelta(days=30)
    assert cadence.is_due(last, 30, now=UTCNOW) is True


def test_zero_cadence_means_every_sweep():
    """`0` is how an urgent check opts into the fastest interval."""
    assert cadence.is_due(UTCNOW - _dt.timedelta(seconds=1), 0, now=UTCNOW) is True


def test_naive_datetime_from_sqlite_is_handled():
    """SQLite returns naive datetimes; PostgreSQL returns aware ones.

    Comparing them directly raises TypeError -- and the failure would appear only on the
    database production does not use.
    """
    naive = (UTCNOW - _dt.timedelta(days=31)).replace(tzinfo=None)
    assert cadence.is_due(naive, 30, now=UTCNOW) is True


# ------------------------------------------------------------------ drift rules
def test_only_pass_to_fail_is_drift():
    """The definition of a regression, asserted as a closed set."""
    assert cadence.DRIFT_TRANSITIONS == (("pass", "fail"),)
    # unknown -> fail must NOT be drift: the prior state was "we cannot see this", so alerting
    # would fire on the first run of every newly-connected integration.
    assert ("unknown", "fail") not in cadence.DRIFT_TRANSITIONS
    # fail -> fail is the same known problem; re-alerting is how a queue gets ignored.
    assert ("fail", "fail") not in cadence.DRIFT_TRANSITIONS


# ------------------------------------------------------- sweep + persistence
def test_sweep_records_state_and_queues_drift_alert():
    """A pass->fail transition writes state AND one deduped outbox row."""
    from app import db as _db
    from app import models_workflows

    s = _db.SessionLocal()
    try:
        tid, cid = _tenant_and_client(s, "cad-test")

        # First sweep: no prior state -> everything is due, outcome `pass`.
        checks = [_Chk("ck-1", cadence_days=30)]
        stats1 = cadence.sweep_client(
            s, tenant_id=tid, client_id=cid, checks=checks,
            evaluate=lambda c: "pass",
        )
        assert stats1["due"] == 1, stats1
        assert stats1["drifted"] == 0, "first observation cannot be a regression"

        # Second sweep immediately: NOT due (cadence 30d), so nothing re-runs.
        stats2 = cadence.sweep_client(
            s, tenant_id=tid, client_id=cid, checks=checks,
            evaluate=lambda c: "fail",
        )
        assert stats2["due"] == 0, stats2

        # Force it due, then flip to fail -> drift + one alert.
        row = s.query(models_workflows.CheckScheduleState).filter_by(check_id="ck-1").first()
        row.last_checked_at = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=31)
        s.commit()
        stats3 = cadence.sweep_client(
            s, tenant_id=tid, client_id=cid, checks=checks,
            evaluate=lambda c: "fail",
        )
        assert stats3["drifted"] == 1, stats3
        assert stats3["alerts"] == 1, stats3

        alerts = s.query(models_workflows.NotificationOutbox).filter_by(
            kind="drift_alert"
        ).all()
        assert len(alerts) == 1, alerts
    finally:
        s.close()


def test_repeated_drift_same_day_is_deduped():
    """A regression persisting for a day must produce ONE alert, not one per sweep.

    At a 15-minute beat that is 96 duplicate rows -- how an operator learns to ignore alerts.
    """
    from app import db as _db
    from app import models_workflows

    s = _db.SessionLocal()
    try:
        tid, cid = _tenant_and_client(s, "dedupe-drift")
        checks = [_Chk("ck-2")]

        cadence.sweep_client(s, tenant_id=tid, client_id=cid, checks=checks,
                            evaluate=lambda c: "pass")

        # Two forced-due sweeps in the same day, both regressing.
        for _ in range(2):
            row = s.query(models_workflows.CheckScheduleState).filter_by(check_id="ck-2").first()
            row.last_checked_at = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=31)
            s.commit()
            cadence.sweep_client(s, tenant_id=tid, client_id=cid, checks=checks,
                                evaluate=lambda c: "fail")

        alerts = s.query(models_workflows.NotificationOutbox).filter_by(
            kind="drift_alert", client_id=cid
        ).all()
        assert len(alerts) == 1, "same-day repeat drift must dedupe to one alert: %s" % len(alerts)
    finally:
        s.close()


def test_evaluate_exception_becomes_unknown_not_a_crash():
    """One broken check must not abort the sweep for the rest."""
    from app import db as _db
    from app import models_workflows

    s = _db.SessionLocal()
    try:
        tid, cid = _tenant_and_client(s, "boom")

        def explode(check):
            raise RuntimeError("collector down")

        stats = cadence.sweep_client(
            s, tenant_id=tid, client_id=cid,
            checks=[_Chk("ck-boom")], evaluate=explode,
        )
        assert stats["evaluated"] == 1, stats
        row = s.query(models_workflows.CheckScheduleState).filter_by(check_id="ck-boom").first()
        assert row.last_outcome == "unknown", row.last_outcome
    finally:
        s.close()


# --------------------------------------------------- the real Celery task bodies
def test_cadence_task_is_registered_and_scheduled_15min():
    """The beat entry must be the 15-minute schedule the requirement states."""
    from app import worker

    schedule = worker.celery.conf.beat_schedule
    assert "sweep-check-cadence" in schedule
    entry = schedule["sweep-check-cadence"]
    assert entry["task"] == "app.worker.sweep_check_cadence"
    # crontab(minute="*/15") -> minute == {0,15,30,45}
    assert entry["schedule"].minute == {0, 15, 30, 45}, entry["schedule"].minute


def test_outbox_drainer_is_scheduled_and_registered():
    from app import worker

    schedule = worker.celery.conf.beat_schedule
    assert "drain-notification-outbox" in schedule
    assert "app.worker.drain_notification_outbox" in worker.celery.tasks
    # Every minute: a deadline reminder must not sit in the queue.
    assert schedule["drain-notification-outbox"]["schedule"].minute == {
        m for m in range(60)
    }


def test_all_377_checks_expose_cadence_days():
    """The scheduler is only meaningful if every definition carries a cadence."""
    from compliance_os import checks as check_engine

    pool = check_engine.load_checks()
    assert len(pool) == 377, len(pool)
    assert all(isinstance(c.cadence_days, int) for c in pool)
    assert all(c.cadence_days >= 0 for c in pool)
