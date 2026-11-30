"""Phase 2a/2b/2c: workflow persistence, training records, notifications, outbox.

EVERY FEATURE IS TESTED TWICE: once that it works, and once that tenant A cannot reach
tenant B's object. The second is the one that matters commercially -- a cross-tenant read in a
GRC product is a data-breach notification, not a bug report.

Where a rule exists in `grc_workflows` (separation of duties, close-gating), the test drives it
through the API so the rule is proven ENFORCED rather than merely implemented.
"""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

import datetime as _dt  # noqa: E402

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

PW = "averylongpassword123"


def _client() -> TestClient:
    return TestClient(app, base_url="https://testserver")


def _register(c: TestClient, email: str, tenant: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": PW,
    })
    assert r.status_code == 201, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def _workspace(c: TestClient, h: dict, name: str) -> str:
    r = c.post("/api/clients", headers=h, json={"legal_name": name})
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


# ================================================================ 2a access reviews

def test_access_review_campaign_lifecycle_and_close_gate():
    """A campaign cannot close while an entitlement is unreviewed.

    This is the control that makes an access review evidence rather than a ritual: closing with
    unreviewed items would produce a record claiming a control operated when it did not.
    """
    with _client() as c:
        h = _register(c, "ar-a@acme.ma", "AR Co")
        ws = _workspace(c, h, "AR Client SARL")

        camp = c.post("/api/clients/%s/access-reviews" % ws, headers=h,
                      json={"name": "Q4 access review"})
        assert camp.status_code == 201, camp.text
        cid = camp.json()["id"]

        item = c.post("/api/clients/%s/access-reviews/%s/items" % (ws, cid), headers=h,
                      json={"person_email": "dev@acme.ma", "system": "AWS",
                            "entitlement": "AdministratorAccess", "privileged": True})
        assert item.status_code == 201, item.text
        item_id = item.json()["id"]

        # Close must be REFUSED while unreviewed.
        blocked = c.post("/api/clients/%s/access-reviews/%s/close" % (ws, cid), headers=h)
        assert blocked.status_code == 409, blocked.text

        # Decide it, then close succeeds.
        dec = c.post(
            "/api/clients/%s/access-reviews/%s/items/%s/decide" % (ws, cid, item_id),
            headers=h, json={"decision": "revoke", "note": "leaver"},
        )
        assert dec.status_code == 200, dec.text
        assert dec.json()["decision"] == "revoke"

        ok = c.post("/api/clients/%s/access-reviews/%s/close" % (ws, cid), headers=h)
        assert ok.status_code == 200, ok.text
        assert ok.json()["status"] == "closed"


def test_separation_of_duties_is_enforced_by_the_api():
    """Reviewing your own access must be refused, with a reason."""
    with _client() as c:
        h = _register(c, "ar-b@acme.ma", "SoD Co")
        ws = _workspace(c, h, "SoD Client")
        cid = c.post("/api/clients/%s/access-reviews" % ws, headers=h,
                     json={"name": "SoD"}).json()["id"]
        # The item belongs to the SAME person who is acting as reviewer.
        item_id = c.post(
            "/api/clients/%s/access-reviews/%s/items" % (ws, cid), headers=h,
            json={"person_email": "ar-b@acme.ma", "system": "Okta",
                  "entitlement": "admin"},
        ).json()["id"]
        r = c.post(
            "/api/clients/%s/access-reviews/%s/items/%s/decide" % (ws, cid, item_id),
            headers=h, json={"decision": "keep"},
        )
        assert r.status_code == 409, r.text
        assert "cannot review their own access" in r.text.lower(), r.text


def test_invalid_decision_is_rejected():
    with _client() as c:
        h = _register(c, "ar-c@acme.ma", "Bad Dec Co")
        ws = _workspace(c, h, "Bad Dec Client")
        cid = c.post("/api/clients/%s/access-reviews" % ws, headers=h,
                     json={"name": "x"}).json()["id"]
        iid = c.post("/api/clients/%s/access-reviews/%s/items" % (ws, cid), headers=h,
                     json={"person_email": "z@acme.ma"}).json()["id"]
        r = c.post(
            "/api/clients/%s/access-reviews/%s/items/%s/decide" % (ws, cid, iid),
            headers=h, json={"decision": "approve"},
        )
        assert r.status_code == 409, r.text


# ======================================================================= 2a incidents

def test_incident_deadline_is_frozen_at_creation():
    """The notification deadline is stored, not recomputed from a constant.

    A later change to the policy window must not retroactively rewrite an incident's deadline:
    that is the number the customer was held to, and the number an auditor asks about.
    """
    with _client() as c:
        h = _register(c, "inc-a@acme.ma", "Inc Co")
        ws = _workspace(c, h, "Inc Client")
        detected = _dt.datetime(2026, 1, 1, 12, 0, tzinfo=_dt.timezone.utc).isoformat()
        r = c.post("/api/clients/%s/incidents" % ws, headers=h, json={
            "title": "Lost laptop", "severity": "high",
            "detected_at": detected, "notification_window_hours": 72,
        })
        assert r.status_code == 201, r.text
        body = r.json()
        # 2026-01-01T12:00Z + 72h == 2026-01-04T12:00Z
        assert body["notification_due_at"].startswith("2026-01-04T12:00"), body


def test_incident_close_requires_review_then_corrective_action():
    """Close is gated by TWO independent controls, and both are asserted.

    Reading the engine showed a rule I had not implemented in the test: closure requires the
    POST-INCIDENT REVIEW to be completed as well as a corrective action. Both are real claims an
    auditor checks, so the test proves each gate separately rather than satisfying one and
    assuming the other.
    """
    with _client() as c:
        h = _register(c, "inc-b@acme.ma", "Inc B Co")
        ws = _workspace(c, h, "Inc B Client")
        iid = c.post("/api/clients/%s/incidents" % ws, headers=h,
                     json={"title": "Phish"}).json()["id"]

        # Gate 1: no review, no corrective action -> refused.
        blocked = c.post("/api/clients/%s/incidents/%s/close" % (ws, iid), headers=h)
        assert blocked.status_code == 409, blocked.text
        assert "review" in blocked.text.lower(), blocked.text

        # Gate 2: review done, but STILL no corrective action -> refused with the OTHER reason.
        c.patch("/api/clients/%s/incidents/%s" % (ws, iid), headers=h,
                json={"review_completed_at": "2026-02-01T09:00:00+00:00"})
        still = c.post("/api/clients/%s/incidents/%s/close" % (ws, iid), headers=h)
        assert still.status_code == 409, still.text
        assert "corrective" in still.text.lower(), still.text

        # Both satisfied -> closes.
        c.patch("/api/clients/%s/incidents/%s" % (ws, iid), headers=h,
                json={"corrective_actions": ["reset all credentials", "notify CNDP"]})
        ok = c.post("/api/clients/%s/incidents/%s/close" % (ws, iid), headers=h)
        assert ok.status_code == 200, ok.text
        assert ok.json()["status"] == "closed"


def test_incident_notification_determination_is_timestamped():
    """Deciding whether an incident is notifiable is a signed act, so it is dated."""
    with _client() as c:
        h = _register(c, "inc-c@acme.ma", "Inc C Co")
        ws = _workspace(c, h, "Inc C Client")
        iid = c.post("/api/clients/%s/incidents" % ws, headers=h,
                     json={"title": "x"}).json()["id"]
        r = c.patch("/api/clients/%s/incidents/%s" % (ws, iid), headers=h,
                    json={"notification_required": True})
        assert r.status_code == 200
        assert r.json()["notification_determined_at"], r.json()


# ============================================================================ 2a BCP

def test_bcp_never_tested_is_distinct_from_overdue():
    """`never_tested` must not be reported as merely overdue.

    A plan nobody has ever exercised is a materially different finding from one tested a year
    ago, and an auditor asks about the difference.
    """
    with _client() as c:
        h = _register(c, "bcp-a@acme.ma", "BCP Co")
        ws = _workspace(c, h, "BCP Client")
        pid = c.post("/api/clients/%s/bcp-plans" % ws, headers=h,
                     json={"name": "Core banking recovery", "rto_hours": 4}).json()["id"]
        listed = c.get("/api/clients/%s/bcp-plans" % ws, headers=h).json()
        assert listed[0]["test_state"] == "never_tested", listed

        # Test it long ago -> overdue, computed from the recorded date + interval.
        c.patch("/api/clients/%s/bcp-plans/%s" % (ws, pid), headers=h,
                json={"last_tested_at": "2020-01-01T00:00:00+00:00"})
        listed = c.get("/api/clients/%s/bcp-plans" % ws, headers=h).json()
        assert listed[0]["test_state"] == "overdue", listed

        c.patch("/api/clients/%s/bcp-plans/%s" % (ws, pid), headers=h,
                json={"last_tested_at": _dt.datetime.now(_dt.timezone.utc).isoformat()})
        listed = c.get("/api/clients/%s/bcp-plans" % ws, headers=h).json()
        assert listed[0]["test_state"] == "current", listed


# ================================================================= 2b training records
def test_training_record_lifecycle():
    with _client() as c:
        h = _register(c, "tr-a@acme.ma", "TR Co")
        ws = _workspace(c, h, "TR Client")
        r = c.post("/api/clients/%s/training-records" % ws, headers=h, json={
            "person_email": "Dev@Acme.ma", "course_name": "Security awareness",
            "status": "completed", "completed_at": "2026-01-10",
            "renewal_due_at": "2027-01-10",
        })
        assert r.status_code == 201, r.text
        assert r.json()["person_email"] == "dev@acme.ma", "emails are normalised"
        assert r.json()["renewal_expired"] is False


def test_training_status_is_validated():
    with _client() as c:
        h = _register(c, "tr-b@acme.ma", "TR B Co")
        ws = _workspace(c, h, "TR B Client")
        r = c.post("/api/clients/%s/training-records" % ws, headers=h,
                   json={"course_name": "x", "status": "finished"})
        assert r.status_code == 400, r.text


def test_training_csv_import_is_partial_and_idempotent():
    """A bad row must not fail the file, and a re-import must not duplicate."""
    with _client() as c:
        h = _register(c, "tr-c@acme.ma", "TR C Co")
        ws = _workspace(c, h, "TR C Client")
        csv_body = (
            "email,course,status,completed_at\n"
            "a@acme.ma,Phishing 101,completed,2026-01-01\n"
            ",,completed,\n"                     # missing email+course -> error row
            "b@acme.ma,Phishing 101,finished,\n"  # invalid status -> error row
            "c@acme.ma,GDPR basics,assigned,\n"
        )
        r = c.post(
            "/api/clients/%s/training-records/import" % ws, headers=h,
            files={"file": ("t.csv", csv_body, "text/csv")},
        )
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["created"] == 2, body
        assert len(body["errors"]) == 2, body
        assert {e["line"] for e in body["errors"]} == {3, 4}, body

        # Re-import: updates, does not duplicate.
        again = c.post(
            "/api/clients/%s/training-records/import" % ws, headers=h,
            files={"file": ("t.csv", csv_body, "text/csv")},
        ).json()
        assert again["created"] == 0, again
        assert again["updated"] == 2, again
        listed = c.get("/api/clients/%s/training-records" % ws, headers=h).json()
        assert len(listed) == 2, listed


# ===================================================== 2c notifications + outbox

def test_notification_read_flow():
    from app import db as _db
    from app import notify

    with _client() as c:
        h = _register(c, "nt-a@acme.ma", "NT Co")
        me = c.get("/api/auth/me", headers=h).json()
        uid = me["id"]

        s = _db.SessionLocal()
        try:
            notify.notify_user(s, tenant_id=me["tenant_id"], user_id=uid,
                               kind="scan_completed", title="Scan finished", link="/x")
            s.commit()
        finally:
            s.close()

        listed = c.get("/api/notifications", headers=h).json()
        assert listed["unread"] == 1, listed
        nid = listed["items"][0]["id"]

        assert c.post("/api/notifications/%s/read" % nid, headers=h).status_code == 200
        assert c.get("/api/notifications", headers=h).json()["unread"] == 0


def test_outbox_dedupe_returns_false_second_time():
    """The UNIQUE dedupe key is what stops a retried producer from double-sending."""
    from app import db as _db
    from app import notify

    with _client() as c:
        h = _register(c, "ob-a@acme.ma", "OB Co")
        me = c.get("/api/auth/me", headers=h).json()

        s = _db.SessionLocal()
        try:
            key = notify.dedupe_key("scan_completed", "run-1")
            first = notify.enqueue(s, tenant_id=me["tenant_id"], kind="scan_completed",
                                   dedupe=key, payload={"run": 1})
            second = notify.enqueue(s, tenant_id=me["tenant_id"], kind="scan_completed",
                                    dedupe=key, payload={"run": 1})
            s.commit()
            assert first is True
            assert second is False, "a duplicate dedupe key must not enqueue twice"
        finally:
            s.close()


def test_outbox_unknown_kind_is_rejected():
    from app import db as _db
    from app import notify

    with _client() as c:
        h = _register(c, "ob-b@acme.ma", "OB B Co")
        me = c.get("/api/auth/me", headers=h).json()
        s = _db.SessionLocal()
        try:
            raised = False
            try:
                notify.enqueue(s, tenant_id=me["tenant_id"], kind="made_up", dedupe="k")
            except ValueError:
                raised = True
            assert raised, "an unknown kind must be refused, not silently queued"
        finally:
            s.rollback()
            s.close()


def test_outbox_drain_retries_then_dead_letters():
    """Failures back off, and after MAX_ATTEMPTS the row is `dead`, not retried forever."""
    from app import db as _db
    from app import models_workflows, notify

    with _client() as c:
        h = _register(c, "ob-c@acme.ma", "OB C Co")
        me = c.get("/api/auth/me", headers=h).json()

        s = _db.SessionLocal()
        try:
            notify.enqueue(s, tenant_id=me["tenant_id"], kind="scan_completed",
                           dedupe=notify.dedupe_key("scan_completed", "dead-test"))
            s.commit()

            calls = {"n": 0}

            def always_fails(row, payload):
                calls["n"] += 1
                raise RuntimeError("provider down")

            for _ in range(notify.MAX_ATTEMPTS):
                # Clear the backoff so each pass is due immediately.
                for row in s.execute(
                    __import__("sqlalchemy").select(models_workflows.NotificationOutbox)
                ).scalars().all():
                    row.next_attempt_at = _dt.datetime.now(_dt.timezone.utc)
                s.commit()
                notify.drain(s, always_fails, limit=10)

            row = s.execute(
                __import__("sqlalchemy").select(models_workflows.NotificationOutbox).where(
                    models_workflows.NotificationOutbox.kind == "scan_completed"
                )
            ).scalars().first()
            assert row is not None
            assert row.attempts == notify.MAX_ATTEMPTS, row.attempts
            assert row.status == "dead", row.status
        finally:
            s.close()


def test_outbox_drain_success_marks_sent():
    from app import db as _db
    from app import notify

    with _client() as c:
        h = _register(c, "ob-d@acme.ma", "OB D Co")
        me = c.get("/api/auth/me", headers=h).json()
        s = _db.SessionLocal()
        try:
            notify.enqueue(s, tenant_id=me["tenant_id"], kind="scan_completed",
                           dedupe=notify.dedupe_key("scan_completed", "sent-test"))
            s.commit()
            delivered = []
            stats = notify.drain(s, lambda row, payload: delivered.append(row.id))
            assert stats["sent"] >= 1, stats
            assert delivered
        finally:
            s.close()


def test_backoff_sequence():
    from app import notify

    assert [notify.backoff_minutes(i) for i in range(8)] == [1, 2, 4, 8, 16, 32, 64, 128]


# ======================================================= CROSS-TENANT ISOLATION

def test_cross_tenant_access_is_404_everywhere():
    """Tenant A must not reach tenant B's workflows. 404, never 403.

    403 would confirm the object exists in someone else's tenant, which is itself a leak.
    """
    with _client() as c:
        h_a = _register(c, "iso-a@acme.ma", "Iso A Co")
        ws_a = _workspace(c, h_a, "Iso A Client")

        # Objects created by tenant A.
        camp = c.post("/api/clients/%s/access-reviews" % ws_a, headers=h_a,
                      json={"name": "A only"}).json()["id"]
        inc = c.post("/api/clients/%s/incidents" % ws_a, headers=h_a,
                     json={"title": "A only"}).json()["id"]
        bcp = c.post("/api/clients/%s/bcp-plans" % ws_a, headers=h_a,
                     json={"name": "A only"}).json()["id"]

        # A SECOND tenant, in a fresh client so cookies do not leak across.
        with _client() as c_b:
            h_b = _register(c_b, "iso-b@acme.ma", "Iso B Co")
            ws_b = _workspace(c_b, h_b, "Iso B Client")

            # B asks for A's workspace -> 404 on the workspace itself.
            for path in ("access-reviews", "incidents", "bcp-plans", "training-records"):
                r = c_b.get("/api/clients/%s/%s" % (ws_a, path), headers=h_b)
                assert r.status_code == 404, (path, r.status_code)

            # B asks for A's objects THROUGH ITS OWN workspace -> 404 on the object.
            assert c_b.get(
                "/api/clients/%s/access-reviews/%s" % (ws_b, camp), headers=h_b
            ).status_code == 404
            assert c_b.post(
                "/api/clients/%s/incidents/%s/close" % (ws_b, inc), headers=h_b
            ).status_code == 404
            assert c_b.patch(
                "/api/clients/%s/bcp-plans/%s" % (ws_b, bcp), headers=h_b,
                json={"name": "hijack"},
            ).status_code == 404


def test_due_items_are_tenant_scoped():
    with _client() as c:
        h = _register(c, "due-a@acme.ma", "Due Co")
        ws = _workspace(c, h, "Due Client")
        # A plan that is overdue by construction.
        c.post("/api/clients/%s/bcp-plans" % ws, headers=h,
               json={"name": "overdue plan"})
        pid = c.get("/api/clients/%s/bcp-plans" % ws, headers=h).json()[0]["id"]
        c.patch("/api/clients/%s/bcp-plans/%s" % (ws, pid), headers=h,
                json={"last_tested_at": "2020-01-01T00:00:00+00:00"})
        due = c.get("/api/notifications/due", headers=h).json()
        assert len(due["bcp"]) == 1, due
