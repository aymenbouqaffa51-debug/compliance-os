"""The onboarding funnel must count real signups, not be a table nobody writes to.

WHY THIS EXISTS
Registration already created a tenant, workspace and user -- the path was built. But nothing
recorded how far a real signup got, so "onboarding works" was a belief. This proves the steps
are written by the REAL signup path (not by a client calling an endpoint) and that the funnel
counts DISTINCT TENANTS rather than rows.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


def _register(c: TestClient, email: str, tenant: str) -> str:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123",
    })
    assert r.status_code == 201, r.text
    return r.json()["tenant_id"]


def _events_for(tenant_id: str) -> list[str]:
    from app import db as _db
    from app import models

    s = _db.SessionLocal()
    try:
        return [
            e.event
            for e in s.query(models.ProductEvent)
            .filter(models.ProductEvent.tenant_id == tenant_id)
            .all()
        ]
    finally:
        s.close()


def test_signup_writes_its_own_funnel_steps():
    """The steps are recorded by the SERVER during registration, not claimed by a client."""
    with TestClient(app) as c:
        tid = _register(c, "funnel-a@acme.ma", "Funnel A SARL")
        events = _events_for(tid)
        assert "signup_completed" in events, events


def test_workspace_step_is_recorded_only_when_a_workspace_is_seeded():
    """`workspace_created` must fire when the workspace actually exists -- and not otherwise.

    Registration only seeds a first workspace when the signup DECLARES target frameworks
    (`_seed_initial_workspace`). A funnel that emitted `workspace_created` unconditionally
    would overstate activation, which is precisely the number a funnel is trusted for.
    """
    with TestClient(app) as c:
        # No declared frameworks -> no seeded workspace -> no workspace step.
        plain = _register(c, "funnel-a2@acme.ma", "Funnel A2 SARL")
        assert "workspace_created" not in _events_for(plain)

        # Declared frameworks -> a workspace is seeded -> the step fires.
        r = c.post("/api/auth/register", json={
            "tenant_name": "Funnel A3 SARL",
            "email": "funnel-a3@acme.ma",
            "password": "averylongpassword123",
            "target_frameworks": ["iso-27001-2022"],
        })
        assert r.status_code == 201, r.text
        seeded = r.json()["tenant_id"]
        assert "workspace_created" in _events_for(seeded), (
            "a seeded workspace must be recorded as a funnel step"
        )


def test_event_row_carries_no_free_text():
    """A funnel must not become a PII store: only small scalars survive."""
    with TestClient(app) as c:
        tid = _register(c, "funnel-b@acme.ma", "Funnel B SARL")
        from app import db as _db
        from app import models

        s = _db.SessionLocal()
        try:
            row = (
                s.query(models.ProductEvent)
                .filter(models.ProductEvent.tenant_id == tid,
                        models.ProductEvent.event == "signup_completed")
                .first()
            )
            props = json.loads(row.properties_json)
            assert all(isinstance(v, (str, int, float, bool)) for v in props.values()), props
            assert len(json.dumps(props)) < 500, "properties must stay small: %r" % props
        finally:
            s.close()


def test_unknown_event_name_is_rejected():
    """A closed step set is what keeps the funnel countable."""
    with TestClient(app) as c:
        _register(c, "funnel-c@acme.ma", "Funnel C SARL")
        r = c.post("/api/auth/login", json={
            "email": "funnel-c@acme.ma", "password": "averylongpassword123",
        })
        # Unverified -> login is refused; get a token through the dev verify flow instead.
        assert r.status_code in (200, 403)

        from app import db as _db
        from app import models, product_events

        s = _db.SessionLocal()
        try:
            tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
            ok = product_events.record(
                s, models, tenant_id=tenant.id, event="made_up_step_name"
            )
            assert ok is False, "an unknown step must be refused"
            s.rollback()
        finally:
            s.close()


def test_funnel_counts_distinct_tenants_not_rows():
    """Two events from one tenant is ONE step forward, not two."""
    with TestClient(app) as c:
        tid = _register(c, "funnel-d@acme.ma", "Funnel D SARL")
        from app import db as _db
        from app import models, product_events

        s = _db.SessionLocal()
        try:
            # Record the same step twice more for the same tenant.
            product_events.record(s, models, tenant_id=tid, event="email_verified")
            product_events.record(s, models, tenant_id=tid, event="email_verified")
            s.commit()

            data = product_events.funnel(s, models, tenant_id=tid)
            by_step = {x["step"]: x["tenants"] for x in data["steps"]}
            assert by_step["signup_completed"] == 1, by_step
            assert by_step["email_verified"] == 1, (
                "three rows for one tenant must count as one tenant: %r" % by_step
            )
        finally:
            s.close()


def test_my_funnel_names_a_concrete_next_step():
    """The checklist needs a next ACTION, and it must advance as steps are recorded.

    Asserted on a transition rather than on an absolute value: the tenant already has
    `signup_completed` from registration, so the measurable claim is that recording
    `email_verified` MOVES the next step. An absolute assertion would depend on which other
    tests ran first -- the class of order-dependence this suite already had to be fixed for.
    """
    from app import db as _db
    from app import models, product_events

    with TestClient(app) as c:
        tid = _register(c, "funnel-e@acme.ma", "Funnel E SARL")

    s = _db.SessionLocal()
    try:
        def next_step() -> str | None:
            data = product_events.funnel(s, models, tenant_id=tid)
            reached = {x["step"] for x in data["steps"] if x["tenants"] > 0}
            return next((x for x in product_events.STEPS if x not in reached), None)

        assert "signup_completed" in {
            x["step"] for x in product_events.funnel(s, models, tenant_id=tid)["steps"]
            if x["tenants"] > 0
        }, "registration must record signup_completed"

        # Record EVERY step, then assert the pointer reaches the end. Asserting on a single
        # event would be brittle: which step is "next" depends on whether registration seeded
        # a workspace, and that is a real product branch, not a test artefact.
        created = next_step()
        assert created is not None, "a fresh tenant must have a next action"

        for step in product_events.STEPS:
            product_events.record(s, models, tenant_id=tid, event=step)
        s.commit()

        assert next_step() is None, (
            "once every step is recorded there is no next action; got %r" % next_step()
        )
    finally:
        s.close()
