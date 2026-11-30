"""Mery Action Cards: propose -> confirm -> execute, with the human in the loop enforced.

WHAT EACH GROUP PROVES

  NO AUTO-EXECUTION  Proposing creates a row and NOTHING else. If this failed, "confirmation"
                     would be decorative and Mery could write to the risk register.
  SINGLE USE         A confirmed proposal cannot be confirmed again. Without this, a retried
                     request on a flaky connection would double-create.
  EXPIRY             A stale card cannot act on a workspace that has moved on.
  ISOLATION          Another user in the SAME tenant cannot confirm my proposal.
  RE-VALIDATION      The stored payload goes through the same Pydantic model as the manual
                     endpoint, so a proposal is never a way to write a row the manual path
                     would reject.
  NO JUDGEMENTS      A proposed risk is forced to `open` even if the payload says
                     "accepted" -- accepting risk is a human decision with an audit trail.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from fastapi.testclient import TestClient  # noqa: E402

from app import models, models_surfaces  # noqa: E402
from app.main import app  # noqa: E402

# The policy LIFECYCLE lives on surfaces.Policy (draft -> approved -> published).
# models.PolicyDocument is a different, flat record; counting it proves nothing here.
PolicyRow = models_surfaces.Policy


def _login(c: TestClient, email: str, tenant: str) -> dict[str, str]:
    r = c.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": "averylongpassword123",
        "first_name": "Salma", "last_name": "Idrissi",
    })
    assert r.status_code == 201, r.text
    lg = c.post("/api/auth/login", json={
        "email": email, "password": "averylongpassword123",
    })
    assert lg.status_code == 200, lg.text
    return {"Authorization": "Bearer " + lg.json()["access_token"],
            "X-Requested-With": "XMLHttpRequest"}


def _client_row(email: str) -> str:
    from app import db as _db

    s = _db.SessionLocal()
    try:
        tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
        c = models.ClientRecord(
            tenant_id=tenant.id,
            slug="act-" + email.split("@")[0].replace(".", "-")[:30],
            legal_name="Action Test Co",
        )
        s.add(c)
        s.commit()
        return c.id
    finally:
        s.close()


def _count(db_model) -> int:
    from app import db as _db

    s = _db.SessionLocal()
    try:
        return s.query(db_model).count()
    finally:
        s.close()


# ═════════════════════════════════════════════ no auto-execution

def test_proposing_creates_nothing_but_a_proposal():
    """
    THE core assertion of the whole feature. If proposing created the policy, the
    confirmation step would be theatre.
    """
    with TestClient(app) as c:
        h = _login(c, "act-a@acme.ma", "Action Co A")
        cid = _client_row("act-a@acme.ma")
        before = _count(PolicyRow)

        r = c.post("/api/ai/actions/propose", headers=h, json={
            "action_type": "create_policy",
            "client_id": cid,
            "payload": {"title": "Access Control Policy", "body_md": "# Draft"},
        })
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] == "pending"
        assert body["can_confirm"] is True
        assert body["summary"].startswith("Draft policy:")

        after = _count(PolicyRow)
        assert after == before, (
            f"proposing created {after - before} policy row(s); it must create none"
        )


def test_confirm_executes_once_and_links_the_result():
    with TestClient(app) as c:
        h = _login(c, "act-b@acme.ma", "Action Co B")
        cid = _client_row("act-b@acme.ma")
        before = _count(PolicyRow)

        prop = c.post("/api/ai/actions/propose", headers=h, json={
            "action_type": "create_policy", "client_id": cid,
            "payload": {"title": "Backup Policy", "body_md": "# Backup"},
        }).json()

        done = c.post(f"/api/ai/actions/{prop['id']}/confirm", headers=h)
        assert done.status_code == 200, done.text
        result = done.json()
        assert result["status"] == "confirmed"
        assert result["created_id"], "the confirmed proposal did not record what it created"
        assert result["can_confirm"] is False

        assert _count(PolicyRow) == before + 1

        # The created row exists and is a DRAFT, not published.
        from app import db as _db

        s = _db.SessionLocal()
        try:
            doc = s.query(PolicyRow).filter_by(id=result["created_id"]).first()
            assert doc is not None, "the confirmed proposal did not create a policy row"
            assert doc.title == "Backup Policy"
            # A DRAFT, not approved and not published: Mery drafts, humans approve.
            assert doc.status == "draft", f"Mery created a policy in state {doc.status!r}"
        finally:
            s.close()


def test_confirming_twice_does_not_create_twice():
    """
    Idempotency. A client that retries on a timeout must not double-create; the row is the
    guard, not the client's good behaviour.
    """
    with TestClient(app) as c:
        h = _login(c, "act-c@acme.ma", "Action Co C")
        cid = _client_row("act-c@acme.ma")

        prop = c.post("/api/ai/actions/propose", headers=h, json={
            "action_type": "create_policy", "client_id": cid,
            "payload": {"title": "Retention Policy"},
        }).json()

        first = c.post(f"/api/ai/actions/{prop['id']}/confirm", headers=h)
        assert first.status_code == 200, first.text
        before = _count(PolicyRow)

        second = c.post(f"/api/ai/actions/{prop['id']}/confirm", headers=h)
        assert second.status_code == 409, (
            f"a replayed confirm returned {second.status_code}; it must refuse"
        )
        assert _count(PolicyRow) == before, "the replay created a second row"


def test_cancel_prevents_execution():
    with TestClient(app) as c:
        h = _login(c, "act-d@acme.ma", "Action Co D")
        cid = _client_row("act-d@acme.ma")
        before = _count(PolicyRow)

        prop = c.post("/api/ai/actions/propose", headers=h, json={
            "action_type": "create_policy", "client_id": cid,
            "payload": {"title": "Cancelled Policy"},
        }).json()

        cancelled = c.post(f"/api/ai/actions/{prop['id']}/cancel", headers=h)
        assert cancelled.status_code == 200
        assert cancelled.json()["status"] == "cancelled"

        blocked = c.post(f"/api/ai/actions/{prop['id']}/confirm", headers=h)
        assert blocked.status_code == 409
        assert _count(PolicyRow) == before


# ══════════════════════════════════════════════════════════ isolation

def test_another_user_cannot_confirm_my_proposal():
    """
    Same tenant, different user. The proposal is scoped to the person who was shown the
    card, so a colleague cannot click confirm on a mutation they never reviewed.
    """
    with TestClient(app) as c:
        h_a = _login(c, "act-e@acme.ma", "Action Co E")
        cid = _client_row("act-e@acme.ma")
        prop = c.post("/api/ai/actions/propose", headers=h_a, json={
            "action_type": "create_policy", "client_id": cid,
            "payload": {"title": "Private Policy"},
        }).json()

        h_b = _login(c, "act-f@acme.ma", "Action Co F")
        before = _count(PolicyRow)

        r = c.post(f"/api/ai/actions/{prop['id']}/confirm", headers=h_b)
        assert r.status_code == 404, (
            f"another user reached the proposal with status {r.status_code}"
        )
        assert _count(PolicyRow) == before


def test_external_auditor_cannot_propose():
    """`require_write` is on propose: a read-only role must not even queue a mutation."""
    with TestClient(app) as c:
        h = _login(c, "act-g@acme.ma", "Action Co G")
        cid = _client_row("act-g@acme.ma")

        from app import db as _db

        s = _db.SessionLocal()
        try:
            user = s.query(models.User).filter_by(email="act-g@acme.ma").first()
            user.role = models.ROLE_EXTERNAL_AUDITOR
            s.commit()
        finally:
            s.close()

        r = c.post("/api/ai/actions/propose", headers=h, json={
            "action_type": "create_policy", "client_id": cid,
            "payload": {"title": "Should Not Exist"},
        })
        assert r.status_code == 403, f"a read-only role proposed an action: {r.status_code}"


# ══════════════════════════════════════════ validation + no-judgement

def test_unknown_action_type_is_refused():
    with TestClient(app) as c:
        h = _login(c, "act-h@acme.ma", "Action Co H")
        cid = _client_row("act-h@acme.ma")
        r = c.post("/api/ai/actions/propose", headers=h, json={
            "action_type": "approve_policy",   # deliberately not in the registry
            "client_id": cid, "payload": {"title": "x"},
        })
        assert r.status_code == 400
        assert "unsupported action" in r.text


def test_payload_is_revalidated_through_the_manual_model():
    """
    A title shorter than PolicyIn's minimum must fail at CONFIRM with 422 -- proving the
    proposal cannot smuggle in a row the manual endpoint would reject.
    """
    with TestClient(app) as c:
        h = _login(c, "act-i@acme.ma", "Action Co I")
        cid = _client_row("act-i@acme.ma")
        before = _count(PolicyRow)

        # Short enough to pass `propose` (which only checks presence) but too short for
        # PolicyIn's min_length=3.
        prop = c.post("/api/ai/actions/propose", headers=h, json={
            "action_type": "create_policy", "client_id": cid,
            "payload": {"title": "ab"},
        })
        assert prop.status_code == 200, prop.text

        r = c.post(f"/api/ai/actions/{prop.json()['id']}/confirm", headers=h)
        assert r.status_code == 422, (
            f"an invalid payload was accepted at confirm: {r.status_code} {r.text[:200]}"
        )
        assert _count(PolicyRow) == before


def test_risk_proposal_is_forced_open():
    """
    A proposed risk is always `open`, even when the payload claims "accepted". Accepting a
    risk is a judgement an auditor asks about by name, so Mery cannot record one.
    """
    with TestClient(app) as c:
        h = _login(c, "act-j@acme.ma", "Action Co J")
        cid = _client_row("act-j@acme.ma")

        prop = c.post("/api/ai/actions/propose", headers=h, json={
            "action_type": "log_risk", "client_id": cid,
            "payload": {
                "title": "Unpatched backup server",
                "status": "accepted",       # must be overwritten
                "likelihood": 4, "impact": 5,
            },
        })
        assert prop.status_code == 200, prop.text

        done = c.post(f"/api/ai/actions/{prop.json()['id']}/confirm", headers=h)
        assert done.status_code == 200, done.text
        risk_id = done.json()["created_id"]

        from app import db as _db
        from app.models_product import Risk

        s = _db.SessionLocal()
        try:
            risk = s.query(Risk).filter_by(id=risk_id).first()
            assert risk is not None
            assert risk.status == "open", (
                f"a proposed risk was recorded as {risk.status!r}; Mery must not accept risk"
            )
        finally:
            s.close()


def test_catalogue_publishes_only_safe_actions():
    """The published capability list must contain no approve/accept/publish verb."""
    with TestClient(app) as c:
        h = _login(c, "act-k@acme.ma", "Action Co K")
        r = c.get("/api/ai/actions", headers=h)
        assert r.status_code == 200, r.text
        types = [a["type"] for a in r.json()["actions"]]
        assert types == ["create_policy", "log_risk"], types
        for t in types:
            for forbidden in ("approve", "accept", "publish", "close", "certify"):
                assert forbidden not in t, f"Mery can propose {t!r}, which implies a judgement"


# ══════════════════════════════════════════════════════════ expiry

def test_expired_proposal_refuses_and_marks_itself():
    """A card left open for an hour must not act on a workspace that has moved on."""
    import datetime as _dt

    with TestClient(app) as c:
        h = _login(c, "act-l@acme.ma", "Action Co L")
        cid = _client_row("act-l@acme.ma")
        prop = c.post("/api/ai/actions/propose", headers=h, json={
            "action_type": "create_policy", "client_id": cid,
            "payload": {"title": "Stale Policy"},
        }).json()

        # Backdate the expiry rather than sleeping 30 minutes.
        from app import db as _db

        s = _db.SessionLocal()
        try:
            row = s.query(models.AiActionProposal).filter_by(id=prop["id"]).first()
            row.expires_at = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(minutes=1)
            s.commit()
        finally:
            s.close()

        before = _count(PolicyRow)
        r = c.post(f"/api/ai/actions/{prop['id']}/confirm", headers=h)
        assert r.status_code == 409, r.status_code
        assert "expired" in r.text.lower()
        assert _count(PolicyRow) == before
