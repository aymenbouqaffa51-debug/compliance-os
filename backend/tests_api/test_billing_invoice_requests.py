"""Invoice requests: the honest commercial path when card checkout is not wired.

WHY THESE TESTS EXIST
---------------------
The pricing page already degraded honestly ("request an invoice") but there was
nowhere for that request to go: the button built a ``mailto:`` link, which means
the commercial record lived in somebody's mailbox and nothing was auditable. This
file pins the four properties that make the replacement trustworthy:

  1. **The tier vocabulary is validated at the boundary** -- an unknown tier is a
     422 naming the alternatives, not a row finance has to interpret.
  2. **Only tenant admins may commit the tenant to a commercial contract.** An
     auditor reading billing is fine; an auditor filing an invoice request is a
     purchase nobody approved. The negative case is asserted explicitly, because
     a permission test that only checks the allowed path proves nothing.
  3. **Tenant isolation is structural**, not a filter: the request body has no
     tenant field to lie in, and the listing has no tenant parameter to omit.
     Tenant B must see its own empty list -- ``[]``, not a 500, because "you have
     no requests" and "this endpoint is broken" are different answers.
  4. **Every accepted request is in the SHA-256 chain**, and the chain still
     verifies afterwards. An audit entry that breaks the chain is not evidence.

Everything here goes through the real router and the real audit writer; the only
shortcut is reading the ``audit_logs`` table directly to check what was written.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select

VALID_BODY = {
    "contact_email": "finance@northwind.example",
    "company_name": "Northwind Security SAS",
    "plan_tier": "growth",
    "deployment_model": "hosted_saas",
    "billing_cycle": "annual",
    "notes": "PO NW-2026-0042, ICE 002458796000031",
}


# --------------------------------------------------------------------- helpers
def _register(c, email: str, tenant: str) -> dict:
    """Register a tenant and return its bearer header.

    Headers are returned as a plain dict rather than set on the shared client so
    two tenants can act in the same test without one overwriting the other.
    """
    response = c.post("/api/auth/register", json={
        "tenant_name": tenant,
        "email": email,
        "password": "verylongpassword1",
    })
    assert response.status_code in (200, 201), response.text
    return {"Authorization": "Bearer %s" % response.json()["access_token"]}


def _set_role(email: str, role: str) -> None:
    """Change a user's tenant role directly, then let the next request re-read it.

    ``require_admin`` reads ``user.role`` from the database on every request (the
    token's copy is informational), so this takes effect immediately -- which is
    also worth knowing: a demotion does not have to wait for a token to expire.
    """
    from app import db, models

    session = db.SessionLocal()
    try:
        user = session.execute(
            select(models.User).where(models.User.email == email)
        ).scalar_one()
        user.role = role
        session.commit()
    finally:
        session.close()


def _tenant_id_of(email: str) -> str:
    from app import db, models

    session = db.SessionLocal()
    try:
        return session.execute(
            select(models.User.tenant_id).where(models.User.email == email)
        ).scalar_one()
    finally:
        session.close()


def _audit_rows(tenant_id: str, action: str):
    from app import db, models

    session = db.SessionLocal()
    try:
        return session.execute(
            select(models.AuditLog)
            .where(models.AuditLog.tenant_id == tenant_id,
                   models.AuditLog.action == action)
            .order_by(models.AuditLog.seq.asc())
        ).scalars().all()
    finally:
        session.close()


# ------------------------------------------------------- happy path and shape
def test_tenant_admin_creates_request_and_gets_it_back(owner_client):
    response = owner_client.post("/api/billing/invoice-requests", json=VALID_BODY)
    assert response.status_code == 201, response.text
    body = response.json()

    # Echoed fields: the client must be able to render the row it just created
    # without a second round trip, and must see the values as stored.
    assert body["contact_email"] == "finance@northwind.example"
    assert body["company_name"] == "Northwind Security SAS"
    assert body["plan_tier"] == "growth"
    assert body["deployment_model"] == "hosted_saas"
    assert body["billing_cycle"] == "annual"
    assert body["notes"] == "PO NW-2026-0042, ICE 002458796000031"
    assert body["status"] == "pending_review", (
        "a new request is pending review -- nothing is charged or activated by "
        "the act of asking"
    )
    assert len(body["id"]) == 32
    assert body["created_at"]

    # Stamped from the principal, not the body.
    assert body["tenant_id"] == _tenant_id_of(owner_client.tenant_email)
    assert body["requested_by_user_id"]

    # Money resolved server-side from the one price list, so the history table
    # never multiplies money in the browser. Growth annual = 10 months charged.
    assert body["amount_mad"] == 79_000
    assert body["amount_mad_with_vat"] == int(79_000 * 1.20)
    assert body["price_on_application"] is False


def test_body_cannot_choose_the_tenant_or_the_requester(owner_client):
    """A ``tenant_id`` in the body must be ignored, not trusted.

    This is the difference between tenant isolation that is structural and one
    that is a filter somebody can forget. The schema has no field for it, so
    Pydantic drops it; this test states that intent so a future ``extra='allow'``
    cannot silently reopen it.
    """
    foreign = uuid.uuid4().hex
    response = owner_client.post("/api/billing/invoice-requests", json={
        **VALID_BODY,
        "tenant_id": foreign,
        "requested_by_user_id": uuid.uuid4().hex,
        "status": "active",
    })
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["tenant_id"] != foreign
    assert body["tenant_id"] == _tenant_id_of(owner_client.tenant_email)
    assert body["status"] == "pending_review", "a caller cannot self-activate a plan"


def test_strings_are_trimmed_and_email_lowercased(owner_client):
    response = owner_client.post("/api/billing/invoice-requests", json={
        **VALID_BODY,
        "company_name": "   Northwind Security SAS   ",
        "contact_email": "Finance@Northwind.Example",
    })
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["company_name"] == "Northwind Security SAS"
    assert body["contact_email"] == "finance@northwind.example"
    assert body["notes"] == "PO NW-2026-0042, ICE 002458796000031"


def test_notes_are_optional_and_blank_notes_become_null(owner_client):
    response = owner_client.post("/api/billing/invoice-requests", json={
        **VALID_BODY, "notes": "   ",
    })
    assert response.status_code == 201, response.text
    assert response.json()["notes"] is None, (
        "an empty string would render as an empty cell; null says 'not provided'"
    )


# ------------------------------------------------------------- validation 422
def test_invalid_contact_email_is_rejected(owner_client):
    response = owner_client.post("/api/billing/invoice-requests", json={
        **VALID_BODY, "contact_email": "not-an-email",
    })
    assert response.status_code == 422, response.text
    assert "contact_email" in response.text


def test_unknown_plan_tier_is_rejected(owner_client):
    """"scale" is a *plan id*, not a contract tier -- the two vocabularies are
    joined in one mapping, and the boundary accepts only the tier vocabulary."""
    response = owner_client.post("/api/billing/invoice-requests", json={
        **VALID_BODY, "plan_tier": "scale",
    })
    assert response.status_code == 422, response.text
    assert "plan_tier" in response.text


def test_unknown_deployment_model_is_rejected(owner_client):
    response = owner_client.post("/api/billing/invoice-requests", json={
        **VALID_BODY, "deployment_model": "on_prem",
    })
    assert response.status_code == 422, response.text
    assert "deployment_model" in response.text


def test_unknown_billing_cycle_is_rejected(owner_client):
    response = owner_client.post("/api/billing/invoice-requests", json={
        **VALID_BODY, "billing_cycle": "quarterly",
    })
    assert response.status_code == 422, response.text
    assert "billing_cycle" in response.text


def test_blank_company_name_is_rejected(owner_client):
    """Whitespace must not become a billing party.

    Note why this is 422 and not a trimmed-to-empty 201: the invoice has to be
    made out to a legal entity, so a blank one is a request finance cannot act
    on. ``str_strip_whitespace`` runs before ``min_length=1``, which is what
    makes "   " fail rather than pass a length check on the raw string.
    """
    response = owner_client.post("/api/billing/invoice-requests", json={
        **VALID_BODY, "company_name": "   ",
    })
    assert response.status_code == 422, response.text
    assert "company_name" in response.text


def test_missing_required_field_is_rejected(owner_client):
    body = dict(VALID_BODY)
    body.pop("plan_tier")
    response = owner_client.post("/api/billing/invoice-requests", json=body)
    assert response.status_code == 422, response.text


# --------------------------------------------------------------- RBAC denial
def test_client_member_cannot_create_or_read_invoice_requests(owner_client):
    """A member can work in the product but cannot commit the tenant to a price."""
    _set_role(owner_client.tenant_email, "client_member")

    created = owner_client.post("/api/billing/invoice-requests", json=VALID_BODY)
    assert created.status_code == 403, created.text
    listed = owner_client.get("/api/billing/invoice-requests")
    assert listed.status_code == 403, listed.text


def test_external_auditor_cannot_create_or_read_invoice_requests(owner_client):
    """Read-only means read-only: an auditor never files a purchase request."""
    _set_role(owner_client.tenant_email, "external_auditor")

    created = owner_client.post("/api/billing/invoice-requests", json=VALID_BODY)
    assert created.status_code == 403, created.text
    listed = owner_client.get("/api/billing/invoice-requests")
    assert listed.status_code == 403, listed.text


def test_denied_request_writes_no_row_and_no_audit_entry(owner_client):
    """A 403 must not leave a half-written request behind.

    Cheap to assert and it catches the classic shape of this bug: the dependency
    runs after the handler has already added the row, so the transaction commits
    on the error path or the row leaks into the next request's session.
    """
    from app import db, models

    tenant_id = _tenant_id_of(owner_client.tenant_email)
    _set_role(owner_client.tenant_email, "client_member")
    assert owner_client.post("/api/billing/invoice-requests",
                             json=VALID_BODY).status_code == 403

    session = db.SessionLocal()
    try:
        rows = session.execute(
            select(models.InvoiceRequest)
            .where(models.InvoiceRequest.tenant_id == tenant_id)
        ).scalars().all()
        assert rows == []
    finally:
        session.close()
    assert _audit_rows(tenant_id, "billing.invoice_request.create") == []


def test_unauthenticated_create_and_list_are_401(client):
    assert client.post("/api/billing/invoice-requests", json=VALID_BODY).status_code == 401
    assert client.get("/api/billing/invoice-requests").status_code == 401


def test_garbage_token_is_401_not_500(client):
    headers = {"Authorization": "Bearer not-a-jwt"}
    assert client.post("/api/billing/invoice-requests", json=VALID_BODY,
                       headers=headers).status_code == 401
    assert client.get("/api/billing/invoice-requests", headers=headers).status_code == 401


# ----------------------------------------------------------- tenant isolation
def test_requests_are_invisible_to_another_tenant(client):
    """Tenant B's list is ``[]`` -- empty, not 403 and not a 500.

    The three outcomes mean different things to a support engineer: 403 is "not
    your role", 500 is "broken", ``[]`` is "you have not asked yet". Conflating
    them is how a real isolation bug hides behind a plausible-looking error.
    """
    stamp = uuid.uuid4().hex[:8]
    headers_a = _register(client, "owner-a-%s@example.com" % stamp, "Tenant A %s" % stamp)
    headers_b = _register(client, "owner-b-%s@example.com" % stamp, "Tenant B %s" % stamp)

    created = client.post("/api/billing/invoice-requests", json=VALID_BODY,
                          headers=headers_a)
    assert created.status_code == 201, created.text
    request_id = created.json()["id"]
    tenant_a = _tenant_id_of("owner-a-%s@example.com" % stamp)
    tenant_b = _tenant_id_of("owner-b-%s@example.com" % stamp)
    assert tenant_a != tenant_b

    a_list = client.get("/api/billing/invoice-requests", headers=headers_a)
    assert a_list.status_code == 200, a_list.text
    assert [r["id"] for r in a_list.json()] == [request_id]
    assert {r["tenant_id"] for r in a_list.json()} == {tenant_a}

    b_list = client.get("/api/billing/invoice-requests", headers=headers_b)
    assert b_list.status_code == 200, b_list.text
    assert b_list.json() == [], (
        "tenant B saw tenant A's request -- the listing is not tenant-scoped"
    )


def test_listing_is_newest_first(owner_client):
    first = owner_client.post("/api/billing/invoice-requests", json=VALID_BODY)
    second = owner_client.post("/api/billing/invoice-requests",
                               json={**VALID_BODY, "plan_tier": "enterprise"})
    assert first.status_code == 201 and second.status_code == 201

    listed = owner_client.get("/api/billing/invoice-requests")
    assert listed.status_code == 200, listed.text
    ids = [row["id"] for row in listed.json()]
    assert ids.index(second.json()["id"]) < ids.index(first.json()["id"])


def test_empty_list_is_an_empty_array_not_an_error(owner_client):
    """No requests is ``[]`` with a 200 -- the same shape as a populated list.

    Returning an envelope for the empty case, or a 404, is how a UI ends up with
    two code paths for one endpoint and a blank table that hides a real error.
    """
    listed = owner_client.get("/api/billing/invoice-requests")
    assert listed.status_code == 200, listed.text
    assert listed.json() == []
    assert listed.headers["content-type"].startswith("application/json")


# -------------------------------------------------------------- audit chain
def test_create_appends_to_the_verified_audit_chain(owner_client):
    """The request must be in the chain, and the chain must still verify.

    Both halves matter. An action name appearing in ``audit_logs`` proves a row
    was written; only ``verify_tenant_chain`` proves the row did not break the
    hash links, which is the entire tamper-evidence claim.
    """
    from app import audit_chain, models
    from app import db as app_db

    created = owner_client.post("/api/billing/invoice-requests", json=VALID_BODY)
    assert created.status_code == 201, created.text
    request_id = created.json()["id"]
    tenant_id = _tenant_id_of(owner_client.tenant_email)

    rows = _audit_rows(tenant_id, "billing.invoice_request.create")
    assert len(rows) == 1, "exactly one audit entry per accepted request"
    entry = rows[0]
    assert entry.object_type == "invoice_request"
    assert entry.object_id == request_id
    assert entry.actor_email == owner_client.tenant_email

    import json as _json
    detail = _json.loads(entry.detail)
    assert detail["plan_tier"] == "growth"
    assert detail["deployment_model"] == "hosted_saas"
    assert detail["billing_cycle"] == "annual"
    assert detail["status"] == "pending_review"
    # The detail records what was asked for, not who asked: the contact email and
    # company name stay on the tenant-scoped row instead of being copied into
    # every future audit export.
    assert "contact_email" not in detail
    assert "company_name" not in detail

    session = app_db.SessionLocal()
    try:
        verdict = audit_chain.verify_tenant_chain(session, models, tenant_id)
    finally:
        session.close()
    assert verdict["ok"] is True, verdict
    assert verdict["records"] >= 1


def test_two_requests_produce_two_chained_entries(owner_client):
    """Two creates must extend the chain, not fork it.

    A forked chain still "verifies" row by row if the verifier is careless, so
    the assertion is on the sequence the writer assigned: dense, in order, and
    ending at the same head the verifier computed.
    """
    from app import audit_chain, models
    from app import db as app_db

    assert owner_client.post("/api/billing/invoice-requests",
                             json=VALID_BODY).status_code == 201
    assert owner_client.post("/api/billing/invoice-requests",
                             json={**VALID_BODY, "plan_tier": "starter"}).status_code == 201

    tenant_id = _tenant_id_of(owner_client.tenant_email)
    rows = _audit_rows(tenant_id, "billing.invoice_request.create")
    assert len(rows) == 2
    assert rows[1].previous_hash == rows[0].hash, "the second entry links to the first"
    assert rows[1].seq == rows[0].seq + 1, "dense append order, no fork"

    session = app_db.SessionLocal()
    try:
        verdict = audit_chain.verify_tenant_chain(session, models, tenant_id)
        head = audit_chain.head_hash(session, models, tenant_id)
    finally:
        session.close()
    assert verdict["ok"] is True, verdict
    assert head == rows[1].hash


# ------------------------------------------------- STRIPE_LIVE_READY gating
def test_checkout_is_not_configured_without_the_live_ready_flag(owner_client, monkeypatch):
    """A key alone must not count as "payments work".

    This is the requirement in one test: ``STRIPE_SECRET_KEY`` says an account
    exists; ``STRIPE_LIVE_READY`` says a human agreed money may move. Reporting
    ``configured: true`` on the key alone offers a redirect into a session nobody
    has funded, which is the broken-checkout experience this flag removes.
    """
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_present_but_not_consented")
    monkeypatch.delenv("STRIPE_LIVE_READY", raising=False)

    response = owner_client.post("/api/billing/checkout",
                                 json={"plan_id": "growth", "interval": "month"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["configured"] is False
    assert body["checkout_url"] is None, "no URL is ever invented"
    assert "STRIPE_LIVE_READY" in body["message"], (
        "the message must name the variable an operator has to set"
    )


def test_checkout_reports_the_missing_key_first(owner_client, monkeypatch):
    monkeypatch.delenv("STRIPE_SECRET_KEY", raising=False)
    monkeypatch.delenv("STRIPE_LIVE_READY", raising=False)

    body = owner_client.post("/api/billing/checkout",
                             json={"plan_id": "growth", "interval": "month"}).json()
    assert body["configured"] is False
    assert "STRIPE_SECRET_KEY" in body["message"]
    assert "STRIPE_LIVE_READY" not in body["message"], (
        "naming the second missing variable when the first is absent buries the fix"
    )


def test_checkout_with_both_switches_but_no_public_origin_refuses_to_redirect(
        owner_client, monkeypatch):
    """CHANGED IN 7.2.0 (Phase 1).

    This test previously asserted `checkout_url is None` with both switches set,
    because the Stripe SDK call was a TODO. It is no longer a TODO, so that assertion
    would now be testing the absence of the feature rather than its correctness.

    The new contract, in order of the two gates that actually matter:
      * both switches set + no absolute public origin -> 503 naming the variable.
        A redirect URL is mandatory and we must not invent `http://localhost`.
      * both switches set + origin -> a REAL session URL (covered in
        test_billing_stripe.py::test_checkout_fully_configured_returns_real_session_url).

    The amount assertion is kept here because it is about money, not about Stripe.
    """
    monkeypatch.setenv("BILLING_PROVIDER", "hybrid")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_live_present")
    monkeypatch.setenv("STRIPE_LIVE_READY", "1")
    monkeypatch.setenv("STRIPE_MERCHANT_COUNTRY", "US")
    monkeypatch.setenv("STRIPE_MERCHANT_ELIGIBLE", "1")
    monkeypatch.delenv("COMPLIANCE_PUBLIC_ORIGIN", raising=False)

    response = owner_client.post("/api/billing/checkout",
                                 json={"plan_id": "growth", "interval": "year"})
    assert response.status_code == 503, response.text
    assert "COMPLIANCE_PUBLIC_ORIGIN" in response.text, (
        "the operator must be told exactly which variable is missing"
    )

    # Annual is ten months charged, not twelve -- unchanged by the SDK work.
    from app.routers import billing as _b
    _m = _b._money_for(_b.PLANS_BY_ID["growth"], "year")
    assert _m["amount_mad"] == 79_000


def test_live_ready_flag_is_parsed_generously_but_defaults_to_off(monkeypatch):
    """The flag accepts the spellings operators actually type; anything else is off.

    Direction matters: an unrecognised value must mean "not consented", so a typo
    can never take a payment.
    """
    from app.routers import billing

    for value in ("1", "true", "TRUE", "yes", "on", " 1 "):
        monkeypatch.setenv("STRIPE_LIVE_READY", value)
        assert billing._stripe_live_ready() is True, value
    for value in ("", "0", "false", "no", "off", "enabled", "y"):
        monkeypatch.setenv("STRIPE_LIVE_READY", value)
        assert billing._stripe_live_ready() is False, value
    monkeypatch.delenv("STRIPE_LIVE_READY", raising=False)
    assert billing._stripe_live_ready() is False

# ------------------------------------------------------- schema-level guards
def test_database_rejects_an_out_of_vocabulary_tier(owner_client):
    """The CHECK constraint, not just the router, pins the value space.

    ``Literal`` protects the API; it does nothing for a seed script, a console
    session, or a future admin tool. If that path could write ``plan_tier =
    'legacy_tier'``, every query for a known tier would silently skip the row --
    a request that exists but is never seen. So the constraint is asserted by
    trying the write the router would never allow.
    """
    from sqlalchemy.exc import IntegrityError

    from app import db, models

    tenant_id = _tenant_id_of(owner_client.tenant_email)
    assert owner_client.post("/api/billing/invoice-requests",
                             json=VALID_BODY).status_code == 201

    session = db.SessionLocal()
    try:
        row = session.execute(
            select(models.InvoiceRequest)
            .where(models.InvoiceRequest.tenant_id == tenant_id)
        ).scalars().one()
        row.plan_tier = "legacy_tier"
        try:
            session.commit()
            raise AssertionError(
                "the database accepted an out-of-vocabulary plan_tier -- the CHECK "
                "constraint is missing from the model, so nothing outside the "
                "router is prevented from writing a row no query will find"
            )
        except IntegrityError:
            session.rollback()
    finally:
        session.close()

    # The good row is still there and still readable.
    listed = owner_client.get("/api/billing/invoice-requests")
    assert listed.status_code == 200, listed.text
    assert len(listed.json()) == 1


def test_serialiser_falls_back_instead_of_raising_on_an_unknown_tier():
    """One unpriceable row must not 500 the whole history.

    Reachable only from a restored backup or a manual repair -- which is exactly
    when a page that answers "0 MAD, price on application" is more useful than a
    stack trace that hides every other row. Called on a transient object so the
    constraint stays in force for real writes.
    """
    from app import models
    from app.routers import billing as billing_router

    row = models.InvoiceRequest(
        id="0" * 32,
        tenant_id="1" * 32,
        requested_by_user_id="2" * 32,
        contact_email="finance@northwind.example",
        company_name="Northwind Security SAS",
        plan_tier="legacy_tier",
        deployment_model="hosted_saas",
        billing_cycle="annual",
        status="pending_review",
    )
    out = billing_router._invoice_request_payload(row)
    assert out.plan_tier == "legacy_tier"
    assert out.amount_mad == 0
    assert out.amount_eur == 0
    assert out.price_on_application is True


def test_migration_declares_the_same_constraints_as_the_model(owner_client):
    """The migration and the model must agree, or a deployed DB is weaker.

    ``conftest`` builds the test schema with ``create_all``, so every test above
    exercises the *model*. Production builds the schema with Alembic. If the
    migration omitted a CHECK, all these tests would pass against a database
    shape that never exists in production -- the exact class of gap that ships.
    """
    import pathlib
    import re

    from app import models

    migration = pathlib.Path(
        "backend/migrations/versions/c9d0e1f2a3b4_invoice_requests.py"
    )
    if not migration.exists():  # pragma: no cover - run from the repo root only
        migration = pathlib.Path(__file__).resolve().parents[2] / (
            "backend/migrations/versions/c9d0e1f2a3b4_invoice_requests.py")
    text = migration.read_text(encoding="utf-8")

    table = models.InvoiceRequest.__table__
    checks = {c.name for c in table.constraints if c.__class__.__name__ == "CheckConstraint"}
    assert checks == {
        "ck_invoice_request_plan_tier",
        "ck_invoice_request_deployment",
        "ck_invoice_request_cycle",
        "ck_invoice_request_status",
    }, checks
    for name in checks:
        assert name in text, (
            "%s exists on the model but not in the migration -- the deployed schema "
            "would be weaker than the tested one" % name
        )
    # And the columns, so a later addition cannot land in only one place.
    for column in table.columns:
        assert re.search(r'"%s"' % re.escape(column.name), text), column.name
    assert 'down_revision: Union[str, None] = "8b1c2d3e4f5a"' in text


def test_created_at_carries_an_explicit_utc_offset(owner_client):
    """A timestamp with no offset is rendered as local time by the browser.

    SQLite drops tzinfo on the round trip, so this asserts the serialiser puts it
    back: a request filed at 09:00 UTC must not appear as 09:00 Casablanca time.
    """
    body = owner_client.post("/api/billing/invoice-requests", json=VALID_BODY).json()
    assert body["created_at"].endswith("+00:00"), body["created_at"]
