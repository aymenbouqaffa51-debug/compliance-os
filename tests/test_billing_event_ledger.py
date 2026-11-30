"""The webhook event ledger deduplicates beyond the current subscription event."""

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app import billing_service, models_billing


def test_ignored_stripe_event_is_recorded_and_duplicate_is_noop():
    engine = create_engine("sqlite:///:memory:")
    models_billing.ProcessedStripeEvent.__table__.create(engine)
    event = {"id": "evt_fixture_001", "type": "customer.updated", "created": 1, "data": {"object": {}}}

    with Session(engine) as db:
        assert billing_service.apply_event(db, event)[0] == "ignored"
        db.commit()
        assert billing_service.apply_event(db, event)[0] == "duplicate"
        db.commit()
        rows = db.execute(select(models_billing.ProcessedStripeEvent)).scalars().all()
        assert len(rows) == 1
        assert rows[0].event_id == "evt_fixture_001"
        assert rows[0].outcome == "ignored"

    engine.dispose()


def test_event_without_provider_id_is_not_applied_or_ledgered():
    engine = create_engine("sqlite:///:memory:")
    models_billing.ProcessedStripeEvent.__table__.create(engine)
    with Session(engine) as db:
        outcome, _ = billing_service.apply_event(db, {"type": "invoice.paid", "data": {"object": {}}})
        assert outcome == "unroutable"
        assert db.execute(select(models_billing.ProcessedStripeEvent)).scalars().all() == []
    engine.dispose()
