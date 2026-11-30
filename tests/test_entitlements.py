"""Plan entitlement enforcement and billing states.

The gap this closes: limits were displayed but never read before writing, so a plan's
client count was decorative. These tests pin the two ways that check goes wrong --
treating 0 (unlimited) as zero allowance, and failing open on an unknown plan.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent) + "/backend")

from app import entitlements as ent  # noqa: E402

STARTER = {"id": "starter", "clients_included": 2, "seats": 3, "frameworks_included": 5}
GROWTH = {"id": "growth", "clients_included": 20, "seats": 25, "frameworks_included": 44}
ENTERPRISE = {"id": "enterprise", "clients_included": 0, "seats": 0,
              "frameworks_included": 44}


class TestUnlimited:
    def test_zero_means_unlimited_not_zero_allowance(self):
        """The footgun: `used >= limit` with limit 0 rejects every write on an
        enterprise plan. 0 is unlimited here, and that must be explicit."""
        e = ent.Entitlement(metric="clients", used=500, limit=0, hard=True)
        assert e.unlimited is True
        assert e.at_limit is False
        assert e.check_can_add(1)[0] is True

    def test_unlimited_remaining_is_none_not_a_big_number(self):
        """A sentinel like 999999 gets printed in a UI as a real figure."""
        e = ent.Entitlement(metric="clients", used=5, limit=0)
        assert e.remaining is None
        assert e.pct is None

    def test_enterprise_plan_allows_many_clients(self):
        ents = ent.build_entitlements(ENTERPRISE, {"clients": 300})
        assert ents["clients"].unlimited
        assert ent.require_capacity(ents, "clients", 1)[0] is True


class TestHardLimits:
    def test_under_limit_allows(self):
        ents = ent.build_entitlements(STARTER, {"clients": 0})
        assert ent.require_capacity(ents, "clients")[0] is True

    def test_at_limit_refuses(self):
        ents = ent.build_entitlements(STARTER, {"clients": 2})
        allowed, reason = ent.require_capacity(ents, "clients")
        assert allowed is False
        assert "2 client" in reason
        assert "Upgrade" in reason

    def test_over_limit_refuses(self):
        ents = ent.build_entitlements(STARTER, {"clients": 5})
        assert ent.require_capacity(ents, "clients")[0] is False

    def test_last_slot_still_allows(self):
        """Off-by-one direction matters: refusing the last allowed write is a support
        ticket, allowing one extra is a revenue decision."""
        ents = ent.build_entitlements(STARTER, {"clients": 1})
        assert ent.require_capacity(ents, "clients", 1)[0] is True

    def test_seats_have_their_own_message(self):
        ents = ent.build_entitlements(STARTER, {"seats": 3})
        allowed, reason = ent.require_capacity(ents, "seats")
        assert allowed is False
        assert "seat" in reason.lower()


class TestSoftLimits:
    def test_evidence_is_never_blocked(self):
        """Capping history would delete an audit trail as a billing action.

        Evidence is unlimited (limit 0) by design, so it can never be exceeded and
        carries no warning. My first version of this test asserted a warning here and
        failed -- correctly: an unlimited metric has nothing to warn about.
        """
        ents = ent.build_entitlements(STARTER, {"evidence": 999999})
        allowed, reason = ent.require_capacity(ents, "evidence")
        assert allowed is True
        assert reason == ""
        assert ents["evidence"].unlimited is True

    def test_a_soft_metric_with_a_real_cap_warns_but_allows(self):
        """The warning path only exists when a soft metric has a finite limit."""
        e = ent.Entitlement(metric="scans_per_month", used=60, limit=50, hard=False)
        allowed, reason = ent.require_capacity(
            {"scans_per_month": e}, "scans_per_month")
        assert allowed is True
        assert "exceeds" in reason
        assert "history rather than a billed resource" in reason

    def test_a_hard_metric_with_the_same_cap_refuses(self):
        """Same numbers, different hard flag: this is the only difference between
        'warn' and 'stop', so pin it."""
        e = ent.Entitlement(metric="clients", used=60, limit=50, hard=True)
        allowed, _ = ent.require_capacity({"clients": e}, "clients")
        assert allowed is False

    def test_evidence_hard_flag_is_false(self):
        ents = ent.build_entitlements(STARTER, {})
        assert ents["evidence"].hard is False
        assert ents["engagements"].hard is False

    def test_clients_hard_flag_is_true(self):
        ents = ent.build_entitlements(STARTER, {})
        assert ents["clients"].hard is True


class TestUnknownPlan:
    def test_unknown_plan_is_restrictive_not_unlimited(self):
        """A typo in a subscription row must not grant enterprise access."""
        ents = ent.build_entitlements({}, {"clients": 50})
        allowed, _ = ent.require_capacity(ents, "clients")
        assert allowed is False
        assert ents["clients"].limit == ent.UNKNOWN_PLAN_LIMITS["clients"]

    def test_unknown_metric_is_allowed_with_warning(self):
        """Refusing an unrecognised metric name turns a deployment typo into an outage."""
        ents = ent.build_entitlements(STARTER, {})
        allowed, reason = ent.require_capacity(ents, "mystery_metric")
        assert allowed is True
        assert "not metered" in reason


class TestEntitlementShape:
    def test_pct_is_capped_at_100(self):
        e = ent.Entitlement(metric="clients", used=50, limit=10)
        assert e.pct == 100.0

    def test_remaining_never_negative(self):
        e = ent.Entitlement(metric="clients", used=50, limit=10)
        assert e.remaining == 0

    def test_to_dict_reports_hard_and_at_limit(self):
        e = ent.Entitlement(metric="clients", used=2, limit=2, hard=True)
        d = e.to_dict()
        assert d["hard"] is True
        assert d["at_limit"] is True
        assert d["unlimited"] is False

    def test_all_metrics_are_computed(self):
        ents = ent.build_entitlements(GROWTH, {"clients": 1})
        for metric in ("clients", "seats", "frameworks", "evidence", "engagements"):
            assert metric in ents


class TestPlanRanking:
    def test_higher_plan_meets_lower_minimum(self):
        assert ent.plan_is_at_least("enterprise", "growth") is True
        assert ent.plan_is_at_least("growth", "starter") is True

    def test_lower_plan_does_not_meet_higher(self):
        assert ent.plan_is_at_least("starter", "growth") is False

    def test_unknown_plan_is_below_everything(self):
        assert ent.plan_is_at_least("mystery", "starter") is False

    def test_absent_feature_flag_is_off(self):
        """A plan that predates a flag must not silently grant it."""
        assert ent.feature_enabled({}, "sso") is False
        assert ent.feature_enabled({"features_map": {}}, "sso") is False
        assert ent.feature_enabled({"features_map": {"sso": True}}, "sso") is True


class TestBillingStates:
    def test_no_credentials_is_not_configured(self):
        st = ent.resolve_billing_state()
        assert st.state == "not_configured"
        assert st.can_checkout is False
        assert "secret key" in st.detail

    def test_missing_webhook_secret_is_reported_specifically(self):
        st = ent.resolve_billing_state(secret_key="sk_test_x")
        assert st.state == "not_configured"
        assert "webhook" in st.detail

    def test_credentials_without_a_charge_is_untested_not_live(self):
        """Credentials present does not mean a charge will succeed. Claiming live
        before anyone has run one is how a launch ends badly."""
        st = ent.resolve_billing_state(secret_key="sk", webhook_secret="whsec")
        assert st.state == "configured_untested"
        assert st.can_checkout is False
        assert "untested" in st.detail

    def test_successful_charge_makes_it_live(self):
        st = ent.resolve_billing_state(secret_key="sk", webhook_secret="whsec",
                                       last_success_at="2026-11-20T00:00:00+00:00")
        assert st.state == "live"
        assert st.can_checkout is True

    def test_failure_after_success_is_degraded(self):
        st = ent.resolve_billing_state(
            secret_key="sk", webhook_secret="whsec",
            last_success_at="2026-11-01T00:00:00+00:00",
            last_failure_at="2026-11-20T00:00:00+00:00",
            last_failure_reason="card_declined")
        assert st.state == "degraded"
        assert st.can_checkout is True
        assert st.last_failure_reason == "card_declined"

    def test_success_after_failure_is_live_again(self):
        st = ent.resolve_billing_state(
            secret_key="sk", webhook_secret="whsec",
            last_success_at="2026-11-21T00:00:00+00:00",
            last_failure_at="2026-11-20T00:00:00+00:00")
        assert st.state == "live"

    def test_explicit_disable_wins(self):
        st = ent.resolve_billing_state(secret_key="sk", webhook_secret="whsec",
                                       explicitly_disabled=True)
        assert st.state == "disabled"
        assert st.can_checkout is False

    def test_states_are_from_the_declared_vocabulary(self):
        for st in (ent.resolve_billing_state(),
                   ent.resolve_billing_state(secret_key="a", webhook_secret="b"),
                   ent.resolve_billing_state(secret_key="a", webhook_secret="b",
                                             last_success_at="2026-01-01T00:00:00+00:00",
                                             explicitly_disabled=True)):
            assert st.state in ent.BILLING_STATES


def test_monthly_scan_usage_failure_is_not_reported_as_zero():
    class BrokenQuery:
        def filter(self, *args, **kwargs):
            raise RuntimeError("database unavailable")

    class BrokenDB:
        def query(self, model):
            return BrokenQuery()

    class Models:
        class ScanRun:
            tenant_id = object()
            started_at = object()

    try:
        ent.monthly_scan_usage(BrokenDB(), Models, "tenant-1")
    except ent.UsageCountUnavailable as exc:
        assert "could not be verified" in str(exc)
    else:
        raise AssertionError("a failed usage query must not become a fake zero")


def test_framework_capacity_is_tenant_wide_and_rejects_new_frameworks(monkeypatch):
    """Framework slots are unique per tenant, and concurrent first writes are serialized."""
    import sys
    from pathlib import Path
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent) + "/backend")
    from app import billing_service, entitlements, models  # noqa: E402

    engine = create_engine("sqlite:///:memory:")
    models.Tenant.__table__.create(engine)
    models.ClientRecord.__table__.create(engine)
    models.ControlState.__table__.create(engine)
    monkeypatch.setattr(billing_service, "plan_for_tenant", lambda _db, _tenant: ("starter", "test"))

    with Session(engine) as db:
        tenant = models.Tenant(id="tenant-framework-gate", name="Gate Co", slug="gate-co")
        db.add(tenant)
        db.flush()
        client_a = models.ClientRecord(
            id="client-framework-gate-a", tenant_id=tenant.id,
            slug="gate-a", legal_name="Gate A", footprint="{}",
        )
        client_b = models.ClientRecord(
            id="client-framework-gate-b", tenant_id=tenant.id,
            slug="gate-b", legal_name="Gate B", footprint="{}",
        )
        db.add_all([client_a, client_b])
        db.flush()
        db.add(models.ControlState(
            tenant_id=tenant.id, client_id=client_a.id,
            framework_id="iso-27001-2022", control_id="A.5.1",
        ))
        db.flush()

        # Same framework on another client consumes no additional slot.
        assert entitlements.frameworks_gate(
            db, tenant.id, ["iso-27001-2022"]
        ) == (True, "")
        # Starter includes one framework; a second distinct framework is refused.
        allowed, reason = entitlements.frameworks_gate(
            db, tenant.id, ["soc2"]
        )
        assert allowed is False
        assert "frameworks" in reason

    engine.dispose()


def test_framework_capacity_allows_last_slots_and_multiple_new_frameworks(monkeypatch):
    import sys
    from pathlib import Path
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent) + "/backend")
    from app import billing_service, entitlements, models  # noqa: E402

    engine = create_engine("sqlite:///:memory:")
    models.Tenant.__table__.create(engine)
    models.ClientRecord.__table__.create(engine)
    models.ControlState.__table__.create(engine)
    monkeypatch.setattr(billing_service, "plan_for_tenant", lambda _db, _tenant: ("growth", "test"))

    with Session(engine) as db:
        tenant = models.Tenant(id="tenant-framework-growth", name="Growth Co", slug="growth-co")
        db.add(tenant)
        db.flush()
        client = models.ClientRecord(
            id="client-framework-growth", tenant_id=tenant.id,
            slug="growth", legal_name="Growth Client", footprint="{}",
        )
        db.add(client)
        db.flush()
        for fid in ("f1", "f2", "f3"):
            db.add(models.ControlState(
                tenant_id=tenant.id, client_id=client.id,
                framework_id=fid, control_id="X1",
            ))
        db.flush()

        assert entitlements.frameworks_gate(db, tenant.id, ["f4"]) == (True, "")
        allowed, reason = entitlements.frameworks_gate(db, tenant.id, ["f4", "f5"])
        assert allowed is False
        assert "frameworks" in reason

    engine.dispose()


def test_reconciler_scope_uses_declared_frameworks_not_full_catalogue(monkeypatch):
    import json
    import sys
    from pathlib import Path
    from types import SimpleNamespace

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent) + "/backend")
    from app import reconcile_service  # noqa: E402

    monkeypatch.setattr(
        reconcile_service.registry, "healthy_framework_ids",
        lambda: ["iso-27001-2022", "soc2-tsc", "gdpr", "loi-09-08", "dora"],
    )
    client = SimpleNamespace(
        tenant_id="tenant-1",
        footprint=json.dumps({"onboarding": {"declared_frameworks": ["soc2-tsc", "gdpr", "unknown"]}}),
    )
    assert reconcile_service.resolve_target_frameworks(client, None, ["dora"]) == ["soc2-tsc", "gdpr"]


def test_reconciler_scope_preserves_existing_legacy_frameworks_and_has_safe_default(monkeypatch):
    import sys
    from pathlib import Path
    from types import SimpleNamespace

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent) + "/backend")
    from app import reconcile_service  # noqa: E402

    monkeypatch.setattr(
        reconcile_service.registry, "healthy_framework_ids",
        lambda: ["iso-27001-2022", "soc2-tsc", "gdpr"],
    )

    class NoTenant:
        def get(self, *_args):
            return None

    client = SimpleNamespace(tenant_id="legacy", footprint="{}")
    assert reconcile_service.resolve_target_frameworks(client, NoTenant(), ["soc2-tsc", "stale"]) == ["soc2-tsc"]
    assert reconcile_service.resolve_target_frameworks(client, NoTenant(), []) == ["iso-27001-2022"]
