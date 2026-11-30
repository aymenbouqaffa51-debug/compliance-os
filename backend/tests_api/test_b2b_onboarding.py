"""B2B registration must capture a real organisation profile and seed a usable workspace.

WHY THIS FILE EXISTS
Registration used to accept three fields (tenant name, email, password) and leave the
customer on a shell with no workspace. A GRC product cannot do anything for a company
whose jurisdiction and intended scope it does not know, and asking for them after signup
means asking a customer who believes they already answered.

WHAT IS ASSERTED
  1. Every onboarding field persists and is normalised (country upper-cased, phone to
     E.164, frameworks de-duplicated).
  2. A declared scope produces exactly one workspace carrying that scope.
  3. NO declared scope produces NO workspace -- a phantom client is an invented workspace,
     not a convenience.
  4. No `ControlState` row is written by registration. An assessment must be a human act;
     pre-creating state would manufacture evidence that looks real.
  5. Unknown framework ids are recorded, not silently dropped and not fatal.
  6. The signup catalogue offers only curated frameworks whose ids actually resolve.
  7. Bad input is refused rather than coerced.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from fastapi.testclient import TestClient  # noqa: E402

from app import models  # noqa: E402
from app.main import app  # noqa: E402

BASE = {
    "tenant_name": "Atlas Bank",
    "email": "ciso@atlasbank.ma",
    "password": "averylongpassword123",
}

FULL = {
    **BASE,
    "first_name": "Yasmine",
    "last_name": "El Amrani",
    "job_title": "CISO",
    "phone": "+212 612 345 678",
    "legal_name": "Atlas Bank S.A.",
    "company_size": "201-1000",
    "country_code": "ma",
    "industry": "financial",
}


def _register(c: TestClient, payload: dict):
    return c.post("/api/auth/register", json=payload)


def _rows():
    """Read back through the app's own session so the fixture database is used."""
    from app import db as _db

    s = _db.SessionLocal()
    try:
        tenant = s.query(models.Tenant).order_by(models.Tenant.created_at.desc()).first()
        user = s.query(models.User).order_by(models.User.email.desc()).first()
        clients = s.query(models.ClientRecord).all()
        states = s.query(models.ControlState).count()
        return tenant, user, clients, states
    finally:
        s.close()


# ─────────────────────────────────────────────── profile persistence

def test_full_profile_persists_and_normalises():
    with TestClient(app) as c:
        r = _register(c, {**FULL, "email": "p1@atlasbank.ma"})
        assert r.status_code == 201, r.text

        tenant, user, _clients, _states = _rows()
        assert tenant.legal_name == "Atlas Bank S.A."
        assert tenant.company_size == "201-1000"
        assert tenant.country_code == "MA", "country must be normalised to upper-case ISO"
        assert tenant.industry == "financial"

        assert user.first_name == "Yasmine"
        assert user.last_name == "El Amrani"
        assert user.job_title == "CISO"
        assert user.phone == "+212612345678", "phone must be canonical E.164"
        assert user.phone_verified is False, (
            "a phone is not a second factor until an SMS to it has been proven"
        )


def test_minimal_registration_still_works():
    """The API stays tolerant so CLI and test clients do not break."""
    with TestClient(app) as c:
        r = _register(c, {**BASE, "email": "p2@atlasbank.ma"})
        assert r.status_code == 201, r.text


# ─────────────────────────────────────────────── workspace seeding

def test_declared_scope_seeds_one_workspace():
    with TestClient(app) as c:
        r = _register(c, {
            **FULL,
            "email": "p3@atlasbank.ma",
            "target_frameworks": ["iso-27001-2022", "soc2-tsc"],
        })
        assert r.status_code == 201, r.text

        _tenant, _user, clients, _states = _rows()
        assert len(clients) == 1, f"expected exactly one seeded workspace, got {len(clients)}"
        facts = json.loads(clients[0].footprint or "{}")
        onboarding = facts.get("onboarding", {})
        assert onboarding.get("declared_frameworks") == ["iso-27001-2022", "soc2-tsc"]
        assert clients[0].legal_name == "Atlas Bank S.A."
        assert clients[0].headcount == "201-1000"


def test_no_declared_scope_creates_no_workspace():
    """A client record is what every assessment hangs off. Inventing one is inventing data."""
    with TestClient(app) as c:
        r = _register(c, {**FULL, "email": "p4@atlasbank.ma"})
        assert r.status_code == 201, r.text

        _tenant, _user, clients, _states = _rows()
        assert clients == [], (
            "registration without a declared scope must not create a phantom workspace"
        )


def test_registration_writes_no_control_state():
    """
    The single most important honesty assertion in this file. Seeding a workspace is a
    convenience; seeding control states would fabricate the appearance of an assessment.
    """
    with TestClient(app) as c:
        r = _register(c, {
            **FULL,
            "email": "p5@atlasbank.ma",
            "target_frameworks": ["iso-27001-2022", "soc2-tsc", "loi-09-08"],
        })
        assert r.status_code == 201, r.text

        _tenant, _user, clients, states = _rows()
        assert len(clients) == 1
        assert states == 0, (
            f"registration wrote {states} control state rows; an assessment must be a "
            "human act, not a signup side effect"
        )


def test_unknown_framework_is_recorded_not_fatal():
    with TestClient(app) as c:
        r = _register(c, {
            **FULL,
            "email": "p6@atlasbank.ma",
            "target_frameworks": ["iso-27001-2022", "definitely-not-a-framework"],
        })
        assert r.status_code == 201, r.text

        _tenant, _user, clients, _states = _rows()
        assert len(clients) == 1
        onboarding = json.loads(clients[0].footprint or "{}").get("onboarding", {})
        assert onboarding["declared_frameworks"] == ["iso-27001-2022"]
        assert onboarding["unknown_frameworks"] == ["definitely-not-a-framework"], (
            "an unresolved id must be reported so the discrepancy is visible"
        )


def test_framework_order_is_preserved():
    """The first framework is the one the customer cares most about."""
    with TestClient(app) as c:
        r = _register(c, {
            **FULL,
            "email": "p7@atlasbank.ma",
            "target_frameworks": ["soc2-tsc", "iso-27001-2022"],
        })
        assert r.status_code == 201
        _tenant, _user, clients, _states = _rows()
        onboarding = json.loads(clients[0].footprint or "{}")["onboarding"]
        assert onboarding["declared_frameworks"] == ["soc2-tsc", "iso-27001-2022"]


# ─────────────────────────────────────────────── input validation

@pytest.mark.parametrize("field,value", [
    ("company_size", "about fifty"),
    ("country_code", "MAR"),
    ("phone", "0612345678"),          # no international prefix
    ("phone", "+1"),                  # too short to be real
])
def test_invalid_onboarding_input_is_refused(field, value):
    with TestClient(app) as c:
        r = _register(c, {**FULL, "email": "bad@atlasbank.ma", field: value})
        assert r.status_code == 422, (
            f"{field}={value!r} should be refused, got {r.status_code}"
        )


def test_duplicate_frameworks_are_deduplicated():
    with TestClient(app) as c:
        r = _register(c, {
            **FULL,
            "email": "p8@atlasbank.ma",
            "target_frameworks": ["iso-27001-2022", "iso-27001-2022", "soc2-tsc"],
        })
        assert r.status_code == 201
        _tenant, _user, clients, _states = _rows()
        onboarding = json.loads(clients[0].footprint or "{}")["onboarding"]
        assert onboarding["declared_frameworks"] == ["iso-27001-2022", "soc2-tsc"]


# ──────────────────────────────────── the catalogue the wizard is built from

def test_signup_frameworks_endpoint_is_public_and_valid():
    """The wizard must only offer ids that actually resolve."""
    with TestClient(app) as c:
        r = c.get("/api/catalogue/signup-frameworks")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["total"] == len(body["frameworks"])
        assert body["total"] > 0

        from compliance_os import registry

        healthy = set(registry.healthy_framework_ids())
        for fw in body["frameworks"]:
            assert fw["id"] in healthy, (
                f"offered framework {fw['id']!r} is not in the catalogue; a customer "
                "selecting it would be silently ignored"
            )
            assert fw["control_count"] > 0, (
                "a reference-only framework has no controls and cannot be assessed, so it "
                "must not be offered at signup"
            )


def test_signup_frameworks_has_the_expected_head():
    """The five most-adopted frameworks lead the list, in a stable order."""
    with TestClient(app) as c:
        body = c.get("/api/catalogue/signup-frameworks").json()
    ids = [f["id"] for f in body["frameworks"]][:5]
    assert ids == [
        "iso-27001-2022", "soc2-tsc", "gdpr", "pci-dss-4.0", "nist-csf-2.0",
    ]


def test_signup_framework_limit_matches_the_default_trial_plan():
    with TestClient(app) as c:
        body = c.get("/api/catalogue/signup-frameworks").json()
    from app.routers import billing

    assert body["trial_plan"] == billing.DEFAULT_PLAN_ID
    assert body["selection_limit"] == billing.PLANS_BY_ID[billing.DEFAULT_PLAN_ID]["frameworks_included"]


def test_signup_rejects_framework_selection_above_the_published_limit():
    with TestClient(app) as c:
        catalogue = c.get("/api/catalogue/signup-frameworks").json()
        limit = catalogue["selection_limit"]
        picks = [fw["id"] for fw in catalogue["frameworks"][: limit + 1]]
        assert len(picks) == limit + 1
        response = _register(c, {
            **FULL,
            "email": "too-many-frameworks@atlasbank.ma",
            "target_frameworks": picks,
        })
    assert response.status_code == 422
    assert "frameworks" in response.text.lower()


def test_every_selected_trial_framework_can_be_declared_successfully():
    """
    Round-trip: pick as many valid ids as the published trial entitlement allows and
    register with them. Every selected id must resolve; this catches catalogue/API drift
    such as `soc2` versus `soc2-tsc` without offering an over-limit selection.
    """
    with TestClient(app) as c:
        catalogue = c.get("/api/catalogue/signup-frameworks").json()
        offered = catalogue["frameworks"]
        limit = catalogue["selection_limit"]
        assert limit > 0
        picks = [f["id"] for f in offered[:limit]]
        r = _register(c, {
            **FULL,
            "email": "p9@atlasbank.ma",
            "target_frameworks": picks,
        })
        assert r.status_code == 201, r.text
        _t, _u, clients, _s = _rows()
        onboarding = json.loads(clients[0].footprint or "{}")["onboarding"]
        assert onboarding["unknown_frameworks"] == [], (
            "the signup catalogue offered an id that registration then rejected"
        )
        assert onboarding["declared_frameworks"] == picks
