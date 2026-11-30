"""WS3: endpoint posture agent, enrollment-token auth, and MDM fact mapping.

The three constraints the brief demanded are each asserted directly:
  1. the migration is chained to a SINGLE head and installs RLS on every new tenant table;
  2. check-in verifies the token with SHA-256 + hmac.compare_digest, binds the token's client
     and tenant, and refuses a valid token presented for another client;
  3. a stale check-in (>7 days) contributes no passing fact.
"""
from __future__ import annotations

import datetime as _dt
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
for entry in (str(ROOT), str(ROOT / "backend")):
    if entry not in sys.path:
        sys.path.insert(0, entry)


# ---------------------------------------------------------------- 1. migration
def test_migration_chains_to_a_single_head():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    cfg = Config()
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    heads = ScriptDirectory.from_config(cfg).get_heads()
    assert len(heads) == 1, "expected exactly one Alembic head, got %s" % (heads,)


def test_migration_enables_rls_on_every_new_endpoint_table():
    path = ROOT / "backend/migrations/versions/d0e1f2a3b4c5_endpoint_agent.py"
    assert path.exists(), "the endpoint migration is missing"
    text = path.read_text()
    assert "ENABLE ROW LEVEL SECURITY" in text
    assert "app.current_tenant_id" in text
    block = text[text.index("ENDPOINT_TABLES = ["):]
    block = block[:block.index("]")]
    tables = set(re.findall(r'"([a-z_]+)"', block))
    assert tables == {"endpoint_devices", "endpoint_enrollment_tokens"}, tables


def test_both_endpoint_models_carry_tenant_id():
    from app import models_product as P

    for model in (P.EndpointDevice, P.EndpointEnrollmentToken):
        assert "tenant_id" in model.__table__.columns, model.__name__


# ------------------------------------------------------- 2. token authentication
def test_checkin_uses_constant_time_compare():
    source = (ROOT / "backend/app/routers/endpoints.py").read_text()
    assert "hmac.compare_digest" in source, "token comparison must be constant time"
    assert "hashlib.sha256" in source, "only the hash may be stored"
    # The tenant must be bound explicitly: a token request never runs get_principal.
    assert "set_tenant_context" in source


def test_token_stored_hashed_never_plaintext():
    from app import models_product as P

    columns = {c.name for c in P.EndpointEnrollmentToken.__table__.columns}
    assert "token_hash" in columns
    assert "token" not in columns, "the plaintext token must not be stored"


def test_checkin_refuses_a_token_for_another_client():
    source = (ROOT / "backend/app/routers/endpoints.py").read_text()
    assert "token_row.client_id" in source
    assert "!= str(client_id)" in source


def test_checkin_refuses_revoked_and_expired_tokens():
    source = (ROOT / "backend/app/routers/endpoints.py").read_text()
    assert "token_row.revoked" in source
    assert "expires_at" in source


def test_every_auth_failure_returns_the_same_message():
    """A probe must not learn WHY a token failed."""
    source = (ROOT / "backend/app/routers/endpoints.py").read_text()
    # Skip the definition itself; only CALL SITES matter.
    calls = re.findall(r'(?<!def )_auth_error\(([^)]*)\)', source)
    details = {e.strip() for e in calls if e.strip()}
    assert details <= {'"invalid enrollment token"'}, details


# --------------------------------------------------------- 3. staleness / facts
def test_stale_device_contributes_no_passing_fact():
    from compliance_os import collectors_identity as I

    now = _dt.datetime.now(_dt.timezone.utc)
    devices = [
        {"os_family": "macos", "disk_encrypted": True, "firewall_enabled": True,
         "edr_running": True, "screen_lock_seconds": 60,
         "last_checkin_at": (now - _dt.timedelta(hours=1)).isoformat()},
        # 30 days old: encrypted, but proves nothing today.
        {"os_family": "macos", "disk_encrypted": True, "firewall_enabled": True,
         "edr_running": True, "screen_lock_seconds": 60,
         "last_checkin_at": (now - _dt.timedelta(days=30)).isoformat()},
    ]
    obs = I.collect_endpoint_agent(devices=devices)
    devices_facts = obs.values["devices"]
    assert devices_facts["stale_count"] == 1
    assert devices_facts["total"] == 1, "only the fresh device may count"
    # One fresh, compliant device among one stale one is still 100% of what was observed --
    # but the stale one is EXCLUDED, not averaged in.
    assert devices_facts["encrypted_pct"] == 100.0


def test_unreadable_field_is_excluded_not_treated_as_passing():
    """A null fact must not pad the denominator into a pass."""
    from compliance_os import collectors_identity as I

    now = _dt.datetime.now(_dt.timezone.utc)
    devices = [
        {"os_family": "macos", "disk_encrypted": True, "edr_running": None,
         "last_checkin_at": (now - _dt.timedelta(hours=1)).isoformat()},
        {"os_family": "windows", "disk_encrypted": False, "edr_running": None,
         "last_checkin_at": (now - _dt.timedelta(hours=1)).isoformat()},
    ]
    facts = I.collect_endpoint_agent(devices=devices).values["devices"]
    assert facts["encrypted_pct"] == 50.0
    # edr was never read on either device, so there is no percentage at all.
    assert facts["edr_installed_pct"] is None


def test_no_devices_means_no_facts_rather_than_a_pass():
    from compliance_os import collectors_identity as I
    from compliance_os import checks as E

    obs = I.collect_endpoint_agent(devices=[])
    assert obs.errors, "an empty fleet must say so"
    facts = obs.values["devices"]
    assert facts["encrypted_pct"] is None
    outcomes = {r.check_id: r.outcome for r in E.evaluate_all(obs)}
    assert outcomes.get("MDM-01") != "PASS"


def test_mdm_fact_names_match_the_catalogue_exactly():
    """A renamed fact silently turns every MDM check UNKNOWN."""
    import yaml

    from compliance_os import collectors_identity as I

    catalogue = yaml.safe_load(
        (ROOT / "compliance_os/data/checks/mdm.yaml").read_text())
    produced = set(I.collect_endpoint_agent(devices=[]).values["devices"].keys())
    for check in catalogue["checks"]:
        field = str(check["field"])
        assert field.startswith("devices."), field
        name = field.split(".", 1)[1]
        assert name in produced, "%s is not produced by the endpoint collector" % field


def test_agent_script_is_standard_library_only():
    source = (ROOT / "scripts/kratossec-endpoint-agent.py").read_text()
    third_party = [line for line in source.splitlines()
                   if line.startswith("import ") or line.startswith("from ")]
    forbidden = ("requests", "urllib3", "psutil", "yaml")
    for line in third_party:
        for name in forbidden:
            assert name not in line, "agent must not depend on %s" % name
    assert "urllib.request" in source
