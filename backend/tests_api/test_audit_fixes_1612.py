"""Regression tests for the 16.1.2 audit cycle (FIND-01…07 + AUDIT-01…06).

Each test fails against the 16.1.1 code, which is what makes it a regression test rather than
a description of current behaviour. Where a finding was about an *absence* (no RLS policy, no
replay table) the test asserts the mechanism exists and is wired, because "the bug is not
present" is not observable on its own.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


# ─────────────────────────────────────── AUDIT-01: SSRF in SSO outbound fetches
def test_sso_url_validation_rejects_internal_addresses():
    """A tenant-supplied SSO URL must not resolve into the private network.

    Before: `validate_https_url` only parsed syntax, so `http://127.0.0.1:8000` and
    `https://169.254.169.254` passed -- and the server fetched them before any login.
    """
    from app import sso

    # Cloud metadata (link-local) -- the highest-value SSRF target.
    with pytest.raises(sso.SsoError):
        sso.validate_https_url("http://169.254.169.254/latest/meta-data/")

    # Loopback with a non-localhost spelling, in production mode (no local allowance).
    with pytest.raises(sso.SsoError):
        sso.validate_https_url("https://127.0.0.1:8000/api/health", allow_http_localhost=False)

    # RFC1918.
    with pytest.raises(sso.SsoError):
        sso.validate_https_url("https://10.0.0.5/", allow_http_localhost=False)


def test_sso_url_validation_still_allows_a_public_host():
    """The gate must not break ordinary IdPs."""
    from app import sso

    assert sso.validate_https_url("https://accounts.google.com/.well-known/openid-configuration")
    # A local IdP in development is still possible (the documented workflow).
    assert sso.validate_https_url("http://localhost:9000/jwks")


def test_sso_outbound_calls_use_the_pinned_fetcher():
    """No raw `urlopen` may remain: it resolves DNS a second time (rebinding window)."""
    source = (ROOT / "backend/app/routers/sso_api.py").read_text()
    assert "urlopen" not in source, "SSO must fetch through sso.fetch_json/fetch_json_form"
    assert "sso.fetch_json" in source


# ────────────────────────────── AUDIT-02: shared throttle bucket behind a proxy
def test_trust_request_throttle_is_proxy_aware():
    """The public intake must key on the real caller, not on the proxy's own address."""
    source = (ROOT / "backend/app/routers/trust_requests.py").read_text()
    assert "from .auth import _client_ip" in source


# ──────────────────────────────── AUDIT-03: SAML assertion replay is persisted
def test_saml_assertion_replay_model_exists_and_is_wired():
    from app import models_identity

    assert hasattr(models_identity, "SamlAssertionReplay")
    constraints = {c.name for c in models_identity.SamlAssertionReplay.__table__.constraints}
    assert "uq_saml_assertion_tenant_id" in constraints

    source = (ROOT / "backend/app/routers/sso_api.py").read_text()
    assert "SamlAssertionReplay(" in source
    assert "assertion_already_used" in source


# ──────────────────────────────── AUDIT-04: restore works on managed PostgreSQL
@pytest.mark.parametrize("script", ["restore.sh", "restore-drill.sh"])
def test_restore_scripts_support_managed_postgres(script):
    """Hardcoding `docker compose exec postgres` broke Azure restores entirely."""
    source = (ROOT / "scripts" / script).read_text()
    assert "BACKUP_DATABASE_URL" in source
    assert "MANAGED_DB_URL" in source


# ──────────────────────────── AUDIT-05: retired CVE feed residuals
def test_beat_schedule_has_no_retired_intel_jobs():
    """The CVE catalogue UI is gone, so nothing may still sync its feeds nightly."""
    import os
    import sys

    os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
    if str(ROOT / "backend") not in sys.path:
        sys.path.insert(0, str(ROOT / "backend"))
    from app import worker

    jobs = set(worker.celery.conf.beat_schedule)
    assert not {j for j in jobs if "sync-" in j or "intel" in j}
    # The jobs that still matter must remain scheduled.
    assert {"sweep-monitors", "verify-ledger", "drain-notification-outbox"} <= jobs


def test_retired_cve_modules_are_gone():
    for rel in ("compliance_os/cve.py", "compliance_os/epss.py",
                "compliance_os/epss_history.py", "compliance_os/exploitdb.py",
                "compliance_os/data/cve/cves.json", "scripts/enrich_cve_catalogue.py"):
        assert not (ROOT / rel).exists(), "%s should have been removed" % rel
    # The generic scanner it must NOT remove is still present.
    assert (ROOT / "compliance_os/vuln_engine.py").exists()
    assert (ROOT / "compliance_os/data/vuln_templates").is_dir()


def test_both_packagers_write_to_the_same_directory():
    """They wrote to release/ and release/v161/, so an operator could publish a stale zip."""
    build = (ROOT / "scripts/build_release_v16.py").read_text()
    package = (ROOT / "scripts/package_release.py").read_text()
    assert 'ROOT / "release" / "v161"' in build
    assert 'ROOT / "release" / "v161"' in package


# ──────────────────────────── AUDIT-06: dev Caddyfile baseline headers
def test_dev_caddyfile_has_baseline_security_headers():
    """compose.yaml mounts Caddyfile, not Caddyfile.prod -- the default stack shipped bare."""
    source = (ROOT / "Caddyfile").read_text()
    for header in ("X-Content-Type-Options", "X-Frame-Options",
                   "Referrer-Policy", "Permissions-Policy", "Content-Security-Policy"):
        assert header in source, "%s missing from the default Caddyfile" % header


# ───────────────────────────── FIND-01: enumeration and timing oracle
def test_discovery_hint_is_keyed_on_the_address_only():
    """Keyed on (ip, email), one caller probing N addresses got N hints."""
    source = (ROOT / "backend/app/routers/auth.py").read_text()
    assert 'key = "%s|%s" % (ip' not in source
    assert 'key = (email or "").strip().lower()' in source


def test_login_spends_hashing_time_for_an_unknown_account():
    """An unknown address returned in ~2 ms versus ~200 ms for a real one."""
    source = (ROOT / "backend/app/routers/auth.py").read_text()
    assert "_burn_password_time(body.password)" in source


def test_unknown_account_and_wrong_password_are_indistinguishable_by_default():
    """After the one-time hint, both failures carry the identical header set."""
    from app.routers import auth as auth_router

    ip = "203.0.113.%d" % (uuid.uuid4().int % 200)
    email = "enum-%s@example.com" % uuid.uuid4().hex[:8]
    first = auth_router._rejection_headers("unknown_account", email, True)
    repeat = auth_router._rejection_headers("wrong_password", email, False)
    assert repeat == {"X-Auth-Error": "invalid_credentials"}
    assert first["X-Auth-Discovery"] == "1"
    assert "X-Auth-Factor" not in first


# ───────────────────────────── FIND-04: avatar deletion crashed
def test_delete_avatar_calls_the_real_storage_api():
    """`storage.delete` does not exist at module level; the API is `delete_artifact`."""
    source = (ROOT / "backend/app/routers/users.py").read_text()
    assert "storage.delete_artifact(previous)" in source
    assert "storage.delete(previous)" not in source


# ───────────────────────────── FIND-05: abandoned TOTP re-enrolment disabled MFA
def test_totp_setup_does_not_disable_the_live_factor():
    """Setup wrote `totp_enabled = False` immediately, so closing the wizard dropped MFA."""
    source = (ROOT / "backend/app/routers/auth.py").read_text()
    setup = source[source.index("def totp_setup("):source.index("def totp_verify(")]
    assert "totp_pending_secret" in setup
    # Strip comments so the explanatory prose cannot satisfy or break the assertion.
    code = chr(10).join(l for l in setup.splitlines() if not l.lstrip().startswith(chr(35)))
    assert "user.totp_enabled = False" not in code
    assert "user.totp_secret =" not in code, "setup must not overwrite the live secret"


def test_totp_verify_records_the_counter():
    """Without the counter the enrolment code stayed replayable inside the skew window."""
    source = (ROOT / "backend/app/routers/auth.py").read_text()
    verify = source[source.index("def totp_verify("):source.index("def totp_disable(")]
    assert "verify_totp_once" in verify
    assert "totp_last_counter" in verify


# ───────────────────────────── FIND-06: PostgreSQL RLS
def test_rls_migration_covers_every_tenant_table():
    """A tenant table without a policy is a table the ORM alone has to protect."""
    sys_path_added = False
    import sys

    if str(ROOT / "backend") not in sys.path:
        sys.path.insert(0, str(ROOT / "backend"))
        sys_path_added = True

    from app.db import Base, register_all_models

    register_all_models()
    modelled = {t.name for t in Base.metadata.sorted_tables if "tenant_id" in t.columns}

    # Scan EVERY migration that installs RLS, not only the first one. The original test read
    # just `b7c8d9e0f1a2`, so a table added by a later migration (endpoint_devices,
    # endpoint_enrollment_tokens) escaped the gate entirely -- the test passed while the new
    # tables had no policy. Reading all of them makes the assertion mean what it says.
    covered = set()
    for path in (ROOT / "backend/migrations/versions").glob("*.py"):
        text = path.read_text()
        if "ENABLE ROW LEVEL SECURITY" not in text and "ROW LEVEL SECURITY" not in text:
            continue
        for marker in ("TENANT_TABLES = [", "ENDPOINT_TABLES = ["):
            if marker in text:
                block = text[text.index(marker):]
                block = block[:block.index("]")]
                covered |= set(re.findall(r'"([a-z_]+)"', block))

    assert covered, "no RLS migration was found at all"
    missing = sorted(modelled - covered)
    assert not missing, "tenant tables with no RLS policy: %s" % missing


def test_rls_is_enabled_for_the_request_tenant():
    """The policy is useless unless the session tells it which tenant it is."""
    deps = (ROOT / "backend/app/deps.py").read_text()
    db = (ROOT / "backend/app/db.py").read_text()
    assert "set_tenant_context" in deps
    assert "set_config('app.current_tenant_id'" in db
