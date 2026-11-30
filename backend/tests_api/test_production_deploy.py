"""P0 deployment, secrets and perimeter blockers -- as executable contracts.

WHY THESE ARE TESTS AND NOT A CHECKLIST
Each finding here was a defect that no unit test could see, because each one lived in
the seam between a config file and the code that reads it:

  1. docker-compose.prod.yml said `postgresql+psycopg2://` while requirements.txt
     installs psycopg 3 (`psycopg[binary]`). Nothing imports psycopg2, so production
     died at engine creation and never served a request.
  2. The backend healthcheck probed `/health`, but the app registers `/api/health`.
     A perfectly healthy API answered 404, so `frontend` (which waits on
     `service_healthy`) was blocked forever.
  3. `.env.prod.example` shipped literal placeholder secrets. Compose's `${VAR:?}`
     only checks NON-EMPTY, so a copied example file started the stack with a
     published password, and `_fernet()` silently sha256-derived a key from it.
  4. Every API worker ran Alembic and fell back to create_all() on failure -- a DDL
     race with the one-shot `migrate` service, and a failed migration reported itself
     healthy.

So the tests below assert the COMPOSE FILE and the STARTUP BEHAVIOUR, using the real
files. A YAML assertion is the correct level for a deployment contract: it fails in CI
when someone edits compose, which is exactly when the bug would otherwise ship.
"""

from __future__ import annotations

import base64
import os
import pathlib
import sys

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "docker-compose.prod.yml"
ENV_EXAMPLE = ROOT / ".env.prod.example"


@pytest.fixture(scope="module")
def compose() -> dict:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- finding #1


def test_database_url_scheme_matches_the_installed_driver(compose):
    """`+psycopg2` with only psycopg 3 installed = ModuleNotFoundError at boot."""
    migrate_env = compose["services"]["migrate"]["environment"]
    url = migrate_env["DATABASE_URL"]
    assert "postgresql+psycopg://" in url, (
        "DATABASE_URL fallback must use the `postgresql+psycopg` dialect, which is what "
        "psycopg[binary]==3.2.3 in backend/requirements.txt provides. Got: %r" % url
    )
    assert "psycopg2" not in url, (
        "psycopg2 is not installed in this project; the scheme would fail at engine "
        "creation before the API serves a single request."
    )


def test_sqlalchemy_creates_a_valid_engine_from_the_compose_url(compose, monkeypatch):
    """Prove it against SQLAlchemy, not just against the string.

    create_engine() resolves the dialect eagerly, so a scheme with no matching driver
    raises here exactly as it would in the container. We do not connect: this asserts
    dialect resolution, which is the failure mode being fixed.
    """
    pytest.importorskip("psycopg", reason="production image installs psycopg 3 from backend/requirements.txt")
    from sqlalchemy import create_engine

    raw = compose["services"]["migrate"]["environment"]["DATABASE_URL"]
    # Remove the optional outer Compose override, then replace nested required values.
    if raw.startswith("${DATABASE_URL:-") and raw.endswith("}"):
        raw = raw[len("${DATABASE_URL:-"):-1]
    concrete = (raw.replace("${POSTGRES_USER:?set POSTGRES_USER}", "kratossec")
                   .replace("${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}", "pw")
                   .replace("${POSTGRES_DB:?set POSTGRES_DB}", "kratossec"))
    engine = create_engine(concrete, pool_pre_ping=True)
    try:
        assert engine.dialect.name == "postgresql"
        # The DBAPI module must resolve to psycopg (v3), not psycopg2.
        assert "psycopg" in type(engine.dialect).__module__ or engine.dialect.driver == "psycopg", (
            "dialect did not resolve to the psycopg 3 driver: %r" % engine.dialect.driver
        )
    finally:
        engine.dispose()


# ---------------------------------------------------------------- finding #2


def test_backend_healthcheck_uses_the_registered_route(compose):
    """The probe must hit /api/health, the only path the app actually registers."""
    probe = compose["services"]["backend"]["healthcheck"]["test"][1]
    assert "/api/health" in probe, (
        "backend healthcheck must probe /api/health; /health returns 404 on a healthy "
        "API and blocks every service waiting on service_healthy. Got: %r" % probe
    )
    assert "8000/health" not in probe, (
        "still probing the bare /health path"
    )


def test_healthcheck_route_matches_the_app_route():
    """Cross-check the compose probe against the real FastAPI route table."""
    backend = ROOT / "backend"
    if str(backend) not in sys.path:
        sys.path.insert(0, str(backend))
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from app.main import app

    paths = {getattr(r, "path", "") for r in app.routes}
    assert "/api/health" in paths, (
        "compose probes /api/health, so the app must actually register it. "
        "Registered health-like paths: %r" % sorted(p for p in paths if "health" in p)
    )
    assert "/health" not in paths, (
        "the bare /health route exists, which would make the old probe work by "
        "accident and hide the real ordering bug"
    )


def test_forwarded_allow_ips_is_not_a_wildcard(compose):
    """Trusting every source IP lets any client spoof X-Forwarded-For."""
    command = compose["services"]["backend"]["command"]
    assert '--forwarded-allow-ips="*"' not in command
    assert "--forwarded-allow-ips='*'" not in command
    assert "CADDY_INTERNAL_IP" in command, (
        "forwarded-allow-ips must trust the actual Caddy container address: %r" % command
    )
    assert "172.29.250.10" in command, (
        "the default trusted proxy address must match Caddy's static address"
    )
    caddy_network = compose["services"]["caddy"]["networks"]["internal"]
    assert caddy_network["ipv4_address"] == "${CADDY_INTERNAL_IP:-172.29.250.10}"
    assert compose["networks"]["internal"]["ipam"]["config"][0]["subnet"] == "${COMPOSE_NETWORK_SUBNET:-172.29.250.0/24}"


# ---------------------------------------------------------------- finding #3

SECRET_KEYS = ("POSTGRES_PASSWORD", "REDIS_PASSWORD",
               "COMPLIANCE_JWT_SECRET", "COMPLIANCE_SECRET_KEY")


def test_env_example_ships_no_secret_values():
    """Every secret must be blank so `${VAR:?}` actually refuses to start."""
    text = ENV_EXAMPLE.read_text(encoding="utf-8")
    offenders = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        if key.strip() in SECRET_KEYS and value.strip():
            offenders.append("%s=%s" % (key.strip(), value.strip()[:40]))
    assert not offenders, (
        "A placeholder value satisfies Compose's ${VAR:?} guard, so the stack starts "
        "with a published secret. These must be empty: %r" % offenders
    )


def test_env_example_has_no_known_placeholder_markers():
    text = ENV_EXAMPLE.read_text(encoding="utf-8").lower()
    for marker in ("required_change_me", "required_", "changeme", "placeholder"):
        # Comments explain the rule and may name the markers; only unambiguous
        # assignments matter, and those are covered by the blank-value test above.
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("#") or "=" not in s:
                continue
            if marker in s.split("=", 1)[1]:
                pytest.fail("placeholder marker %r used as a value: %r" % (marker, s[:80]))


def test_validate_production_secrets_rejects_placeholders(monkeypatch):
    """The exact values .env.prod.example used to ship must be refused."""
    from app import security

    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_SECRET_KEY", "REQUIRED_change_me_urlsafe_base64_32_bytes")
    monkeypatch.setenv("COMPLIANCE_JWT_SECRET", "REQUIRED_change_me_use_a_48char_random_value")
    with pytest.raises(RuntimeError) as exc:
        security.validate_production_secrets()
    message = str(exc.value)
    assert "COMPLIANCE_SECRET_KEY" in message
    assert "placeholder" in message.lower()


def test_validate_production_secrets_rejects_malformed_fernet_key(monkeypatch):
    """A key of the wrong length or encoding must fail, not be sha256-derived."""
    from app import security

    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_JWT_SECRET", "x" * 48)

    for bad in ("short", "x" * 43, "y" * 45,
                # 44 chars but not base64-decodable to 32 bytes
                "!" * 44):
        monkeypatch.setenv("COMPLIANCE_SECRET_KEY", bad)
        with pytest.raises(RuntimeError):
            security.validate_production_secrets()


def test_validate_production_secrets_accepts_a_real_key(monkeypatch):
    from app import security

    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_JWT_SECRET", "k" * 48)
    monkeypatch.setenv(
        "COMPLIANCE_SECRET_KEY",
        base64.urlsafe_b64encode(os.urandom(32)).decode(),
    )
    security.validate_production_secrets()  # must not raise


def test_validate_is_a_noop_outside_production(monkeypatch):
    """A laptop and the test suite must not need a key ceremony."""
    from app import security

    monkeypatch.delenv("COMPLIANCE_ENV", raising=False)
    monkeypatch.setenv("COMPLIANCE_SECRET_KEY", "REQUIRED_change_me")
    monkeypatch.setenv("COMPLIANCE_JWT_SECRET", "short")
    security.validate_production_secrets()  # must not raise


def test_fernet_refuses_the_sha256_fallback_in_production(monkeypatch):
    """The deterministic fallback must be gone in production only."""
    from app import security

    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_SECRET_KEY", "a-not-valid-fernet-key")
    with pytest.raises(security.AuthError) as exc:
        security._fernet()
    assert "sha256" in str(exc.value).lower() or "valid fernet" in str(exc.value).lower()


def test_fernet_keeps_the_development_fallback(monkeypatch):
    """Existing local data must keep decrypting after an upgrade."""
    from app import security

    monkeypatch.delenv("COMPLIANCE_ENV", raising=False)
    monkeypatch.setenv("COMPLIANCE_SECRET_KEY", "a-not-valid-fernet-key")
    cipher = security._fernet()  # must not raise in dev
    token = cipher.encrypt(b"payload")
    assert cipher.decrypt(token) == b"payload"


# ---------------------------------------------------------------- finding #4


def test_auto_migrate_false_on_every_long_running_service(compose):
    """Only the one-shot migrate service may touch DDL."""
    for service in ("backend", "worker", "beat"):
        env = compose["services"][service]["environment"]
        assert str(env.get("COMPLIANCE_AUTO_MIGRATE")).lower() == "false", (
            "%s must not run schema automation; two workers plus migrate is a DDL "
            "race and the create_all() fallback masks a failed migration. Got %r"
            % (service, env.get("COMPLIANCE_AUTO_MIGRATE"))
        )


def test_migrate_service_is_the_only_auto_migrator(compose):
    env = compose["services"]["migrate"]["environment"]
    assert str(env.get("COMPLIANCE_AUTO_MIGRATE")).lower() == "true"
    # It must still inherit the shared secrets, or it cannot connect.
    assert env.get("DATABASE_URL")


def test_auto_migrate_flag_is_honoured_by_the_app(monkeypatch):
    from app import main

    monkeypatch.setenv("COMPLIANCE_AUTO_MIGRATE", "false")
    assert main._auto_migrate_enabled() is False
    monkeypatch.setenv("COMPLIANCE_AUTO_MIGRATE", "0")
    assert main._auto_migrate_enabled() is False
    monkeypatch.setenv("COMPLIANCE_AUTO_MIGRATE", "true")
    assert main._auto_migrate_enabled() is True
    monkeypatch.delenv("COMPLIANCE_AUTO_MIGRATE", raising=False)
    assert main._auto_migrate_enabled() is True, "unset preserves dev/TestClient behaviour"


def test_production_migration_failure_raises_instead_of_falling_back(monkeypatch):
    """A failed migration must fail the deploy, not create_all() a half schema."""
    from app import main

    monkeypatch.setenv("COMPLIANCE_ENV", "production")

    def boom(*a, **k):
        raise RuntimeError("simulated migration failure")

    # Force the alembic branch to be taken and to fail.
    monkeypatch.setattr(main.os.path, "isfile", lambda p: True)
    import alembic.command as cmd
    monkeypatch.setattr(cmd, "upgrade", boom)

    called = {"init_db": False}
    monkeypatch.setattr(main, "init_db", lambda: called.__setitem__("init_db", True))

    with pytest.raises(RuntimeError) as exc:
        main._apply_schema()
    assert "refusing to start" in str(exc.value).lower()
    assert called["init_db"] is False, (
        "create_all() ran after a failed migration in production -- that is the "
        "silent-half-schema bug this test exists for"
    )


# ---------------------------------------------------------------- finding #11


def test_shared_data_volume_on_all_three_services(compose):
    """A feed the worker downloads must be visible to the API and to beat."""
    assert "appdata" in compose["volumes"], "appdata volume must be declared"
    for service in ("backend", "worker", "beat"):
        volumes = compose["services"][service].get("volumes", [])
        assert any(v.startswith("appdata:/var/lib/kratossec/data") for v in volumes), (
            "%s must mount the shared data volume; got %r" % (service, volumes)
        )
        env = compose["services"][service]["environment"]
        assert env.get("COMPLIANCE_DATA_DIR") == "/var/lib/kratossec/data", (
            "%s must point at the mounted directory; got %r"
            % (service, env.get("COMPLIANCE_DATA_DIR"))
        )


def test_state_dir_and_data_dir_are_distinct_mounts(monkeypatch, tmp_path):
    """Conflating the two is how a feed ends up where the API cannot read it."""
    from app import security

    state = tmp_path / "state"
    data = tmp_path / "data"
    monkeypatch.setenv("COMPLIANCE_STATE_DIR", str(state))
    monkeypatch.setenv("COMPLIANCE_DATA_DIR", str(data))
    # Same isolation as above: a per-feed override left in the environment by another
    # test module would mask the DATA_DIR default this test pins.
    monkeypatch.delenv("COMPLIANCE_CVE_STORE", raising=False)

    assert security._state_dir() == str(state), (
        "the credential key must stay in the host-local state volume; putting it on a "
        "shared feed volume would spread one encryption key across hosts"
    )
    # The CVE-feed half of this assertion is gone with the feed itself; the credential-key
    # half is what still protects customer data, and it remains asserted above.


def test_production_compose_requires_public_origin_and_smtp(compose):
    env = compose["services"]["backend"]["environment"]
    assert env["COMPLIANCE_PUBLIC_URL"] == "${COMPLIANCE_PUBLIC_URL:?set COMPLIANCE_PUBLIC_URL to your public HTTPS origin}"
    assert env["COMPLIANCE_SMTP_HOST"] == "${COMPLIANCE_SMTP_HOST:?set COMPLIANCE_SMTP_HOST to a transactional SMTP relay}"
    assert env["COMPLIANCE_SMTP_FROM"] == "${COMPLIANCE_SMTP_FROM:?set COMPLIANCE_SMTP_FROM to a verified sender address}"
    assert env["COMPLIANCE_SMTP_TIMEOUT"] == "${COMPLIANCE_SMTP_TIMEOUT:-15}"


def test_production_proxy_has_scan_timeout_and_keepalive_ordering():
    caddy = (ROOT / "Caddyfile.prod").read_text(encoding="utf-8")
    compose = COMPOSE.read_text(encoding="utf-8")
    assert "response_header_timeout 660s" in caddy
    assert "keepalive 60s" in caddy
    assert "--timeout-keep-alive 75" in compose
    assert "--timeout-graceful-shutdown 690" in compose
    assert "stop_grace_period: 12m" in compose



def test_backend_receives_issuer_and_billing_configuration(compose):
    """Host .env values must be forwarded explicitly to the API container."""
    env = compose["services"]["backend"]["environment"]
    expected = {
        "COMPANY_NAME", "COMPANY_ICE", "COMPANY_RC", "COMPANY_IF",
        "COMPANY_ADDRESS", "COMPANY_BANK_NAME", "COMPANY_RIB", "COMPANY_IBAN",
        "COMPANY_SWIFT", "BILLING_PROVIDER", "BILLING_TVA_BPS",
        "BILLING_INVOICE_DUE_DAYS", "BILLING_MAD_PER_EUR", "BILLING_MAD_PER_USD",
        "HOSTING_REGION", "STRIPE_SECRET_KEY", "STRIPE_LIVE_READY",
        "STRIPE_WEBHOOK_SECRET", "STRIPE_CURRENCY", "STRIPE_PORTAL_RETURN_URL",
        "STRIPE_ALLOWED_REDIRECT_HOSTS", "STRIPE_WEBHOOK_TOLERANCE_SECONDS",
        "COMPLIANCE_PUBLIC_ORIGIN",
    }
    missing = sorted(expected - set(env))
    assert not missing, (
        "These values are present in .env.prod.example / consumed by billing, but "
        "were not forwarded to the backend container: %r" % missing
    )
    assert env["BILLING_PROVIDER"] == "${BILLING_PROVIDER:-virement}"
    assert env["STRIPE_LIVE_READY"] == "${STRIPE_LIVE_READY:-0}"


def test_frontend_receives_only_server_side_public_legal_identity(compose):
    """SSR legal identity values reach Next at runtime without exposing secrets."""
    env = compose["services"]["frontend"]["environment"]
    expected = {
        "COMPANY_NAME", "LEGAL_REGISTERED_NAME", "COMPANY_LEGAL_FORM",
        "LEGAL_LEGAL_FORM", "COMPANY_CAPITAL_MAD", "LEGAL_SHARE_CAPITAL_MAD",
        "COMPANY_RC", "COMPANY_RC_CITY", "COMPANY_CITY", "COMPANY_ICE",
        "COMPANY_IF", "COMPANY_ADDRESS", "PUBLISHER_NAME", "PUBLISHER_CONTACT",
        "DPO_EMAIL", "COMPANY_HOSTING_PROVIDER", "HOSTING_PROVIDER",
        "COMPANY_HOSTING_ADDRESS", "HOSTING_REGION",
    }
    missing = sorted(expected - set(env))
    assert not missing, "Next runtime is missing legal identity values: %r" % missing
    forbidden = {
        "STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "COMPLIANCE_SMTP_PASSWORD",
        "COMPLIANCE_JWT_SECRET", "COMPLIANCE_SECRET_KEY", "COMPANY_RIB",
        "COMPANY_IBAN", "COMPANY_SWIFT",
    }
    assert not (forbidden & set(env)), (
        "Private backend/bank credentials must not be injected into the frontend: %r"
        % sorted(forbidden & set(env))
    )
    assert env["BACKEND_ORIGIN"] == "http://backend:8000"
