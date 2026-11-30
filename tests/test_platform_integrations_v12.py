import hashlib
import hmac
import json

from backend.app import mailer, throttle
from compliance_os import webhook_delivery


def test_production_mailer_never_reports_log_sink_as_delivery(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.delenv("COMPLIANCE_SMTP_HOST", raising=False)
    assert mailer.transport_name() == "unconfigured"
    assert mailer.is_configured() is False
    try:
        mailer.send("ops@example.test", "subject", "body")
    except mailer.MailError as exc:
        assert "not configured" in str(exc)
    else:
        raise AssertionError("production mail must not silently use the log transport")


def test_trust_intake_throttle_uses_shared_store_or_dev_fallback(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_ENV", "development")
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("COMPLIANCE_THROTTLE_REDIS_URL", raising=False)
    throttle.reset_redis_cache()
    throttle._trust_local.clear()
    assert throttle.consume_trust_request("tenant|slug|192.0.2.10", 1, 60) == 0
    assert throttle.consume_trust_request("tenant|slug|192.0.2.10", 1, 60) >= 1
    throttle.reset_redis_cache()


def test_production_trust_intake_fails_closed_without_redis(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("COMPLIANCE_THROTTLE_REDIS_URL", raising=False)
    throttle.reset_redis_cache()
    try:
        throttle.consume_trust_request("tenant|slug|192.0.2.11", 20, 900)
    except throttle.ThrottleUnavailable:
        pass
    else:
        raise AssertionError("production Trust Center throttle must fail closed")
    finally:
        monkeypatch.setenv("COMPLIANCE_ENV", "development")
        throttle.reset_redis_cache()


def test_outbound_webhook_signature_is_tenant_scoped_and_verifiable(monkeypatch):
    captured = {}
    monkeypatch.setattr(webhook_delivery.ssrf, "resolve_and_validate", lambda host, port: ["203.0.113.10"])

    def fake_post(host, ip, port, path, body, timeout, headers=None):
        captured.update(headers or {})
        captured["body"] = body
        return 204, b""

    monkeypatch.setattr(webhook_delivery, "_pinned_post", fake_post)
    result = webhook_delivery.deliver(
        "https://hooks.example.test/events", {"id": "evt-1", "type": "scan.completed"},
        signing_secret="s" * 40, tenant_id="tenant-A",
    )
    assert result["ok"] is True
    timestamp = captured["X-Kratos-Timestamp"]
    body = captured["body"]
    tenant_key = hmac.new(b"s" * 40, b"tenant-A", hashlib.sha256).digest()
    expected = hmac.new(tenant_key, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    assert captured["X-Kratos-Signature"] == "sha256=" + expected
    other_key = hmac.new(b"s" * 40, b"tenant-B", hashlib.sha256).digest()
    assert hmac.new(other_key, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest() != expected
    assert json.loads(body)["id"] == "evt-1"


def test_compose_supports_local_and_managed_database_profiles():
    from pathlib import Path
    import yaml

    compose = yaml.safe_load(Path("docker-compose.prod.yml").read_text())
    services = compose["services"]
    assert services["postgres"]["profiles"] == ["local-infra"]
    assert "profiles" not in services["redis-broker"]
    assert services["redis-cache"]["profiles"] == ["local-infra"]
    assert services["migrate"]["depends_on"]["postgres"]["required"] is False
    assert "${DATABASE_URL:-" in compose["x-backend-env"]["DATABASE_URL"]
    assert "${REDIS_URL:-" in compose["x-backend-env"]["REDIS_URL"]


def test_release_packager_excludes_terraform_state_and_local_credentials():
    from scripts.build_release import is_excluded_file, is_excluded_dir

    assert is_excluded_dir(".terraform")
    for name in ("terraform.tfvars", "backend.hcl", "tfplan", "terraform.tfstate", "terraform.tfstate.backup"):
        assert is_excluded_file(name), name
    assert not is_excluded_file("terraform.tfvars.example")
    assert not is_excluded_file("backend.hcl.example")


def test_deployment_validator_checks_doppler_and_optional_provider_contracts():
    from scripts.validate_deployment import read_config, validate

    config = read_config({
        "DOPPLER_PROJECT": "kratossec",
        "COMPLIANCE_SMTP_HOST": "smtp.example.test",
        "COMPLIANCE_OUTBOUND_WEBHOOK_SECRET": "short",
        "TESTMAIL_APIKEY": "test-key",
        "DATABASE_URL": "postgresql+psycopg://db/private",
    })
    report = validate(config, staging=True)
    keys = {finding.key for finding in report.errors}
    assert "DOPPLER_PROJECT/DOPPLER_CONFIG" in keys
    assert "COMPLIANCE_SMTP_FROM" in keys
    assert "COMPLIANCE_OUTBOUND_WEBHOOK_SECRET" in keys
    assert "TESTMAIL_APIKEY/TESTMAIL_NAMESPACE" in keys
    assert "DATABASE_URL/REDIS_URL/COMPLIANCE_THROTTLE_REDIS_URL" in keys


def test_outbox_fanout_delivers_signed_webhook_and_in_app_notification(monkeypatch):
    from types import SimpleNamespace
    from backend.app import notify_delivery

    user = SimpleNamespace(id="u1", email="admin@example.test")
    channel = SimpleNamespace(channel="webhook", target="https://hooks.example.test/events")

    class Result:
        def __init__(self, rows): self.rows = rows
        def scalars(self): return self
        def all(self): return self.rows

    class DB:
        def execute(self, query):
            entity = query.column_descriptions[0]["entity"]
            return Result([user] if entity.__name__ == "User" else [channel])

    monkeypatch.setattr(notify_delivery.mailer, "is_configured", lambda: False)
    delivered = {}
    monkeypatch.setattr(notify_delivery.webhook_delivery, "deliver",
                        lambda url, payload, **kw: delivered.update(url=url, payload=payload, **kw) or {"ok": True})
    notifications = []
    monkeypatch.setattr(notify_delivery, "notify_user", lambda *a, **kw: notifications.append(kw))
    monkeypatch.setenv("COMPLIANCE_OUTBOUND_WEBHOOK_SECRET", "z" * 40)
    row = SimpleNamespace(id="outbox-1", tenant_id="tenant-1", client_id="client-1",
                          kind="scan_completed", created_at=None)
    notify_delivery.deliver_outbox(DB(), row, {"title": "Scan complete", "message": "Findings: 1"})
    assert delivered["tenant_id"] == "tenant-1"
    assert delivered["signing_secret"] == "z" * 40
    assert delivered["payload"]["id"] == "outbox-1"
    assert notifications[0]["user_id"] == "u1"


def test_outbox_webhook_failure_raises_for_retry_before_in_app_success(monkeypatch):
    from types import SimpleNamespace
    from backend.app import notify_delivery

    user = SimpleNamespace(id="u1", email="admin@example.test")
    channel = SimpleNamespace(channel="webhook", target="https://hooks.example.test/events")
    class Result:
        def __init__(self, rows): self.rows = rows
        def scalars(self): return self
        def all(self): return self.rows
    class DB:
        def execute(self, query):
            entity = query.column_descriptions[0]["entity"]
            return Result([user] if entity.__name__ == "User" else [channel])
    monkeypatch.setattr(notify_delivery.mailer, "is_configured", lambda: False)
    monkeypatch.setattr(notify_delivery.webhook_delivery, "deliver", lambda *a, **kw: {"ok": False, "error": "503"})
    notifications = []
    monkeypatch.setattr(notify_delivery, "notify_user", lambda *a, **kw: notifications.append(kw))
    monkeypatch.setenv("COMPLIANCE_OUTBOUND_WEBHOOK_SECRET", "z" * 40)
    row = SimpleNamespace(id="outbox-2", tenant_id="tenant-1", client_id="client-1",
                          kind="scan_completed", created_at=None)
    try:
        notify_delivery.deliver_outbox(DB(), row, {})
    except RuntimeError as exc:
        assert "delivery failed" in str(exc)
    else:
        raise AssertionError("failed webhook must enter the outbox retry path")
    assert notifications == []


def test_system_integrations_api_reports_missing_secrets_without_exposing_them(monkeypatch):
    from types import SimpleNamespace
    from backend.app.routers.monitoring import system_integrations

    secret = "not-for-response-" + "x" * 40
    monkeypatch.setenv("COMPLIANCE_OUTBOUND_WEBHOOK_SECRET", secret)
    monkeypatch.setenv("SENTRY_DSN", "https://public@example.ingest.sentry.io/123")
    monkeypatch.delenv("COMPLIANCE_SMTP_HOST", raising=False)
    monkeypatch.delenv("TESTMAIL_APIKEY", raising=False)
    monkeypatch.delenv("TESTMAIL_NAMESPACE", raising=False)
    principal = SimpleNamespace(user=SimpleNamespace(role="admin"))
    result = system_integrations(principal)
    rendered = repr(result)
    assert secret not in rendered
    states = {item["id"]: item["status"] for item in result["integrations"]}
    assert states["webhooks"] == "configured"
    assert states["smtp"] == "missing"
    assert states["testmail"] == "missing"


def test_azure_managed_redis_uses_tls_and_refreshing_entra_provider(monkeypatch):
    import sys
    import types
    from backend.app import throttle

    captured = {}
    class FakeRedisClient:
        def __init__(self, **kwargs): captured.update(kwargs)
        def ping(self): return True

    fake_redis = types.ModuleType("redis")
    fake_redis.Redis = FakeRedisClient
    fake_provider_module = types.ModuleType("redis_entraid.cred_provider")
    fake_provider_module.create_from_default_azure_credential = lambda scopes: ("provider", scopes)
    fake_package = types.ModuleType("redis_entraid")
    fake_package.__path__ = []
    monkeypatch.setitem(sys.modules, "redis", fake_redis)
    monkeypatch.setitem(sys.modules, "redis_entraid", fake_package)
    monkeypatch.setitem(sys.modules, "redis_entraid.cred_provider", fake_provider_module)
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("AZURE_REDIS_ENTRA_ENABLED", "true")
    monkeypatch.setenv("COMPLIANCE_THROTTLE_REDIS_URL", "rediss://cache.westeurope.redis.azure.net:10000/0")
    throttle.reset_redis_cache()
    client = throttle._redis()
    assert client is not None
    assert captured["host"] == "cache.westeurope.redis.azure.net"
    assert captured["port"] == 10000
    assert captured["ssl"] is True
    assert captured["credential_provider"] == ("provider", ("https://redis.azure.com/.default",))
    monkeypatch.setenv("COMPLIANCE_ENV", "development")
    monkeypatch.setenv("AZURE_REDIS_ENTRA_ENABLED", "false")
    monkeypatch.delenv("COMPLIANCE_THROTTLE_REDIS_URL", raising=False)
    throttle.reset_redis_cache()


def test_production_readiness_fails_closed_without_verification_mail(monkeypatch):
    from backend.app.health import check_mail

    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.delenv("COMPLIANCE_SMTP_HOST", raising=False)
    monkeypatch.delenv("COMPLIANCE_SMTP_FROM", raising=False)

    state = check_mail()
    assert state["ok"] is False
    assert state["configured"] is False
    assert state["transport"] == "unconfigured"
    assert "COMPLIANCE_SMTP_HOST" in state["detail"]


def test_production_readiness_requires_a_real_sender_address(monkeypatch):
    from backend.app.health import check_mail

    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("COMPLIANCE_SMTP_FROM", "KratoSsec <no-reply@localhost>")

    state = check_mail()
    assert state["ok"] is False
    assert state["configured"] is True
    assert "COMPLIANCE_SMTP_FROM" in state["detail"]


def test_production_readiness_rejects_insecure_smtp_and_non_https_public_url(monkeypatch):
    from backend.app.health import check_mail

    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_SMTP_HOST", "smtp.kratossec.ma")
    monkeypatch.setenv("COMPLIANCE_SMTP_PORT", "587")
    monkeypatch.setenv("COMPLIANCE_SMTP_FROM", "KratoSsec <no-reply@kratossec.ma>")
    monkeypatch.setenv("COMPLIANCE_SMTP_TLS", "false")
    monkeypatch.setenv("COMPLIANCE_SMTP_SSL", "false")
    monkeypatch.setenv("COMPLIANCE_PUBLIC_URL", "http://kratossec.ma")
    monkeypatch.setenv("PUBLIC_DOMAIN", "kratossec.ma")

    state = check_mail()
    assert state["ok"] is False
    assert "COMPLIANCE_PUBLIC_URL" in state["invalid_configuration"]
    assert "COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL" in state["invalid_configuration"]


def test_production_readiness_accepts_valid_smtp_configuration_without_claiming_delivery(monkeypatch):
    from backend.app.health import check_mail

    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_SMTP_HOST", "smtp.kratossec.ma")
    monkeypatch.setenv("COMPLIANCE_SMTP_PORT", "587")
    monkeypatch.setenv("COMPLIANCE_SMTP_FROM", "KratoSsec <no-reply@kratossec.ma>")
    monkeypatch.setenv("COMPLIANCE_SMTP_TLS", "true")
    monkeypatch.setenv("COMPLIANCE_SMTP_SSL", "false")
    monkeypatch.setenv("COMPLIANCE_SMTP_TIMEOUT", "15")
    monkeypatch.setenv("COMPLIANCE_PUBLIC_URL", "https://kratossec.ma")
    monkeypatch.setenv("PUBLIC_DOMAIN", "kratossec.ma")

    state = check_mail()
    assert state["ok"] is True
    assert state["configured"] is True
    assert "verify delivery" in state["detail"]


def test_production_readiness_rejects_smtp_port_handshake_mismatch(monkeypatch):
    from app.health import check_mail

    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setenv("COMPLIANCE_SMTP_HOST", "smtp.kratossec.ma")
    monkeypatch.setenv("COMPLIANCE_SMTP_PORT", "465")
    monkeypatch.setenv("COMPLIANCE_SMTP_FROM", "KratoSsec <no-reply@kratossec.ma>")
    monkeypatch.setenv("COMPLIANCE_SMTP_TLS", "true")
    monkeypatch.setenv("COMPLIANCE_SMTP_SSL", "false")
    monkeypatch.setenv("COMPLIANCE_PUBLIC_URL", "https://kratossec.ma")
    monkeypatch.setenv("PUBLIC_DOMAIN", "kratossec.ma")
    state = check_mail()
    assert not state["ok"]
    assert "COMPLIANCE_SMTP_PORT/COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL" in state["invalid_configuration"]
