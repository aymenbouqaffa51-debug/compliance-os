"""Signup throttling must be shared in production and predictable in development."""

import pytest

from app import throttle


def setup_function():
    throttle.reset_all()
    throttle.reset_redis_cache()


def test_registration_limit_is_per_ip_and_returns_retry_seconds(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_ENV", "development")
    monkeypatch.setattr(throttle, "_redis", lambda: None)

    for _ in range(throttle.REGISTRATION_LIMIT):
        assert throttle.check_registration("203.0.113.20") is None
    retry_after = throttle.check_registration("203.0.113.20")
    assert isinstance(retry_after, int) and retry_after > 0
    assert throttle.check_registration("203.0.113.21") is None


def test_registration_counter_expires(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_ENV", "development")
    monkeypatch.setattr(throttle, "_redis", lambda: None)
    clock = [10_000.0]
    monkeypatch.setattr(throttle.time, "time", lambda: clock[0])

    for _ in range(throttle.REGISTRATION_LIMIT):
        throttle.check_registration("198.51.100.7")
    assert throttle.check_registration("198.51.100.7") is not None
    clock[0] += throttle.REGISTRATION_WINDOW_SECONDS + 1
    assert throttle.check_registration("198.51.100.7") is None


def test_registration_fails_closed_when_redis_missing_in_production(monkeypatch):
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setattr(throttle, "_redis", lambda: None)

    with pytest.raises(throttle.ThrottleUnavailable):
        throttle.check_registration("192.0.2.2")


def test_scan_start_limit_is_per_tenant_and_returns_retry_seconds():
    throttle.reset_all()
    for _ in range(throttle.SCAN_START_LIMIT):
        assert throttle.check_scan_start("tenant-a") is None
    retry_after = throttle.check_scan_start("tenant-a")
    assert retry_after is not None and retry_after >= 1
    assert throttle.check_scan_start("tenant-b") is None


def test_scan_start_fails_closed_without_redis_in_production(monkeypatch):
    throttle.reset_all()
    monkeypatch.setenv("COMPLIANCE_ENV", "production")
    monkeypatch.setattr(throttle, "_redis", lambda: None)
    with pytest.raises(throttle.ThrottleUnavailable):
        throttle.check_scan_start("tenant-a")
