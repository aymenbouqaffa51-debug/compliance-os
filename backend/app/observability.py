"""Optional error/trace reporting with privacy-safe defaults."""
from __future__ import annotations

import logging
import os

log = logging.getLogger("kratossec.observability")


def configure_sentry() -> bool:
    dsn = (os.environ.get("SENTRY_DSN") or "").strip()
    if not dsn:
        return False
    try:
        import sentry_sdk
        from sentry_sdk.integrations.fastapi import FastApiIntegration
        from sentry_sdk.integrations.starlette import StarletteIntegration
    except ImportError:
        log.error("SENTRY_DSN is set but sentry-sdk is not installed; error reporting is inactive")
        return False
    try:
        sample_rate = float(os.environ.get("SENTRY_TRACES_SAMPLE_RATE", "0.05"))
    except ValueError:
        sample_rate = 0.05
    sample_rate = min(1.0, max(0.0, sample_rate))
    sentry_sdk.init(
        dsn=dsn,
        environment=os.environ.get("SENTRY_ENVIRONMENT") or os.environ.get("COMPLIANCE_ENV", "production"),
        release=os.environ.get("SENTRY_RELEASE") or "kratossec@20.0.0",
        traces_sample_rate=sample_rate,
        send_default_pii=False,
        max_breadcrumbs=50,
        integrations=[FastApiIntegration(), StarletteIntegration()],
    )
    log.info("Sentry initialized; default PII collection disabled")
    return True
