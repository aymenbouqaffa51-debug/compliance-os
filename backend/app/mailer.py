"""Transactional email and SMS delivery.

WHY A MODULE AND NOT INLINE smtplib CALLS
The only mailer in the codebase was inside the drift-alert task in `worker.py`, which
meant account email -- verification, password reset -- had no path at all. Duplicating
that block per caller would have produced three transports with three different ideas
about timeouts and failure handling.

TWO TRANSPORTS, EXPLICITLY CHOSEN
  * `smtp`  -- real delivery. Requires COMPLIANCE_SMTP_HOST.
  * `log`   -- writes the message to the application log and returns success. Used when
               SMTP is unconfigured, so a developer or a single-tenant self-host can
               complete signup without a mail server. It NEVER runs in production unless
               the operator opts in, because a silent log transport looks identical to
               success from the caller's side.

The transport is chosen once, at import, and reported by `transport_name()` so readiness
can state which one is live. A deployment that believes it sends email and does not is
worse than one that admits it has no mailer.

FAILURE POLICY
`send()` raises `MailError` on a real delivery failure. Callers decide whether that is
fatal: registration treats it as non-fatal (the account exists and the user can request a
new link), while a password reset does the same. Neither path may claim the message was
delivered when it was not, so both surface the failure to the log while keeping the
response enumeration-safe.
"""

from __future__ import annotations

import logging
import os
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import parseaddr
from typing import List, Optional
from urllib.parse import urlsplit

log = logging.getLogger("compliance_os.mailer")


class MailError(Exception):
    """A message could not be handed to the transport."""


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "")
    if not raw:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")



def _is_production() -> bool:
    return (os.environ.get("COMPLIANCE_ENV") or "").strip().lower() in ("production", "prod")


def _parse_bool(name: str, default: bool) -> Optional[bool]:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    value = raw.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    return None


def configuration_errors(*, production: Optional[bool] = None) -> List[str]:
    """Return configuration key names only; never return secret values.

    Production requires a deliverable SMTP transport, encrypted transport, a valid
    sender and an absolute HTTPS origin for verification/reset links. Staging may use
    the development log sink, but any SMTP transport it does configure is validated.
    """
    if production is None:
        production = _is_production()
    host = os.environ.get("COMPLIANCE_SMTP_HOST", "").strip()
    if not host:
        return ["COMPLIANCE_SMTP_HOST"] if production else []

    errors: List[str] = []
    if len(host) > 253 or any(ch.isspace() for ch in host) or any(ch in host for ch in "\r\n/@"):
        errors.append("COMPLIANCE_SMTP_HOST")

    try:
        port = int(os.environ.get("COMPLIANCE_SMTP_PORT", "587"))
        if not 1 <= port <= 65535:
            raise ValueError
    except (TypeError, ValueError):
        port = 587
        errors.append("COMPLIANCE_SMTP_PORT")

    sender_raw = os.environ.get("COMPLIANCE_SMTP_FROM", "").strip()
    sender = parseaddr(sender_raw)[1]
    if (not sender_raw or "\r" in sender_raw or "\n" in sender_raw or
            sender.count("@") != 1 or not sender.rsplit("@", 1)[-1].count(".") or
            any(ch.isspace() for ch in sender) or
            sender.rsplit("@", 1)[-1].lower() in {"localhost", "example", "invalid", "test", "local"} or
            sender.rsplit("@", 1)[-1].lower().endswith((".localhost", ".example", ".invalid", ".test", ".local"))):
        errors.append("COMPLIANCE_SMTP_FROM")

    user = os.environ.get("COMPLIANCE_SMTP_USER", "").strip()
    password = os.environ.get("COMPLIANCE_SMTP_PASSWORD", "")
    if bool(user) != bool(password):
        errors.append("COMPLIANCE_SMTP_USER/COMPLIANCE_SMTP_PASSWORD")

    tls_default = port != 465
    ssl_default = port == 465
    use_tls = _parse_bool("COMPLIANCE_SMTP_TLS", tls_default)
    use_ssl = _parse_bool("COMPLIANCE_SMTP_SSL", ssl_default)
    if use_tls is None:
        errors.append("COMPLIANCE_SMTP_TLS")
    if use_ssl is None:
        errors.append("COMPLIANCE_SMTP_SSL")
    if use_tls is True and use_ssl is True:
        errors.append("COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL")
    if production and use_tls is False and use_ssl is False:
        errors.append("COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL")
    # The two conventional submission ports have different TLS handshakes. A
    # generic "encrypted" boolean is not enough: SMTP_SSL on 587 or STARTTLS on
    # 465 commonly fails after the account has already been created.
    if port == 465 and (use_ssl is not True or use_tls is not False):
        errors.append("COMPLIANCE_SMTP_PORT/COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL")
    if port == 587 and (use_tls is not True or use_ssl is not False):
        errors.append("COMPLIANCE_SMTP_PORT/COMPLIANCE_SMTP_TLS/COMPLIANCE_SMTP_SSL")

    try:
        timeout = float(os.environ.get("COMPLIANCE_SMTP_TIMEOUT", "15"))
        if not 1 <= timeout <= 60:
            raise ValueError
    except (TypeError, ValueError):
        errors.append("COMPLIANCE_SMTP_TIMEOUT")

    if production:
        public_url = os.environ.get("COMPLIANCE_PUBLIC_URL", "").strip()
        try:
            parsed = urlsplit(public_url)
            valid_url = (parsed.scheme == "https" and bool(parsed.hostname) and
                         parsed.username is None and parsed.password is None and
                         parsed.path in ("", "/") and not parsed.query and not parsed.fragment and
                         parsed.port in (None, 443))
        except ValueError:
            valid_url = False
            parsed = None
        if not valid_url:
            errors.append("COMPLIANCE_PUBLIC_URL")
        else:
            public_domain = os.environ.get("PUBLIC_DOMAIN", "").strip().lower()
            if not public_domain or parsed.hostname.lower() != public_domain:
                errors.append("PUBLIC_DOMAIN/COMPLIANCE_PUBLIC_URL")

    # Preserve order while avoiding duplicate diagnostics.
    return list(dict.fromkeys(errors))

def transport_name() -> str:
    """Return the selected transport without pretending log output is delivery."""
    if os.environ.get("COMPLIANCE_SMTP_HOST", "").strip():
        return "smtp"
    production = (os.environ.get("COMPLIANCE_ENV") or "").strip().lower() in ("production", "prod")
    if not production and os.environ.get("COMPLIANCE_MAIL_TRANSPORT", "log").strip().lower() == "log":
        return "log"
    return "unconfigured"


def is_configured() -> bool:
    return transport_name() == "smtp"


def from_address() -> str:
    return os.environ.get(
        "COMPLIANCE_SMTP_FROM", "KratoSsec Compliance OS <no-reply@localhost>"
    )


def product_url(path: str = "/") -> str:
    """Absolute URL for links inside email.

    A relative path is useless in an inbox. The base is required in production and
    defaults to localhost only so a development run produces a clickable link.
    """
    base = os.environ.get("COMPLIANCE_PUBLIC_URL", "http://127.0.0.1:3000").rstrip("/")
    if not path.startswith("/"):
        path = "/" + path
    return base + path


def send(
    to: str,
    subject: str,
    body_text: str,
    body_html: Optional[str] = None,
) -> None:
    """Deliver one message. Raises MailError on failure.

    Synchronous on purpose: these are transactional messages sent inside a request that
    must know whether the user can expect a link. An async outbox is the right answer at
    volume and is a known gap; pretending this is async today would only move the failure
    somewhere harder to see.
    """
    if not to or "@" not in to:
        raise MailError("recipient address is invalid")

    transport = transport_name()

    if transport == "log":
        # Explicit development-only sink. Never selected implicitly in production.
        log.warning("MAIL (development log transport; not delivered) to=%s subject=%r\n%s",
                    to, subject, body_text)
        return
    if transport != "smtp":
        raise MailError("SMTP is not configured; message was not delivered")

    errors = configuration_errors(production=_is_production())
    if errors:
        raise MailError("SMTP configuration is invalid: " + ", ".join(errors))

    host = os.environ["COMPLIANCE_SMTP_HOST"].strip()
    try:
        port = int(os.environ.get("COMPLIANCE_SMTP_PORT", "587"))
    except ValueError:
        raise MailError("COMPLIANCE_SMTP_PORT is not a number")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_address()
    msg["To"] = to
    msg.set_content(body_text)
    if body_html:
        msg.add_alternative(body_html, subtype="html")

    user = os.environ.get("COMPLIANCE_SMTP_USER", "")
    password = os.environ.get("COMPLIANCE_SMTP_PASSWORD", "")
    timeout = float(os.environ.get("COMPLIANCE_SMTP_TIMEOUT", "15"))
    use_tls = _env_bool("COMPLIANCE_SMTP_TLS", port != 465)
    use_ssl = _env_bool("COMPLIANCE_SMTP_SSL", port == 465)

    try:
        if use_ssl:
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as smtp:
                if user:
                    smtp.login(user, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as smtp:
                smtp.ehlo()
                if use_tls:
                    smtp.starttls(context=ssl.create_default_context())
                    smtp.ehlo()
                if user:
                    smtp.login(user, password)
                smtp.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        # The exception text may contain the SMTP banner but never the password; log the
        # type so an operator can triage without a credential reaching a log sink.
        raise MailError("SMTP delivery failed: %s" % type(exc).__name__)

    log.info("mail sent to=%s subject=%r transport=smtp", to, subject)


# --------------------------------------------------------------------- templates
# Plain text is the source of truth; HTML is a light wrapper. Every link is also printed
# as text so a client that strips HTML remains usable.

def verification_email(link: str, tenant_name: str) -> tuple[str, str, str]:
    subject = "Confirm your KratoSsec account"
    text = (
        "Welcome to KratoSsec Compliance OS.\n\n"
        "Confirm the email address for the %s workspace:\n\n%s\n\n"
        "This link expires in 24 hours and can be used once.\n\n"
        "If you did not create this account, ignore this message; no account is "
        "activated until the link is opened.\n" % (tenant_name, link)
    )
    html = (
        '<p>Welcome to KratoSsec Compliance OS.</p>'
        '<p>Confirm the email address for the <strong>%s</strong> workspace:</p>'
        '<p><a href="%s">Confirm my email address</a></p>'
        '<p style="color:#64748b;font-size:12px">This link expires in 24 hours and can be '
        'used once. If you did not create this account, ignore this message.</p>'
        % (tenant_name, link)
    )
    return subject, text, html


def reset_email(link: str) -> tuple[str, str, str]:
    subject = "Reset your KratoSsec password"
    text = (
        "A password reset was requested for your KratoSsec account.\n\n%s\n\n"
        "This link expires in 60 minutes and can be used once.\n\n"
        "If you did not request this, no action is needed: your password has not "
        "changed and this link will expire on its own.\n" % link
    )
    html = (
        '<p>A password reset was requested for your KratoSsec account.</p>'
        '<p><a href="%s">Choose a new password</a></p>'
        '<p style="color:#64748b;font-size:12px">This link expires in 60 minutes and can '
        'be used once. If you did not request this, no action is needed.</p>' % link
    )
    return subject, text, html


def sms_otp_message(code: str, minutes: int) -> str:
    return (
        "KratoSsec: your verification code is %s. It expires in %d minutes. "
        "If you did not request it, ignore this message." % (code, minutes)
    )
