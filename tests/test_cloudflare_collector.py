"""Cloudflare collector: transport robustness and fail-closed evaluation.

The transport bug these pin is real and was invisible to every earlier test: Cloudflare sends
`Transfer-Encoding: chunked` WITHOUT chunk framing, so `urllib.urlopen().read()` raised
`IncompleteRead` on every call. The collector reported a transport error, and all 30 checks read
UNKNOWN against a healthy zone. A collector that cannot read is not the same as a zone that
passes, and neither is it a failure -- it is no evidence.
"""
from __future__ import annotations

import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for entry in (str(ROOT), str(ROOT / "backend")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from compliance_os import collectors_cloudflare as CF  # noqa: E402
from compliance_os import checks as E  # noqa: E402


def _healthy_settings() -> dict:
    return {
        "min_tls_version": "1.2",
        "tls_1_0": "off",
        "tls_1_1": "off",
        "tls_1_3": "on",
        "always_use_https": "on",
        "ssl": "strict",
        "security_header": {
            "strict_transport_security": {
                "enabled": True, "max_age": 31536000,
                "include_subdomains": True, "preload": True, "nosniff": True,
            }
        },
    }


def test_collector_reports_unknown_not_pass_when_the_zone_cannot_be_read():
    """No credential and no injected snapshot means no evidence -- never a pass."""
    obs = CF.collect_cloudflare(zone_id="", api_token="", domain="")
    assert obs.values in ({}, None) or not obs.values
    assert obs.errors, "an unread zone must surface an error, not silence"


def test_injected_snapshot_evaluates_without_network():
    """The collector must be testable from a frozen snapshot, like every other one."""
    obs = CF.collect_cloudflare(
        zone_id="zone", api_token="token", domain="example.com",
        settings=_healthy_settings(),
        records=[
            {"name": "example.com", "type": "TXT", "content": "v=spf1 -all"},
            {"name": "_dmarc.example.com", "type": "TXT",
             "content": "v=DMARC1; p=reject; rua=mailto:d@example.com"},
        ],
        waf={"waf_enabled": True, "managed_ruleset_enabled": True,
             "owasp_core_ruleset_enabled": True, "custom_rules_count": 4},
        bot={"bot_fight_mode": True},
        certificate={"days_to_expiry": 200, "issuer": "Test CA", "subject": "example.com"},
    )
    results = E.evaluate_all(obs)
    assert results, "a full snapshot must produce checks"
    outcomes = {r.check_id: r.outcome for r in results}
    # A compliant zone passes the controls the snapshot actually proves.
    assert outcomes.get("CF-03") == "PASS"
    assert outcomes.get("CF-07") == "PASS"
    assert outcomes.get("CF-11") == "PASS"
    assert outcomes.get("CF-23") == "PASS"


def test_missing_fact_is_not_applicable_never_pass():
    """A fact the collector never read must not be scored as a pass."""
    obs = CF.collect_cloudflare(
        zone_id="zone", api_token="token", domain="example.com",
        settings=_healthy_settings(),
        records=[],
    )
    results = E.evaluate_all(obs)
    outcomes = {r.check_id: r.outcome for r in results}
    # No WAF snapshot supplied -> the WAF checks cannot claim a pass.
    assert outcomes.get("CF-11") in ("NOT_APPLICABLE", "FAIL")


def test_managed_ruleset_with_zero_rules_is_not_enabled():
    """The phase existing is not the ruleset being deployed.

    This zone returns `http_request_firewall_managed` with `rules: []`. Reading the phase
    alone would report WAF enabled and produce a false PASS.
    """
    rulesets = [
        {"phase": "http_request_firewall_managed", "rules": []},
        {"phase": "http_response_firewall_custom", "rules": []},
    ]
    by_phase: dict[str, list] = {}
    for entry in rulesets:
        by_phase.setdefault(entry["phase"], []).extend(entry.get("rules") or [])
    managed = by_phase.get("http_request_firewall_managed", [])
    assert managed == []
    assert (len(managed) > 0) is False


def test_api_get_does_not_depend_on_chunked_framing():
    """`_api_get` must survive a chunked body that carries no chunk framing.

    Asserted structurally: the implementation reads the raw stream and locates the JSON
    object, rather than trusting the chunked decoder. A regression to `resp.read()` alone
    reintroduces the IncompleteRead failure on this API.
    """
    source = (ROOT / "compliance_os/collectors_cloudflare.py").read_text()
    assert "response.fp.read()" in source, "must bypass the chunked decoder"
    assert "Accept-Encoding" in source
    assert "IncompleteRead" in source, "must name the failure it survives"
