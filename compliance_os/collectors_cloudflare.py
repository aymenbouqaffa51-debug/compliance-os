"""Cloudflare zone posture: edge TLS, WAF, DNS and email authentication.

Contract shared with every other collector in this package:

  * **Never raise.** A missing token, a 403, an unparseable record set -- each appends
    to ``errors`` and returns. One broken integration must not blind a whole run.
  * **Never claim success without data.** Empty ``values`` *and* an error means
    "not configured". Empty ``values`` with no error would be indistinguishable from
    "configured and everything is fine", which is the lie this module must not tell.
  * **Read-only by construction.** Zone settings and DNS records are GET calls.
  * **Record the policy asked for** in ``meta`` so an operator knows the scope.

Two ways to run it
------------------
1. **Injected snapshot** (used by tests, and by anything that already has the data):
   pass ``settings`` / ``records`` / ``waf`` / ``bot`` / ``exposed_ports`` /
   ``certificate`` / ``security_txt``. Nothing here opens a socket, so the same input
   always produces the same facts.
2. **Live API**: with ``zone_id`` + ``api_token`` (or the matching environment
   variables) it reads ``/zones/{zone}/settings`` and ``/zones/{zone}/dns_records``.

Why DNS is injected rather than resolved
----------------------------------------
The perimeter collector already owns live DNS because it has no credentials at all.
Here the facts that matter -- which CA is authorised, whether a CNAME points at an
unclaimed provider host, how long the DKIM key is -- are all properties of the *zone
as published*. Reading them from a supplied record set keeps this collector
deterministic and keeps the tests free of network calls, and it means the evidence
matches the exact snapshot an operator reviewed.

One deliberate limit, stated rather than hidden: **dangling-record detection needs a
list of provider hostnames known to be unclaimed.** The collector cannot know that
from records alone (a CNAME to ``something.github.io`` is fine if that Pages site
exists). Pass ``unclaimed_targets`` from whatever already performed the
verification; without it the fact stays ``None`` and the check reports UNKNOWN
rather than inventing a pass.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from compliance_os.checks import Observation

__all__ = [
    "collect_cloudflare",
    "HIGH_RISK_PORTS",
    "TAKEOVER_FINGERPRINTS",
]

UA = "kratossec/6.4 (read-only posture)"

# Ports whose exposure on a public asset is a finding in every procurement review:
# cleartext file transfer, remote shell, and the default listeners of the databases
# people forget they published.
HIGH_RISK_PORTS: Tuple[int, ...] = (21, 22, 23, 445, 3306, 5432, 6379, 9200, 11211, 27017)

# Provider suffixes where an unclaimed hostname is a known takeover primitive. The
# suffix alone is not proof; see ``unclaimed_targets``.
TAKEOVER_FINGERPRINTS: Tuple[str, ...] = (
    "github.io",
    "s3.amazonaws.com",
    "herokuapp.com",
    "azurewebsites.net",
    "cloudapp.azure.com",
    "cloudfront.net",
    "fastly.net",
    "myshopify.com",
    "wordpress.com",
    "readthedocs.io",
    "pantheonsite.io",
    "surge.sh",
    "netlify.app",
    "vercel.app",
)

_KNOWN_TYPES = {
    "A", "AAAA", "CNAME", "TXT", "MX", "NS", "SOA", "CAA", "DS", "DNSKEY",
    "SRV", "PTR", "SPF",
}

# Record types whose content identifies them when a caller supplies a bare string.
_INFER_TXT_PREFIXES = (
    "v=spf1", "v=dmarc1", "v=dkim1", "google-site-verification",
    "ms=", "atlassian-domain-verification", "facebook-domain-verification",
)


# ------------------------------------------------------------------ utilities
def _apex(name: str) -> str:
    return (name or "").strip().rstrip(".").lower()


def _quoted_stripped(value: str) -> str:
    out = (value or "").strip()
    if len(out) >= 2 and out[0] == '"' and out[-1] == '"':
        out = out[1:-1]
    return out


def _onoff(value: Any) -> Optional[bool]:
    """Cloudflare encodes toggles as the strings "on"/"off"."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("on", "true", "yes", "1", "active", "enabled"):
        return True
    if text in ("off", "false", "no", "0", "disabled"):
        return False
    return None


def _split_typed_row(name: str, raw: Any) -> Optional[Dict[str, str]]:
    """Normalise one ``"TYPE content"`` string, or a record dict, to {name,type,content}."""
    if isinstance(raw, Mapping):
        return {
            "name": _apex(str(raw.get("name") or name)),
            "type": str(raw.get("type") or "").strip().upper(),
            "content": str(raw.get("content") or raw.get("data") or "").strip(),
        }
    text = str(raw or "").strip()
    if not text:
        return None
    head, _, tail = text.partition(" ")
    if head.strip().upper() in _KNOWN_TYPES and tail.strip():
        rtype, content = head.strip().upper(), tail.strip()
    else:
        rtype, content = "", text
        lowered = _quoted_stripped(content).lower()
        if any(lowered.startswith(p) for p in _INFER_TXT_PREFIXES):
            rtype = "TXT"
        elif lowered.startswith(("issue", "issuewild", "iodef")):
            rtype = "CAA"
    if not rtype:
        return None
    if rtype == "SPF":  # legacy type 99, same semantics as an SPF TXT record
        rtype = "TXT"
    return {"name": _apex(name), "type": rtype, "content": _quoted_stripped(content)}


def _normalise_records(records: Any) -> Tuple[Dict[str, List[Dict[str, str]]], List[str]]:
    """Build {name: [{type, content}]} from either supported input shape.

    Accepted:
      * mapping ``name -> ["TXT v=spf1 -all", {"type": "MX", "content": "..."}]``
      * sequence of ``{"name":..., "type":..., "content":...}`` (the API's shape)

    Unparseable rows are skipped and named in the returned errors; silently dropping
    them would turn "we could not read the zone" into "the zone has no such record".
    """
    out: Dict[str, List[Dict[str, str]]] = {}
    errors: List[str] = []
    if records is None:
        return out, errors

    rows: List[Dict[str, str]] = []
    if isinstance(records, Mapping):
        for name, items in records.items():
            if isinstance(items, (str, Mapping)):
                items = [items]
            for item in items or []:
                row = _split_typed_row(str(name), item)
                if row is None:
                    errors.append("dns: could not parse record %r for %s" % (item, name))
                    continue
                rows.append(row)
    else:
        for item in records:
            if not isinstance(item, Mapping):
                errors.append("dns: skipped non-object record %r" % (item,))
                continue
            row = _split_typed_row(str(item.get("name") or ""), item)
            if row is None:
                errors.append("dns: could not parse record %r" % (item,))
                continue
            rows.append(row)

    for row in rows:
        name = row["name"]
        if not name or not row["type"]:
            continue
        out.setdefault(name, []).append({"type": row["type"], "content": row["content"]})
    return out, errors


def _txt(recs: Mapping[str, List[Dict[str, str]]], name: str) -> List[str]:
    return [r["content"] for r in recs.get(_apex(name), []) if r["type"] == "TXT"]


# ------------------------------------------------------------- DNS fact groups
def _spf_facts(recs, zone: str) -> Dict[str, Any]:
    records = [t for t in _txt(recs, zone) if t.lower().startswith("v=spf1")]
    qualifier = None
    if records:
        found = re.findall(r"([-~+?])all\b", records[0], re.I)
        qualifier = {
            "-": "fail", "~": "softfail", "+": "pass", "?": "neutral",
        }.get(found[-1]) if found else None
    return {
        "spf_present": bool(records),
        "spf_all_qualifier": qualifier,
        "spf_multiple_records": len(records) > 1,
        "spf_record_count": len(records),
    }


def _dmarc_facts(recs, zone: str) -> Dict[str, Any]:
    records = [t for t in _txt(recs, "_dmarc." + zone) if "v=dmarc1" in t.lower()]
    policy = None
    has_rua = None
    pct = None
    if records:
        joined = " ".join(records)
        m = re.search(r"\bp\s*=\s*(none|quarantine|reject)\b", joined, re.I)
        policy = m.group(1).lower() if m else None
        has_rua = bool(re.search(r"\brua\s*=\s*\S+", joined, re.I))
        m = re.search(r"\bpct\s*=\s*(\d{1,3})\b", joined, re.I)
        pct = int(m.group(1)) if m else None
    return {
        "dmarc_present": bool(records),
        "dmarc_policy": policy,
        "dmarc_has_rua": has_rua,
        "dmarc_pct": pct,
        "dmarc_subdomain_policy": _subdomain_policy(records),
    }


def _subdomain_policy(records: List[str]) -> Optional[str]:
    if not records:
        return None
    m = re.search(r"\bsp\s*=\s*(none|quarantine|reject)\b", " ".join(records), re.I)
    return m.group(1).lower() if m else None


def _dkim_bits(b64_public_key: str) -> Optional[int]:
    """Estimate RSA key size from the base64 ``p=`` blob.

    base64 encodes 6 bits per character, so the bit length is close to
    ``6 * len(p)``. The value is then bucketed to the sizes that exist in practice
    (1024 / 2048 / 4096). An estimate that is bucketed is honest; a precise-looking
    number derived from base64 padding would not be.
    """
    key = b64_public_key.strip().strip('"')
    if not key:
        return None
    bits = 6 * len(key)
    if bits >= 3500:
        return 4096
    if bits >= 1800:
        return 2048
    if bits >= 900:
        return 1024
    return 512


def _dkim_facts(recs, zone: str, selectors: Sequence[str]) -> Dict[str, Any]:
    suffix = "._domainkey." + zone
    found: Dict[str, int] = {}
    for name, rows in recs.items():
        if not name.endswith(suffix):
            continue
        selector = name[: -len(suffix)]
        for row in rows:
            if row["type"] != "TXT" or "p=" not in row["content"].lower():
                continue
            m = re.search(r"\bp\s*=\s*([A-Za-z0-9+/=]+)", row["content"])
            bits = _dkim_bits(m.group(1)) if m else None
            if bits:
                found[selector] = max(bits, found.get(selector, 0))
    for selector in selectors:
        if selector in found:
            continue
        for text in _txt(recs, "%s._domainkey.%s" % (selector, zone)):
            m = re.search(r"\bp\s*=\s*([A-Za-z0-9+/=]+)", text)
            bits = _dkim_bits(m.group(1)) if m else None
            if bits:
                found[selector] = bits
    return {
        "dkim_present": bool(found),
        "dkim_selectors": sorted(found),
        "dkim_min_key_bits": min(found.values()) if found else None,
    }


def _caa_facts(recs, zone: str, records_supplied: bool = True) -> Dict[str, Any]:
    """CAA facts. ``records_supplied`` separates "no CAA" from "we read nothing"."""
    rows = [r for r in recs.get(zone, []) if r["type"] == "CAA"]
    issuers: List[str] = []
    deny_all = False
    for row in rows:
        m = re.search(r"\b(issue|issuewild)\s+\"([^\"]*)\"", row["content"], re.I)
        if not m:
            continue
        value = m.group(2).strip()
        if value in (";", ""):
            deny_all = True
            continue
        issuer = value.split(";")[0].strip()
        if issuer and issuer not in issuers:
            issuers.append(issuer)
    if rows:
        restricts = bool(issuers) or deny_all
    else:
        # Records were read and none of them is a CAA: issuance is unrestricted, which
        # is a finding. If nothing was read at all, we have no opinion.
        restricts = False if records_supplied else None
    return {
        "caa_present": bool(rows),
        "caa_issue_tags": issuers,
        "caa_deny_all": deny_all,
        # A zone that issues "issue \";\"" authorises nobody, which is stricter than
        # naming one CA. Both are "restricted"; an empty tag list alone would read as
        # a failure and push an operator into loosening a correct configuration.
        "caa_restricts_issuance": restricts,
        "caa_record_count": len(rows),
    }


def _dnssec_facts(recs, zone: str, settings: Mapping[str, Any]) -> Dict[str, Any]:
    flag = _onoff(settings.get("dnssec"))
    if flag is None:
        ds = [r for r in recs.get(zone, []) if r["type"] == "DS"]
        flag = True if ds else None  # a DS record is evidence; its absence is not
    return {"dnssec_enabled": flag}


def _dangling_facts(recs, unclaimed: Optional[Iterable[str]]) -> Dict[str, Any]:
    """CNAMEs pointing at a takeover-prone provider host that is known unclaimed."""
    if unclaimed is None:
        return {"dangling_records": None, "cname_records": None}
    claimed = {_apex(t) for t in unclaimed}
    dangling: List[str] = []
    cnames = 0
    for name, rows in recs.items():
        for row in rows:
            if row["type"] != "CNAME":
                continue
            cnames += 1
            target = _apex(row["content"])
            if target in claimed and any(
                target == fp or target.endswith("." + fp) for fp in TAKEOVER_FINGERPRINTS
            ):
                dangling.append("%s -> %s" % (name, target))
    return {"dangling_records": sorted(dangling), "cname_records": cnames}


# ------------------------------------------------------------ settings groups
def _tls_facts(settings: Mapping[str, Any]) -> Dict[str, Any]:
    min_version = settings.get("min_tls_version") or settings.get("tls.min_version")
    min_version = str(min_version).strip() if min_version is not None else None
    if min_version:
        min_version = re.sub(r"(?i)^tlsv?", "", min_version)

    ssl_mode = settings.get("ssl")
    mode = None
    if ssl_mode is not None:
        text = str(ssl_mode).strip().lower()
        mode = {
            "strict": "strict", "full_strict": "strict", "full": "full",
            "flexible": "flexible", "off": "off",
        }.get(text, text)

    def _parts(x: str) -> List[int]:
        return [int(p) for p in re.findall(r"\d+", x)] or [0]

    def _ge(a: str, b: str) -> bool:
        pa, pb = _parts(a), _parts(b)
        n = max(len(pa), len(pb))
        return (pa + [0] * (n - len(pa))) >= (pb + [0] * (n - len(pb)))

    def protocol_enabled(v: str) -> Optional[bool]:
        """Whether protocol ``v`` is still accepted by the zone.

        A protocol is accepted when it is at or above the configured minimum: a zone
        whose minimum is 1.0 still negotiates 1.0 and 1.1 (two deprecated protocols, two
        findings), while a zone whose minimum is 1.2 negotiates neither. Reversing this
        comparison is an easy mistake that produces two false findings on the best
        configured zones -- the fastest way for a monitoring product to lose credibility.
        """
        if min_version is None:
            return None
        return _ge(v, min_version)

    return {
        "min_version": min_version,
        "tls_1_0_enabled": settings.get("tls_1_0_enabled", protocol_enabled("1.0")),
        "tls_1_1_enabled": settings.get("tls_1_1_enabled", protocol_enabled("1.1")),
        "tls_1_3_enabled": _onoff(settings.get("tls_1_3")),
        "always_use_https": _onoff(settings.get("always_use_https")),
        "ssl_mode": mode,
        "opportunistic_encryption": _onoff(settings.get("opportunistic_encryption")),
    }


def _hsts_facts(settings: Mapping[str, Any]) -> Dict[str, Any]:
    explicit = settings.get("hsts")
    block: Mapping[str, Any] = explicit if isinstance(explicit, Mapping) else {}

    header = settings.get("security_header")
    if not block and isinstance(header, Mapping):
        sts = header.get("strict_transport_security")
        if isinstance(sts, Mapping):
            block = sts

    if not block:
        return {
            "enabled": None, "max_age": None,
            "include_subdomains": None, "preload": None, "nosniff": None,
        }
    return {
        "enabled": _onoff(block.get("enabled")),
        "max_age": block.get("max_age"),
        "include_subdomains": _onoff(block.get("include_subdomains")),
        "preload": _onoff(block.get("preload")),
        "nosniff": _onoff(block.get("nosniff")),
    }


# -------------------------------------------------------------- port/exposure
def _ports(items: Optional[Iterable[Any]]) -> List[int]:
    out: List[int] = []
    for item in items or []:
        if isinstance(item, bool):
            continue
        if isinstance(item, int):
            out.append(item)
            continue
        for digits in re.findall(r"\d+", str(item)):
            value = int(digits)
            if 0 < value <= 65535:
                out.append(value)
    return sorted(set(out))


def _exposure_facts(exposed_ports: Optional[Iterable[Any]]) -> Dict[str, Any]:
    if exposed_ports is None:
        return {"high_risk_open_ports": None, "open_ports": None}
    ports = _ports(exposed_ports)
    return {
        "high_risk_open_ports": [p for p in ports if p in HIGH_RISK_PORTS],
        "open_ports": ports,
    }


def _certificate_facts(certificate: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    if certificate is None:
        return {"days_to_expiry": None, "issuer": None, "subject": None}
    return {
        "days_to_expiry": certificate.get("days_to_expiry"),
        "issuer": certificate.get("issuer"),
        "subject": certificate.get("subject"),
    }


def _security_txt_facts(security_txt: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    if security_txt is None:
        return {"present": None, "valid": None, "expires_at": None, "contact_count": None}
    present = security_txt.get("present")
    contacts = security_txt.get("contact") or security_txt.get("contacts") or []
    if isinstance(contacts, str):
        contacts = [contacts]
    expires = security_txt.get("expires_at")
    valid = security_txt.get("valid")
    if valid is None and present:
        # A security contact with no expiry is the common half-done state; treat it as
        # invalid only when the caller told us the file exists but gave no contact.
        valid = bool(contacts) and expires is not None
    return {
        "present": present,
        "valid": valid,
        "expires_at": expires,
        "contact_count": len(contacts) if contacts else (0 if present else None),
    }


# --------------------------------------------------------------------- live API
def _api_get(path: str, token: str, timeout: int) -> Tuple[Optional[Any], Optional[str]]:
    """GET one Cloudflare API path and return (result, error).

    WHY THIS DOES NOT USE `urlopen`
    -------------------------------
    Cloudflare answers with `Transfer-Encoding: chunked`, but the body does NOT carry chunk
    framing -- it writes the JSON directly after the headers. Python's chunked reader takes
    the first bytes of that JSON as a *chunk size* and raises:

        ValueError: invalid literal for int() with base 16: b'{"result":{"id":...'
        http.client.IncompleteRead: IncompleteRead(0 bytes read)

    `urlopen().read()` therefore failed on every call, and the collector reported a
transport error -- so all 30 Cloudflare checks read UNKNOWN against a perfectly healthy
zone. Reading the RAW stream (bypassing the chunked parser) and taking the JSON object
out of it works for both framed and unframed bodies, which is what the API actually sends.

    A 4xx/5xx is returned as an HTTP error and is never retried: it is a real answer about
    the credential or the zone, and retrying it would only hide a permission problem.
    """
    import http.client
    import json as _json
    import ssl
    import time as _time

    host, _, url_path = "api.cloudflare.com", None, "/client/v4" + path
    last_error = "unknown"

    for attempt in range(3):
        conn = None
        try:
            context = ssl.create_default_context()
            conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=context)
            conn.request("GET", url_path, headers={
                "Authorization": "Bearer " + token,
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "User-Agent": UA,
                "Connection": "close",
            })
            response = conn.getresponse()
            # Bypass the chunked decoder: read the socket straight through.
            raw = response.fp.read() if response.fp is not None else response.read()
            if response.status >= 400:
                return None, "HTTP %s" % response.status
            if not raw:
                last_error = "empty response"
                continue
            text = raw.decode("utf-8", "replace")
            brace = text.find("{")
            if brace < 0:
                last_error = "no JSON object in response"
                continue
            body = _json.loads(text[brace:])
            if not body.get("success", True):
                return None, "API reported failure"
            return body.get("result"), None
        except (http.client.IncompleteRead, ConnectionResetError, TimeoutError) as exc:
            last_error = type(exc).__name__
            if attempt == 2:
                return None, last_error
            _time.sleep(0.4 * (attempt + 1))
        except ValueError as exc:
            # A JSON decode failure is deterministic: retrying the same bytes cannot help.
            return None, "invalid JSON (%s)" % type(exc).__name__
        except Exception as exc:  # noqa: BLE001
            return None, type(exc).__name__
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass

    return None, last_error


def _fetch_zone(zone_id: str, token: str, timeout: int):
    """Read zone settings and DNS records. Returns (settings, records, domain, errors)."""
    errors: List[str] = []
    settings: Dict[str, Any] = {}
    records: List[Dict[str, str]] = []
    domain = ""

    zone, err = _api_get("/zones/%s" % zone_id, token, timeout)
    if err:
        errors.append("cloudflare zone read failed: %s" % err)
    elif isinstance(zone, Mapping):
        domain = _apex(str(zone.get("name") or ""))

    result, err = _api_get("/zones/%s/settings" % zone_id, token, timeout)
    if err:
        errors.append("cloudflare settings read failed: %s" % err)
    else:
        for item in result or []:
            if isinstance(item, Mapping) and item.get("id"):
                settings[str(item["id"])] = item.get("value")

    result, err = _api_get("/zones/%s/dns_records?per_page=100" % zone_id, token, timeout)
    if err:
        errors.append("cloudflare dns_records read failed: %s" % err)
    else:
        for item in result or []:
            if isinstance(item, Mapping):
                records.append({
                    "name": str(item.get("name") or ""),
                    "type": str(item.get("type") or ""),
                    "content": str(item.get("content") or ""),
                })

    # ---- WAF / bot posture from the ruleset phase inventory --------------
    #
    # A managed ruleset only protects a zone when it actually CARRIES RULES. This zone has
    # `http_request_firewall_managed` present with `rules: []`, which is the API's way of
    # saying "the phase exists, the managed ruleset is not deployed". Reading the phase
    # alone would report WAF enabled and produce a false PASS, so the rule count is the fact.
    extra: Dict[str, Any] = {}
    rulesets, err = _api_get("/zones/%s/rulesets" % zone_id, token, timeout)
    if err:
        errors.append("cloudflare rulesets read failed: %s" % err)
    elif isinstance(rulesets, list):
        by_phase: Dict[str, List[Any]] = {}
        for entry in rulesets:
            if isinstance(entry, Mapping):
                by_phase.setdefault(str(entry.get("phase") or ""), []).extend(
                    entry.get("rules") or [])
        managed = by_phase.get("http_request_firewall_managed", [])
        custom = by_phase.get("http_response_firewall_custom", [])
        owasp_rules = [
            r for r in managed
            if "owasp" in str(r.get("description") or "").lower()
            or "owasp" in str(r.get("id") or "").lower()
        ]
        extra["waf"] = {
            "waf_enabled": len(managed) > 0,
            "managed_ruleset_enabled": len(managed) > 0,
            "owasp_core_ruleset_enabled": len(owasp_rules) > 0,
            "custom_rules_count": len(custom),
        }
        # Bot Fight Mode lives in the `http_request_sanitize` phase on current plans;
        # a present rule there is the observable signal, `None` when the phase is absent.
        sanitize = by_phase.get("http_request_sanitize")
        extra["bot"] = {
            "bot_fight_mode": bool(sanitize) if sanitize is not None else None,
            "rate_limit_rules_count": None,
            "rate_limit_auth_paths_present": None,
        }
    else:
        errors.append("cloudflare rulesets unavailable; WAF checks are not a pass")

    # ---- edge certificate expiry from the certificate packs -------------
    packs, err = _api_get("/zones/%s/ssl/certificate_packs" % zone_id, token, timeout)
    if err:
        errors.append("cloudflare certificate packs read failed: %s" % err)
    elif isinstance(packs, list):
        soonest_days = None
        issuer = None
        subject = None
        import datetime as _dt2
        now = _dt2.datetime.now(_dt2.timezone.utc)
        for pack in packs:
            if not isinstance(pack, Mapping):
                continue
            for cert in (pack.get("certificates") or []):
                if not isinstance(cert, Mapping):
                    continue
                expires = str(cert.get("expires_on") or "")
                subject = subject or str(cert.get("common_name") or "")
                issuer = issuer or str(cert.get("issuer") or "")
                if not expires:
                    continue
                try:
                    ts = _dt2.datetime.fromisoformat(expires.replace("Z", "+00:00"))
                except ValueError:
                    continue
                days = int((ts - now).total_seconds() // 86400)
                soonest_days = days if soonest_days is None else min(soonest_days, days)
        extra["certificate"] = {
            "days_to_expiry": soonest_days,
            "issuer": issuer,
            "subject": subject,
        }
    else:
        errors.append("cloudflare certificate packs unavailable; certificate checks are not a pass")

    return settings, records, domain, errors, extra


# ------------------------------------------------------------------- collector
def collect_cloudflare(
    zone_id: str = "",
    api_token: str = "",
    domain: str = "",
    *,
    settings: Optional[Mapping[str, Any]] = None,
    records: Any = None,
    waf: Optional[Mapping[str, Any]] = None,
    bot: Optional[Mapping[str, Any]] = None,
    exposed_ports: Optional[Iterable[Any]] = None,
    certificate: Optional[Mapping[str, Any]] = None,
    security_txt: Optional[Mapping[str, Any]] = None,
    unclaimed_targets: Optional[Iterable[str]] = None,
    dkim_selectors: Optional[Sequence[str]] = None,
    timeout: int = 30,
) -> Observation:
    """Edge, DNS and email posture for one Cloudflare zone.

    Facts produced (all under ``values``):
      ``tls.*``, ``hsts.*``, ``waf.*``, ``bot.*``, ``dns.*``, ``email.*``,
      ``exposure.*``, ``certificate.*``, ``security_txt.*``.

    Any fact the caller did not supply (or the API did not return) is ``None``, which
    the check engine reads as UNKNOWN -- never as a pass.
    """
    zone_id = zone_id or os.environ.get("CLOUDFLARE_ZONE_ID", "")
    api_token = api_token or os.environ.get("CLOUDFLARE_API_TOKEN", "")
    domain = domain or os.environ.get("CLOUDFLARE_DOMAIN", "")

    obs = Observation(
        source="cloudflare",
        meta={
            "zone_id": zone_id,
            "domain": _apex(domain),
            "policy": "Zone:Read + DNS:Read (read-only)",
        },
    )

    injected = any(
        x is not None
        for x in (settings, records, waf, bot, exposed_ports, certificate, security_txt)
    )

    if not injected:
        if not (zone_id and api_token):
            obs.errors.append(
                "Cloudflare not configured: set CLOUDFLARE_ZONE_ID and "
                "CLOUDFLARE_API_TOKEN, pass the settings/records snapshot, or connect "
                "the integration. Cloudflare checks skipped."
            )
            return obs
        settings, records, api_domain, api_errors, _extra = _fetch_zone(
            zone_id, api_token, timeout)
        if _extra.get("waf") is not None and waf is None:
            waf = _extra["waf"]
        if _extra.get("bot") is not None and bot is None:
            bot = _extra["bot"]
        if _extra.get("certificate") is not None and certificate is None:
            certificate = _extra["certificate"]
        obs.errors.extend(api_errors)
        domain = domain or api_domain
        obs.meta["domain"] = _apex(domain)
        if settings == {} and not records:
            obs.errors.append(
                "no Cloudflare zone data could be read; checks are not a pass"
            )
            return obs

    zone = _apex(domain)
    settings = dict(settings or {})
    recs, record_errors = _normalise_records(records)
    obs.errors.extend(record_errors)
    waf = dict(waf or {})
    bot = dict(bot or {})

    if not zone:
        obs.errors.append(
            "no domain / zone name supplied: email and CAA facts cannot be attributed "
            "to an apex, so those checks report UNKNOWN"
        )

    selectors = tuple(dkim_selectors or ("default", "google", "selector1", "selector2", "k1", "mail"))

    obs.values["tls"] = _tls_facts(settings)
    obs.values["hsts"] = _hsts_facts(settings)
    obs.values["waf"] = {
        "managed_ruleset_enabled": _onoff(waf.get("managed_ruleset_enabled")),
        "owasp_core_ruleset_enabled": _onoff(waf.get("owasp_core_ruleset_enabled")),
        "custom_rules_count": waf.get("custom_rules_count"),
        "waf_enabled": _onoff(waf.get("waf_enabled")),
    }
    obs.values["bot"] = {
        "bot_fight_mode": _onoff(bot.get("bot_fight_mode")),
        "rate_limit_auth_paths_present": _onoff(bot.get("rate_limit_auth_paths_present")),
        "rate_limit_rules_count": bot.get("rate_limit_rules_count"),
    }
    obs.values["dns"] = {}
    obs.values["dns"].update(_dnssec_facts(recs, zone, settings) if zone else {"dnssec_enabled": _onoff(settings.get("dnssec"))})
    obs.values["dns"].update(_caa_facts(recs, zone, records_supplied=records is not None) if zone else {
        "caa_present": None, "caa_issue_tags": None, "caa_deny_all": None,
        "caa_restricts_issuance": None, "caa_record_count": None})
    obs.values["dns"].update(_dangling_facts(recs, unclaimed_targets))
    obs.values["dns"]["records_total"] = len(recs) if recs else None

    obs.values["email"] = {}
    if zone:
        obs.values["email"].update(_spf_facts(recs, zone))
        obs.values["email"].update(_dmarc_facts(recs, zone))
        obs.values["email"].update(_dkim_facts(recs, zone, selectors))
    else:
        obs.values["email"].update({
            "spf_present": None, "spf_all_qualifier": None, "dkim_present": None,
            "dkim_min_key_bits": None, "dmarc_present": None, "dmarc_policy": None,
            "dmarc_has_rua": None,
        })

    obs.values["exposure"] = _exposure_facts(exposed_ports)
    obs.values["certificate"] = _certificate_facts(certificate)
    obs.values["security_txt"] = _security_txt_facts(security_txt)

    return obs
