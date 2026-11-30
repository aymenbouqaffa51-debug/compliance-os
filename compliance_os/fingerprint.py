"""Stack fingerprinting: turn observations into CPE 2.3 / PURL identifiers.

THE HARD RULE OF THIS MODULE
----------------------------
A product name is not a version. A `Server: nginx` header tells you the product and
*sometimes* a version; a TLS certificate tells you nothing about software versions
at all. Every inference here carries an explicit :class:`Confidence` so that
"nginx" (product only), "nginx 1.18.0" (banner-asserted) and "nginx 1.18.0" (from a
lockfile) are three different facts and never collapse into one.

Why that matters commercially: matching a CVE to an asset by product name alone is
how you either flood a customer with false exposures or, worse, assert they are
vulnerable when their patched version is fine. The rule enforced here is that
``version`` is only populated from evidence that actually contained one, and
``confidence`` records how strong that evidence was.

EVIDENCE TIERS, STRONGEST FIRST
-------------------------------
1. ``LOCKFILE`` / ``SBOM`` -- an exact declared version for a package ecosystem.
   This is the only tier that supports a *confirmed* match.
2. ``BANNER`` -- the server explicitly stated a version in a response header or a
   bounded body signature. Reliable for the product, occasionally rewritten by a
   proxy or hardened by a vendor.
3. ``PACKAGE_METADATA`` -- a manifest naming a dependency and a range. A range is
   not a version; it is recorded as such and never treated as exact.
4. ``PRODUCT_ONLY`` -- a name with no version. Usable for "this product is present",
   never for "this product is vulnerable".

CPE 2.3 AND PURL, AND WHEN TO USE WHICH
---------------------------------------
* **CPE 2.3** for OS and installed software products matched against NVD
  ``cpeMatch`` criteria (``cpe:2.3:a:vendor:product:version:...``).
* **PURL** for package ecosystems (``pkg:npm/lodash@4.17.20``), where versions follow
  an ecosystem's own semantics and NVD's CPE does not apply.

Both are produced where possible, and the original observed string is always kept:
a normalisation that loses the raw text cannot be audited, and a customer disputing
an exposure needs to see exactly what was observed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class Confidence(str, Enum):
    """How much the evidence supports the identifier.

    Ordered weakest to strongest so callers can compare with ``>=`` semantics via
    ``CONFIDENCE_RANK``. A match may never be labelled "confirmed" below CONFIRMED.
    """

    UNKNOWN = "unknown"
    PRODUCT_ONLY = "product_only"
    POSSIBLE = "possible"
    PROBABLE = "probable"
    CONFIRMED = "confirmed"


CONFIDENCE_RANK = {
    Confidence.UNKNOWN: 0,
    Confidence.PRODUCT_ONLY: 1,
    Confidence.POSSIBLE: 2,
    Confidence.PROBABLE: 3,
    Confidence.CONFIRMED: 4,
}


class Source(str, Enum):
    LOCKFILE = "lockfile"
    SBOM = "sbom"
    BANNER = "banner"
    PACKAGE_METADATA = "package_metadata"
    TLS = "tls"
    DECLARED = "declared"          # typed in by the customer
    DERIVED = "derived"            # inferred by us, weakest


@dataclass
class Fingerprint:
    """One observed product/package on one asset.

    ``version`` MUST be empty when the observation did not contain one. There is no
    sentinel like ``"unknown"`` because a sentinel gets compared as a version by
    careless code; empty string is falsy and forces the caller to handle absence.
    """

    asset: str
    product: str
    vendor: str = ""
    version: str = ""
    confidence: Confidence = Confidence.UNKNOWN
    source: Source = Source.DERIVED
    cpe: str = ""
    purl: str = ""
    ecosystem: str = ""
    # The exact text observed, kept for audit and for a customer to dispute.
    raw: str = ""
    evidence: str = ""
    # True when the observation gave a RANGE (e.g. "^4.17.0") rather than a version.
    version_is_range: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asset": self.asset, "product": self.product, "vendor": self.vendor,
            "version": self.version, "confidence": self.confidence.value,
            "source": self.source.value, "cpe": self.cpe, "purl": self.purl,
            "ecosystem": self.ecosystem, "raw": self.raw, "evidence": self.evidence,
            "version_is_range": self.version_is_range,
            "has_exact_version": bool(self.version) and not self.version_is_range,
        }


# --------------------------------------------------------------- CPE helpers
def _cpe_escape(value: str) -> str:
    """Escape a CPE 2.3 component.

    CPE 2.3 requires backslash-escaping of ``\\ ? * ! " # $ % & ' ( ) + , / : ; < = >
    @ [ ] ^ ` { | } ~`` and a hyphen only at the start/end. Getting this wrong
    produces a CPE that silently never matches NVD criteria, which is a
    false-negative nobody notices.
    """
    if not value:
        return "*"
    special = r'\\?*!"#$%&\'()+,/:;<=>@[\]^`{|}~'
    out = []
    for ch in value:
        if ch in special:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _cpe_part(value: str) -> str:
    r"""Escape a component UNLESS it is the ANY wildcard.

    ``*`` must pass through unescaped: CPE 2.3 defines it as the ANY value, and
    escaping it to ``\*`` produces a literal asterisk that matches nothing. That
    failure is silent -- the CPE looks valid, just never matches -- so it is split
    out here rather than handled inline where it was missed once already.
    """
    text = (value or "").strip()
    if text in ("", "*"):
        return "*"
    return _cpe_escape(text)


def build_cpe(vendor: str, product: str, version: str = "") -> str:
    """Build a CPE 2.3.0 formatted string.

    ``*`` for the unknown parts, per the spec's ANY wildcard. A CPE with an unknown
    version is still useful for "is this product present in the catalogue", but must
    not be used for version-boundary matching.
    """
    v = _cpe_part((vendor or "").lower())
    p = _cpe_part((product or "").lower())
    ver = _cpe_part(version)
    return "cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*" % (v, p, ver)


def parse_cpe(cpe: str) -> Dict[str, str]:
    """Split a CPE 2.3 string into its parts, tolerating escapes.

    Returns ``{}`` for anything that is not a well-formed CPE 2.3 value. Callers must
    treat that as "not a CPE" rather than guessing.
    """
    if not cpe or not cpe.startswith("cpe:2.3:"):
        return {}
    body = cpe[len("cpe:2.3:"):]
    # Split on unescaped colons.
    parts: List[str] = []
    current: List[str] = []
    escaped = False
    for ch in body:
        if escaped:
            current.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
            current.append(ch)
        elif ch == ":":
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))

    keys = ("part", "vendor", "product", "version", "update", "edition",
            "language", "sw_edition", "target_sw", "target_hw", "other")
    if len(parts) < 3:
        return {}
    # strict=False: a short `parts` list truncates by design; the caller fills gaps.
    out = {k: (v if v != "*" else "") for k, v in zip(keys, parts, strict=False)}
    return out


# --------------------------------------------------------------- PURL helpers
# Ecosystem name -> PURL type. Only types we actually support are listed; an
# unknown ecosystem produces no PURL rather than a wrong one.
PURL_TYPES = {
    "npm": "npm", "pypi": "pypi", "maven": "maven", "golang": "golang",
    "cargo": "cargo", "composer": "composer", "nuget": "nuget",
    "gem": "gem", "deb": "deb", "rpm": "rpm", "apk": "apk",
}


def build_purl(ecosystem: str, name: str, version: str = "") -> str:
    """Build a package URL.

    See https://github.com/package-url/purl-spec. Namespace handling differs per
    type (``@scope/name`` for npm, ``group:artifact`` for Maven), so the caller is
    expected to pass an already-split name where relevant; this function only
    encodes and does not reinterpret.
    """
    ecos = (ecosystem or "").strip().lower()
    purl_type = PURL_TYPES.get(ecos)
    if not purl_type or not name:
        return ""

    name = name.strip().lstrip("/")
    # PURL requires the scope separator preserved but the leading '@' removed into
    # the namespace for npm. Keep it simple and spec-valid: encode as-is.
    encoded = name.replace(" ", "%20")
    if version:
        return "pkg:%s/%s@%s" % (purl_type, encoded, version.strip())
    return "pkg:%s/%s" % (purl_type, encoded)


# ------------------------------------------------------- observation parsers
_BANNER_RULES: List[Tuple[re.Pattern, str, str]] = [
    # (pattern, vendor, product) -- ordered most specific first.
    (re.compile(r"nginx(?:/([\d.]+))?", re.I), "f5", "nginx"),
    (re.compile(r"Apache(?:/([\d.]+))?", re.I), "apache", "http_server"),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.I), "microsoft", "internet_information_services"),
    (re.compile(r"OpenSSH[_-]([\d.p]+)", re.I), "openbsd", "openssh"),
    (re.compile(r"\bJetty(?:/([\d.]+))?", re.I), "eclipse", "jetty"),
    (re.compile(r"\bTomcat(?:/([\d.]+))?", re.I), "apache", "tomcat"),
    (re.compile(r"\bExpress\b", re.I), "expressjs", "express"),
    (re.compile(r"\bPHP/([\d.]+)", re.I), "php", "php"),
    (re.compile(r"\bWordPress\s*([\d.]+)?", re.I), "wordpress", "wordpress"),
]


def from_http_headers(asset: str, headers: Dict[str, str]) -> List[Fingerprint]:
    """Fingerprint from response headers.

    Only two headers reliably name software: ``Server`` and ``X-Powered-By``.
    Everything else is a guess, and guesses here become false positives downstream.

    A version is recorded ONLY when the header literally contained one. A bare
    ``Server: nginx`` yields ``version=""`` with ``PRODUCT_ONLY`` confidence.
    """
    out: List[Fingerprint] = []
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}

    for header_name in ("server", "x-powered-by"):
        value = lowered.get(header_name, "")
        if not value:
            continue
        for pattern, vendor, product in _BANNER_RULES:
            m = pattern.search(value)
            if not m:
                continue
            version = ""
            if m.groups():
                version = (m.group(1) or "").strip()
            # A version looking like "1.2.3" is banner-asserted -> PROBABLE.
            # No version -> PRODUCT_ONLY.
            confidence = Confidence.PROBABLE if version else Confidence.PRODUCT_ONLY
            out.append(Fingerprint(
                asset=asset, product=product, vendor=vendor, version=version,
                confidence=confidence, source=Source.BANNER,
                cpe=build_cpe(vendor, product, version),
                raw="%s: %s" % (header_name, value),
                evidence="HTTP response header %r" % header_name,
            ))
            break  # one product per header; the rules are ordered by specificity
    return out


_LOCKFILE_SIGNATURES = {
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "requirements.txt": "pypi",
    "poetry.lock": "pypi",
    "Pipfile.lock": "pypi",
    "go.mod": "golang",
    "go.sum": "golang",
    "Cargo.lock": "cargo",
    "composer.lock": "composer",
    "packages.config": "nuget",
    "Gemfile.lock": "gem",
}


# Manifests are NOT lockfiles: they declare ranges, not resolved versions. They need
# their own map because `package.json` must still be recognised as npm (so the range
# can be matched to the right ecosystem) while never being treated as an exact pin.
_MANIFEST_SIGNATURES = {
    "package.json": "npm",
    "pyproject.toml": "pypi",
    "setup.py": "pypi",
    "Pipfile": "pypi",
    "pom.xml": "maven",
    "build.gradle": "maven",
    "build.gradle.kts": "maven",
    "Cargo.toml": "cargo",
    "composer.json": "composer",
    "Gemfile": "gem",
}


def ecosystem_for_file(filename: str) -> str:
    """Map a manifest or lockfile filename to a package ecosystem.

    Returns ``""`` for an unknown file rather than guessing, because a wrong
    ecosystem would query the wrong advisory corpus.
    """
    base = (filename or "").rsplit("/", 1)[-1]
    return _LOCKFILE_SIGNATURES.get(base) or _MANIFEST_SIGNATURES.get(base, "")


def from_lockfile(asset: str, filename: str, packages: List[Tuple[str, str]]) -> List[Fingerprint]:
    """Fingerprint from a parsed lockfile.

    ``packages`` is ``[(name, exact_version)]``. This is the strongest tier: an exact
    resolved version for a known ecosystem, which is what a *confirmed* CVE match
    requires.
    """
    ecos = ecosystem_for_file(filename)
    if not ecos:
        return []
    out: List[Fingerprint] = []
    for name, version in packages:
        if not name:
            continue
        out.append(Fingerprint(
            asset=asset, product=name, version=(version or "").strip(),
            confidence=Confidence.CONFIRMED if version else Confidence.PRODUCT_ONLY,
            source=Source.LOCKFILE, ecosystem=ecos,
            purl=build_purl(ecos, name, version or ""),
            raw="%s@%s" % (name, version or "?"),
            evidence="lockfile %s" % filename,
        ))
    return out


_RANGE_PREFIXES = ("^", "~", ">=", "<=", ">", "<", "=", "~>", "*")


def from_manifest_dependency(asset: str, filename: str, name: str, spec: str) -> Optional[Fingerprint]:
    """Fingerprint from a manifest dependency RANGE (not a lockfile).

    ``^4.17.0`` is not version 4.17.0 -- it is "4.x at or above 4.17.0", which may
    resolve to a patched release. Recording it as an exact version is the single
    most common way a scanner reports a false vulnerability, so the range is kept
    and ``version_is_range`` is set. Confidence is POSSIBLE, never CONFIRMED.
    """
    ecos = ecosystem_for_file(filename)
    if not ecos or not name:
        return None

    cleaned = (spec or "").strip()
    is_range = any(cleaned.startswith(p) for p in _RANGE_PREFIXES) or "||" in cleaned

    version = ""
    if cleaned and not is_range and re.match(r"^\d[\w.\-+]*$", cleaned):
        version = cleaned

    return Fingerprint(
        asset=asset, product=name, version=version,
        confidence=Confidence.POSSIBLE if is_range else Confidence.PROBABLE,
        source=Source.PACKAGE_METADATA, ecosystem=ecos,
        purl=build_purl(ecos, name, version),
        raw="%s: %s" % (name, cleaned),
        evidence="manifest %s" % filename,
        version_is_range=is_range,
    )


def from_tls_certificate(asset: str, san: List[str], issuer: str = "") -> Fingerprint:
    """A TLS certificate yields NO software fingerprint.

    This function exists to make that explicit rather than leaving it to chance.
    A certificate names hostnames and an issuer; it says nothing about the software
    serving the connection. Inventing a product from a certificate is exactly the
    kind of confident-sounding guess this module refuses to make.

    It returns a PRODUCT_ONLY record describing the certificate itself so the asset
    inventory can still record that TLS exists.
    """
    return Fingerprint(
        asset=asset, product="tls-certificate", vendor="",
        version="", confidence=Confidence.PRODUCT_ONLY, source=Source.TLS,
        raw=",".join((san or [])[:10])
        , evidence="TLS certificate presented (issuer=%s); no software version inferred" % (issuer or "unknown"),
    )


def from_declared(asset: str, spec: str) -> Optional[Fingerprint]:
    """Fingerprint from a customer-typed ``vendor:product:version`` string.

    Declared data is honest but unverified: the customer says they run it. Treat as
    PROBABLE -- good enough to match on, not good enough to call confirmed.
    """
    text = (spec or "").strip()
    if not text:
        return None

    # Accept the shapes people actually type.
    text = text.replace(" ", ":")
    parts = [p for p in text.split(":") if p]
    if not parts:
        return None

    if len(parts) >= 3:
        vendor, product, version = parts[0], parts[1], parts[2]
    elif len(parts) == 2:
        # Ambiguous: could be vendor:product or product:version.
        if re.match(r"^\d", parts[1]):
            vendor, product, version = "", parts[0], parts[1]
        else:
            vendor, product, version = parts[0], parts[1], ""
    else:
        vendor, product, version = "", parts[0], ""

    return Fingerprint(
        asset=asset, product=product.lower(), vendor=vendor.lower(),
        version=version.strip(),
        confidence=Confidence.PROBABLE if version else Confidence.PRODUCT_ONLY,
        source=Source.DECLARED,
        cpe=build_cpe(vendor, product, version),
        raw=spec,
        evidence="declared by the customer",
    )


def is_matchable_version(fp: Fingerprint) -> bool:
    """Can this fingerprint support a version-boundary match?

    Only an exact, non-range version can. This is the gate that stops "nginx" from
    matching every nginx CVE in the catalogue.
    """
    return bool(fp.version) and not fp.version_is_range


def rank(fp: Fingerprint) -> int:
    return CONFIDENCE_RANK.get(fp.confidence, 0)
