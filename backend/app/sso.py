"""SSO protocol primitives: OIDC (code + PKCE, JWKS/RS256) and SAML 2.0 assertion
validation.

WHY THIS MODULE IS SEPARATE FROM THE ROUTER
-------------------------------------------
Every security decision in SSO lives in a pure function that can be tested without HTTP,
a database, or a network. The router then becomes an orchestration layer: fetch config,
call these, record the result. That split is what makes the security properties
assertable -- a test can hand `validate_id_token` a forged token and expect a specific
rejection, rather than driving a browser flow and hoping.

WHAT IS DELIBERATELY IMPLEMENTED RATHER THAN DELEGATED
-----------------------------------------------------
PyJWT is NOT a dependency of this project (`backend/requirements.txt` pins exactly and
no JWT library beyond the local HS256 helper is installed). Pulling one in to verify an
IdP signature would add a supply-chain surface to the single most security-sensitive
code path in the product. So RS256 verification is implemented here on `cryptography`
(already a dependency for Fernet): parse the JWK, build an RSA public key, verify
PKCS1v15/SHA-256 over the signing input, and compare bytes. That is the whole of what a
JWT library does for RS256 verification.

EVERY CHECK BELOW EXISTS BECAUSE SKIPPING IT IS A KNOWN ATTACK
--------------------------------------------------------------
  alg=none / alg confusion   -> reject anything not exactly RS256
  signature not checked      -> verify over the exact header.payload bytes
  wrong issuer               -> exact string match against the configured issuer
  wrong audience             -> aud must contain THIS client_id
  replayed token             -> nonce must equal the stored nonce, single-use
  replayed assertion         -> assertion id tracked, plus NotOnOrAfter
  expired / not-yet-valid    -> exp/iat/nbf with a bounded clock skew
  XXE / billion laughs       -> defusedxml refuses entity expansion entirely
  unsigned SAML assertion    -> a missing signature is a rejection, not a warning

CLOCK SKEW is +-120s, configurable. Too small breaks honest IdPs with slightly offset
clocks; too large extends the window in which a stolen assertion is usable.
"""

from __future__ import annotations

import base64
import binascii
import datetime as _dt
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

# ------------------------------------------------------------------ constants
#
# Protocol names live here as well as in models_identity, deliberately. This module is the
# PROTOCOL layer: it must be importable and testable without the ORM, so it cannot depend
# on a model module for its own vocabulary. `models_identity` imports nothing from here,
# so the two string constants are duplicated values, not duplicated logic -- and a test
# asserts they agree so the pair cannot drift.
PROTOCOL_OIDC = "oidc"
PROTOCOL_SAML = "saml"

# Named provider presets. `generic_*` is first-class: the brief requires arbitrary
# standards-compliant providers, so a preset is a CONVENIENCE (prefilled endpoints), never
# an allowlist. Kept in step with models_identity.PROVIDER_PRESETS by a test.
PROVIDER_PRESETS = (
    "entra",
    "okta",
    "google_workspace",
    "generic_oidc",
    "generic_saml",
)

ALLOWED_ALGS = ("RS256",)  # RS256 ONLY. HS256 against an IdP JWKS is the classic confusion bug.
DEFAULT_CLOCK_SKEW_S = 120
MAX_TOKEN_BYTES = 16 * 1024

# SAML XMLDSig namespaces. Namespace-agnostic matching would let an attacker put an
# unsigned assertion in a namespace we do not check.
NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"


class SsoError(Exception):
    """A rejected SSO attempt.

    Carries a SHORT, non-secret reason suitable for an audit row and a user-facing error.
    Never includes a token, assertion or key material.
    """

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


# =========================================================== small utilities

def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str):
        raise SsoError("malformed_token", "segment is not a string")
    text = value.strip()
    pad = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except (binascii.Error, ValueError) as exc:
        raise SsoError("malformed_token", "segment is not base64url") from exc


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _now_utc() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _as_utc(ts: float) -> _dt.datetime:
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc)


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two secrets without leaking their common prefix length."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ============================================================= PKCE + state

def new_state() -> str:
    """A 256-bit unpredictable `state`.

    32 bytes, not 16: this is the anti-CSRF value for an authentication redirect, and
    collisions or predictability are exactly what it defends against.
    """
    return secrets.token_urlsafe(32)


def new_nonce() -> str:
    return secrets.token_urlsafe(32)


def new_pkce_verifier() -> str:
    """A PKCE code_verifier per RFC 7636: 43-128 chars from the unreserved set."""
    return secrets.token_urlsafe(48)


def pkce_challenge(verifier: str) -> str:
    """S256 challenge. Plain is NOT offered: it provides no protection against an
    attacker who can read the authorization request."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return _b64url_encode(digest)


# ================================================================ OIDC JWKS

@dataclass(frozen=True)
class RsaJwk:
    kid: str
    n: bytes
    e: int


def parse_jwks(document: Dict[str, Any]) -> Dict[str, RsaJwk]:
    """Index RSA signing keys by `kid` from a JWKS document.

    Non-RSA keys and keys marked for encryption (`use: enc`) are skipped rather than
    erroring: a JWKS legitimately carries them, and refusing the whole document because
    of an EC key would break login for no security benefit.
    """
    if not isinstance(document, dict):
        raise SsoError("jwks_malformed", "JWKS is not a JSON object")
    keys = document.get("keys")
    if not isinstance(keys, list):
        raise SsoError("jwks_malformed", "JWKS has no `keys` array")

    out: Dict[str, RsaJwk] = {}
    for entry in keys:
        if not isinstance(entry, dict):
            continue
        if entry.get("kty") != "RSA":
            continue
        if entry.get("use") not in (None, "sig"):
            continue
        if entry.get("alg") not in (None, "RS256"):
            continue
        kid = entry.get("kid")
        n_b64 = entry.get("n")
        e_b64 = entry.get("e")
        if not isinstance(kid, str) or not isinstance(n_b64, str) or not isinstance(e_b64, str):
            continue
        try:
            modulus = _b64url_decode(n_b64)
            exponent_raw = _b64url_decode(e_b64)
        except SsoError:
            continue
        if not modulus or not exponent_raw:
            continue
        exponent = int.from_bytes(exponent_raw, "big")
        # A 1 or 3 exponent is a broken/degenerate key, not a usable RSA key.
        if exponent < 65537:
            continue
        if len(modulus) < 256:  # < 2048 bits
            continue
        out[kid] = RsaJwk(kid=kid, n=modulus, e=exponent)

    if not out:
        raise SsoError("jwks_no_usable_key", "JWKS contains no RSA signing key")
    return out


def _rsa_public_key(jwk: RsaJwk):
    from cryptography.hazmat.primitives.asymmetric import rsa

    return rsa.RSAPublicNumbers(jwk.e, int.from_bytes(jwk.n, "big")).public_key()


def _verify_rs256(signing_input: bytes, signature: bytes, jwk: RsaJwk) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    try:
        _rsa_public_key(jwk).verify(signature, signing_input, padding.PKCS1v15(),
                                    hashes.SHA256())
        return True
    except InvalidSignature:
        return False
    except Exception:  # noqa: BLE001 - a malformed key is a failed verification
        return False


# ============================================================ ID TOKEN CHECK

@dataclass
class IdTokenClaims:
    subject: str
    email: str
    name: str
    issuer: str
    audience: List[str]
    expires_at: _dt.datetime
    nonce: str
    raw: Dict[str, Any]


def validate_id_token(
    token: str,
    *,
    jwks: Dict[str, RsaJwk],
    expected_issuer: str,
    expected_audience: str,
    expected_nonce: str,
    email_claim: str = "email",
    name_claim: str = "name",
    clock_skew_s: int = DEFAULT_CLOCK_SKEW_S,
    now: Optional[_dt.datetime] = None,
) -> IdTokenClaims:
    """Verify an OIDC ID token and return its identity claims, or raise SsoError.

    ORDER OF CHECKS IS DELIBERATE: the signature is verified BEFORE any claim is read or
    trusted. A body inspected first is a body an attacker can steer the error messages of,
    and reading `iss` from an unverified token to pick a key is the key-injection bug.
    """
    if not isinstance(token, str) or not token:
        raise SsoError("missing_id_token")
    if len(token) > MAX_TOKEN_BYTES:
        raise SsoError("id_token_too_large", "%d bytes" % len(token))

    parts = token.split(".")
    if len(parts) != 3:
        raise SsoError("malformed_token", "a JWS compact serialisation has 3 segments")
    header_b64, payload_b64, signature_b64 = parts

    try:
        header = json.loads(_b64url_decode(header_b64))
    except (ValueError, SsoError) as exc:
        raise SsoError("malformed_token", "header is not JSON") from exc
    if not isinstance(header, dict):
        raise SsoError("malformed_token", "header is not an object")

    alg = header.get("alg")
    if alg not in ALLOWED_ALGS:
        # This single line is what stops `alg: none` and HS256-vs-JWKS confusion.
        raise SsoError("unacceptable_algorithm", "alg=%r; only RS256 is accepted" % (alg,))

    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in jwks:
        raise SsoError("unknown_signing_key", "kid=%r is not in the JWKS" % (kid,))
    jwk = jwks[kid]

    signing_input = (header_b64 + "." + payload_b64).encode("ascii")
    signature = _b64url_decode(signature_b64)
    if not _verify_rs256(signing_input, signature, jwk):
        raise SsoError("bad_signature")

    # ---- ONLY NOW is the body trusted ------------------------------------
    try:
        claims = json.loads(_b64url_decode(payload_b64))
    except (ValueError, SsoError) as exc:
        raise SsoError("malformed_token", "payload is not JSON") from exc
    if not isinstance(claims, dict):
        raise SsoError("malformed_token", "payload is not an object")

    moment = now or _now_utc()
    skew = _dt.timedelta(seconds=max(0, int(clock_skew_s)))

    issuer = claims.get("iss")
    if not isinstance(issuer, str) or not issuer:
        raise SsoError("missing_issuer")
    # Exact match. A prefix/substring check is how `https://login.microsoftonline.com/`
    # vs `.../evil/` gets accepted.
    if issuer.rstrip("/") != (expected_issuer or "").rstrip("/"):
        raise SsoError("issuer_mismatch", "iss=%r" % (issuer[:120],))

    aud = claims.get("aud")
    audiences = [aud] if isinstance(aud, str) else list(aud) if isinstance(aud, list) else []
    if not any(isinstance(a, str) and constant_time_equals(a, expected_audience)
               for a in audiences):
        raise SsoError("audience_mismatch", "aud does not contain this client_id")

    # `azp` must equal our client_id when present: it names the party the token was
    # issued TO, and a mismatch means the token was minted for another relying party.
    azp = claims.get("azp")
    if isinstance(azp, str) and azp and not constant_time_equals(azp, expected_audience):
        raise SsoError("authorized_party_mismatch", "azp=%r" % (azp[:120],))

    exp = claims.get("exp")
    if not isinstance(exp, (int, float)):
        raise SsoError("missing_expiry")
    expires_at = _as_utc(float(exp))
    if moment - skew > expires_at:
        raise SsoError("token_expired", "expired at %s" % expires_at.isoformat())

    nbf = claims.get("nbf")
    if isinstance(nbf, (int, float)) and moment + skew < _as_utc(float(nbf)):
        raise SsoError("token_not_yet_valid")

    iat = claims.get("iat")
    if isinstance(iat, (int, float)) and moment + skew < _as_utc(float(iat)):
        raise SsoError("token_issued_in_future")

    # NONCE is the replay defence for the code flow. A provider that echoes no nonce
    # cannot be accepted here, because accepting it would silently disable the check.
    nonce = claims.get("nonce")
    if not expected_nonce:
        raise SsoError("missing_expected_nonce", "server did not record a nonce")
    if not isinstance(nonce, str) or not constant_time_equals(nonce, expected_nonce):
        raise SsoError("nonce_mismatch")

    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise SsoError("missing_subject")

    email = claims.get(email_claim) or claims.get("email") or claims.get("preferred_username") or ""
    if not isinstance(email, str):
        email = ""
    name = claims.get(name_claim) or claims.get("name") or ""
    if not isinstance(name, str):
        name = ""

    return IdTokenClaims(
        subject=subject,
        email=email.strip().lower(),
        name=name.strip(),
        issuer=issuer,
        audience=audiences,
        expires_at=expires_at,
        nonce=nonce,
        raw=claims,
    )


# ============================================================== SAML 2.0
#
# XPath here is built with a helper rather than written inline. lxml treats `ns=` as an
# XPath VARIABLE binding (passing a dict there raises "Unknown return type: dict"), and
# prefix maps require every prefix declared or the expression fails with "Undefined
# namespace prefix". A predicate on local-name() + namespace-uri(), generated by
# `_xp()`, needs neither: the URI is inlined as a literal, so a typo cannot silently
# match nothing.

NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"

_SAML_RESPONSE_MAX_BYTES = 512 * 1024


def _xp(tag: str, uri: str, axis: str = "./") -> str:
    """Build a namespace-exact XPath step, e.g. `./*[local-name()='Subject' and ...]`."""
    return "%s*[local-name()='%s' and namespace-uri()='%s']" % (axis, tag, uri)


def _make_parser():
    """A parser that cannot expand entities, fetch anything, or blow up on nesting.

    Each flag closes a specific documented attack on an XML endpoint that accepts
    unauthenticated input:

      resolve_entities=False  an external entity is never resolved, so
                              `SYSTEM "file:///etc/passwd"` reads nothing
      no_network=True         no DTD or entity may cause an outbound request
      load_dtd=False          an internal DTD subset cannot declare entities at all
      huge_tree=False         depth/size ceilings, so entity expansion cannot consume
                              unbounded memory (billion laughs)
      recover=False           malformed XML is an error, never a best-effort parse --
                              best-effort parsing is how a wrapped assertion survives
    """
    from lxml import etree

    return etree.XMLParser(resolve_entities=False, no_network=True,
                           load_dtd=False, huge_tree=False, recover=False)


def _safe_parse_xml(raw):
    """Parse SAML XML with entity expansion and external entities DISABLED.

    A SAML POST body is attacker-supplied XML reaching an XML parser before any
    authentication succeeds. That is the textbook position for XXE and billion-laughs,
    and both are file-read or denial-of-service bugs on the authentication endpoint
    itself.
    """
    from lxml import etree

    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise SsoError("saml_empty")
    if len(raw) > _SAML_RESPONSE_MAX_BYTES:
        raise SsoError("saml_too_large", "%d bytes" % len(raw))
    try:
        return etree.fromstring(raw, parser=_make_parser())
    except SsoError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise SsoError("saml_malformed", type(exc).__name__) from exc


@dataclass
class SamlAssertion:
    subject_name_id: str
    email: str
    display_name: str
    audience: str
    recipient: str
    not_on_or_after: Optional[_dt.datetime]
    not_before: Optional[_dt.datetime]
    assertion_id: str
    attributes: Dict[str, List[str]]


def _text(node) -> str:
    return (node.text or "").strip() if node is not None else ""


def _parse_instant(value: str) -> Optional[_dt.datetime]:
    """Parse an XML Schema dateTime. Returns None for empty or unparseable input."""
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed.astimezone(_dt.timezone.utc)


def validate_saml_response(
    raw_xml,
    *,
    idp_certificate_pem: str,
    expected_audience: str,
    expected_recipient: str,
    expected_in_response_to: str = "",
    clock_skew_s: int = DEFAULT_CLOCK_SKEW_S,
    now: Optional[_dt.datetime] = None,
) -> SamlAssertion:
    """Verify a SAML Response and return the identity it asserts.

    THE THREE THINGS THAT MAKE THIS SAFE
    ------------------------------------
    1. The SIGNATURE IS VERIFIED over the assertion's own canonical form, using the
       configured IdP certificate. No signature, or a signature over a DIFFERENT element
       (the classic XML Signature Wrapping attack), is a rejection.
    2. The assertion that is VERIFIED is the SAME OBJECT whose claims are read. After
       verification the code reads subject/conditions from that exact element -- it does
       not re-query the document by id, which is what makes wrapping work.
    3. Audience, recipient and NotOnOrAfter are each checked. Each prevents a different
       replay: wrong-audience, wrong-destination, expired.
    """
    tree = _safe_parse_xml(raw_xml)

    responses = tree.xpath(_xp("Response", NS_SAMLP, "//"))
    if not responses:
        raise SsoError("saml_no_response", "no SAML Response element")
    response = responses[0]

    # ---- 1. locate the assertion THIS response carries -------------------
    assertions = response.xpath(_xp("Assertion", NS_SAML, ".//"))
    if not assertions:
        raise SsoError("saml_no_assertion")
    if len(assertions) > 1:
        # Multiple assertions is either a profile we do not implement, or an attempt to
        # have us verify one and read another. Reject.
        raise SsoError("saml_multiple_assertions", "%d assertions" % len(assertions))
    assertion = assertions[0]

    # ---- 2. signature over THIS assertion --------------------------------
    _verify_saml_signature(assertion, idp_certificate_pem)

    # ---- 3. read claims from the SAME verified element -------------------
    issuer_nodes = assertion.xpath(_xp("Issuer", NS_SAML))
    if not issuer_nodes:
        raise SsoError("saml_missing_issuer")

    subject_nodes = assertion.xpath(_xp("Subject", NS_SAML) + "/" + _xp("NameID", NS_SAML))
    if not subject_nodes:
        raise SsoError("saml_missing_subject")
    subject_name_id = _text(subject_nodes[0])
    if not subject_name_id:
        raise SsoError("saml_missing_subject")

    assertion_id = assertion.get("ID") or assertion.get("Id") or ""
    if not assertion_id:
        raise SsoError("saml_missing_assertion_id")

    # ---- 4. conditions: audience + validity window -----------------------
    audience = ""
    not_before = None
    not_on_or_after = None
    for conditions in assertion.xpath(_xp("Conditions", NS_SAML)):
        not_before = _parse_instant(conditions.get("NotBefore", ""))
        not_on_or_after = _parse_instant(conditions.get("NotOnOrAfter", ""))
        for aud in conditions.xpath(_xp("AudienceRestriction", NS_SAML)
                                    + "/" + _xp("Audience", NS_SAML)):
            candidate = _text(aud)
            if candidate and constant_time_equals(candidate, expected_audience):
                audience = candidate
                break

    if not expected_audience:
        raise SsoError("saml_no_expected_audience", "configuration has no audience")
    if not audience:
        raise SsoError("saml_audience_mismatch",
                       "assertion audience does not match this workspace")

    moment = now or _now_utc()
    skew = _dt.timedelta(seconds=max(0, int(clock_skew_s)))
    if not_on_or_after is not None and moment - skew >= not_on_or_after:
        raise SsoError("saml_assertion_expired",
                       "NotOnOrAfter=%s" % not_on_or_after.isoformat())
    if not_before is not None and moment + skew < not_before:
        raise SsoError("saml_assertion_not_yet_valid")

    # ---- 5. destination / recipient --------------------------------------
    destination = response.get("Destination", "") or ""
    if expected_recipient and destination:
        if not constant_time_equals(destination.strip(), expected_recipient.strip()):
            raise SsoError("saml_destination_mismatch", "Destination is not this ACS URL")

    recipients = assertion.xpath(_xp("Subject", NS_SAML) + "/"
                                + _xp("SubjectConfirmation", NS_SAML) + "/"
                                + _xp("SubjectConfirmationData", NS_SAML))
    recipient = ""
    for node in recipients:
        candidate = (node.get("Recipient") or "").strip()
        if candidate:
            recipient = candidate
            break
    if expected_recipient and recipient and not constant_time_equals(recipient,
                                                                    expected_recipient):
        raise SsoError("saml_recipient_mismatch", "Recipient is not this ACS URL")

    # ---- 6. InResponseTo correlation -------------------------------------
    if expected_in_response_to:
        in_response_to = (response.get("InResponseTo") or "").strip()
        # An IdP-initiated response has no InResponseTo; when correlation is REQUIRED, a
        # missing value is a rejection because we cannot prove we started the flow.
        if not in_response_to or not constant_time_equals(in_response_to,
                                                          expected_in_response_to):
            raise SsoError("saml_response_not_correlated")

    # ---- 7. attributes ---------------------------------------------------
    attributes: Dict[str, List[str]] = {}
    for attr in assertion.xpath(_xp("AttributeStatement", NS_SAML)
                                + "/" + _xp("Attribute", NS_SAML)):
        key = attr.get("Name") or attr.get("FriendlyName") or ""
        if not key:
            continue
        # AttributeValue is namespace-qualified differently by different IdPs, so it is
        # matched on local-name alone -- this is a VALUE lookup, not a security decision.
        values = [_text(v) for v in attr.xpath("./*[local-name()='AttributeValue']")]
        attributes[key] = [v for v in values if v]

    email = ""
    for key in ("email", "mail", "emailaddress", "urn:oid:0.9.2342.19200300.100.1.3",
                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"):
        for candidate_key, values in attributes.items():
            if candidate_key.strip().lower() == key.lower() and values:
                email = values[0]
                break
        if email:
            break
    if not email and "@" in subject_name_id:
        email = subject_name_id

    display_name = ""
    for key in ("displayname", "name", "cn",
                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"):
        for candidate_key, values in attributes.items():
            if candidate_key.strip().lower() == key.lower() and values:
                display_name = values[0]
                break
        if display_name:
            break

    return SamlAssertion(
        subject_name_id=subject_name_id,
        email=email.strip().lower(),
        display_name=display_name.strip(),
        audience=audience,
        recipient=recipient,
        not_on_or_after=not_on_or_after,
        not_before=not_before,
        assertion_id=assertion_id,
        attributes=attributes,
    )


def _verify_saml_signature(assertion, idp_certificate_pem: str) -> None:
    """Verify an enveloped XMLDSig over `assertion`.

    This is a deliberately NARROW implementation that supports the enveloped-signature
    profile every mainstream IdP emits (Entra, Okta, Google, ADFS):

      * exactly one Signature that is a DIRECT CHILD of the Assertion;
      * a single Reference whose URI is `#<assertion id>`;
      * transforms limited to enveloped-signature + c14n;
      * digest SHA-256, signature RSA-SHA256.

    A signature over the Response element instead, multiple References, an unexpected
    transform, or a Reference pointing anywhere other than this assertion is a
    REJECTION. Partial XMLDSig support that "mostly works" is how wrapping succeeds, so
    anything outside the profile fails closed.
    """
    import copy as _copy
    import hashlib

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from lxml import etree

    if not idp_certificate_pem or "BEGIN CERTIFICATE" not in idp_certificate_pem:
        raise SsoError("saml_no_idp_certificate")

    sig_nodes = assertion.xpath(_xp("Signature", NS_DS))
    if not sig_nodes:
        # A missing signature is not "unsigned but otherwise fine".
        raise SsoError("saml_assertion_unsigned")
    if len(sig_nodes) != 1:
        raise SsoError("saml_signature_ambiguous", "%d signatures" % len(sig_nodes))
    signature_node = sig_nodes[0]

    def one(tag: str):
        found = signature_node.xpath(_xp(tag, NS_DS))
        if not found:
            raise SsoError("saml_signature_malformed", tag)
        return found[0]

    signed_info = one("SignedInfo")
    signature_value_node = one("SignatureValue")

    def under(parent, tag: str):
        """A direct child of `parent`, or a malformed-signature rejection."""
        found = parent.xpath(_xp(tag, NS_DS))
        if not found:
            raise SsoError("saml_signature_malformed", tag)
        return found[0]

    references = signed_info.xpath(_xp("Reference", NS_DS))
    if len(references) != 1:
        # More than one Reference is the documented wrapping vector; unsupported.
        raise SsoError("saml_signature_multiple_references", "%d" % len(references))
    reference = references[0]
    uri = (reference.get("URI") or "").strip()

    assertion_id = assertion.get("ID") or assertion.get("Id") or ""
    if not assertion_id or uri != "#" + assertion_id:
        raise SsoError("saml_reference_not_this_assertion", "URI=%r" % (uri[:80],))

    transforms = [t.get("Algorithm", "") for t in reference.xpath(
        _xp("Transforms", NS_DS) + "/" + _xp("Transform", NS_DS))]
    allowed = {
        "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
        "http://www.w3.org/2001/10/xml-exc-c14n#",
        "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    }
    for transform in transforms:
        if transform not in allowed:
            raise SsoError("saml_unsupported_transform", transform[:120])

    digest_method = under(reference, "DigestMethod")
    digest_alg = digest_method.get("Algorithm", "")
    if digest_alg != "http://www.w3.org/2001/04/xmlenc#sha256":
        raise SsoError("saml_unsupported_digest", digest_alg[:120])

    sig_method = under(signed_info, "SignatureMethod")
    sig_alg = sig_method.get("Algorithm", "")
    if sig_alg != "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":
        raise SsoError("saml_unsupported_signature_method", sig_alg[:120])

    # ---- digest over the assertion, ENVELOPED (signature removed) --------
    exclusive = any("xml-exc-c14n" in t for t in transforms)
    scratch = _copy.deepcopy(assertion)
    for sig in scratch.xpath(_xp("Signature", NS_DS)):
        sig.getparent().remove(sig)
    canonical = etree.tostring(scratch, method="c14n", exclusive=exclusive,
                               with_comments=False)

    digest_value_node = under(reference, "DigestValue")
    try:
        expected_digest = base64.b64decode((_text(digest_value_node) or "").encode("ascii"),
                                           validate=False)
    except Exception as exc:  # noqa: BLE001
        raise SsoError("saml_signature_malformed", "DigestValue is not base64") from exc

    actual_digest = hashlib.sha256(canonical).digest()
    if not hmac.compare_digest(expected_digest, actual_digest):
        raise SsoError("saml_digest_mismatch")

    # ---- signature over canonicalised SignedInfo -------------------------
    signed_info_canonical = etree.tostring(signed_info, method="c14n", exclusive=exclusive,
                                           with_comments=False)
    try:
        signature_value = base64.b64decode(
            (_text(signature_value_node) or "").encode("ascii"), validate=False)
    except Exception as exc:  # noqa: BLE001
        raise SsoError("saml_signature_malformed", "SignatureValue is not base64") from exc
    if not signature_value:
        raise SsoError("saml_signature_empty")

    certificate = _load_x509(idp_certificate_pem)
    try:
        certificate.public_key().verify(signature_value, signed_info_canonical,
                                        padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise SsoError("saml_bad_signature") from exc
    except Exception as exc:  # noqa: BLE001
        raise SsoError("saml_signature_verification_failed", type(exc).__name__) from exc


def _load_x509(pem: str):
    from cryptography import x509

    text = (pem or "").strip()
    if "BEGIN CERTIFICATE" not in text:
        raise SsoError("saml_certificate_malformed", "not PEM")
    try:
        return x509.load_pem_x509_certificate(text.encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise SsoError("saml_certificate_malformed", type(exc).__name__) from exc


# ================================================== configuration validation

def _is_production() -> bool:
    """True when the deployment declares itself production."""
    import os

    return (os.environ.get("COMPLIANCE_ENV") or "").strip().lower() in {"prod", "production"}


def validate_https_url(value: str, *, allow_http_localhost: bool = True,
                       resolve: bool = True) -> str:
    """Require an absolute https URL that resolves to a PUBLIC address.

    WHY RESOLUTION IS PART OF VALIDATION
    ----------------------------------------------------------------
    Syntax checks alone were an SSRF hole. A tenant administrator supplies
    `discovery_url`, `jwks_uri`, `token_endpoint` and `saml_sso_url`, and the server fetches
    each one with `urllib.request.urlopen` BEFORE any user authenticates. Without an address
    check, `https://169.254.169.254/` reads cloud instance metadata and
    `http://127.0.0.1:8000/api/...` reaches the API's own loopback. Neither is a URL-syntax
    question, so neither was caught.

    The address gate is `compliance_os.ssrf`, the same validator the scanner uses: it rejects
    RFC1918, loopback, link-local (where metadata lives), CGNAT, IPv4-mapped IPv6, and
    single-label internal names such as `db` or `redis`.

    LOCAL IDPs STAY POSSIBLE. `allow_http_localhost` (the default, for development) permits
    http AND loopback. In production the default flips: https is required and loopback is only
    allowed when a caller explicitly asks for it, so a tenant cannot point a production login
    at the host's own loopback.
    """
    raw = (value or "").strip()
    if not raw:
        raise SsoError("url_required")
    parsed = urlparse(raw)
    if parsed.scheme not in ("https", "http"):
        raise SsoError("url_scheme", "must be http(s)")
    if not parsed.netloc:
        raise SsoError("url_host", "missing host")
    gen = parsed.hostname or ""
    host = gen.lower()
    if parsed.username or parsed.password:
        raise SsoError("url_credentials", "credentials in a URL are not accepted")

    local = host in ("localhost", "127.0.0.1", "::1", "host.docker.internal")
    if parsed.scheme == "http":
        if not (allow_http_localhost and local):
            raise SsoError("url_insecure", "https is required for %s" % host)

    if not resolve:
        return raw

    # A loopback hostname is only reachable when the caller allowed it.
    if local and not allow_http_localhost:
        raise SsoError("url_not_public", "%s is a loopback host" % host)

    try:
        from compliance_os import ssrf as _ssrf
    except Exception:  # pragma: no cover - the engine is always shipped
        return raw

    # A HOST THAT DOES NOT RESOLVE YET IS NOT A SECURITY FAILURE.
    #
    # This runs when an ADMIN SAVES a configuration, and again when we fetch. At save time a
    # hostname may legitimately be unresolvable from this container -- split-horizon DNS, a
    # staging IdP, an air-gapped test. Refusing it would reject the configuration itself; the
    # address check that actually matters is the one performed immediately before the socket
    # connects, inside `fetch_json`/`fetch_json_form`, where resolution failure is a 400 and
    # the name is then PINNED. So a resolution miss here is a pass; a private ADDRESS is still
    # a refusal whenever the name does resolve.
    try:
        _addresses = _ssrf.resolve_and_validate(
            gen, parsed.port or (443 if parsed.scheme == "https" else 80),
            allow_loopback=allow_http_localhost and local)
    except _ssrf.SSRFBlocked as exc:
        if "does not resolve" in str(exc):
            return raw
        raise SsoError("url_not_public", str(exc)[:200]) from exc
    return raw


def fetch_json(url: str, *, timeout: float = 10.0, max_bytes: int = 262144,
               allow_http_localhost: Optional[bool] = None) -> dict:
    """Fetch and parse a JSON document from a validated, DNS-PINNED URL.

    WHY THIS REPLACES `urlopen` DIRECTLY
    ------------------------------------
    Validating a URL and then calling `urlopen` resolves the name TWICE: once for the address
    check, once for the socket. An attacker who controls DNS answers the first query with a
    public address and the second with 169.254.169.254 -- classic rebinding, and the check
    is bypassed. Here the address is resolved once, every address is validated, and the
    socket then connects to that literal IP while the original hostname is kept for the Host
    header and TLS SNI. A rebind after validation cannot move the connection.

    `allow_http_localhost=None` means "use the deployment default": permissive outside
    production (so a local IdP works), strict inside it.
    """
    import http.client
    import json as _json

    from compliance_os import ssrf as _ssrf

    if allow_http_localhost is None:
        allow_http_localhost = not _is_production()

    validate_https_url(url, allow_http_localhost=allow_http_localhost, resolve=False)
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    loopback_ok = allow_http_localhost and hostname.lower() in {
        "localhost", "127.0.0.1", "::1", "host.docker.internal"}
    addresses = _ssrf.resolve_and_validate(hostname, port, allow_loopback=loopback_ok)

    import ssl as _ssl

    context = _ssl.create_default_context() if parsed.scheme == "https" else None
    last_error: Optional[Exception] = None
    for address in addresses:
        # Pinned: connect to the validated literal, never re-resolve.
        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        kwargs = {"timeout": timeout}
        if parsed.scheme == "https":
            kwargs["context"] = context
        conn = conn_cls(hostname, port, **kwargs)
        try:
            conn.sock = _ssrf.pinned_connection(hostname, address, port, timeout=timeout).__enter__()
            if context is not None:
                conn.sock = context.wrap_socket(conn.sock, server_hostname=hostname)
            conn.request("GET", path, headers={"Accept": "application/json",
                                               "User-Agent": "KratoSsec-SSO/1.0"})
            response = conn.getresponse()
            body = response.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise SsoError("json_too_large", "%d bytes" % len(body))
            if response.status >= 400:
                raise SsoError("fetch_failed", "HTTP %d" % response.status)
            document = _json.loads(body.decode("utf-8"))
            if not isinstance(document, dict):
                raise SsoError("json_invalid", "not a JSON object")
            return document
        except SsoError:
            raise
        except Exception as exc:  # noqa: BLE001 - try the next validated address
            last_error = exc
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    raise SsoError("fetch_failed", type(last_error).__name__ if last_error else "no address")


def fetch_json_form(url: str, body: bytes, *, timeout: float = 15.0,
                    max_bytes: int = 262144) -> dict:
    """POST a form body to a validated, DNS-PINNED URL and parse the JSON response.

    The token endpoint is the one outbound call that carries the client secret. It gets
    the same address validation and the same single resolution as `fetch_json`, so a
    tenant cannot aim the secret at an internal host, and a rebind cannot redirect it.
    """
    import http.client
    import json as _json

    from compliance_os import ssrf as _ssrf

    allow_http_localhost = not _is_production()
    validate_https_url(url, allow_http_localhost=allow_http_localhost, resolve=False)
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    loopback_ok = allow_http_localhost and hostname.lower() in {
        "localhost", "127.0.0.1", "::1", "host.docker.internal"}
    addresses = _ssrf.resolve_and_validate(hostname, port, allow_loopback=loopback_ok)

    import ssl as _ssl

    context = _ssl.create_default_context() if parsed.scheme == "https" else None
    last_error: Optional[Exception] = None
    for address in addresses:
        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        kwargs = {"timeout": timeout}
        if parsed.scheme == "https":
            kwargs["context"] = context
        conn = conn_cls(hostname, port, **kwargs)
        try:
            conn.sock = _ssrf.pinned_connection(hostname, address, port, timeout=timeout).__enter__()
            if context is not None:
                conn.sock = context.wrap_socket(conn.sock, server_hostname=hostname)
            conn.request("POST", path, body=body, headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "User-Agent": "KratoSsec-SSO/1.0",
            })
            response = conn.getresponse()
            raw = response.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise SsoError("json_too_large", "%d bytes" % len(raw))
            if response.status >= 400:
                raise SsoError("fetch_failed", "HTTP %d" % response.status)
            document = _json.loads(raw.decode("utf-8"))
            if not isinstance(document, dict):
                raise SsoError("json_invalid", "not a JSON object")
            return document
        except SsoError:
            raise
        except Exception as exc:  # noqa: BLE001
            last_error = exc
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    raise SsoError("fetch_failed", type(last_error).__name__ if last_error else "no address")


def email_domain_allowed(email: str, allowed_domains: str) -> bool:
    """Check an address against a comma-separated domain allowlist.

    An EMPTY allowlist means "no restriction" and is the documented default. A non-empty
    list is enforced strictly: exact domain match, no subdomain wildcard, so
    `evil.example.com` cannot ride on `example.com`.
    """
    domains = [d.strip().lower() for d in (allowed_domains or "").split(",") if d.strip()]
    if not domains:
        return True
    _, _, domain = (email or "").strip().lower().partition("@")
    if not domain:
        return False
    return domain in domains


def safe_return_to(value: str, default: str = "/dashboard") -> str:
    """Constrain a post-login redirect to a LOCAL path.

    An open redirect after authentication is a phishing primitive: a link to the real
    login page that lands the user on an attacker's site immediately after they type
    their password. Only a single-leading-slash path is accepted; `//host` and any
    absolute URL are refused.
    """
    raw = (value or "").strip()
    if not raw:
        return default
    if not raw.startswith("/") or raw.startswith("//") or raw.startswith("/\\"):
        return default
    if "://" in raw or any(c in raw for c in ("\n", "\r", "\t", " ")):
        return default
    return raw[:300]
