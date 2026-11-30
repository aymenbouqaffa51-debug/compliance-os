"""SAML 2.0 validation, tested against a REAL signed assertion.

WHY THIS FILE BUILDS ACTUAL XMLDSIG
-----------------------------------
The one thing that matters about SAML handling is whether the assertion that was
VERIFIED is the assertion whose claims are READ. That property cannot be tested with a
stub. So this module generates a real RSA keypair and a real self-signed certificate,
constructs a genuinely signed SAML Response -- using lxml element construction, so the
XML is structurally valid rather than string-pasted -- and then attacks it:

  * unsigned assertion                  -> rejected
  * signature wrapping (the real attack) -> rejected
  * wrong audience                      -> rejected
  * wrong recipient / destination       -> rejected
  * expired / not-yet-valid             -> rejected
  * uncorrelated InResponseTo           -> rejected
  * XXE payload                         -> rejected before parsing succeeds
  * tampered attribute                  -> digest mismatch
  * wrong IdP certificate               -> signature failure

A test that only checked "a valid assertion is accepted" would pass on an implementation
that verifies one element and reads another, which is how real SAML libraries have
shipped critical vulnerabilities.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app import sso  # noqa: E402

AUDIENCE = "https://app.kratossec.test/saml/metadata"
ACS = "https://app.kratossec.test/api/auth/saml/acs"
IN_RESPONSE_TO = "_request-id-12345"
ISSUER = "https://idp.example.test/metadata"


@pytest.fixture(scope="module")
def idp_material():
    """An RSA keypair plus a self-signed certificate, generated fresh per session."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kratossec-test-idp")])
    now = _dt.datetime.now(_dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return {"key": key, "cert_pem": cert.public_bytes(serialization.Encoding.PEM).decode()}


def _iso(moment: _dt.datetime) -> str:
    return moment.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _assertion_element(etree, *, assertion_id, who, recipient, in_response_to,
                       audience, not_before, not_after, role=None):
    """One <Assertion> as a real lxml element, built with ET constructors."""
    N = "{%s}" % sso.NS_SAML
    a = etree.Element(N + "Assertion")
    a.set("ID", assertion_id)
    a.set("Version", "2.0")
    a.set("IssueInstant", not_before)

    issuer = etree.SubElement(a, N + "Issuer")
    issuer.text = ISSUER

    subject = etree.SubElement(a, N + "Subject")
    name_id = etree.SubElement(subject, N + "NameID")
    name_id.set("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
    name_id.text = who
    confirmation = etree.SubElement(subject, N + "SubjectConfirmation")
    confirmation.set("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
    data = etree.SubElement(confirmation, N + "SubjectConfirmationData")
    data.set("NotOnOrAfter", not_after)
    data.set("Recipient", recipient)
    data.set("InResponseTo", in_response_to)

    conditions = etree.SubElement(a, N + "Conditions")
    conditions.set("NotBefore", not_before)
    conditions.set("NotOnOrAfter", not_after)
    restriction = etree.SubElement(conditions, N + "AudienceRestriction")
    aud = etree.SubElement(restriction, N + "Audience")
    aud.text = audience

    statement = etree.SubElement(a, N + "AttributeStatement")
    for name, value in (("email", who), ("displayName", "Test Person")):
        attr = etree.SubElement(statement, N + "Attribute")
        attr.set("Name", name)
        val = etree.SubElement(attr, N + "AttributeValue")
        val.text = value
    if role:
        attr = etree.SubElement(statement, N + "Attribute")
        attr.set("Name", "role")
        val = etree.SubElement(attr, N + "AttributeValue")
        val.text = role
    return a


def _sign_assertion(etree, assertion, key):
    """Insert a genuine enveloped XMLDSig as the assertion's first child.

    The digest is computed over the assertion WITH the signature absent (the enveloped
    transform); the signature is over canonicalised SignedInfo. This mirrors exactly
    what the production verifier checks, so the tests prove the verifier works rather
    than proving the test agrees with itself.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    DS = "{%s}" % sso.NS_DS
    assertion_id = assertion.get("ID")

    canonical = etree.tostring(assertion, method="c14n", exclusive=True, with_comments=False)
    digest_b64 = base64.b64encode(hashlib.sha256(canonical).digest()).decode()

    signature = etree.SubElement(assertion, DS + "Signature")
    # lxml appends; the verifier looks for a DIRECT CHILD, and SAML requires it first.
    assertion.remove(signature)
    assertion.insert(0, signature)

    signed_info = etree.SubElement(signature, DS + "SignedInfo")
    method = etree.SubElement(signed_info, DS + "CanonicalizationMethod")
    method.set("Algorithm", "http://www.w3.org/2001/10/xml-exc-c14n#")
    sig_method = etree.SubElement(signed_info, DS + "SignatureMethod")
    sig_method.set("Algorithm", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")

    reference = etree.SubElement(signed_info, DS + "Reference")
    reference.set("URI", "#" + assertion_id)
    transforms = etree.SubElement(reference, DS + "Transforms")
    for algorithm in ("http://www.w3.org/2000/09/xmldsig#enveloped-signature",
                      "http://www.w3.org/2001/10/xml-exc-c14n#"):
        transform = etree.SubElement(transforms, DS + "Transform")
        transform.set("Algorithm", algorithm)
    digest_method = etree.SubElement(reference, DS + "DigestMethod")
    digest_method.set("Algorithm", "http://www.w3.org/2001/04/xmlenc#sha256")
    digest_value = etree.SubElement(reference, DS + "DigestValue")
    digest_value.text = digest_b64

    signed_info_canonical = etree.tostring(signed_info, method="c14n", exclusive=True,
                                           with_comments=False)
    raw_signature = key.sign(signed_info_canonical, padding.PKCS1v15(), hashes.SHA256())
    value = etree.SubElement(signature, DS + "SignatureValue")
    value.text = base64.b64encode(raw_signature).decode()
    return assertion


def build_saml_response(
    idp_material,
    *,
    email: str = "alice@example.com",
    audience: str = AUDIENCE,
    recipient: str = ACS,
    destination: str = ACS,
    in_response_to: str = IN_RESPONSE_TO,
    not_on_or_after_minutes: int = 5,
    not_before_minutes: int = -1,
    sign: bool = True,
    wrap_attack: bool = False,
    role: str | None = None,
) -> bytes:
    """Construct a SAML Response the way a real IdP does: sign the ASSERTION."""
    from lxml import etree

    P = "{%s}" % sso.NS_SAMLP
    now = _dt.datetime.now(_dt.timezone.utc)
    not_before = _iso(now + _dt.timedelta(minutes=not_before_minutes))
    not_after = _iso(now + _dt.timedelta(minutes=not_on_or_after_minutes))

    response = etree.Element(P + "Response")
    response.set("ID", "_response-1")
    response.set("Version", "2.0")
    response.set("IssueInstant", not_before)
    response.set("Destination", destination)
    response.set("InResponseTo", in_response_to)
    issuer = etree.SubElement(response, P + "Issuer")
    issuer.text = ISSUER

    common = dict(recipient=recipient, in_response_to=in_response_to, audience=audience,
                  not_before=not_before, not_after=not_after)

    if wrap_attack:
        # The attacker's assertion, UNSIGNED and placed FIRST.
        evil = _assertion_element(etree, assertion_id="_assertion-attacker-666",
                                  who="attacker@evil.example", role=role, **common)
        response.append(evil)

    benign = _assertion_element(etree, assertion_id="_assertion-benign-001", who=email,
                                role=role, **common)
    if sign:
        _sign_assertion(etree, benign, idp_material["key"])
    response.append(benign)

    return etree.tostring(response, xml_declaration=True, encoding="UTF-8")


def validate(xml_bytes, idp_material, **overrides):
    kwargs = dict(
        idp_certificate_pem=idp_material["cert_pem"],
        expected_audience=AUDIENCE,
        expected_recipient=ACS,
        expected_in_response_to=IN_RESPONSE_TO,
    )
    kwargs.update(overrides)
    return sso.validate_saml_response(xml_bytes, **kwargs)


# ============================================================ happy path

def test_valid_signed_response_is_accepted(idp_material):
    result = validate(build_saml_response(idp_material), idp_material)
    assert result.email == "alice@example.com"
    assert result.subject_name_id == "alice@example.com"
    assert result.audience == AUDIENCE
    assert result.display_name == "Test Person"
    assert result.assertion_id == "_assertion-benign-001"


def test_attributes_are_parsed(idp_material):
    result = validate(build_saml_response(idp_material, role="admin"), idp_material)
    assert result.attributes.get("role") == ["admin"]
    assert result.attributes.get("email") == ["alice@example.com"]


# ========================================================== the real attacks

def test_unsigned_assertion_is_rejected(idp_material):
    """A missing signature is a rejection, never a warning."""
    with pytest.raises(sso.SsoError) as exc:
        validate(build_saml_response(idp_material, sign=False), idp_material)
    assert exc.value.reason == "saml_assertion_unsigned"


def test_signature_wrapping_attack_is_rejected(idp_material):
    """THE canonical SAML attack.

    The response carries the attacker's UNSIGNED assertion first and the benign SIGNED one
    second. A naive implementation reads the first Subject and verifies the second
    signature -- authenticating the attacker. This implementation rejects the document
    because it contains more than one assertion.
    """
    with pytest.raises(sso.SsoError) as exc:
        validate(build_saml_response(idp_material, wrap_attack=True), idp_material)
    assert exc.value.reason == "saml_multiple_assertions"


def test_tampered_identity_breaks_the_digest(idp_material):
    """Change the identity inside a signed assertion after signing."""
    xml = build_saml_response(idp_material)
    tampered = xml.replace(b"alice@example.com", b"attacker@evil.example")
    assert tampered != xml
    with pytest.raises(sso.SsoError) as exc:
        validate(tampered, idp_material)
    assert exc.value.reason in ("saml_digest_mismatch", "saml_bad_signature")


def test_wrong_audience_is_rejected(idp_material):
    with pytest.raises(sso.SsoError) as exc:
        validate(build_saml_response(idp_material,
                                     audience="https://other-app.test/metadata"),
                 idp_material)
    assert exc.value.reason == "saml_audience_mismatch"


def test_wrong_destination_is_rejected(idp_material):
    with pytest.raises(sso.SsoError) as exc:
        validate(build_saml_response(idp_material, destination="https://evil.test/acs"),
                 idp_material)
    assert exc.value.reason == "saml_destination_mismatch"


def test_wrong_recipient_is_rejected(idp_material):
    with pytest.raises(sso.SsoError) as exc:
        validate(build_saml_response(idp_material, recipient="https://evil.test/acs"),
                 idp_material)
    assert exc.value.reason == "saml_recipient_mismatch"


def test_expired_assertion_is_rejected(idp_material):
    with pytest.raises(sso.SsoError) as exc:
        validate(build_saml_response(idp_material, not_on_or_after_minutes=-60,
                                     not_before_minutes=-120), idp_material)
    assert exc.value.reason == "saml_assertion_expired"


def test_not_yet_valid_assertion_is_rejected(idp_material):
    with pytest.raises(sso.SsoError) as exc:
        validate(build_saml_response(idp_material, not_before_minutes=120,
                                     not_on_or_after_minutes=180), idp_material)
    assert exc.value.reason == "saml_assertion_not_yet_valid"


def test_uncorrelated_response_is_rejected(idp_material):
    """InResponseTo must match the request WE issued, or replay is possible."""
    with pytest.raises(sso.SsoError) as exc:
        validate(build_saml_response(idp_material, in_response_to="_some-other-request"),
                 idp_material)
    assert exc.value.reason == "saml_response_not_correlated"


def test_missing_signature_certificate_is_rejected(idp_material):
    with pytest.raises(sso.SsoError) as exc:
        validate(build_saml_response(idp_material), idp_material, idp_certificate_pem="")
    assert exc.value.reason == "saml_no_idp_certificate"


def test_wrong_certificate_is_rejected(idp_material):
    """A certificate that is not the IdP's must not validate the signature."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = _dt.datetime.now(_dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "other")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(other.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=30))
        .sign(other, hashes.SHA256())
    )
    other_pem = cert.public_bytes(serialization.Encoding.PEM).decode()

    with pytest.raises(sso.SsoError) as exc:
        validate(build_saml_response(idp_material), idp_material,
                 idp_certificate_pem=other_pem)
    assert exc.value.reason in ("saml_bad_signature", "saml_digest_mismatch")


# ======================================================== parser hardening

def test_xxe_payload_is_refused(idp_material):
    """An external entity in the POST body must never be resolved."""
    xxe = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">'
        '<x>&xxe;</x></samlp:Response>'
    ).encode()
    with pytest.raises(sso.SsoError):
        validate(xxe, idp_material)


def test_oversized_response_is_refused(idp_material):
    with pytest.raises(sso.SsoError) as exc:
        validate(b"<x>" + b"a" * (600 * 1024), idp_material)
    assert exc.value.reason == "saml_too_large"


def test_garbage_is_refused(idp_material):
    for bad in (b"", b"not xml at all", b"<not-a-saml-response/>"):
        with pytest.raises(sso.SsoError):
            validate(bad, idp_material)
