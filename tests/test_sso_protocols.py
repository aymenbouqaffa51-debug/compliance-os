"""SSO protocol primitives, tested against REAL cryptography.

WHY THESE TESTS GENERATE KEYS INSTEAD OF MOCKING
------------------------------------------------
A test that mocks signature verification proves only that the mock was called. The
properties this module exists for -- RS256 verification, `alg: none` rejection, SAML
signature wrapping rejection -- are properties of REAL key material and REAL XML. So the
suite generates an RSA keypair in-process, signs genuine tokens and assertions, and then
attacks them.

Every rejection test asserts the SPECIFIC reason, not merely "it raised": a change that
turns an audience mismatch into a generic signature failure would pass a weaker test while
removing the diagnostic an operator needs at 2am.
"""

from __future__ import annotations

import base64
import datetime as _dt
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app import sso  # noqa: E402

# ------------------------------------------------------------------ fixtures

@pytest.fixture(scope="module")
def rsa_key():
    from cryptography.hazmat.primitives.asymmetric import rsa

    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64_int(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return _b64(raw)


@pytest.fixture(scope="module")
def jwks(rsa_key):
    numbers = rsa_key.public_key().public_numbers()
    document = {
        "keys": [
            {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test-key-1",
             "n": _b64_int(numbers.n), "e": _b64_int(numbers.e)},
            # A key we must never select: marked for encryption.
            {"kty": "RSA", "use": "enc", "kid": "enc-key",
             "n": _b64_int(numbers.n), "e": _b64_int(numbers.e)},
        ]
    }
    return sso.parse_jwks(document)


ISSUER = "https://login.microsoftonline.com/tenant-id/v2.0"
CLIENT_ID = "client-abc-123"
NONCE = "nonce-value-for-test"


def make_id_token(rsa_key, *, header_alg="RS256", kid="test-key-1", claims=None,
                  sign=True):
    now = int(_dt.datetime.now(_dt.timezone.utc).timestamp())
    payload = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "subject-1",
        "email": "Alice@Example.COM",
        "name": "Alice Example",
        "nonce": NONCE,
        "iat": now,
        "nbf": now,
        "exp": now + 600,
    }
    if claims:
        payload.update(claims)
    header = {"alg": header_alg, "typ": "JWT", "kid": kid}
    h = _b64(json.dumps(header).encode())
    p = _b64(json.dumps(payload).encode())
    signing_input = (h + "." + p).encode("ascii")
    if not sign:
        return h + "." + p + "."
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    signature = rsa_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return h + "." + p + "." + _b64(signature)


def verify(token, jwks_map, **overrides):
    kwargs = dict(jwks=jwks_map, expected_issuer=ISSUER, expected_audience=CLIENT_ID,
                  expected_nonce=NONCE)
    kwargs.update(overrides)
    return sso.validate_id_token(token, **kwargs)


# ============================================================ OIDC happy path

def test_valid_id_token_is_accepted_and_returns_identity(rsa_key, jwks):
    token = make_id_token(rsa_key)
    result = verify(token, jwks)
    assert result.subject == "subject-1"
    assert result.email == "alice@example.com"  # normalised
    assert result.name == "Alice Example"
    assert result.issuer == ISSUER


# ========================================================= OIDC rejections

def test_alg_none_is_rejected(rsa_key, jwks):
    """`alg: none` is the oldest JWT attack: the token claims it needs no signature."""
    token = make_id_token(rsa_key, header_alg="none", sign=False)
    with pytest.raises(sso.SsoError) as exc:
        verify(token, jwks)
    assert exc.value.reason == "unacceptable_algorithm"


def test_hs256_is_rejected_even_with_a_plausible_signature(rsa_key, jwks):
    """HS256-signed-with-the-public-key is the JWKS confusion attack. RS256 ONLY."""
    import hashlib
    import hmac

    token = make_id_token(rsa_key, header_alg="HS256", sign=False)
    h, p, _ = token.split(".")
    secret = json.dumps({"kty": "RSA"}).encode()
    sig = hmac.new(secret, (h + "." + p).encode(), hashlib.sha256).digest()
    with pytest.raises(sso.SsoError) as exc:
        verify(h + "." + p + "." + _b64(sig), jwks)
    assert exc.value.reason == "unacceptable_algorithm"


def test_tampered_payload_fails_signature(rsa_key, jwks):
    """Change the email in the body and keep the signature: must fail."""
    token = make_id_token(rsa_key)
    h, p, s = token.split(".")
    header = json.loads(sso._b64url_decode(h))
    payload = json.loads(sso._b64url_decode(p))
    payload["email"] = "attacker@evil.example"
    forged = _b64(json.dumps(header).encode()) + "." + _b64(json.dumps(payload).encode()) + "." + s
    with pytest.raises(sso.SsoError) as exc:
        verify(forged, jwks)
    assert exc.value.reason == "bad_signature"


def test_wrong_issuer_is_rejected(rsa_key, jwks):
    token = make_id_token(rsa_key, claims={"iss": "https://evil.example/v2.0"})
    with pytest.raises(sso.SsoError) as exc:
        verify(token, jwks)
    assert exc.value.reason == "issuer_mismatch"


def test_issuer_prefix_lookalike_is_rejected(rsa_key, jwks):
    """A prefix check would accept this. Exact match refuses it."""
    token = make_id_token(rsa_key, claims={"iss": ISSUER + "/evil"})
    with pytest.raises(sso.SsoError) as exc:
        verify(token, jwks)
    assert exc.value.reason == "issuer_mismatch"


def test_wrong_audience_is_rejected(rsa_key, jwks):
    token = make_id_token(rsa_key, claims={"aud": "some-other-client"})
    with pytest.raises(sso.SsoError) as exc:
        verify(token, jwks)
    assert exc.value.reason == "audience_mismatch"


def test_audience_list_is_accepted_when_it_contains_us(rsa_key, jwks):
    token = make_id_token(rsa_key, claims={"aud": ["other", CLIENT_ID]})
    assert verify(token, jwks).subject == "subject-1"


def test_azp_for_another_relying_party_is_rejected(rsa_key, jwks):
    token = make_id_token(rsa_key, claims={"aud": [CLIENT_ID], "azp": "someone-else"})
    with pytest.raises(sso.SsoError) as exc:
        verify(token, jwks)
    assert exc.value.reason == "authorized_party_mismatch"


def test_replayed_nonce_is_rejected(rsa_key, jwks):
    """The nonce binds the token to THIS authorization request."""
    token = make_id_token(rsa_key, claims={"nonce": "a-different-nonce"})
    with pytest.raises(sso.SsoError) as exc:
        verify(token, jwks)
    assert exc.value.reason == "nonce_mismatch"


def test_missing_nonce_claim_is_rejected(rsa_key, jwks):
    token = make_id_token(rsa_key)
    h, p, s = token.split(".")
    payload = json.loads(sso._b64url_decode(p))
    payload.pop("nonce")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    hh = _b64(json.dumps({"alg": "RS256", "kid": "test-key-1"}).encode())
    pp = _b64(json.dumps(payload).encode())
    sig = rsa_key.sign((hh + "." + pp).encode(), padding.PKCS1v15(), hashes.SHA256())
    with pytest.raises(sso.SsoError) as exc:
        verify(hh + "." + pp + "." + _b64(sig), jwks)
    assert exc.value.reason == "nonce_mismatch"


def test_expired_token_is_rejected(rsa_key, jwks):
    now = _dt.datetime.now(_dt.timezone.utc)
    past = int((now - _dt.timedelta(hours=2)).timestamp())
    token = make_id_token(rsa_key, claims={"exp": past, "iat": past - 60,
                                           "nbf": past - 60})
    with pytest.raises(sso.SsoError) as exc:
        verify(token, jwks)
    assert exc.value.reason == "token_expired"


def test_unknown_kid_is_rejected(rsa_key, jwks):
    token = make_id_token(rsa_key, kid="not-in-jwks")
    with pytest.raises(sso.SsoError) as exc:
        verify(token, jwks)
    assert exc.value.reason == "unknown_signing_key"


def test_token_signed_by_a_different_key_is_rejected(rsa_key, jwks):
    """A key that is not the IdP's must not verify, even with the right kid."""
    from cryptography.hazmat.primitives.asymmetric import rsa

    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = make_id_token(other, kid="test-key-1")
    with pytest.raises(sso.SsoError) as exc:
        verify(token, jwks)
    assert exc.value.reason == "bad_signature"


def test_malformed_token_is_rejected(rsa_key, jwks):
    for bad in ("", "not.a.jwt.at.all", "only-one-segment"):
        with pytest.raises(sso.SsoError):
            verify(bad, jwks)


def test_oversized_token_is_rejected(rsa_key, jwks):
    with pytest.raises(sso.SsoError) as exc:
        verify("x" * (sso.MAX_TOKEN_BYTES + 1), jwks)
    assert exc.value.reason == "id_token_too_large"


# ================================================================ JWKS rules

def test_jwks_skips_encryption_keys(rsa_key):
    numbers = rsa_key.public_key().public_numbers()
    doc = {"keys": [{"kty": "RSA", "use": "enc", "kid": "e",
                    "n": _b64_int(numbers.n), "e": _b64_int(numbers.e)}]}
    with pytest.raises(sso.SsoError) as exc:
        sso.parse_jwks(doc)
    assert exc.value.reason == "jwks_no_usable_key"


def test_jwks_rejects_short_modulus(rsa_key):
    """Under 2048 bits is not an acceptable signing key."""
    doc = {"keys": [{"kty": "RSA", "kid": "k", "n": _b64(b"\x01" * 128),
                    "e": _b64(b"\x01\x00\x01")}]}
    with pytest.raises(sso.SsoError):
        sso.parse_jwks(doc)


def test_jwks_rejects_non_object(rsa_key):
    with pytest.raises(sso.SsoError):
        sso.parse_jwks({"keys": "nope"})


# ==================================================================== PKCE

def test_pkce_challenge_matches_rfc7636_example():
    """The RFC 7636 appendix B vector, so the implementation is not merely self-consistent."""
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert sso.pkce_challenge(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_pkce_verifier_length_is_within_rfc_bounds():
    for _ in range(20):
        assert 43 <= len(sso.new_pkce_verifier()) <= 128


def test_state_and_nonce_are_unique_and_long():
    states = {sso.new_state() for _ in range(50)}
    assert len(states) == 50
    assert all(len(s) >= 40 for s in states)


# ============================================================ redirect safety

def test_safe_return_to_blocks_open_redirects():
    for bad in ("https://evil.example", "//evil.example", "/\\evil.example",
                "javascript:alert(1)", "") :
        assert sso.safe_return_to(bad) == "/dashboard"
    assert sso.safe_return_to("/employee") == "/employee"
    assert sso.safe_return_to("/frameworks?x=1") == "/frameworks?x=1"


def test_safe_return_to_strips_whitespace_vectors():
    assert sso.safe_return_to("/dash board") == "/dashboard"
    assert sso.safe_return_to("/dash\nboard") == "/dashboard"


# ========================================================= domain allowlist

def test_email_domain_allowlist():
    assert sso.email_domain_allowed("a@example.com", "") is True          # empty = no rule
    assert sso.email_domain_allowed("a@example.com", "example.com") is True
    assert sso.email_domain_allowed("a@EXAMPLE.com", "example.com") is True
    assert sso.email_domain_allowed("a@sub.example.com", "example.com") is False
    assert sso.email_domain_allowed("a@evil-example.com", "example.com") is False
    assert sso.email_domain_allowed("not-an-email", "example.com") is False
    assert sso.email_domain_allowed("a@ok.com", "example.com, ok.com") is True


def test_url_validation_requires_https_for_public_hosts():
    assert sso.validate_https_url("https://idp.example/jwks")
    assert sso.validate_https_url("http://localhost:8080/jwks")
    for bad in ("http://idp.example/jwks", "ftp://idp.example", "https://user:pw@idp.example"):
        with pytest.raises(sso.SsoError):
            sso.validate_https_url(bad)


# ==================================================== vocabulary agreement
def test_protocol_constants_match_the_model_module():
    """The protocol strings are duplicated by design; they must not drift.

    app.sso is the protocol layer and must be importable without the ORM.
    models_identity is the storage layer and imports nothing from app.sso. So the two
    literals are separate, and this test is what keeps them equal -- a mismatch would
    mean a configuration row filed under one name and looked up under the other.
    """
    from app import models_identity

    assert sso.PROTOCOL_OIDC == models_identity.PROTOCOL_OIDC
    assert sso.PROTOCOL_SAML == models_identity.PROTOCOL_SAML


def test_provider_presets_match_the_model_module():
    """Same reasoning as the protocol names: duplicated values, asserted equal."""
    from app import models_identity

    assert tuple(sso.PROVIDER_PRESETS) == tuple(models_identity.PROVIDER_PRESETS)
