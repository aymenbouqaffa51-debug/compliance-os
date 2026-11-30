"""Register a tenant and complete verification, for tests that are not about auth.

WHY THIS EXISTS
Registration no longer returns a session: the address must be proven first, and the token
that proves it exists only in the outbound email. Twenty suites need a usable session for
their fixture and none of them are testing authentication, so they share this helper.

WHAT IT DOES AND DOES NOT BYPASS
It walks the real path -- register, read the captured message, POST the token to
`/api/auth/verify-email`, use the session that comes back. There is no skip flag, no
test-only endpoint and no branch in application code. The product's verification gate is
therefore exercised by every suite that uses this helper rather than worked around.
"""

from __future__ import annotations

from typing import Dict, Tuple

from tests_api import mailbox

DEFAULT_PASSWORD = "averylongpassword123"


def register_verified(
    client,
    email: str,
    tenant: str,
    password: str = DEFAULT_PASSWORD,
) -> Tuple[Dict[str, str], dict]:
    """Register, verify, and return (auth headers, token response body).

    Raises AssertionError with the server's own message if any step fails, so a fixture
    problem is never mistaken for the behaviour a test is checking.
    """
    response = client.post("/api/auth/register", json={
        "tenant_name": tenant, "email": email, "password": password,
    })
    assert response.status_code == 201, response.text

    token = mailbox.latest_token(email, "verify-email")
    assert token, (
        "registration did not produce a confirmation link. Either the mailer was not "
        "captured (see conftest) or the endpoint stopped sending one."
    )

    verified = client.post("/api/auth/verify-email", json={"token": token})
    assert verified.status_code == 200, verified.text

    body = verified.json()
    assert body.get("access_token"), verified.text
    return {"Authorization": "Bearer " + body["access_token"]}, body


def register_and_token(client, email: str, tenant: str,
                       password: str = DEFAULT_PASSWORD) -> str:
    """Convenience for suites whose helper returned a bare token string."""
    headers, _body = register_verified(client, email, tenant, password)
    return headers["Authorization"].split(" ", 1)[1]


def verify_email_token(client, email: str) -> str:
    """Consume the confirmation link for `email` and return the new session token.

    Extracted so each suite's existing `_register` helper needs one added line rather
    than a rewritten body.
    """
    token = mailbox.latest_token(email, "verify-email")
    assert token, (
        "registration produced no confirmation link for %s; the mailer capture or the "
        "register endpoint changed" % email
    )
    response = client.post("/api/auth/verify-email", json={"token": token})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body.get("access_token"), response.text
    return body["access_token"]


def verify_email_body(client, email: str) -> dict:
    """Same, but returns the whole verify response (for helpers that expose tenant_id)."""
    token = mailbox.latest_token(email, "verify-email")
    assert token, "registration produced no confirmation link for %s" % email
    response = client.post("/api/auth/verify-email", json={"token": token})
    assert response.status_code == 200, response.text
    return response.json()
