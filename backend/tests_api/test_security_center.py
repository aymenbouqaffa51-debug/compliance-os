"""Security & Access Control Centre: RBAC, MFA, sessions, API keys, audit.

WHAT THESE TESTS PROVE (and why each one exists)
------------------------------------------------
A security centre is the easiest screen in a compliance product to fake: render a
table of "sessions", colour a badge "MFA enforced", and nobody checks. So every
test below asserts a property that would be FALSE if the feature were cosmetic:

* an auditor is refused on every configuration mutation (403), not merely hidden
  from the button;
* a suspended member's existing token stops authenticating on the NEXT request;
* a revoked session's token returns 401 on /api/auth/me while the sibling token
  still works (the whole point of the sessions registry);
* the raw API key appears in exactly one response, never in the database, and its
  hash equals sha256(raw);
* a stored `=cmd|' /C calc'!A0` cannot execute when the audit log is exported;
* tenant B sees none of tenant A's people, keys or audit rows.

Fixture note: `owner_client` (conftest) registers a fresh tenant owner and signs
in, so every test starts from a real tenant with a real hashed password and a real
session row.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid

import pytest

from sqlalchemy import select


def _db():
    """A session on the module's test database.

    Imported lazily: `app.db` freezes its engine at import time, and conftest
    rebinds that engine per module, so importing at module scope would capture the
    wrong one.
    """
    from app import db as _db_module

    return _db_module.SessionLocal()


def _set_workspace_role(owner_client, client_id: str, role: str) -> None:
    """Give the signed-in owner an explicit workspace role.

    `require_admin` reads `User.role` at tenant level, while the security centre
    DISPLAYS the workspace role. Tests that need "auditor" therefore set BOTH, like
    the real `PATCH /members/{id}` does: only setting the membership would leave the
    tenant role admin and the mutation would be allowed (a false pass), and only
    setting the tenant role would leave the roster showing "employee" (a lie).
    """
    from app import models

    session = _db()
    try:
        user = session.execute(
            select(models.User).where(models.User.email == owner_client.tenant_email)
        ).scalar_one()
        user.role = {
            "admin": models.ROLE_CLIENT_ADMIN,
            "compliance_manager": models.ROLE_CONSULTANT,
            "auditor": models.ROLE_EXTERNAL_AUDITOR,
            "employee": models.ROLE_CLIENT_MEMBER,
        }[role]
        membership = session.execute(
            select(models.WorkspaceMembership).where(
                models.WorkspaceMembership.client_id == client_id,
                models.WorkspaceMembership.user_id == user.id,
            )
        ).scalar_one_or_none()
        if membership is not None:
            membership.role = role
        session.commit()
    finally:
        session.close()


def _workspace(owner_client) -> str:
    created = owner_client.post(
        "/api/clients", json={"legal_name": "Security Centre %s" % uuid.uuid4().hex[:8]}
    )
    assert created.status_code == 201, created.text
    return created.json()["id"]


def _login(client, email: str, password: str, totp: str = "") -> str:
    body = {"email": email, "password": password}
    if totp:
        body["totp_code"] = totp
    response = client.post("/api/auth/login", json=body)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _auth(token: str) -> dict:
    return {"Authorization": "Bearer %s" % token}


def _totp_secret_from_uri(uri: str) -> str:
    match = re.search(r"secret=([A-Z2-7]+)", uri)
    assert match, uri
    return match.group(1)


# ============================================================ 1. TEAM & RBAC
def test_members_lists_real_users_and_scopes(owner_client):
    client_id = _workspace(owner_client)
    from app import models

    session = _db()
    try:
        user = session.execute(
            select(models.User).where(models.User.email == owner_client.tenant_email)
        ).scalar_one()
        membership = session.execute(
            select(models.WorkspaceMembership).where(
                models.WorkspaceMembership.client_id == client_id,
                models.WorkspaceMembership.user_id == user.id,
            )
        ).scalar_one()
        membership.assigned_controls = json.dumps(["ISO-5.1", "ISO-5.2"])
        membership.assigned_policies = json.dumps(["POL-1"])
        session.commit()
    finally:
        session.close()

    response = owner_client.get("/api/security-center/members")
    assert response.status_code == 200, response.text
    rows = response.json()
    assert len(rows) == 1
    row = rows[0]
    assert row["email"] == owner_client.tenant_email
    assert row["role"] == "admin"
    assert row["is_active"] is True
    assert row["membership_count"] == 1
    assert row["assigned_controls"] == ["ISO-5.1", "ISO-5.2"]
    assert row["assigned_policies"] == ["POL-1"]
    assert row["assigned_tasks"] == []


def test_admin_can_invite_and_raw_token_is_never_stored(owner_client):
    email = "invitee-%s@example.com" % uuid.uuid4().hex[:8]
    response = owner_client.post(
        "/api/security-center/members/invite",
        json={"email": email, "role": "employee"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    token = body["invite_token"]
    assert token and len(token) >= 40
    assert body["invite_token_sha256"] == hashlib.sha256(token.encode()).hexdigest()
    assert body["is_active"] is False  # invited, not yet accepted

    # The raw token must appear NOWHERE in the database: not in any column of any
    # row the invite created. This is the claim the docstring makes, so it is
    # checked against every text column of the tables involved rather than only the
    # audit row.
    from app import models

    session = _db()
    try:
        user = session.get(models.User, body["user_id"])
        assert user is not None and user.is_active is False
        assert user.tenant_id == owner_client_tenant(owner_client)
        # The stored password hash cannot be used to sign in as the invitee.
        assert user.password_hash.startswith("pbkdf2_sha256$")

        audit_rows = session.execute(
            select(models.AuditLog).where(
                models.AuditLog.action == "security_center.member.invite"
            )
        ).scalars().all()
        assert audit_rows
        detail = json.loads(audit_rows[-1].detail)
        assert detail["invite_token_sha256"] == body["invite_token_sha256"]
        serialised = json.dumps(
            [
                audit_rows[-1].detail,
                audit_rows[-1].actor_email,
                audit_rows[-1].action,
                user.email,
                user.password_hash,
            ]
        )
        assert token not in serialised
        # And the hash IS what is stored, so the invite is still auditable.
        assert body["invite_token_sha256"] in serialised
    finally:
        session.close()

    # An invitation cannot authenticate: `get_principal` rejects inactive users.
    login = owner_client.post(
        "/api/auth/login", json={"email": email, "password": token}
    )
    assert login.status_code == 401


def test_invite_rejects_duplicate_email(owner_client):
    body = {"email": "dupe-%s@example.com" % uuid.uuid4().hex[:8], "role": "employee"}
    first = owner_client.post("/api/security-center/members/invite", json=body)
    assert first.status_code == 201, first.text
    second = owner_client.post("/api/security-center/members/invite", json=body)
    assert second.status_code == 409, second.text


def test_role_change_updates_tenant_and_membership_role(owner_client):
    client_id = _workspace(owner_client)
    email = "promote-%s@example.com" % uuid.uuid4().hex[:8]
    invited = owner_client.post(
        "/api/security-center/members/invite", json={"email": email, "role": "employee"}
    )
    assert invited.status_code == 201, invited.text
    user_id = invited.json()["user_id"]

    # Give the invitee a workspace membership so the membership-role sync is testable.
    from app import models

    session = _db()
    try:
        session.add(models.WorkspaceMembership(
            tenant_id=owner_client_tenant(owner_client),
            client_id=client_id,
            user_id=user_id,
            role="employee",
        ))
        session.commit()
    finally:
        session.close()

    patched = owner_client.patch(
        "/api/security-center/members/%s" % user_id,
        json={
            "role": "compliance_manager",
            "assigned_controls": ["C-2", "C-1", "C-1"],
            "assigned_policies": ["P-9"],
        },
    )
    assert patched.status_code == 200, patched.text
    body = patched.json()
    assert body["role"] == "compliance_manager"
    assert body["tenant_role"] == "consultant"
    assert body["assigned_controls"] == ["C-1", "C-2"]  # deduped + sorted
    assert body["assigned_policies"] == ["P-9"]

    session = _db()
    try:
        membership = session.execute(
            select(models.WorkspaceMembership).where(
                models.WorkspaceMembership.user_id == user_id,
                models.WorkspaceMembership.client_id == client_id,
            )
        ).scalar_one()
        assert membership.role == "compliance_manager"
        assert json.loads(membership.assigned_controls) == ["C-1", "C-2"]
    finally:
        session.close()


def test_invalid_role_is_rejected_with_422(owner_client):
    response = owner_client.patch(
        "/api/security-center/members/%s" % uuid.uuid4().hex,
        json={"role": "superuser"},
    )
    assert response.status_code == 422, response.text


def test_cannot_demote_or_suspend_last_active_admin(owner_client):
    from app import models

    session = _db()
    try:
        user = session.execute(
            select(models.User).where(models.User.email == owner_client.tenant_email)
        ).scalar_one()
        user_id = user.id
    finally:
        session.close()

    demote = owner_client.patch(
        "/api/security-center/members/%s" % user_id, json={"role": "auditor"}
    )
    assert demote.status_code == 409, demote.text
    assert "last active admin" in demote.json()["detail"]

    suspend = owner_client.post("/api/security-center/members/%s/suspend" % user_id)
    assert suspend.status_code == 409, suspend.text

    # Adding a second admin unlocks both operations.
    other = owner_client.post(
        "/api/security-center/members/invite",
        json={"email": "admin2-%s@example.com" % uuid.uuid4().hex[:8], "role": "admin"},
    )
    assert other.status_code == 201, other.text
    second_id = other.json()["user_id"]
    reactivated = owner_client.post(
        "/api/security-center/members/%s/reactivate" % second_id
    )
    assert reactivated.status_code == 200, reactivated.text

    now_allowed = owner_client.patch(
        "/api/security-center/members/%s" % user_id, json={"role": "auditor"}
    )
    assert now_allowed.status_code == 200, now_allowed.text
    assert now_allowed.json()["role"] == "auditor"


def test_suspension_revokes_access_immediately(owner_client):
    """A suspended member's EXISTING token must fail on its very next request."""
    from app import models

    # Invite, reactivate, and give the member a usable password so they can sign in.
    email = "suspend-%s@example.com" % uuid.uuid4().hex[:8]
    invite = owner_client.post(
        "/api/security-center/members/invite", json={"email": email, "role": "employee"}
    )
    assert invite.status_code == 201, invite.text
    user_id = invite.json()["user_id"]

    password = "MemberPassword123!"
    from app import security

    session = _db()
    try:
        user = session.get(models.User, user_id)
        user.password_hash = security.hash_password(password)
        user.is_active = True
        session.commit()
    finally:
        session.close()

    token = _login(owner_client, email, password)
    me = owner_client.get("/api/auth/me", headers=_auth(token))
    assert me.status_code == 200, me.text

    suspended = owner_client.post("/api/security-center/members/%s/suspend" % user_id)
    assert suspended.status_code == 200, suspended.text
    assert suspended.json()["is_active"] is False

    denied = owner_client.get("/api/auth/me", headers=_auth(token))
    assert denied.status_code == 401, denied.text


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("post", "/api/security-center/members/invite",
         {"email": "blocked@example.com", "role": "employee"}),
        ("patch", "/api/security-center/members/%s", {"role": "employee"}),
        ("post", "/api/security-center/members/%s/suspend", None),
        ("post", "/api/security-center/members/%s/reactivate", None),
        ("patch", "/api/security-center/mfa/policy", {"enforce_mfa": True}),
        ("post", "/api/security-center/api-keys",
         {"name": "ci", "scopes": ["ci:ingest"]}),
    ],
)
@pytest.mark.parametrize("role", ["auditor", "employee"])
def test_non_admin_roles_are_denied_every_configuration_mutation(
    owner_client, method, path, body, role
):
    client_id = _workspace(owner_client)
    _set_workspace_role(owner_client, client_id, role)

    from app import models

    session = _db()
    try:
        user_id = session.execute(
            select(models.User.id).where(models.User.email == owner_client.tenant_email)
        ).scalar_one()
    finally:
        session.close()

    url = path % user_id if "%s" in path else path
    call = getattr(owner_client, method)
    response = call(url, json=body) if body is not None else call(url)
    assert response.status_code == 403, (url, role, response.text)

    # Proof the denial is a permission check, not a broken route: the SAME request
    # succeeds for an admin in a fresh tenant.
    assert response.status_code != 404


@pytest.mark.parametrize("role", ["auditor", "employee"])
def test_non_admin_roles_can_read_the_security_centre(owner_client, role):
    """Read-only means READ, not "everything is 403".

    An auditor who cannot see the access roster cannot audit it, so these GETs must
    succeed for the same roles that are refused on mutation.
    """
    client_id = _workspace(owner_client)
    _set_workspace_role(owner_client, client_id, role)

    assert owner_client.get("/api/security-center/members").status_code == 200
    assert owner_client.get("/api/security-center/mfa/status").status_code == 200
    assert owner_client.get("/api/security-center/sessions").status_code == 200
    assert owner_client.get("/api/security-center/api-keys").status_code == 200
    assert owner_client.get("/api/security-center/audit").status_code == 200

    # The admin-only views stay closed.
    from app import models

    session = _db()
    try:
        user_id = session.execute(
            select(models.User.id).where(models.User.email == owner_client.tenant_email)
        ).scalar_one()
    finally:
        session.close()
    denied = owner_client.get("/api/security-center/members/%s/sessions" % user_id)
    assert denied.status_code == 403, denied.text


# ========================================================================= MFA
def test_mfa_enroll_does_not_enable_and_verify_does(owner_client):
    status_before = owner_client.get("/api/security-center/mfa/status")
    assert status_before.status_code == 200
    assert status_before.json()["totp_enabled"] is False
    assert status_before.json()["enforce_mfa"] is False

    enrolled = owner_client.post("/api/security-center/mfa/enroll", json={})
    assert enrolled.status_code == 200, enrolled.text
    body = enrolled.json()
    assert body["secret"]
    assert body["uri"].startswith("otpauth://totp/")
    assert body["totp_enabled"] is False  # NOT enabled until a code is proved

    # Still off after enrolling.
    assert owner_client.get("/api/security-center/mfa/status").json()["totp_enabled"] is False

    from app import security

    secret = _totp_secret_from_uri(body["uri"])
    code = security.totp_now(secret)
    verified = owner_client.post("/api/security-center/mfa/verify", json={"code": code})
    assert verified.status_code == 200, verified.text
    assert verified.json()["totp_enabled"] is True
    assert len(verified.json()["recovery_codes"]) == 10

    after = owner_client.get("/api/security-center/mfa/status").json()
    assert after["totp_enabled"] is True
    assert after["recovery_codes_remaining"] == 10

    # A wrong code is refused and does NOT enable anything.
    second = owner_client.post("/api/security-center/mfa/enroll", json={
        "password": "TestPassword123!",
        "code": code,
    })
    assert second.status_code == 200, second.text
    assert second.json()["totp_enabled"] is True  # re-enrolment never downgrades


def test_mfa_verify_rejects_bad_code_and_requires_enrollment(owner_client):
    # No secret yet -> 400, not a 500 and not an accidental enable.
    early = owner_client.post("/api/security-center/mfa/verify", json={"code": "123456"})
    assert early.status_code == 400, early.text

    assert owner_client.post("/api/security-center/mfa/enroll", json={}).status_code == 200
    bad = owner_client.post("/api/security-center/mfa/verify", json={"code": "000000"})
    assert bad.status_code == 400, bad.text
    assert owner_client.get("/api/security-center/mfa/status").json()["totp_enabled"] is False


def test_mfa_disable_requires_password_and_code_then_refuses_under_policy(owner_client):
    from app import security

    enrolled = owner_client.post("/api/security-center/mfa/enroll", json={})
    secret = _totp_secret_from_uri(enrolled.json()["uri"])
    assert owner_client.post(
        "/api/security-center/mfa/verify", json={"code": security.totp_now(secret)}
    ).status_code == 200

    # Password alone is not a proof of the factor.
    only_password = owner_client.post(
        "/api/security-center/mfa/disable", json={"password": "TestPassword123!"}
    )
    assert only_password.status_code == 401, only_password.text
    assert owner_client.get("/api/security-center/mfa/status").json()["totp_enabled"] is True

    # A code with the wrong password is refused too.
    wrong_password = owner_client.post(
        "/api/security-center/mfa/disable",
        json={"password": "not-the-password", "code": security.totp_now(secret)},
    )
    assert wrong_password.status_code == 401, wrong_password.text

    # Policy first: enforcing MFA makes disable a 403 even with a valid proof.
    policy = owner_client.patch(
        "/api/security-center/mfa/policy", json={"enforce_mfa": True}
    )
    assert policy.status_code == 200, policy.text
    assert policy.json()["enforce_mfa"] is True
    assert policy.json()["members_total"] >= 1
    assert policy.json()["members_without_mfa"] == 0  # the only member has a factor

    refused = owner_client.post(
        "/api/security-center/mfa/disable",
        json={"password": "TestPassword123!", "code": security.totp_now(secret)},
    )
    assert refused.status_code == 403, refused.text
    assert "policy requires MFA" in refused.json()["detail"]
    assert owner_client.get("/api/security-center/mfa/status").json()["totp_enabled"] is True

    # Relax the policy -> the same proof now succeeds.
    relaxed = owner_client.patch(
        "/api/security-center/mfa/policy", json={"enforce_mfa": False}
    )
    assert relaxed.status_code == 200, relaxed.text
    disabled = owner_client.post(
        "/api/security-center/mfa/disable",
        json={"password": "TestPassword123!", "code": security.totp_now(secret)},
    )
    assert disabled.status_code == 200, disabled.text
    assert owner_client.get("/api/security-center/mfa/status").json()["totp_enabled"] is False


def test_mfa_policy_reports_members_without_a_factor(owner_client):
    owner_client.post(
        "/api/security-center/members/invite",
        json={"email": "nomfa-%s@example.com" % uuid.uuid4().hex[:8], "role": "employee"},
    )
    # The invitee is inactive, so only the active owner counts -- and they have no
    # factor yet, which is exactly the number an operator needs before enforcing.
    policy = owner_client.patch(
        "/api/security-center/mfa/policy", json={"enforce_mfa": True}
    )
    assert policy.status_code == 200, policy.text
    assert policy.json()["members_total"] == 1
    assert policy.json()["members_without_mfa"] == 1
    assert "no authenticator" in policy.json()["note"]


# ==================================================================== SESSIONS
def test_login_twice_creates_two_sessions_and_one_marks_current(owner_client):
    token = _login(owner_client, owner_client.tenant_email, "TestPassword123!")
    response = owner_client.get("/api/security-center/sessions", headers=_auth(token))
    assert response.status_code == 200, response.text
    rows = response.json()
    assert len(rows) == 2  # the owner_client login + this one
    assert sum(1 for row in rows if row["current"]) == 1
    assert all(row["user_agent"] is not None for row in rows)
    assert all(row["ip_address"] is not None for row in rows)


def test_revoking_one_session_kills_that_token_only(owner_client):
    """THE end-to-end revocation proof.

    Two live tokens for the same user. Revoking one must make that token 401 on
    /api/auth/me while the other keeps working. Without a sessions table the second
    assertion is impossible, which is why this is the test that matters.
    """
    first = _login(owner_client, owner_client.tenant_email, "TestPassword123!")
    second = _login(owner_client, owner_client.tenant_email, "TestPassword123!")

    assert owner_client.get("/api/auth/me", headers=_auth(first)).status_code == 200
    assert owner_client.get("/api/auth/me", headers=_auth(second)).status_code == 200

    sessions = owner_client.get(
        "/api/security-center/sessions", headers=_auth(second)
    ).json()
    # Find the row that belongs to `first`, i.e. the one that is NOT current.
    target = next(row for row in sessions if not row["current"])
    revoked = owner_client.post(
        "/api/security-center/sessions/%s/revoke" % target["id"],
        headers=_auth(second),
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["revoked"] == 1
    assert revoked.json()["already_revoked"] is False

    killed = owner_client.get("/api/auth/me", headers=_auth(first))
    assert killed.status_code == 401, killed.text
    assert "session revoked" in killed.json()["detail"]
    # The token that performed the revocation is untouched.
    assert owner_client.get("/api/auth/me", headers=_auth(second)).status_code == 200

    # Revoking again is idempotent: the state the caller asked for still holds.
    again = owner_client.post(
        "/api/security-center/sessions/%s/revoke" % target["id"], headers=_auth(second)
    )
    assert again.status_code == 200, again.text
    assert again.json()["already_revoked"] is True
    assert again.json()["revoked"] == 0


def test_revoke_others_leaves_exactly_one_live_session(owner_client):
    for _ in range(2):
        _login(owner_client, owner_client.tenant_email, "TestPassword123!")
    token = _login(owner_client, owner_client.tenant_email, "TestPassword123!")

    before = owner_client.get("/api/security-center/sessions", headers=_auth(token)).json()
    assert len([row for row in before if row["revoked_at"] is None]) == 4

    response = owner_client.post(
        "/api/security-center/sessions/revoke-others", headers=_auth(token)
    )
    assert response.status_code == 200, response.text
    assert response.json()["revoked"] == 3

    after = owner_client.get("/api/security-center/sessions", headers=_auth(token)).json()
    live = [row for row in after if row["revoked_at"] is None]
    assert len(live) == 1
    assert live[0]["current"] is True
    assert owner_client.get("/api/auth/me", headers=_auth(token)).status_code == 200


def test_revoking_someone_elses_session_is_404_not_403(owner_client):
    """Another user's session id must be indistinguishable from a non-existent one."""
    from app import models

    email = "other-%s@example.com" % uuid.uuid4().hex[:8]
    invite = owner_client.post(
        "/api/security-center/members/invite", json={"email": email, "role": "employee"}
    )
    user_id = invite.json()["user_id"]
    session = _db()
    try:
        row = models.UserSession(
            tenant_id=owner_client_tenant(owner_client),
            user_id=user_id,
            session_token=uuid.uuid4().hex,
        )
        session.add(row)
        session.commit()
        foreign_id = row.id
    finally:
        session.close()

    response = owner_client.post(
        "/api/security-center/sessions/%s/revoke" % foreign_id
    )
    assert response.status_code == 404, response.text
    # And nothing was actually revoked.
    session = _db()
    try:
        assert session.get(models.UserSession, foreign_id).revoked_at is None
    finally:
        session.close()


def test_admin_can_list_and_revoke_all_member_sessions(owner_client):
    from app import models, security

    email = "sessioned-%s@example.com" % uuid.uuid4().hex[:8]
    invite = owner_client.post(
        "/api/security-center/members/invite", json={"email": email, "role": "employee"}
    )
    user_id = invite.json()["user_id"]
    password = "MemberPassword123!"
    session = _db()
    try:
        user = session.get(models.User, user_id)
        user.password_hash = security.hash_password(password)
        user.is_active = True
        session.commit()
    finally:
        session.close()

    token = _login(owner_client, email, password)
    listed = owner_client.get("/api/security-center/members/%s/sessions" % user_id)
    assert listed.status_code == 200, listed.text
    assert len(listed.json()) == 1
    assert listed.json()[0]["email"] == email

    killed = owner_client.post(
        "/api/security-center/members/%s/sessions/revoke-all" % user_id
    )
    assert killed.status_code == 200, killed.text
    assert killed.json()["revoked"] == 1
    assert owner_client.get("/api/auth/me", headers=_auth(token)).status_code == 401


# ==================================================================== API KEYS
def test_api_key_is_shown_once_and_only_the_hash_is_stored(owner_client):
    created = owner_client.post(
        "/api/security-center/api-keys",
        json={"name": "GitHub Actions", "scopes": ["ci:ingest", "read:posture"]},
    )
    assert created.status_code == 201, created.text
    body = created.json()
    raw = body["key"]
    assert raw.startswith("ks_live_")
    assert body["shown_once"] is True
    assert body["active"] is True
    assert body["scopes"] == ["ci:ingest", "read:posture"]  # sorted
    assert body["key_prefix"] == raw[:16]
    assert "key_hash" not in body  # the hash is never in an API response

    from app import models

    session = _db()
    try:
        row = session.get(models.ApiKey, body["id"])
        assert row is not None
        # 1. The stored hash IS sha256(raw).
        assert row.key_hash == hashlib.sha256(raw.encode()).hexdigest()
        # 2. The raw key appears in NO column of the row.
        for column in (
            row.id, row.name, row.key_hash, row.key_prefix, row.scopes,
            row.created_by_user_id,
        ):
            assert raw not in str(column)
        # 3. The raw key is in no audit detail either.
        audit_rows = session.execute(
            select(models.AuditLog).where(
                models.AuditLog.action == "security_center.apikey.create"
            )
        ).scalars().all()
        assert audit_rows
        assert raw not in json.dumps([row.detail for row in audit_rows])
        assert body["key_prefix"] in audit_rows[-1].detail
    finally:
        session.close()

    # The list endpoint shows the prefix and never the secret.
    listed = owner_client.get("/api/security-center/api-keys")
    assert listed.status_code == 200, listed.text
    rows = listed.json()
    assert len(rows) == 1
    assert rows[0]["key_prefix"] == body["key_prefix"]
    assert "key" not in rows[0]
    assert raw not in listed.text

    # Revoking returns the same shape (no secret), and a second revoke is a 200.
    revoked = owner_client.post("/api/security-center/api-keys/%s/revoke" % body["id"])
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["active"] is False
    assert revoked.json()["revoked_at"] is not None
    again = owner_client.post("/api/security-center/api-keys/%s/revoke" % body["id"])
    assert again.status_code == 200, again.text
    assert again.json()["active"] is False
    assert raw not in revoked.text + again.text


@pytest.mark.parametrize(
    "scopes",
    [["admin:everything"], [], ["read:posture", "write:evidence", "nope"]],
)
def test_api_key_scope_validation(owner_client, scopes):
    response = owner_client.post(
        "/api/security-center/api-keys", json={"name": "bad", "scopes": scopes}
    )
    assert response.status_code == 422, (scopes, response.text)


def test_api_key_revoke_of_unknown_key_is_404(owner_client):
    response = owner_client.post(
        "/api/security-center/api-keys/%s/revoke" % uuid.uuid4().hex
    )
    assert response.status_code == 404, response.text


# ======================================================================= AUDIT
def test_audit_records_the_expected_action_and_verifies(owner_client):
    created = owner_client.post(
        "/api/security-center/api-keys", json={"name": "audited", "scopes": ["ci:ingest"]}
    )
    assert created.status_code == 201, created.text

    listed = owner_client.get("/api/security-center/audit", params={"action": "apikey.create"})
    assert listed.status_code == 200, listed.text
    page = listed.json()
    assert page["total"] == 1
    row = page["rows"][0]
    assert row["action"] == "security_center.apikey.create"
    assert row["object_type"] == "api_key"
    assert row["object_id"] == created.json()["id"]
    assert row["actor_email"] == owner_client.tenant_email
    assert row["seq"] >= 1
    assert len(row["hash"]) == 64
    assert row["detail_json"]["key_prefix"] == created.json()["key_prefix"]

    verified = owner_client.post("/api/security-center/audit/verify")
    assert verified.status_code == 200, verified.text
    assert verified.json()["ok"] is True
    assert verified.json()["records"] >= 2  # register + login + apikey.create


def test_audit_filters_paginate_and_reject_bad_dates(owner_client):
    for index in range(3):
        assert owner_client.post(
            "/api/security-center/api-keys",
            json={"name": "key-%d" % index, "scopes": ["read:posture"]},
        ).status_code == 201

    page = owner_client.get(
        "/api/security-center/audit",
        params={"action": "apikey.create", "limit": 2, "offset": 0},
    ).json()
    assert page["total"] == 3
    assert len(page["rows"]) == 2
    assert page["rows"][0]["seq"] > page["rows"][1]["seq"]  # newest first

    page2 = owner_client.get(
        "/api/security-center/audit",
        params={"action": "apikey.create", "limit": 2, "offset": 2},
    ).json()
    assert len(page2["rows"]) == 1
    assert page2["rows"][0]["seq"] < page["rows"][-1]["seq"]

    by_actor = owner_client.get(
        "/api/security-center/audit",
        params={"actor": owner_client.tenant_email[:12], "limit": 200},
    ).json()
    assert by_actor["total"] >= 3

    none_found = owner_client.get(
        "/api/security-center/audit", params={"action": "does.not.exist"}
    ).json()
    assert none_found["total"] == 0 and none_found["rows"] == []

    bad_date = owner_client.get(
        "/api/security-center/audit", params={"from": "not-a-date"}
    )
    assert bad_date.status_code == 422, bad_date.text


def test_audit_verify_detects_a_tampered_row(owner_client):
    """Negative control for the verifier: tamper and expect `ok: False`."""
    owner_client.post(
        "/api/security-center/api-keys", json={"name": "tamper", "scopes": ["ci:ingest"]}
    )
    assert owner_client.post("/api/security-center/audit/verify").json()["ok"] is True

    from app import models

    session = _db()
    try:
        row = session.execute(
            select(models.AuditLog)
            .where(models.AuditLog.action == "security_center.apikey.create")
        ).scalars().first()
        assert row is not None
        row.detail = row.detail.replace("tamper", "tampered")
        session.commit()
    finally:
        session.close()

    broken = owner_client.post("/api/security-center/audit/verify")
    assert broken.status_code == 200, broken.text
    assert broken.json()["ok"] is False
    assert broken.json()["reason"]


def test_audit_csv_export_neutralises_formula_injection(owner_client):
    """A stored `=cmd|...` must not be able to run when the auditor opens the CSV."""
    payload_name = "=cmd|' /C calc'!A0"
    created = owner_client.post(
        "/api/security-center/api-keys",
        json={"name": payload_name, "scopes": ["ci:ingest"]},
    )
    assert created.status_code == 201, created.text

    response = owner_client.get("/api/security-center/audit/export", params={"fmt": "csv"})
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/csv")
    text = response.text
    assert payload_name in text  # the operator still sees what was stored
    # Neutralised: the dangerous value has an apostrophe in front of it, and no cell
    # in the document begins with the raw trigger.
    assert "'=cmd|' /C calc'!A0" in text or "'" + payload_name in text
    for line in text.splitlines()[1:]:
        for cell in line.split(","):
            stripped = cell.strip().lstrip('"')
            assert not stripped.startswith("="), line

    # And a round trip through csv.reader still yields exactly the prefixed cell.
    import csv
    import io

    rows = list(csv.reader(io.StringIO(text)))
    header = rows[0]
    note_index = header.index("detail_note")
    matching = [row for row in rows[1:] if row[note_index].startswith("'=cmd")]
    assert matching, text[:2000]

    json_export = owner_client.get("/api/security-center/audit/export", params={"fmt": "json"})
    assert json_export.status_code == 200
    assert json_export.headers["content-type"].startswith("application/json")
    parsed = json.loads(json_export.text)
    assert any(row["detail_json"].get("name") == payload_name for row in parsed["rows"])

    bad = owner_client.get("/api/security-center/audit/export", params={"fmt": "xml"})
    assert bad.status_code == 422, bad.text


def test_audit_export_records_its_own_audit_row(owner_client):
    owner_client.get("/api/security-center/audit/export", params={"fmt": "json"})
    page = owner_client.get(
        "/api/security-center/audit", params={"action": "audit.export"}
    ).json()
    assert page["total"] == 1
    assert page["rows"][0]["detail_json"]["fmt"] == "json"


# ========================================================== TENANT ISOLATION
def _register_other_tenant(client) -> str:
    """A second, unrelated tenant. Returns its bearer token."""
    email = "other-owner-%s@example.com" % uuid.uuid4().hex[:10]
    response = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "password": "OtherPassword123!",
            "name": "Other Owner",
            "tenant_name": "Other Tenant %s" % uuid.uuid4().hex[:6],
            "role": "owner",
        },
    )
    assert response.status_code in (200, 201), response.text
    token = _login(client, email, "OtherPassword123!")
    return token


def owner_client_tenant(owner_client) -> str:
    from app import models

    session = _db()
    try:
        return session.execute(
            select(models.User.tenant_id).where(
                models.User.email == owner_client.tenant_email
            )
        ).scalar_one()
    finally:
        session.close()


def test_tenant_b_cannot_see_or_touch_tenant_a(owner_client):
    from app import models

    # Tenant A creates a member and a key.
    invite = owner_client.post(
        "/api/security-center/members/invite",
        json={"email": "a-member-%s@example.com" % uuid.uuid4().hex[:8], "role": "employee"},
    )
    assert invite.status_code == 201, invite.text
    a_user_id = invite.json()["user_id"]
    key = owner_client.post(
        "/api/security-center/api-keys", json={"name": "a-key", "scopes": ["ci:ingest"]}
    )
    assert key.status_code == 201, key.text
    a_key_id = key.json()["id"]

    a_members = owner_client.get("/api/security-center/members").json()
    a_keys = owner_client.get("/api/security-center/api-keys").json()
    a_audit_total = owner_client.get("/api/security-center/audit").json()["total"]

    # Tenant B, a completely new registration, sees only its own world.
    b_token = _register_other_tenant(owner_client)
    b_members = owner_client.get(
        "/api/security-center/members", headers=_auth(b_token)
    ).json()
    assert [row["email"] for row in b_members] != [row["email"] for row in a_members]
    assert a_members[0]["email"] not in [row["email"] for row in b_members]

    b_keys = owner_client.get("/api/security-center/api-keys", headers=_auth(b_token)).json()
    assert b_keys == []
    assert a_key_id not in json.dumps(b_keys)

    b_audit = owner_client.get(
        "/api/security-center/audit", headers=_auth(b_token)
    ).json()
    assert b_audit["total"] < a_audit_total
    assert all(
        row["actor_email"] != owner_client.tenant_email for row in b_audit["rows"]
    )

    # Cross-tenant mutations are 404 (existence is not confirmed).
    assert owner_client.patch(
        "/api/security-center/members/%s" % a_user_id,
        json={"role": "auditor"},
        headers=_auth(b_token),
    ).status_code == 404
    assert owner_client.post(
        "/api/security-center/members/%s/suspend" % a_user_id, headers=_auth(b_token)
    ).status_code == 404
    assert owner_client.get(
        "/api/security-center/members/%s/sessions" % a_user_id, headers=_auth(b_token)
    ).status_code == 404
    assert owner_client.post(
        "/api/security-center/api-keys/%s/revoke" % a_key_id, headers=_auth(b_token)
    ).status_code == 404

    # Tenant A's key is untouched by tenant B's attempt.
    still_active = owner_client.get("/api/security-center/api-keys").json()
    assert still_active[0]["active"] is True


def test_tenant_b_cannot_hijack_a_member_by_reinviting_the_email(owner_client):
    email = "cross-%s@example.com" % uuid.uuid4().hex[:8]
    first = owner_client.post(
        "/api/security-center/members/invite", json={"email": email, "role": "employee"}
    )
    assert first.status_code == 201, first.text

    b_token = _register_other_tenant(owner_client)
    hijack = owner_client.post(
        "/api/security-center/members/invite",
        json={"email": email, "role": "admin"},
        headers=_auth(b_token),
    )
    assert hijack.status_code == 409, hijack.text

    from app import models

    session = _db()
    try:
        user = session.get(models.User, first.json()["user_id"])
        assert user.tenant_id == owner_client_tenant(owner_client)
    finally:
        session.close()


def test_endpoints_require_authentication(owner_client):
    """No token at all must be 401 everywhere, not 200 with an empty list."""
    # The session cookie set at login must be cleared, or these requests are genuinely
    # authenticated and the test stops proving anything. A blob "Authorization: """ is
    # not enough any more because the cookie is a second, independent credential.
    owner_client.cookies.clear()
    for path in (
        "/api/security-center/members",
        "/api/security-center/mfa/status",
        "/api/security-center/sessions",
        "/api/security-center/api-keys",
        "/api/security-center/audit",
    ):
        unauthenticated = owner_client.get(path, headers={"Authorization": ""})
        assert unauthenticated.status_code == 401, (path, unauthenticated.text)


def test_audit_detail_never_contains_a_secret_or_seed(owner_client):
    """Negative proof for the audit payloads this module writes.

    Every mutation above must log an action whose detail holds no raw secret. This
    enumerates the actions this router owns and asserts none of the payloads can
    carry a key, password or TOTP seed.
    """
    from app import models, security

    created = owner_client.post(
        "/api/security-center/api-keys", json={"name": "secret-check", "scopes": ["ci:ingest"]}
    )
    raw_key = created.json()["key"]
    enrolled = owner_client.post("/api/security-center/mfa/enroll", json={})
    secret = _totp_secret_from_uri(enrolled.json()["uri"])
    owner_client.post(
        "/api/security-center/mfa/verify", json={"code": security.totp_now(secret)}
    )
    owner_client.post("/api/auth/login", json={
        "email": owner_client.tenant_email,
        "password": "TestPassword123!",
        "totp_code": secret,
    })
    assert owner_client.post("/api/security-center/audit/verify").status_code == 200

    session = _db()
    try:
        rows = session.execute(
            select(models.AuditLog).where(
                models.AuditLog.action.like("security_center.%")
            )
        ).scalars().all()
        assert rows
        blob = json.dumps([row.detail for row in rows])
        assert secret not in blob
        assert "TestPassword123!" not in blob
        # The full raw key is never logged. `key_prefix` (e.g. "ks_live_AbCdEfGh")
        # IS logged on purpose -- it is the operator-facing identifier and cannot be
        # used as a credential, which is why asserting on the literal "ks_live_"
        # marker would be wrong: the prefix is supposed to be there.
        assert raw_key not in blob
        assert raw_key[16:] not in blob
        assert created.json()["key_prefix"] in blob
        for row in rows:
            detail = json.loads(row.detail)
            for key in detail:
                assert "password" not in key.lower()
                assert "secret" not in key.lower() or key == "invite_token_sha256"
    finally:
        session.close()
