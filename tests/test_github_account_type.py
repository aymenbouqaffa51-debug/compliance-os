"""GitHub collector: organisation AND personal-account support.

THE BUG THESE TESTS LOCK DOWN
Every endpoint used to be `/orgs/{name}/...`, so a personal account answered 404 to all of them and
scored nothing. The fix must not swing the other way and report org-only controls as PASS or FAIL
for a personal account -- those controls genuinely do not apply, and a false accusation in an audit
dossier is worse than a gap.

So these tests assert three things:
  1. A personal account is DETECTED and reads `/users/...` + `/repos/owner/...`.
  2. Org-only facts are None (-> NOT_APPLICABLE), never False (-> FAIL).
  3. An organisation still takes the original `/orgs/...` path.
No network: `_github_get` / `_paged_github` are monkeypatched.
"""

from __future__ import annotations

import pytest

from compliance_os import collectors_cloud as cc


@pytest.fixture()
def gh(monkeypatch):
    """Route GitHub API paths to canned responses and record what was requested."""
    seen: list[str] = []

    def fake_get(path, token, timeout=30):
        seen.append(path)
        if path == "/users/alice":
            return 200, {"login": "alice", "type": "User"}
        if path == "/users/acme":
            return 200, {"login": "acme", "type": "Organization", "two_factor_requirement_enabled": True}
        if path == "/orgs/acme":
            return 200, {
                "login": "acme", "two_factor_requirement_enabled": True,
                "secret_scanning_enabled_for_new_repositories": True,
                "dependabot_alerts_enabled_for_new_repositories": True,
                "web_commit_signoff_required": False,
                "plan": {"name": "enterprise"},
            }
        if path == "/user":
            return 200, {"login": "alice", "two_factor_authentication": True}
        if path.startswith("/repos/"):
            # branch protection lookups: 404 == unprotected
            return 404, None
        return 404, None

    def fake_paged(path, token, max_pages=5, per_page=100):
        seen.append(path)
        if "/repos" in path:
            return [{"name": "proj", "default_branch": "main", "archived": False}]
        if "dependabot" in path:
            return []
        if "members" in path or "collaborators" in path:
            return [{"login": "alice"}]
        return []

    monkeypatch.setattr(cc, "_github_get", fake_get)
    monkeypatch.setattr(cc, "_paged_github", fake_paged)
    return seen


def test_personal_account_is_detected_and_uses_user_endpoints(gh):
    obs = cc.collect_github(org="alice", token="t")
    assert obs.errors == [], obs.errors
    assert obs.meta["account"] == "user"
    # The repo listing must be the user's own repositories, not an org list.
    assert any(p.startswith("/users/alice/repos") for p in gh), gh
    assert not any(p.startswith("/orgs/alice") for p in gh), gh


def test_personal_account_2fa_comes_from_the_token_owner(gh):
    obs = cc.collect_github(org="alice", token="t")
    assert obs.values["org"]["two_factor_required"] is True
    assert obs.values["org"]["kind"] == "personal"


def test_personal_account_org_only_facts_are_none_not_false(gh):
    """None -> NOT_APPLICABLE. False would be a FAIL, i.e. a false accusation."""
    obs = cc.collect_github(org="alice", token="t")
    org = obs.values["org"]
    assert org["secret_scanning_enabled"] is None
    assert org["dependabot_alerts_enabled"] is None
    assert org["commit_signing_required"] is None


def test_personal_account_reports_its_limitations(gh):
    obs = cc.collect_github(org="alice", token="t")
    lims = obs.meta.get("limitations") or []
    assert lims, "a personal account must say what did not apply"
    assert any("2FA" in l for l in lims)


def test_personal_account_has_no_outside_collaborators_to_review(gh):
    obs = cc.collect_github(org="alice", token="t")
    assert obs.values["outside_collaborators"]["count"] == 0


def test_personal_account_sweeps_dependabot_per_repository(gh):
    obs = cc.collect_github(org="alice", token="t")
    assert any("/repos/alice/proj/dependabot/alerts" in p for p in gh), gh
    assert "dependabot_scope" in obs.meta
    assert "per-repository" in obs.meta["dependabot_scope"]


def test_organisation_still_uses_org_endpoints(gh):
    obs = cc.collect_github(org="acme", token="t")
    assert obs.errors == [], obs.errors
    assert obs.meta["account"] == "org"
    assert obs.values["org"]["kind"] == "organisation"
    assert any(p == "/orgs/acme" for p in gh), gh
    assert any(p.startswith("/orgs/acme/repos") for p in gh), gh


def test_explicit_account_type_skips_detection_precedence(gh):
    """An operator who states the type must not be second-guessed by the probe."""
    obs = cc.collect_github(org="acme", token="t", account="user")
    assert obs.meta["account"] == "user"
    assert obs.meta["detected"] == "org"


def test_missing_account_is_an_error_not_a_silent_pass(gh):
    obs = cc.collect_github(org="", token="t")
    assert obs.errors
    assert "no GitHub account configured" in obs.errors[0]


def test_missing_token_is_an_error(gh):
    obs = cc.collect_github(org="alice", token="", )
    # token falls back to env; ensure the guard still fires when neither is set
    import os
    if not os.environ.get("GITHUB_TOKEN"):
        assert obs.errors
        assert "no GitHub token" in obs.errors[0]
