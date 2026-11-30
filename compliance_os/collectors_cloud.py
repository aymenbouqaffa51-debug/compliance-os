"""Read-only collectors for cloud, SaaS and perimeter checks.

Every collector in this module obeys the same contract:

    collect_*(...) -> Observation

An Observation is facts, never a verdict. `checks.py` turns facts into
PASS/FAIL; a human turns those into a control state.

Credential rule: credentials come from the process environment ONLY. They are
never accepted as function arguments from a CLI, never written to disk, never
logged, and never included in the returned Observation. If a credential is
missing the collector returns an Observation whose `errors` explain what is
missing, rather than raising -- so one unconfigured integration does not abort
a whole monitoring run.

Read-only rule: nothing here performs a mutating API call. The GitHub collector
issues GET requests only. The AWS collector uses describe/list/get calls only,
equivalent to the AWS-managed SecurityAudit policy. The perimeter collector
speaks TLS and HTTP GET to a host the operator names.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from compliance_os import ssrf
from compliance_os.checks import Observation

__version__ = "3.0.0"

__all__ = [
    "collect_github",
    "collect_aws",
    "collect_perimeter",
    "collect_workspace",
]

UA = "compliance-os/2.0 (read-only monitoring)"


class CollectorConfigError(Exception):
    """Raised when a collector cannot run at all (missing config).

    Individual calls that fail return an Observation with errors instead, so a
    run continues.
    """


# GitHub
GITHUB_API = "https://api.github.com"


def _github_get(path: str, token: str, timeout: int = 30) -> Tuple[int, Any]:
    """GET a GitHub API path. Returns (status, parsed_body_or_None)."""
    req = urllib.request.Request(
        GITHUB_API + path,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": UA,
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(raw) if raw.strip() else None)
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except Exception:
        return 0, None


def _paged_github(path: str, token: str, max_pages: int = 5, per_page: int = 100) -> List[Any]:
    """Follow Link pagination, bounded. Read-only."""
    out: List[Any] = []
    sep = "&" if "?" in path else "?"
    for page in range(1, max_pages + 1):
        status, body = _github_get("%s%sper_page=%d&page=%d" % (path, sep, per_page, page), token)
        if status != 200 or not isinstance(body, list):
            break
        out.extend(body)
        if len(body) < per_page:
            break
    return out


def collect_github(org: str = "", token: str = "", account: str = "") -> Observation:
    """Collect GitHub posture for an ORGANISATION **or a personal account**.

    WHY THE ACCOUNT TYPE MATTERS
    Every endpoint below used to be `/orgs/{name}/...`. A personal account answers 404 to all of
    them, so a solo developer or a small company on a personal plan got a hard "cannot read
    organisation" error and scored nothing -- even though the same posture (branch protection,
    secret scanning, Dependabot, 2FA) is readable for a user account through `/users/{login}` and
    `/repos/{owner}/{repo}`.

    HOW THE TYPE IS DECIDED
    `account` may be "org", "user" or "" (auto). Auto asks `GET /users/{name}`: GitHub returns
    `type: "Organization"` or `type: "User"` for either kind of login, which is the only reliable
    discriminator that needs no extra permissions. An explicit value wins, so an operator who
    knows their type does not pay for the probe.

    WHAT IS HONESTLY ABSENT FOR A PERSONAL ACCOUNT
    Organisation-level controls do not exist there: there is no org 2FA policy (a user enables 2FA
    on their own account instead), no outside collaborators, and no org member list. Those are
    reported as `None` -- and a `None` under a boolean/length operator resolves to NOT_APPLICABLE,
    never a FAIL -- plus a `limitations` list saying exactly what could not apply. Reporting them
    as fail would be a false accusation in an audit dossier; reporting them as pass would be a lie.

    Token comes from GITHUB_TOKEN if not passed explicitly. A fine-grained PAT with read-only
    Administration + Members + Code-scanning permissions is sufficient; a classic token needs
    `read:org` and `repo` (read). For a personal account a plain `repo` (read) token is enough.
    """
    token = token or os.environ.get("GITHUB_TOKEN", "")
    org = org or os.environ.get("GITHUB_ORG", "")
    account = (account or os.environ.get("GITHUB_ACCOUNT_TYPE", "")).strip().lower()

    obs = Observation(source="github", meta={"org": org, "account": account or "auto"})
    if not org:
        obs.errors.append("no GitHub account configured (set GITHUB_ORG or pass org)")
        return obs
    if not token:
        obs.errors.append("no GitHub token configured (set GITHUB_TOKEN, read-only scope)")
        return obs

    # --- decide org vs personal account -------------------------------------
    status, user_body = _github_get("/users/%s" % org, token)
    if status != 200 or not isinstance(user_body, dict):
        obs.errors.append("cannot read account %r (HTTP %s)" % (org, status))
        return obs
    detected = "org" if str(user_body.get("type") or "").lower() == "organization" else "user"
    kind = account if account in ("org", "user") else detected
    login = user_body.get("login", org)
    obs.meta["account"] = kind
    obs.meta["detected"] = detected

    # --- account-level posture ----------------------------------------------
    if kind == "org":
        status, acct = _github_get("/orgs/%s" % org, token)
        if status != 200 or not isinstance(acct, dict):
            obs.errors.append("cannot read organisation %r (HTTP %s)" % (org, status))
            return obs
        obs.values["org"] = {
            "name": acct.get("login", org),
            "two_factor_required": bool(acct.get("two_factor_requirement_enabled", False)),
            # These two are only exposed on some plans; absent means unknown, and
            # the check will resolve NOT_APPLICABLE rather than a false FAIL.
            "secret_scanning_enabled": acct.get("secret_scanning_enabled_for_new_repositories", None),
            "dependabot_alerts_enabled": acct.get("dependabot_alerts_enabled_for_new_repositories", None),
            "commit_signing_required": acct.get("web_commit_signoff_required", None),
            "plan": (acct.get("plan") or {}).get("name", ""),
            "kind": "organisation",
        }
        repos_path = "/orgs/%s/repos?type=all&sort=pushed" % org
    else:
        # A personal account has NO org 2FA policy to read. The nearest real fact is whether the
        # authenticated user has 2FA enabled -- but that is only visible for the token owner, so
        # we report it ONLY when the login matches the token's own user; otherwise None (unknown)
        # rather than borrowing another account's answer.
        two_factor = None
        me_status, me = _github_get("/user", token)
        if me_status == 200 and isinstance(me, dict) and str(me.get("login", "")).lower() == str(login).lower():
            two_factor = bool(me.get("two_factor_authentication"))
        obs.values["org"] = {
            "name": login,
            # Renamed meaning, same field the checks read: "does this account enforce 2FA".
            "two_factor_required": two_factor,
            "secret_scanning_enabled": None,
            "dependabot_alerts_enabled": None,
            "commit_signing_required": None,
            "plan": (user_body.get("plan") or {}).get("name", "") if isinstance(user_body.get("plan"), dict) else "",
            "kind": "personal",
        }
        # `Observation` has no `limitations` field; `meta` is serialised, so the note reaches the
        # UI instead of being silently dropped by asdict.
        obs.meta["limitations"] = [
            "personal account: no organisation 2FA policy exists (a user enables 2FA on their own "
            "account)",
            "personal account: outside collaborators and org member review do not apply",
            "personal account: secret-scanning / Dependabot default policies are not readable at "
            "account level",
        ]
        repos_path = "/users/%s/repos?type=owner&sort=pushed" % org

    # --- repositories: branch protection on default branches
    repos = _paged_github(repos_path, token, max_pages=3)
    unprotected: List[str] = []
    repo_names: List[str] = []
    for r in repos:
        if not isinstance(r, dict):
            continue
        name = r.get("name", "")
        if not name or r.get("archived"):
            continue
        repo_names.append(name)
        default = r.get("default_branch") or "main"
        st, prot = _github_get("/repos/%s/%s/branches/%s/protection" % (org, name, default), token)
        # 404 means explicitly no protection; 403 means no permission (unknown)
        if st == 404:
            unprotected.append(name)
    obs.values["repos"] = {
        "count": len(repo_names),
        "names_sample": repo_names[:20],
        "unprotected_default_branches": unprotected,
    }

    # --- outside collaborators (organisations only: a personal account has none to review)
    collab = (
        _paged_github("/orgs/%s/outside_collaborators" % org, token, max_pages=2)
        if kind == "org" else []
    )
    obs.values["outside_collaborators"] = {
        "count": len(collab),
        "logins_sample": [c.get("login") for c in collab[:20] if isinstance(c, dict)],
    }

    # --- dependabot alert ageing (first page only; enough to evidence the SLA)
    #
    # An ORGANISATION exposes an account-wide endpoint. A personal account does NOT, so alerts
    # are read PER REPOSITORY from the list above -- bounded, with the truncation recorded in
    # meta so a partial sweep is never mistaken for full coverage.
    if kind == "org":
        alerts = _paged_github("/orgs/%s/dependabot/alerts?state=open" % org, token, max_pages=1)
    else:
        alerts = []
        swept = repo_names[:_DEPENDABOT_REPO_SWEEP]
        for repo_name in swept:
            alerts += _paged_github(
                "/repos/%s/%s/dependabot/alerts?state=open" % (login, repo_name), token, max_pages=1
            )
        obs.meta["dependabot_scope"] = (
            "per-repository (personal account); %d of %d repos swept" % (len(swept), len(repo_names))
        )
    old_crit: List[str] = []
    import datetime as _dt
    now = _dt.datetime.now(_dt.timezone.utc)
    for a in alerts:
        if not isinstance(a, dict):
            continue
        sev = ((a.get("security_advisory") or {}).get("severity") or "").lower()
        created = a.get("created_at") or ""
        if sev != "critical" or not created:
            continue
        try:
            when = _dt.datetime.strptime(created[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=_dt.timezone.utc)
        except Exception:
            continue
        if (now - when).days > 30:
            old_crit.append("%s#%s" % (
                ((a.get("dependency") or {}).get("package") or {}).get("name", "?"), a.get("number", "?")))
    obs.values["dependabot"] = {
        "open_total": len(alerts),
        "critical_open_over_30d": old_crit,
    }

    # Access reviews are an organisational fact we cannot read from the API;
    # expose the member count so the operator can record the review manually.
    # A personal account has no member list; the account holder is the only member.
    members = (
        _paged_github("/orgs/%s/members" % org, token, max_pages=2)
        if kind == "org" else [{"login": login}]
    )
    obs.values["members"] = {"count": len(members)}

    return obs


# AWS
#: How many repositories a personal-account Dependabot sweep reads. Bounded so a run stays a
#: monitor rather than a crawl; the count is reported in meta when truncated.
_DEPENDABOT_REPO_SWEEP = 10

READONLY_POLICY_HINT = "SecurityAudit"

# Safety bounds. A monitor run must not turn into an unbounded API crawl: the
# regional sweep is the only place this collector fans out, and both dimensions
# are capped and reported in meta so an operator can see the collection was
# truncated rather than mistaking a partial sweep for full coverage.
_MAX_REGION_SWEEP = 25
_MAX_RESOURCE_PAGES = 24
_MAX_NESTED_RESOURCES = 25

ADMIN_PORTS = (22, 3389)
# Listener ports that must never be reachable from the internet. A database or
# cache engine reachable from 0.0.0.0/0 is the compromise path in most cloud
# breaches that are not caused by credentials.
DATABASE_PORTS = (1433, 3306, 5432, 6379, 9200, 11211, 27017)

# Modern ELB security policies. This is an allowlist, not a denylist: AWS ships
# new (and deprecates old) policies continuously, and an allowlist fails closed.
STRONG_TLS_POLICIES = (
    "ELBSecurityPolicy-TLS13-1-2-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-Res-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06",
    "ELBSecurityPolicy-TLS-1-2-2017-01",
    "ELBSecurityPolicy-TLS-1-2-Ext-2018-06",
    "ELBSecurityPolicy-FS-1-2-2019-08",
    "ELBSecurityPolicy-FS-1-2-Res-2019-08",
    "ELBSecurityPolicy-FS-1-2-Res-2020-10",
)

# CloudTrail event names that a CloudWatch metric filter must match for each
# monitoring check. Explicit, not inferred: a check silently matching an
# unrelated filter would report coverage that does not exist.
_METRIC_FILTER_PATTERNS = {
    "unauthorized_api_calls": ("UnauthorizedOperation", "AccessDenied"),
    "root_usage": ("userIdentity.type = \"Root\"", "Root"),
    "iam_policy_change": ("PutUserPolicy", "AttachUserPolicy", "DeleteUserPolicy",
                          "PutGroupPolicy", "AttachGroupPolicy", "PutRolePolicy"),
    "cloudtrail_config_change": ("StopLogging", "DeleteTrail", "UpdateTrail",
                                 "CreateTrail"),
    "console_signin_failure": ("ConsoleLogin", "Failed authentication"),
    "kms_key_deletion": ("DisableKey", "ScheduleKeyDeletion"),
    "s3_bucket_policy_change": ("PutBucketPolicy", "DeleteBucketPolicy",
                                "PutBucketAcl"),
    "security_group_change": ("AuthorizeSecurityGroupIngress",
                              "RevokeSecurityGroupIngress", "CreateSecurityGroup"),
    "nacl_change": ("CreateNetworkAcl", "DeleteNetworkAcl",
                    "ReplaceNetworkAclAssociation"),
    "vpc_change": ("CreateVpc", "DeleteVpc", "ModifyVpcAttribute"),
    "route_table_change": ("CreateRoute", "DeleteRoute", "ReplaceRouteTableAssociation"),
}


def _pages(client, op: str, **kwargs) -> List[Dict[str, Any]]:
    """Call a paginated describe/list operation, bounded.

    Uses the client's paginator when it has one and falls back to the plain
    operation otherwise. The fallback is what lets a test inject a minimal fake
    client: a fake does not need to implement boto3's pagination machinery.
    """
    try:
        paginator = client.get_paginator(op)
    except Exception:
        return [getattr(client, op)(**kwargs)]
    out: List[Dict[str, Any]] = []
    for idx, page in enumerate(paginator.paginate(**kwargs)):
        if idx >= _MAX_RESOURCE_PAGES:
            break
        out.append(page)
    return out


def _rows(client, op: str, key: str, **kwargs) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for page in _pages(client, op, **kwargs):
        out.extend(page.get(key) or [])
    return out


def _safe_call(obs: Observation, label: str, fn, default=None):
    """Run a read-only call; record the failure instead of raising.

    An AccessDenied is an infrastructure problem to report, not a compliance
    failure: the check it feeds resolves NOT_APPLICABLE, never FAIL.
    """
    try:
        return fn()
    except Exception as exc:  # botocore ClientError subclasses Exception
        code = ""
        resp = getattr(exc, "response", None)
        if isinstance(resp, dict):
            code = (resp.get("Error") or {}).get("Code", "")
        obs.errors.append("%s: %s" % (label, code or type(exc).__name__))
        return default


def _client(session, obs: Observation, name: str):
    def _make():
        return session.client(name)
    return _safe_call(obs, "%s:create client" % name, _make, None)


def _days_since(value) -> Optional[int]:
    """Age in days of a timestamp from the credential report or an API call.

    Returns None for the sentinels AWS uses instead of a date
    (``N/A``, ``no_information``, ``not_supported``, ``false``) so the check
    resolves NOT_APPLICABLE rather than inventing an age.
    """
    import datetime as _dt
    if value is None:
        return None
    if isinstance(value, _dt.datetime):
        when = value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)
        return (_dt.datetime.now(_dt.timezone.utc) - when).days
    text = str(value).strip()
    if not text or text.lower() in ("n/a", "no_information", "not_supported",
                                    "false", "none", "unknown"):
        return None
    text = text.replace("Z", "+00:00")
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z"):
        try:
            when = _dt.datetime.strptime(text, fmt)
            return (_dt.datetime.now(_dt.timezone.utc) - when).days
        except ValueError:
            continue
    try:
        when = _dt.datetime.fromisoformat(text)
        if when.tzinfo is None:
            when = when.replace(tzinfo=_dt.timezone.utc)
        return (_dt.datetime.now(_dt.timezone.utc) - when).days
    except ValueError:
        return None


def _credential_report(iam, obs: Observation) -> Dict[str, Dict[str, str]]:
    """Parse the IAM credential report, keyed by user name.

    ``get_credential_report`` is a read-only call. It is also the only place AWS
    exposes password and access-key *last used* dates, which the dormancy checks
    need. If a report has never been generated the call fails with
    ``ReportNotPresent``; the collector records that and the dormancy checks
    resolve NOT_APPLICABLE rather than guessing.
    """
    import csv
    import io

    def _get():
        return iam.get_credential_report()

    resp = _safe_call(obs, "iam:GetCredentialReport", _get, None)
    if not resp:
        return {}
    content = resp.get("Content")
    if isinstance(content, bytes):
        content = content.decode("utf-8", "replace")
    if not content:
        return {}
    out: Dict[str, Dict[str, str]] = {}
    try:
        for row in csv.DictReader(io.StringIO(content)):
            user = row.get("user") or ""
            if user:
                out[user] = row
    except Exception as exc:
        obs.errors.append("iam:credential report parse: %s" % type(exc).__name__)
        return {}
    return out


def _policy_document(iam, policy_arn: str, cache: Dict[str, Any]):
    """Default version document of an IAM policy. None when unreadable."""
    if policy_arn in cache:
        return cache[policy_arn]
    try:
        meta = iam.get_policy(PolicyArn=policy_arn).get("Policy") or {}
        version_id = meta.get("DefaultVersionId")
        doc = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
        document = (doc.get("PolicyVersion") or {}).get("Document")
    except Exception:
        cache[policy_arn] = None
        return None
    # AWS returns the document URL-encoded in some SDK paths; boto3 normally
    # decodes it, but a string here means we cannot trust the shape.
    cache[policy_arn] = document if isinstance(document, dict) else None
    return cache[policy_arn]


def _allows_everything(document) -> bool:
    """Does this policy grant *:* with no condition?

    Reads the default version document rather than matching the policy *name*:
    a customer-managed policy called "ReadOnlyOps" can still say Action "*".
    """
    if not isinstance(document, dict):
        return False
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    for stmt in statements or []:
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
            continue
        if stmt.get("Condition"):
            continue  # a conditioned *:* is not unrestricted administrative access
        actions = stmt.get("Action")
        resources = stmt.get("Resource")
        actions = actions if isinstance(actions, list) else [actions]
        resources = resources if isinstance(resources, list) else [resources]
        action_all = any(a == "*" or a == "*:*" or a == "iam:*" for a in actions if isinstance(a, str))
        if action_all and "*" in resources:
            return True
    return False


def _enabled_regions(obs: Observation, ec2) -> List[str]:
    """Regions enabled on this account, bounded and reported when truncated."""

    def _describe():
        return ec2.describe_regions(AllRegions=False).get("Regions") or []

    regions = _safe_call(obs, "ec2:DescribeRegions", _describe, None)
    if regions is None:
        return []
    names = sorted({r.get("RegionName") for r in regions if r.get("RegionName")})
    if len(names) > _MAX_REGION_SWEEP:
        obs.meta["region_sweep"] = {
            "total": len(names),
            "swept": _MAX_REGION_SWEEP,
            "truncated": True,
        }
        names = names[:_MAX_REGION_SWEEP]
    else:
        obs.meta["region_sweep"] = {"total": len(names), "swept": len(names),
                                    "truncated": False}
    return names


def _collect_aws_iam(session, iam, obs: Observation) -> None:
    """IAM, root account and credential hygiene (CIS AWS 1.x)."""
    keys = (
        "root_mfa_enabled", "root_hardware_mfa_enabled", "root_access_keys",
        "root_last_used_days", "password_policy_min_length",
        "password_policy_require_uppercase", "password_policy_require_lowercase",
        "password_policy_require_numbers", "password_policy_require_symbols",
        "password_policy_reuse_prevention", "password_policy_max_age_days",
        "password_policy_expires",
        "users_without_mfa", "unused_console_users_90d", "unused_access_keys_45d",
        "stale_access_keys", "users_with_multiple_active_keys",
        "users_with_inline_policies", "users_with_admin_policy_attached",
        "groups_with_admin_policy_attached",
        "access_analyzer_enabled_all_regions", "support_role_configured",
    )
    v: Dict[str, Any] = {k: None for k in keys}
    obs.values["iam"] = v

    # ---- account summary: root MFA and root keys
    summary = _safe_call(
        obs, "iam:GetAccountSummary",
        lambda: iam.get_account_summary().get("SummaryMap") or {}, None)

    if summary is not None:
        v["root_mfa_enabled"] = int(summary.get("AccountMFAEnabled", 0)) == 1
        count = int(summary.get("AccountAccessKeysPresent", 0))
        # The summary exposes a COUNT only, never the key ids. One placeholder
        # per key keeps the len() check honest without inventing identifiers.
        v["root_access_keys"] = ["root"] * count

    # Hardware vs virtual root MFA. AWS does not expose hardware serials, so the
    # deterministic signal is: MFA is on, and no *virtual* (TOTP) device is
    # assigned to the root account. Documented as an inference in the check.
    if v["root_mfa_enabled"] is not None:
        def _root_virtual():
            devices = _rows(iam, "list_virtual_mfa_devices", "VirtualMFADevices")
            for d in devices:
                user = d.get("User") or {}
                if user.get("UserName") in ("root", "<root_account>"):
                    return True
            return False

        has_virtual = _safe_call(obs, "iam:ListVirtualMFADevices", _root_virtual, None)
        if has_virtual is None:
            v["root_hardware_mfa_enabled"] = None
        else:
            v["root_hardware_mfa_enabled"] = bool(v["root_mfa_enabled"]) and not has_virtual

    # ---- credential report: last-used dates (dormancy)
    report = _credential_report(iam, obs)
    if report:
        root_row = report.get("<root_account>") or {}
        v["root_last_used_days"] = _days_since(root_row.get("password_last_used"))

        unused_console: List[str] = []
        unused_keys: List[str] = []
        for user, row in report.items():
            if user == "<root_account>":
                continue
            if str(row.get("password_enabled", "")).lower() == "true":
                age = _days_since(row.get("password_last_used"))
                if age is None or age > 90:
                    unused_console.append(user)
            for slot in ("1", "2"):
                if str(row.get("access_key_%s_active" % slot, "")).lower() != "true":
                    continue
                age = _days_since(row.get("access_key_%s_last_used_date" % slot))
                if age is None or age > 45:
                    unused_keys.append(user)
        v["unused_console_users_90d"] = sorted(set(unused_console))
        v["unused_access_keys_45d"] = sorted(set(unused_keys))

    # ---- password policy
    policy = _safe_call(
        obs, "iam:GetAccountPasswordPolicy",
        lambda: iam.get_account_password_policy().get("PasswordPolicy") or {}, None)
    if policy is not None:
        v["password_policy_min_length"] = int(policy.get("MinimumPasswordLength", 0))
        v["password_policy_require_uppercase"] = bool(policy.get("RequireUppercaseCharacters"))
        v["password_policy_require_lowercase"] = bool(policy.get("RequireLowercaseCharacters"))
        v["password_policy_require_numbers"] = bool(policy.get("RequireNumbers"))
        v["password_policy_require_symbols"] = bool(policy.get("RequireSymbols"))
        v["password_policy_reuse_prevention"] = int(policy.get("PasswordReusePrevention", 0))
        # MaxPasswordAge == 0 means "never expires", which must not be read as
        # "expires within 0 days" by a lte comparison, so it is a separate fact.
        max_age = int(policy.get("MaxPasswordAge", 0))
        v["password_policy_max_age_days"] = max_age
        v["password_policy_expires"] = max_age > 0

    # ---- per-user MFA, keys, inline policies, admin attachments
    users = _rows(iam, "list_users", "Users")

    def _users_without_mfa() -> List[str]:
        bad: List[str] = []
        for u in users:
            name = u.get("UserName", "")
            if not name:
                continue
            # Only console users need an MFA device; an API-only user has no
            # password to protect. The credential report is authoritative about
            # who has console access, so prefer it over assuming everyone does.
            row = report.get(name)
            if row is not None and str(row.get("password_enabled", "")).lower() != "true":
                continue
            if not iam.list_mfa_devices(UserName=name).get("MFADevices"):
                bad.append(name)
        return sorted(bad)

    v["users_without_mfa"] = _safe_call(obs, "iam:ListMFADevices",
                                        _users_without_mfa, None)

    def _key_facts() -> Dict[str, List[str]]:
        stale: List[str] = []
        multi: List[str] = []
        for u in users:
            name = u.get("UserName", "")
            if not name:
                continue
            meta = iam.list_access_keys(UserName=name).get("AccessKeyMetadata") or []
            active = [k for k in meta if k.get("Status") == "Active"]
            if len(active) > 1:
                multi.append(name)
            for k in active:
                age = _days_since(k.get("CreateDate"))
                if age is not None and age > 90:
                    stale.append("%s/%s" % (name, str(k.get("AccessKeyId", ""))[:8]))
        return {"stale": stale, "multi": sorted(multi)}

    key_facts = _safe_call(obs, "iam:ListAccessKeys", _key_facts, None) or {}
    if key_facts:
        v["stale_access_keys"] = key_facts.get("stale") or []
        v["users_with_multiple_active_keys"] = key_facts.get("multi") or []

    policy_cache: Dict[str, Any] = {}

    def _user_policy_facts() -> Dict[str, List[str]]:
        inline: List[str] = []
        admin: List[str] = []
        for u in users:
            name = u.get("UserName", "")
            if not name:
                continue
            names = iam.list_user_policies(UserName=name).get("PolicyNames") or []
            if names:
                inline.append(name)
                for pname in names:
                    doc = iam.get_user_policy(UserName=name, PolicyName=pname).get("PolicyDocument")
                    if _allows_everything(doc):
                        admin.append(name)
                        break
            if name in admin:
                continue
            attached = iam.list_attached_user_policies(UserName=name).get("AttachedPolicies") or []
            for pol in attached:
                if _allows_everything(_policy_document(iam, pol.get("PolicyArn", ""), policy_cache)):
                    admin.append(name)
                    break
        return {"inline": sorted(inline), "admin": sorted(set(admin))}

    user_facts = _safe_call(obs, "iam:user policies", _user_policy_facts, None) or {}
    if user_facts:
        v["users_with_inline_policies"] = user_facts.get("inline") or []
        v["users_with_admin_policy_attached"] = user_facts.get("admin") or []

    def _group_admin() -> List[str]:
        bad: List[str] = []
        for g in _rows(iam, "list_groups", "Groups"):
            name = g.get("GroupName", "")
            if not name:
                continue
            attached = iam.list_attached_group_policies(GroupName=name).get("AttachedPolicies") or []
            for pol in attached:
                if _allows_everything(_policy_document(iam, pol.get("PolicyArn", ""), policy_cache)):
                    bad.append(name)
                    break
        return sorted(set(bad))

    v["groups_with_admin_policy_attached"] = _safe_call(obs, "iam:group policies",
                                                       _group_admin, None)

    # ---- Support role: a role trusted by support.amazonaws.com
    def _support_role() -> bool:
        for role in _rows(iam, "list_roles", "Roles"):
            trust = role.get("AssumeRolePolicyDocument")
            if isinstance(trust, dict):
                trust = json.dumps(trust)
            if "support.amazonaws.com" in str(trust):
                return True
        return False

    v["support_role_configured"] = _safe_call(obs, "iam:ListRoles", _support_role, None)

    # ---- Access Analyzer in every enabled region
    def _analyzer_sweep() -> Any:
        ec2 = _client(session, obs, "ec2")
        if ec2 is None:
            return None
        regions = _enabled_regions(obs, ec2)
        if not regions:
            return None
        missing: List[str] = []
        for region in regions:
            analyzer = _safe_call(obs, "accessanalyzer:ListAnalyzers %s" % region,
                                  lambda r=region: session.client(
                                      "accessanalyzer", region_name=r).list_analyzers(
                                          type="ACCOUNT").get("analyzers") or [],
                                  None)
            if not analyzer:
                missing.append(region)
                continue
            if not any(a.get("status") == "ACTIVE" for a in analyzer):
                missing.append(region)
        return missing

    missing_analyzers = _safe_call(obs, "accessanalyzer:sweep", _analyzer_sweep, None)
    if missing_analyzers is not None:
        v["access_analyzer_enabled_all_regions"] = len(missing_analyzers) == 0
        if missing_analyzers:
            obs.meta["access_analyzer_missing_regions"] = missing_analyzers[:25]


def _collect_aws_logging(session, obs: Observation, s3, regions: List[str]) -> None:
    """CloudTrail, Config, GuardDuty, Security Hub and metric-filter alarms."""
    ct = _client(session, obs, "cloudtrail")

    trails: List[Dict[str, Any]] = []
    if ct is not None:
        trails = _safe_call(
            obs, "cloudtrail:DescribeTrails",
            lambda: ct.describe_trails(includeShadowTrails=False).get("trailList") or [],
            []) or []

    multi = [t for t in trails if t.get("IsMultiRegionTrail")]
    logging_on = False
    for t in multi:
        arn = t.get("TrailARN", "")
        if not arn:
            continue
        status = _safe_call(obs, "cloudtrail:GetTrailStatus",
                            lambda a=arn: ct.get_trail_status(Name=a), None)
        if status and status.get("IsLogging"):
            logging_on = True

    if trails or ct is not None:
        obs.values["cloudtrail"] = {
            "enabled_all_regions": bool(multi and logging_on) if ct is not None else None,
            "log_file_validation_enabled": (
                all(bool(t.get("LogFileValidationEnabled")) for t in multi)
                if multi else (False if ct is not None else None)),
            "kms_encrypted": (
                all(bool(t.get("KmsKeyId")) for t in multi)
                if multi else (False if ct is not None else None)),
            "cloudwatch_logs_integrated": (
                all(bool(t.get("CloudWatchLogsLogGroupArn")) for t in multi)
                if multi else (False if ct is not None else None)),
            "s3_data_events_enabled": None,
            "log_bucket_public": None,
        }
    else:
        obs.values["cloudtrail"] = {
            "enabled_all_regions": None, "log_file_validation_enabled": None,
            "kms_encrypted": None, "cloudwatch_logs_integrated": None,
            "s3_data_events_enabled": None, "log_bucket_public": None,
        }

    # ---- S3 data events (read and write) on the trail
    def _s3_data_events() -> Any:
        if not multi:
            return False
        arn = multi[0].get("TrailARN", "")
        if not arn:
            return None
        selectors = ct.get_event_selectors(TrailName=arn).get("EventSelectors") or []
        for sel in selectors:
            rw = sel.get("ReadWriteType", "")
            if rw not in ("All", "WriteOnly"):
                continue
            for res in sel.get("DataResources") or []:
                if res.get("Type") == "AWS::S3::Object":
                    return True
        return False

    if ct is not None:
        obs.values["cloudtrail"]["s3_data_events_enabled"] = _safe_call(
            obs, "cloudtrail:GetEventSelectors", _s3_data_events, None)

    # ---- is the trail bucket public? three independent signals, as for S3
    def _bucket_is_public(name: str) -> bool:
        try:
            pol = s3.get_bucket_policy(Bucket=name).get("Policy", "")
            if '"*"' in pol and ("s3:GetObject" in pol or "s3:*" in pol):
                return True
        except Exception:
            pass
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for grant in acl.get("Grants", []) or []:
                uri = (grant.get("Grantee") or {}).get("URI", "")
                if uri.endswith("AllUsers") or uri.endswith("AuthenticatedUsers"):
                    return True
        except Exception:
            pass
        return False

    def _trail_bucket_public() -> Any:
        buckets = {t.get("S3BucketName") for t in trails if t.get("S3BucketName")}
        if not buckets or s3 is None:
            return None
        for bucket in buckets:
            if _bucket_is_public(bucket):
                return True
        return False

    if ct is not None:
        obs.values["cloudtrail"]["log_bucket_public"] = _safe_call(
            obs, "cloudtrail:log bucket", _trail_bucket_public, None)

    # ---- AWS Config and GuardDuty, in every enabled region
    def _config_all_regions() -> Any:
        if not regions:
            return None
        missing: List[str] = []
        for region in regions:
            def _read(r=region):
                client = session.client("config", region_name=r)
                recorders = client.describe_configuration_recorders().get(
                    "ConfigurationRecorders") or []
                status = client.describe_configuration_recorder_status().get(
                    "ConfigurationRecordersStatus") or []
                return bool(recorders) and any(s.get("recording") for s in status)
            ok = _safe_call(obs, "config:recorders %s" % region, _read, None)
            if not ok:
                missing.append(region)
        return missing

    config_missing = _safe_call(obs, "config:sweep", _config_all_regions, None)
    obs.values["config"] = {
        "enabled_all_regions": (len(config_missing) == 0) if config_missing is not None else None,
        "recording_regions_missing": config_missing,
    }

    def _guardduty_sweep() -> Any:
        if not regions:
            return None
        missing: List[str] = []
        for region in regions:
            dets = _safe_call(
                obs, "guardduty:ListDetectors %s" % region,
                lambda r=region: session.client("guardduty", region_name=r
                                                ).list_detectors().get("DetectorIds") or [],
                None)
            if not dets:
                missing.append(region)
        return missing

    gd_missing = _safe_call(obs, "guardduty:sweep", _guardduty_sweep, None)
    obs.values["guardduty"] = {
        "enabled": (len(gd_missing) < len(regions)) if gd_missing is not None else None,
        "enabled_all_regions": (len(gd_missing) == 0) if gd_missing is not None else None,
        "regions_missing": gd_missing,
    }

    # ---- Security Hub (regional service; the collector's region is the probe)
    def _security_hub() -> bool:
        hub = session.client("securityhub").describe_hub() or {}
        return bool(hub.get("HubArn"))

    obs.values["securityhub"] = {
        "enabled": _safe_call(obs, "securityhub:DescribeHub", _security_hub, None),
    }

    # ---- CloudWatch metric filters + alarms for the CIS 3.x event set
    monitoring: Dict[str, Any] = {name: None for name in _METRIC_FILTER_PATTERNS}
    logs = _client(session, obs, "logs")
    cw = _client(session, obs, "cloudwatch")
    filters: List[Dict[str, Any]] = []
    alarms: List[Dict[str, Any]] = []
    if logs is not None:
        # No logGroupName filter: the CIS checks are about the metric filter
        # existing anywhere in the account, not about which group carries it.
        filters = _safe_call(obs, "logs:DescribeMetricFilters",
                             lambda: _rows(logs, "describe_metric_filters",
                                           "metricFilters"), None) or []
    if cw is not None:
        alarms = _safe_call(obs, "cloudwatch:DescribeAlarms",
                            lambda: _rows(cw, "describe_alarms", "MetricAlarms"), None) or []
    if filters is not None and alarms is not None:
        alarm_metrics = {(a.get("MetricName") or "") for a in alarms}
        for name, tokens in _METRIC_FILTER_PATTERNS.items():
            matched_metrics = set()
            for f in filters:
                pattern = str(f.get("filterPattern") or "")
                if any(tok.lower() in pattern.lower() for tok in tokens):
                    metric = f.get("metricName") or ""
                    if metric:
                        matched_metrics.add(metric)
            monitoring[name] = bool(matched_metrics & alarm_metrics)
    obs.values["monitoring"] = monitoring


def _collect_aws_storage(session, obs: Observation, s3, ec2) -> None:
    """S3, EBS and EFS data-at-rest and exposure posture."""
    s3_values: Dict[str, Any] = {
        "account_public_access_blocked": None,
        "public_buckets": None,
        "buckets_without_public_access_block": None,
        "unencrypted_buckets": None,
        "buckets_without_tls_policy": None,
        "buckets_without_versioning": None,
        "buckets_without_mfa_delete": None,
        "buckets_without_access_logging": None,
        "bucket_count": None,
    }
    obs.values["s3"] = s3_values
    if s3 is None:
        return

    def _account_block() -> Any:
        cfg = s3.get_public_access_block(
            AccountId=obs.meta.get("account", "")).get(
                "PublicAccessBlockConfiguration") or {}
        return all([cfg.get("BlockPublicAcls"), cfg.get("IgnorePublicAcls"),
                    cfg.get("BlockPublicPolicy"), cfg.get("RestrictPublicBuckets")])

    s3_values["account_public_access_blocked"] = _safe_call(
        obs, "s3:account public access block", _account_block, None)

    buckets = _safe_call(obs, "s3:ListBuckets",
                         lambda: _rows(s3, "list_buckets", "Buckets"), None)
    if buckets is None:
        return
    names = [b.get("Name") for b in buckets if b.get("Name")]
    s3_values["bucket_count"] = len(names)

    no_block: List[str] = []
    unencrypted: List[str] = []
    no_tls: List[str] = []
    no_versioning: List[str] = []
    no_mfa_delete: List[str] = []
    no_logging: List[str] = []
    public: List[str] = []

    for name in names:
        # --- public access block, bucket level
        blk = _safe_call(
            obs, "s3:GetPublicAccessBlock %s" % name,
            lambda n=name: s3.get_public_access_block(
                Bucket=n).get("PublicAccessBlockConfiguration") or {},
            None)
        if blk is None or not all([
            blk.get("BlockPublicAcls"), blk.get("IgnorePublicAcls"),
            blk.get("BlockPublicPolicy"), blk.get("RestrictPublicBuckets"),
        ]):
            no_block.append(name)

        # --- default encryption
        enc = _safe_call(
            obs, "s3:GetBucketEncryption %s" % name,
            lambda n=name: s3.get_bucket_encryption(Bucket=n).get(
                "ServerSideEncryptionConfiguration") or {}, None)
        rules = (enc or {}).get("Rules") or []
        if not rules or not any((r.get("ApplyServerSideEncryptionByDefault") or {})
                                .get("SSEAlgorithm") for r in rules):
            unencrypted.append(name)

        # --- TLS-only bucket policy
        def _policy(n=name):
            return s3.get_bucket_policy(Bucket=n).get("Policy", "")

        pol = _safe_call(obs, "s3:GetBucketPolicy %s" % name, _policy, None)
        text = str(pol or "")
        enforces_tls = ("aws:SecureTransport" in text and "false" in text.lower()
                        and "Deny" in text)
        if not enforces_tls:
            no_tls.append(name)

        # --- versioning and MFA delete
        ver = _safe_call(
            obs, "s3:GetBucketVersioning %s" % name,
            lambda n=name: s3.get_bucket_versioning(Bucket=n) or {}, None) or {}
        if ver.get("Status") != "Enabled":
            no_versioning.append(name)
        if ver.get("MFADelete") != "Enabled":
            no_mfa_delete.append(name)

        # --- server access logging
        log = _safe_call(
            obs, "s3:GetBucketLogging %s" % name,
            lambda n=name: s3.get_bucket_logging(Bucket=n) or {}, None) or {}
        if not log.get("LoggingEnabled"):
            no_logging.append(name)

        # --- public: policy, ACL or grant, as before
        def _is_public(n=name):
            try:
                p = s3.get_bucket_policy(Bucket=n).get("Policy", "")
                if '"*"' in p and ("s3:GetObject" in p or "s3:*" in p):
                    return True
            except Exception:
                pass
            try:
                acl = s3.get_bucket_acl(Bucket=n)
                for grant in acl.get("Grants", []) or []:
                    uri = (grant.get("Grantee") or {}).get("URI", "")
                    if uri.endswith("AllUsers") or uri.endswith("AuthenticatedUsers"):
                        return True
            except Exception:
                pass
            return False

        if _safe_call(obs, "s3:public probe %s" % name, _is_public, False):
            public.append(name)

    s3_values["buckets_without_public_access_block"] = no_block
    s3_values["unencrypted_buckets"] = unencrypted
    s3_values["buckets_without_tls_policy"] = no_tls
    s3_values["buckets_without_versioning"] = no_versioning
    s3_values["buckets_without_mfa_delete"] = no_mfa_delete
    s3_values["buckets_without_access_logging"] = no_logging
    s3_values["public_buckets"] = public

    # ---- EBS and EC2 network posture
    e: Dict[str, Any] = {
        "unencrypted_volumes": None, "open_admin_ports": None,
        "open_database_ports": None, "default_sg_restricts_all": None,
        "ebs_encryption_by_default": None, "ebs_encryption_default_all_regions": None,
        "unencrypted_snapshots": None, "public_snapshots": None,
        "instances_without_imdsv2": None, "public_amis": None,
        "launch_templates_without_ebs_encryption": None,
    }
    obs.values["ec2"] = e
    if ec2 is None:
        obs.values["efs"] = {"unencrypted_file_systems": None,
                             "file_systems_without_tls": None}
        return

    def _volumes() -> List[str]:
        return [v.get("VolumeId", "") for v in _rows(ec2, "describe_volumes", "Volumes")
                if not v.get("Encrypted")]

    e["unencrypted_volumes"] = _safe_call(obs, "ec2:DescribeVolumes", _volumes, None)

    def _open_ports() -> Dict[str, List[str]]:
        admin: List[str] = []
        database: List[str] = []
        for sg in _rows(ec2, "describe_security_groups", "SecurityGroups"):
            gid = sg.get("GroupId", "")
            for perm in sg.get("IpPermissions") or []:
                frm = perm.get("FromPort")
                to = perm.get("ToPort", frm)
                if frm is None:
                    continue
                cidrs = [r.get("CidrIp") for r in (perm.get("IpRanges") or [])]
                cidrs += [r.get("CidrIpv6") for r in (perm.get("Ipv6Ranges") or [])]
                if not any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
                    continue
                for port in ADMIN_PORTS + DATABASE_PORTS:
                    if frm <= port <= (to if to is not None else frm):
                        target = admin if port in ADMIN_PORTS else database
                        target.append("%s:%s" % (gid, port))
        return {"admin": admin, "database": database}

    ports = _safe_call(obs, "ec2:DescribeSecurityGroups", _open_ports, None)
    if ports is not None:
        e["open_admin_ports"] = ports.get("admin") or []
        e["open_database_ports"] = ports.get("database") or []

    def _default_sg() -> bool:
        for sg in _rows(ec2, "describe_security_groups", "SecurityGroups"):
            if sg.get("GroupName") != "default":
                continue
            return not (sg.get("IpPermissions") or []) and not (sg.get("IpPermissionsEgress") or []) or \
                not (sg.get("IpPermissions") or [])
        return False

    e["default_sg_restricts_all"] = _safe_call(
        obs, "ec2:default security group", _default_sg, None)

    e["ebs_encryption_by_default"] = _safe_call(
        obs, "ec2:GetEbsEncryptionByDefault",
        lambda: bool(ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault")),
        None)

    def _ebs_all_regions() -> Any:
        regions = _enabled_regions(obs, ec2)
        if not regions:
            return None
        missing: List[str] = []
        for region in regions:
            got = _safe_call(
                obs, "ec2:GetEbsEncryptionByDefault %s" % region,
                lambda r=region: bool(session.client(
                    "ec2", region_name=r).get_ebs_encryption_by_default(
                    ).get("EbsEncryptionByDefault")),
                None)
            if not got:
                missing.append(region)
        return missing

    ebs_missing = _safe_call(obs, "ec2:ebs default sweep", _ebs_all_regions, None)
    if ebs_missing is not None:
        e["ebs_encryption_default_all_regions"] = len(ebs_missing) == 0
        if ebs_missing:
            obs.meta["ebs_unencrypted_default_regions"] = ebs_missing[:25]

    def _snapshots() -> Dict[str, List[str]]:
        unenc: List[str] = []
        public: List[str] = []
        for snap in _rows(ec2, "describe_snapshots", "Snapshots", OwnerIds=["self"]):
            sid = snap.get("SnapshotId", "")
            if not snap.get("Encrypted"):
                unenc.append(sid)
            for perm in snap.get("CreateVolumePermissions") or []:
                if perm.get("Group") == "all":
                    public.append(sid)
                    break
        return {"unencrypted": unenc, "public": public}

    snaps = _safe_call(obs, "ec2:DescribeSnapshots", _snapshots, None)
    if snaps is not None:
        e["unencrypted_snapshots"] = snaps.get("unencrypted") or []
        e["public_snapshots"] = snaps.get("public") or []

    def _imdsv2() -> List[str]:
        bad: List[str] = []
        for page in _pages(ec2, "describe_instances"):
            for res in page.get("Reservations") or []:
                for inst in res.get("Instances") or []:
                    if inst.get("State", {}).get("Name") == "terminated":
                        continue
                    tokens = (inst.get("MetadataOptions") or {}).get("HttpTokens")
                    if tokens != "required":
                        bad.append(inst.get("InstanceId", ""))
        return bad

    e["instances_without_imdsv2"] = _safe_call(obs, "ec2:DescribeInstances", _imdsv2, None)

    def _public_amis() -> List[str]:
        return [i.get("ImageId", "") for i in _rows(ec2, "describe_images", "Images",
                                                   Owners=["self"])
                if i.get("Public")]

    e["public_amis"] = _safe_call(obs, "ec2:DescribeImages", _public_amis, None)

    def _launch_templates() -> List[str]:
        bad: List[str] = []
        for tpl in _rows(ec2, "describe_launch_templates", "LaunchTemplates"):
            tid = tpl.get("LaunchTemplateId", "")
            versions = ec2.describe_launch_template_versions(
                LaunchTemplateId=tid, Versions=["$Latest"]
            ).get("LaunchTemplateVersions") or []
            for ver in versions:
                data = ver.get("LaunchTemplateData") or {}
                for mapping in data.get("BlockDeviceMappings") or []:
                    ebs = mapping.get("Ebs")
                    if ebs is not None and not ebs.get("Encrypted"):
                        bad.append("%s:%s" % (tid, mapping.get("DeviceName", "?")))
        return bad

    e["launch_templates_without_ebs_encryption"] = _safe_call(
        obs, "ec2:DescribeLaunchTemplates", _launch_templates, None)

    # ---- EFS
    efs = _client(session, obs, "efs")
    efs_values: Dict[str, Any] = {"unencrypted_file_systems": None,
                                  "file_systems_without_tls": None}
    obs.values["efs"] = efs_values
    if efs is None:
        return

    def _efs_unencrypted() -> List[str]:
        return [f.get("FileSystemId", "") for f in _rows(efs, "describe_file_systems",
                                                         "FileSystems")
                if not f.get("Encrypted")]

    efs_values["unencrypted_file_systems"] = _safe_call(
        obs, "efs:DescribeFileSystems", _efs_unencrypted, None)

    def _efs_tls() -> List[str]:
        bad: List[str] = []
        for f in _rows(efs, "describe_file_systems", "FileSystems"):
            fsid = f.get("FileSystemId", "")
            policy = _safe_call(
                obs, "efs:DescribeFileSystemPolicy %s" % fsid,
                lambda i=fsid: efs.describe_file_system_policy(
                    FileSystemId=i).get("Policy", ""),
                None)
            text = str(policy or "")
            # EFS in transit encryption is a mount option; the only server-side
            # way to enforce it is a file system policy denying non-TLS access.
            if not ("aws:SecureTransport" in text and "false" in text.lower()):
                bad.append(fsid)
        return bad

    efs_values["file_systems_without_tls"] = _safe_call(
        obs, "efs:file system policies", _efs_tls, None)


def _collect_aws_databases(session, obs: Observation, regions: List[str]) -> None:
    """RDS, DynamoDB and ElastiCache."""
    rds = _client(session, obs, "rds")
    rds_values: Dict[str, Any] = {
        "unencrypted_instances": None, "instances_without_ssl": None,
        "public_instances": None, "low_backup_retention": None,
        "instances_without_multi_az": None,
        "instances_without_deletion_protection": None,
        "instances_without_auto_minor_upgrade": None,
    }
    obs.values["rds"] = rds_values
    if rds is not None:
        instances = _safe_call(obs, "rds:DescribeDBInstances",
                               lambda: _rows(rds, "describe_db_instances",
                                             "DBInstances"), None)
        if instances is None:
            rds_values = {k: None for k in rds_values}
        else:
            rds_values["unencrypted_instances"] = [
                d.get("DBInstanceIdentifier", "") for d in instances
                if not d.get("StorageEncrypted")]
            rds_values["public_instances"] = [
                d.get("DBInstanceIdentifier", "") for d in instances
                if d.get("PubliclyAccessible")]
            rds_values["low_backup_retention"] = [
                d.get("DBInstanceIdentifier", "") for d in instances
                if int(d.get("BackupRetentionPeriod") or 0) < 30]
            rds_values["instances_without_multi_az"] = [
                d.get("DBInstanceIdentifier", "") for d in instances
                if not d.get("MultiAZ")]
            rds_values["instances_without_deletion_protection"] = [
                d.get("DBInstanceIdentifier", "") for d in instances
                if not d.get("DeletionProtection")]
            rds_values["instances_without_auto_minor_upgrade"] = [
                d.get("DBInstanceIdentifier", "") for d in instances
                if not d.get("AutoMinorVersionUpgrade")]

            # rds.force_ssl / require_secure_transport lives on the parameter
            # group, not the instance, so it must be read per group. Bounded.
            param_cache: Dict[str, Any] = {}

            def _group_enforces_tls(group_name: str) -> Any:
                if group_name in param_cache:
                    return param_cache[group_name]
                def _params():
                    return _rows(rds, "describe_db_parameters", "Parameters",
                                 DBParameterGroupName=group_name)
                rows = _safe_call(obs, "rds:DescribeDBParameters %s" % group_name,
                                  _params, None)
                if rows is None:
                    param_cache[group_name] = None
                    return None
                value = None
                for p in rows:
                    if p.get("ParameterName") in ("rds.force_ssl",
                                                  "require_secure_transport"):
                        raw = str(p.get("ParameterValue") or "").lower()
                        value = raw in ("1", "on", "true", "force_ssl")
                param_cache[group_name] = value
                return value

            no_ssl: List[str] = []
            for d in instances:
                engine = str(d.get("Engine") or "").lower()
                if not any(tag in engine for tag in ("postgres", "mysql", "mariadb")):
                    continue
                groups = [g.get("DBParameterGroupName") for g in
                          (d.get("DBParameterGroups") or []) if g.get("DBParameterGroupName")]
                enforced = False
                unknown = False
                for gname in groups:
                    res = _group_enforces_tls(gname)
                    if res is True:
                        enforced = True
                        break
                    if res is None:
                        unknown = True
                if not enforced and not unknown:
                    no_ssl.append(d.get("DBInstanceIdentifier", ""))
            rds_values["instances_without_ssl"] = no_ssl
    else:
        rds_values = {k: None for k in rds_values}

    # ---- DynamoDB
    ddb = _client(session, obs, "dynamodb")
    ddb_values: Dict[str, Any] = {"tables_without_pitr": None,
                                  "tables_without_cmk": None}
    obs.values["dynamodb"] = ddb_values
    if ddb is not None:
        def _dynamodb() -> Dict[str, List[str]]:
            no_pitr: List[str] = []
            no_cmk: List[str] = []
            names = (ddb.list_tables().get("TableNames") or [])
            for name in names:
                pitr = ddb.describe_continuous_backups(TableName=name).get(
                    "ContinuousBackupsDescription") or {}
                status = (pitr.get("PointInTimeRecoveryDescription") or {}).get(
                    "PointInTimeRecoveryStatus")
                if status != "ENABLED":
                    no_pitr.append(name)
                desc = ddb.describe_table(TableName=name).get("Table") or {}
                sse_type = (desc.get("SSEDescription") or {}).get("SSEType") or ""
                if sse_type != "KMS":
                    no_cmk.append(name)
            return {"pitr": no_pitr, "cmk": no_cmk}

        facts = _safe_call(obs, "dynamodb:describe", _dynamodb, None)
        if facts is not None:
            ddb_values["tables_without_pitr"] = facts.get("pitr") or []
            ddb_values["tables_without_cmk"] = facts.get("cmk") or []

    # ---- ElastiCache
    ec = _client(session, obs, "elasticache")
    ec_values: Dict[str, Any] = {
        "clusters_without_encryption_at_rest": None,
        "clusters_without_encryption_in_transit": None,
        "clusters_without_auth_token": None,
    }
    obs.values["elasticache"] = ec_values
    if ec is not None:
        clusters = _safe_call(obs, "elasticache:DescribeCacheClusters",
                              lambda: _rows(ec, "describe_cache_clusters",
                                            "CacheClusters"), None)
        if clusters is not None:
            ec_values["clusters_without_encryption_at_rest"] = [
                c.get("CacheClusterId", "") for c in clusters
                if not c.get("AtRestEncryptionEnabled")]
            ec_values["clusters_without_encryption_in_transit"] = [
                c.get("CacheClusterId", "") for c in clusters
                if not c.get("TransitEncryptionEnabled")]
            ec_values["clusters_without_auth_token"] = [
                c.get("CacheClusterId", "") for c in clusters
                if not c.get("AuthTokenEnabled")]


def _collect_aws_compute(session, obs: Observation) -> None:
    """Lambda, ECS and EKS."""
    lam = _client(session, obs, "lambda")
    lambda_values: Dict[str, Any] = {"public_functions": None,
                                     "functions_without_env_kms": None}
    obs.values["lambda"] = lambda_values
    if lam is not None:
        functions = _safe_call(obs, "lambda:ListFunctions",
                               lambda: _rows(lam, "list_functions",
                                             "Functions"), None)
        if functions is not None:
            lambda_values["functions_without_env_kms"] = [
                f.get("FunctionName", "") for f in functions
                if not f.get("KMSKeyArn")]

            def _public() -> List[str]:
                public: List[str] = []
                for f in functions:
                    name = f.get("FunctionName", "")
                    if not name:
                        continue
                    policy = _safe_call(
                        obs, "lambda:GetPolicy %s" % name,
                        lambda n=name: lam.get_policy(FunctionName=n).get("Policy", ""),
                        None)
                    text = str(policy or "")
                    if '"*"' in text or '"AWS":"*"' in text.replace(" ", ""):
                        public.append(name)
                return public

            lambda_values["public_functions"] = _safe_call(
                obs, "lambda:function policies", _public, None)

    ecs = _client(session, obs, "ecs")
    ecs_values: Dict[str, Any] = {"privileged_task_definitions": None,
                                  "task_definitions_with_secrets_in_env": None}
    obs.values["ecs"] = ecs_values
    if ecs is not None:
        def _ecs() -> Dict[str, List[str]]:
            privileged: List[str] = []
            secrets_in_env: List[str] = []
            arns = _rows(ecs, "list_task_definitions", "taskDefinitionArns",
                         status="ACTIVE")[:_MAX_NESTED_RESOURCES]
            secret_tokens = ("SECRET", "PASSWORD", "PASSWD", "TOKEN",
                             "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY")
            for arn in arns:
                td = ecs.describe_task_definition(taskDefinition=arn).get(
                    "taskDefinition") or {}
                label = "%s:%s" % (td.get("family", arn), td.get("revision", "?"))
                for container in td.get("containerDefinitions") or []:
                    if container.get("privileged"):
                        privileged.append(label)
                        break
                for container in td.get("containerDefinitions") or []:
                    hit = False
                    for env in container.get("environment") or []:
                        name = str(env.get("name") or "").upper()
                        if any(tok in name for tok in secret_tokens):
                            hit = True
                            break
                    if hit:
                        secrets_in_env.append(label)
                        break
            return {"privileged": sorted(set(privileged)),
                    "secrets": sorted(set(secrets_in_env))}

        facts = _safe_call(obs, "ecs:task definitions", _ecs, None)
        if facts is not None:
            ecs_values["privileged_task_definitions"] = facts.get("privileged") or []
            ecs_values["task_definitions_with_secrets_in_env"] = facts.get("secrets") or []

    eks = _client(session, obs, "eks")
    eks_values: Dict[str, Any] = {"clusters_without_control_plane_logging": None,
                                  "clusters_with_public_endpoint": None}
    obs.values["eks"] = eks_values
    if eks is not None:
        required = {"api", "audit", "authenticator", "controllerManager", "scheduler"}

        def _eks() -> Dict[str, List[str]]:
            no_logging: List[str] = []
            public: List[str] = []
            names = eks.list_clusters().get("clusters") or []
            for name in names:
                cluster = eks.describe_cluster(name=name).get("cluster") or {}
                enabled: set = set()
                for group in (cluster.get("logging") or {}).get("clusterLogging") or []:
                    if group.get("enabled"):
                        enabled.update(group.get("types") or [])
                if not required <= enabled:
                    no_logging.append(name)
                if (cluster.get("resourcesVpcConfig") or {}).get("endpointPublicAccess"):
                    public.append(name)
            return {"logging": no_logging, "public": public}

        facts = _safe_call(obs, "eks:clusters", _eks, None)
        if facts is not None:
            eks_values["clusters_without_control_plane_logging"] = facts.get("logging") or []
            eks_values["clusters_with_public_endpoint"] = facts.get("public") or []


def _collect_aws_network(session, obs: Observation, ec2) -> None:
    """VPC flow logs, load balancers, WAF, KMS and Secrets Manager."""
    vpc_values: Dict[str, Any] = {"vpcs_without_flow_logs": None}
    obs.values["vpc"] = vpc_values
    if ec2 is not None:
        def _flow_logs() -> List[str]:
            logged = {f.get("ResourceId") for f in
                      _rows(ec2, "describe_flow_logs", "FlowLogs")}
            return [v.get("VpcId", "") for v in _rows(ec2, "describe_vpcs", "Vpcs")
                    if v.get("VpcId") not in logged]

        vpc_values["vpcs_without_flow_logs"] = _safe_call(
            obs, "ec2:DescribeFlowLogs", _flow_logs, None)

    elb = _client(session, obs, "elbv2")
    elb_values: Dict[str, Any] = {
        "load_balancers_without_https": None,
        "load_balancers_with_weak_tls_policy": None,
        "load_balancers_without_access_logs": None,
        "public_load_balancer_arns": None,
    }
    obs.values["elb"] = elb_values
    public_arns: List[str] = []
    if elb is not None:
        def _elb() -> Dict[str, Any]:
            no_https: List[str] = []
            weak: List[str] = []
            no_logs: List[str] = []
            arns: List[str] = []
            for lb in _rows(elb, "describe_load_balancers", "LoadBalancers"):
                arn = lb.get("LoadBalancerArn", "")
                name = lb.get("LoadBalancerName", arn)
                if not arn:
                    continue
                if lb.get("Scheme") == "internet-facing":
                    arns.append(arn)
                listeners = elb.describe_listeners(
                    LoadBalancerArn=arn).get("Listeners") or []
                if not listeners or not all(
                        l.get("Protocol") in ("HTTPS", "TLS") for l in listeners):
                    no_https.append(name)
                for l in listeners:
                    policy = l.get("SslPolicy")
                    if policy and policy not in STRONG_TLS_POLICIES:
                        weak.append("%s:%s" % (name, policy))
                        break
                attributes = elb.describe_load_balancer_attributes(
                    LoadBalancerArn=arn).get("Attributes") or []
                logs = {a.get("Key"): a.get("Value") for a in attributes}
                if str(logs.get("access_logs.s3.enabled", "")).lower() != "true":
                    no_logs.append(name)
            return {"no_https": no_https, "weak": weak, "no_logs": no_logs,
                    "public": arns}

        facts = _safe_call(obs, "elbv2:describe", _elb, None)
        if facts is not None:
            elb_values["load_balancers_without_https"] = facts.get("no_https") or []
            elb_values["load_balancers_with_weak_tls_policy"] = facts.get("weak") or []
            elb_values["load_balancers_without_access_logs"] = facts.get("no_logs") or []
            public_arns = facts.get("public") or []
            elb_values["public_load_balancer_arns"] = public_arns

    # ---- WAF on internet-facing load balancers (regional scope only)
    waf = _client(session, obs, "wafv2")
    waf_values: Dict[str, Any] = {"unprotected_public_load_balancers": None}
    obs.values["waf"] = waf_values
    if waf is not None and public_arns:
        def _waf() -> List[str]:
            protected: set = set()
            acls = _rows(waf, "list_web_acls", "WebACLs", Scope="REGIONAL")
            for acl in acls[:_MAX_NESTED_RESOURCES]:
                detail = waf.get_web_acl(Name=acl.get("Name", ""), Scope="REGIONAL",
                                         Id=acl.get("Id", "")) or {}
                for resource in (detail.get("WebACL") or {}).get("Resources") or []:
                    protected.add(resource)
            return [arn for arn in public_arns if arn not in protected]

        waf_values["unprotected_public_load_balancers"] = _safe_call(
            obs, "wafv2:web acls", _waf, None)

    # ---- KMS customer-managed key rotation
    kms = _client(session, obs, "kms")
    kms_values: Dict[str, Any] = {"keys_without_rotation": None}
    obs.values["kms"] = kms_values
    if kms is not None:
        def _kms() -> List[str]:
            bad: List[str] = []
            for key in _rows(kms, "list_keys", "Keys"):
                kid = key.get("KeyId", "")
                if not kid:
                    continue
                desc = kms.describe_key(KeyId=kid).get("KeyMetadata") or {}
                # AWS-managed keys rotate on AWS's schedule and cannot be
                # configured; only customer-managed symmetric keys are in scope.
                if desc.get("KeyManager") != "CUSTOMER":
                    continue
                if desc.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT":
                    continue
                rotation = kms.get_key_rotation_status(KeyId=kid) or {}
                if not rotation.get("KeyRotationEnabled"):
                    bad.append(kid)
            return bad

        kms_values["keys_without_rotation"] = _safe_call(obs, "kms:rotation", _kms, None)

    # ---- Secrets Manager rotation
    sm = _client(session, obs, "secretsmanager")
    sm_values: Dict[str, Any] = {"secrets_without_rotation": None}
    obs.values["secretsmanager"] = sm_values
    if sm is not None:
        def _secrets() -> List[str]:
            return [s.get("Name", "") for s in
                    _rows(sm, "list_secrets", "SecretList")
                    if not s.get("RotationEnabled")]

        sm_values["secrets_without_rotation"] = _safe_call(
            obs, "secretsmanager:ListSecrets", _secrets, None)


def _build_aws_session(region: str, profile: str, session_factory=None):
    """Create the base boto3 session. Isolated so a test can replace it wholesale.

    ``session_factory`` is the injection seam for assume-role tests: pass a fake
    callable with ``boto3.Session``'s keyword shape and no AWS access is needed.
    """
    import boto3
    factory = session_factory or boto3.Session
    return factory(profile_name=profile or None, region_name=region or None)


def _session_from_credentials(credentials: Dict[str, str], region: str,
                              session_factory=None):
    """An ISOLATED session holding only the assumed role's temporary credentials.

    Explicit credentials -- never ``boto3.setup_default_session()``, never an
    ``AWS_*`` environment mutation. Two tenants collected in the same worker
    process must not be able to see each other's identity, and process-global
    credentials are exactly how that leaks under concurrency.
    """
    import boto3
    factory = session_factory or boto3.Session
    return factory(
        aws_access_key_id=credentials.get("AccessKeyId") or None,
        aws_secret_access_key=credentials.get("SecretAccessKey") or None,
        aws_session_token=credentials.get("SessionToken") or None,
        region_name=region or None,
    )


def _account_from_arn(arn: str) -> str:
    """The 12-digit account id in an assumed-role ARN, or ``""``.

    ``arn:aws:sts::123456789012:assumed-role/Role/session`` -- parsed rather than
    asked for, so verifying the tenant's account costs no extra API call.
    """
    parts = (arn or "").split(":")
    if len(parts) > 4 and parts[4].isdigit():
        return parts[4]
    return ""


def _assume_role(obs: Observation, base_session, role_arn: str, external_id: str,
                 region: str, session_factory=None):
    """Assume ``role_arn`` from ``base_session``; return ``(session, account_id)``.

    Returns ``(None, "")`` and records an error on failure -- the collector
    contract is that AWS trouble is reported, never raised.
    """
    sts = _client(base_session, obs, "sts")
    if sts is None:
        return None, ""

    kwargs: Dict[str, Any] = {
        "RoleArn": role_arn,
        # A bounded, auditable session name: it shows up in CloudTrail, so it says
        # which product and which read-only purpose assumed the role.
        "RoleSessionName": "kratossec-compliance-readonly",
        "DurationSeconds": 3600,
    }
    if external_id:
        # The confused-deputy guard the operator was told to configure on the role's
        # trust policy. Omitting it would make every cross-account role assumable by
        # any customer who learns the ARN.
        kwargs["ExternalId"] = external_id

    response = _safe_call(obs, "sts:AssumeRole", lambda: sts.assume_role(**kwargs), None)
    if not isinstance(response, dict):
        if not obs.errors:
            obs.errors.append("sts:AssumeRole returned no credentials")
        return None, ""

    credentials = response.get("Credentials") or {}
    if not isinstance(credentials, dict) or not credentials.get("AccessKeyId"):
        obs.errors.append("sts:AssumeRole returned no AccessKeyId")
        return None, ""

    assumed_arn = ((response.get("AssumedRoleUser") or {}).get("Arn") or "")
    account_id = _account_from_arn(assumed_arn)
    try:
        session = _session_from_credentials(credentials, region, session_factory)
    except Exception as exc:
        obs.errors.append("cannot build assumed-role session: %s" % type(exc).__name__)
        return None, ""

    if not account_id:
        # No parseable ARN: ask the assumed identity directly rather than guessing.
        ident = _safe_call(
            obs, "sts:GetCallerIdentity(assumed)",
            lambda: session.client("sts").get_caller_identity(), None)
        if isinstance(ident, dict):
            account_id = str(ident.get("Account") or "")
    return session, account_id


def collect_aws(region: str = "", profile: str = "", session=None,
                role_arn: str = "", external_id: str = "",
                account_id: str = "", session_factory=None) -> Observation:
    """Collect AWS account posture using read-only API calls only.

    Requires boto3 and credentials in the standard chain (env vars, shared
    config, or an instance/task role). The IAM policy required is the AWS-managed
    `SecurityAudit` policy, which is read-only by construction.

    Cross-account (the normal enterprise case) passes ``role_arn`` -- plus the
    ``external_id`` the role's trust policy requires -- and this function assumes
    it into an ISOLATED ``boto3.Session``. It never touches process-global
    credentials, so two tenants can be collected in one worker process.
    ``account_id``, when supplied, is the account the operator says this
    integration is for: if the assumed identity resolves to a different account,
    that is an error and nothing is collected -- otherwise tenant B's posture
    would be reported as tenant A's.

    Returns an Observation with errors if boto3 is missing, credentials are
    absent, or the assumed account does not match -- it does not raise. When it
    cannot read anything, `values` is empty: an empty values dict *with* an error
    is honest, an empty values dict without one would be indistinguishable from a
    healthy account.

    `session` exists for tests: inject any object exposing ``client(name)``.
    `session_factory` exists for assume-role tests: inject a fake ``boto3.Session``.
    """
    region = region or os.environ.get("AWS_REGION", "") or os.environ.get("AWS_DEFAULT_REGION", "")
    obs = Observation(source="aws", meta={"region": region, "policy": READONLY_POLICY_HINT})
    if role_arn:
        # Recorded before the call so a failed assumption is still auditable, and
        # so the operator can see WHICH role produced (or failed to produce) this
        # evidence. No credential material goes into meta.
        obs.meta["role_arn"] = role_arn
        obs.meta["assumed"] = False
        if account_id:
            obs.meta["expected_account"] = account_id

    if session is None:
        try:
            import boto3  # noqa: F401
        except ImportError:
            obs.errors.append("boto3 is not installed (pip install boto3); AWS checks skipped")
            return obs
        try:
            session = _build_aws_session(region, profile, session_factory)
        except Exception as exc:
            obs.errors.append("cannot establish AWS identity: %s" % type(exc).__name__)
            return obs
        try:
            ident = session.client("sts").get_caller_identity()
        except Exception as exc:
            if type(exc).__name__ in ("NoCredentialsError", "PartialCredentialsError"):
                obs.errors.append(
                    "no AWS credentials in the standard chain; AWS checks skipped")
            else:
                obs.errors.append(
                    "cannot establish AWS identity: %s" % type(exc).__name__)
            return obs
    else:
        ident = _safe_call(obs, "sts:GetCallerIdentity",
                           lambda: session.client("sts").get_caller_identity(), {}) or {}

    obs.meta["base_account"] = ident.get("Account", "")
    obs.meta["caller_arn"] = ident.get("Arn", "")

    if role_arn:
        assumed_session, assumed_account = _assume_role(
            obs, session, role_arn, external_id, region, session_factory)
        if assumed_session is None:
            # Reported already by _assume_role. Do NOT continue collecting with the
            # base identity: that would silently report the platform's own account
            # posture under the tenant's integration.
            return obs
        obs.meta["assumed"] = True
        obs.meta["account"] = assumed_account
        if account_id and assumed_account and assumed_account != account_id:
            obs.errors.append(
                "assumed role %s belongs to AWS account %s, but this integration is "
                "configured for account %s; refusing to report another account's "
                "posture" % (role_arn, assumed_account, account_id))
            return obs
        session = assumed_session
        ident = {"Account": assumed_account}

    obs.meta["account"] = obs.meta.get("account") or ident.get("Account", "")
    if not obs.meta.get("caller_arn"):
        obs.meta["caller_arn"] = ident.get("Arn", "")

    iam = _client(session, obs, "iam")
    if iam is not None:
        _safe_call(obs, "iam:collect", lambda: _collect_aws_iam(session, iam, obs), None)

    s3 = _client(session, obs, "s3")
    ec2 = _client(session, obs, "ec2")
    regions = _enabled_regions(obs, ec2) if ec2 is not None else []

    _safe_call(obs, "logging:collect",
               lambda: _collect_aws_logging(session, obs, s3, regions), None)
    _safe_call(obs, "storage:collect",
               lambda: _collect_aws_storage(session, obs, s3, ec2), None)
    _safe_call(obs, "databases:collect",
               lambda: _collect_aws_databases(session, obs, regions), None)
    _safe_call(obs, "compute:collect",
               lambda: _collect_aws_compute(session, obs), None)
    _safe_call(obs, "network:collect",
               lambda: _collect_aws_network(session, obs, ec2), None)

    return obs


# Perimeter
SECURITY_HEADERS = {
    "strict-transport-security": "hsts",
    "content-security-policy": "csp",
    "x-content-type-options": "xcto",
    "x-frame-options": "xfo",
}


def _tls_probe(host: str, port: int = 443, timeout: int = 12) -> Dict[str, Any]:
    """Negotiate TLS and read the certificate. No data is sent.

    The hostname is resolved and validated BEFORE any socket is opened, and the
    socket is then pinned to the validated IP. SNI still carries the real
    hostname, so the certificate check is meaningful. This closes the DNS
    rebinding window that a naive resolve-then-connect leaves open.
    """
    out: Dict[str, Any] = {"min_version": None, "days_to_expiry": None, "error": ""}

    try:
        addresses = ssrf.resolve_and_validate(host, port)
    except ssrf.SSRFBlocked as exc:
        out["error"] = "blocked by SSRF guard: %s" % exc
        return out

    ctx = ssl.create_default_context()
    last_error = ""
    for ip in addresses:
        try:
            with ssrf.pinned_connection(host, ip, port, timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    out["min_version"] = ssock.version()
                    cert = ssock.getpeercert()
                    not_after = cert.get("notAfter")
                    if not_after:
                        import datetime as _dt
                        exp = _dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        out["days_to_expiry"] = (exp - _dt.datetime.utcnow()).days
                    out["connected_ip"] = ip
                    return out
        except ssl.SSLError as exc:
            out["error"] = "TLS error: %s" % exc
            # A handshake failure often means the server only offers <1.2
            if "UNSUPPORTED_PROTOCOL" in str(exc) or "no protocols available" in str(exc):
                out["min_version"] = "1.0"
            return out
        except Exception as exc:
            last_error = "%s: %s" % (type(exc).__name__, exc)
            continue

    out["error"] = last_error or "no address could be reached"
    return out


def _http_headers(url: str, timeout: int = 15) -> Dict[str, Any]:
    """GET the URL and return header facts. Body is discarded, not stored.

    Same SSRF discipline as _tls_probe: validate, then connect to the pinned
    IP. urllib is used with a custom connection so the Host header and SNI
    still carry the original hostname.
    """
    out: Dict[str, Any] = {
        "ok": False, "hsts_present": None, "hsts_max_age": None,
        "csp_present": None, "x_content_type_options": None,
        "frame_protection": None, "server_banner_discloses_version": None,
    }

    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    try:
        addresses = ssrf.resolve_and_validate(host, port)
    except ssrf.SSRFBlocked as exc:
        out["error"] = "blocked by SSRF guard: %s" % exc
        return out

    ctx = ssl.create_default_context()
    last_error = ""
    for ip in addresses:
        sock = None
        wrapped = None
        try:
            sock = ssrf.pinned_connection(host, ip, port, timeout=timeout).__enter__()
            if parsed.scheme == "https":
                wrapped = ctx.wrap_socket(sock, server_hostname=host)
                stream = wrapped
            else:
                stream = sock

            request = (
                "GET %s HTTP/1.1\r\n"
                "Host: %s\r\n"
                "User-Agent: %s\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n" % (path, host, UA)
            )
            stream.sendall(request.encode("ascii"))

            # Read only the headers; the body is never stored.
            raw = b""
            while b"\r\n\r\n" not in raw and len(raw) < 65536:
                chunk = stream.recv(4096)
                if not chunk:
                    break
                raw += chunk

            head = raw.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace")
            lines = head.split("\r\n")
            h = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    h[k.strip().lower()] = v.strip()

            out["ok"] = True
            hsts = h.get("strict-transport-security", "")
            out["hsts_present"] = bool(hsts)
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            out["hsts_max_age"] = int(m.group(1)) if m else (0 if hsts else None)
            out["csp_present"] = bool(h.get("content-security-policy"))
            out["x_content_type_options"] = h.get("x-content-type-options")
            out["frame_protection"] = bool(
                h.get("x-frame-options") or "frame-ancestors" in h.get("content-security-policy", "")
            )
            server = h.get("server", "")
            out["server_banner_discloses_version"] = bool(re.search(r"\d+\.\d+", server))
            out["connected_ip"] = ip
            return out
        except Exception as exc:
            last_error = "%s: %s" % (type(exc).__name__, exc)
        finally:
            for s in (wrapped, sock):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    out["error"] = last_error or "no address could be reached"
    return out


def _dns_records(domain: str) -> Dict[str, Any]:
    """Resolve SPF / DMARC / DKIM presence via DNS TXT.

    Uses the resolver in /etc/resolv.conf via socket for A records, and a plain
    DNS-over-HTTPS query to Cloudflare for TXT (no dependency on dnspython).
    """
    out: Dict[str, Any] = {
        "spf_present": None, "dmarc_present": None,
        "dmarc_policy": None, "dkim_present": None,
        "zone_transfer_open": None,
    }

    def txt(name: str) -> List[str]:
        url = "https://cloudflare-dns.com/dns-query?name=%s&type=TXT" % name
        req = urllib.request.Request(url, headers={"accept": "application/dns-json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            answers = data.get("Answer", []) or []
            return [a.get("data", "").strip('"') for a in answers if a.get("type") == 16]
        except Exception:
            return []

    spf = [t for t in txt(domain) if t.lower().startswith("v=spf1")]
    out["spf_present"] = bool(spf)

    dmarc = [t for t in txt("_dmarc." + domain) if "v=dmarc1" in t.lower()]
    out["dmarc_present"] = bool(dmarc)
    if dmarc:
        m = re.search(r"\bp\s*=\s*(none|quarantine|reject)", dmarc[0], re.I)
        out["dmarc_policy"] = m.group(1).lower() if m else None

    # Common DKIM selectors. Absence from this list is not proof of absence.
    for sel in ("default", "google", "selector1", "selector2", "k1", "mail"):
        if txt("%s._domainkey.%s" % (sel, domain)):
            out["dkim_present"] = True
            out["dkim_selector"] = sel
            break
    if out["dkim_present"] is None:
        out["dkim_present"] = False

    return out


def collect_perimeter(domain: str = "", base_url: str = "") -> Observation:
    """TLS, HTTP security headers and email authentication for a public host.

    Requires no credentials -- this is why it is the first collector to run for
    any prospect: it produces visible findings in seconds.
    """
    domain = domain or os.environ.get("PERIMETER_DOMAIN", "")
    obs = Observation(source="perimeter", meta={"domain": domain})
    if not domain:
        obs.errors.append("no domain configured (set PERIMETER_DOMAIN or pass domain)")
        return obs

    # Validate BEFORE building a URL or opening anything.
    #
    # This ordering is a security control, not tidiness. A bare IPv6 literal
    # such as "::1" placed into "https://%s" produces "https://::1", whose
    # urlsplit() raises ValueError on the port -- an unhandled crash that
    # leaks a traceback and, worse, means the hostile input was never actually
    # screened. Rejecting it here keeps every downstream parser on a
    # already-validated hostname.
    try:
        ssrf.validate_hostname(domain)
        ssrf.resolve_and_validate(domain)
    except ssrf.SSRFBlocked as exc:
        obs.errors.append("blocked by SSRF guard: %s" % exc)
        obs.values["tls"] = {"min_version": None, "days_to_expiry": None}
        obs.values["headers"] = {}
        obs.values["dns"] = {}
        return obs

    url = base_url or "https://%s" % domain

    tls = _tls_probe(domain)
    obs.values["tls"] = {k: v for k, v in tls.items() if k != "error"}
    if tls.get("error"):
        obs.errors.append("tls: %s" % tls["error"])

    hdr = _http_headers(url)
    obs.values["headers"] = {k: v for k, v in hdr.items() if k not in ("ok", "error")}
    if hdr.get("error"):
        obs.errors.append("http: %s" % hdr["error"])

    obs.values["dns"] = _dns_records(domain)

    return obs


# Google Workspace
def collect_workspace(domain: str = "", credentials_json: str = "") -> Observation:
    """Google Workspace 2-step verification and admin-role posture.

    Requires a service account with domain-wide delegation and the read-only
    scopes admin.directory.user.readonly and admin.directory.rolemanagement.
    The service-account key is read from a path in GOOGLE_APPLICATION_CREDENTIALS
    and is never echoed into the Observation.
    """
    domain = domain or os.environ.get("WORKSPACE_DOMAIN", "")
    obs = Observation(source="workspace", meta={"domain": domain})
    if not domain:
        obs.errors.append("no Workspace domain configured (set WORKSPACE_DOMAIN)")
        return obs

    try:
        from google.oauth2 import service_account  # noqa: F401
        from googleapiclient.discovery import build  # noqa: F401
    except ImportError:
        obs.errors.append(
            "google-api-python-client is not installed; Workspace checks skipped"
        )
        return obs

    cred_path = credentials_json or os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    if not cred_path or not os.path.isfile(cred_path):
        obs.errors.append("no service-account key found; Workspace checks skipped")
        return obs

    try:
        creds = service_account.Credentials.from_service_account_file(
            cred_path,
            scopes=[
                "https://www.googleapis.com/auth/admin.directory.user.readonly",
                "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly",
            ],
        ).with_subject(domain)
        svc = build("admin", "directory_v1", credentials=creds, cache_discovery=False)
    except Exception as exc:
        obs.errors.append("Workspace auth failed: %s" % type(exc).__name__)
        return obs

    def _users() -> Dict[str, Any]:
        total = 0
        without_2sv = []
        page_token = None
        while True:
            res = svc.users().list(customer="my_customer", maxResults=200,
                                   pageToken=page_token,
                                   projection="full").execute()
            for u in res.get("users", []):
                total += 1
                if not u.get("isEnrolledIn2Sv"):
                    without_2sv.append(u.get("primaryEmail", ""))
            page_token = res.get("nextPageToken")
            if not page_token:
                break
        return {"total": total, "without_2sv": without_2sv}

    try:
        u = _users()
        obs.values["users"] = u
        obs.values["two_step"] = {
            "enforced": None,  # requiring enforcement needs the admin settings API
            "users_without_2sv": u["without_2sv"],
        }
    except Exception as exc:
        obs.errors.append("Workspace users: %s" % type(exc).__name__)

    return obs


# --------------------------------------------------------------------- GCP
def collect_gcp(project: str = "", credentials_json: str = "") -> Observation:
    """Collect Google Cloud posture using read-only API calls only.

    Required IAM roles: ``roles/viewer`` (project-wide read) or the narrower
    ``roles/iam.securityReviewer`` + ``roles/cloudasset.viewer``. Both are
    read-only by construction -- this collector never mutates anything.

    Auth: a service-account JSON key (``credentials_json``) or the ambient
    default credentials (Workload Identity, gcloud auth, or
    ``GOOGLE_APPLICATION_CREDENTIALS``).

    Mirrors ``collect_aws`` deliberately: on a missing dependency or absent
    credentials it appends to ``errors`` and returns, never raises. A collector
    that throws takes down the whole monitor run; one that reports an error lets
    every other source still produce evidence.
    """
    project = project or os.environ.get("GOOGLE_CLOUD_PROJECT", "")
    obs = Observation(
        source="gcp",
        meta={"project": project, "policy": "roles/viewer (read-only)"},
    )

    try:
        from google.oauth2 import service_account  # noqa: F401
        from googleapiclient.discovery import build  # noqa: F401
    except ImportError:
        obs.errors.append(
            "google-api-python-client / google-auth not installed "
            "(pip install google-api-python-client google-auth); GCP checks skipped"
        )
        return obs

    import json as _json

    scopes = ["https://www.googleapis.com/auth/cloud-platform.read-only"]
    try:
        if credentials_json:
            info = _json.loads(credentials_json)
            creds = service_account.Credentials.from_service_account_info(info, scopes=scopes)
            obs.meta["service_account"] = info.get("client_email", "")
        else:
            import google.auth  # type: ignore
            creds, detected = google.auth.default(scopes=scopes)
            project = project or detected or ""
            obs.meta["project"] = project
    except Exception as exc:
        obs.errors.append("cannot establish GCP credentials: %s" % type(exc).__name__)
        return obs

    if not project:
        obs.errors.append(
            "no GCP project id supplied (set GOOGLE_CLOUD_PROJECT); GCP checks skipped"
        )
        return obs

    def safe(fn, label: str, default=None):
        try:
            return fn()
        except Exception as exc:
            # An AccessDenied is an infrastructure problem to report, not a
            # compliance failure. Never turn it into a fabricated 'fail'.
            obs.errors.append("%s: %s" % (label, type(exc).__name__))
            return default

    try:
        crm = build("cloudresourcemanager", "v1", credentials=creds, cache_discovery=False)
        iam_api = build("iam", "v1", credentials=creds, cache_discovery=False)
        storage = build("storage", "v1", credentials=creds, cache_discovery=False)
        logging_api = build("logging", "v2", credentials=creds, cache_discovery=False)
    except Exception as exc:
        obs.errors.append("cannot build GCP clients: %s" % type(exc).__name__)
        return obs

    def _policy() -> Dict[str, Any]:
        return crm.projects().getIamPolicy(
            resource=project, body={"options": {"requestedPolicyVersion": 3}}
        ).execute()

    policy = safe(_policy, "crm:getIamPolicy", {}) or {}
    bindings = policy.get("bindings", []) or []

    # roles/owner and roles/editor bypass every granular control. A human holding
    # one is a finding regardless of MFA, so they are reported by member.
    primitive: List[str] = []
    for b in bindings:
        if b.get("role") in ("roles/owner", "roles/editor"):
            primitive.extend(b.get("members") or [])
    obs.values.setdefault("iam", {})["primitive_role_members"] = sorted(set(primitive))

    def _user_managed_keys() -> List[str]:
        """Service-account keys Google did not manage.

        Google-managed keys rotate automatically and cannot leak. User-managed
        keys are the ones that end up in a repository, so only those are reported.
        """
        out: List[str] = []
        accounts = iam_api.projects().serviceAccounts().list(
            name="projects/%s" % project
        ).execute().get("accounts", []) or []
        for sa in accounts:
            email = sa.get("email", "")
            keys = iam_api.projects().serviceAccounts().keys().list(
                name=sa.get("name", "")
            ).execute().get("keys", []) or []
            for k in keys:
                if k.get("keyType") == "USER_MANAGED":
                    out.append("%s/%s" % (email, str(k.get("name", "")).rsplit("/", 1)[-1]))
        return out

    obs.values["iam"]["user_managed_sa_keys"] = safe(
        _user_managed_keys, "iam:serviceAccountKeys.list", []
    ) or []

    def _public_buckets() -> List[str]:
        public: List[str] = []
        buckets = storage.buckets().list(project=project).execute().get("items", []) or []
        for b in buckets:
            name = b.get("name", "")
            iam = storage.buckets().getIamPolicy(bucket=name).execute()
            members = []
            for binding in iam.get("bindings", []) or []:
                members.extend(binding.get("members") or [])
            if "allUsers" in members or "allAuthenticatedUsers" in members:
                public.append(name)
        return public

    obs.values["storage"] = {
        "public_buckets": safe(_public_buckets, "storage:getIamPolicy", []) or []
    }

    def _audit_sinks() -> List[str]:
        sinks = logging_api.projects().sinks().list(
            parent="projects/%s" % project
        ).execute()
        return [s.get("name", "") for s in (sinks.get("sinks", []) or [])]

    obs.values["logging"] = {
        "sinks": safe(_audit_sinks, "logging:sinks.list", []) or []
    }

    return obs
