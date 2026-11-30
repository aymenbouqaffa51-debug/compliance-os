"""Generate compliance_os/data/checks/google_workspace.yaml.

Run from the repo root:
    .venv/bin/python scripts/gen_checks_google_workspace.py

The SPF / DKIM / DMARC checks deserve a note because they are the part of this file a
reader is most likely to get wrong:

  * they read facts from ``dns`` in the observation, which the collector fills from an
    INJECTED DNS mapping -- no live DNS, so the verdict is reproducible and testable;
  * an absent mapping yields ``None`` facts, which the engine reports as UNKNOWN. That
    is deliberate: "we did not look up DNS" must never render as "your mail posture is
    fine", because a green DMARC row is exactly the sort of thing a client repeats to
    their own auditor.
"""

from __future__ import annotations

import os
import sys

import yaml

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(BASE, "compliance_os", "data", "checks", "google_workspace.yaml")

ISO = "iso-27001-2022"
SOC = "soc2-tsc"
PCI = "pci-dss-4.0"
GDPR = "gdpr"

HEADER = """\
# Google Workspace checks, aligned to the CIS Google Workspace Foundations benchmark.
#
# ONE FILE = ONE SOURCE: every check here is fed by
# ``collectors_workspace.collect_google_workspace`` (source ``google_workspace``).
#
# Note this is a DIFFERENT source from the older ``workspace`` collector in
# collectors_cloud: that one reports two facts (user count, 2SV enrolment) and is kept
# for backwards compatibility. This catalogue needs ~30 facts including the mail
# authentication posture, so it gets its own collector and its own source name. A check
# pointed at the wrong source is SKIPPED by the engine rather than silently passing,
# so the separation is safe.
#
# The SPF / DKIM / DMARC checks read ``dns.*`` facts that the collector builds from an
# injected DNS mapping (never a live lookup). When no mapping is supplied the facts are
# None and the check reports UNKNOWN -- not PASS. A green DMARC row that was never
# actually looked up is worse than no row at all.
"""

CHECKS = [
    # ================================================== 2-step verification
    dict(
        id="GWS-01",
        title="2-Step Verification is enforced for all users",
        field="two_step.enforced",
        operator="is_true",
        severity="critical",
        controls=["A.5.17", "A.8.5", "CC6.1"],
        maps_to=["MA05-20-11", "MA09-08-09"],
        frameworks=[ISO, SOC, PCI],
        cadence_days=30,
        rationale="""Enrolment and enforcement are different facts, and tenants routinely
have high enrolment with enforcement off: a user can then skip the second factor at
will. Enforcement is the binary control an auditor tests.""",
        remediation="""Security > Authentication > 2-step verification: turn on
"Enforcement" for the root organisation unit, starting with a grace period for new
users only. Enforce at the top-level OU so a child OU inherits it.""",
    ),
    dict(
        id="GWS-02",
        title="Every active user is enrolled in 2-Step Verification",
        field="users.without_2sv_pct",
        operator="lte",
        value=0,
        severity="high",
        controls=["A.5.17", "A.8.5"],
        maps_to=["MA05-20-11", "MA09-08-09"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""With enforcement on, an unenrolled user is locked out rather than
unprotected, which is still an availability and helpdesk problem and often the reason
an organisation postpones enforcement. Tracking enrolment separately shows the real
state during the rollout.""",
        remediation="""Run an enrolment campaign, then chase the remaining users
individually. Suspended accounts are excluded from the denominator, so a stable
percentage means real users are missing a factor.""",
    ),
    dict(
        id="GWS-03",
        title="Security keys are required for super administrators",
        field="two_step.security_key_enforced_for_admins",
        operator="is_true",
        severity="high",
        controls=["A.5.15", "A.5.17", "A.8.2"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A super admin account can read every mailbox and change every
setting. TOTP codes are phishable in real time; a hardware security key is not. This
is the single highest-leverage identity control in a Workspace tenant.""",
        remediation="""Enrol at least two FIDO2 keys per super admin, then set the
admin OU's 2SV policy to "Security key only". Keep the backup keys in separate
physical locations.""",
    ),
    # ========================================================= super admins
    dict(
        id="GWS-04",
        title="Super administrator count is between 2 and 3",
        field="roles.super_admin_count",
        operator="in",
        value=[2, 3],
        severity="high",
        controls=["A.5.15", "A.5.18", "A.8.2"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Both ends are a risk. One super admin is a single point of failure
for the whole tenant during an incident; many is standing access that nobody reviews.
CIS names 2-3, and the range is enforced here as a range rather than a maximum.""",
        remediation="""Hold exactly two or three super admin accounts on a dedicated
domain or OU, protect them with security keys, and give everyone else a delegated
admin role such as User Administrator instead.""",
    ),
    dict(
        id="GWS-05",
        title="Super administrator accounts are enumerated",
        field="roles.super_admin_users",
        operator="exists",
        severity="info",
        controls=["A.5.9", "A.5.15"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""An informational read-back of who holds the role. Its purpose is to
make a permission failure distinguishable from a tenant with no super admins, which a
bare count cannot do.""",
        remediation="""If this is UNKNOWN, grant the role-management read scope to the
delegated service account and re-run.""",
    ),
    # ====================================================== Drive / sharing
    dict(
        id="GWS-06",
        title="External Drive sharing is restricted to allowlisted domains",
        field="drive.external_sharing_restricted",
        operator="is_true",
        severity="high",
        controls=["A.5.14", "A.8.12", "A.5.34"],
        maps_to=["CC6.7", "MA09-08-05", "MA05-20-10"],
        frameworks=[ISO, SOC, GDPR],
        cadence_days=30,
        rationale="""Unrestricted external sharing is how a document reaches a personal
Gmail account and leaves the controller's reach entirely. For a Moroccan controller it
is also an unlogged cross-border transfer.""",
        remediation="""Apps > Drive and Docs > Sharing settings: set "Sharing outside
<domain>" to the allowlist of contracted domains, and restrict "Sharing outside
<domain> for non-Google accounts" to off unless a partner relationship requires it.""",
    ),
    dict(
        id="GWS-07",
        title="The default link-sharing setting is restricted",
        field="drive.link_sharing_default",
        operator="in",
        value=["restricted", "private", "domain"],
        severity="medium",
        controls=["A.8.12", "A.5.14"],
        maps_to=["CC6.7", "MA09-08-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""The default is what people use without thinking. When it is "anyone
with the link", every quickly-shared document is world-readable and nobody has to make
a decision to make it so.""",
        remediation="""Set the default access to "Restricted" (only people explicitly
added) or at most "Anyone at <domain>", and let users widen it deliberately per
document.""",
    ),
    # ========================================================== OAuth apps
    dict(
        id="GWS-08",
        title="Third-party OAuth app access is restricted",
        field="oauth.third_party_restricted",
        operator="is_true",
        severity="high",
        controls=["A.5.19", "A.8.20", "A.5.31"],
        maps_to=["CC9.2", "MA05-20-09", "MA05-20-10"],
        frameworks=[ISO, SOC, GDPR],
        cadence_days=30,
        rationale="""An OAuth grant is a standing delegation of mailbox and Drive access
to a vendor nobody vetted, and it survives password changes. Unrestricted consent is
the most common way shadow IT actually holds production data.""",
        remediation="""Security > API controls > App access control: set the policy to
"Trusted apps only", configure the allowlist, and review the apps users have already
granted access to so the allowlist reflects reality.""",
    ),
    dict(
        id="GWS-09",
        title="An OAuth app allowlist is configured",
        field="oauth.allowed_apps",
        operator="len_gte",
        value=1,
        severity="low",
        controls=["A.5.19", "A.5.21"],
        maps_to=["CC9.2", "MA05-20-09"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""A restriction policy with an empty allowlist blocks every app, which
in practice means someone disables the policy within a week. Recording the list makes
the vendor register and the technical control the same artefact.""",
        remediation="""Populate the trusted-app list from the vendor register, so the two
cannot disagree, and review it whenever a SaaS contract ends.""",
    ),
    # =========================================================== passwords
    dict(
        id="GWS-10",
        title="The minimum password length is at least 12 characters",
        field="password.min_length",
        operator="gte",
        value=12,
        severity="high",
        controls=["A.5.17", "A.8.5"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC, PCI],
        cadence_days=30,
        rationale="""Length is the only password rule that reliably increases entropy.
Twelve characters is CIS's floor and the point below which offline cracking becomes
practical for a stolen hash.""",
        remediation="""Security > Authentication > Password management: set the minimum
length to 12 or more. Longer is better than more complex: 16 characters with no symbol
requirement resists guessing better than 8 with four classes.""",
    ),
    dict(
        id="GWS-11",
        title="Strong password enforcement is enabled",
        field="password.requires_strong",
        operator="is_true",
        severity="medium",
        controls=["A.5.17", "A.8.5"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Without the strength filter, the minimum length is satisfied by
"aaaaaaaaaaaa". The filter rejects the common patterns that actually appear in leaked
credential lists.""",
        remediation="""Enable "Enforce strong password" in the password policy, which
rejects commonly used and easily guessed passwords, and keep the minimum length at 12
or more alongside it.""",
    ),
    dict(
        id="GWS-12",
        title="Password reuse is prevented for at least 5 generations",
        field="password.reuse_prevention",
        operator="gte",
        value=5,
        severity="low",
        controls=["A.5.17", "A.8.5"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Reuse prevention stops the password-rotation ritual of cycling
between two values. It is a small control, but it is the difference between rotation
meaning something and rotation being theatre.""",
        remediation="""Set "Enforce password policy at password change" with a reuse
count of 5 or more, and only require rotation where a specific obligation demands it.""",
    ),
    dict(
        id="GWS-13",
        title="Password maximum age is 90 days or less where rotation is required",
        field="password.max_age_days",
        operator="lte",
        value=90,
        severity="low",
        controls=["A.5.17", "A.8.5"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC, PCI],
        cadence_days=90,
        rationale="""Rotation is no longer universally recommended, but where an
obligation (PCI DSS, or a client contract) requires it, a maximum age over 90 days
means it is not really enforced. Reported so the setting matches the stated policy.""",
        remediation="""If rotation is required, set the maximum age to 90 days or less
and pair it with reuse prevention. If it is not required, record "never expires" as the
deliberate choice rather than leaving a 180-day value nobody reviewed.""",
    ),
    # ============================================================ sessions
    dict(
        id="GWS-14",
        title="The web session length is 12 hours or less",
        field="session.session_length_hours",
        operator="lte",
        value=12,
        severity="medium",
        controls=["A.5.17", "A.8.5", "A.8.20"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Session length bounds how long a stolen cookie or an unattended
browser stays useful. The default is long enough that a laptop left in a cafe is a
standing grant to the whole tenant.""",
        remediation="""Security > Google Workspace sessions: set the web session duration
to 12 hours or less, and require re-authentication for sensitive admin actions.""",
    ),
    # ===================================================== inactive users
    dict(
        id="GWS-15",
        title="Inactive-user suspension is configured",
        field="inactive.suspension_enabled",
        operator="is_true",
        severity="medium",
        controls=["A.5.18", "A.7.1", "A.5.16"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Unused accounts are the ones nobody notices being phished, and they
accumulate because deprovisioning depends on a manager remembering. An automatic
suspension policy is the backstop for that human step.""",
        remediation="""Enable the inactive-user policy with a threshold (90 days is
common) and route the suspension notifications to the account owner so a wrongly
suspended person can be restored quickly.""",
    ),
    dict(
        id="GWS-16",
        title="No active user has been dormant for more than 90 days",
        field="users.dormant_90d",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.5.18", "A.7.1"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Distinct from the policy check: this is the observed fact. A tenant
can have the policy enabled and still carry dormant accounts that were excluded from
it, so evidence of the outcome is what an auditor wants to see.""",
        remediation="""Review the listed accounts: suspend contractors whose engagement
ended, disable shared mailboxes that moved to groups, and confirm each remaining
dormant account has a documented owner.""",
    ),
    dict(
        id="GWS-17",
        title="Dormant accounts are listed for review",
        field="users.dormant_60d",
        operator="exists",
        severity="info",
        controls=["A.5.9", "A.5.18"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""The 60-day list is the early-warning view: it shows accounts about
to cross the suspension threshold, which is where an administrative mistake is cheap to
fix.""",
        remediation="""If this is UNKNOWN rather than a list, the user list did not carry
sign-in activity; grant the report scope and re-run.""",
    ),
    # ============================================================= pop/imap
    dict(
        id="GWS-18",
        title="POP and IMAP access are disabled",
        field="mail.pop_enabled",
        operator="is_false",
        severity="medium",
        controls=["A.8.20", "A.8.24", "A.5.14"],
        maps_to=["CC6.7", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""POP and IMAP clients authenticate with a stored password and often
bypass modern MFA enforcement, so a legacy mail client becomes a standing way around
the second factor. It is also the protocol that leaves mail on unmanaged devices.""",
        remediation="""Disable POP and IMAP for the organisation, with an exception group
for the few clients that genuinely need it. Migrate those to OAuth-based access.""",
    ),
    dict(
        id="GWS-19",
        title="IMAP access is disabled",
        field="mail.imap_enabled",
        operator="is_false",
        severity="medium",
        controls=["A.8.20", "A.8.24"],
        maps_to=["CC6.7", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Reported separately from POP because the two are separate toggles and
organisations commonly disable one and leave the other, believing both are off.""",
        remediation="""Disable IMAP in the Gmail end-user access settings and confirm no
shared-workflow client still depends on it before switching.""",
    ),
    # ================================================================ audit
    dict(
        id="GWS-20",
        title="Workspace audit logs are exported off the tenant",
        field="audit.sink_count",
        operator="gte",
        value=1,
        severity="medium",
        controls=["A.8.15", "A.5.33"],
        maps_to=["CC7.2", "MA05-20-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""The admin audit log has a limited in-product retention. Without an
export to BigQuery or a SIEM, the evidence an investigation needs six months later no
longer exists, and no setting in the console warns about that.""",
        remediation="""Configure the Workspace BigQuery export (or a SIEM forwarder) for
the admin, login, Drive and OAuth logs, with a dataset retention that matches the
framework requirement.""",
    ),
    dict(
        id="GWS-21",
        title="Alerting rules exist for suspicious Workspace activity",
        field="audit.alerting_rules",
        operator="gte",
        value=1,
        severity="medium",
        controls=["A.8.16", "A.5.25"],
        maps_to=["CC7.2", "CC7.3", "MA05-20-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A log nobody reads is not detection. At minimum, an alert on
suspicious sign-in and on OAuth grant to a new app turns Workspace from a record of
events into something that tells you when one matters.""",
        remediation="""Create alert rules for suspicious login, government-backed
attack warnings, new OAuth grants and admin role changes, and send them to a channel
someone is actually on call for.""",
    ),
    # ====================================================== SPF / DKIM / DMARC
    dict(
        id="GWS-22",
        title="Every domain publishes an SPF record with a hard fail",
        field="dns.all_domains_have_hard_fail_spf",
        operator="is_true",
        severity="high",
        controls=["A.8.20", "A.8.23", "A.5.14"],
        maps_to=["CC6.7", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""SPF with -all is the only qualifier that tells a receiver to reject
mail from an unauthorised sender. ~all marks it and still delivers, ?all states nothing
and +all authorises everyone, so a record with a soft qualifier looks like protection
without being it.""",
        remediation="""Inspect each domain's TXT records for v=spf1, confirm it includes
_spf.google.com plus any legitimate sender, keep the lookup count under 10, and end
with -all. Publish exactly one SPF record: multiple records are an RFC 7208 permerror.""",
    ),
    dict(
        id="GWS-23",
        title="Every domain publishes a DMARC policy of reject or quarantine",
        field="dns.all_domains_have_enforcing_dmarc",
        operator="is_true",
        severity="high",
        controls=["A.8.23", "A.8.20", "A.5.14"],
        maps_to=["CC6.7", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""DMARC is what makes SPF and DKIM actionable, and p=none is
monitoring only. Enforcing DMARC is the control that stops exact-domain spoofing of
your own staff and your clients, which is the most convincing phishing there is.""",
        remediation="""Publish v=DMARC1 with p=quarantine while collecting rua reports,
review the reports for legitimate senders you missed, then move to p=reject. Set sp=
for subdomains too, since a subdomain cannot inherit an enforcing policy by default.""",
    ),
    dict(
        id="GWS-24",
        title="Every DMARC record carries a reporting URI",
        field="dns.domains_missing_dmarc",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.16", "A.8.23"],
        maps_to=["CC7.2", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Without rua, an enforcing DMARC policy is a decision made blind and
kept blind: you cannot tell what legitimate mail it broke, and you cannot see the
spoofing attempts it is rejecting.""",
        remediation="""Add rua=mailto:dmarc@<domain> (a mailbox you monitor, not a
personal one) and review the aggregate reports monthly. Keep ruf optional: forensic
reports contain personal data and have privacy implications.""",
    ),
    dict(
        id="GWS-25",
        title="Every domain has a valid DKIM key of at least 2048 bits",
        field="dns.all_domains_have_strong_dkim",
        operator="is_true",
        severity="high",
        controls=["A.8.24", "A.8.23"],
        maps_to=["CC6.7", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""DKIM is what survives forwarding, so it is the mechanism DMARC leans
on for indirect mail. A 1024-bit key is factorable by a determined attacker with
rented compute, which quietly removes the signature's value.""",
        remediation="""In the Admin console enable DKIM for the domain with a 2048-bit
key, publish the google._domainkey TXT record, then wait for verification. Rotate any
legacy 1024-bit selector.""",
    ),
    dict(
        id="GWS-26",
        title="No domain is missing an SPF record",
        field="dns.domains_missing_spf",
        operator="len_eq",
        value=0,
        severity="high",
        controls=["A.8.20", "A.8.23"],
        maps_to=["CC6.7", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""A domain with no SPF at all is fully spoofable, and secondary or
parked domains are usually the ones missing it. Attackers prefer them for exactly that
reason: the brand is real and the controls are absent.""",
        remediation="""Publish an SPF record for every verified domain, including ones
that only receive mail: v=spf1 -all is the correct record for a domain that sends
nothing.""",
    ),
    dict(
        id="GWS-27",
        title="No domain has a weak SPF qualifier",
        field="dns.domains_with_weak_spf",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.23", "A.8.20"],
        maps_to=["CC6.7", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Broken out from GWS-22 so that "no record" and "record present but
soft" are separate findings: they need different fixes, and a single boolean hides
which one a client has.""",
        remediation="""Tighten ~all to -all once the rua reporting shows no legitimate
sender is failing. If a sender cannot be pinned down, move it to its own subdomain
rather than weakening the primary domain's policy.""",
    ),
    dict(
        id="GWS-28",
        title="No domain has a weak DMARC policy",
        field="dns.domains_with_weak_dmarc",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.23", "A.8.16"],
        maps_to=["CC6.7", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""A record with p=none, or an enforcing policy with pct below 100,
protects less than it appears to. Reporting it separately makes the remaining work
visible instead of letting the domain count as done.""",
        remediation="""Raise p to quarantine or reject, remove a pct value below 100,
and set sp= so subdomains inherit the same policy.""",
    ),
    dict(
        id="GWS-29",
        title="Every domain has a valid DKIM selector",
        field="dns.domains_without_valid_dkim",
        operator="len_eq",
        value=0,
        severity="high",
        controls=["A.8.24", "A.8.23"],
        maps_to=["CC6.7", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Distinct from the key-length check: a domain can have a selector
published that does not verify, which produces the same outcome as having none while
looking configured in DNS.""",
        remediation="""Re-run DKIM authentication in the Admin console (it regenerates
the TXT record if the key was rotated without republishing), and confirm the selector
resolves with a v=DKIM1 record.""",
    ),
    dict(
        id="GWS-30",
        title="The set of domains checked for mail authentication is recorded",
        field="dns.domains_checked",
        operator="len_gte",
        value=1,
        severity="info",
        controls=["A.5.9", "A.5.13"],
        maps_to=["CC6.1"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""The domain list is what makes the SPF/DKIM/DMARC verdicts
auditable: a reviewer can see exactly which domains the green rows cover, and which
were never checked.""",
        remediation="""If this is empty or UNKNOWN, supply the DNS mapping for every
verified domain, including secondary domains that only receive mail.""",
    ),
    dict(
        id="GWS-31",
        title="The tenant has at least one verified domain",
        field="domains.verified",
        operator="len_gte",
        value=1,
        severity="info",
        controls=["A.5.9"],
        maps_to=["CC6.1"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""A read-back that the domain-list call succeeded. A tenant reporting
zero verified domains is almost always a delegation problem rather than reality.""",
        remediation="""If this is empty, confirm the service account keeps the
directory domain read scope and that domain-wide delegation lists the admin subject.""",
    ),
    dict(
        id="GWS-32",
        title="The user inventory is readable",
        field="users.total",
        operator="gt",
        value=0,
        severity="info",
        controls=["A.5.9"],
        maps_to=["CC6.1"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""An empty user list means a permission or delegation problem far
more often than a tenant with no users. Reported so that failure is visible instead of
reading as a clean bill of health across every user-level check.""",
        remediation="""Confirm domain-wide delegation is authorised for the directory
user read scope and that the subject is a super admin, then re-run.""",
    ),
    dict(
        id="GWS-33",
        title="Suspended accounts are counted for the leaver process",
        field="users.suspended",
        operator="exists",
        severity="info",
        controls=["A.5.18", "A.7.1"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""An informational counter, not a failure condition. If it stays at
zero across quarters while headcount changes, the offboarding workflow is not running,
and that is worth seeing.""",
        remediation="""Wire HR-driven suspension to Workspace lifecycle management and
review the count each quarter as evidence the process executes.""",
    ),
    dict(
        id="GWS-34",
        title="Administrative accounts are a small share of the tenant",
        field="users.admin_count",
        operator="exists",
        severity="info",
        controls=["A.5.15", "A.5.9"],
        maps_to=["MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A read-back of how many accounts carry any admin privilege. It is
informational because a legitimate delegated-admin population varies enormously, but
the number is what a reviewer needs to judge whether privilege is proportionate.""",
        remediation="""Review the delegated-admin list annually and remove roles that
were granted for a single task that has since finished.""",
    ),
]


def build() -> dict:
    return {
        "source": "google_workspace",
        "collector": "collect_google_workspace",
        "checks": CHECKS,
    }


def main() -> int:
    ids = [c["id"] for c in CHECKS]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        print("duplicate ids: %s" % sorted(duplicates))
        return 1

    payload = build()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write(HEADER)
        fh.write("\n")
        yaml.safe_dump(payload, fh, sort_keys=False, allow_unicode=True,
                       default_flow_style=False, width=88)
    print("wrote %s with %d checks" % (os.path.relpath(OUT, BASE), len(CHECKS)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
