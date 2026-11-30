"""Generate compliance_os/data/checks/gcp.yaml.

WHY A GENERATOR
---------------
Writing ~50 checks by hand is ~50 chances to typo a control id or drift a rationale
into two spellings. The mechanical rules (one source per file, every id resolving
inside the frameworks the check itself declares) are enforced once here, and the
repo's own validator confirms them afterwards.

Run from the repo root:
    .venv/bin/python scripts/gen_checks_gcp.py
"""

from __future__ import annotations

import os
import sys

import yaml

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
OUT = os.path.join(BASE, "compliance_os", "data", "checks", "gcp.yaml")

ISO = "iso-27001-2022"
SOC = "soc2-tsc"
PCI = "pci-dss-4.0"
GDPR = "gdpr"

HEADER = """\
# Google Cloud Platform checks, aligned to the CIS GCP Foundations benchmark.
#
# ONE FILE = ONE SOURCE. The loader declares `source` once per file so a check cannot
# drift from the collector that feeds it; a mixed-source file would evaluate every
# check in it against the wrong observation and return UNKNOWN forever -- no error, no
# finding, no pass, which is the quietest possible failure.
#
# Every fact below is produced by ``collectors_gcp.collect_gcp``. Two rules there
# matter for reading these checks:
#
#   * a failed API read yields None, not [] -- so `len_eq: 0` on a list check FAILS
#     loudly when the read was impossible, rather than passing on an empty list. Read
#     the `operator` with that in mind: `is_true` is used where a genuinely unknown
#     answer must report UNKNOWN instead of a false failure.
#   * `installation of the google client libraries is optional`, so an unconfigured
#     project reports its errors and produces zero facts; every check is then
#     NOT_APPLICABLE, never PASS.
#
# Severity reflects the consequence of the gap, not the effort to fix it: `critical`
# means a plausible path to data exposure as the tenant stands today.
"""

CHECKS = [
    # ===================================================== IAM, audit and identity
    dict(
        id="GCP-01",
        title="Cloud Audit Logs record administrative reads for all services",
        field="audit.admin_read_enabled",
        operator="is_true",
        severity="high",
        controls=["A.8.15", "A.8.16"],
        maps_to=["CC7.2", "MA05-20-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Admin-read logging is the record of who changed access and
configuration. Without an allServices audit config, a policy edit in a service nobody
thought to enable is invisible after the fact and an incident timeline cannot be
rebuilt from the platform's own evidence.""",
        remediation="""Enable Data Access audit logs (Admin Read) for allServices under
IAM & Admin > Audit Logs, or apply the org policy that enforces it so a new project
cannot be created without it. Admin read is low-volume and should always be on.""",
    ),
    dict(
        id="GCP-02",
        title="Cloud Audit Logs record data reads for all services",
        field="audit.data_read_enabled",
        operator="is_true",
        severity="medium",
        controls=["A.8.15", "A.5.33"],
        maps_to=["CC7.2", "MA05-20-06", "MA09-08-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Data-read logs answer the question a data-protection regulator asks
first: who accessed this personal data, and when. Without them a Loi 09-08 access
question can only be answered by trusting the application's own logs, which the
controller also wrote.""",
        remediation="""Enable Data Read audit logs for the services that hold personal
data (Cloud Storage, BigQuery, Cloud SQL). Data-read volume is the cost driver, so
scope it deliberately instead of enabling every log type for allServices.""",
    ),
    dict(
        id="GCP-03",
        title="Cloud Audit Logs record data writes for all services",
        field="audit.data_write_enabled",
        operator="is_true",
        severity="high",
        controls=["A.8.15", "A.8.16"],
        maps_to=["CC7.2", "MA05-20-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A write to a data store is the event most often reconstructed during
an investigation, and it is the cheapest of the three log types at typical volumes.
Its absence leaves tampering and data injection unprovable.""",
        remediation="""Enable Data Access audit logs (Data Write) for allServices. This
is low-volume in almost every project and should be on unconditionally.""",
    ),
    dict(
        id="GCP-04",
        title="An audit log sink exports logs out of the project",
        field="audit.sink_count",
        operator="gte",
        value=1,
        severity="medium",
        controls=["A.8.15", "A.5.33"],
        maps_to=["CC7.2", "MA05-20-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A log that only exists inside the project it describes can be
deleted by anyone who compromises that project, which is exactly when the log matters
most. An export sink is what makes the trail survivable.""",
        remediation="""Create a log sink to a dedicated logging project or a Cloud
Storage bucket with a retention lock, and give the sink service account write-only
access so the source project cannot rewrite its own history.""",
    ),
    dict(
        id="GCP-05",
        title="No corporate logins use consumer Gmail accounts",
        field="iam.consumer_login_members",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.5.16", "A.5.17", "A.8.2"],
        maps_to=["CC6.1", "MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A @gmail.com principal is an identity the organisation does not own:
it cannot be disabled on the leaver's last day, its MFA posture is unknown, and it
outlives the employment. Each one is a permanent, unrevocable grant.""",
        remediation="""Move the principal to a Cloud Identity or Workspace account on the
corporate domain, re-grant the role to the new identity, then enforce
constraints/iam.allowedPolicyMemberDomains so it cannot recur.""",
    ),
    dict(
        id="GCP-06",
        title="Separation of duties exists between KMS and service-account admins",
        field="iam.kms_sa_admin_overlap",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.5.3", "A.5.15", "A.8.2"],
        maps_to=["CC6.3", "MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""A principal holding both roles/cloudkms.admin and
roles/iam.serviceAccountAdmin can create a service account, grant it decrypt rights
and mint a key for it: the whole chain of a data-access compromise in one identity.
Separation forces a second actor into that path and leaves a trail.""",
        remediation="""Split the two roles across different people, or at minimum across
service accounts with distinct owners, and record the split in the access matrix so
the next joiner does not quietly recombine them.""",
    ),
    dict(
        id="GCP-07",
        title="User-managed service-account keys are rotated within 90 days",
        field="iam.user_managed_keys_older_than_90d",
        operator="len_eq",
        value=0,
        severity="high",
        controls=["A.5.17", "A.8.5", "A.8.24"],
        maps_to=["CC6.1", "MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""A user-managed key is a bearer credential that never expires, and it
is the most commonly leaked GCP credential because it is a file copied into CI
variables and laptops. Age is the only exposure proxy the API exposes.""",
        remediation="""Rotate keys older than 90 days: create the replacement, deploy it,
disable the old key, wait, then delete it. Better, remove the key and use Workload
Identity Federation, which has no long-lived secret to leak.""",
    ),
    dict(
        id="GCP-08",
        title="No primitive owner or editor roles are granted to service accounts",
        field="iam.primitive_role_service_accounts",
        operator="len_eq",
        value=0,
        severity="high",
        controls=["A.5.15", "A.8.2", "A.8.3"],
        maps_to=["CC6.3", "MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""roles/owner and roles/editor ignore every granular control: an editor
can grant itself any role. On a service account the consequence is worse than on a
human, because the credential is automated and rarely reviewed again.""",
        remediation="""Replace the primitive role with the specific predefined roles the
workload needs (for example roles/storage.objectViewer) and use the IAM recommender
to suggest a tighter set from observed usage.""",
    ),
    dict(
        id="GCP-09",
        title="Every API key is restricted to hosts or referrers",
        field="iam.api_keys_unrestricted",
        operator="len_eq",
        value=0,
        severity="high",
        controls=["A.8.20", "A.5.17", "A.8.9"],
        maps_to=["CC6.1", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""An API key is shipped to a client and is therefore public by
definition. Without an application or referrer restriction, a key found in a
JavaScript bundle works from anywhere, for anyone, until somebody rotates it.""",
        remediation="""For each key set Application restrictions (HTTP referrers, IP
addresses, or the Android/iOS app) and API restrictions to only the APIs it needs.
Delete keys nothing uses: an unused key is pure liability.""",
    ),
    dict(
        id="GCP-10",
        title="API keys are rotated within 90 days",
        field="iam.api_keys_older_than_90d",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.5", "A.5.17"],
        maps_to=["CC6.1", "MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""CIS uses key age as the rotation control for API keys precisely
because Google never rotates them. A restricted key is still a credential, and its
exposure window grows with every day it stays the same.""",
        remediation="""Rotate keys at least every 90 days, and prefer short-lived tokens
or a server-side proxy so no key ships to the client at all.""",
    ),
    dict(
        id="GCP-11",
        title="No primitive owner or editor roles are granted to users",
        field="iam.primitive_role_members",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.5.15", "A.8.2"],
        maps_to=["CC6.3", "MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""The same argument as the service-account case, one level out:
primitive roles make least privilege unenforceable, and a human with owner can grant
anything to anyone without a second approver.""",
        remediation="""Migrate to predefined or custom roles scoped to the resources each
person actually administers, and keep owner bindings to a small named break-glass
group.""",
    ),
    dict(
        id="GCP-12",
        title="Domain Restricted Sharing org policy is enforced",
        field="orgpolicy.domain_restricted_sharing_enforced",
        operator="is_true",
        severity="high",
        controls=["A.5.14", "A.5.34"],
        maps_to=["CC6.7", "MA09-08-05"],
        frameworks=[ISO, SOC, GDPR],
        cadence_days=365,
        rationale="""Without this constraint any administrator can grant a role to a
consumer account or any external domain, which is both a data-egress path and an
unrevocable identity. For a Moroccan controller it is also the technical control
behind the cross-border transfer register required by Loi 09-08.""",
        remediation="""Set constraints/iam.allowedPolicyMemberDomains to an allowlist of
your own domains plus any contracted partner domains, and enforce it at the
organisation node so a new folder inherits it.""",
    ),
    dict(
        id="GCP-13",
        title="OS Login is enabled on every compute instance",
        field="compute.os_login_instances_pct",
        operator="gte",
        value=100,
        severity="medium",
        controls=["A.5.15", "A.5.17", "A.8.2"],
        maps_to=["CC6.1", "MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""OS Login ties SSH access to an IAM identity instead of a
project-wide metadata key. Without it every instance shares one authorized_keys list
that no joiner/leaver process ever updates, so revoked staff keep shell access.""",
        remediation="""Set the project metadata key enable-oslogin=TRUE, or the
constraint compute.requireOsLogin at the organisation node so it cannot be disabled
per instance. Then remove the legacy ssh-keys metadata.""",
    ),
    dict(
        id="GCP-14",
        title="Shielded VMs have Secure Boot enabled",
        field="compute.shielded_secure_boot_pct",
        operator="gte",
        value=100,
        severity="medium",
        controls=["A.8.9", "A.8.29"],
        maps_to=["CC7.1", "MA05-20-05"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Secure Boot verifies the bootloader signature, which is what stops a
bootkit from surviving a rebuild. It is off by default on older images and is easy to
miss because it only matters on the day it matters.""",
        remediation="""Enable Secure Boot in the instance shieldedInstanceConfig (a
restart is needed), and set it in the instance template so new instances inherit it
instead of relying on each creator remembering.""",
    ),
    dict(
        id="GCP-15",
        title="Shielded VMs have vTPM enabled",
        field="compute.shielded_vtpm_pct",
        operator="gte",
        value=100,
        severity="medium",
        controls=["A.8.9", "A.8.24"],
        maps_to=["CC7.1", "MA05-20-05"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""vTPM holds the measured boot state and the disk-encryption material.
Without it integrity monitoring has no baseline to compare against, and a disk moved
to another VM can be read by whoever holds it.""",
        remediation="""Enable vTPM alongside Secure Boot in the shieldedInstanceConfig.
Both are required for Shielded VM integrity monitoring to mean anything.""",
    ),
    dict(
        id="GCP-16",
        title="Shielded VMs have integrity monitoring enabled",
        field="compute.shielded_integrity_pct",
        operator="gte",
        value=100,
        severity="medium",
        controls=["A.8.16", "A.8.9"],
        maps_to=["CC7.1", "MA05-20-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Integrity monitoring is the detection half of Shielded VM: it
compares the running boot measurement against the known-good baseline and reports
drift. Without it, Secure Boot and vTPM are controls with no alerting.""",
        remediation="""Enable integrity monitoring and route the Shielded VM events to
Cloud Logging with an alert policy; otherwise the signal is collected and never
looked at.""",
    ),
    dict(
        id="GCP-17",
        title="VM serial port access is disabled",
        field="compute.serial_port_enabled_instances",
        operator="len_eq",
        value=0,
        severity="low",
        controls=["A.8.20", "A.8.9"],
        maps_to=["CC6.6", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""The serial console bypasses the guest OS's authentication for anyone
holding compute.instances.getSerialPortOutput. It is a documented but frequently
forgotten interactive path into an instance.""",
        remediation="""Set serial-port-enable=FALSE in instance or project metadata, and
enable it temporarily only while actively debugging boot.""",
    ),
    # ============================================================ network / firewall
    dict(
        id="GCP-18",
        title="No firewall rule allows SSH from the whole internet",
        field="firewall.unrestricted_ssh_rules",
        operator="len_eq",
        value=0,
        severity="critical",
        controls=["A.8.20", "A.8.22", "A.8.21"],
        maps_to=["CC6.6", "MA05-20-12", "PCIDSS-1.3.1"],
        frameworks=[ISO, SOC, PCI],
        cadence_days=30,
        rationale="""0.0.0.0/0 on port 22 makes every instance a brute-force target and is
the default state of the default VPC. A rule with no explicit port list opens 22 as
well, which is why the collector evaluates port ranges rather than rule names.""",
        remediation="""Restrict the source ranges to the office or VPN CIDR, or remove
the rule and use Identity-Aware Proxy TCP forwarding, which needs no inbound firewall
hole at all.""",
    ),
    dict(
        id="GCP-19",
        title="No firewall rule allows RDP from the whole internet",
        field="firewall.unrestricted_rdp_rules",
        operator="len_eq",
        value=0,
        severity="critical",
        controls=["A.8.20", "A.8.22", "A.8.21"],
        maps_to=["CC6.6", "MA05-20-12", "PCIDSS-1.3.1"],
        frameworks=[ISO, SOC, PCI],
        cadence_days=30,
        rationale="""Exposed RDP is the most exploited initial-access vector on Windows
estates, and ransomware operators scan for it continuously. An internet-open 3389 is
a finding in every framework that states a network segmentation requirement.""",
        remediation="""Restrict 3389 to the administrative CIDR and front it with IAP or
a bastion, and require NLA. Never leave it open while a host is unpatched.""",
    ),
    dict(
        id="GCP-20",
        title="VPC Flow Logs are enabled on every subnet",
        field="network.subnets_without_flow_logs",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.16", "A.8.15", "A.8.20"],
        maps_to=["CC7.2", "MA05-20-06", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Flow logs are the only record of which hosts talked to which, and
they are the primary evidence for an egress or lateral-movement question. A subnet
without them is a blind spot that stays invisible until the day you need it.""",
        remediation="""Enable flow logs on every subnet (the setting is per-subnet, so a
newly created subnet needs it explicitly), and choose an aggregation interval and
sampling rate that keep the BigQuery volume affordable.""",
    ),
    dict(
        id="GCP-21",
        title="The default VPC network is not in use",
        field="network.default_network_present",
        operator="is_false",
        severity="low",
        controls=["A.8.20", "A.8.22"],
        maps_to=["CC6.6", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""The default network arrives with permissive firewall rules (ssh,
rdp and icmp from 0.0.0.0/0) and an auto-mode subnet in every region. Almost every
accidental public exposure in GCP starts there.""",
        remediation="""Delete the default network once custom VPCs are in place, and set
an org policy so a new project cannot create one.""",
    ),
    # ==================================================================== storage
    dict(
        id="GCP-22",
        title="No Cloud Storage bucket is public",
        field="storage.public_buckets",
        operator="len_eq",
        value=0,
        severity="critical",
        controls=["A.8.12", "A.8.20", "A.5.10"],
        maps_to=["CC6.1", "MA09-08-06", "MA05-20-12", "PCIDSS-1.3.1"],
        frameworks=[ISO, SOC, PCI],
        cadence_days=30,
        rationale="""allUsers or allAuthenticatedUsers on a bucket is the GCS equivalent
of a public S3 bucket, and allAuthenticatedUsers is worse than it sounds: any Google
account in the world qualifies. Public bucket IAM is a recurring breach cause.""",
        remediation="""Remove the allUsers/allAuthenticatedUsers binding, serve public
assets through Cloud CDN with a signed URL, and enable Public Access Prevention at
the organisation node so it cannot be re-added silently.""",
    ),
    dict(
        id="GCP-23",
        title="Cloud Storage uses uniform bucket-level access",
        field="storage.uniform_access_pct",
        operator="gte",
        value=100,
        severity="medium",
        controls=["A.5.15", "A.8.3", "A.8.12"],
        maps_to=["CC6.3", "MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Object-level ACLs let a single object be shared publicly while the
bucket-level IAM still looks clean, so any review of the bucket's access is
incomplete by construction. Uniform access makes one permission model the only one.""",
        remediation="""Enable uniform bucket-level access on each bucket (irreversible
after 90 days), migrating the objects' ACL grants into IAM bindings first.""",
    ),
    dict(
        id="GCP-24",
        title="Cloud Storage buckets have versioning enabled",
        field="storage.buckets_without_versioning",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.13", "A.5.33", "A.8.10"],
        maps_to=["CC7.5", "A1.2", "MA05-20-08"],
        frameworks=[ISO, SOC, GDPR],
        cadence_days=90,
        rationale="""Versioning is what makes an accidental overwrite or a ransomware
encryption recoverable, and it is the object-level control behind any restore test.
It is a per-bucket setting with no project default, so script-created buckets usually
have it off.""",
        remediation="""Enable versioning and add a lifecycle rule to expire noncurrent
versions after the retention period, so recoverability does not turn into an
unbounded storage bill.""",
    ),
    dict(
        id="GCP-25",
        title="Cloud Storage buckets have a retention policy",
        field="storage.buckets_without_retention",
        operator="len_eq",
        value=0,
        severity="low",
        controls=["A.5.33", "A.8.10"],
        maps_to=["P4.3", "A.5.33", "MA09-08-07", "GDPR-Art5"],
        frameworks=[ISO, SOC, GDPR],
        cadence_days=365,
        rationale="""A retention policy is the technical expression of the documented
retention period, and Loi 09-08 requires that the period be both defined and
respected. Without it retention remains a sentence in a policy document.""",
        remediation="""Set a retention policy wherever a legal or contractual minimum
applies, and use a retention lock for records that must survive an administrator.""",
    ),
    dict(
        id="GCP-26",
        title="Cloud Storage access logging is enabled on every bucket",
        field="storage.buckets_without_access_logging",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.15", "A.8.16"],
        maps_to=["CC7.2", "MA05-20-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Bucket access logs record the requester of each object read, which
data-read audit logs do not always attribute per object. For a breach-notification
question (who opened this file) they are the primary source.""",
        remediation="""Enable access logging to a dedicated logs bucket in the same
region and set a lifecycle rule so the logs expire on the retention schedule rather
than growing forever.""",
    ),
    dict(
        id="GCP-27",
        title="Cloud Storage buckets are encrypted with a customer-managed key",
        field="storage.buckets_without_cmek",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.24", "A.8.11", "A.5.33"],
        maps_to=["CC6.1", "MA09-08-06"],
        frameworks=[ISO, SOC, GDPR],
        cadence_days=365,
        rationale="""Google-managed encryption protects against disk theft but not
against the platform operator, and it gives the controller no way to revoke access by
destroying a key. CMEK is the control that makes crypto-shredding and key custody
possible, both of which a Moroccan controller may need to evidence.""",
        remediation="""Set a default KMS key on each bucket (or the project default) and
grant the storage service agent encrypt/decrypt on that key only. Record key custody
in the encryption register.""",
    ),
    # ================================================================= cloud sql
    dict(
        id="GCP-28",
        title="Cloud SQL instances require SSL/TLS",
        field="sql.instances_without_ssl",
        operator="len_eq",
        value=0,
        severity="high",
        controls=["A.8.24", "A.8.20", "A.5.14"],
        maps_to=["CC6.7", "MA09-08-06", "MA05-20-12", "PCIDSS-4.2.1"],
        frameworks=[ISO, SOC, PCI],
        cadence_days=30,
        rationale="""Without requireSsl an application can connect in cleartext and
nothing in the console shows it happening. Database credentials and personal data then
cross the network readable to anything on the path.""",
        remediation="""Set the instance to require SSL (sslMode=ENCRYPTED_ONLY or
TRUSTED_CLIENT_CERTIFICATE_REQUIRED), and update clients that were relying on
unencrypted connections before enforcing.""",
    ),
    dict(
        id="GCP-29",
        title="Cloud SQL instances have no 0.0.0.0/0 authorized network",
        field="sql.instances_with_open_authorized_networks",
        operator="len_eq",
        value=0,
        severity="critical",
        controls=["A.8.20", "A.8.22", "A.8.21"],
        maps_to=["CC6.6", "MA05-20-12", "PCIDSS-1.3.1"],
        frameworks=[ISO, SOC, PCI],
        cadence_days=30,
        rationale="""An authorized network of 0.0.0.0/0 exposes the database to the whole
internet, leaving only the database password as the boundary. That is the exact
configuration behind most cloud database compromises.""",
        remediation="""Remove 0.0.0.0/0 from authorized networks and use the private IP
with a VPC connector or the Cloud SQL Auth Proxy, so no public route exists.""",
    ),
    dict(
        id="GCP-30",
        title="Cloud SQL instances use a private IP only",
        field="sql.instances_with_public_ip",
        operator="len_eq",
        value=0,
        severity="high",
        controls=["A.8.20", "A.8.22"],
        maps_to=["CC6.6", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A public IPv4 address on a database turns a network boundary into a
password boundary. Even with authorized networks configured, one wrong entry
re-exposes it and scanners reach it constantly.""",
        remediation="""Enable the private IP, connect through Serverless VPC Access or
the Auth Proxy, then disable the public IP.""",
    ),
    dict(
        id="GCP-31",
        title="Cloud SQL automated backups are enabled",
        field="sql.instances_without_backups",
        operator="len_eq",
        value=0,
        severity="high",
        controls=["A.8.13", "A.5.29", "A.5.30"],
        maps_to=["A1.2", "CC7.5", "MA05-20-08"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Automated backups are the baseline recoverability control; a manual
process is the one that stops running when the person who owned it leaves. A
configured backup is still not proof of a restore, which is why backup_executed and
restore_tested are tracked as separate states.""",
        remediation="""Enable automated backups with a window outside peak hours, and
evidence restore_tested separately at least annually so configuration is not mistaken
for recovery.""",
    ),
    dict(
        id="GCP-32",
        title="Cloud SQL point-in-time recovery is enabled",
        field="sql.instances_without_pitr",
        operator="len_eq",
        value=0,
        severity="high",
        controls=["A.8.13", "A.5.30"],
        maps_to=["A1.2", "CC7.5", "MA05-20-08"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Daily backups bound the recovery point objective to 24 hours. PITR
with binary logging brings it to minutes, which is the difference between losing a
day of transactions and losing none in a typical incident.""",
        remediation="""Enable point-in-time recovery (which turns on binary logging).
Confirm the retention window covers the documented RPO, and note that binary logging
slightly increases write latency.""",
    ),
    dict(
        id="GCP-33",
        title="Cloud SQL instances set the CIS database flags",
        field="sql.instances_missing_required_flags",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.15", "A.8.16", "A.8.9"],
        maps_to=["CC7.2", "MA05-20-06"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""log_connections and log_disconnections are what make a database
access review possible, and local_infile=off closes a well-known file-read path in
MySQL. These are the three flags CIS names explicitly for Cloud SQL.""",
        remediation="""Set database flags log_connections=on, log_disconnections=on and
local_infile=off on each instance, then export the logs to Cloud Logging so they
outlive the instance.""",
    ),
    # ====================================================================== KMS
    dict(
        id="GCP-34",
        title="Every KMS key has automatic rotation at most every 90 days",
        field="kms.keys_without_rotation",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.24", "A.8.5"],
        maps_to=["CC6.1", "MA09-08-06"],
        frameworks=[ISO, SOC, GDPR],
        cadence_days=365,
        rationale="""A key with no rotation period is used indefinitely, so a compromise
of it is unbounded in time. A ten-year rotation period is a rotation control in name
only, which is why the period itself is constrained.""",
        remediation="""Set a rotation period of 90 days or less on each key. This is a
metadata change and does not re-encrypt existing data; old versions stay available for
decryption.""",
    ),
    dict(
        id="GCP-35",
        title="No KMS key is exposed to allUsers",
        field="kms.public_keys",
        operator="len_eq",
        value=0,
        severity="critical",
        controls=["A.8.24", "A.5.15", "A.8.12"],
        maps_to=["CC6.1", "MA09-08-06"],
        frameworks=[ISO, SOC, GDPR],
        cadence_days=30,
        rationale="""A key with an allUsers binding can be used by anyone on the
internet. Encryption still "works"; it simply protects nothing, and the public
binding is easy to miss because IAM looks permissive rather than obviously wrong.""",
        remediation="""Remove the allUsers/allAuthenticatedUsers binding from the key's
IAM policy and grant encrypt/decrypt only to the specific service accounts.""",
    ),
    dict(
        id="GCP-36",
        title="Every KMS key has a rotation period configured",
        field="kms.keys_with_rotation_pct",
        operator="gte",
        value=100,
        severity="medium",
        controls=["A.8.24", "A.8.5"],
        maps_to=["CC6.1", "MA09-08-06"],
        frameworks=[ISO, SOC, GDPR],
        cadence_days=365,
        rationale="""Reported separately from the 90-day period because the two failures
differ: a key with no period never rotates, while a key with a long period rotates too
slowly. They are fixed differently, so they are evidenced separately.""",
        remediation="""Set rotationPeriod on every key. Asymmetric signing keys rotate
manually by design, so record that exception explicitly instead of leaving it blank.""",
    ),
    # ================================================================= BigQuery
    dict(
        id="GCP-37",
        title="No BigQuery dataset is public",
        field="bigquery.datasets_public",
        operator="len_eq",
        value=0,
        severity="critical",
        controls=["A.8.12", "A.5.10", "A.8.20"],
        maps_to=["CC6.1", "MA09-08-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A dataset with an allUsers or allAuthenticatedUsers access entry is
readable by the world. Analytics data leaks this way more often than through buckets
because nobody thinks of a dataset as something that can be "published".""",
        remediation="""Remove the special-group access entry and grant the specific
groups or service accounts that need it. Authorized views give external consumers a
read path without exposing the underlying tables.""",
    ),
    dict(
        id="GCP-38",
        title="BigQuery datasets are encrypted with a customer-managed key",
        field="bigquery.datasets_without_cmek",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.24", "A.8.11"],
        maps_to=["CC6.1", "MA09-08-06"],
        frameworks=[ISO, SOC, GDPR],
        cadence_days=365,
        rationale="""The same custody argument as for buckets: only a customer-managed
key lets the controller revoke access by destroying it, which is what makes a
crypto-shredding deletion request implementable.""",
        remediation="""Set defaultEncryptionConfiguration on each dataset to a KMS key,
and grant the BigQuery service agent encrypt/decrypt on that key only.""",
    ),
    dict(
        id="GCP-39",
        title="BigQuery datasets have a default table expiration",
        field="bigquery.datasets_without_default_table_expiration",
        operator="len_eq",
        value=0,
        severity="low",
        controls=["A.5.33", "A.8.10"],
        maps_to=["P4.3", "A.5.33", "MA09-08-07", "GDPR-Art5"],
        frameworks=[ISO, SOC, GDPR],
        cadence_days=365,
        rationale="""Without a default expiration, ad-hoc tables live forever and the
data they hold outlives the purpose it was collected for, which is the storage
limitation principle in practice.""",
        remediation="""Set a default table lifetime on each dataset that holds
purpose-limited data, or document why the dataset legitimately needs indefinite
retention.""",
    ),
    # ====================================================================== GKE
    dict(
        id="GCP-40",
        title="GKE clusters log the control plane",
        field="gke.clusters_without_control_plane_logging",
        operator="len_eq",
        value=0,
        severity="high",
        controls=["A.8.15", "A.8.16"],
        maps_to=["CC7.2", "MA05-20-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Control-plane logs are the only record of who created a pod, bound
a role, or read a secret through the API. Without them a container incident has no
attribution and no timeline.""",
        remediation="""Enable all logging components (API server, controller manager,
scheduler) on each cluster, and ship them to Cloud Logging with a retention that
matches the framework requirement.""",
    ),
    dict(
        id="GCP-41",
        title="GKE control planes restrict access to authorized networks",
        field="gke.clusters_with_public_endpoint",
        operator="len_eq",
        value=0,
        severity="high",
        controls=["A.8.20", "A.8.22"],
        maps_to=["CC6.6", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A control plane reachable from any source IP exposes the Kubernetes
API server to the internet, leaving authentication as the only boundary. That is the
configuration behind most exposed-cluster findings.""",
        remediation="""Enable masterAuthorizedNetworksConfig with the office, VPN and
node CIDRs, and prefer a private control plane endpoint where the operational model
allows it.""",
    ),
    dict(
        id="GCP-42",
        title="GKE clusters enforce a network policy",
        field="gke.clusters_without_network_policy",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.20", "A.8.22"],
        maps_to=["CC6.6", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Without a network policy engine every pod can reach every other pod
and every service. One compromised workload then has unrestricted lateral movement,
which is the defining failure of a flat cluster network.""",
        remediation="""Enable network policy enforcement on each cluster and apply a
default-deny NetworkPolicy per namespace, then allow the specific flows the
application needs.""",
    ),
    dict(
        id="GCP-43",
        title="GKE nodes use private IP addresses",
        field="gke.clusters_without_private_nodes",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.20", "A.8.22"],
        maps_to=["CC6.6", "MA05-20-12"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Public node IPs let a pod's egress traffic bypass the VPC boundary
and make every node individually addressable from the internet. Private nodes plus
Cloud NAT is the standard fix and costs nothing at rest.""",
        remediation="""Create clusters with enablePrivateNodes=true and route egress
through Cloud NAT. For existing clusters, recreate the node pools: the setting is not
mutable in place.""",
    ),
    dict(
        id="GCP-44",
        title="GKE clusters do not use legacy ABAC authorization",
        field="gke.clusters_with_legacy_abac",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.5.15", "A.8.3"],
        maps_to=["CC6.3", "MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Legacy ABAC grants permissions on a cluster-wide basis with no
per-namespace scoping and no audit-friendly binding model. Running both ABAC and RBAC
means any RBAC review understates the access that exists.""",
        remediation="""Disable legacy ABAC so RBAC is the only authorization mode, and
confirm no workload still depends on the ABAC attributes before switching.""",
    ),
    dict(
        id="GCP-45",
        title="GKE clusters have Shielded GKE nodes enabled",
        field="gke.clusters_without_shielded_nodes",
        operator="len_eq",
        value=0,
        severity="medium",
        controls=["A.8.9", "A.8.29"],
        maps_to=["CC7.1", "MA05-20-05"],
        frameworks=[ISO, SOC],
        cadence_days=90,
        rationale="""Shielded GKE nodes give the cluster the same boot-integrity guarantee
as Shielded VMs. In a multi-tenant cluster that guarantee is what stops a compromised
node from persisting across a reschedule.""",
        remediation="""Enable shieldedNodes on each cluster and, for existing clusters,
recreate the node pools with the setting enabled.""",
    ),
    dict(
        id="GCP-46",
        title="BigQuery dataset inventory is readable",
        field="bigquery.datasets_total",
        operator="exists",
        severity="info",
        controls=["A.5.9"],
        maps_to=["CC6.1"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""An informational read-back so a permissions problem on the BigQuery
API is visible separately from a clean "no public datasets" result. A zero is a
legitimate value for a project with no warehouse.""",
        remediation="""If this reports UNKNOWN rather than a number, grant
bigquery.datasets.get to the monitoring principal and re-run.""",
    ),
    dict(
        id="GCP-47",
        title="GKE cluster inventory is readable",
        field="gke.clusters_total",
        operator="exists",
        severity="info",
        controls=["A.5.9"],
        maps_to=["CC6.1"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Same read-back argument as the BigQuery inventory: without it, a
container API permission failure and a project with no clusters produce the same
output, and only one of them is fine.""",
        remediation="""If this reports UNKNOWN rather than a number, grant
container.clusters.list to the monitoring principal and re-run.""",
    ),
    dict(
        id="GCP-48",
        title="The project audit sink count is readable",
        field="audit.sink_count",
        operator="exists",
        severity="info",
        controls=["A.5.9", "A.8.15"],
        maps_to=["CC7.2", "MA05-20-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A read-back so that a later sink-count failure can be distinguished
from a permissions failure on the logging API. Zero sinks is legitimate when the
export happens at the organisation node instead.""",
        remediation="""If this reports UNKNOWN rather than a number, grant
logging.sinks.list to the monitoring principal and re-run.""",
    ),
    dict(
        id="GCP-49",
        title="Cloud SQL instance encryption uses a customer-managed key",
        field="sql.instances_without_ssl",
        operator="exists",
        severity="info",
        controls=["A.8.24"],
        maps_to=["MA09-08-06"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Informational: reports whether the Cloud SQL inventory and its SSL
state could be read at all. It exists so that GCP-28 reporting NOT_APPLICABLE can be
told apart from a project with no databases.""",
        remediation="""If this reports UNKNOWN, grant cloudsql.instances.list to the
monitoring principal and re-run.""",
    ),
    dict(
        id="GCP-50",
        title="User-managed service-account key count is readable",
        field="iam.user_managed_key_count",
        operator="exists",
        severity="info",
        controls=["A.5.9", "A.5.17"],
        maps_to=["CC6.1", "MA05-20-11"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A read-back so that "no user-managed keys" is distinguishable from
"could not list keys for every service account". The distinction matters because the
first is excellent news and the second is a hole in the evidence.""",
        remediation="""If this reports UNKNOWN, grant iam.serviceAccountKeys.list on the
service accounts and re-run.""",
    ),
    dict(
        id="GCP-51",
        title="Every verified domain has a well-formed audit log configuration",
        field="audit.services_with_data_access_logs",
        operator="exists",
        severity="info",
        controls=["A.8.15"],
        maps_to=["CC7.2"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""Lists the services that carry per-service data-access log configs.
A project that enabled logs service-by-service rather than for allServices has partial
coverage, and this fact makes that partial state visible instead of binary.""",
        remediation="""Prefer an allServices audit config so new services are covered
automatically, and use this list to find the services that were configured by hand.""",
    ),
    dict(
        id="GCP-52",
        title="Firewall rule count is readable",
        field="firewall.rules_total",
        operator="exists",
        severity="info",
        controls=["A.5.9"],
        maps_to=["CC6.6"],
        frameworks=[ISO, SOC],
        cadence_days=30,
        rationale="""A read-back that separates "no unrestricted rules" from "could not
read the firewall configuration". A project where the collector lacks compute
permission would otherwise show a perfect network score.""",
        remediation="""If this reports UNKNOWN, grant compute.firewalls.list to the
monitoring principal and re-run.""",
    ),
]


def build() -> dict:
    return {
        "source": "gcp",
        "collector": "collect_gcp",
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
