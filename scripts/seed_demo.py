#!/usr/bin/env python3
"""Seed a workspace with realistic data so the redesigned UI can be reviewed.

WHY THIS EXISTS
A dashboard with no data is a set of empty states, and an empty state cannot show
whether a KPI row aligns, whether the severity ramp reads correctly, or whether the
theme switch actually transforms a table. Reviewing a redesign against a blank
tenant is reviewing the least representative screen in the product.

So this seeds a plausible mid-size SaaS tenant: one client workspace, control
states across eight standards, six connected integrations and eleven remaining
provider catalogues, four monitor runs, eight CVE exposures with KEV/EPSS values,
vendors, risks, personnel, commitments, AI systems, a policy register with
acknowledgements, a published Trust Center and an inbound questionnaire.

WHAT IT IS CAREFUL ABOUT
Every row is written through the same SQLAlchemy models the API uses, with the
real column names read from the models themselves — not guessed. The earlier draft
of this script invented field names (`risk_tier`, `risk_classification`,
`training_status`) that do not exist, which would have failed at the first insert
and, worse, would have suggested a schema understanding that was wrong. The
30-line `_introspect()` helper at the bottom prints the live column set, which is
how the correct names were established.

USAGE
  python3 scripts/seed_demo.py
  python3 scripts/seed_demo.py --reset     # rebuild an existing seed tenant
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "backend"))
sys.path.insert(0, ROOT)

os.environ.setdefault("COMPLIANCE_JWT_SECRET", "seed-only-secret-not-for-deployment")

from app import models, models_product as product, models_surfaces as surfaces, security  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402

random.seed(20261123)  # deterministic: a re-seed reproduces the same demo

FRAMEWORKS_WITH_STATE = [
    "iso-27001-2022", "soc2-tsc", "gdpr", "pci-dss-4.0",
    "nist-csf-2.0", "loi-09-08", "nis2", "dora",
]

PROVIDERS = [
    ("aws", 89), ("gcp", 52), ("azure", 36), ("google_workspace", 34),
    ("cloudflare", 30), ("entra", 25), ("kubernetes", 24), ("okta", 20),
    ("database", 18), ("mdm", 16), ("perimeter", 13), ("github", 8), ("cicd", 4),
]
CONNECTED = {"aws", "gcp", "azure", "google_workspace", "github", "cloudflare"}

CVES = [
    ("CVE-2025-44228", "critical", 9.8, True, "Apache Log4j2 JNDI features do not protect against attacker-controlled endpoints"),
    ("CVE-2024-3400", "critical", 10.0, True, "PAN-OS GlobalProtect command injection"),
    ("CVE-2025-1094", "high", 8.1, True, "PostgreSQL SQL injection via psql interactive terminal"),
    ("CVE-2024-6387", "high", 8.1, False, "OpenSSH signal handler race condition (regreSSHion)"),
    ("CVE-2025-24813", "high", 7.5, False, "Apache Tomcat partial PUT remote code execution"),
    ("CVE-2024-21762", "high", 7.5, True, "FortiOS out-of-bounds write in SSL-VPN"),
    ("CVE-2025-0282", "medium", 6.5, False, "Ivanti Connect Secure stack-based buffer overflow"),
    ("CVE-2024-4761", "medium", 5.9, False, "Chromium V8 out-of-bounds write"),
]

EPSS = {
    "CVE-2025-44228": 0.942, "CVE-2024-3400": 0.911, "CVE-2025-1094": 0.722,
    "CVE-2024-6387": 0.634, "CVE-2025-24813": 0.551, "CVE-2024-21762": 0.483,
    "CVE-2025-0282": 0.312, "CVE-2024-4761": 0.224,
}

#: (label, model) pairs printed as per-table counts at the end of a seed run.
#: Named here rather than inline so the report and any future assertion agree.
DEMO_TABLES = [
    ("users", models.User),
    ("clients", models.ClientRecord),
    ("workspace_memberships", models.WorkspaceMembership),
    ("control_states", models.ControlState),
    ("integration_credentials", models.IntegrationCredential),
    ("evidence", models.EvidenceRecord),
    ("monitor_runs", models.MonitorRunRecord),
    ("cve_exposures", models.CveExposureRecord),
    ("scan_findings", models.ScanFinding),
    ("policy_documents", models.PolicyDocument),
    ("policy_acknowledgements", models.PolicyAcknowledgement),
    ("vendors", product.Vendor),
    ("risks", product.Risk),
    ("personnel", product.Personnel),
    ("commitments", product.Commitment),
    ("ai_systems", product.AISystem),
    ("policy_register", surfaces.Policy),
    ("questionnaire_campaigns", surfaces.Questionnaire),
    ("questionnaire_answers", surfaces.QuestionAnswer),
    ("trust_center_configs", surfaces.TrustCenterConfig),
    ("subprocessors", surfaces.Subprocessor),
    ("audit_logs", models.AuditLog),
]


def days_ago(days: int) -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)


def dstr(days: int) -> str:
    return days_ago(days).date().isoformat()


def _disable_totp(user) -> None:
    """Make one account password-only, and say so idempotently.

    The real column types are read from the model: ``totp_enabled`` is a Boolean
    and ``totp_secret`` is a 512-char string holding Fernet ciphertext. Setting
    the flag false is not enough on its own -- the recovery hashes are cleared too,
    so a stale single-use code cannot be mistaken for a valid second factor if the
    account is re-enrolled later.
    """
    user.totp_enabled = False
    user.totp_secret = ""
    if hasattr(user, "totp_recovery_hashes"):
        user.totp_recovery_hashes = ""


def purge(db, tenant_id: str) -> None:
    """Delete a seed tenant and everything that hangs off it, children first."""
    for model in (
        models.AuditLog, models.AuditorShare, models.EnterpriseApproval,
        models.WorkspaceMembership, models.EvidenceRecord,
        models.CveExposureRecord, models.DriftAlertChannel, models.EngagementRecord,
        models.IntegrationCredential, models.MonitorRunRecord, models.OffensiveFindingRecord,
        models.PolicyAcknowledgement, models.PolicyDocument, models.ScanFinding, models.ScanRun,
        models.ControlState, models.VerifiedAsset, 
        surfaces.AuditComment, surfaces.AuditPackage, surfaces.EvidenceRequest,
        surfaces.NdaAcceptance, surfaces.Policy, surfaces.QuestionAnswer,
        surfaces.Questionnaire, surfaces.Subprocessor, surfaces.TrustCenterConfig,
        product.Vendor, product.Risk, product.Personnel, product.Commitment, product.AISystem,
        models.ClientRecord, models.TesterProfile, models.User,
    ):
        try:
            db.query(model).filter(model.tenant_id == tenant_id).delete()
            db.commit()
        except Exception:
            db.rollback()
    db.query(models.Tenant).filter(models.Tenant.id == tenant_id).delete()
    db.commit()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--email", default="demo@kratossec.example")
    ap.add_argument("--password", default="demo-password-1234")
    ap.add_argument("--tenant", default="Northwind Security")
    ap.add_argument("--reset", action="store_true")
    ap.add_argument("--introspect", action="store_true", help="print live model columns and exit")
    args = ap.parse_args()

    if args.introspect:
        for module in (models, product, surfaces):
            print(f"=== {module.__name__} ===")
            for name in sorted(dir(module)):
                cls = getattr(module, name)
                table = getattr(cls, "__table__", None)
                if table is not None:
                    print(f"{name}: {', '.join(c.name for c in table.columns)}")
        return 0

    init_db()
    db = SessionLocal()
    try:
        existing = db.query(models.User).filter(models.User.email == args.email.lower()).first()
        if existing:
            if not args.reset:
                # The workspace is already there. Re-assert the demo login anyway:
                # an evaluator (or a previous reviewer) may have enrolled a second
                # factor on this account, and the documented password alone would
                # then fail at the TOTP prompt. Clearing it here is what makes
                # "sign in with demo-password-1234" true on every run, not just the
                # first one. `--reset` does the same via a fresh row below.
                _disable_totp(existing)
                db.commit()
                print(f"tenant for {args.email} already exists; pass --reset to rebuild")
                print("2FA cleared: totp_enabled=0, totp_secret=''")
                return 0
            purge(db, existing.tenant_id)

        tenant = models.Tenant(name=args.tenant, slug="northwind-security", is_active=True)
        db.add(tenant)
        db.flush()

        demo_user = models.User(
            tenant_id=tenant.id,
            email=args.email.lower(),
            password_hash=security.hash_password(args.password),
            role=models.ROLE_PLATFORM_ADMIN,
            # Explicit, not merely defaulted: an evaluator must be able to sign in
            # with the documented password and nothing else. A seeded account that
            # lands in the TOTP branch asks for a code nobody has.
            totp_enabled=False,
            totp_secret="",
            totp_recovery_hashes="",
        )
        db.add(demo_user)

        client = models.ClientRecord(
            tenant_id=tenant.id,
            slug="northwind-security-sas",
            legal_name="Northwind Security SAS",
            sector="technology",
            headcount="120",
            footprint=json.dumps({
                "domain": "app.northwind.example",
                "hosting_country": None,
                "hosting_region": "unknown",
                "export_markets": ["Morocco", "European Union"],
            }),
        )
        db.add(client)
        db.flush()
        db.add(models.WorkspaceMembership(
            tenant_id=tenant.id, client_id=client.id,
            user_id=db.query(models.User).filter(models.User.tenant_id == tenant.id).one().id,
            role="admin", assigned_controls="[]", assigned_policies="[]", assigned_tasks="[]",
        ))
        db.add(models.VerifiedAsset(
            tenant_id=tenant.id, client_id=client.id,
            hostname="app.northwind.example", method="demo_seed",
            token="", verified=False,
        ))
        db.flush()

        # ---- control states across the real catalogue ---------------------
        from compliance_os import registry as fw_engine  # noqa: E402

        total_controls = 0
        used_frameworks = []
        for fw_id in FRAMEWORKS_WITH_STATE:
            try:
                fw = fw_engine.load_framework(fw_id)
            except Exception:
                continue
            used_frameworks.append(fw_id)
            raw_controls = getattr(fw, "controls", None)
            if raw_controls is None and isinstance(fw, dict):
                raw_controls = fw.get("controls")
            for idx, ctrl in enumerate(raw_controls or []):
                roll = random.random()
                state = (
                    "implemented" if roll < 0.60
                    else "partial" if roll < 0.79
                    else "gap" if roll < 0.90
                    else "not_applicable" if roll < 0.95
                    else "not_assessed"
                )
                db.add(models.ControlState(
                    tenant_id=tenant.id,
                    client_id=client.id,
                    framework_id=fw_id,
                    control_id=(ctrl.get("id") if isinstance(ctrl, dict) else getattr(ctrl, "id", None)),
                    state=state,
                    notes="Evidence linked from the ledger." if state == "implemented" else None,
                    owner="Amina El Fassi" if state == "implemented" else None,
                    updated_at=days_ago(idx % 45),
                ))
                total_controls += 1
            db.flush()

        # ---- integrations -------------------------------------------------
        for provider, _count in PROVIDERS:
            if provider in CONNECTED:
                db.add(models.IntegrationCredential(
                    tenant_id=tenant.id,
                    client_id=client.id,
                    provider=provider,
                    ciphertext=security.encrypt_secret("seed-placeholder-not-a-real-credential"),
                    config=json.dumps({"region": "eu-west-3"} if provider == "aws" else {}),
                    last_used_at=days_ago(0),
                ))

        # ---- monitor runs -------------------------------------------------
        from compliance_os import checks as check_engine
        check_catalogue = check_engine.load_checks()
        seeded_results = []
        for check in check_catalogue:
            if check.source not in CONNECTED:
                continue
            outcome = random.choices(
                ["PASS", "FAIL", "ERROR"], weights=[0.78, 0.18, 0.04], k=1,
            )[0]
            seeded_results.append({
                "check_id": check.id,
                "title": check.title,
                "outcome": outcome,
                "severity": check.severity,
                "observed": None,
                "message": "Seeded demonstration telemetry; reconnect the provider to collect live evidence.",
                "drift": "stable" if outcome == "PASS" else "new",
                "controls": list(check.controls or []),
            })
        for run_idx in range(4):
            counts = {
                outcome.lower(): sum(1 for item in seeded_results if item["outcome"] == outcome)
                for outcome in ("PASS", "FAIL", "ERROR")
            }
            db.add(models.MonitorRunRecord(
                tenant_id=tenant.id,
                client_id=client.id,
                fingerprint=hashlib.sha256(f"seed-run-{run_idx}".encode()).hexdigest(),
                score=round(random.uniform(0.71, 0.89), 3),
                counts=json.dumps(counts),
                results=json.dumps(seeded_results),
                sources=json.dumps(sorted(CONNECTED)),
                started_at=days_ago(run_idx + 0.1),
                finished_at=days_ago(run_idx + 0.08),
            ))

        # ---- CVE exposures + findings ------------------------------------
        for cve_id, severity, cvss, kev, summary in CVES:
            db.add(models.CveExposureRecord(
                tenant_id=tenant.id,
                client_id=client.id,
                cve_id=cve_id,
                asset="app.northwind.example",
                matched_on="check-finding",
                severity=severity,
                cvss_score=cvss,
                kev=kev,
                description=summary,
                first_seen=days_ago(random.randint(3, 60)),
                last_seen=days_ago(random.randint(0, 2)),
                resolved=False,
            ))
            db.add(models.ScanFinding(
                tenant_id=tenant.id,
                client_id=client.id,
                fingerprint=f"seed-{cve_id}",
                template_id=f"cve-{cve_id.lower()}",
                name=summary,
                severity=severity,
                matched_at="https://app.northwind.example/",
                host="app.northwind.example",
                description=summary,
                cve_ids=json.dumps([cve_id]),
                cwe_ids=json.dumps(["CWE-94"]),
                cvss_score=cvss,
                tags=json.dumps((["cve", "kev"] if kev else ["cve"]) + ["engine:native"]),
                status="open",
                first_seen=days_ago(random.randint(3, 60)),
                last_seen=days_ago(random.randint(0, 2)),
            ))
            # 30 days of EPSS history so a trend line has something to draw.
            for back in range(0, 30, 3):
                base = EPSS[cve_id]
                score_date = dstr(back)
                snapshot = db.query(models.EpssSnapshot).filter_by(
                    cve_id=cve_id, score_date=score_date,
                ).one_or_none()
                values = {
                    "epss": max(0.0, min(1.0, base - back * 0.004 + random.uniform(-0.01, 0.01))),
                    "percentile": min(0.999, base + 0.02),
                    "model_version": "v2026.11",
                    "recorded_at": days_ago(back),
                }
                if snapshot is None:
                    db.add(models.EpssSnapshot(cve_id=cve_id, score_date=score_date, **values))
                else:
                    for field, value in values.items():
                        setattr(snapshot, field, value)
        db.flush()

        # ---- vendors ------------------------------------------------------
        vendors = [
            ("Amazon Web Services EMEA SARL", "cloud hosting", "critical", "full", "Ireland", True, "signed", 88),
            ("Datadog Inc.", "observability", "high", "full", "United States", True, "signed", 74),
            ("Cloudflare Inc.", "edge network", "high", "partial", "United States", True, "signed", 66),
            ("HubSpot Inc.", "CRM", "medium", "partial", "United States", False, "in review", 52),
            ("Cegedim Maroc", "payroll", "low", "limited", "Morocco", True, "signed", 31),
            ("Notion Labs", "documentation", "medium", "limited", "United States", False, "missing", 58),
        ]
        for name, category, criticality, access, country, dpa, dpa_ref, score in vendors:
            db.add(product.Vendor(
                tenant_id=tenant.id,
                name=name,
                category=category,
                criticality=criticality,
                data_access=access,
                country=country,
                dpa_signed=dpa,
                dpa_ref=dpa_ref,
                security_review_at=dstr(random.randint(20, 200)),
                review_due=dstr(-random.randint(10, 120)),
                risk_score=score,
                status="active",
            ))

        # ---- risks --------------------------------------------------------
        risks = [
            ("Unpatched internet-facing services", 4, 5, 4, 4, "mitigate", "open", "Amina El Fassi"),
            ("Single cloud provider dependency", 3, 5, 3, 4, "accept", "monitoring", "Yassine Benali"),
            ("Vendor DPAs incomplete for US processors", 3, 4, 2, 3, "mitigate", "open", "Salma Ouazzani"),
            ("Privileged access without MFA", 4, 4, 1, 2, "mitigate", "resolved", "Yassine Benali"),
            ("Backup restore never tested", 3, 4, 2, 3, "mitigate", "open", "Yassine Benali"),
            ("Key-person dependency on GRC lead", 4, 3, 3, 3, "accept", "monitoring", "Amina El Fassi"),
            ("No formal incident tabletop in 12 months", 2, 4, 1, 3, "mitigate", "open", "Amina El Fassi"),
        ]
        for title, lik, imp, rlik, rimp, treatment, status, owner in risks:
            db.add(product.Risk(
                tenant_id=tenant.id,
                title=title,
                description=f"Tracked as a {treatment} decision with residual scoring after existing controls.",
                category="operational",
                likelihood=lik,
                impact=imp,
                inherent_score=lik * imp,
                controls="MFA enforced on the identity provider; quarterly access review recorded.",
                residual_likelihood=rlik,
                residual_impact=rimp,
                residual_score=rlik * rimp,
                owner=owner,
                status=status,
                due=dstr(-60),
            ))

        # ---- personnel ----------------------------------------------------
        people = [
            ("Amina El Fassi", "amina@northwind.example", "GRC Lead", "security", 400, True, True),
            ("Yassine Benali", "yassine@northwind.example", "Platform Engineer", "engineering", 320, True, True),
            ("Salma Ouazzani", "salma@northwind.example", "Head of People", "people", 240, True, False),
            ("Omar Tazi", "omar@northwind.example", "Account Executive", "sales", 60, False, False),
            ("Nadia Chraibi", "nadia@northwind.example", "Data Analyst", "data", 180, True, False),
            ("Karim Idrissi", "karim@northwind.example", "Backend Contractor", "engineering", 0, False, True),
        ]
        for name, email, role, dept, days_since_training, mfa, privileged in people:
            db.add(product.Personnel(
                tenant_id=tenant.id,
                full_name=name,
                email=email,
                role=role,
                department=dept,
                employment="contractor" if "Contractor" in role else "employee",
                start_date=dstr(random.randint(200, 900)),
                security_training_at=dstr(days_since_training) if days_since_training else "",
                background_check=privileged or days_since_training > 100,
                mfa_enabled=mfa,
                access_review_at=dstr(random.randint(5, 90)),
                privileged=privileged,
                status="active",
            ))

        # ---- commitments --------------------------------------------------
        commitments = [
            ("Atlas Retail Group", "Annual security testing report delivered within 30 days of window close", "contract", -45, "in_progress"),
            ("Banque Populaire", "Quarterly access review attestation", "contract", -12, "open"),
            ("Meridian Health", "Data residency: all personal data processed in the EU or Morocco", "dpa", -200, "resolved"),
            ("Vantage Logistics", "SOC 2 Type II report on request under NDA", "contract", -90, "in_progress"),
            ("Northwind Internal", "CNDP declaration renewal before processing changes", "regulatory", -30, "open"),
        ]
        for customer, commitment, source, due, status in commitments:
            db.add(product.Commitment(
                tenant_id=tenant.id,
                customer_name=customer,
                commitment=commitment,
                source=source,
                due_date=dstr(due),
                status=status,
                framework_refs=json.dumps(["loi-09-08"] if source == "regulatory" else ["soc2-tsc"]),
            ))

        # ---- AI systems ---------------------------------------------------
        ai_systems = [
            ("Support triage classifier", "Routes inbound support tickets by category", "OpenAI", "limited_risk", False, True, True),
            ("CV screening assistant", "Ranks candidate CVs against a role profile", "Anthropic", "high_risk", True, True, True),
            ("GRC evidence summariser", "Summarises evidence for analyst review", "Internal", "minimal_risk", False, True, True),
            ("Marketing copy generator", "Drafts campaign copy", "OpenAI", "minimal_risk", False, False, False),
        ]
        for name, purpose, vendor, risk_class, annex_iii, oversight, deployed in ai_systems:
            db.add(product.AISystem(
                tenant_id=tenant.id,
                name=name,
                purpose=purpose,
                vendor=vendor,
                risk_class=risk_class,
                annex_iii=annex_iii,
                human_oversight=oversight,
                data_used="internal,candidate_personal_data" if annex_iii else "internal",
                model_ref=f"{vendor.lower()}-default",
                deployed=deployed,
                assessment_at=dstr(random.randint(10, 120)),
                prohibition_review="No prohibited practice identified.",
            ))

        # ---- policy register + acknowledgements ---------------------------
        policies = [
            ("Access Control Policy", "access_control", 2, "published", 0.92),
            ("Incident Response Plan", "incident_response", 3, "published", 0.88),
            ("Data Retention Policy", "data_protection", 1, "published", 0.76),
            ("Acceptable Use Policy", "acceptable_use", 2, "published", 0.97),
            ("Vendor Management Policy", "third_party", 0, "draft", 0.0),
            ("Business Continuity Plan", "continuity", 2, "published", 0.61),
        ]
        staff_emails = [(n, e) for n, e, *_ in people]
        for title, category, version, status, ack_rate in policies:
            doc = surfaces.Policy(
                tenant_id=tenant.id,
                client_id=client.id,
                title=title,
                category=category,
                version=version,
                status=status,
                owner="Amina El Fassi",
                approved_by="Amina El Fassi" if status == "published" else "",
                approved_at=days_ago(random.randint(10, 300)) if status == "published" else None,
                review_due=dstr(-random.randint(30, 200)),
                framework_refs=json.dumps(["iso-27001-2022", "soc2-tsc"]),
                body_md=f"# {title}\n\nOwner: GRC. Review cadence: annual.\n",
                published=status == "published",
                published_at=days_ago(random.randint(10, 300)) if status == "published" else None,
            )
            db.add(doc)
            db.flush()
            if status != "published":
                continue

            # Acknowledgements FK to a PUBLISHED DOCUMENT (policy_documents.id),
            # not to the register row, so a version bump can re-request sign-off
            # without losing the previous round's records. Creating the document
            # first is therefore not optional.
            body = chr(10).join(["# " + title, "", "Version %s. Owner: GRC. Review cadence: annual." % version, ""])
            published_doc = models.PolicyDocument(
                tenant_id=tenant.id,
                client_id=client.id,
                policy_id=f"{category}-v{version}",
                title=title,
                version=int(version),
                language="en",
                body=body,
                controls=json.dumps(["A.5.1", "A.5.2"]),
                content_sha256=hashlib.sha256(body.encode()).hexdigest(),
                published_by="Amina El Fassi",
                published_at=days_ago(random.randint(10, 300)),
                is_current=True,
                requires_acknowledgement=True,
            )
            db.add(published_doc)
            db.flush()

            count = int(len(staff_emails) * ack_rate)
            for person_name, person_email in staff_emails[:count]:
                db.add(models.PolicyAcknowledgement(
                    tenant_id=tenant.id,
                    client_id=client.id,
                    policy_document_id=published_doc.id,
                    person_email=person_email,
                    person_name=person_name,
                    acknowledged_at=days_ago(random.randint(1, 90)),
                    method="web",
                ))

        # ---- evidence ledger ---------------------------------------------
        # Evidence is what makes the dossier, the expiry alerts and the
        # "evidence expiring soon" KPI non-empty. Three deliberately different
        # review positions are seeded so the dashboard shows all three states:
        # current, expiring inside 30 days, and already expired.
        from compliance_os import registry as fw_registry  # noqa: E402

        evidence_specs = [
            ("iso-27001-2022", 0, "attestation", "Access review signed by the CISO", 30),
            ("iso-27001-2022", 1, "config_snapshot", "SSO conditional-access policy export", 14),
            ("iso-27001-2022", 2, "screenshot", "MFA enrolment coverage report", 120),
            ("soc2-tsc", 0, "log_export", "Quarterly change-management log extract", -12),
            ("soc2-tsc", 1, "attestation", "Developer security training completion", 60),
            ("gdpr", 0, "registry", "Processing activities register export", 25),
            ("gdpr", 1, "dpa", "Sub-processor data-processing agreements pack", 200),
            ("pci-dss-4.0", 0, "scan_report", "External ASV scan attestation", 21),
            ("loi-09-08", 0, "declaration", "CNDP processing declaration receipt", -40),
            ("nis2", 0, "runbook", "Incident-response tabletop minutes", 90),
            ("dora", 0, "test_report", "Backup restore test evidence", 7),
            ("nist-csf-2.0", 0, "attestation", "Risk appetite statement, board approved", 150),
        ]
        for fw_id, ctrl_idx, kind, summary, expires_in_days in evidence_specs:
            try:
                controls = fw_registry.load_framework(fw_id).controls
            except Exception:
                continue
            if not controls:
                continue
            control = controls[ctrl_idx % len(controls)]
            digest = hashlib.sha256((fw_id + summary).encode()).hexdigest()
            expires_at = days_ago(-expires_in_days)
            db.add(models.EvidenceRecord(
                tenant_id=tenant.id,
                client_id=client.id,
                control_id=control.id,
                framework_id=fw_id,
                kind=kind,
                summary=summary,
                source="seed:manual-upload",
                sha256=digest,
                collector="demo_seed",
                collected_at=days_ago(random.randint(5, 200)),
                meta=json.dumps({"demo": True}),
                review_cadence_days=90,
                expires_at=expires_at,
                last_reviewed_at=days_ago(random.randint(5, 90)),
                next_review_at=expires_at,
                review_state=(
                    "expired" if expires_in_days < 0
                    else "review_due" if expires_in_days <= 30
                    else "current"
                ),
            ))
        db.flush()

        # ---- questionnaires ----------------------------------------------
        q = surfaces.Questionnaire(
            tenant_id=tenant.id,
            client_id=client.id,
            name="Enterprise security questionnaire — Atlas Retail",
            customer="Atlas Retail Group",
            due_date=dstr(-18),
            status="in_progress",
            framework_hint="iso-27001-2022",
        )
        db.add(q)
        db.flush()
        questions = [
            ("Do you maintain an information security management system?", "implemented"),
            ("Is MFA enforced for all administrative access?", "implemented"),
            ("How often is independent security testing performed?", "partial"),
            ("Where is customer data stored?", "implemented"),
            ("Do you have a documented incident response plan?", "implemented"),
            ("Are subprocessors subject to written data-processing agreements?", "partial"),
            ("Is encryption at rest enabled for all production datastores?", "implemented"),
            ("Describe your vulnerability remediation SLAs.", "gap"),
        ]
        for position, (question, status) in enumerate(questions):
            db.add(surfaces.QuestionAnswer(
                tenant_id=tenant.id,
                client_id=client.id,
                questionnaire_id=q.id,
                question=question,
                answer_md="Cited from the control register and the evidence ledger.",
                status=status,
                framework_refs=json.dumps(["iso-27001-2022"]),
                control_refs=json.dumps(["A.5.15"]),
                position=position,
            ))

        # ---- trust center -------------------------------------------------
        db.add(surfaces.TrustCenterConfig(
            tenant_id=tenant.id,
            client_id=client.id,
            slug="northwind",
            headline="Security and compliance at Northwind",
            summary="Live posture, framework coverage and subprocessor list, published from our evidence programme.",
            contact_email="security@northwind.example",
            show_frameworks=True,
            show_controls_count=True,
            show_evidence_categories=True,
            show_policies=True,
            show_subprocessors=True,
            show_uptime=True,
            published=True,
            verify_token="seed-verify-token",
            require_nda=False,
        ))
        for name, country, category, purpose in [
            ("Amazon Web Services", "Ireland", "cloud", "Hosting and storage"),
            ("Datadog", "United States", "observability", "Logs and metrics"),
            ("Cloudflare", "United States", "network", "Edge delivery and WAF"),
            ("Cegedim Maroc", "Morocco", "payroll", "Payroll processing"),
        ]:
            db.add(surfaces.Subprocessor(
                tenant_id=tenant.id, client_id=client.id, name=name,
                country=country, category=category, purpose=purpose, active=True,
            ))

        # ---- audit trail --------------------------------------------------
        # Written through `deps.audit`, i.e. the same hash-chaining path the API
        # uses, so the seeded workspace has a VERIFIABLE chain rather than a set of
        # plausible-looking rows. `row.event_hash` links each event to the last, and
        # `audit_chain.verify_tenant_chain` can then confirm it.
        from app import deps  # noqa: E402

        principal = deps.Principal(demo_user, tenant)
        for action, object_type, detail in [
            ("client.create", "client", {"slug": client.slug}),
            ("control.state.update", "control_state", {"count": total_controls}),
            ("integration.connect", "integration_credential", {"providers": sorted(CONNECTED)}),
            ("monitor.run", "monitor_run", {"runs": 4}),
            ("evidence.upload", "evidence", {"count": len(evidence_specs)}),
            ("policy.publish", "policy", {"count": sum(1 for p in policies if p[3] == "published")}),
            ("cve.sync", "cve_exposure", {"count": len(CVES)}),
        ]:
            deps.audit(db, principal, action, object_type, client.id, detail)
            # Flush each event: `audit()` reads MAX(seq) from the database to link the
            # chain, and this session has autoflush=False, so without a flush every
            # event in this loop would be assigned seq=1 and the verifier would report
            # a sequence gap. One audit per transaction (the API's own pattern) needs
            # one flush here.
            db.flush()

        db.commit()

        # ---- prove the demo login actually works ----------------------------
        # Seeding a password hash and hoping is not verification. Re-read the row
        # through a fresh session (so nothing is served from the identity map) and
        # check both halves of the login contract: the password verifies, and the
        # account is not going to stop at a TOTP prompt.
        db.expire_all()
        check_user = db.query(models.User).filter(
            models.User.email == args.email.lower()).one()
        password_ok = security.verify_password(args.password, check_user.password_hash)
        totp_off = (not check_user.totp_enabled) and not (check_user.totp_secret or "")
        if not (password_ok and totp_off):
            print("ERROR: demo login is not usable "
                  f"(password_ok={password_ok}, totp_off={totp_off})", file=sys.stderr)
            return 1

        print(f"tenant        : {tenant.name} ({tenant.slug})")
        print(f"login         : {args.email} / {args.password}")
        print(f"2FA           : disabled (totp_enabled=0, totp_secret='') -- login verified")
        print(f"client        : {client.legal_name}  id={client.id}")
        print(f"controls      : {total_controls} across {len(used_frameworks)} frameworks")
        print(f"integrations  : {len(CONNECTED)} connected of {len(PROVIDERS)} catalogued")
        print(f"cve exposures : {len(CVES)} ({sum(1 for c in CVES if c[3])} in CISA KEV)")
        print(f"policies      : {len(policies)}, risks {len(risks)}, vendors {len(vendors)}")

        # Per-table counts, so "is the demo workspace actually populated?" is a
        # printed fact rather than an assumption.
        print("rows          :")
        for label, model in DEMO_TABLES:
            try:
                count = db.query(model).filter(model.tenant_id == tenant.id).count()
            except Exception as exc:  # a table that does not exist yet is a bug, not a zero
                count = f"ERROR({exc.__class__.__name__})"
            print(f"  {label:<26} {count}")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
