from __future__ import annotations

import datetime as _dt
import json
import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models_product as product
from .. import models_surfaces as surf
from ..db import get_db
from ..deps import Principal, audit, get_client_or_404, get_principal, require_write

router = APIRouter(prefix="/api", tags=["template library"])


class TemplateApplyIn(BaseModel):
    name: str | None = Field(default=None, max_length=255)
    owner: str | None = Field(default=None, max_length=200)
    customer: str | None = Field(default=None, max_length=255)
    due_date: str | None = Field(default=None, max_length=20)


TEMPLATES = {
    "policy-information-security": {
        "id": "policy-information-security", "type": "policy", "name": "Information Security Policy",
        "description": "Set the security principles, responsibilities and minimum safeguards for the organisation.",
        "category": "security", "tags": ["core", "security", "soc2", "iso27001"],
        "framework_refs": ["soc2-tsc", "iso-27001-2022", "nist-csf-2.0"],
        "body_md": "# Information Security Policy\n\n## Purpose\nEstablish the principles used to protect company information, systems and services.\n\n## Scope\nThis policy applies to employees, contractors, systems, facilities and third parties that access company information.\n\n## Security principles\n- Information assets must have an accountable owner and a defined classification.\n- Access must be approved, least-privilege and reviewed at a defined interval.\n- Production changes must be authorised, tested and traceable.\n- Security events must be reported promptly and handled through the incident process.\n- Suppliers with access to company or customer data must be assessed before use and periodically thereafter.\n\n## Responsibilities\nLeadership approves risk appetite and resources. The security owner maintains this policy and monitors compliance. System owners implement safeguards. All personnel complete required training and report suspected incidents.\n\n## Exceptions\nExceptions require a documented business reason, risk assessment, owner, compensating controls and an expiry date.\n\n## Review\nReview at least annually and after a material organisational, legal or threat change.",
    },
    "policy-access-control": {
        "id": "policy-access-control", "type": "policy", "name": "Access Control Policy",
        "description": "Define identity lifecycle, authentication, privilege and access review requirements.",
        "category": "access", "tags": ["identity", "mfa", "least-privilege"],
        "framework_refs": ["soc2-tsc", "iso-27001-2022", "cis-v8.1"],
        "body_md": "# Access Control Policy\n\n## Identity lifecycle\nEvery user must have a unique identity. Access is granted only after an authorised request and removed promptly when no longer required. Shared accounts are prohibited unless formally approved and monitored.\n\n## Authentication\nMulti-factor authentication is required for remote access, privileged accounts and systems containing sensitive information. Credentials must not be shared or stored in source code.\n\n## Privileged access\nAdministrative access is limited to named individuals, protected with phishing-resistant MFA where available, and used only for approved administrative work.\n\n## Reviews\nSystem owners review privileged access quarterly and all other access at least every six months. Exceptions must include an owner and expiry date.\n\n## Evidence\nRetain access requests, approvals, access review records, joiner/mover/leaver events and relevant authentication configuration evidence.\n\n## Review\nReview annually and after material identity-provider or organisational changes.",
    },
    "policy-incident-response": {
        "id": "policy-incident-response", "type": "policy", "name": "Incident Response Policy",
        "description": "Establish severity, escalation, containment, communication and post-incident review.",
        "category": "security", "tags": ["incident", "response", "resilience"],
        "framework_refs": ["soc2-tsc", "iso-27001-2022", "nis2"],
        "body_md": "# Incident Response Policy\n\n## Objective\nEnsure security incidents are detected, triaged, contained, investigated and resolved in a controlled way.\n\n## Reporting\nPersonnel must report suspected loss of confidentiality, integrity or availability immediately through the designated security channel.\n\n## Response lifecycle\n1. Record the report and preserve original evidence.\n2. Assign an incident commander and classify severity.\n3. Contain affected accounts, assets or services without destroying evidence.\n4. Determine scope, data affected, root cause and notification obligations.\n5. Recover services from trusted state and validate safeguards.\n6. Complete a post-incident review with corrective actions and owners.\n\n## Communications\nOnly authorised spokespeople may communicate externally. Legal and privacy owners assess regulator, customer and data-subject notification duties.\n\n## Exercises and evidence\nExercise the plan at least annually. Retain timelines, decisions, evidence references, notifications and lessons learned.\n\n## Review\nReview after each significant incident or exercise.",
    },
    "policy-business-continuity": {
        "id": "policy-business-continuity", "type": "policy", "name": "Business Continuity and Disaster Recovery Policy",
        "description": "Set recovery objectives, backup expectations, exercises and continuity ownership.",
        "category": "continuity", "tags": ["backup", "recovery", "resilience"],
        "framework_refs": ["iso-22301", "soc2-tsc", "dora"],
        "body_md": "# Business Continuity and Disaster Recovery Policy\n\n## Governance\nCritical services must have named owners, documented dependencies and approved recovery objectives.\n\n## Impact analysis\nOwners identify critical processes, maximum tolerable downtime, recovery time objectives and recovery point objectives.\n\n## Backups\nBackups must be protected from unauthorised access and destructive changes. Restoration must be tested on a defined schedule.\n\n## Disaster recovery\nRecovery procedures must identify decision authority, technical steps, communications, dependencies and validation criteria.\n\n## Exercises\nConduct at least one documented exercise each year and track corrective actions to closure.\n\n## Evidence\nRetain impact analyses, recovery plans, backup reports, restoration test results and exercise records.\n\n## Review\nReview annually and after material architecture changes.",
    },
    "policy-vendor-security": {
        "id": "policy-vendor-security", "type": "policy", "name": "Third-Party Security Policy",
        "description": "Standardise supplier intake, due diligence, contractual safeguards and reassessment.",
        "category": "security", "tags": ["vendor", "supplier", "dpa"],
        "framework_refs": ["soc2-tsc", "iso-27001-2022", "gdpr"],
        "body_md": "# Third-Party Security Policy\n\n## Intake and classification\nBusiness owners must register suppliers before granting access to company systems or data. Classify criticality and data access.\n\n## Due diligence\nAssess security assurance, access controls, incident handling, resilience, data location, subprocessors and relevant independent reports before onboarding.\n\n## Contracting\nContracts must define permitted use, confidentiality, security requirements, breach notification, return or deletion of data, audit rights and subcontracting conditions. Execute data-processing terms where required.\n\n## Monitoring\nReview critical suppliers at least annually and after material incidents, service changes or ownership changes. Track outstanding findings to closure.\n\n## Exit\nRevoke access and verify data return or deletion at termination.\n\n## Evidence\nRetain assessments, approvals, contracts, DPAs, review outcomes and exit records.",
    },
    "policy-data-protection": {
        "id": "policy-data-protection", "type": "policy", "name": "Data Protection and Privacy Policy",
        "description": "Document personal-data handling, privacy rights, retention and breach escalation.",
        "category": "privacy", "tags": ["privacy", "gdpr", "loi-09-08"],
        "framework_refs": ["gdpr", "loi-09-08", "iso-27701"],
        "body_md": "# Data Protection and Privacy Policy\n\n## Principles\nProcess personal data lawfully, fairly and transparently; collect only what is necessary; keep it accurate; limit retention; and protect it with appropriate safeguards.\n\n## Accountability\nEach processing activity must have a documented purpose, lawful basis, data categories, recipients, retention period and responsible owner.\n\n## Data subject requests\nRoute requests to the privacy owner, verify identity proportionately, track statutory deadlines and retain a record of the response.\n\n## International transfers\nAssess the destination, transfer mechanism and supplementary safeguards before transferring personal data across borders.\n\n## Incidents\nEscalate suspected personal-data breaches immediately for impact assessment and notification analysis.\n\n## Review\nReview annually and when processing purposes, systems or applicable law change.",
    },
    "policy-acceptable-use": {
        "id": "policy-acceptable-use", "type": "policy", "name": "Acceptable Use Policy",
        "description": "Set practical rules for company devices, accounts, networks and information.",
        "category": "operations", "tags": ["personnel", "devices", "training"],
        "framework_refs": ["soc2-tsc", "iso-27001-2022", "cis-v8.1"],
        "body_md": "# Acceptable Use Policy\n\n## Company resources\nUse company devices, accounts, networks and data for authorised business purposes. Protect devices from loss and keep supported security updates enabled.\n\n## Information handling\nUse approved storage and collaboration tools. Do not send confidential information to personal accounts or unapproved services.\n\n## Prohibited activity\nDo not bypass security controls, share credentials, install unauthorised software, or access information without a business need.\n\n## Remote work\nUse approved secure access, lock unattended devices and avoid exposing confidential information in public settings.\n\n## Reporting\nReport lost devices, suspicious messages and suspected disclosure immediately.\n\n## Acknowledgement\nPersonnel must acknowledge this policy during onboarding and after material revisions.",
    },
    "policy-ai-governance": {
        "id": "policy-ai-governance", "type": "policy", "name": "AI Use and Governance Policy",
        "description": "Set approval, risk classification, human oversight and data-handling rules for AI systems.",
        "category": "security", "tags": ["ai", "eu-ai-act", "iso-42001"],
        "framework_refs": ["eu-ai-act", "iso-42001", "nist-ai-rmf"],
        "body_md": "# AI Use and Governance Policy\n\n## Inventory and approval\nRecord AI systems, business purpose, provider, model, data types, affected people and system owner before use. Only approved systems may process company or customer information.\n\n## Risk classification\nAssess intended purpose, affected rights, deployment context, provider obligations and applicable legal requirements before production use.\n\n## Data and security\nDo not submit confidential, personal or regulated data to an AI service unless the use has been approved and contractual, privacy and technical safeguards are in place.\n\n## Human oversight\nDefine when a qualified person must review, challenge or override system outputs. Users must be able to report harmful or incorrect outputs.\n\n## Monitoring\nTrack performance, incidents, drift, access, model changes and supplier changes.\n\n## Review\nReassess when the model, purpose, data or applicable regulation changes.",
    },
    "risk-cloud-account-compromise": {
        "id": "risk-cloud-account-compromise", "type": "risk", "name": "Cloud Account Compromise",
        "description": "Compromise of a cloud identity could expose production data or disrupt critical workloads.",
        "category": "technology", "tags": ["cloud", "identity", "mfa"],
        "framework_refs": ["soc2-tsc", "iso-27001-2022", "cis-v8.1"],
        "likelihood": 4, "impact": 5,
        "controls": "Require phishing-resistant MFA for privileged access, use short-lived credentials, enforce least privilege, monitor anomalous activity, and test recovery of compromised identities.",
    },
    "risk-ransomware": {
        "id": "risk-ransomware", "type": "risk", "name": "Ransomware or Destructive Malware",
        "description": "Malware or a destructive actor could encrypt or delete business data and interrupt critical services.",
        "category": "operational", "tags": ["endpoint", "backup", "incident"],
        "framework_refs": ["soc2-tsc", "iso-27001-2022", "nis2"],
        "likelihood": 3, "impact": 5,
        "controls": "Maintain managed endpoint protection, patch exposed systems, restrict privileged execution, segment production networks, and test isolated backup restoration.",
    },
    "risk-third-party-breach": {
        "id": "risk-third-party-breach", "type": "risk", "name": "Third-Party Data Breach",
        "description": "A supplier with access to company or customer data could suffer a breach that affects confidentiality or service availability.",
        "category": "third_party", "tags": ["vendor", "privacy", "supplier"],
        "framework_refs": ["gdpr", "soc2-tsc", "iso-27001-2022"],
        "likelihood": 3, "impact": 4,
        "controls": "Classify supplier criticality, complete security due diligence, contract for incident notification and data protection, review assurance reports, and remove access at exit.",
    },
    "risk-data-loss": {
        "id": "risk-data-loss", "type": "risk", "name": "Loss of Critical Business Data",
        "description": "Backup failure, accidental deletion or storage corruption could make critical business information unavailable.",
        "category": "operational", "tags": ["backup", "recovery", "availability"],
        "framework_refs": ["iso-22301", "soc2-tsc", "dora"],
        "likelihood": 3, "impact": 4,
        "controls": "Define recovery objectives, protect backup credentials, maintain immutable or offline copies, monitor backup completion, and perform scheduled restore tests.",
    },
    "risk-privacy-noncompliance": {
        "id": "risk-privacy-noncompliance", "type": "risk", "name": "Personal Data Processing Non-Compliance",
        "description": "Undocumented processing, excessive retention or an invalid international transfer could create regulatory and contractual exposure.",
        "category": "compliance", "tags": ["privacy", "gdpr", "cndp"],
        "framework_refs": ["gdpr", "loi-09-08", "iso-27701"],
        "likelihood": 3, "impact": 4,
        "controls": "Maintain a processing register, document lawful bases, establish retention rules, review transfer safeguards, and operate a data-subject request and breach process.",
    },
    "risk-ai-output": {
        "id": "risk-ai-output", "type": "risk", "name": "Uncontrolled AI Output or Decision",
        "description": "An AI system could produce inaccurate, biased or unsafe outputs that influence a material business or customer decision.",
        "category": "technology", "tags": ["ai", "governance", "human-oversight"],
        "framework_refs": ["eu-ai-act", "iso-42001", "nist-ai-rmf"],
        "likelihood": 3, "impact": 4,
        "controls": "Inventory AI systems, classify intended use, evaluate performance and bias, implement meaningful human oversight, record incidents, and reassess material model changes.",
    },
    "questionnaire-vendor-security": {
        "id": "questionnaire-vendor-security", "type": "questionnaire", "name": "Vendor Security Assessment",
        "description": "A reusable due-diligence set for suppliers that process data or connect to internal systems.",
        "category": "third_party", "tags": ["vendor", "due-diligence", "privacy"],
        "framework_refs": ["soc2-tsc", "iso-27001-2022", "gdpr"],
        "questions": [
            "Describe your information security governance and name the accountable security owner.",
            "Provide your current independent security assurance report or certification, including its scope and period.",
            "How do you enforce MFA and least-privilege access for staff and administrators?",
            "Describe your vulnerability management and security patching process.",
            "How are customer data encrypted in transit and at rest?",
            "List the countries where customer data is stored and accessed.",
            "Identify subprocessors that may access customer data and explain how they are assessed.",
            "Describe your incident response process and contractual notification timeline.",
            "How are backups protected and restoration tested?",
            "Describe employee screening, security training and access removal at termination.",
            "How long is customer data retained, and how is deletion verified at contract end?",
            "Provide your latest business continuity or disaster recovery exercise summary.",
        ],
    },
    "questionnaire-customer-security": {
        "id": "questionnaire-customer-security", "type": "questionnaire", "name": "Customer Security Review",
        "description": "A customer-facing security review for sales, procurement and renewal workflows.",
        "category": "security", "tags": ["customer", "sales", "trust-center"],
        "framework_refs": ["soc2-tsc", "iso-27001-2022", "gdpr"],
        "questions": [
            "Which security and privacy frameworks are currently in scope for your organisation?",
            "Describe your process for granting, reviewing and revoking user access.",
            "Is MFA enforced for employees and privileged accounts?",
            "How do you identify and remediate vulnerabilities in production systems?",
            "Describe your encryption and key-management safeguards.",
            "How are security events detected, escalated and communicated to customers?",
            "What backup and recovery objectives apply to the service?",
            "Which third parties process customer data, and where are they located?",
            "How do you handle privacy requests and data deletion?",
            "Can you provide current assurance evidence through a controlled trust portal?",
        ],
    },
    "framework-cloud-baseline": {
        "id": "framework-cloud-baseline", "type": "framework", "name": "Cloud Security Baseline",
        "description": "An internal cloud security control set for identity, network, encryption, logging and recovery. Not a certification or a substitute for a published standard.",
        "category": "security", "tags": ["cloud", "aws", "azure", "gcp"],
        "framework_refs": [], "authority": "KratoSsec internal baseline", "version": "1.0",
        "controls": [
            ["CLD-01", "Cloud account ownership", "Every cloud account has a named business owner and an accountable technical owner."],
            ["CLD-02", "Strong authentication", "MFA is enforced for all interactive access and privileged identities."],
            ["CLD-03", "Least privilege", "Permissions follow least privilege and are reviewed on a defined schedule."],
            ["CLD-04", "Break-glass access", "Emergency access is monitored, time-bound and tested."],
            ["CLD-05", "Network exposure", "Public exposure is approved, documented and restricted to required services."],
            ["CLD-06", "Encryption at rest", "Sensitive data stores use approved encryption at rest."],
            ["CLD-07", "Encryption in transit", "Service endpoints use modern TLS configurations."],
            ["CLD-08", "Key management", "Cryptographic keys have ownership, rotation and access safeguards."],
            ["CLD-09", "Central logging", "Administrative and security-relevant events are centrally collected."],
            ["CLD-10", "Alert response", "High-risk alerts have defined owners, escalation and response targets."],
            ["CLD-11", "Secure configuration", "Cloud resources are deployed from reviewed, version-controlled configurations."],
            ["CLD-12", "Vulnerability remediation", "Cloud workloads are scanned and findings are prioritised to target dates."],
            ["CLD-13", "Backup protection", "Critical data has protected backups with documented retention."],
            ["CLD-14", "Restore testing", "Restoration is tested against approved recovery objectives."],
            ["CLD-15", "Data residency", "Data location and cross-border transfers are documented and approved."],
            ["CLD-16", "Cloud supplier review", "Material cloud providers are assessed and reviewed periodically."],
        ],
    },
    "framework-privacy-baseline": {
        "id": "framework-privacy-baseline", "type": "framework", "name": "Privacy Operations Baseline",
        "description": "An internal privacy operations set covering accountability, processing, rights, retention and transfers. Not legal advice or a certification.",
        "category": "privacy", "tags": ["privacy", "gdpr", "loi-09-08"],
        "framework_refs": [], "authority": "KratoSsec internal baseline", "version": "1.0",
        "controls": [
            ["PRV-01", "Processing inventory", "Maintain an inventory of personal-data processing activities and accountable owners."],
            ["PRV-02", "Purpose and lawful basis", "Record the purpose and applicable lawful basis for each processing activity."],
            ["PRV-03", "Data minimisation", "Collect only personal data necessary for documented purposes."],
            ["PRV-04", "Privacy notices", "Provide clear privacy information at or before collection."],
            ["PRV-05", "Data subject requests", "Track identity verification, deadlines, decisions and responses to rights requests."],
            ["PRV-06", "Retention schedule", "Assign and enforce retention periods with documented deletion rules."],
            ["PRV-07", "Data processor terms", "Execute required processing terms and maintain supplier instructions."],
            ["PRV-08", "International transfers", "Assess transfer destinations, mechanisms and supplementary safeguards."],
            ["PRV-09", "Privacy incidents", "Escalate suspected personal-data breaches for notification analysis."],
            ["PRV-10", "Privacy by design", "Assess privacy implications before launching material new processing."],
            ["PRV-11", "Sensitive data", "Apply additional safeguards to sensitive or high-impact data categories."],
            ["PRV-12", "Privacy accountability", "Review privacy risks, measures and evidence at planned intervals."],
        ],
    },
    "framework-ai-governance": {
        "id": "framework-ai-governance", "type": "framework", "name": "AI Governance Baseline",
        "description": "An internal AI governance control set for inventory, classification, evaluation, oversight and monitoring. Not an EU AI Act conformity assessment.",
        "category": "ai", "tags": ["ai", "eu-ai-act", "iso-42001"],
        "framework_refs": [], "authority": "KratoSsec internal baseline", "version": "1.0",
        "controls": [
            ["AI-01", "AI system inventory", "Maintain an inventory of AI systems, providers, purposes and owners."],
            ["AI-02", "Intended purpose", "Document intended purpose, users, deployment context and foreseeable misuse."],
            ["AI-03", "Risk classification", "Assess applicable legal and internal risk categories before deployment."],
            ["AI-04", "Data governance", "Document training, input and output data sources and quality controls."],
            ["AI-05", "Privacy review", "Assess personal-data use, lawful basis, retention and transfer risks."],
            ["AI-06", "Security testing", "Evaluate access, supply-chain, prompt-injection and data-exfiltration risks."],
            ["AI-07", "Performance evaluation", "Define measurable performance, robustness and monitoring criteria."],
            ["AI-08", "Human oversight", "Define human review, override and escalation for consequential outputs."],
            ["AI-09", "Transparency", "Inform affected users when AI materially supports an interaction or decision."],
            ["AI-10", "Change management", "Review material model, prompt, data and provider changes before release."],
            ["AI-11", "Incident management", "Record harmful outputs, near misses and corrective actions."],
            ["AI-12", "Retirement", "Disable access, remove unneeded data and archive required records when a system retires."],
        ],
    },
}


def _summary(template: dict) -> dict:
    return {
        "id": template["id"],
        "type": template["type"],
        "name": template["name"],
        "description": template["description"],
        "category": template["category"],
        "tags": template["tags"],
        "framework_refs": template["framework_refs"],
        "item_count": len(template.get("controls", template.get("questions", []))),
        "version": template.get("version", "1.0"),
        "source": "KratoSsec template library",
    }


@router.get("/templates")
def list_templates(template_type: str = Query(default="", alias="type"),
                   q: str = Query(default="", max_length=120),
                   principal: Principal = Depends(get_principal)):
    needle = q.strip().lower()
    rows = []
    for item in TEMPLATES.values():
        if template_type and item["type"] != template_type:
            continue
        if needle and needle not in " ".join((item["name"], item["description"], *item["tags"])).lower():
            continue
        rows.append(_summary(item))
    rows.sort(key=lambda item: (item["type"], item["name"].lower()))
    return {"total": len(rows), "templates": rows}


@router.get("/templates/{template_id}")
def get_template(template_id: str, principal: Principal = Depends(get_principal)):
    item = TEMPLATES.get(template_id)
    if item is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "template not found")
    return {**_summary(item), **item}


@router.post("/clients/{client_id}/templates/{template_id}/apply", status_code=201)
def apply_template(client_id: str, template_id: str, request: Request,
                   body: TemplateApplyIn | None = None,
                   principal: Principal = Depends(require_write),
                   db: Session = Depends(get_db)):
    client = get_client_or_404(db, principal, client_id)
    template = TEMPLATES.get(template_id)
    if template is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "template not found")
    overrides = body or TemplateApplyIn()
    now = _dt.datetime.now(_dt.timezone.utc)
    refs = list(template.get("framework_refs", []))
    created_type = template["type"]
    created = None

    if created_type == "policy":
        created = surf.Policy(
            tenant_id=principal.tenant_id,
            client_id=client.id,
            title=(overrides.name or template["name"]).strip(),
            category=template["category"],
            version=1,
            status="draft",
            owner=(overrides.owner or "").strip(),
            framework_refs=json.dumps(refs),
            body_md=template["body_md"],
        )
        db.add(created)
        audit_detail = {"template_id": template_id, "title": created.title}
    elif created_type == "risk":
        likelihood = int(template["likelihood"])
        impact = int(template["impact"])
        created = product.Risk(
            tenant_id=principal.tenant_id,
            title=(overrides.name or template["name"]).strip(),
            description=template["description"],
            category=template["category"],
            likelihood=likelihood,
            impact=impact,
            inherent_score=likelihood * impact,
            controls=template["controls"],
            residual_likelihood=likelihood,
            residual_impact=impact,
            residual_score=likelihood * impact,
            owner=(overrides.owner or "").strip(),
            status="open",
            due=overrides.due_date or "",
            framework_refs=json.dumps(refs),
        )
        db.add(created)
        audit_detail = {"template_id": template_id, "title": created.title}
    elif created_type == "questionnaire":
        created = surf.Questionnaire(
            tenant_id=principal.tenant_id,
            client_id=client.id,
            name=(overrides.name or template["name"]).strip(),
            customer=(overrides.customer or "").strip(),
            due_date=overrides.due_date or "",
            status="draft",
            framework_hint=refs[0] if refs else "",
        )
        db.add(created)
        db.flush()
        for index, question in enumerate(template["questions"]):
            db.add(surf.QuestionAnswer(
                tenant_id=principal.tenant_id,
                client_id=client.id,
                questionnaire_id=created.id,
                question=question,
                answer_md="",
                status="unanswered",
                framework_refs=json.dumps(refs),
                control_refs="[]",
                evidence_note="",
                position=index,
            ))
        audit_detail = {"template_id": template_id, "name": created.name, "questions": len(template["questions"])}
    elif created_type == "framework":
        slug = re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", (overrides.name or template["name"]).lower())).strip("-")[:80]
        existing = db.execute(select(surf.CustomFramework).where(
            surf.CustomFramework.client_id == client.id,
            surf.CustomFramework.slug == slug,
        )).scalars().first()
        if existing:
            raise HTTPException(status.HTTP_409_CONFLICT, "a custom framework with that name already exists")
        controls = [
            {
                "id": control[0], "title": control[1], "objective": control[2], "guidance": "",
                "evidence": ["Owner attestation", "Configuration or operational evidence"],
                "maps_to": [], "weight": 1.0,
            }
            for control in template["controls"]
        ]
        created = surf.CustomFramework(
            tenant_id=principal.tenant_id,
            client_id=client.id,
            slug=slug,
            name=(overrides.name or template["name"]).strip(),
            version=template.get("version", "1.0"),
            category=template["category"],
            authority=template["authority"],
            description=template["description"],
            status="draft",
            controls_json=json.dumps(controls),
            created_by=principal.user.email,
        )
        db.add(created)
        audit_detail = {"template_id": template_id, "name": created.name, "controls": len(controls)}
    else:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "unsupported template type")

    db.flush()
    audit(db, principal, "template.apply", created_type, created.id, audit_detail, request)
    db.commit()
    return {
        "template_id": template_id,
        "type": created_type,
        "id": created.id,
        "name": getattr(created, "title", getattr(created, "name", "")),
        "status": getattr(created, "status", "draft"),
        "created_at": now.isoformat(),
    }
