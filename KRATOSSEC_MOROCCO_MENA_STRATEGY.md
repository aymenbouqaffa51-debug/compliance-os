# KratoSsec Morocco & MENA Product Strategy — v16.0.1

**Status:** Engineering-grounded market plan. Not legal advice, regulatory approval, hosting attestation, or a claim that every regional provider is integrated.

## Executive position

Position KratoSsec as a **Trust, Compliance & Security Operations Platform for Morocco and MENA**, with a Morocco-first operational product and carefully staged country expansion. The differentiator is not an Arabic flag or a list of regional logos: it is a workflow that connects controls, evidence, technical observations, legal obligations, remediation owners, approval records and buyer-facing trust evidence.

First-client target: Moroccan B2B SaaS, technology suppliers and fintech-adjacent firms that need ISO 27001/SOC 2 readiness, Loi 09-08 privacy operations, supplier assurance, cloud/security posture and buyer questionnaires. Do not sell banking or public-sector compliance outcomes without sector-specific legal review and the necessary external assurance.

## What ships in this repository

- 23 Morocco-related YAML framework/reference assets under `compliance_os/data/frameworks/`.
- Curated assessment sets remain distinct from reference-only framework records. A catalogue entry is not proof of an operational workflow or legal applicability.
- A tenant-scoped `/api/morocco/assessment/{client_id}` projection and `/morocco` frontend page for the existing `loi-09-08` control set. It uses canonical readiness/control projections; it is not a CNDP portal or legal opinion.
- Country profiles for MA, AE, SA, BH, KW, QA, OM, EG, JO, TN, DZ, LB, IQ, LY, MR, SD, PS, YE and SY in `compliance_os/mena.py`.
- The 13 existing native read-only security collector families are the only connectors called native in the shipped MENA catalogue.
- Moroccan B2B bank transfer/invoice/purchase-order billing is the shipped primary payment flow. Card processors, scheme rails and Gulf payment gateways are listed as commercial-enablement targets only.
- Arabic RTL has a strict translated subset for marketing, authentication and onboarding. Workspace-domain copy still falls back to English and is explicitly marked as incomplete.

## Regulatory architecture: Morocco

### Privacy and personal data

**Loi 09-08 and CNDP:** build an operational processing inventory, purpose/legal-basis register, data-subject request log, processor/subprocessor register, retention schedule, incident records and transfer-assessment workflow. The product should ask the organisation to capture the facts, evidence and counsel/CNDP decision references; it must not claim that a software score equals CNDP approval.

The official text of Loi 09-08, Articles 43–44, addresses transfers to foreign states and conditions/derogations. The transfer screen must therefore capture destination, recipient, categories, purposes, safeguards, legal basis/derogation, CNDP procedure/decision reference where applicable, reviewer, evidence and review date. Never auto-approve because a cloud region is labelled Morocco or because a customer checks a consent box.

Official source: https://www.cndp.ma/wp-content/uploads/2023/11/Loi-09-08-Fr.pdf

### Cybersecurity and sensitive systems

**Loi 05-20 / DGSSI:** maintain asset and system classification, security governance, incident management, risk treatment, audit evidence and applicable national SSI references. **Loi 07-03**, **Loi 43-20**, **Loi 53-05**, **Decree 2-21-406**, DNSSI and relevant guidance should be shown as distinct legal/technical sources, not collapsed into one generic “Moroccan cybersecurity compliance” score.

Official DGSSI legal index: https://www.dgssi.gov.ma/fr/textes-legislatifs-et-reglementaires/

### Cloud services and residency

**Decree 2-24-921** applies to specified vital-importance entities/infrastructures using cloud services for sensitive systems or data. The **Arrêté 3-17-25 (1 August 2025)** sets the qualification requirements for Cloud Service Providers. This is a more precise product workflow than a generic “hosted in Morocco” badge: track the regulated entity/system classification, data sensitivity, service model, provider, exact qualified service, qualification level and validity, subcontractors, responsibility matrix, reversibility and evidence. The DGSSI public list currently states no cloud service available in the qualification list at the time of review; verify the current list before any customer decision.

Official sources:
- Decree 2-24-921: https://dgssi.gov.ma/sites/default/files/legislative/brochure/2025-04/DECREE%202.24.921%20FR%20.pdf
- Qualification standard 3-17-25: https://www.dgssi.gov.ma/fr/textes-legislatifs-et-reglementaires/arrete-du-chef-du-gouvernement-ndeg-3-17-25-du-7-safar-1447/
- DGSSI qualified cloud service listing: https://www.dgssi.gov.ma/fr/prestations-et-produits-reglementes/

**Residency tiers**

| Tier | Meaning | What may be claimed |
|---|---|---|
| R0 — Declared | Operator records intended regions for DB, object storage, backups, logs, queues, AI, email, support, analytics, identity, edge and payments | “Residency configuration declared”; not hosted-in-country proof |
| R1 — Provider evidenced | Contract, region identifiers, provider attestations, support/subprocessor locations and transfer terms are reviewed | “Provider evidence reviewed for listed services and date” |
| R2 — Enforced | Deployment controls constrain placement; backup/restore, replication, logs, support and subprocessors are tested; drift alerts and audit evidence exist | Claim only the exact enforced scope, services and date range |

No badge should say “Hosted in Morocco” until R2 evidence exists. A Moroccan database alone does not establish R2.

### Banking and financial services

The framework library includes Bank Al-Maghrib-related reference files. These require source and applicability review by Moroccan banking counsel/compliance officers. **Do not treat the repository's historical cloud-outsourcing label as authoritative:** the official Bank Al-Maghrib search result for Circular 4/W/2022 identifies internal control of crowdfunding finance companies, not a generic cloud-outsourcing circular. The v16 catalogue renames that reference accurately as `bam-crowdfunding-internal-control-4-w-2022` and keeps it reference-only, with no controls. A separate cloud-outsourcing obligation must be sourced before a dedicated assessment can be shipped.

Official reference example: https://www.bkam.ma/content/download/796893/8815699/version/2/file/Circulaire%2Bn%C2%B04W2022%2Brelative%2Bau%2Bcontro%CC%82le%2Binterne%2Bde%2Bla%2Bsocie%CC%81te%CC%81%2Bde%2Bfinancement%2Bcollaboratif%2Bre%CC%81alisant%2Bdes%2Bope%CC%81rations%2Bde%2Bcate%CC%81gorie%2B%C2%AB%2Bpre%CC%82t%2B%C2%BB%2Bou%2Bde%2Bcate%CC%81gorie%2B%C2%AB%2Bdon%2B%C2%BB%2B-%2BFR.pdf

## MENA expansion sequence

The catalogue's actual maturity is:

| Country | Catalogue state in v16 | Launch rule |
|---|---|---|
| Morocco (MA) | Source-linked foundation; 23 local framework/reference assets; one operational Loi 09-08 readiness projection | First market; lawyer-reviewed legal mappings, residency evidence and first-client workflows still required |
| UAE (AE), Saudi Arabia (SA), Bahrain (BH), Qatar (QA), Oman (OM), Egypt (EG), Jordan (JO) | Catalogue assets only | Do not market operational compliance until jurisdiction-specific controls, regulators, counsel sign-off and E2E workflows exist |
| Tunisia (TN), Algeria (DZ), Kuwait (KW), Lebanon (LB), Iraq (IQ), Libya (LY), Mauritania (MR), Sudan (SD), Palestine (PS), Yemen (YE), Syria (SY) | Market-profile metadata only (where present) | Market research and integration planning only; no country compliance score |

Recommended order: Morocco → UAE/Saudi (after local legal/security review and data-hosting/vendor strategy) → Egypt/Jordan/Bahrain → Tunisia/Algeria → remaining markets based on client pipeline. This is a commercial sequence, not a claim that laws or provider coverage are interchangeable. Saudi NCA/PDPL, UAE PDPL/sector rules, Egypt PDPL and each other jurisdiction require distinct mappings and legal reviews.

## Integrations: truthful capability model

**Native security connectors (13 families):** AWS, GCP, Azure, Google Workspace, Entra ID, Okta, Cloudflare, Kubernetes, database, MDM, GitHub, CI/CD and perimeter. The current collector model is read-only; check coverage and actual API permission scopes must be stated per connector.

**Next ecosystem connectors:** Microsoft 365, Jira/ServiceNow, GitLab/Bitbucket, Slack/Teams, Salesforce, OCI, Huawei Cloud, CrowdStrike, SentinelOne, Defender, Wiz, Snyk, Tenable, Qualys, Rapid7, Splunk/Elastic, Datadog, JumpCloud, OneLogin, Jamf and Kandji. Build/test each adapter end-to-end; do not list as native until dispatchable and tested.

**Regional infrastructure connectors:** Maroc Telecom Cloud, OVHcloud, Orange Business Cloud and inwi Cloud are partner/API discovery tasks, not shipped connectors in v16.

## Billing and payment rails

- Shipped first-class path: MAD quotations/invoices, TVA configuration, bon de commande and virement/bank-transfer evidence review workflow. Verify the legal invoice template and customer tax profile with an accountant.
- Facture.ma/e-invoicing: discovery and commercial/API validation task. Do not claim electronic-invoice integration until the relevant API, signing, numbering and legal process have been tested.
- CMI, HPS/PowerCARD, Payzone, NAPS: merchant/acquirer contract, API credentials, 3-D Secure/certification, settlement, chargebacks, refunds and reconciliation required.
- MENA rails: PayTabs, Amazon Payment Services, Tap, HyperPay, Paymob, Fawry, mada, BENEFIT, KNET, OmanNet, QPay, MyFatoorah and Moyasar are potential targets only. Eligibility differs per country and acquiring entity.
- Bank transfer remains a real operational workflow; bank-statement auto-reconciliation is not proven by the current code.

## Arabic and bilingual experience

v16 introduces `en`, `fr` and `ar` locale selection, early `lang`/`dir` bootstrap, Arabic RTL layout primitives and strict compile-time mirror dictionaries for the public marketing, onboarding and authentication funnel. The current source contains 294 marketing keys, 65 onboarding keys and 52 auth keys: **411 unique Arabic message keys**. This is a complete key mirror for those three modules, not complete Arabic translation of the whole 4,877-key workspace. Remaining pages are visibly identified as English fallback. Arabic legal and customer-facing copy still needs native Moroccan Arabic review and UX/browser regression tests.

## First-client launch checklist

- Named customer and signed scope; verified customer domain/asset ownership; written scan authorisation for exact scope.
- Workspace country, sector, data categories, systems and intended frameworks recorded.
- Loi 09-08 applicability and transfer assessment reviewed by competent counsel/DPO.
- Data processing agreement, privacy notice, subprocessor list, retention and deletion commitments approved.
- Hosting/R0–R2 evidence collected for DB, object storage, backups, logs, queues, mail, AI, analytics, support and payments.
- Real SMTP confirmation/resend, MFA/passkeys policy, SSO settings and recovery paths tested.
- CVE NVD/KEV/EPSS sync run, source timestamp visible, CPE coverage and unmatched states disclosed.
- PostgreSQL restore, object restore, backup encryption and disaster recovery exercise passed.
- E2E: register → verify email → sign in → workspace → evidence → authorised scan → publish public Trust Center.
- Customer support owner, SLA, incident contact, status page and runbooks assigned.

## What requires a lawyer, not an engineer

Legal basis and applicability; CNDP filing/authorization/transfer procedure; sensitive-system classification and vital-importance status; cloud provider qualification and service scope; banking-sector circular interpretation; statutory incident notification clocks; employment/CNSS rules; invoice/tax/e-signature validity; records retention and cross-border processor terms. The product can capture decisions and evidence; it cannot issue them.
