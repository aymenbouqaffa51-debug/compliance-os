# KratoSsec v16 Roadmap

## P0 — First-client production control plane

- Complete frontend TypeScript/lint/build on pinned dependencies.
- Full backend tests and worker tests with API extras, PostgreSQL 16 and Redis/Celery.
- First-client browser E2E including email confirmation, login, initial workspace, evidence upload, authorized scan and Trust Center publication.
- Perform key rotation, secret-manager setup, mail delivery, object storage/malware scanning and restore drill.
- Run NVD publication bootstrap + FIRST EPSS sync; publish actual coverage, unmatched records and freshness.
- Confirm customer scan scope and data-processing agreements.

## P1 — Morocco product depth

- CNDP processing register, purposes, rights request workflow, transfer review evidence/decision and processor register.
- DNSSI/Loi 05-20 control-to-evidence mapping validated by local experts.
- Cloud qualification service/provider register based on Decree 2-24-921 and Arrêté 3-17-25.
- Correct Bank Al-Maghrib legal crosswalk after counsel/source validation.
- Complete Arabic workspace translation, native proofreading, RTL component regression, localized PDFs and notifications.
- Data-residency R1/R2 provider evidence and automated drift controls.

## P1 — Vanta-grade workflows

- Remediation work queue with owners, SLAs, Jira/ServiceNow links, notifications and verified closure.
- Advanced TPRM: vendor intake, vendor portal, evidence requests, assessment rubrics, subprocessors and continuous review.
- Identity inventory and recurring access reviews with approval/revocation evidence.
- Questionnaire answer library with citations, confidence, approval, export and stale-answer detection.
- Webhooks, API v1, API tokens/OAuth, cursor pagination, idempotency, SDKs and integration developer portal.

## P2 — MENA commercial expansion

- UAE/Saudi country-specific legal packs and data-residency/provider matrix.
- Egypt/Jordan/Bahrain next after local legal and payment partner validation.
- Country-specific VAT/e-invoicing, local rails, merchant/acquirer contracts and settlement tests.
- Regional hosting/SSO/MDM/SIEM and ticketing connectors built as real adapters, not catalogue-only entries.

## P2 — Trust & Security AI

- Controlled AI Agent with permission-scoped read and human-approved write operations.
- Vendor document analysis, policy drafting, vulnerability explanation and remediation suggestions with citations.
- On-prem/edge collector for sovereign and restricted environments.
