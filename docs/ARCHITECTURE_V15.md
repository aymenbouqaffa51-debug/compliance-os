# KratoSsec v15 — Product and technical architecture

**Version:** 15.0.0  
**Product:** Trust, Compliance & Security Operations for Morocco and MENA  
**Status:** Release candidate; see `RELEASE_AUDIT_V15.0.0.md` for verification limits.

This document distinguishes shipped code from product roadmap. The supplied Vanta documents
are treated as a design benchmark. The reverse-engineering report says authenticated Vanta app
traffic was not captured; the detailed routes, API shapes and feature specifications are largely
from the independent KratoSsec implementation. They are not claims about Vanta's private schema
or services. See `docs/research/README.md`.

## 1. Product architecture

```text
Customer / Auditor / Public Buyer
             |
      Next.js web application
      - authenticated workspace shell
      - compliance & evidence pages
      - integrations / monitors
      - risk / vendor / personnel
      - Trust Center / questionnaires / reports
      - billing / settings
             |
       FastAPI application
      - authentication / principal
      - tenant & workspace authorization
      - REST routers and schemas
      - audit events / API limits
      - regional catalogue and CNDP review helper
             |
      Domain services
      - compliance_os framework registry
      - weighted readiness / applicability
      - human + automated reconciliation
      - collector dispatch and check execution
      - evidence and artifact storage
      - risk / vendor / personnel product services
      - vulnerability intelligence
             |
      Persistence and background services
      - SQLAlchemy / Alembic / PostgreSQL
      - Redis and Celery worker services
      - object-storage abstraction (S3-compatible / local)
      - audit chain and evidence hashes
```

The v15 Regional Operations page exposes the regional catalogue and transfer-review helper to workspace administrators. The catalogue and residency configuration validator extend the existing platform; they do not replace its compliance engine or introduce new native third-party connectors.

## 2. Core domain boundaries

- **Tenant:** billing/security boundary for a customer organization.
- **Workspace/client:** a scoped operating entity or environment within a tenant.
- **Framework/control:** versioned catalogue definitions, applicability, cross-mappings and
  control ownership.
- **Assessment:** human judgement, automated observations and reconciled scoring remain
  separate values. A failed automated signal must not silently overwrite the recorded human
  assessment; the scoring projection explains its effective state.
- **Evidence:** metadata, optional artifact, source, collection time, freshness, version and
  SHA-256 integrity. An artifact hash proves byte integrity, not that the content is true.
- **Integration:** provider configuration and status; `Connected` is meaningful only where the
  monitor dispatcher can execute the provider's collector.
- **Monitor run:** timestamped source results, outcome, severity, drift and mapped controls.
- **Audit event:** tenant-scoped immutable/hash-linked event history for important mutations.
- **Risk / vendor / personnel / AI system:** separate product records linked to workspaces and
  the compliance evidence they support.

## 3. Security and tenant isolation

The backend principal is the source of tenant identity; clients must not be allowed to select a
foreign `tenant_id` in request bodies. Workspace access is checked server-side, and cross-tenant
objects should be indistinguishable from missing objects. Every new endpoint must receive:

1. authenticated principal and workspace authorization;
2. least-privilege role/scope checks;
3. tenant-scoped database queries and storage keys;
4. input validation and bounded pagination;
5. audit logging for security-sensitive mutations;
6. secret and personal-data redaction from logs and AI prompts;
7. cross-tenant negative tests.

Never ship `.credential_key`, `.env` secrets, private keys, customer uploads or production data
inside a source archive. Use a managed secret store or orchestrator secret injection. If the
v14 Fernet key was ever used outside a disposable development environment, treat it as exposed
and rotate it with a controlled decrypt/re-encrypt plan described in
`KEY_ROTATION_AND_RELEASE_SECURITY.md`.

## 4. Monitoring and remediation lifecycle

The shipped monitor path executes the currently dispatched read-only collectors and records
explicit outcomes such as PASS, FAIL, ERROR, NOT_APPLICABLE and drift. A collector must never
turn missing permissions, missing data or an API timeout into PASS.

Recommended next workflow layer (not represented as fully shipped in v15):

```text
source observation -> finding -> owner + due date -> task / ticket
       -> remediation evidence -> verification scan -> approval -> closure
```

The remediation layer should preserve the original finding, every transition, actor, timestamp,
linked work item, verification run and exception decision. Do not auto-close based only on a
manual status toggle.

## 5. Integration maturity contract

### Native security connectors

The shipped dispatcher has 13 native read-only provider families: AWS, GCP, Azure, Google
Workspace, Entra ID, Okta, Cloudflare, Kubernetes, Database, MDM, GitHub, CI/CD and Perimeter.
The catalogue contains 369 checks. This count is neither a count of vendors nor a guarantee that
every check works for every customer account. Provider-specific scopes and credentials are
required, and each adapter's supported checks must be visible to the user.

### Roadmap connectors

Microsoft 365, Jira, ServiceNow, GitLab, Bitbucket, Slack, Teams, Salesforce, Oracle/Huawei/
Alibaba Cloud, endpoint and vulnerability vendors, SIEM/observability services, and Moroccan
hosting providers (Maroc Telecom Cloud, OVHcloud, Orange Business Cloud, Inwi Cloud) are listed
as planned/partner integrations. They are not native or live in v15. Each requires a real adapter,
permission contract, pagination/rate-limit behavior, secret rotation, partial-failure handling,
contract fixtures and a live sandbox/customer verification before being advertised as available.

### Payments

Moroccan bank transfer, invoice and purchase-order workflows are the first-class regional
billing path already present in the product. CMI, HPS/PowerCARD, Payzone, NAPS and MENA payment
rails remain commercial-enablement entries. No live merchant/acquirer onboarding, payment
certification or settlement reconciliation is delivered merely by listing a provider.

## 6. Morocco and MENA operating model

One application core should support country-specific configuration for currency, locale, time
zone, legal entity, data map, contractual terms, billing method and country framework assets.
The market catalogue has explicit maturity labels:

- `source_linked_foundation`: Morocco, with the CNDP transfer checklist helper and existing
  Moroccan framework assets;
- `catalogue_assets_only`: UAE, Saudi Arabia, Bahrain, Qatar, Oman, Egypt and Jordan, where
  named reference assets exist but country workflows and legal mappings are not complete;
- `market_profile_only`: other listed regional markets without those framework assets.

The CNDP transfer helper is a review checklist only. It never approves a transfer, substitutes
for the CNDP process or gives legal advice. Moroccan legal packs require qualified review. Do
not encode a generic breach-notification deadline as a statutory requirement without a specific
verified legal basis.

## 7. Data-residency configuration

`COMPLIANCE_DATA_RESIDENCY_MODE=required` checks declarations for twelve processing boundaries:
database, evidence, backup, log, queue, AI processing, email, support, analytics, edge/CDN,
identity and payment processing. Each declaration must match the selected two-letter country.
The guard proves configuration consistency only. Operators must bind declarations to
infrastructure-as-code outputs and signed provider evidence, then test storage, logs, support
access, backup/restore, CDN and all subprocessors. Environment variables alone do not prove
physical residency.

## 8. Regional billing and commercial readiness

The existing Moroccan Virement / Bon de Commande / invoice workflow remains primary. Keep
invoice numbering, legal/tax identity fields, currency and TVA calculations, proof-upload
validation, tenant isolation, finance approval/rejection and immutable status history. Live
bank-statement reconciliation, local acquiring and country-specific e-invoice mandates must be
separately verified before claims are made.

For GCC and North African expansion, add localized tax/invoice rules, language review, merchant
onboarding checks, refund/chargeback workflows, settlement reconciliation and customer contract
packs country by country. Never infer payment availability from market metadata.

## 9. Vanta-benchmark roadmap

These are product targets, not claims of v15 completion:

1. Resource inventory and normalized assets before checks, allowing observations to attach to
   specific cloud accounts, repositories, devices, identities and workloads.
2. Full remediation workflows, ticket synchronization and verified closure.
3. Vendor intake, vendor portal, evidence requests, review cycles and fourth-party visibility.
4. Identity/application inventory, access certification campaigns and tracked deprovisioning.
5. Reusable questionnaire answer library with evidence-backed AI suggestions and human approval.
6. Trust Center private sharing, expiring access, NDA controls and document-level audit trail.
7. Public versioned API, scoped API clients, cursor pagination, signed webhooks, idempotency and
   partner-push ingestion after a proper resource model is implemented.
8. Arabic translation completion, RTL design QA and country-specific legal review.
9. Commercial operations: onboarding, SLAs, support, status/incident communications, customer
   success, usage-based entitlements and migration tooling.

## 10. Release gate

A release archive is not equivalent to a production deployment. Production approval requires
actual Python dependency installation, complete backend suites, PostgreSQL migration and
isolation tests, exact-lockfile frontend typecheck/lint/build, browser E2E, dependency/secret
scans, scanner and object-store validation, SMTP, backup restoration, load testing, infrastructure
validation and external security assurance. Country residency and payment availability require
provider-side evidence and commercial onboarding.
