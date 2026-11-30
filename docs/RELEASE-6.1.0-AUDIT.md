# KratoSsec Compliance OS 6.1.0 — Full-Stack Release Audit

## Release scope

This release extends the existing product into a more configurable compliance workspace. It adds persisted custom frameworks, versioned assessment cycles, control-level ownership and due dates, weighted readiness, and a reusable template catalogue. The existing backend remains the source of truth; the new screens call the backend APIs instead of storing demo records in browser state.

The work is an original enterprise-compliance product direction inspired by the usability patterns of products such as Vanta. It is not a copy of Vanta, does not claim equivalence to its service, and does not make certification or audit-assurance claims.

## Existing product surface reviewed

The repository already contains the main product areas below. This release preserves their existing business logic and routes while adding the new custom-framework and template workflows:

- Framework catalogue and control mapping
- Read-only posture monitoring and detection checks
- Cloud, identity, workspace, source-control, and other integration surfaces
- Evidence requests, evidence records, and audit-package workflows
- Policy lifecycle and employee/policy acknowledgement surfaces
- Security questionnaires and responses
- Vendor and third-party risk records
- Risk register and treatment workflows
- Personnel, commitments, and governance records
- AI governance and Copilot surfaces
- Security intelligence, vulnerability scanning, and security-testing engagements
- Trust Center and billing surfaces

The existing framework catalogue reports 44 built-in framework entries and approximately 865 curated controls. Some entries are deliberately partial or curated subsets; the user interface and product documentation must continue to disclose that coverage limitation. The codebase also contains 369 read-only posture checks across 13 source categories and 102 scanner/detection templates. These are inventory counts from the repository, not a claim that every provider connection is configured or currently operational in a deployed environment.

## New capabilities

### Custom framework management

- Create tenant/client-scoped custom frameworks with 1–250 controls.
- Define control IDs, titles, objectives, guidance, evidence expectations, cross-references, and assessment weights.
- Save control assessments with status, owner, due date, and notes.
- Recalculate readiness from persisted weighted assessments.
- Support implemented, partial, gap, not-assessed, and not-applicable states. Partial credit is 0.5; implemented is 1; gap and not-assessed are 0; not-applicable controls are excluded from the denominator.
- Activate and archive framework versions. Definitions are locked after activation to protect the baseline.
- Clone an active or archived framework into the next minor version with a clean assessment cycle; the prior version and its assessment history remain intact.
- Write audit events for framework and assessment mutations.
- Scope reads and writes to the current tenant and client; cross-tenant access is covered by tests.
- Validate cross-references against known built-in control IDs. These links are metadata references; they do not automatically inherit evidence, satisfy a mapped control, or certify coverage.

Backend endpoints are rooted under `/api/clients/{client_id}/custom-frameworks` and include list/create/detail, clone, metadata update, control create/update/delete, control-state update, and readiness operations.

### Template library

The new catalogue contains 19 persisted-workflow templates:

| Type | Count | Apply result |
|---|---:|---|
| Policy | 8 | Creates a workspace policy record |
| Risk | 6 | Creates a workspace risk record |
| Questionnaire | 2 | Creates a questionnaire and its question records |
| Framework starter | 3 | Creates a draft custom framework |

Templates can be searched, filtered, previewed, and applied to the selected workspace. Applying a template creates real backend records and an audit event. Framework starter kits are clearly labelled as internal baselines, not complete official standards or certification packs. Risk scenarios begin with residual risk equal to inherent risk; the system does not imply that mitigations exist until an operator records them.

Backend endpoints are `/api/templates`, `/api/templates/{template_id}`, and `/api/clients/{client_id}/templates/{template_id}/apply`.

### Frontend experience

- Added a custom framework workspace with filters, readiness summaries, control authoring, control assessment editing, owner/due-date fields, version cloning, activation, and archive actions.
- Added a searchable template library with type filters, template details, and apply-to-workspace actions.
- Added navigation entries and English/French labels.
- Added links from the framework catalogue into custom framework management and templates.
- Added typed API clients for all new workflows.

## Data and backend safety

- Added two tables: `custom_frameworks` and `custom_framework_control_states`.
- Added additive Alembic migration `a7c8d9e0f1a2_custom_frameworks.py`.
- No existing customer table is dropped or rewritten by the migration.
- Registered the new models in normal database initialization and the API test fixture.
- Added `PATCH` to allowed CORS methods because the new framework state/metadata operations use it.
- Synchronized the package, API, health response, and metadata test version to `6.1.0`.
- Existing API/business logic was not intentionally rewritten by this enhancement.

## Verification performed

- 46 focused tests passed across custom framework lifecycle, input validation, mapping validation, tenant scoping, readiness scoring, template application, CORS, release metadata, icon coverage, theme tokens, and bilingual copy checks.
- 29 audit-chain and deployment tests passed; one PostgreSQL engine-construction test was excluded because the runner does not have the `psycopg` driver installed.
- Previously run existing API suites passed individually: API (26), workspace (12), product (34), and integrations (36).
- TypeScript transpilation passed for the modified framework catalogue page, custom framework page, template page, and API client.
- Python bytecode compilation passed for the new routers, models, application registration, database initialization, and migration.
- The new Alembic migration was applied successfully to a fresh SQLite database and both new tables were confirmed present.

## Verification limitations and launch checklist

- A complete Next.js production build was not completed because frontend dependencies are not installed in this environment and the package registry was unavailable. TypeScript transpilation is a syntax-level check, not a substitute for a full `next build` or browser QA.
- The full Python suite was not completed. Collection requires `celery`, which is absent from this environment; a full run excluding the missing dependency did not finish within the available execution window. Only the selected suites above should be considered verified.
- A PostgreSQL deployment check still needs to run in an environment with the `psycopg` driver and the actual deployment database.
- Exercise the new workflows in staging with two separate tenant accounts, including create, assess, activate, clone, archive, and template apply.
- Configure real provider credentials and verify each integration independently. A rendered integration card is not evidence that an external provider connection is active.
- Replace legal/company/hosting placeholders with reviewed organization details before public launch.
- Review privacy, retention, data residency, incident response, and contractual claims with the appropriate owner before production use.
- Keep the built-in framework coverage notes visible; do not market curated subsets as complete standards or claim a certification automatically from a readiness score.

## Version

`6.1.0`
