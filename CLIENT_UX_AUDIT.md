# KratoSsec client UX audit and implementation notes

## Delivery scope

This update focuses on the client journey and the pages that own its state transitions: dashboard/readiness, framework selection, monitors/integrations, controls/evidence, verified assets, scan authorization, and Ka3kou3. It also fixes workspace-switch handling on the client-sensitive pages reviewed below. Existing reconciliation and authorization paths remain the commit/security boundaries.

## Findings and changes

| Area | Friction observed | Change |
|---|---|---|
| Dashboard / readiness | The four-step setup path was not present on the dashboard. An empty `ControlState` table could be rendered as if every applicable control had been assessed. | Reused `SetupChecklist` on the dashboard; `/readiness` now projects missing applicable controls as `not_assessed` in memory, limits the response to `resolve_target_frameworks(...)`, and never writes on GET. A zero-assessment framework displays `Not scored`, not `0%`, with direct actions. |
| Frameworks | Existing workspaces had no explicit client-side framework activation flow; only signup declared `target_frameworks`. Reference-only catalogue entries could be confused with assessable frameworks. | Added audited, tenant-scoped `GET/PUT /api/clients/{client_id}/framework-selection`. It accepts only curated frameworks with controls, checks framework entitlements, and writes declared onboarding scope only. The framework page now has a searchable scope selector and explains that saving scope does not commit readiness; reconcile remains the explicit commit. |
| Setup checklist | Step descriptions were defined but not rendered. A failed status request could look like an empty workspace. A completed sync could remain marked ready after another monitor run. | Rendered the step guidance, added unknown/retry states for failed reads, reset prior sync results before a new run, and added separate links for gaps and unassessed controls. |
| Monitors | Running checks and committing their evidence were separate, hard-to-discover actions. Reconcile counters were not surfaced together. | Added `Sync to controls` beside `Run checks`, plus `created`, `updated`, `unchanged`, `conflicts`, `gaps`, duration, and `by_source` feedback. New monitor runs clear stale sync feedback. Provider state remains visibly distinct from unconnected state. |
| GitHub integration guidance | Personal-account users could misread organization-only checks as failed checks. | Added bilingual guidance that organization-only checks are `NOT_APPLICABLE` for personal accounts, not false failures. |
| Controls | No quick status chips or evidence/signal-source filter; the automated-claim versus human-assessment boundary was too implicit. | Added `All`, `Unassessed`, `Gap`, `Partial`, `Implemented`, and source filters; added concise bilingual guidance. The detail editor now records a human state separately from evidence metadata. Evidence file uploads remain in the Evidence register and are linked explicitly; the control editor does not pretend metadata is a file upload. |
| Verified assets / scan authorization | Domain ownership proof and permission to actively test a target could be mistaken for the same approval. | Added direct navigation between `/security` and `/security-testing`, explicit explanatory copy in both directions, and links from `/ka3kou3` to both prerequisite pages. |
| Workspace switching | Several pages captured the selected client only at mount or could briefly retain the previous client's results. | Added client-change refresh/reset handling to controls, frameworks, monitors, security testing, Ka3kou3, registers, and `SetupChecklist`; added request-version guards to the framework and checklist reads so late responses cannot overwrite the newly selected client. |
| Navigation copy | The English security navigation heading used misleading, non-product vocabulary. | Changed it to `SECURITY TESTING & ATTACK SURFACE`; updated the browser smoke assertion. |

## Backend contracts and security

- `reconcile_service.sync_control_states_from_evidence` was not edited.
- `resolve_target_frameworks` was not edited; the new framework-selection read/write endpoints use it rather than reimplementing scope resolution.
- `POST /api/clients/{client_id}/reconcile` was not edited. It remains the explicit write/commit boundary and retains its audit behavior.
- `GET /api/clients/{client_id}/readiness` remains read-only. It reads committed `ControlState` rows, projects missing applicable controls as `not_assessed` without inserting rows, and returns only the resolved client framework scope.
- Framework-scope writes use `require_write`, `get_client_or_404`, framework entitlement checks, and the existing `audit(...)` chain. Reference-only catalogue entries are rejected.
- Asset ownership and scan authorization code paths were not changed. Verified ownership remains separate from `authorization_confirmed` / authorized scan scope.
- Automated claim outcomes and human states remain separate. Selecting a framework, running a check, or reconciling does not invent a human sign-off.

## Real-client API walkthrough (ephemeral SQLite)

The FastAPI app was imported and run through `TestClient` with a fresh SQLite database and the normal Alembic startup migrations. The walkthrough registered a client account, followed the development verification link, used the seeded workspace with `iso-27001-2022` and `loi-09-08`, and exercised the relevant API routes.

| Step | Observed result |
|---|---|
| Health / registration / email verification | `/api/health` returned `200` (`12.0.0`); registration returned `201`; verification returned `200`. |
| Framework scope | The client read back `['iso-27001-2022', 'loi-09-08']`. |
| Initial readiness | `assessed=0`, `denominator=102`, `not_assessed=102`. Repeated GETs return the same payload and do not create `ControlState` rows (also asserted in a new backend test). |
| Ownership challenge | Adding `example.com` returned `201` and a DNS TXT challenge. The asset remained `verified=false`, `current=false`; no DNS record was published and no ownership was claimed. |
| Scan authorization | The authorization endpoint reported `authorization_confirmed=false`. No scan was launched. |
| Monitor run | Returned `400`: no configured source was usable for the client. The API explicitly identified the need for a verified public domain or a configured integration; this was not reported as a successful monitor run. |
| Reconcile | Returned `200`: `created=105`, `updated=0`, `unchanged=0`, `conflicts=0`, `by_source={}`. No source evidence was available, so the controls remained unassessed. |
| Readiness after reconcile | Still `assessed=0`, `denominator=102`, `not_assessed=102`; reconcile did not fabricate human assessment. |

The following require customer-controlled inputs and were deliberately not simulated: publishing the DNS TXT/HTTP proof on a domain the customer owns, confirming scan authorization/ROE, connecting Cloudflare/GitHub credentials, exercising personal and organization GitHub tokens against real accounts, launching an active scan, attaching customer evidence, and recording a human control assessment.

## Validation performed

- `tests/test_copy_lint.py`, `test_frontend_nav.py`, `test_theme_tokens.py`, `test_integrations_copy.py`: **35 passed**.
- `tests/test_vocabulary_lint.py`: **3 passed** after the navigation-copy correction.
- First 35 root test modules: **2,062 passed**.
- Second root test batch (excluding the packaging-manifest module): **348 passed, 1 skipped**.
- Backend reconciliation, asset ownership, and scan authorization modules: **85 passed** (one non-fatal HTTP response cleanup warning).
- New `backend/tests_api/test_framework_selection.py` plus dashboard-shape tests: **5 passed** (one deprecation warning from the test/runtime stack).
- TypeScript parser/transpilation check: **16 changed TS/TSX files passed syntax transpilation**.
- FastAPI application import: **371 routes** loaded; Alembic migrations completed against the ephemeral SQLite database; the API walkthrough above completed.

## Environment-blocked checks (not claimed as passing)

- `npm ci --ignore-scripts --no-audit --no-fund` could not finish because registry requests failed with `EAI_AGAIN` for `registry.npmjs.org`. The partial `node_modules` directory was not retained in the archive.
- Full `tsc --noEmit`, ESLint, Next.js build, and browser E2E could not run without the frontend packages. The TypeScript syntax transpilation is not a substitute for semantic type checking or a production build.
- `tests/test_packaging_manifest.py::test_required_runtime_modules_are_importable_here` fails in this environment because the declared modules `googleapiclient`, `google.auth`, `celery`, and `psycopg` are not installed. Installing them also failed because the Python package index was unreachable. The application API itself imported and ran with the available runtime modules.
- A full end-to-end browser walkthrough with real provider accounts and a customer-owned domain remains unverified for the reasons above. No provider check, domain verification, active scan, or human sign-off is claimed as completed.

## Reproduction commands

```bash
# Backend-focused regression coverage
python -m pytest backend/tests_api/test_framework_selection.py backend/tests_api/test_dashboard_shapes.py -q
python -m pytest backend/tests_api/test_reconcile.py backend/tests_api/test_asset_ownership.py backend/tests_api/test_scan_authorization.py -q

# Frontend validation once registry access is available
cd frontend
npm ci
npm run typecheck
npm run lint
npm run build
```


## Final billing UX hardening pass (27 November 2026)

### Schema and research

- Added `docs/design/BILLING_UX_SCHEMA.md`: end-to-end tenant and finance-operator journeys, status/action matrix, UI states, security invariants and release acceptance criteria.
- Added `docs/research/BILLING_UX_AND_B2B_SAAS_BENCHMARK.md`: product research from published Vanta and Drata billing/pricing/terms pages, Stripe billing guidance and portal documentation, OWASP file-upload guidance, and the Moroccan CGI invoice-particulars reference. Competitor behavior is distinguished from recommendations; tax conclusions are explicitly not claimed.

### Frontend implementation

- Rebuilt `frontend/components/billing/BankTransferBilling.tsx` as a responsive B2B billing workspace: visible three-step journey, primary virement-first order form, plan/term selector, HT/TTC estimate, legal billing details, bank remittance card, invoice history cards, clear payment states, receipt-upload dialog, cancellation confirmation and distinct finance operator queue.
- Removed card-brand marks and the inaccurate card-acceptance line from the bank-transfer flow. Purchase-order wording now explains that settlement is still by bank transfer.
- Added 15-digit customer ICE validation, local-date defaults, file-size feedback, localized EN/FR copy, retryable loading/error/empty states, rejection reason display and explicit “receipt is not settlement” language.
- Operator verification now requires a user confirmation that the transfer was matched against the bank statement; rejection is disabled until a reason is supplied.

### Backend consistency fix

- `/api/billing/bank-details` now reports `configured=true` only when all issuer legal and bank fields required by invoice issuance are present and the RIB is exactly 24 digits (spaces removed for validation). This prevents the UI from advertising billing readiness while invoice creation will fail closed.
- Invoice creation, proof upload, tenant isolation, superadmin review, audit/outbox transitions and manual subscription activation remain behind the existing API contracts.

### Verification after this pass

- Billing and related regression tests: **70 passed** across bank-transfer invoice lifecycle, operator billing, invoice requests, Stripe gating, billing event ledger and new UI/API contract checks.
- Focused billing subset before adding the UI contract checks: **67 passed**.
- Frontend static verification: **PASS** (402 imports checked; 4,491 message keys defined; 2,946 distinct `t()` keys referenced).
- Billing component TypeScript TSX transpilation: **0 syntax diagnostics**.
- Python compilation of the modified billing router: **PASS**.
- Full root suite: **2,287 passed, 1 skipped before stopping at the environment packaging check**; the sole observed failure is `test_required_runtime_modules_are_importable_here`, because `googleapiclient`, `google.auth`, `celery`, and `psycopg` are not installed in this environment. A second full run excluding that one test exceeded the execution window while running the slower remaining tests; it is not reported as a full-suite pass.
- Backend API suite collection is blocked by missing `celery` in `test_intel_worker.py` and `test_verify_ledgers_task.py`; a broader API-suite run excluding those two files exceeded the execution window.
- `tsc --noEmit`, ESLint and Next production build remain **unverified** because `frontend/node_modules` is absent and package-registry access was unavailable in the prior environment. Browser E2E with a deployed configured finance tenant remains unverified.

### Production release blockers remain

- Install the declared frontend dependencies in CI and pass `npm run typecheck`, `npm run lint`, and `npm run build`.
- Install all declared backend runtime extras and pass the complete backend suite.
- Run browser E2E against a deployed tenant with real configured issuer legal/bank data, durable object storage, SMTP and malware scanning.
- Have Moroccan accounting/legal counsel approve tax treatment, invoice particulars, numbering, exemptions, credit notes and contract/order-form terms.
- Verify live bank remittance and finance approval in the actual production bank environment.

**Verdict:** billing UX is materially improved and its focused backend regression checks pass. This remains a release candidate, not a fully certified production release, until the blockers above are closed.
