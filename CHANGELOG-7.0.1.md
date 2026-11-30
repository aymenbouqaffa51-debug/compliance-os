# KratoSsec 7.0.1-enterprise

Released 2026-11-24. Supersedes 7.0.0.

This release is about three things a buyer notices before they read a single
feature: **it builds**, **it looks and behaves like an enterprise product**, and
**the commercial path is honest**. It also closes a class of export and archive
attack that a compliance platform is unusually exposed to, because its whole job
is to hand third parties spreadsheets and ZIPs built from customer-authored text.

---

## 1. Release hygiene and CI

**Build blockers removed.** `npm run build` now exits `0` with zero warnings.

- `IconX` was imported by `app/templates/page.tsx` but never exported from
  `components/ui/Icons.tsx`. Added, alongside `IconXCircle`. It is a separate
  export from `IconClose` on purpose: call sites speak in intent, and a single
  shared name would force one of them to import a glyph named after the wrong
  concept.
- `components/ApprovalWorkflow.tsx` compared its approval state against
  `"not_started"`, a value the API never stores, so TypeScript correctly reported
  the comparison as having no overlap. The fix widens the type deliberately:
  `PersistedApprovalState` is what the API returns, `ApprovalState` adds the
  `not_started` sentinel for "this object has no approval history". Because a
  const narrows from its initialiser even when annotated, the value is read
  through `currentApprovalState()`, which keeps the declared union intact at
  every render site.

**Version synchronised to 7.0.1** across every surface that must agree:
`frontend/package.json`, `frontend/package-lock.json` (both the root and the
`packages[""]` entry), `pyproject.toml`, `backend/app/main.py` (`/api/health` and
the OpenAPI version), `README.md`, the executive report header, and the assertion
in `tests/test_version_metadata.py`.

**CI hardened.** The previous pipeline could not fail on the things it claimed to
check:

- `pip-audit ... || true` swallowed every result, so a known-vulnerable dependency
  merged green. Now `pip-audit --strict --desc` runs against both requirement sets
  and fails the build; `--strict` also fails when a dependency cannot be
  collected, so an unreachable index no longer looks like "no vulnerabilities".
- `npm ci || npm install` silently fell back to a resolver run when the lockfile
  disagreed with `package.json`. Now `npm ci` is the contract, followed by
  `npx tsc --noEmit` and `npm run build`, and `npm audit --omit=dev
  --audit-level=high` gates high/critical production advisories.
- The backend job ran exactly one file (`test_api.py`), leaving RBAC, billing,
  exports and audit-chain integrity unguarded. It now runs the full
  `backend/tests_api/` suite, plus a second explicitly-ordered run of the RBAC,
  API and workspace modules to catch ordering dependence.
- Added a `release-gate` job that depends on all four, and a `concurrency` group
  so a superseded run cannot report on a newer commit.

**Catalogue category vocabulary unified.** Three places disagreed about which
`category` values are legal: the shipped YAML used ten (including `cloud`,
`software`, `industrial`, `healthcare`), `tests/test_catalogue.py` allowed six,
and `custom_frameworks.py` accepted a third list. A framework could therefore be
valid to the UI, invalid to the test, and unexpressable through the API. New
`compliance_os/framework_categories.py` is the single declaration; the test
imports it instead of restating it.

---

## 2. Interface

**Application shell.** Navigation is grouped into five scannable sections —
`COMMAND`, `COMPLIANCE ENGINE`, `GOVERNANCE & RISK`, `ATTACK SURFACE`,
`WORKSPACE` — replacing a flat list of fourteen destinations. The topbar carries
a refined active-client pill, a workspace RBAC role badge (`Admin`, `Manager`,
`Auditor`, `Employee`), and an alerts indicator fed by real evidence-expiry and
KEV data rather than a decorative count.

**Language switcher is EN/FR only**, and selecting `EN` cannot leak French: the
dictionary type makes a missing French key a compile error, and the copy-lint test
scans for hardcoded prose that would bypass the dictionary.

**`/frameworks` rebuilt.** The page previously opened a 946-row cross-framework
matrix above a 126-card vertical dump. Now:

- the overlap matrix is a collapsed summary card showing Active Frameworks,
  Shared Mappings, Open Gaps and Evidence Reuse Groups, expandable on demand and
  scoped by default to the active client's assessed frameworks, with a
  "Show All 44 Curated Frameworks" override and a pair search;
- a four-figure KPI strip (`126` catalogue entries, `44` curated control sets,
  `82` reference standards, `19` Morocco & regional) derived from the data;
- segmented tabs, region pills, a category dropdown and instant search, composing;
- 12 cards per page with Previous / Page X of Y / Next;
- **curated** cards show a real readiness bar and "Inspect Controls →";
  **reference-only** cards never render a misleading `0%` and instead read
  "Informational Reference · No Assessment Controls" with "View Details →";
- the orphaned "Not Connected / Awaiting Source" footer is gone.

**`/dashboard` is a readiness command center**: a hero strip carrying overall
readiness, active frameworks assessed, open critical/high gaps, evidence expiring
soon and active CISA KEV exposures, a working **Export Executive Report** button
wired to the real HTML report endpoint (with the 403 path explained rather than
clickable), actionable alert banners deep-linking to the fix, per-framework
readiness breakdown, recent monitor status, and deliberate empty states for a
brand-new workspace. The three-way distinction between applicable, excluded and
unassessed is preserved: collapsing excluded into gaps is the most common way a
readiness percentage becomes dishonest.

**Registers unified.** Policies, Vendors, Risk Register, Questionnaires,
Commitments, AI Governance, Threat Intel and Security Testing now share one table
header convention, one status-badge scale, one slide-over/modal accessibility
contract and one accessible toast system.

**Accessibility (WCAG 2.2 AA).** Visible `:focus-visible` rings on every
interactive element touched; `role="dialog"` + `aria-modal` + `aria-labelledby`
on modals and drawers with focus moved in and returned on close; `aria-pressed`
on segmented controls; `aria-expanded`/`aria-controls` on disclosure toggles;
`role="progressbar"` (or textual equivalent) on readiness bars; accessible names
on every icon-only button; responsive layouts from mobile through wide desktop.

---

## 3. Commercial billing

Stripe checkout stays honest and gated. It now requires an explicit
`STRIPE_LIVE_READY` opt-in **in addition to** `STRIPE_SECRET_KEY`, so a present
key is not treated as consent to charge a card, and a user is never redirected to
a checkout that would fail.

Replacing the dead-end is a real commercial path:

- **`invoice_requests` table** (`backend/app/models.py`) with Alembic migration:
  `id`, `tenant_id`, `requested_by_user_id`, `contact_email`, `company_name`,
  `plan_tier` (`starter`/`growth`/`enterprise`), `deployment_model`
  (`hosted_saas`/`self_hosted`), `billing_cycle` (`monthly`/`annual`), `notes`,
  `status` (`pending_review`/`invoiced`/`active`/`declined`), `created_at`.
- **`POST /api/billing/invoice-requests`** and
  **`GET /api/billing/invoice-requests`**, restricted to tenant admins. The tenant
  and requesting user are taken from the authenticated principal, never from the
  body; the list endpoint can only ever return the caller's own tenant. Every
  accepted request appends to the SHA-256 tamper-evident audit chain.
- **`/billing`** is an executive three-tier page (Starter, Growth, Enterprise)
  with a Hosted SaaS / Self-Hosted Enterprise toggle, a feature comparison matrix,
  a current-plan status card with metered-vs-unmetered usage, a **Request Invoice
  / Activate Plan** modal, and a live **Billing Request History** table.

---

## 4. Security

**Export and archive hardening.** A compliance platform's exports are opened in
Excel and unzipped on a reviewer's laptop, built from text a customer typed. Both
are now treated as hostile to the receiving desktop software:

- **Formula injection** — any *string* cell beginning `=`, `+`, `-`, `@`, tab or
  carriage return is prefixed with `'`, across CSV and XLSX writers, so
  `=HYPERLINK("http://attacker","click")` opens as text. Genuine numeric types are
  untouched: a negative number is not an injection, and only a string starting
  with `-` is prefixed.
- **Archive path traversal** — member names that are absolute, contain a `..`
  segment, or normalise outside the archive root are rejected before the archive
  is written, so extracting an audit package cannot write outside the chosen
  directory.

**RBAC and isolation re-verified by test.** `auditor` and `employee` cannot mutate
billing, workspace membership or approval sign-offs, and cross-tenant access
returns 404/403 rather than data.

**Demo seeding.** `scripts/seed_demo.py --reset` seeds a coherent
`Northwind Security SAS` workspace — active frameworks with control states,
passing and failing checks, CVE/KEV items with EPSS, policies and
their acknowledgements, risks, vendors, personnel, commitments, AI systems and
audit events — and sets `totp_enabled=0` with an empty secret on
`demo@kratossec.example` (`demo-password-1234`) on every run, so an evaluator who
hardened the workspace earlier is not locked out of the demo.

---

## 5. Documentation

`SETUP.md` rewritten for this release: the 126-entry catalogue broken down as 44
curated control sets (865 controls) and 82 reference-only entries, PostgreSQL via
**psycopg 3** (`postgresql+psycopg://`, not `+psycopg2`), explicit Celery **worker
and beat** invocation, the full environment-variable reference, the export-safety
guarantees, the two-layer access-control model, and the demo credentials.

---

## Upgrade notes

- Run `alembic upgrade head` (from `backend/`) to create `invoice_requests`.
- If you scripted against `STRIPE_SECRET_KEY` alone, add `STRIPE_LIVE_READY=1` to
  enable real checkout; without it the product routes to invoice requests.
- `frontend/package.json` and the lockfile are now version `7.0.1`; run `npm ci`.

## Verification

| Gate | Result |
|---|---|
| `cd frontend && npm run build` | exit `0`, 22 routes, no warnings |
| `npx tsc --noEmit` | clean |
| `pytest tests/` | 2300+ passed |
| `pytest backend/tests_api/` | 596+ passed |
