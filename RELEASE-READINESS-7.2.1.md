# KratoSsec Compliance OS 7.2.1 — Release Readiness

## Verdict

**Not yet cleared for production launch.** The source contains substantial production-oriented functionality and the focused catalogue/design tests pass, but required environment and end-to-end validations could not be completed in this offline review environment. Do not treat this report as a deployment approval.

## Catalogue snapshot

Counts are derived from the packaged source catalogue and its public facts implementation:

- Framework records: 200
- Curated assessments: 64
- Reference entries: 136
- Mapped controls: 1,054
- Technical-check provider packs: 13
- Technical checks: 369
- Vulnerability templates: 102

Reference entries are metadata/library material and should not be represented as readiness-scored assessments.

## Changes included

- Light-first enterprise workspace with saved dark-mode support.
- Solid neutral surfaces, hairline borders, restrained elevation and compact table treatment.
- Removed the sign-in ambient gradient and brand glow; removed the marketing header glass class.
- Shared public catalogue facts remain the source for marketing and sign-in catalogue metrics.
- Corrected theme tests and the release packager's version contract.
- Kept logo assets and self-hosted WOFF2 fonts in the release package.

## Test evidence

- `PYTHONPATH=. pytest -q tests/`: **2,796 passed, 3 skipped, 1 failed**. The single failure is the environment dependency assertion: `googleapiclient`, `google.auth`, `celery` and `psycopg` are absent from this review runtime. These packages are declared by the project; this environment did not install them.
- Focused catalogue, vocabulary, version and theme tests: **1,048 passed**.
- Production deployment assertions: **19 passed** when the SQLAlchemy dialect-resolution test was excluded. The excluded test could not import `psycopg` in this runtime; it must pass in the production dependency image.
- Selected security-center, SSO, trust and scan-authorization API tests exceeded the 120-second review limit. The run printed over 90 passing cases before timeout, but no complete summary was obtained; this is not counted as a passing suite.
- Frontend static verification: **pass** (291 imports checked; 3,686 message keys defined; all referenced `t()` keys defined after adding the missing EN/FR `mk.bento.ledger.linkedRecord` key). This is not a TypeScript compile.
- Frontend production build: **not run**. The archive has no `node_modules`; remote package installation was not performed.
- Docker/Compose validation: **not run**. Docker is unavailable in this review runtime.
- Browser visual review and full WCAG 2.2 AA review: **not run**.

## Launch gates

1. Install the pinned backend dependencies in the actual production image and pass the complete backend/API suites, including the PostgreSQL dialect test.
2. Run `npm ci` in a controlled build environment and pass `next build`, lint and strict TypeScript checks.
3. Validate `docker compose --profile local-infra -f docker-compose.prod.yml config`, start the complete stack, run readiness checks, and exercise backup/restore against a disposable database.
4. Run end-to-end tests for registration, MFA, tenant isolation, RBAC, invitation acceptance, payment/webhook handling, connector credential encryption, scan authorization, public trust requests and exports.
5. Complete browser visual QA at desktop/tablet/mobile breakpoints and keyboard/screen-reader checks; confirm EN/FR parity.
6. Conduct an independent security review, verify secrets and production environment configuration, and test incident recovery and monitoring.

## Packaging

The release archive excludes `.credential_key`, real `.env` files, databases, logs, caches, virtual environments, `node_modules`, `.next` and Git history. It preserves brand assets, migrations, tests, framework YAML and local WOFF2 fonts. The SHA-256 is supplied in the external release checksum file because including an archive's own digest inside itself would be circular.
