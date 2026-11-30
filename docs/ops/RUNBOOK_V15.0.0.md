# KratoSsec 15.0.0 — Release and Operations Runbook

**Release state:** candidate only. Follow `RELEASE_AUDIT_V15.0.0.md`; do not enable paying-customer production traffic until every applicable gate is evidenced and signed off.

## 1. Runtime and account prerequisites

- Python 3.11+ and the exact dependency manifests in this repository.
- Node.js 20.9+ and npm; use `frontend/package-lock.json` with `npm ci`.
- PostgreSQL 16, Redis, a supported private object store, SMTP, malware scanning, HTTPS ingress, monitoring and backup/WAL archival.
- Separate production credentials in an external secret manager. Never copy `.credential_key` from a developer machine, archive or previous release.
- Provider-specific service accounts and least-privilege scopes for each connector actually enabled.
- Moroccan finance/legal approval for invoice terms, beneficiary details, tax configuration, CNDP workflows and the applicable cross-border processing posture.

## 2. Build and test from a clean checkout

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt -r backend/requirements.txt \
  -r backend/requirements-sso.txt -r backend/requirements-observability.txt \
  -r requirements-dev.txt

cd frontend
npm ci
npx tsc --noEmit
npm run lint
npm run build
cd ..

python -m compileall -q backend/app compliance_os tests backend/tests_api
python scripts/verify_frontend_static.py
# Run this database-backed surface module in its own process; it intentionally
# has a process-local SQLAlchemy engine and must not share test collection state.
pytest -q tests/ --ignore=tests/test_surfaces.py
pytest -q tests/test_surfaces.py
pytest -q backend/tests_api/
```

Run the PostgreSQL 16 migrations and API suite with the dedicated CI service; SQLite tests do not replace that gate. Run Docker/Compose, live smoke, two-tenant isolation, restore drills, SMTP, malware scanner, storage, queue/worker and alert-delivery tests before approval.

## 3. Build the distributable source archive

```bash
python scripts/build_release_v15.py
cd release/v150
sha256sum -c SHA256SUMS
unzip -t kratossec-15.0.0.zip
```

The packager excludes local keys, runtime state, dependency directories and private certificates; it reopens the ZIP and checks required paths, forbidden paths and credential-shaped content. Preserve the exact ZIP and checksum together. Do not modify an artifact after signing or approving it.

## 4. Regional data residency

For a deployment requiring Morocco residency, provision each service in the approved jurisdiction and map the infrastructure provider's actual resource outputs to the `COMPLIANCE_*_COUNTRY` variables in `.env.prod.example`. Set `COMPLIANCE_DATA_RESIDENCY_MODE=required` and `COMPLIANCE_DATA_RESIDENCY_COUNTRY=MA` only after the architecture owner has verified database, evidence, backup, log, queue, AI processing, email, support, analytics, edge/CDN, identity and payment-processing paths.

The application guard checks declarations for completeness and consistency. It does not inspect cloud control planes and does not prove physical residency, lawful transfer, subprocessor location or provider eligibility. Retain provider attestations, contracts, subprocessor registers, network paths and backup/restore evidence.

For non-Morocco deployments, select the country only after a country-specific legal, hosting, payment and support assessment. The market catalogue is not a country compliance certification.

## 5. Connector activation

Only the 13 entries identified as `native_read_only` in `/api/regional/integrations` are shipped through the existing monitor dispatcher. Enable a native connector only after establishing the provider account, least-privilege permissions, credential storage, live connection, expected collection, failure handling and evidence lineage.

Items under `planned_or_partner` are not functional connectors in this release. Do not configure customers to rely on them until a separate adapter is built, tested against a provider sandbox, documented and added to the dispatcher and CI contract suite.

Payment gateways and domestic schemes are commercial integrations, not simply API toggles. Before enabling CMI, HPS, Payzone, NAPS or any GCC/Egyptian rail, complete merchant onboarding, KYC, contracts, certified sandbox tests, signatures/webhook verification, reconciliation, refunds, settlement currency and finance sign-off. Moroccan bank-transfer/invoice/PO remains the available first-class B2B path; actual bank-statement reconciliation must be separately verified.

## 6. Morocco privacy and MENA legal workflow

The CNDP transfer-assessment endpoint is a checklist aid. It never grants authorisation and does not replace a counsel review, filing, approval or controller decision. Store the authoritative filing and decision records in the relevant customer process only after that workflow has been implemented and tested.

Other MENA country entries are intentionally labelled catalogue-reference-only or market-profile-only. Do not publish a country compliance claim until the relevant local counsel has reviewed the applicable laws, the framework mappings and the workflow acceptance tests.

## 7. Key rotation and rollback

The supplied v14 archive included a valid Fernet key file. If that key was present in any shared, backed-up or deployed environment, treat it as exposed: identify ciphertext encrypted under it, provision a new key in the secret manager, re-encrypt affected values under controlled access, validate decryption and integrations, roll the new key to API/workers, and revoke/destroy the old key only after recovery verification. Follow `KEY_ROTATION_AND_RELEASE_SECURITY.md`.

Rollback is a coordinated code/image and database compatibility decision. Preserve evidence, audit history, billing requests and financial records. Never mark an invoice as paid until finance confirms the settlement.
