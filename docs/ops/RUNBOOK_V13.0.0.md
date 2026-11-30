# KratoSsec 13.0.0 — release operator runbook

## 1. Runtime prerequisites

- Python 3.11 or newer.
- Node.js 20.9 or newer (Next.js 16 runtime requirement).
- A production PostgreSQL database, Redis, HTTPS reverse proxy, SMTP provider, private malware-scanning service, and private object storage.
- Stable secrets from a secret manager: `COMPLIANCE_JWT_SECRET`, `COMPLIANCE_SECRET_KEY`, database credentials, Redis credentials, SMTP credentials and provider credentials. Never use `.credential_key` from a developer workspace.

## 2. Reproducible install and build

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt -r backend/requirements.txt -r requirements-dev.txt
cd frontend
npm ci
npm run typecheck
npm run lint
npm run build
cd ..
```

Do not substitute `npm install` or update the lockfile during a release build. Record the Node, npm, Python and pip versions and preserve the CI logs.

## 3. Release checks

```bash
PYTHONPATH=.:backend pytest -q tests/
PYTHONPATH=backend:. pytest -q backend/tests_api/
python scripts/verify_frontend_static.py
python scripts/build_release_v13.py
```

The packaging script creates `release/v130/kratossec-13.0.0.zip` and `release/v130/SHA256SUMS`. Verify the checksum in the release repository and keep the exact artifact immutable after approval.

## 4. Deployment order

1. Snapshot database and object storage; verify a restore to an isolated environment.
2. Verify production secret names and versions with a secret manager. Run the deployment validator before applying changes.
3. Run the one-shot migration job; wait for a successful terminal result. API and worker processes must not race schema migrations.
4. Start API, worker and scheduler only after migration success.
5. Start frontend and reverse proxy; verify TLS, CSP, HSTS, cookies, CORS and request-size limits.
6. Verify `/api/health`, readiness, dependency health, Redis throttling, SMTP delivery, malware scanner readiness, object storage policy and observability alert delivery.
7. Execute the release smoke script with two disposable tenants and confirm data isolation, no cross-tenant references and session revocation.
8. Enable customer access only after finance verifies bank-transfer beneficiary details and the legal/compliance owner records CNDP, subprocessor and transfer decisions.

## 5. Go / no-go evidence

Production remains NO-GO until the V13 release audit's §10 items are signed by engineering, operations, security, finance and the Moroccan privacy/compliance owner. A green local SQLite smoke is not evidence of PostgreSQL, live email, bank reconciliation, external scanner or cloud backup readiness.

## 6. Rollback

- Keep the previous V12 release artifact and its exact checksum immutable.
- A rollback is a code/image rollback plus a reviewed database compatibility plan; never assume a schema downgrade is safe.
- Disable new signup or billing changes if the corresponding path is unhealthy. Do not silently route Moroccan customers to card processing or represent an invoice as paid before finance reconciliation.
- Preserve audit events, payment requests, invoice records and evidence objects during rollback.
