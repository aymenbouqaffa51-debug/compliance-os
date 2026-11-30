# KratoSsec v12.0.0 production operations runbook

This runbook describes the repository's Docker Compose + Caddy deployment. It does not
claim a production deployment has been executed from this source workspace. Run the
commands on the target host after reviewing the security, legal, and hosting inputs below.

## 1. Prerequisites

- A supported Linux host with Docker Engine and the Docker Compose v2 plugin.
- A DNS A/AAAA record for `PUBLIC_DOMAIN` pointing to this host.
- TCP 80 and 443 (and UDP 443 for HTTP/3, optional) reachable from the internet.
- A verified PostgreSQL backup destination and an off-host copy of the encrypted
  credential-state backup.
- A provider contract/control-plane record proving the hosting provider, region, and
  country. Do not infer a region from a default.

Check tool availability:

```bash
docker version
docker compose version
python3 --version
```

## 2. Configure production values

Run from the repository root:

```bash
cp .env.prod.example .env.prod
chmod 600 .env.prod
python3 -c 'import secrets; print("COMPLIANCE_JWT_SECRET=" + secrets.token_urlsafe(48))'
python3 -c 'import base64,os; print("COMPLIANCE_SECRET_KEY=" + base64.urlsafe_b64encode(os.urandom(32)).decode())'
python3 -c 'import secrets; print("POSTGRES_PASSWORD=" + secrets.token_urlsafe(36)); print("REDIS_PASSWORD=" + secrets.token_urlsafe(36))'
```

Paste newly generated values into `.env.prod`; do not reuse them between environments.
Set `PUBLIC_DOMAIN`, `ACME_EMAIL`, and every required legal identity field from the
company's official records. `HOSTING_PROVIDER` is required. `HOSTING_REGION` may remain
blank until confirmed; if it is set, also set `HOSTING_REGION_SOURCE`,
`HOSTING_REGION_CONFIRMED_BY`, and `HOSTING_REGION_CONFIRMED_AT`. Set
`LEGAL_REVIEW_APPROVED=true` only after counsel has reviewed the public legal disclosures.

The Stripe values are optional for invoice/virement-first B2B operation. Configure
`STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_LIVE_READY`, and
`COMPLIANCE_PUBLIC_ORIGIN` only after the live Stripe account, payment method, supported
settlement currency, and webhook endpoint have been confirmed.

## 3. Validate before starting

The deployment validator reads both `KRATOSSEC_DEPLOY_*` and the exact `COMPANY_*`,
`PUBLISHER_*`, `DPO_EMAIL`, and `HOSTING_*` names consumed by the application.

```bash
python3 scripts/validate_deployment.py --env-file .env.prod
# Review Compose interpolation and dependency graph without starting containers:
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml config --quiet
```

A production validation error is a hard stop. A warning that the region is unconfirmed is
acceptable only while the region is genuinely unknown; it must not be filled with a guessed
cloud region. `--staging` is for non-public staging only and is not a production waiver.

## 4. Build and start

```bash
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml build --pull
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml up -d --build
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml ps
```

The `migrate` one-shot service must complete before API, worker, and beat start. The API,
worker, and beat depend on both Redis instances: `redis-broker` is the durable Celery broker
and `redis-cache` stores shared throttle counters. Beat is intentionally one replica.

Inspect startup and migration evidence:

```bash
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml logs --no-color --tail=200 migrate backend worker beat frontend caddy
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml exec backend alembic current
```

## 5. Health and smoke checks

`/api/health/livez` is public liveness for container/orchestrator probes. Readiness is
intentionally authenticated; do not publish database/Redis details through a public
`/api/health/readyz` endpoint.

```bash
curl -fsS https://"$(grep '^PUBLIC_DOMAIN=' .env.prod | cut -d= -f2-)"/api/health/livez
```

Sign in through the application, then use an authenticated browser session to request
`/api/health/readyz`. Confirm a normal tenant can see only its own workspace and evidence,
that an unassigned regular member/auditor is denied, and that logout revokes the session.
Exercise registration throttling, webhook replay protection (using Stripe test mode),
notification delivery/retry, a small approved read-only scan against an owned test asset,
and Trust Center request/approval/download audit events before production traffic.

## 6. Create an operator and activate the first B2B tenant

Create the platform superadmin interactively. The CLI prompts for a password; do not pass
it on the command line or put it in shell history:

```bash
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml exec backend \
  python -m compliance_os create-superadmin --email ops@your-company.example
```

For a signed B2B invoice or bank-transfer (`virement`) contract, activate the already
created tenant explicitly and record the payment/contract reference in the note:

```bash
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml exec backend \
  python -m compliance_os activate-manual --tenant-slug CLIENT_SLUG \
  --plan starter --interval month --note 'Invoice INV-2026-001; virement received'
```

Use the real tenant slug, plan, interval, and evidence; the example reference above is not
a payment record. Confirm the tenant's plan, expiry, and audit trail in the operator UI.

## 7. Backups and restore drills

The backup script requires an operator-held encryption key for the credential-state archive.
Store the key separately from the backup bucket and restrict permissions:

```bash
umask 077
install -m 600 /dev/null /secure/kratossec-backup-passphrase
# Populate this file from an approved secret manager; do not commit it.
export BACKUP_ENCRYPTION_KEY_FILE=/secure/kratossec-backup-passphrase
export POSTGRES_USER=kratossec POSTGRES_DB=kratossec
./scripts/backup.sh /srv/backups/kratossec
```

Copy the dump, encrypted state archive, and manifest off-host. Periodically run a restore
drill on an isolated environment, never against the production database:

```bash
export BACKUP_ENCRYPTION_KEY_FILE=/secure/kratossec-backup-passphrase
export POSTGRES_USER=kratossec POSTGRES_DB=kratossec
BACKUP_TIMESTAMP=20261127T120000Z  # Replace with the timestamp in the manifest filename.
./scripts/restore-drill.sh /srv/backups/kratossec "$BACKUP_TIMESTAMP"
```

The drill above is non-destructive and verifies artifact checksums, archive readability,
credential-state decryption, and key identity. It does not restore into a database. To prove
recovery, provision an isolated Compose project with a separate database and credential-state
volume, set `COMPOSE_PROJECT_NAME` and `COMPOSE_ENV_FILE` to that isolated target, and only
then run:

```bash
./scripts/restore.sh /srv/backups/kratossec "$BACKUP_TIMESTAMP" --yes
```

`restore.sh` is destructive to the database and credential-state volume of the selected
Compose project. Never aim it at the production project for a drill; verify the isolated
project, environment file, backup timestamp, and restore target before using `--yes`.

## 8. Updates and rollback

1. Take and verify a backup before schema changes.
2. Verify the release ZIP against `release/v120/SHA256SUMS`.
3. Review migration downgrade/forward compatibility; do not assume an older app can read a
   newer schema.
4. Deploy the new image/source, inspect `migrate` completion, then inspect API/worker/beat
   logs and health checks.
5. Roll back application images only when the schema is compatible. Otherwise restore the
   paired database + credential-state backup in an isolated recovery procedure.

```bash
sha256sum -c release/v120/SHA256SUMS
```

## 9. Incident and access controls

- Rotate `COMPLIANCE_JWT_SECRET` to revoke all sessions after a suspected token compromise.
- Rotate `COMPLIANCE_SECRET_KEY` only with a tested credential re-encryption/migration plan;
  changing it alone makes previously encrypted integration values unreadable.
- Restrict Docker access, backup-key access, provider-console access, and log access.
- Preserve UTC timestamps and the audit ledger when exporting evidence for an incident.
- For suspected personal-data exposure, preserve facts and consult Moroccan privacy counsel
  on Law 09-08/CNDP duties and any applicable EU/contractual obligations. Do not rely on this
  runbook as legal advice.
