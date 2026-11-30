# KratoSsec v12.0.0 — Azure + GitHub Student Developer Pack bring-up

This is a deployment runbook, not a promise that a student credit covers a production SaaS. Confirm current offer eligibility, Azure regional availability, service quotas, credit expiry and overage billing before creating resources.

## 1. Student Pack offer check (27 Nov 2026)

The public GitHub Student Developer Pack listing currently shows:

- Microsoft Azure: free access to 25+ services plus USD 100 credit for students aged 18+.
- Doppler: free Team subscription while actively enrolled.
- Testmail: free Essential plan while a student; it is an inbound email testing inbox/API, **not an SMTP relay**.
- Datadog: Pro account including 10 servers, free for 2 years.
- Name.com: select free domains across 25+ extensions, subject to the offer's restrictions.
- Namecheap: one-year `.me` registration and one SSL certificate for one year.
- `.TECH`: one standard `.TECH` domain free for one year.

The current public Pack listing did not show a Stripe or Sentry offer in the entries checked. Do not budget on either being free through the Pack. Stripe's country support is a separate eligibility issue: Morocco is not on Stripe's current list of countries for Stripe Payments. A Moroccan business should keep invoice/virement as the payment path unless it has a genuinely eligible legal entity and bank account in a supported country; do not misstate company location to open an account.

Official links:

- GitHub Student Pack: https://education.github.com/pack
- Azure for Students: https://azure.microsoft.com/free/students/
- Doppler: https://www.doppler.com/
- Testmail docs: https://testmail.app/docs/
- Datadog: https://www.datadoghq.com/
- Stripe country availability: https://stripe.com/global
- Stripe account in another country requirements: https://support.stripe.com/questions/requirements-to-open-a-stripe-account-in-another-country
- Sentry: https://sentry.io/
- Name.com: https://www.name.com/
- Namecheap: https://www.namecheap.com/
- `.TECH`: https://get.tech/

## 2. Azure account and resource prerequisites

1. Activate the Azure Student offer using the verified GitHub Education account. Confirm subscription ID and spending/credit status in Azure Portal.
2. Select an Azure region only after confirming customer contracts, Moroccan Law 09-08 transfer basis, GDPR transfer obligations where applicable, service availability, backup region and disaster-recovery requirements.
3. Install Azure CLI, Terraform >=1.9, Docker Engine/Compose plugin and `azcopy` on the deployment runner/VM.
4. Authenticate using Azure CLI locally or GitHub Actions OIDC in CI. Avoid long-lived service-principal secrets.
5. Configure a remote Terraform backend with state locking, encryption and restricted access before team/production use.

```bash
az login
az account set --subscription "$AZURE_SUBSCRIPTION_ID"
az account show --query '{subscription:id,tenant:tenantId,user:user.name}' -o table
```

## 3. Provision Azure infrastructure

```bash
cd infra/azure
cp terraform.tfvars.example terraform.tfvars
# Edit location, name prefix, subscription and SKU only after checking service availability.
export TF_VAR_subscription_id="$AZURE_SUBSCRIPTION_ID"
export TF_VAR_postgres_admin_password="$(doppler secrets get POSTGRES_ADMIN_PASSWORD --plain --project kratossec --config prd)"
terraform init
terraform fmt -check -recursive
terraform validate
terraform plan -out=tfplan
terraform apply tfplan
```

Do not commit `terraform.tfvars`, `tfplan`, `.terraform/`, state, or plan output. Terraform state contains the PostgreSQL administrator password even though no password is emitted as an output. Use an encrypted remote backend and strict state RBAC.

The module provisions a VNet, delegated PostgreSQL subnet, private endpoint subnet, NSG, PostgreSQL Flexible Server, Azure Managed Redis cluster/database, private Blob Storage container, Key Vault, user-assigned workload identity, and data-plane RBAC. Managed Redis is deployed via AzAPI because the older `azurerm_redis_cache` resource is the retiring Azure Cache for Redis service. Confirm current SKU/region support before apply.

**Redis application wiring:** Azure Managed Redis is dedicated to shared throttle counters; Celery continues to use the separate password-protected `redis-broker` container on the Azure VM. Terraform assigns the workload identity as a Redis user. Build the backend/worker image with the Azure extras and use the redis-py Entra token-refresh provider for the throttle client. The Redis access policy currently grants the identity the default policy on this isolated cache; do not share this instance with unrelated data. A custom command/key ACL is available only through a preview API and is not silently assumed to be production GA.

## 4. Doppler secret injection

Create Doppler project/configs `kratossec/dev`, `kratossec/stg`, `kratossec/prd`. Use separate credentials and never share production secrets with preview deployments. Put the Doppler service token in the host/CI secret store, not `.env.prod`, repository variables, logs or Terraform state.

Required application secrets include:

- `COMPLIANCE_JWT_SECRET` — fresh high-entropy signing secret.
- `COMPLIANCE_SECRET_KEY` — valid Fernet key; back it up securely and never rotate without a migration plan.
- `POSTGRES_PASSWORD` or a full private `DATABASE_URL`.
- `REDIS_PASSWORD` for the local Celery broker; `COMPLIANCE_THROTTLE_REDIS_URL` for Azure Managed Redis. Leave `REDIS_URL` unset unless you intentionally move the Celery broker.
- `COMPLIANCE_OUTBOUND_WEBHOOK_SECRET` — at least 32 random characters.
- `COMPLIANCE_SMTP_PASSWORD` for real outbound mail.
- `STRIPE_SECRET_KEY` and `STRIPE_WEBHOOK_SECRET` only if the merchant is eligible and live billing has been approved.
- `SENTRY_DSN`, `DD_API_KEY` only if the external monitoring accounts are enabled.

Doppler injects names consumed by the app:

```bash
doppler run --project kratossec --config prd -- python3 scripts/validate_deployment.py --env-file .env.prod
doppler run --project kratossec --config prd -- docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml config --quiet
```

The process environment takes precedence over `.env.prod`; `scripts/validate_deployment.py` merges both. `.env.prod` should contain only non-secret deployment facts or remain a blank template. Do not use `set -x` or print the resolved environment.

## 5. Azure Compose runtime or Docker VPS

For a VM attached to the VNet, inject private managed service URLs and use the Azure overlay:

```bash
# Set DATABASE_URL and COMPLIANCE_THROTTLE_REDIS_URL in Doppler.
# Keep REDIS_URL on the local redis-broker service; the managed cache is throttle-only.
# Also set INSTALL_AZURE_EXTRAS=1, AZURE_REDIS_ENTRA_ENABLED=true and AZURE_CLIENT_ID.
# Set AZURE_STORAGE_ACCOUNT_URL=https://<storage-account>.blob.core.windows.net and
# AZURE_STORAGE_CONTAINER=kratossec-evidence-backups for durable evidence/payment proofs.
# Set COMPLIANCE_THROTTLE_REDIS_URL=rediss://<managed-redis-host>:10000/0.
doppler run --project kratossec --config prd -- docker compose \
  --env-file .env.prod --profile local-infra -f docker-compose.prod.yml up -d --build
```

For a self-contained Docker Compose/VPS deployment, enable the local infrastructure profile:

```bash
docker compose --env-file .env.prod --profile local-infra \
  -f docker-compose.prod.yml config --quiet
docker compose --env-file .env.prod --profile local-infra \
  -f docker-compose.prod.yml up -d --build
```

Only Caddy publishes ports. Keep PostgreSQL and Redis on the internal network. Point the DNS A/AAAA record at the public edge before Caddy requests ACME TLS. Use a custom domain from Name.com, Namecheap or `.TECH` only after confirming renewal/transfer terms and setting authoritative DNS records. Set `PUBLIC_DOMAIN`, `COMPLIANCE_PUBLIC_ORIGIN`, `COMPLIANCE_PUBLIC_URL` and `ACME_EMAIL` to the actual host values.

## 6. Email, Testmail, webhooks

Production email is a hard deployment prerequisite, not an optional integration. Set `COMPLIANCE_SMTP_HOST`, `COMPLIANCE_SMTP_PORT`, `COMPLIANCE_SMTP_USER` and `COMPLIANCE_SMTP_PASSWORD` as a pair, `COMPLIANCE_SMTP_FROM`, `COMPLIANCE_SMTP_TIMEOUT`, and exactly one encrypted mode: STARTTLS (`587`, `TLS=true`, `SSL=false`) or implicit TLS (`465`, `TLS=false`, `SSL=true`). Set `COMPLIANCE_PUBLIC_URL=https://$PUBLIC_DOMAIN`; Compose refuses an empty SMTP host, sender or public URL, and API readiness rejects unsafe/inconsistent values. The mailer does not treat log output as successful production delivery. After deploy, register a staging account using a controlled mailbox, consume the verification link once, verify replay rejection, then sign in; readiness validates configuration but does not claim delivery.

Testmail receives messages at `<namespace>.<tag>@inbox.testmail.app`. Set `TESTMAIL_APIKEY` and `TESTMAIL_NAMESPACE`; configure a real SMTP relay (or staging SMTP sink) to send the message. From `/integrations`, use **Testmail inbox test** and inspect the tagged address in Testmail. Do not point production customer email at Testmail.

Outbound webhooks require `COMPLIANCE_OUTBOUND_WEBHOOK_SECRET` (>=32 characters). Headers:

- `X-Kratos-Timestamp`: Unix seconds.
- `X-Kratos-Signature`: `sha256=<hex>`.

The signed bytes are `timestamp + b'.' + raw_json_body`; the HMAC key is `HMAC-SHA256(root_secret, tenant_id)`. Receivers should reject stale timestamps (for example, older than five minutes), verify with constant-time comparison, and deduplicate by JSON `id`. DNS is revalidated and pinned at send time; redirects are not followed. Outbox retries use exponential backoff and dead-letter after eight failed attempts.

## 7. Stripe, Sentry and Datadog

- Stripe: use a separate Stripe sandbox for integration tests, never live keys. Confirm business-country eligibility first. Stripe's current global availability page does not list Morocco for Stripe Payments. Keep B2B invoice/virement active for Moroccan entities unless Stripe confirms a supported legal entity. A Student Pack listing is not evidence of Stripe account eligibility.
- Sentry: set `SENTRY_DSN`, `SENTRY_ENVIRONMENT`, `SENTRY_RELEASE` and a conservative `SENTRY_TRACES_SAMPLE_RATE`. PII collection is disabled by default. Ensure events do not include authorization headers, cookies, passwords, tokens or raw customer evidence.
- Datadog: set `DD_API_KEY`, `DD_SITE`, `DD_AGENT_HOST`, `DD_ENV` and `DD_SERVICE`. Install the Datadog Agent on the VM/cluster or use the approved Azure integration. Do not mount the Docker socket into the app container. Monitor API health, queue age, dead-letter count, DB saturation, Redis availability, backup age and TLS expiry.

## 8. Deployment gates and operator bootstrap

```bash
python3 scripts/validate_deployment.py --env-file .env.prod
# Must report zero production errors.
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml config --quiet
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml up -d --build
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml ps
```

After migrations and health checks:

```bash
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml exec backend \
  python -m compliance_os create-superadmin --email ops@YOUR_REAL_DOMAIN

docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml exec backend \
  python -m compliance_os activate-manual --tenant-slug REAL_CLIENT_SLUG \
  --plan starter --interval month --note 'Invoice REAL-REFERENCE; virement received'
```

## 9. Backups and restore drills

For local Compose PostgreSQL, `scripts/backup.sh` runs `pg_dump` inside the postgres service. For Azure-managed PostgreSQL, install matching `pg_dump`/`pg_restore` client tools on the backup host and inject `DATABASE_URL` through Doppler; the script uses the private endpoint directly. Both modes still archive credential state from the backend container and encrypt it with the operator-held backup key.

```bash
export BACKUP_ENCRYPTION_KEY_FILE=/secure/kratossec-backup-passphrase
chmod 600 "$BACKUP_ENCRYPTION_KEY_FILE"
doppler run --project kratossec --config prd -- ./scripts/backup.sh /srv/backups/kratossec
./scripts/restore-drill.sh /srv/backups/kratossec BACKUP_TIMESTAMP
```

To upload the verified artifacts to private Blob Storage using the VM managed identity:

```bash
export AZURE_STORAGE_ACCOUNT_URL=https://STORAGE_ACCOUNT.blob.core.windows.net
export AZURE_BACKUP_CONTAINER=kratossec-evidence-backups
./scripts/backup-to-azure.sh /srv/backups/kratossec
```

A non-destructive restore drill validates checksums, artifact pairing and key identity. A real restore must be rehearsed against an isolated database and isolated credential-state volume; never point the destructive restore command at the live production project.

## 10. Go-live acceptance checklist

- [ ] Legal entity identity and DPO fields verified; counsel approved applicable Loi 09-08 / GDPR transfer and processor documents.
- [ ] Hosting region and residency source recorded from the Azure control plane/contract.
- [ ] Terraform plan reviewed, state remote/encrypted, RBAC least-privilege.
- [ ] PostgreSQL/Redis private endpoints resolve from the app runtime; no public data-plane access.
- [ ] `terraform validate`, Compose config and deployment validator pass on the target host.
- [ ] Alembic migrations pass against PostgreSQL Flexible Server.
- [ ] Auth/session/tenant isolation smoke tests pass against the deployed build.
- [ ] SMTP verification and Testmail staging capture pass; SPF/DKIM/DMARC are configured for production sender domain.
- [ ] Webhook HMAC verification, retry, duplicate receiver handling and dead-letter alerting pass.
- [ ] Stripe sandbox passes only where account eligibility applies; live charging is separately approved.
- [ ] Sentry and Datadog report test events without leaking PII/secrets.
- [ ] Backup uploaded to private Blob, restore drill passes, off-region retention and RPO/RTO accepted.
- [ ] TLS issuance/renewal, DNS failover, worker/beat recovery and incident paging are tested.
