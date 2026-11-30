# KratoSsec infrastructure

Two supported deployment profiles share the same application image and environment contract:

- **Azure production:** `infra/azure/` provisions a private VNet, delegated PostgreSQL subnet, private DNS, PostgreSQL Flexible Server, Azure Managed Redis (Redis Enterprise resource API), Blob Storage, Key Vault, a user-assigned workload identity, and narrowly scoped data-plane RBAC. The Terraform stack intentionally does not deploy the application runtime; use the existing Docker image in an Azure Container Apps/VM deployment selected by the operator, or retain Compose on a VM.
- **Docker Compose / VPS:** `docker-compose.prod.yml` + `Caddyfile.prod` run PostgreSQL, Redis broker/cache, API, worker, beat, frontend and Caddy locally. Do not set Azure-only variables for this profile.

## Azure prerequisites

Terraform 1.17.2, AzureRM 5.15.0, AzAPI 2.14.0, Random 3.9.1, Azure CLI authenticated to the target subscription, and permission to create resource groups, networking, PostgreSQL, Redis Enterprise, Key Vault, Storage and role assignments. Use a remote Terraform backend with state locking and encryption before team/production use. Never commit state or `.tfvars` containing secrets.

```bash
cd infra/azure
cp terraform.tfvars.example terraform.tfvars
# Set a globally unique storage account name and an approved Azure region.
cp backend.hcl.example backend.hcl
# Bootstrap the remote state storage account/container first (see below).
terraform init -backend-config=backend.hcl
terraform fmt -check -recursive
terraform validate
terraform plan -out=tfplan
terraform apply tfplan
```

The Managed Redis resource is provisioned using Microsoft's `Microsoft.Cache/redisEnterprise` ARM resource via AzAPI because the older AzureRM Redis cache resource represents the retiring Azure Cache for Redis service. The database child resource and a user-assigned managed-identity access-policy assignment are provisioned. The cache is dedicated to rate-limit counters; Celery uses the separate password-protected `redis-broker` service on the Compose host. Build Azure Compose images with `INSTALL_AZURE_EXTRAS=1`, set `AZURE_REDIS_ENTRA_ENABLED=true`, `AZURE_CLIENT_ID` to the Terraform workload identity client ID, and `COMPLIANCE_THROTTLE_REDIS_URL=rediss://<managed-redis-host>:10000/0`. The optional `redis-entraid` provider handles token acquisition/refresh. Do not reuse this cache for Celery or unrelated application data without revisiting its access policy and capacity.

## Identity and secrets

Terraform creates a user-assigned identity and grants it `Storage Blob Data Contributor` on the backup/evidence container scope and `Key Vault Secrets User` on the vault. The identity is an integration primitive: assign it to the actual Azure runtime (Container Apps, VM or AKS) and configure the runtime to inject secrets. Terraform does not create a client secret or place passwords in outputs/state. PostgreSQL credentials are generated outside Terraform and supplied at deploy time. For strongest security, migrate PostgreSQL and Redis authentication to Entra workload identity before disabling passwords.

## Doppler

Use Doppler to inject the same `.env.prod` variable names into the deployment process; do not store `DOPPLER_TOKEN` in `.env.prod` or Terraform state:

```bash
doppler secrets download --project kratossec --config prd --format env --no-file > /dev/null
# Preferred runtime pattern (token is supplied by CI/host secret store):
doppler run --project kratossec --config prd -- docker compose --profile local-infra -f docker-compose.prod.yml up -d
```

The Doppler CLI injects environment values into the child process. `scripts/validate_deployment.py` reads `os.environ` as well as the explicit env file; do not print `env`, `docker compose config` output, or secret-bearing process environments into CI logs.

## Local and VPS

```bash
cp .env.prod.example .env.prod
chmod 600 .env.prod
# Populate every required value from real company/hosting records.
python3 scripts/validate_deployment.py --env-file .env.prod
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml config --quiet
docker compose --env-file .env.prod --profile local-infra -f docker-compose.prod.yml up -d --build
```

For Azure Blob-backed evidence and invoice receipts, set `AZURE_STORAGE_ACCOUNT_URL=https://<storage-account>.blob.core.windows.net`, `AZURE_STORAGE_CONTAINER=kratossec-evidence-backups` (the private container provisioned by this stack), `AZURE_CLIENT_ID` to the user-assigned identity client id, and build with `INSTALL_AZURE_EXTRAS=1`. The backend uses `DefaultAzureCredential` and the `Storage Blob Data Contributor` assignment scoped to that container; do not enable shared account keys or public container access. The Azure extras include `azure-storage-blob` and `azure-identity`. For Azure, use the same app environment variables but point `DATABASE_URL`, `REDIS_URL`, and `COMPLIANCE_THROTTLE_REDIS_URL` at the private managed service endpoints. Keep all data-plane endpoints private. For the Azure VM profile, set `DATABASE_URL` to private PostgreSQL and `COMPLIANCE_THROTTLE_REDIS_URL` to the private Managed Redis TLS endpoint; leave `REDIS_URL` unset so Celery continues to use the local `redis-broker` container. Set `AZURE_REDIS_ENTRA_ENABLED=true`, `INSTALL_AZURE_EXTRAS=1` and `AZURE_CLIENT_ID` for the workload identity. A public Caddy edge or Azure Front Door/Application Gateway is the only internet-facing component.

## Operations

See `docs/ops/STUDENT-PACK-AZURE-GO-LIVE.md` for Student Pack setup, email sandbox/production, Stripe, Sentry, Datadog, domains, backups and restore drills. Student offers and cloud prices change; re-check the linked official offer pages before relying on them.

### Remote Terraform state bootstrap

Create a dedicated state resource group, storage account and private blob container before `terraform init`. Enable blob versioning and soft-delete, deny public access, require TLS 1.2, and grant only the deployment identity `Storage Blob Data Contributor` on the state container. Restrict the storage firewall/private endpoint to the deployment network. Example bootstrap (choose globally unique names and an approved region):

```bash
az group create -n rg-kratossec-tfstate -l YOUR_APPROVED_REGION
az storage account create -g rg-kratossec-tfstate -n YOUR_UNIQUE_STATE_ACCOUNT \
  -l YOUR_APPROVED_REGION --sku Standard_ZRS --kind StorageV2 \
  --min-tls-version TLS1_2 --allow-blob-public-access false \
  --https-only true --allow-shared-key-access false
az storage container create --account-name YOUR_UNIQUE_STATE_ACCOUNT \
  --name tfstate --auth-mode login
```

After bootstrap, create `backend.hcl` from `backend.hcl.example` with the real account name and run `terraform init -backend-config=backend.hcl`. State is sensitive even when Terraform outputs are not; use private networking, RBAC, soft-delete and storage versioning.


### Public edge trust and long-running API operations

The production bridge assigns Caddy the static address `CADDY_INTERNAL_IP` inside `COMPOSE_NETWORK_SUBNET`; Uvicorn trusts forwarded headers only from that address. The defaults are `172.29.250.10` and `172.29.250.0/24`. If the subnet overlaps a host, VPN or Docker route, change both values together and rerun `python scripts/validate_deployment.py --env-file .env.prod`. Caddy's API upstream uses a 660-second response-header timeout, matching the scanner's 600-second maximum plus 60 seconds for persistence/serialization; Uvicorn uses a 75-second keep-alive and a 690-second graceful-shutdown budget, while Docker allows a 12-minute stop window. The API route is proxied directly by Caddy in production, so the Next.js development proxy timeout is not the production edge timeout.

Production signup requires `COMPLIANCE_PUBLIC_URL` to be an HTTPS origin matching `PUBLIC_DOMAIN`, plus a real encrypted SMTP relay and sender. `docker-compose.prod.yml` deliberately refuses to render when these values are blank.

Compose does not automatically forward every value from `.env.prod` into containers. `docker-compose.prod.yml` therefore declares the backend's issuer, bank-transfer, VAT/FX, billing-provider, hosting-region and optional Stripe settings explicitly. The Next.js container receives only the public company/legal identity fields used by its `server-only` legal identity module; bank account details and all SMTP, Stripe, JWT and encryption secrets remain backend-only. `/legal` is force-dynamic so those values are read at request time rather than baked into the image during `next build`.

The CI pipeline includes a separate PostgreSQL 16 service job: it applies Alembic migrations and executes the API/RBAC/security tests with `KRATOS_TEST_PG_URL`. A local SQLite pass is not a substitute for the result of that PostgreSQL CI job.
