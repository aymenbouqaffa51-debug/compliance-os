# Infrastructure Audit — v16

## Supported deployment components

The source architecture expects a TLS reverse proxy, Next.js frontend, FastAPI backend, PostgreSQL, Redis for cache/throttling/broker, worker/scheduler, S3-compatible object storage, SMTP, malware scanning and observability. Docker Compose and Terraform/IaC are present in the project history; configuration must be reviewed against the exact target environment.

## Production topology requirements

- Separate staging and production accounts/networks, least-privileged service identities and pinned container images.
- Private PostgreSQL and Redis, TLS/mTLS where supported, no public database or object store.
- Durable encrypted object storage with lifecycle/retention and versioning.
- Worker isolation and quotas for scans, large evidence, feed sync and PDF jobs.
- SMTP domain authentication (SPF/DKIM/DMARC), bounce/complaint handling and delivery monitoring.
- Central logs, metrics, tracing and paging; logs must redact secrets and sensitive evidence.
- Encrypted backups in a separately controlled failure domain; recurring restore tests.
- Region declaration and provider evidence for DB, object storage, backups, logs, queues, support, email, AI, analytics, identity, CDN/edge and payment providers.

## Open gates

Docker and Terraform were unavailable in this build environment; no real deployment, DNS/TLS cutover, WAF policy, autoscaling, secret manager, PostgreSQL 16 cluster, restore drill or Moroccan data-location proof was executed. `COMPLIANCE_REGION_REQUIRED` can validate configured declarations but cannot prove physical location.
