# KratoSsec v16 — Architecture Map

## Product architecture

```text
Public Web / Marketing ── Signup + Verify ── Secure Session / Auth Gate
           │                                    │
           └────────────────────────────────────┘
                                                ▼
                         Next.js App Router (EN / FR / AR funnel)
                   Dashboard · Controls · Evidence · Security · Morocco
                   Risks · Vendors · Personnel · Trust · Questionnaires
                                                │ same-origin API proxy
                                                ▼
                              FastAPI /api (tenant-scoped principal)
     ┌──────────────────┬────────────────────┬──────────────────────┐
     │ Compliance OS    │ GRC/Product        │ Security Intelligence │
     │ Registry/scoring │ Risks/vendors      │ Native Ka3kou3 scan   │
     │ Reconciliation   │ Personnel/policies │ CVE/KEV/EPSS          │
     │ Evidence         │ Trust/questionnaire│ Integrations/monitors │
     │ Morocco view     │ Billing/entitlement│ Finding/remediation   │
     └──────────────────┴────────────────────┴──────────────────────┘
                   │                 │                     │
                   ▼                 ▼                     ▼
              SQLAlchemy ORM   Object storage         Redis + workers
              PostgreSQL      evidence artifacts     jobs/cache/throttle
                   │                 │                     │
                   └──────── Audit chain + structured logs ──────────┘
```

## Trust boundaries

1. Browser to Next.js: secure session cookie, CSRF/origin protections, protected routes and server-side proxy.
2. Next.js to FastAPI: same-origin `/api/*` proxy; no frontend-held service credential.
3. Principal to tenant resources: `tenant_id` derived from authenticated principal; client lookups are tenant-scoped; cross-tenant lookups return not found.
4. Customer integrations: connector credentials are encrypted at rest, scoped and redacted from logs; native collectors are read-only by contract.
5. Security scanner: target must pass SSRF checks, tenant asset ownership proof and explicit written scope authorization before active checks.
6. Evidence: stream size/type checks, storage malware scanner policy, SHA-256 on ingest and verification on download.
7. Public Trust Center: explicit publishing and section visibility; secrets and individual control evidence are not exposed through public projections.
8. Regional compliance: market catalogue is metadata; `/morocco` reads a tenant-scoped canonical readiness projection and must not claim regulator approval.

## Canonical score flow

Framework YAML → selected workspace scope → applicability → automated observations + human assessment → reconciliation → readiness service → dashboard/controls/Morocco/report projections. The frontend must display source timestamps, applicable denominator, evidence/assessment coverage and unavailable states. Null or unassessed must never render as zero or a pass.

## Security intelligence flow

NVD publication bootstrap + NVD modified-time delta + CISA KEV + FIRST EPSS → CveStore (source timestamps/provenance) → CPE applicability matching against declared assets → exposures/findings → security dashboard and posture. EPSS and CVSS are separate signals. Missing upstream data remains unscored/awaiting enrichment; never infer score from KEV status alone.

## Regional layer

`compliance_os/mena.py` describes market maturity, framework assets, native/planned connectors and payment contract gates. `backend/app/regional_runtime.py` checks declared service locations. Declared locations are not proof of physical residency. R2 residency requires evidence from each provider and tested infrastructure enforcement.

## Runtime dependencies

FastAPI, SQLAlchemy/Alembic, PostgreSQL, Redis/Celery workers, Next.js, S3-compatible object storage, mail transport, malware scanner, telemetry, TLS reverse proxy. Production deployment, PostgreSQL 16, mail, object storage, scanner and backup restore require environment-specific validation.
