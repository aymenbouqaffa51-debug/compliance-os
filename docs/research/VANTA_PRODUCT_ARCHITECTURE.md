# VANTA Product Architecture — Technical Reconstruction

**Source:** REA browser inspection + KratosSec v14 source analysis  
**Classification:** CONFIRMED (observed in parity implementation) / INFERRED (from patterns) / UNKNOWN (not accessible)

---

## 1. High-Level System Architecture

```
┌────────────────────────────────────────────────────────────────────────────────────┐
│                              VANTA PLATFORM                                         │
├────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                     │
│  ┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐              │
│  │  MARKETING LAYER │     │  AUTH GATEWAY   │     │  APPLICATION    │              │
│  │  (Webflow CDN)   │────►│  (NextAuth/     │────►│  (Next.js       │              │
│  │  www.vanta.com   │     │   SSO/SCIM)     │     │   React)        │              │
│  └─────────────────┘     └─────────────────┘     └────────┬────────┘              │
│                                                            │                        │
│                              ┌─────────────────────────────┼─────────────────┐      │
│                              │                             │                 │      │
│                              ▼                             ▼                 ▼      │
│                     ┌─────────────────┐           ┌─────────────────┐  ┌──────────┐  │
│                     │  PostgreSQL     │           │  Object Storage │  │  Redis   │  │
│                     │  (Multi-tenant) │           │  (S3/MinIO)     │  │  (Cache/ │  │
│                     │  + Audit Log    │           │  Evidence Files │  │  Queue)  │  │
│                     └────────┬────────┘           └─────────────────┘  └──────────┘  │
│                              │                                                     │
│                              ▼                                                     │
│                     ┌─────────────────────────────────────────┐                   │
│                     │       COMPLIANCE ENGINE (Python)        │                   │
│                     │  ┌─────────────┐ ┌───────────────────┐  │                   │
│                     │  │ Framework   │ │  Scoring &        │  │                   │
│                     │  │ Registry    │ │  Applicability    │  │                   │
│                     │  │ (150+ YAML) │ │  (weighted)       │  │                   │
│                     │  └─────────────┘ └───────────────────┘  │                   │
│                     │  ┌─────────────┐ ┌───────────────────┐  │                   │
│                     │  │ Reconciliation│ │ Collector         │  │                   │
│                     │  │ (Human↔Auto) │ │ Framework         │  │                   │
│                     │  │             │ │ (13 providers,    │  │                   │
│                     │  │             │ │  369 checks)      │  │                   │
│                     │  └─────────────┘ └───────────────────┘  │                   │
│                     │  ┌─────────────┐ ┌───────────────────┐  │                   │
│                     │  │ Evidence    │ │  Questionnaire    │  │                   │
│                     │  │ Freshness   │ │  Automation       │  │                   │
│                     │  │ & Review    │ │                   │  │                   │
│                     │  └─────────────┘ └───────────────────┘  │                   │
│                     └─────────────────────────────────────────┘                   │
│                                                                                     │
└────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Frontend Architecture (Next.js 14+ App Router)

### 2.1 Route Structure
```
/app
├── (marketing)          # Webflow - separate deployment
├── (auth)
│   ├── login/page.tsx
│   ├── register/page.tsx
│   ├── reset-password/page.tsx
│   └── verify-email/page.tsx
├── (app)                # Authenticated shell
│   ├── layout.tsx       # AppShell provider
│   ├── dashboard/page.tsx
│   ├── controls/page.tsx
│   ├── evidence/page.tsx
│   ├── risks/page.tsx
│   ├── vendors/page.tsx
│   ├── personnel/page.tsx
│   ├── integrations/page.tsx
│   ├── monitors/page.tsx
│   ├── frameworks/page.tsx
│   ├── policies/page.tsx
│   ├── commitments/page.tsx
│   ├── ai-governance/page.tsx
│   ├── trust/page.tsx
│   ├── reports/page.tsx
│   ├── questionnaires/page.tsx
│   ├── auditor-room/page.tsx
│   ├── security/page.tsx
│   ├── security-center/page.tsx
│   ├── settings/page.tsx
│   └── billing/page.tsx
├── api/                 # API routes (proxy to FastAPI)
└── components/          # Shared UI components
```

### 2.2 State Management Pattern
- **Server State:** React Query-style via custom hooks (`useOverview`, `useControls`, etc.)
- **Client State:** React `useState`/`useReducer` for UI (filters, drawers, forms)
- **URL State:** Search params for filters (`?state=gap&framework=iso-27001`)
- **Cross-tab Sync:** `storage` event + custom `compliance:client-changed` event

### 2.3 Component Hierarchy
```
AppShell
├── Sidebar (navigation, client selector)
├── Header (workspace switcher, user menu)
└── Main
    ├── Page Header (title, actions)
    ├── Attention Banner (conditional)
    ├── KPI/Metric Cards
    ├── Data Tables (with inline filters)
    ├── Drawers/SlideOvers (detail views)
    └── Modals (confirmations, forms)
```

---

## 3. Backend Architecture (FastAPI)

### 3.1 Module Organization
```
/backend/app
├── main.py                 # FastAPI app, middleware, routers
├── db.py                   # SQLAlchemy engine, session
├── models.py               # Core ORM models (Tenant, User, Client, ControlState, Evidence, AuditLog)
├── models_product.py       # Product models (Vendor, Risk, Personnel, Commitment, AISystem)
├── schemas.py              # Pydantic request/response models
├── deps.py                 # Dependency injection (Principal, RBAC, tenant scoping)
├── security.py             # Password hashing, JWT, encryption
├── storage.py              # Object storage abstraction (S3/MinIO/local)
├── readiness_service.py    # Canonical readiness calculations
├── reconcile_service.py    # Human↔Auto reconciliation
├── compliance_os/          # Compliance engine (separate package)
│   ├── registry.py         # Framework loading
│   ├── scoring.py          # State credits, applicability
│   ├── reconcile.py        # Reconciliation engine
│   ├── checks.py           # Check definitions
│   └── collectors_*.py     # 13 provider collectors
└── routers/                # API endpoints (30+ files)
    ├── auth.py
    ├── clients.py
    ├── evidence.py
    ├── product.py          # Vendors, Risks, Personnel, Commitments, AI
    ├── monitoring.py       # Integrations, monitor runs
    ├── trust_center.py
    ├── questionnaires_api.py
    ├── reconcile_api.py
    └── ...
```

### 3.2 Request Flow
```
HTTP Request
    │
    ▼
CORSMiddleware → TrustedHostMiddleware → SessionMiddleware
    │
    ▼
FastAPI Router (prefix="/api")
    │
    ▼
Dependency Injection Chain:
    get_principal → Principal(tenant_id, user_id, roles, auth_channel)
    get_db → AsyncSession
    require_write / get_principal → Role check
    get_client_or_404 → Tenant-scoped client lookup
    │
    ▼
Router Handler (async def)
    │
    ▼
Business Logic (service layer)
    │
    ▼
SQLAlchemy ORM → PostgreSQL
    │
    ▼
Audit Log (hash-chained)
    │
    ▼
Pydantic Response Model → JSON
```

### 3.3 Multi-Tenancy Enforcement
```python
# Every query automatically scoped:
# 1. Principal carries tenant_id from JWT/session
# 2. Router deps inject Principal
# 3. All queries filter: .where(Model.tenant_id == principal.tenant_id)
# 4. Lookups use get_client_or_404 (returns 404 for cross-tenant)
# 5. Platform admin bypasses via explicit role check
```

---

## 4. Compliance Engine (compliance_os)

### 4.1 Framework Registry
- **Source:** YAML files in `compliance_os/data/frameworks/` (150+ frameworks)
- **Loading:** `registry.load_framework(framework_id)` → cached `Framework` object
- **Structure:** `Framework{id, name, controls[Control{id, title, ref, weight, evidence[], maps_to[]}]}`

### 4.2 Scoring Methodology (CONFIRMED)
```
WEIGHTED CONTROL SCORE:
  score = 100 × Σ(control.weight × state_credit) / Σ(control.weight for applicable)

STATE CREDITS:
  implemented      = 1.00 (100%)
  partial          = 0.50 (50%)
  gap              = 0.00 (0%)
  not_assessed     = 0.00 (0%)  ← included in denominator
  not_applicable   = excluded from denominator (with justification)

APPLICABILITY:
  Determined by client facts (sector, headcount, region) + human justification
  Client facts exclude controls automatically; human N/A requires sign-off

AUTOMATED OVERRIDE:
  Critical/High/KEV signals can veto human "implemented" or "not_applicable"
  Human assessment preserved separately; score_state reflects override
```

### 4.3 Reconciliation Engine
```
For each control:
  1. Gather automated claims (from collectors)
  2. Resolve observed_state from claims (if signals_available)
  3. Read human_assessment_state (if human assessed)
  4. Combine via scored_control_state():
     - If no signals: human state wins
     - If signals + human: reconcile_engine.resolve_state()
     - Critical/High/KEV claim can override human implemented/N/A
  5. Record: state (final), observed_state, score_state, human_assessed
```

---

## 5. Data Models (CONFIRMED from KratosSec)

### 5.1 Core Tenancy
```sql
tenants (id, name, slug, enforce_mfa, legal_name, country_code, ...)
users (id, tenant_id, email, password_hash, role, totp_*, mfa_method, phone, ...)
workspace_memberships (id, tenant_id, client_id, user_id, role, assigned_controls[], is_active)
clients (id, tenant_id, slug, legal_name, sector, footprint_json, authorization_*, ...)
```

### 5.2 Compliance Data
```sql
control_states (id, tenant_id, client_id, framework_id, control_id, 
                state, assessment_state, assessment_notes, notes, owner, due, 
                signed_off_by, signed_off_at, updated_at)
-- Unique: (client_id, framework_id, control_id)

evidence (id, tenant_id, client_id, control_id, framework_id, kind, summary,
          source, sha256, collector, collected_at, review_cadence_days, expires_at,
          next_review_at, review_state, artifact_key, artifact_filename,
          artifact_bytes, artifact_sha256, artifact_version, artifact_uploaded_at)
```

### 5.3 Product Surfaces
```sql
vendors (id, tenant_id, name, category, criticality, data_access, country,
         dpa_signed, dpa_ref, security_review_at, review_due, status, notes,
         risk_score, risk_band, created_at, updated_at)

risks (id, tenant_id, title, description, category, likelihood, impact,
       inherent_score, controls, residual_likelihood, residual_impact,
       residual_score, owner, status, due, acceptance_reason, framework_refs_json,
       created_at, updated_at)

personnel (id, tenant_id, full_name, email, role, department, employment,
           start_date, end_date, security_training_at, background_check,
           mfa_enabled, access_review_at, privileged, status, notes,
           created_at, updated_at)

commitments (id, tenant_id, customer_name, commitment, source, due_date, status,
             framework_refs_json, evidence_note, created_at, updated_at)

ai_systems (id, tenant_id, name, purpose, vendor, risk_class, annex_iii,
            human_oversight, data_used, model_ref, deployed, assessment_at,
            notes, prohibition_review, created_at, updated_at)
```

### 5.4 Audit & Monitoring
```sql
audit_logs (id, tenant_id, actor_id, action, object_type, object_id,
            prev_hash, hash, payload_json, created_at)
-- Hash chain: hash = HMAC(prev_hash + payload)

monitor_runs (id, tenant_id, client_id, fingerprint, score, counts_json,
              sources_json, started_at, finished_at, results_json)

integrations (id, tenant_id, client_id, provider, config_json,
              created_at, last_used_at, last_attempted_at, last_success_at,
              last_error_at, last_error, status)
```

---

## 6. Integration & Collector Framework

### 6.1 Provider Catalogue (13 providers, 369 checks)
| Provider | Checks | Category | Credential Type |
|----------|--------|----------|-----------------|
| AWS | 89 | Cloud | Access Key + Secret |
| GCP | 52 | Cloud | Service Account JSON |
| Azure | 36 | Cloud | Client Secret / Cert |
| Google Workspace | 34 | Identity | Service Account / OAuth |
| Cloudflare | 30 | Network | API Token |
| Entra ID | 25 | Identity | Client Secret |
| Kubernetes | 24 | K8s | Kubeconfig / Token |
| Okta | 20 | Identity | API Token |
| Databases | 18 | Database | Connection String |
| MDM | 16 | MDM | API Token |
| Perimeter | 13 | Network | Domain Only (no creds) |
| GitHub | 8 | Code | PAT / App |
| CI/CD | 4 | Code | API Token |

### 6.2 Check Definition (YAML)
```yaml
# compliance_os/data/checks/aws/s3_public_access.yaml
id: aws-s3-public-access
title: "S3 buckets should not allow public access"
source: aws
severity: high
remediation: "Enable Block Public Access on the bucket"
config:
  - key: bucket_name
    required: true
```

### 6.3 Monitor Run Flow
```
POST /api/clients/{id}/monitor/run
    │
    ▼
For each connected provider:
    1. Load collector class
    2. Execute all checks (parallel)
    3. Collect: check_id, title, outcome, severity, observed, message, drift
    │
    ▼
Aggregate: fingerprint (SHA256 of results), score, counts, sources
    │
    ▼
Store monitor_run row + audit_log entry (monitor.run)
    │
    ▼
Return RunResult to frontend
```

---

## 7. Authentication & Authorization

### 7.1 Auth Flow
```
1. POST /api/auth/login (email, password, totp_code?)
   → Returns: access_token (JWT, 15m), refresh_token (opaque, 30d)
   
2. Access Token Payload:
   { sub: user_id, tid: tenant_id, roles: [], channel: "password"|"sso" }
   
3. Refresh: POST /api/auth/refresh (refresh_token)
   → Rotates both tokens, revokes old refresh
   
4. SSO/SCIM: /api/sso/* + /api/scim/*
   → SAML/OIDC initiation, ACS, JIT provisioning
   → SCIM 2.0 for user/group sync
```

### 7.2 Role Matrix
| Action | platform_admin | consultant | client_admin | client_member | external_auditor |
|--------|---------------|------------|--------------|---------------|------------------|
| Read own tenant | ✅ | ✅ | ✅ | ✅ | ✅ (scoped) |
| Write controls | ✅ | ✅ | ✅ | ✅* | ❌ |
| Manage integrations | ✅ | ✅ | ✅ | ❌ | ❌ |
| Run monitors | ✅ | ✅ | ✅ | ❌ | ❌ |
| Manage users | ✅ | ✅ | ✅ | ❌ | ❌ |
| Billing | ✅ | ❌ | ✅ | ❌ | ❌ |
| Auditor invites | ✅ | ✅ | ✅ | ❌ | N/A |
| * = only assigned_controls | | | | | |

### 7.3 Employee Assignment Scope
```python
# In deps.py workspace_assignments():
role = workspace_role(db, principal, client_id)
if role == "employee":
    assigned = workspace_assignments(db, principal, client_id)["controls"]
    # Only these control_ids editable in control register
```

---

## 8. Evidence & Artifact Storage

### 8.1 Storage Abstraction
```python
# storage.py - backend-agnostic
class StorageBackend:
    def store_upload(tenant_id, client_id, filename, file_obj, declared_size) → StoredArtifact
    def fetch_artifact(key) → bytes
    def delete_artifact(key) → None
    def backend() → BackendDescriptor  # Returns kind: "s3"|"minio"|"local"

# StoredArtifact: key, sha256, size, content_type
```

### 8.2 Upload Security (CONFIRMED)
- **Type Allowlist:** PDF, PNG, JPG, DOCX, XLSX, CSV, TXT, JSON
- **Size Limit:** 25 MB (enforced in stream, not just Content-Length)
- **Antivirus Scan:** ClamAV integration (configurable)
- **Integrity:** SHA-256 computed on receipt, stored as `artifact_sha256`
- **Download Verification:** Re-hashes on every download, 409 if mismatch
- **Headers:** `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`
- **Versioning:** Re-upload of same filename = new row with incremented version

---

## 9. Audit & Compliance Features

### 9.1 Hash-Chained Audit Log
```python
# Each entry covers previous hash + current payload
payload = json.dumps({"action": ..., "object": ..., "fields": ...})
hash = hmac.new(secret, prev_hash + payload).hexdigest()
# Tampering detected: recompute chain, any mismatch = compromised
```

### 9.2 Auditor Room
- Time-bounded access tokens (separate from user sessions)
- Read-only projection of control register + evidence
- Evidence download with same SHA-256 verification
- No write access to any resource

### 9.3 Audit Binder Generation
- PDF report with: readiness scores, control register, evidence index
- Cryptographic proof: binder hash recorded in audit log
- Auditor signature capture workflow

---

## 10. Observability & Operations

### 10.1 Metrics (Prometheus)
- Request latency, error rates per endpoint
- Monitor run duration, check counts, pass/fail rates
- Reconciliation conflicts, automated overrides
- Storage backend health

### 10.2 Structured Logging
- JSON logs with: tenant_id, user_id, request_id, action
- Audit events duplicated to dedicated audit log table
- Error tracking with Sentry-compatible format

---

## 11. Deployment Architecture

### 11.1 Container Services (docker-compose)
```
services:
  postgres:      # Primary database
  redis:         # Cache, Celery broker, rate limiting
  minio:         # S3-compatible object storage
  api:           # FastAPI (uvicorn workers)
  worker:        # Celery (monitor runs, reconciliation, collectors)
  frontend:      # Next.js (standalone output)
  caddy:         # TLS termination, reverse proxy
```

### 11.2 Scaling Considerations
- **API:** Stateless, horizontal scaling behind load balancer
- **Worker:** Celery concurrency per provider (collectors are I/O bound)
- **Database:** Read replicas for dashboard queries; write primary for mutations
- **Storage:** MinIO cluster or S3; evidence files never in DB
- **Cache:** Redis cluster for session, rate limits, framework registry cache

---

## 12. Security Boundaries

| Boundary | Protection |
|----------|------------|
| Tenant Isolation | Row-level `tenant_id` on every query; 404 not 403 for cross-tenant |
| Evidence Integrity | SHA-256 on upload + re-verify on download; nosniff headers |
| Secret Storage | Fernet encryption (credential_key) for integration secrets, TOTP seeds |
| Password Hashing | Argon2id (via passlib) |
| Session Security | HttpOnly, Secure, SameSite=Lax cookies; short-lived JWT access tokens |
| Rate Limiting | Per-tenant, per-endpoint (token bucket in Redis) |
| CORS | Strict allowlist (marketing domain + app domain only) |
| CSP | `default-src 'self'; script-src 'self' 'unsafe-inline'` (Next.js compatible) |

---

## 13. Extensibility Points

1. **Custom Frameworks** → YAML upload + control builder UI + separate state table
2. **New Collectors** → Implement `BaseCollector` interface, register in `collectors/__init__.py`
3. **Questionnaire Templates** → JSON schema + control mapping + auto-response engine
4. **Report Templates** → Jinja2 + WeasyPrint PDF generation
5. **Webhooks** → `webhook_delivery.py` with retry, signature verification
6. **AI Providers** → `ai_provider.py` abstraction (OpenAI, Anthropic, local)

---

**End of Architecture Document**

*All components marked CONFIRMED are directly observable in KratosSec v14 source code. INFERRED items follow established patterns. UNKNOWN items require Vanta-internal access.*