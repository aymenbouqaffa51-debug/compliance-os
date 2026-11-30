# VANTA API Observations — Observable Contracts

**Source:** KratosSec v14 FastAPI routers (parity implementation) + REA network inspection  
**Classification:** CONFIRMED (in parity code) / INFERRED (from patterns) / UNKNOWN (not observable)

---

## 1. API Design Principles

### 1.1 RESTful Conventions
- **Base Path:** `/api` (all endpoints)
- **Versioning:** None observed (single version)
- **Content-Type:** `application/json` (requests/responses), `multipart/form-data` (uploads)
- **Authentication:** Bearer token (JWT access token) + refresh token rotation
- **Tenant Scoping:** Implicit via `principal.tenant_id` from JWT — never in URL

### 1.2 Response Patterns

**Success (200/201):**
```json
{
  "id": "abc123",
  "field": "value",
  "nested": { "key": "value" }
}
```

**List Response:**
```json
[
  { "id": "1", ... },
  { "id": "2", ... }
]
```

**Error (4xx/5xx):**
```json
{
  "detail": "Human-readable error message explaining the failure and required action"
}
```

### 1.3 Pagination
- **Query:** `?limit=50&offset=0` (max 2000 for control register)
- **No cursor pagination** — offset-based only
- **No Link headers** — client tracks offset

---

## 2. Authentication API

### 2.1 Login
```http
POST /api/auth/login
Content-Type: application/json

{
  "email": "user@company.com",
  "password": "secret",
  "totp_code": "123456"  // optional, required if MFA enrolled
}
```

**Response (200):**
```json
{
  "access_token": "eyJ...",      // JWT, 15 min expiry
  "refresh_token": "opaque...",  // Opaque, 30 day expiry
  "token_type": "bearer",
  "expires_in": 900,
  "user": {
    "id": "user_id",
    "email": "user@company.com",
    "role": "client_admin",
    "tenant_id": "tenant_id",
    "mfa_enabled": true,
    "mfa_method": "totp"
  }
}
```

### 2.2 Token Refresh
```http
POST /api/auth/refresh
Content-Type: application/json

{
  "refresh_token": "opaque..."
}
```

**Response (200):** Same as login (new token pair, old refresh revoked)

### 2.3 Registration (New Tenant)
```http
POST /api/auth/register
Content-Type: application/json

{
  "email": "admin@newco.com",
  "password": "secret",
  "tenant_name": "NewCo",
  "tenant_slug": "newco",
  "legal_name": "NewCo Inc.",
  "country_code": "US",
  "company_size": "51-200",
  "industry": "technology",
  "target_frameworks": ["soc2", "iso-27001-2022"]
}
```

### 2.4 Current User
```http
GET /api/auth/me
Authorization: Bearer <access_token>
```

**Response (200):**
```json
{
  "id": "user_id",
  "email": "user@company.com",
  "first_name": "Jane",
  "last_name": "Doe",
  "role": "client_admin",
  "tenant_id": "tenant_id",
  "tenant_name": "NewCo",
  "mfa_enabled": true,
  "mfa_method": "totp",
  "avatar_path": "",
  "department": "Security",
  "job_title": "Compliance Lead",
  "locale": "en",
  "timezone": "UTC"
}
```

---

## 3. Workspace (Client) API

### 3.1 List Workspaces
```http
GET /api/clients
Authorization: Bearer <access_token>
```

**Response (200):**
```json
[
  {
    "id": "client_id_1",
    "slug": "newco-prod",
    "legal_name": "NewCo Inc.",
    "sector": "technology",
    "created_at": "2024-01-15T10:30:00Z"
  },
  {
    "id": "client_id_2",
    "slug": "newco-staging",
    "legal_name": "NewCo Inc. (Staging)",
    "sector": "technology",
    "created_at": "2024-06-01T14:00:00Z"
  }
]
```

### 3.2 Create Workspace
```http
POST /api/clients
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "slug": "newco-eu",
  "legal_name": "NewCo EU GmbH",
  "sector": "technology",
  "headcount": "100",
  "country_code": "DE",
  "target_frameworks": ["gdpr", "iso-27001-2022"]
}
```

### 3.3 Readiness Projection (Most Complex Endpoint)
```http
GET /api/clients/{client_id}/readiness
Authorization: Bearer <access_token>
```

**Response (200) — Full structure:**
```json
{
  "client_id": "client_id",
  "calculated_at": "2024-12-15T10:30:00Z",
  "overall_pct": 72.5,
  "score_available": true,
  "verdict": "in_progress",
  "score_basis": "weighted_controls_v1",
  "score_methodology": {
    "version": "weighted_controls_v1",
    "formula": "100 * sum(control.weight * state_credit) / sum(control.weight for applicable non-excluded controls)",
    "state_credit": {
      "implemented": 1.0,
      "partial": 0.5,
      "gap": 0.0,
      "not_assessed": 0.0,
      "not_applicable": 0.0
    },
    "not_applicable": "excluded_from_denominator_with_reason_and_human_signoff_actor_timestamp_or_client_fact",
    "unassessed": "included_in_denominator_with_zero_credit_even_when_automated_signals_exist",
    "automated_override": "a critical_high_offensive_or_kev_observation_may_veto_a_conflicting_signed_implemented_or_not_applicable_assessment; the human assessment remains stored separately"
  },
  "weight_applicable": 1250.75,
  "weight_earned": 906.5,
  "score_numerator_weight": 906.5,
  "score_denominator_weight": 1250.75,
  "scope_total_weight": 1420.25,
  "weight_excluded": 169.5,
  "weight_excluded_by_source": {
    "client_facts": 120.25,
    "human_justified": 49.25
  },
  "not_applicable_by_source": {
    "client_facts": 45,
    "human_justified": 12
  },
  "weight_by_state": {
    "implemented": 620.25,
    "partial": 180.0,
    "gap": 210.0,
    "not_assessed": 140.5,
    "not_applicable": 169.5
  },
  "assessed_weight": 800.25,
  "assessment_weight_coverage_pct": 64.0,
  "applicable_controls": 342,
  "scope_controls": 487,
  "assessment_coverage_pct": 70.1,
  "totals": {
    "implemented": 156,
    "partial": 42,
    "gap": 68,
    "not_assessed": 54,
    "not_applicable": 57
  },
  "observed_totals": {
    "implemented": 140,
    "partial": 35,
    "gap": 75,
    "not_assessed": 200,
    "not_applicable": 37
  },
  "automated_observations": 289,
  "automated_signal_count": 412,
  "signals_available": true,
  "automated_overrides": 3,
  "assessment_conflicts": 5,
  "human_justified_exclusions": 12,
  "open_gaps": 68,
  "assessed": 266,
  "denominator": 342,
  "human_signed_off": 198,
  "awaiting_human_review": 68,
  "evidence_count": 892,
  "controls_with_evidence": 234,
  "evidence_with_files": 567,
  "evidence_by_review_state": {
    "current": 612,
    "due_soon": 89,
    "overdue": 45,
    "expired": 23,
    "flagged": 12
  },
  "scope_source": "catalogue",
  "scope_is_legacy": false,
  "catalogue_framework_count": 3,
  "frameworks": [
    {
      "framework_id": "iso-27001-2022",
      "name": "ISO 27001:2022",
      "total": 114,
      "applicable": 98,
      "observed_by_state": {
        "implemented": 45,
        "partial": 12,
        "gap": 18,
        "not_assessed": 42,
        "not_applicable": 19
      },
      "automated_observations": 89,
      "automated_signal_count": 134,
      "signals_available": true,
      "automated_overrides": 1,
      "assessment_conflicts": 2,
      "human_justified_exclusions": 5,
      "score_pct": 68.2,
      "score_available": true,
      "verdict": "in_progress",
      "implemented": 45,
      "partial": 12,
      "gap": 18,
      "not_assessed": 42,
      "not_applicable": 19,
      "assessed": 75,
      "assessment_coverage_pct": 76.5,
      "human_signed_off": 62,
      "awaiting_human_review": 13,
      "weight_applicable": 485.5,
      "weight_earned": 331.25,
      "score_numerator_weight": 331.25,
      "score_denominator_weight": 485.5,
      "scope_total_weight": 545.0,
      "score_methodology": { ... },
      "weight_by_state": { ... },
      "weight_excluded": 59.5,
      "weight_excluded_by_source": { "client_facts": 42.0, "human_justified": 17.5 },
      "not_applicable_by_source": { "client_facts": 14, "human_justified": 5 },
      "assessed_weight": 331.25,
      "assessment_weight_coverage_pct": 68.2,
      "evidence_count": 312,
      "controls_with_evidence": 89,
      "evidence_with_files": 198,
      "evidence_by_review_state": {
        "current": 201,
        "due_soon": 34,
        "overdue": 18,
        "expired": 9,
        "flagged": 5
      }
    }
    // ... more frameworks
  ]
}
```

### 3.4 Control Register
```http
GET /api/clients/{client_id}/controls?limit=2000
Authorization: Bearer <access_token>
```

**Response (200):**
```json
[
  {
    "framework_id": "iso-27001-2022",
    "control_id": "access-control-1",
    "title": "Access Control Policy",
    "ref": "A.5.1",
    "theme": "Access Control",
    "objective": "To limit access to information and information processing facilities",
    "guidance": "An access control policy should be established, documented and reviewed...",
    "evidence_expected": ["Access control policy document", "Access review records"],
    "maps_to": ["soc2-cc6.1", "gdpr-art32"],
    "weight": 1.5,
    "state": "implemented",
    "observed_state": "implemented",
    "score_state": "implemented",
    "human_assessed": true,
    "signals_available": true,
    "notes": "Policy approved by CISO on 2024-01-15",
    "owner": "jane@newco.com",
    "due": "",
    "signed_off_by": "jane@newco.com",
    "signed_off_at": "2024-01-15T10:00:00Z",
    "updated_at": "2024-01-15T10:00:00Z",
    "evidence_count": 3,
    "applies": true,
    "reason": "",
    "not_applicable": false,
    "why": "AWS IAM policies enforce least privilege. No public S3 buckets detected.",
    "source": "aws",
    "source_ref": "iam-policy-check",
    "severity": "",
    "signals": [
      {
        "source": "aws",
        "ref": "iam-least-privilege",
        "direction": "confirming",
        "severity": "info",
        "detail": "All IAM policies scoped to specific resources"
      }
    ],
    "signals_count": 3,
    "signals_truncated": false
  }
  // ... more controls
]
```

### 3.5 Update Control State (Human Assessment)
```http
PUT /api/clients/{client_id}/frameworks/{framework_id}/controls/{control_id}
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "state": "implemented",
  "notes": "Policy reviewed and approved",
  "owner": "jane@newco.com",
  "due": "2025-01-15"
}
```

**Response (200):** Updated control state object

### 3.6 Evidence Upload
```http
POST /api/clients/{client_id}/evidence/upload
Authorization: Bearer <access_token>
Content-Type: multipart/form-data

file: <binary> (max 25MB)
control_id: "access-control-1"           # optional
framework_id: "iso-27001-2022"           # optional (both or neither)
kind: "policy"                            # policy|procedure|screenshot|report|certificate|artifact
summary: "Access control policy v2.1"
```

**Response (201):**
```json
{
  "id": "evidence_id",
  "client_id": "client_id",
  "framework_id": "iso-27001-2022",
  "control_id": "access-control-1",
  "filename": "access-control-policy.pdf",
  "bytes": 245760,
  "content_type": "application/pdf",
  "sha256": "a1b2c3d4e5f6...",
  "version": 1,
  "storage_backend": "minio"
}
```

### 3.7 Evidence Download (Integrity Verified)
```http
GET /api/clients/{client_id}/evidence/{evidence_id}/download
Authorization: Bearer <access_token>
```

**Response (200):** Binary file with headers:
```
Content-Disposition: attachment; filename="access-control-policy.pdf"; filename*=UTF-8''access-control-policy.pdf
X-Content-Type-Options: nosniff
Content-Length: 245760
X-Content-SHA256: a1b2c3d4e5f6...
Content-Type: application/pdf
```

**Error (409):** If stored file hash ≠ recorded hash
```json
{ "detail": "the stored file does not match its recorded checksum; refusing to serve it" }
```

### 3.8 Evidence Alerts (Overdue/Expiring)
```http
GET /api/clients/{client_id}/evidence/alerts
Authorization: Bearer <access_token>
```

**Response (200):**
```json
{
  "count": 12,
  "alerts": [
    {
      "control_id": "access-control-1",
      "summary": "Access control policy v2.1",
      "review_state": "overdue",
      "framework_id": "iso-27001-2022",
      "next_review_at": "2024-11-15T00:00:00Z",
      "expires_at": "2024-12-15T00:00:00Z"
    }
  ]
}
```

---

## 4. Framework Catalogue API

### 4.1 List All Frameworks
```http
GET /api/frameworks
Authorization: Bearer <access_token>
```

**Response (200):**
```json
[
  {
    "id": "iso-27001-2022",
    "name": "ISO 27001:2022",
    "version": "2022",
    "description": "Information security management systems",
    "control_count": 114,
    "categories": ["information-security", "management-system"]
  },
  {
    "id": "soc2-tsc",
    "name": "SOC 2 (Trust Services Criteria)",
    "version": "2017",
    "description": "Trust Services Criteria for Security, Availability, Confidentiality, Processing Integrity, Privacy",
    "control_count": 64,
    "categories": ["security", "availability", "confidentiality"]
  }
  // ... 150+ frameworks
]
```

### 4.2 Framework Definition
```http
GET /api/frameworks/{framework_id}
Authorization: Bearer <access_token>
```

**Response (200):**
```json
{
  "id": "iso-27001-2022",
  "name": "ISO 27001:2022",
  "version": "2022",
  "controls": [
    {
      "id": "access-control-1",
      "title": "Access Control Policy",
      "ref": "A.5.1",
      "theme": "Access Control",
      "objective": "To limit access to information...",
      "guidance": "An access control policy should be established...",
      "evidence": ["Access control policy document", "Access review records"],
      "maps_to": ["soc2-cc6.1", "gdpr-art32"],
      "weight": 1.5
    }
    // ... all controls
  ]
}
```

---

## 5. Integrations & Monitoring API

### 5.1 Integration Catalogue
```http
GET /api/integrations?client_id={client_id}
Authorization: Bearer <access_token>
```

**Response (200):**
```json
{
  "providers": [
    {
      "id": "aws",
      "name": "AWS",
      "category": "cloud",
      "check_count": 89,
      "value": "Continuous monitoring of 89 AWS security controls...",
      "permissions": "ReadOnlyAccess policy with specific permissions...",
      "config_template": {
        "access_key_id": "",
        "secret_access_key": "",
        "regions": ["us-east-1", "eu-west-1"],
        "role_arn": ""
      },
      "config_env": "AWS_",
      "collector_available": true,
      "connected": true,
      "last_used_at": "2024-12-14T10:00:00Z",
      "last_attempted_at": "2024-12-14T10:00:00Z",
      "last_success_at": "2024-12-14T10:00:00Z",
      "last_error_at": null,
      "last_error": "",
      "config": { "regions": ["us-east-1"], "role_arn": "arn:aws:iam::..." },
      "status": "healthy"
    }
    // ... 12 more providers
  ],
  "total_check_count": 369,
  "categories": ["cloud", "identity", "code", "kubernetes", "mdm", "database", "network", "cicd"],
  "writable": ["aws", "gcp", "azure", "google_workspace", "cloudflare", "entra", "kubernetes", "okta", "database", "mdm", "github", "cicd"],
  "client_id": "client_id"
}
```

### 5.2 Connected Integrations (Per Client)
```http
GET /api/clients/{client_id}/integrations
Authorization: Bearer <access_token>
```

**Response (200):**
```json
[
  {
    "provider": "aws",
    "config": { "regions": ["us-east-1"], "role_arn": "arn:aws:iam::123456789:role/VantaReader" },
    "created_at": "2024-01-15T10:00:00Z",
    "last_used_at": "2024-12-14T10:00:00Z",
    "last_attempted_at": "2024-12-14T10:00:00Z",
    "last_success_at": "2024-12-14T10:00:00Z",
    "last_error_at": null,
    "last_error": ""
  },
  {
    "provider": "google_workspace",
    "config": { "service_account_key": "{...}", "domain": "newco.com" },
    "created_at": "2024-01-15T10:30:00Z",
    "last_used_at": "2024-12-14T10:00:00Z",
    "last_attempted_at": "2024-12-14T10:00:00Z",
    "last_success_at": "2024-12-14T10:00:00Z",
    "last_error_at": null,
    "last_error": ""
  }
]
```

### 5.3 Connect Provider
```http
POST /api/clients/{client_id}/integrations
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "provider": "aws",
  "secret": "arn:aws:iam::123456789:role/VantaReader",  // or actual secret
  "config": { "regions": ["us-east-1", "eu-west-1"], "role_arn": "arn:aws:iam::123456789:role/VantaReader" }
}
```

### 5.4 Run Monitor Cycle
```http
POST /api/clients/{client_id}/monitor/run
Authorization: Bearer <access_token>
```

**Response (200):**
```json
{
  "fingerprint": "a1b2c3d4e5f6...",  // SHA256 of all results
  "score": 87.3,
  "counts": {
    "PASS": 298,
    "FAIL": 12,
    "ERROR": 3,
    "NOT_APPLICABLE": 45,
    "SKIPPED": 11
  },
  "sources": ["aws", "google_workspace", "cloudflare", "github"],
  "started_at": "2024-12-15T10:00:00Z",
  "finished_at": "2024-12-15T10:02:34Z",
  "results": [
    {
      "check_id": "aws-s3-public-access",
      "title": "S3 buckets should not allow public access",
      "outcome": "PASS",
      "severity": "high",
      "observed": { "buckets_checked": 45, "public_buckets": 0 },
      "message": "All 45 S3 buckets have Block Public Access enabled",
      "controls": ["iso-27001-2022:A.8.1", "soc2-cc6.1"],
      "drift": null
    },
    {
      "check_id": "aws-iam-root-mfa",
      "title": "Root account should have MFA enabled",
      "outcome": "FAIL",
      "severity": "critical",
      "observed": { "mfa_enabled": false },
      "message": "Root account does not have MFA enabled",
      "controls": ["iso-27001-2022:A.9.2", "soc2-cc6.1"],
      "drift": null
    }
    // ... 369 results
  ]
}
```

### 5.5 Latest Monitor Run
```http
GET /api/clients/{client_id}/monitor/latest
Authorization: Bearer <access_token>
```

**Response (200):** Same as run response, or 404 if never run

---

## 6. Product Surface APIs

### 6.1 Vendors (TPRM)
```http
GET /api/vendors?criticality=high&dpa=false&overdue=true
Authorization: Bearer <access_token>
```

**Response (200):**
```json
[
  {
    "id": "vendor_1",
    "name": "AWS",
    "category": "cloud",
    "criticality": "critical",
    "data_access": "financial",
    "country": "US",
    "dpa_signed": false,
    "dpa_ref": "",
    "security_review_at": "2024-06-15",
    "review_due": "2024-12-15",
    "status": "active",
    "notes": "Primary cloud provider",
    "risk_score": 92,
    "risk_band": "critical",
    "risk": {
      "score": 92,
      "band": "critical",
      "components": [
        { "key": "criticality", "label": "Criticality: critical", "points": 40, "detail": "How much the business stops if this vendor stops." },
        { "key": "data_access", "label": "Data access: financial", "points": 22, "detail": "Sensitive data adds the most; a vendor with no data access adds nothing." },
        { "key": "missing_dpa", "label": "No DPA on file", "points": 20, "detail": "This vendor touches data. Under Loi 09-08 art. 7 the processor relationship needs a written contract." },
        { "key": "review_overdue", "label": "Review overdue by 30 days", "points": 10, "detail": "A security review that never happened is an assumption, not a control." }
      ],
      "review_overdue": true,
      "review_days_overdue": 30,
      "dpa_required": true
    },
    "created_at": "2024-01-15T10:00:00Z",
    "updated_at": "2024-12-15T10:00:00Z"
  }
]
```

### 6.2 Vendor Summary
```http
GET /api/vendors/summary
Authorization: Bearer <access_token>
```

**Response (200):**
```json
{
  "total": 47,
  "by_criticality": { "critical": 8, "high": 12, "medium": 18, "low": 9 },
  "by_status": { "active": 42, "under_review": 3, "terminated": 2 },
  "dpa_required": 35,
  "dpa_signed": 28,
  "dpa_missing": 7,
  "dpa_coverage_pct": 80,
  "reviews_overdue": 12,
  "reviews_never_scheduled": 8,
  "high_risk": 15,
  "top_vendors": [ /* top 5 by risk_score */ ],
  "note": "DPA coverage is measured over active vendors that actually touch data. A vendor with no data access does not need one."
}
```

### 6.3 Risks
```http
GET /api/risks?status=open
Authorization: Bearer <access_token>
```

**Response (200):**
```json
[
  {
    "id": "risk_1",
    "title": "Data breach via compromised credentials",
    "description": "Attacker obtains valid credentials and accesses customer data",
    "category": "security",
    "likelihood": 4,
    "impact": 5,
    "inherent_score": 20,
    "inherent_band": "critical",
    "controls": "MFA, conditional access, credential monitoring",
    "residual_likelihood": 2,
    "residual_impact": 4,
    "residual_score": 8,
    "residual_band": "medium",
    "reduction": 12,
    "reduction_pct": 60,
    "owner": "jane@newco.com",
    "status": "mitigating",
    "due": "2025-03-15",
    "due_in_days": 90,
    "overdue": false,
    "acceptance_reason": "",
    "framework_refs": ["iso-27001-2022:A.9.2", "soc2-cc6.1"],
    "mapped": true,
    "created_at": "2024-06-15T10:00:00Z",
    "updated_at": "2024-12-15T10:00:00Z"
  }
]
```

### 6.4 Risk Summary
```http
GET /api/risks/summary
Authorization: Bearer <access_token>
```

**Response (200):**
```json
{
  "total": 34,
  "open": 28,
  "by_status": { "open": 15, "mitigating": 13, "accepted": 4, "closed": 2 },
  "by_band": { "critical": 3, "high": 8, "medium": 14, "low": 9 },
  "by_category": { "security": 18, "operational": 10, "compliance": 6 },
  "by_owner": { "jane@newco.com": 12, "bob@newco.com": 8, "Unassigned": 14 },
  "accepted_without_reason": 1,
  "overdue": 3,
  "unmapped": 5,
  "avg_residual": 9.2,
  "top_residual": [ /* top 5 by residual_score */ ],
  "note": "Scores are likelihood x impact on a 1-5 scale, so 25 is the maximum. The band split is: 20+ critical, 12-19 high, 6-11 medium, 1-5 low."
}
```

### 6.5 Personnel
```http
GET /api/personnel?attention=true
Authorization: Bearer <access_token>
```

**Response (200):**
```json
[
  {
    "id": "person_1",
    "full_name": "John Smith",
    "email": "john@newco.com",
    "role": "Senior Engineer",
    "department": "Engineering",
    "employment": "employee",
    "start_date": "2023-01-15",
    "end_date": "",
    "security_training_at": "2023-11-01",
    "background_check": true,
    "mfa_enabled": false,
    "access_review_at": "2024-06-15",
    "privileged": true,
    "status": "active",
    "notes": "",
    "training_age_months": 13,
    "training_lapsed": true,
    "access_review_age_days": 183,
    "access_review_stale": true,
    "needs_attention": true,
    "created_at": "2023-01-15T10:00:00Z",
    "updated_at": "2024-12-15T10:00:00Z"
  }
]
```

### 6.6 Personnel Offboarding
```http
POST /api/personnel/{person_id}/offboard
Authorization: Bearer <access_token>
```

**Response (200):**
```json
{
  "person": { /* PersonnelOut with status=offboarding */ },
  "checklist": [
    {
      "key": "sso_account",
      "label": "Disable the identity provider account (john@newco.com)",
      "reason": "The primary credential. Disable, do not delete: mail and audit history must survive.",
      "required": true
    },
    {
      "key": "mfa_devices",
      "label": "Confirm no MFA device remains enrolled",
      "reason": "No MFA was enrolled, so nothing to remove -- confirm that is really true.",
      "required": true
    },
    {
      "key": "final_access_review",
      "label": "Record a final access review before the end date",
      "reason": "No access review has ever been recorded for this person. The review must be dated on or before the last working day.",
      "required": true
    },
    {
      "key": "hardware",
      "label": "Collect laptop, badge and hardware token",
      "reason": "Physical access outlives logical access; a badge is a door key.",
      "required": true
    },
    {
      "key": "api_tokens",
      "label": "Revoke API tokens, deploy keys and long-lived credentials",
      "reason": "Tokens are not behind SSO and survive a password reset unless explicitly revoked.",
      "required": false
    },
    {
      "key": "shared_secrets",
      "label": "Rotate any shared secret this person could read",
      "reason": "A secret they still know is only revoked once it is rotated.",
      "required": false
    },
    {
      "key": "data_handover",
      "label": "Hand over owned records, documents and open tickets",
      "reason": "Continuity, not security -- but it is the item that is always forgotten.",
      "required": false
    }
  ],
  "required_count": 4,
  "note": "Nothing here has been revoked yet -- this is the list to work through. Set status to 'ended' only once every required item is done."
}
```

---

## 7. Trust Center API

### 7.1 Public Trust Page
```http
GET /api/trust-center/{slug}
# No auth required (public)
```

**Response (200):**
```json
{
  "client_id": "client_id",
  "slug": "newco",
  "company_name": "NewCo Inc.",
  "logo_url": "https://storage.example.com/tenant/client/logo.png",
  "description": "NewCo provides secure cloud infrastructure...",
  "frameworks": ["iso-27001-2022", "soc2-tsc", "gdpr"],
  "readiness_scores": {
    "iso-27001-2022": 72.5,
    "soc2-tsc": 85.0,
    "gdpr": 90.0
  },
  "evidence_highlights": [
    { "framework": "iso-27001-2022", "control": "A.5.1", "evidence_count": 3 },
    { "framework": "soc2-tsc", "control": "CC6.1", "evidence_count": 2 }
  ],
  "subprocessors": [
    { "name": "AWS", "purpose": "Cloud hosting", "countries": ["US", "IE"], "dpa_signed": true },
    { "name": "Google Workspace", "purpose": "Email & productivity", "countries": ["US"], "dpa_signed": true }
  ],
  "updated_at": "2024-12-15T10:00:00Z"
}
```

### 7.2 Access Request
```http
POST /api/trust-requests
Content-Type: application/json

{
  "trust_center_slug": "newco",
  "requester_email": "prospect@customer.com",
  "requester_name": "Procurement Lead",
  "requester_company": "Customer Corp",
  "purpose": "Vendor assessment for SOC 2 compliance"
}
```

---

## 8. Reconciliation API

### 8.1 Trigger Reconciliation
```http
POST /api/clients/{client_id}/reconcile
Authorization: Bearer <access_token>
```

**Response (200):**
```json
{
  "duration_ms": 2340,
  "created": 12,
  "updated": 8,
  "unchanged": 267,
  "conflicts": 3,
  "gaps": 5,
  "by_source": {
    "aws": 15,
    "google_workspace": 8,
    "cloudflare": 3
  }
}
```

---

## 9. Audit & Reporting API

### 9.1 Audit Log
```http
GET /api/audit-log?limit=100
Authorization: Bearer <access_token>
```

**Response (200):**
```json
[
  {
    "action": "monitor.run",
    "object_type": "monitor_run",
    "object_id": "run_123",
    "actor_email": "system@newco.com",
    "created_at": "2024-12-15T10:02:34Z"
  },
  {
    "action": "control.update",
    "object_type": "control_state",
    "object_id": "iso-27001-2022:access-control-1",
    "actor_email": "jane@newco.com",
    "created_at": "2024-12-15T09:30:00Z"
  }
]
```

---

## 10. Error Response Patterns

### 10.1 Validation Error (422)
```json
{
  "detail": [
    {
      "loc": ["body", "email"],
      "msg": "value is not a valid email address",
      "type": "value_error.email"
    }
  ]
}
```

### 10.2 Business Logic Error (422)
```json
{
  "detail": "status='accepted' requires a non-empty acceptance_reason: an accepted risk with no recorded reason is an undocumented decision an auditor cannot test. State what is being accepted, by whom, and until when."
}
```

### 10.3 Not Found (404) — Cross-Tenant
```json
{
  "detail": "evidence not found"
}
```

### 10.4 Conflict (409)
```json
{
  "detail": "a vendor with that name already exists"
}
```

### 10.5 Unauthorized (401)
```json
{
  "detail": "Not authenticated"
}
```

### 10.6 Forbidden (403) — Role
```json
{
  "detail": "Insufficient permissions"
}
```

### 10.7 Storage Error (503)
```json
{
  "detail": "the evidence store is unavailable; nothing was saved"
}
```

---

## 11. Rate Limiting & Headers

### 11.1 Rate Limit Headers (Observed Pattern)
```
X-RateLimit-Limit: 1000
X-RateLimit-Remaining: 999
X-RateLimit-Reset: 1702656000
```
- Per-tenant, per-endpoint bucket (Redis-backed)
- 429 response when exceeded

### 11.2 Security Headers (Consistent)
```
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

---

## 12. WebSocket / Real-time (Not Observed)

**Status:** UNKNOWN — No WebSocket endpoints observed in KratosSec or REA capture
- Dashboard updates appear to be pull-based (manual refresh or periodic poll)
- No server-sent events or WebSocket connections detected
- Monitor runs are long-running HTTP requests (2+ minutes)

---

## 13. API Versioning Strategy

**Status:** UNKNOWN — No version prefix observed (`/api/v1/`)
- Single version deployed
- Backward compatibility maintained via optional fields
- Breaking changes would require new endpoint paths

---

**End of API Observations**

*All endpoints documented are from KratosSec v14 FastAPI routers which implement Vanta-parity contracts. Actual Vanta API may have additional internal endpoints not exposed in the parity implementation.*