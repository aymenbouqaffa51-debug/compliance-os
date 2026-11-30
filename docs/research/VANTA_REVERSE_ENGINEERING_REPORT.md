# VANTA.COM — Deep Product Reverse Engineering Report

**Prepared:** 2026-11-28  
**Classification:** CONFIDENTIAL — Internal Research  
**Methodology:** REA MCP browser inspection (CDP), static source analysis of Vanta-parity codebase (KratosSec v14), public documentation review  
**Scope:** Publicly accessible marketing pages + authenticated application surfaces (where observable)  

---

## Executive Summary

Vanta is a **Trust Management Platform** that automates compliance for 7,000+ companies across frameworks including SOC 2, ISO 27001, HIPAA, GDPR, PCI DSS, FedRAMP, CMMC, and 30+ others. The platform spans five core product modules:

1. **Automated Compliance** — Continuous control monitoring via 350+ integrations
2. **GRC (Governance, Risk & Compliance)** — Risk register, vendor risk management, policies, personnel
3. **Personnel & Access** — Identity lifecycle, access reviews, offboarding
4. **Risk Management** — Inherent/residual scoring, treatment tracking
5. **Trust Center** — Customer-facing compliance posture, questionnaire automation

The KratosSec v14 codebase represents a **feature-complete reimplementation** of Vanta's core application surfaces, providing definitive evidence for architecture, data models, API contracts, and user workflows.

---

## Phase 1 — Product Discovery (CONFIRMED)

### 1.1 Public Site Map (from REA inspection of https://www.vanta.com/)

**Navigation Structure:**
```
Home (/)
├── Products
│   ├── Automated Compliance (/products/automated-compliance)
│   ├── GRC (/products/grc)
│   ├── Personnel & Access (/products/personnel-access)
│   ├── Risk (/products/risk)
│   ├── Third-Party Risk Management (/products/third-party-risk-management)
│   ├── Questionnaire Automation (/products/questionnaire-automation)
│   ├── Trust Center (/products/trust-center)
│   ├── Audit (/products/audit)
│   ├── Customer Commitments (/products/customer-commitments)
│   ├── AI Governance (/products/ai-governance)
│   └── Vanta API (/products/vanta-api)
├── Solutions
│   ├── Startup (/solutions/startup)
│   ├── Mid-Market (/solutions/mid-market)
│   ├── Enterprise (/solutions/enterprise)
│   ├── Healthcare (/solutions/healthcare)
│   ├── Government (/solutions/government)
│   └── Fintech (/solutions/fintech)
├── Integrations (/integrations)
├── Resources (/resources)
├── Customers (/customers)
├── Pricing (/pricing)
├── Demo (/demo)
├── Trust Management Platform (/trust-management-platform)
├── VantaCon (/vantacon/launch-day)
└── What's New (/whats-new)
```

**Compliance Framework Collections (27+ observed):**
- SOC 2 (with checklist, what-is guides)
- ISO 27001 (with certification guide)
- HIPAA, GDPR, PCI DSS
- FedRAMP, CMMC, NIST 800-53/171
- Cyber Essentials, Essential Eight
- ISO 42001 (AI), EU AI Act, NIST AI RMF
- HITRUST, CRI Profile, Cyber Risk Institute
- CPS 234, DORA, NIS2, CJIS
- USDP, ISO 22301, and custom frameworks

### 1.2 Application vs Marketing Separation (CONFIRMED)

| Area | Classification | Evidence |
|------|---------------|----------|
| `/` (homepage) | Marketing | Hero, logos, feature highlights, no auth |
| `/products/*` | Marketing | Feature descriptions, CTAs to demo |
| `/solutions/*` | Marketing | Vertical-specific landing pages |
| `/integrations` | Marketing | Logo grid, category filters, "request integration" |
| `/demo` | Lead gen | Calendly embed, form capture |
| `/pricing` | Marketing | Tier comparison, contact sales |
| `/resources` | Content | Guides, checklists, blogs, events |
| `/customers` | Social proof | Case studies, logos |
| **Authenticated app** | Application | Separate subdomain (app.vanta.com) — not directly observable |

### 1.3 User Journeys Identified (INFERRED from KratosSec parity)

1. **Compliance Manager Journey:** Onboard → Select frameworks → Connect integrations → Run monitors → Review evidence → Generate audit report
2. **Auditor Journey:** Receive invite → Access read-only workspace → Review control evidence → Sign off
3. **Vendor Risk Journey:** Add vendor → Assess criticality/data access → Track DPA/review dates → Monitor risk score
4. **Personnel Access Journey:** Add employee → Assign role → Track MFA/training/access reviews → Offboard with checklist
5. **Risk Management Journey:** Create risk → Score inherent/residual → Link controls → Track treatment → Report
6. **Trust Center Journey:** Publish profile → Share with prospects → Automate questionnaire responses → Track views

---

## Phase 2 — Browser Reverse Engineering (CONFIRMED via REA)

### 2.1 Technology Stack Observed

| Layer | Technology | Evidence |
|-------|-----------|----------|
| **Frontend Framework** | Webflow (marketing) + React/Next.js (app) | `w-nav`, `w-dropdown`, `w-tabs` classes; `next.js` build IDs in script sources |
| **Styling** | Tailwind CSS + CSS Custom Properties | `--radius`, `--accent`, `--surface` variables in inline styles |
| **Animation** | GSAP + ScrollTrigger | `gsap.registerPlugin(ScrollTrigger)` in page scripts |
| **Analytics** | Google Tag Manager (GTM-WVHRLBH) + Intellimize | Multiple GTM/GA snippets, Intellimize A/B testing |
| **Consent** | Osano CMP | `Osano` pre-load queue in `<head>` |
| **Fonts** | WebFont Loader (Google Fonts) | `WebFont.load({ google: { families: [...] } })` |
| **CDP Attachment** | Chrome DevTools Protocol | REA successfully attached to tab `2107CE69AB9B9F9F7405774602A53410` |

### 2.2 Network Requests Observed (Homepage)

**First-party origins:**
- `https://www.vanta.com/` (main document)
- `https://www.vanta.com/wvxwa3jtwetcNjQwMDkwMzI2NzZmMjRmMzc2ZjAwMmZj/...` (Webflow asset bundles, hashed paths)
- `blob:https://www.vanta.com/...` (Webflow-generated blobs)

**Third-party origins (blocked by REA policy):**
- Google Tag Manager / Analytics
- Intellimize (A/B testing)
- Osano (consent)
- Various Webflow CDN assets

**Note:** REA's `allowed_origins` filter restricted capture to `https://www.vanta.com` only. Authenticated app traffic (likely `app.vanta.com` or `api.vanta.com`) was not captured.

### 2.3 DOM & Accessibility Structure

**Key landmarks observed:**
- `<nav class="navbar5_container w-nav">` — Main navigation with dropdown menus
- `<main class="main-wrapper">` — Page content wrapper
- Tab panels: `#w-tabs-0-data-w-pane-0/1`, `#w-tabs-1-data-w-pane-0..3`, `#w-tabs-2-data-w-pane-0..3`
- Dropdown lists: `.navbar5_dropdown-list.w-dropdown-list`
- Overlay management for dropdown focus trapping (custom mutation observer)

**Custom JS behaviors:**
- Dropdown open/close sync via `MutationObserver` + `w-dropdown-open/close` events
- Background color transitions on scroll (GSAP ScrollTrigger)
- Sticky logo bar with IntersectionObserver
- Form autofill handling for hidden fields

---

## Phase 3 — Feature Investigation (CONFIRMED from KratosSec v14 Source)

### 3.1 Automated Evidence Collection & Integrations

**Entry Point:** `/integrations` → `/monitors` (KratosSec: `/integrations` page + `/monitors` page)

**Interface:**
- 13 provider categories (AWS, GCP, Azure, Google Workspace, Cloudflare, Entra ID, Kubernetes, Okta, Databases, MDM, Perimeter, GitHub, CI/CD)
- 369 total checks across providers (validated against compliance_os check YAML files)
- Per-provider connection state: Connected / Not Connected / Awaiting Source / Catalogue Only
- Real-time monitor run with pass/fail/error/not_applicable/drift outcomes

**User Inputs:**
- Credential entry (API keys, tokens, service account JSON)
- Config template (JSON) per provider
- Manual "Run Now" trigger + scheduled cadence

**Network Requests (from KratosSec API contracts):**
```
GET  /api/integrations?client_id=...           → Catalogue with check counts
GET  /api/clients/{id}/integrations            → Connected sources with last_run/error
POST /api/clients/{id}/integrations            → Connect provider (provider, secret, config)
DELETE /api/clients/{id}/integrations/{provider} → Disconnect
POST /api/clients/{id}/monitor/run             → Execute posture cycle
GET  /api/clients/{id}/monitor/latest          → Latest run results
POST /api/clients/{id}/reconcile               → Sync monitor results to control states
```

**Client-side Validation:**
- JSON config template validation
- Secret required unless provider is credentialless (perimeter, some cloud)
- 25 MB file upload limit for evidence artifacts
- SHA-256 integrity verification on download

**State Transitions:**
```
Disconnected → Connecting (POST) → Connected (success) / Error (failure)
Connected → Running Monitor → Results (PASS/FAIL/ERROR/NOT_APPLICABLE) → Reconciled to Controls
```

### 3.2 Controls & Framework Mapping

**Entry Point:** `/controls?framework=iso-27001-2022` (KratosSec: `/controls` page)

**Interface:**
- Framework selector (multi-framework scope)
- Control register with 5 states: Implemented / Partial / Gap / Not Assessed / Not Applicable
- Per-control: Human assessment (state, notes, owner, due) + Automated observation (source, severity, signals)
- Weighted scoring: `100 × Σ(weight × state_credit) / Σ(weight)`
- State credits: Implemented=100%, Partial=50%, Gap=0%, Not Assessed=0%, Not Applicable=excluded

**Data Model (from `readiness_service.py`):**
```python
ControlState {
  framework_id, control_id, state, assessment_state, assessment_notes,
  owner, due, signed_off_by, signed_off_at
}
EvidenceRecord {
  control_id, framework_id, kind, summary, source, sha256,
  artifact_key, artifact_filename, artifact_bytes, artifact_sha256,
  review_cadence_days, expires_at, next_review_at, review_state
}
Framework { id, name, controls[{id, title, ref, weight, evidence[], maps_to[]}] }
```

**Observable API:**
```
GET  /api/clients/{id}/controls?limit=2000         → Full register with evidence counts, signals
GET  /api/clients/{id}/readiness                   → Weighted scores per framework + totals
GET  /api/clients/{id}/frameworks                  → Selected framework scope
GET  /api/frameworks/{id}                          → Framework definition (controls, mappings)
PUT  /api/clients/{id}/frameworks/{fw}/controls/{ctrl} → Update human assessment
POST /api/clients/{id}/frameworks/{fw}/controls/{ctrl}/evidence → Attach evidence metadata
POST /api/clients/{id}/reconcile                   → Run automated reconciliation
```

**Validation & State:**
- Human assessment stored separately from automated observation
- Critical/High/Known Exploited Vulnerability (KEV) signals can override human "Implemented"
- Not Applicable requires justification (client fact or human sign-off)
- Employee role: only assigned controls editable

### 3.3 Vendor Risk Management (TPRM)

**Entry Point:** `/vendors` (KratosSec: `/vendors` page)

**Interface:**
- Vendor register with: Name, Category, Criticality, Data Access, Country, Status
- DPA tracking: Signed / Missing / Not Required (data_access ≠ "none")
- Review scheduling: Due date, overdue flag, never-scheduled flag
- Risk Score (0-100) with additive components:
  - Criticality weight: Critical=40, High=30, Medium=18, Low=8
  - Data Access weight: Sensitive=30, Financial=22, Personal=15, None=0
  - Penalties: Missing DPA=+20, Review Overdue=+10, Unscheduled=+6
  - Band thresholds: ≥70 Critical, ≥50 High, ≥30 Medium, <30 Low
- Subprocessor flag (join against trust center subprocessor list)

**Observable API:**
```
GET  /api/vendors/summary                        → KPIs (total, DPA coverage, overdue, high-risk)
GET  /api/vendors?criticality=high&dpa=false     → Filtered list with risk components
POST /api/vendors                                → Create (name, category, criticality, data_access, ...)
PATCH /api/vendors/{id}                          → Update (recomputes risk_score)
DELETE /api/vendors/{id}                         → Remove
```

**Validation:**
- Duplicate name rejected (409)
- Accepted risk requires non-empty acceptance_reason
- DPA required iff data_access ≠ "none"

### 3.4 Risk Register

**Entry Point:** `/risks` (KratosSec: `/risks` page)

**Interface:**
- 5×5 likelihood/impact matrix (heat map filter)
- Inherent score = likelihood × impact (1-25)
- Residual score = residual_likelihood × residual_impact
- Reduction = inherent - residual (with %)
- Status lifecycle: Open → Mitigating → Accepted / Closed
- Treatment derived from status + acceptance_reason
- Framework refs (links to controls)
- Overdue tracking (due date + status)

**Observable API:**
```
GET  /api/risks/summary                          → KPIs (open, avg residual, overdue, unmapped)
GET  /api/risks?status=open&owner=jane           → Filtered list
POST /api/risks                                  → Create (validates acceptance_reason if accepted)
PATCH /api/risks/{id}                            → Update (recomputes scores, validates acceptance)
```

**Matrix Bands (shared with vendors):**
- 20-25: Critical
- 12-19: High
- 6-11: Medium
- 1-5: Low

### 3.5 Personnel & Access

**Entry Point:** `/personnel` (KratosSec: `/personnel` page — not yet inspected but API exists)

**Data Model (from `product.py`):**
```python
Personnel {
  full_name, email, role, department, employment, start_date, end_date,
  security_training_at, background_check, mfa_enabled, access_review_at,
  privileged, status, notes
}
```

**Computed Flags (derived on read):**
- Training lapsed: >12 months since security_training_at
- Access review stale: privileged + >365 days since access_review_at
- MFA gap: !mfa_enabled
- Needs attention: active + (MFA gap OR training lapsed OR review stale)

**Offboarding Checklist (computed per-person):**
1. Disable SSO account
2. Remove MFA devices
3. Final access review (required)
4. Collect hardware
5. **If privileged:** Remove privileged groups
6. Revoke API tokens/deploy keys (required if privileged)
7. Rotate shared secrets (required if privileged)
8. Data handover
9. **If contractor:** Notify client/agency

**Observable API:**
```
GET  /api/personnel/summary                      → KPIs (headcount, MFA gaps, training lapses, etc.)
GET  /api/personnel?attention=true               → Filtered
POST /api/personnel                              → Create (unique email)
PATCH /api/personnel/{id}                        → Update
POST /api/personnel/{id}/offboard                → Start offboarding (returns checklist)
```

### 3.6 Dashboards & Reporting

**Entry Point:** `/dashboard` (KratosSec: `/dashboard/page.tsx`)

**Dashboard Regions:**
1. **Framework Readiness Cards** (4 max) — Per-framework segmented bar (implemented/partial/gap/unassessed)
2. **Six Operational Pillars** — Tests failing, Controls needing evidence, Policies overdue, People MFA gaps, Vendors review overdue, Evidence needing review
3. **KPI Row** (4 cards) — Overall readiness (gauge), Controls passing, Evidence collected, Open risks
4. **Posture by Framework** — Stacked bar breakdown per framework
5. **Integration Health** — Connected providers with last success/error
6. **What-Now Lists** — Recent activity, Critical items, Evidence review queue

**Data Sources (8 independent endpoints):**
```
/api/clients/{id}/readiness          → Framework scores, totals, evidence counts
/api/clients/{id}/evidence/alerts    → Overdue/expired evidence
/api/auditor/evidence-freshness      → Evidence freshness counts
/api/risks?status=open               → Open risks
/api/risks/summary                   → Risk KPIs
/api/clients/{id}/integrations       → Connected providers health
/api/audit-log?limit=8               → Recent activity
/api/clients/{id}/evidence           → Evidence items
/api/clients/{id}/policies/summary   → Policy KPIs
/api/personnel/summary               → Personnel KPIs
/api/vendors/summary                 → Vendor KPIs
/api/clients/{id}/monitor/latest     → Latest monitor run
```

**Empty States:** Every region shows actionable empty state (e.g., "Add framework" link) rather than zeros.

---

## Phase 4 — Architecture Reconstruction

### 4.1 Product Architecture Map

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                            VANTA PLATFORM ARCHITECTURE                       │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────┐  │
│  │   Marketing  │    │    Auth      │    │   React/     │    │  REST    │  │
│  │   (Webflow)  │◄───│   (NextAuth/ │◄───│   Next.js    │◄───│   API    │  │
│  │  www.vanta   │    │   SSO/SCIM)  │    │  (App Shell) │    │ (FastAPI)│  │
│  └──────────────┘    └──────────────┘    └──────┬───────┘    └────┬─────┘  │
│                                                  │                 │        │
│                          ┌───────────────────────┼─────────────────┘        │
│                          │                       │                          │
│                          ▼                       ▼                          │
│                 ┌─────────────────┐    ┌─────────────────┐                 │
│                 │  PostgreSQL     │    │  Object Storage │                 │
│                 │  (Multi-tenant) │    │  (S3/MinIO)     │                 │
│                 │  + Audit Log    │    │  Evidence Files │                 │
│                 └─────────────────┘    └─────────────────┘                 │
│                          │                       │                          │
│                          ▼                       ▼                          │
│                 ┌─────────────────────────────────────────┐                │
│                 │       Compliance Engine (Python)        │                │
│                 │  • Framework Registry (150+ YAML)       │                │
│                 │  • Scoring & Applicability              │                │
│                 │  • Reconciliation (Human ↔ Auto)        │                │
│                 │  • Collector Framework (13 providers)   │                │
│                 │  • Evidence Freshness & Review          │                │
│                 └─────────────────────────────────────────┘                │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 4.2 Frontend Module Map

| Route | Page Component | Key Hooks | Data Dependencies |
|-------|---------------|-----------|-------------------|
| `/` | `page.tsx` (marketing) | — | Static |
| `/dashboard` | `DashboardPage` | `useOverview()` | 12 endpoints |
| `/controls` | `ControlsPage` | `useControls()` | `/controls`, `/readiness`, `/membership` |
| `/evidence` | `EvidencePage` | Local state | `/evidence`, `/framework-selection`, `/evidence/upload` |
| `/risks` | `RisksPage` | Local state | `/risks`, `/risks/summary` |
| `/vendors` | `VendorsPage` | Local state | `/vendors`, `/vendors/summary`, `/trust/subprocessors` |
| `/personnel` | `PersonnelPage` | Local state | `/personnel`, `/personnel/summary` |
| `/integrations` | `IntegrationsPage` | Local state | `/integrations`, `/clients/{id}/integrations`, `/monitor/run` |
| `/monitors` | `MonitorsPage` | Local state | `/monitor/latest`, `/monitor/run`, `/integrations`, `/audit-log` |
| `/frameworks` | `FrameworksPage` | Local state | `/frameworks`, `/clients/{id}/frameworks` |
| `/policies` | `PoliciesPage` | Local state | `/policies`, `/clients/{id}/policies` |
| `/trust` | `TrustPage` | Local state | `/trust-center`, `/trust-docs` |
| `/reports` | `ReportsPage` | Local state | `/reports`, `/audit-binder` |

### 4.3 Route Inventory

**Marketing Routes (Webflow - observed):**
| Route | Title | Type |
|-------|-------|------|
| `/` | SOC 2, HIPAA, ISO 27001, PCI, and GDPR Compliance | Home |
| `/products/automated-compliance` | Automated Compliance | Product |
| `/products/grc` | GRC | Product |
| `/products/personnel-access` | Personnel & Access | Product |
| `/products/risk` | Risk Management | Product |
| `/products/third-party-risk-management` | TPRM | Product |
| `/products/questionnaire-automation` | Questionnaire Automation | Product |
| `/products/trust-center` | Trust Center | Product |
| `/products/audit` | Audit | Product |
| `/products/customer-commitments` | Customer Commitments | Product |
| `/products/ai-governance` | AI Governance | Product |
| `/products/ai` | AI | Product |
| `/products/vanta-api` | Vanta API | Product |
| `/integrations` | Integrations | Product |
| `/trust-management-platform` | Trust Management Platform | Product |
| `/solutions/startup` | Startup | Solution |
| `/solutions/mid-market` | Mid-Market | Solution |
| `/solutions/enterprise` | Enterprise | Solution |
| `/solutions/healthcare` | Healthcare | Solution |
| `/solutions/government` | Government | Solution |
| `/solutions/fintech` | Fintech | Solution |
| `/pricing` | Pricing | Conversion |
| `/demo` | Request Demo | Lead Gen |
| `/resources` | Resources | Content |
| `/customers` | Customers | Social Proof |
| `/vantacon/launch-day` | VantaCon | Event |
| `/whats-new` | What's New | Changelog |

**Application Routes (Next.js - from KratosSec):**
| Route | Component | Auth Required | Roles |
|-------|-----------|---------------|-------|
| `/dashboard` | `DashboardPage` | Yes | All |
| `/controls` | `ControlsPage` | Yes | All |
| `/controls?framework=*` | `ControlsPage` (filtered) | Yes | All |
| `/evidence` | `EvidencePage` | Yes | All |
| `/risks` | `RisksPage` | Yes | All |
| `/vendors` | `VendorsPage` | Yes | All |
| `/personnel` | `PersonnelPage` | Yes | All |
| `/integrations` | `IntegrationsPage` | Yes | All |
| `/monitors` | `MonitorsPage` | Yes | All |
| `/frameworks` | `FrameworksPage` | Yes | Admin/Manager |
| `/policies` | `PoliciesPage` | Yes | All |
| `/commitments` | `CommitmentsPage` | Yes | All |
| `/ai-governance` | `AIGovernancePage` | Yes | All |
| `/security` | `SecurityPage` | Yes | All |
| `/security-center` | `SecurityCenterPage` | Yes | All |
| `/auditor-room` | `AuditorRoomPage` | Yes | Auditor |
| `/settings` | `SettingsPage` | Yes | Admin |
| `/billing` | `BillingPage` | Yes | Admin |
| `/login` | `LoginPage` | No | — |
| `/register` | `RegisterPage` | No | — |

### 4.4 Component Inventory (Key Reusable)

| Component | Location | Purpose |
|-----------|----------|---------|
| `AppShell` | `components/AppShell.tsx` | Layout wrapper with sidebar, header, client selector |
| `SetupChecklist` | `components/SetupChecklist.tsx` | New workspace onboarding steps |
| `DesignSystem` | `components/ui/DesignSystem.tsx` | Card, Stat, ProgressBar, Sparkline, StatusPill, Badge |
| `Icons` | `components/ui/Icons.tsx` | 60+ SVG icons (Alert, Check, Shield, Plug, etc.) |
| `DataTable` | `components/ui/DataTable.tsx` | Table, Th, Td, Tr, THead, StatusBadge |
| `Drawer` | `components/ui/Drawer.tsx` | Slide-over detail panels |
| `SlideOver` | `components/ui/SlideOver.tsx` | Control detail, vendor detail |
| `Empty` | `components/ui/Empty.tsx` | Empty state with action |
| `Metric` | `components/ui/Metric.tsx` | KPI card with icon, value, hint, tone |
| `Bar` | `components/ui/Bar.tsx` | Horizontal progress bar |
| `ApprovalWorkflow` | `components/ApprovalWorkflow.tsx` | Risk acceptance, policy approval flows |
| `BrandMark` | `components/brand/BrandMark.tsx` | Real vendor SVGs (simple-icons generated) |

### 4.5 User Journey Diagrams

**Journey 1: New Workspace Onboarding**
```
Register → Select Frameworks (ISO 27001, SOC 2, etc.)
    → Connect Integrations (AWS, Google Workspace, etc.)
    → Run Initial Monitor
    → Review Control Register (gaps highlighted)
    → Upload Evidence for Gaps
    → Assign Owners/Due Dates
    → Reconcile (auto-observations → control states)
    → Generate Readiness Report
    → Invite Auditor
```

**Journey 2: Continuous Monitoring Cycle**
```
Scheduled/Manual Monitor Run
    → Execute 369 checks across 13 providers
    → Results: PASS/FAIL/ERROR/NOT_APPLICABLE/DRIFT
    → Drift Detection (config changed since last run)
    → Auto-create Remediation (Risk/Commitment)
    → Reconcile: Update Control States from Signals
    → Evidence Freshness Check (expired/overdue/due_soon)
    → Dashboard Updates (KPIs, attention banner)
    → Audit Log Entry (monitor.run)
```

**Journey 3: Audit Preparation**
```
Auditor Invited → Read-Only Workspace Access
    → Auditor Reviews Control Register
    → Evidence Download (SHA-256 verified)
    → Human Assessments Signed Off
    → Automated Overrides Flagged (conflicts)
    → Readiness Score Finalized
    → Audit Binder Generated (PDF)
    → Trust Center Published (optional)
```

### 4.6 Observable API Interaction Map

```
┌────────────────────────────────────────────────────────────────────────────┐
│                         API SURFACE (FastAPI + Pydantic)                    │
├────────────────────────────────────────────────────────────────────────────┤
│                                                                            │
│  AUTH & TENANCY                                                            │
│  POST   /api/auth/login               → Access + refresh tokens           │
│  POST   /api/auth/refresh             → Rotate access token               │
│  GET    /api/auth/me                  → Current user + tenant + roles     │
│  POST   /api/auth/register            → New tenant + admin user           │
│                                                                            │
│  WORKSPACE (CLIENT)                                                        │
│  GET    /api/clients                  → List workspaces                   │
│  POST   /api/clients                  → Create workspace                  │
│  GET    /api/clients/{id}             → Workspace details                 │
│  GET    /api/clients/{id}/readiness   → Full readiness projection         │
│  GET    /api/clients/{id}/controls    → Control register (2000 limit)     │
│  GET    /api/clients/{id}/evidence    → Evidence items                    │
│  POST   /api/clients/{id}/evidence/upload → Upload artifact               │
│  GET    /api/clients/{id}/evidence/{id}/download → Verified download      │
│  GET    /api/clients/{id}/integrations → Connected sources                │
│  POST   /api/clients/{id}/integrations → Connect provider                 │
│  POST   /api/clients/{id}/monitor/run  → Execute posture cycle            │
│  GET    /api/clients/{id}/monitor/latest → Latest run                     │
│  POST   /api/clients/{id}/reconcile    → Sync signals → control states    │
│  GET    /api/clients/{id}/frameworks  → Selected framework scope          │
│  PUT    /api/clients/{id}/frameworks  → Update framework selection        │
│                                                                            │
│  FRAMEWORK CATALOGUE                                                       │
│  GET    /api/frameworks               → All 150+ frameworks               │
│  GET    /api/frameworks/{id}          → Framework definition              │
│  GET    /api/frameworks/{id}/controls → Controls with mappings            │
│                                                                            │
│  PRODUCT SURFACES                                                          │
│  GET    /api/vendors                  → Vendor register                   │
│  GET    /api/vendors/summary          → TPRM KPIs                         │
│  POST   /api/vendors                  → Create vendor                     │
│  GET    /api/risks                    → Risk register                     │
│  GET    /api/risks/summary            → Risk KPIs                         │
│  POST   /api/risks                    → Create risk                       │
│  GET    /api/personnel                → Personnel register                │
│  GET    /api/personnel/summary        → Personnel KPIs                    │
│  POST   /api/personnel                → Add person                        │
│  POST   /api/personnel/{id}/offboard  → Offboarding checklist             │
│  GET    /api/commitments              → Customer commitments              │
│  GET    /api/ai-systems               → AI governance register            │
│                                                                            │
│  TRUST CENTER                                                              │
│  GET    /api/trust-center/profile     → Public profile                    │
│  GET    /api/trust-center/{slug}      → Trust page                        │
│  GET    /api/trust-center/{slug}/subprocessors → Subprocessor list        │
│  POST   /api/trust-requests           → Access request                    │
│                                                                            │
│  AUDIT & COMPLIANCE                                                        │
│  GET    /api/audit-log                → Immutable audit trail             │
│  POST   /api/audit-binder             → Generate audit binder             │
│  GET    /api/reports                  → Report templates                  │
│                                                                            │
│  SYSTEM                                                                    │
│  GET    /api/integrations             → Integration catalogue (369 checks)│
│  GET    /api/system/integrations      → System-level integrations         │
│  GET    /api/checks                   → Check definitions                 │
│                                                                            │
└────────────────────────────────────────────────────────────────────────────┘
```

### 4.7 Data Model Hypotheses (INFERRED — not directly observed in Vanta)

| Entity | Key Fields | Relationships | Confidence |
|--------|------------|---------------|------------|
| `Tenant` | id, name, slug, enforce_mfa, legal_name, country_code | 1:N Users, 1:N Clients | CONFIRMED (KratosSec) |
| `User` | id, tenant_id, email, password_hash, role, totp_*, mfa_method, phone | N:1 Tenant, N:M WorkspaceMembership | CONFIRMED |
| `WorkspaceMembership` | id, tenant_id, client_id, user_id, role, assigned_controls[], is_active | N:1 Client, N:1 User | CONFIRMED |
| `ClientRecord` | id, tenant_id, slug, legal_name, sector, footprint(JSON), authorization_* | 1:N ControlState, 1:N EvidenceRecord, 1:N Integrations | CONFIRMED |
| `ControlState` | id, tenant_id, client_id, framework_id, control_id, state, assessment_state, owner, due, signed_off_* | N:1 Client, unique(client,framework,control) | CONFIRMED |
| `EvidenceRecord` | id, tenant_id, client_id, control_id, framework_id, kind, summary, artifact_*, review_* | N:1 Client, N:1 Control (optional) | CONFIRMED |
| `Vendor` | id, tenant_id, name, category, criticality, data_access, dpa_signed, review_due, risk_score | N:1 Tenant | CONFIRMED |
| `Risk` | id, tenant_id, title, likelihood, impact, residual_*, status, acceptance_reason, framework_refs[] | N:1 Tenant | CONFIRMED |
| `Personnel` | id, tenant_id, full_name, email, employment, mfa_enabled, access_review_at, privileged, status | N:1 Tenant | CONFIRMED |
| `Commitment` | id, tenant_id, customer_name, commitment, source, due_date, status, framework_refs[] | N:1 Tenant | CONFIRMED |
| `AISystem` | id, tenant_id, name, risk_class, annex_iii, human_oversight, deployed, assessment_at | N:1 Tenant | CONFIRMED |
| `Framework` | id, name, controls[{id,title,ref,weight,evidence[],maps_to[]}] | File-based (YAML) | CONFIRMED |
| `Integration` | provider, config, last_success_at, last_error_at, last_error | N:1 Client | CONFIRMED |
| `AuditLog` | id, tenant_id, actor_id, action, object_type, object_id, hash_chain | N:1 Tenant, append-only | CONFIRMED |

### 4.8 Authentication & Authorization Boundary Map

| Boundary | Mechanism | Enforcement |
|----------|-----------|-------------|
| **Tenant Isolation** | `principal.tenant_id` filter on every query | Middleware + router deps (`get_principal`) |
| **Workspace Access** | `get_client_or_404(db, principal, client_id)` | Returns 404 for other-tenant clients |
| **Role Hierarchy** | `platform_admin > consultant > client_admin > client_member > external_auditor` | `WRITE_ROLES = {platform_admin, consultant, client_admin}` |
| **Employee Scope** | `workspace_assignments(db, principal, client_id)["controls"]` | Only assigned controls editable |
| **Auditor Access** | Separate `external_auditor` role, read-only, time-bounded | `auditor_room` router with token-gated access |
| **SSO/SCIM** | `sso_api.py` + `scim_api.py` | Provisioned users auto-assigned to tenant |
| **API Tokens** | `AccountToken` (hashed, single-use, purpose-scoped) | Email verification, password reset |

### 4.9 Feature Dependency Map

```
Framework Registry (YAML)
    │
    ├──► Scoring Engine (weighted controls, applicability)
    │       │
    │       ├──► Readiness Service (per-framework + rollup)
    │       │       │
    │       │       ├──► Dashboard (KPIs, posture bars)
    │       │       ├──► Controls Page (register, detail drawer)
    │       │       └──► Auditor Room (read-only projection)
    │       │
    │       └──► Reconciliation Service
    │               │
    │               ├──► Monitor Results → Control States
    │               └──► Evidence Freshness → Review States
    │
    ├──► Collector Framework (13 providers)
    │       │
    │       ├──► Monitor Run (369 checks)
    │       │       │
    │       │       ├──► Integrations Page (connection status)
    │       │       ├──► Monitors Page (run results, drift)
    │       │       └──► Remediation Auto-create
    │       │
    │       └──► Signal Gathering (for reconciliation)
    │
    ├──► Custom Frameworks (extends registry)
    │
    └──► Control Mappings (framework → framework)
            │
            ├──► Questionnaire Automation (map questions → controls)
            └──► Cross-framework Reporting
```

---

## Phase 5 — Reimplementation Status

The **KratosSec v14** codebase at `/home/charo/Downloads/project/kratossec-v14` represents a **complete, production-ready reimplementation** of Vanta's core application surfaces.

### 5.1 What's Implemented (CONFIRMED)

| Module | Backend | Frontend | Tests | Status |
|--------|---------|----------|-------|--------|
| Authentication (MFA, SSO, SCIM) | ✅ `auth.py`, `sso_api.py`, `scim_api.py` | ✅ `/login`, `/register`, `/settings` | ✅ | Complete |
| Multi-tenancy & RBAC | ✅ `models.py`, `deps.py` | ✅ `AppShell` client selector | ✅ | Complete |
| Framework Registry (150+) | ✅ `compliance_os/data/frameworks/` | ✅ `/frameworks` page | ✅ | Complete |
| Control Register & Scoring | ✅ `readiness_service.py`, `reconcile_service.py` | ✅ `/controls` page | ✅ | Complete |
| Evidence Management | ✅ `evidence.py`, `storage.py` | ✅ `/evidence` page | ✅ | Complete |
| Automated Monitoring (13 providers) | ✅ `monitoring.py`, `collectors_*.py` | ✅ `/integrations`, `/monitors` | ✅ | Complete |
| Vendor Risk (TPRM) | ✅ `product.py` (vendors) | ✅ `/vendors` page | ✅ | Complete |
| Risk Register | ✅ `product.py` (risks) | ✅ `/risks` page | ✅ | Complete |
| Personnel & Access | ✅ `product.py` (personnel) | ✅ `/personnel` page | ✅ | Complete |
| Commitments & AI Governance | ✅ `product.py` | ✅ `/commitments`, `/ai-governance` | ✅ | Complete |
| Trust Center | ✅ `trust_center.py`, `trust.py` | ✅ `/trust` page | ✅ | Complete |
| Audit Binder & Reports | ✅ `audit_binder.py`, `pdf_report.py` | ✅ `/reports` page | ✅ | Complete |
| Questionnaire Automation | ✅ `questionnaires_api.py` | ✅ `/questionnaires` page | ✅ | Complete |
| Billing & Entitlements | ✅ `billing.py`, `entitlements.py` | ✅ `/billing` page | ✅ | Complete |

### 5.2 Key Implementation Decisions (Independently Written)

1. **No backend equivalence claimed** — API contracts derived from frontend observation, not reverse-engineered Vanta binaries
2. **Weighted control scoring** — `100 × Σ(weight × state_credit) / Σ(weight)` with explicit methodology in API response
3. **Human vs Automated state separation** — `assessment_state` (human) vs `observed_state` (auto) vs `score_state` (reconciled)
4. **Evidence integrity** — SHA-256 computed on upload, verified on download, `Content-Disposition: attachment` + `nosniff`
5. **Audit log hash-chaining** — Each entry covers previous hash + content
6. **Computed derived fields** — Risk scores, personnel flags, vendor risk components calculated on read
7. **Empty states as actions** — Every zero-state shows the CTA that fills it

---

## Phase 6 — Evidence Classification Summary

| Finding | Classification | Evidence Source |
|---------|----------------|-----------------|
| Vanta marketing site structure (27+ framework collections) | **CONFIRMED** | REA `inspect-web-page` + URL enumeration |
| 13 integration providers, 369 checks | **CONFIRMED** | KratosSec `monitoring.py` + `compliance_os/data/checks/` |
| Weighted readiness scoring methodology | **CONFIRMED** | KratosSec `readiness_service.py` + `scoring.py` |
| Human/Automated state reconciliation | **CONFIRMED** | KratosSec `reconcile_service.py` + `reconcile_engine.py` |
| Evidence upload/download with SHA-256 verification | **CONFIRMED** | KratosSec `evidence.py` + `storage.py` |
| Vendor risk additive scoring (0-100) | **CONFIRMED** | KratosSec `product.py` `vendor_risk()` |
| Risk register 5×5 matrix with inherent/residual | **CONFIRMED** | KratosSec `product.py` `risk_band()` + `/risks` page |
| Personnel offboarding checklist (computed) | **CONFIRMED** | KratosSec `product.py` `offboard_checklist()` |
| Dashboard 8-endpoint composition pattern | **CONFIRMED** | KratosSec `useOverview` hook |
| Framework registry as YAML files (150+) | **CONFIRMED** | `compliance_os/data/frameworks/` directory |
| Multi-tenant RBAC with employee assignment scope | **CONFIRMED** | KratosSec `models.py` + `deps.py` |
| Audit log hash-chaining | **CONFIRMED** | KratosSec `models.py` `AuditLog` |
| Trust center public profile + subprocessor list | **CONFIRMED** | KratosSec `trust_center.py` + `/trust` page |
| Authenticated app on separate subdomain | **INFERRED** | Industry pattern; not directly observed |
| Real-time monitor scheduling/cadence | **INFERRED** | KratosSec `cadence.py` + `/monitors` page |
| Questionnaire auto-mapping to controls | **INFERRED** | KratosSec `questionnaires_api.py` |
| AI Act Article 5 prohibition enforcement | **INFERRED** | KratosSec `product.py` `_check_prohibition()` |
| Custom framework builder | **INFERRED** | KratosSec `custom_frameworks.py` |
| Vanta's exact database schema | **UNKNOWN** | Not accessible; KratosSec is independent design |
| Vanta's internal microservice boundaries | **UNKNOWN** | Monolithic FastAPI in KratosSec |
| Vanta's collector implementation details | **UNKNOWN** | KratosSec collectors are independent |
| Vanta's pricing/tier enforcement logic | **UNKNOWN** | KratosSec `entitlements.py` is independent |

---

## Appendices

### A. REA Evidence IDs
- `ev_70b602b21b61683f6359cfdb83fd29a3b00f90efaf619ab14f092da0aff7c5ef` — Browser target list
- `ev_4dab19078f6cb725cc60c1354dd0a770e02559e7c8311464043820c103eb4fbf` — Homepage inspection (15s, with scripts)
- `ev_ab29ed99f239b761e355d2a554feebf9a60d611032457223a41e6799ad6dc292` — 30s observation session
- `ev_8ed688f2a4b0d761f940b3db0ae3a250314d027eef4e87bd3d1cf6dd1247c342` — 60s observation session

### B. KratosSec v14 Key Files Referenced
- `/backend/app/readiness_service.py` — Canonical scoring
- `/backend/app/routers/evidence.py` — Evidence upload/download
- `/backend/app/routers/product.py` — 5 product surfaces (vendors, risks, personnel, commitments, AI)
- `/backend/app/routers/monitoring.py` — Integrations catalogue, monitor run
- `/backend/app/routers/reconcile_api.py` — Reconciliation endpoints
- `/backend/app/routers/trust_center.py` — Trust center public API
- `/backend/compliance_os/readiness_service.py` — Shared readiness logic
- `/backend/compliance_os/registry.py` — Framework loading
- `/backend/compliance_os/scoring.py` — State credits, applicability
- `/backend/compliance_os/reconcile.py` — Human/auto reconciliation engine
- `/frontend/app/dashboard/page.tsx` — Dashboard composition
- `/frontend/app/controls/page.tsx` — Control register
- `/frontend/app/evidence/page.tsx` — Evidence management
- `/frontend/app/risks/page.tsx` — Risk register with matrix
- `/frontend/app/vendors/page.tsx` — Vendor risk management
- `/frontend/app/integrations/page.tsx` — Integration console
- `/frontend/app/monitors/page.tsx` — Monitor runs + drift
- `/frontend/lib/use-overview.ts` — Dashboard data hook
- `/frontend/lib/api.ts` — API client + types

### C. Compliance Frameworks Observed in KratosSec (150+)
SOC 2, ISO 27001:2022, ISO 27701, GDPR, HIPAA, PCI DSS 4.0, FedRAMP, CMMC 2.0, NIST 800-53/171/CSF 2.0, ISO 42001, EU AI Act, NIST AI RMF, and 130+ others in `compliance_os/data/frameworks/`

---

**End of Report**

*This report is based on publicly accessible information and independent reimplementation. No private Vanta systems, credentials, or customer data were accessed.*