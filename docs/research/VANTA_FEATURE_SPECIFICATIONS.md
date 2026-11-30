# VANTA Feature Specifications — Detailed Functional Requirements

**Source:** KratosSec v14 implementation (Vanta-parity)  
**Classification:** CONFIRMED (implemented in parity code)

---

## 1. Automated Compliance — Evidence Collection & Monitoring

### 1.1 Integration Console
**Entry Point:** `/integrations`

**Functional Requirements:**
- Display 13 provider cards with: brand mark, category, check count, connection status
- Status states: Connected (green) / Not Connected (gray) / Awaiting Source (yellow) / Catalogue Only (gray)
- Per-provider detail panel: value proposition, permissions required, config template (JSON)
- Connect flow: provider selection → secret input → config JSON → POST /integrations
- Disconnect: DELETE /integrations/{provider} with confirmation
- System integrations strip: SMTP, TestMail status badges
- Run posture cycle: POST /monitor/run → shows real-time progress → results
- Reconcile button: POST /reconcile → syncs monitor results to control states

**Acceptance Criteria:**
- All 13 providers render with correct check counts from catalogue
- Credentialless providers (Perimeter) show "No credential required" notice
- Providers without collectors show "Awaiting Source" honestly
- Config template is valid JSON matching collector expectations
- Monitor run completes in <3 minutes for full 369 checks
- Results show PASS/FAIL/ERROR/NOT_APPLICABLE/DRIFT per check
- Drift detection flags config changes since last run

### 1.2 Monitor Runs & History
**Entry Point:** `/monitors`

**Functional Requirements:**
- KPI row: Score %, Passing, Failing, Drift count
- Run summary: sources, finish time, fingerprint, outcome badges
- Provider coverage grid: 13 cards with shipped vs live check counts, last run outcomes
- Evidence alerts: overdue/expired/expiring evidence items
- Drift section: only shows when drift.length > 0
- Filterable results table: All / FAIL / PASS / OTHER
- Per-result: check title, outcome badge, severity badge, observed value, mapped controls
- Remediation actions: Create Risk / Create Commitment from FAIL/ERROR rows
- Run history: audit log entries for `monitor.run` (last 200)

**Acceptance Criteria:**
- Score = PASS / (PASS+FAIL+ERROR) × 100
- NOT_APPLICABLE excluded from score denominator
- Drift shows human-readable diff (e.g., "sg-123: ingress rule added")
- Remediation pre-fills title/description from check details
- History shows actor, timestamp, run fingerprint

### 1.3 Automated Collectors (13 Providers)
**Backend:** `compliance_os/collectors_*.py`

| Provider | Checks | Auth Method | Key Collections |
|----------|--------|-------------|-----------------|
| AWS | 89 | AssumeRole / AccessKey | IAM, S3, EC2, RDS, CloudTrail, Config, GuardDuty, SecurityHub |
| GCP | 52 | Service Account | IAM, Storage, Compute, CloudSQL, Logging, SecurityCommandCenter |
| Azure | 36 | Service Principal | AD, Subscriptions, Storage, SQL, KeyVault, Defender |
| Google Workspace | 34 | Service Account / OAuth | Users, Groups, Drive, Admin Reports, Device Management |
| Cloudflare | 30 | API Token | Zones, DNS, WAF, Access, Zero Trust |
| Entra ID | 25 | Client Secret | Users, Groups, Conditional Access, MFA, Risky Sign-ins |
| Kubernetes | 24 | Kubeconfig / Token | RBAC, Network Policies, Pod Security, Admission Controllers |
| Okta | 20 | API Token | Users, Groups, Policies, MFA, Logs |
| Databases | 18 | Connection String | PostgreSQL, MySQL, MongoDB, Redis - encryption, access, backups |
| MDM | 16 | API Token | Jamf, Kandji, Mosyle - device encryption, lock, OS version |
| Perimeter | 13 | Domain Only | SSL/TLS, DNS, Headers, Ports, Certificates |
| GitHub | 8 | PAT / App | Repos, Branch Protection, Dependabot, Actions, Codespaces |
| CI/CD | 4 | API Token | GitHub Actions, GitLab CI - secrets, permissions, artifacts |

---

## 2. Controls & Framework Mapping

### 2.1 Control Register
**Entry Point:** `/controls`

**Functional Requirements:**
- Framework selector (multi-select from active scope)
- Search: ref, title, objective, guidance, owner, why, framework name
- Filters: Framework, Human State, Observed State, Source, Only Problems
- Sort: Priority (gap→partial→unassessed→implemented→N/A), Due, Control, Owner
- Quick filters: All, Gap, Partial, Unassessed, Implemented (with counts)
- Table columns: Ref, Control (title + why), Framework, State (badge), Evidence count, Owner, Due, Next Action
- Row click → SlideOver detail drawer
- Pagination: 40 rows/page

**Detail Drawer (SlideOver):**
- Weight, evidence count, human review status (signed off by/at)
- Automated observation: observed_state, score_state, signals (source, ref, direction, severity, detail)
- Why: reconciliation explanation or "Technical observations unavailable"
- Applicability: reason if not_applicable
- Objective & Guidance (from framework)
- Expected evidence types
- Maps to (cross-framework mappings)
- Human assessment form: state dropdown, notes (2000 char), owner, due date
- Evidence attachment: kind, summary, source, review cadence → POST evidence metadata

**Acceptance Criteria:**
- Human state stored separately from automated observation
- Critical/High/KEV signals override human "implemented" in score_state
- Not Applicable requires notes (enforced by API)
- Employee role: only assigned controls editable
- Next action button text contextual: Add Evidence / Assign Owner / Set Due / Human Review

### 2.2 Readiness Scoring
**Backend:** `readiness_service.py`, `scoring.py`

**Algorithm:**
```
For each framework:
  1. Determine applicable controls (client facts + human N/A)
  2. For each control:
     - observed_state = reconcile_engine(claims) if signals_available else not_assessed
     - human_state, human_assessed = human_assessment_state()
     - score_state = scored_control_state(applies, human, claims, signals)
  3. Apply weights: weight_by_state[score_state] += control.weight
  4. framework_score = 100 × weight_earned / weight_applicable
  5. Rollup: overall = 100 × total_weight_earned / total_weight_applicable
```

**State Credits:**
| State | Credit |
|-------|--------|
| implemented | 1.0 (100%) |
| partial | 0.5 (50%) |
| gap | 0.0 |
| not_assessed | 0.0 |
| not_applicable | Excluded from denominator |

**Automated Override Rules:**
- Critical/High/KEV claim direction="open" → vetoes human "implemented" or "not_applicable"
- Human assessment preserved in `assessment_state`
- `score_state` reflects override; `human_assessed` = true

**API Response Includes:**
- Full methodology object for auditor reproducibility
- Weight breakdown by state and exclusion source
- Evidence counts per framework
- Automated observation counts

---

## 3. Vendor Risk Management (TPRM)

### 3.1 Vendor Register
**Entry Point:** `/vendors`

**Functional Requirements:**
- Vendor form: name, category, criticality, data_access, country, status, DPA signed/ref, review_due, notes
- Risk score computed on read (additive, capped at 100):
  ```
  base = criticality_weight[criticality] + data_access_weight[data_access]
  penalties = (data_access != none AND !dpa_signed ? 20 : 0)
            + (review_due overdue ? 10 : 0)
            + (review_due not set ? 6 : 0)
  score = clamp(base + penalties, 0, 100)
  ```
- Weights: critical=40, high=30, medium=18, low=8 | sensitive=30, financial=22, personal=15, none=0
- Bands: ≥70 critical, ≥50 high, ≥30 medium, <30 low
- Score tooltip: expandable component breakdown with points + detail
- Subprocessor flag: name match against trust center subprocessor list
- DPA column: Signed (green) / Missing (red) / Not Required (gray, when data_access=none)
- Review column: date + overdue badge / "Unscheduled"
- Filters: criticality pills, DPA pills, status pills, overdue toggle, search
- KPI strip: Total, DPA coverage, Overdue reviews, High risk count

**Acceptance Criteria:**
- Duplicate name rejected (409)
- Risk score updates on every field change (live in drawer)
- DPA not required when data_access=none (not a defect)
- Subprocessor column shows "—" when no workspace selected
- High-risk vendors (critical/high band) sortable to top

### 3.2 Vendor Summary
**API:** `/api/vendors/summary`

**Metrics:**
- Total vendors by criticality/status
- DPA: required, signed, missing, coverage %
- Reviews: overdue, never scheduled
- High risk count (critical + high bands)
- Top 5 vendors by risk score
- Note explaining DPA coverage denominator

---

## 4. Risk Register

### 4.1 Risk Matrix & Register
**Entry Point:** `/risks`

**Functional Requirements:**
- 5×5 heat matrix (likelihood × impact) with cell counts
- Click cell → filters table to risks in that inherent cell
- Cell shows: score, count, band color (critical=red, high=orange, medium=blue, low=green)
- Table columns: Risk (title + category + mapped flag), Owner, Inherent (score+band), Residual (score+band), Reduction (Δ + %), Treatment, Due, Actions
- Inherent = likelihood × impact (1-25)
- Residual = residual_likelihood × residual_impact
- Reduction = inherent - residual (with %)
- Treatment derived from status: open→open, mitigating→mitigating, accepted→accepted, closed→closed
- Accepted risks require acceptance_reason (API validates)
- Filters: status, owner, search
- Drawer form: all fields + live inherent/residual score readout
- Framework refs: comma-separated, mapped to controls

**Band Thresholds (Shared with Vendors):**
| Score | Band |
|-------|------|
| 20-25 | Critical |
| 12-19 | High |
| 6-11 | Medium |
| 1-5 | Low |

**Acceptance Criteria:**
- "Not scored" shown when inherent_score=0 (no fake zeros)
- Matrix cell aria-label includes: likelihood, impact, score, band, count
- Residual inputs independent of inherent (no auto-calculation)
- Accepted without reason blocked at submit
- Overdue badge on due date past today for open/mitigating

### 4.2 Risk Summary
**API:** `/api/risks/summary`

**Metrics:**
- Total, open (open+mitigating), by status/band/category/owner
- Accepted without reason count
- Overdue count
- Unmapped count (no framework_refs)
- Avg residual score (live risks only)
- Top 5 by residual score

---

## 5. Personnel & Access

### 5.1 Personnel Register
**Entry Point:** `/personnel`

**Data Model:**
```
Personnel {
  full_name, email, role, department, employment (employee/contractor/intern),
  start_date, end_date, security_training_at, background_check,
  mfa_enabled, access_review_at, privileged, status, notes
}
```

**Computed Flags (Derived on Read):**
- training_age_months = months since security_training_at
- training_lapsed = training_age_months > 12 OR null
- access_review_age_days = days since access_review_at (negative if overdue)
- access_review_stale = privileged AND (access_review_age_days > 365 OR null)
- needs_attention = active/onboarding/offboarding AND (!mfa_enabled OR training_lapsed OR access_review_stale)

**Summary KPIs:**
- Total, by status, by employment
- Active headcount, contractors
- MFA gaps, MFA coverage %
- Training lapses
- Privileged count, privileged stale reviews
- Background check missing
- Offboarding count
- Top 10 attention list (privileged first)

### 5.2 Offboarding Checklist
**Endpoint:** `POST /api/personnel/{id}/offboard`

**Generated Checklist (Per Person):**
1. **SSO Account** — Disable IdP account (email) — REQUIRED
2. **MFA Devices** — Remove / confirm none — REQUIRED
3. **Privileged Access** — Remove admin/root/prod groups — REQUIRED (if privileged)
4. **Final Access Review** — Record before end date — REQUIRED
5. **Hardware** — Collect laptop, badge, token — REQUIRED
6. **API Tokens** — Revoke deploy keys, long-lived creds — REQUIRED (if privileged)
7. **Shared Secrets** — Rotate secrets person could read — REQUIRED (if privileged)
8. **Data Handover** — Owned records, docs, tickets — OPTIONAL
9. **Client Notification** — If contractor, notify agency — REQUIRED (if contractor)

**Acceptance Criteria:**
- Checklist derived from person record (not static template)
- Sets status=offboarding, end_date=today if not set
- Returns required_count for progress tracking
- Note: "Nothing revoked yet — work through list"

---

## 6. Evidence Management

### 6.1 Evidence Register
**Entry Point:** `/evidence`

**Functional Requirements:**
- Workspace selector (synced with AppShell)
- Upload form: file (25MB max), kind, framework+control (both or neither), summary
- SHA-256 computed server-side, stored as artifact_sha256
- Versioning: same filename → new row, version++
- Table: Item (summary + source), Framework, Control, Kind, Collected, Review State, Hash, File (download), Actions
- Review states: current, due_soon, overdue, expired, flagged
- Filter: search, review state
- Schedule review: cadence (days) + optional expiry date
- Delete: confirm → DELETE artifact + row (artifact deleted first)

**Acceptance Criteria:**
- Download re-verifies SHA-256, returns 409 on mismatch
- Content-Disposition: attachment + nosniff headers
- Unlinked evidence (no framework/control) allowed but not counted in control coverage
- Evidence freshness counts drive dashboard attention banner

### 6.2 Evidence Freshness
**API:** `/api/auditor/evidence-freshness?client_id=...`

**Counts:**
- current, due_soon, overdue, expired, flagged
- Total evidence items
- Per-item: control_id, state, next_review_at

---

## 7. Dashboard (Executive View)

### 7.1 Dashboard Composition
**Entry Point:** `/dashboard`
**Hook:** `useOverview()` — 12 independent endpoints

**Regions:**
1. **Framework Readiness** (4 cards max) — segmented bar: implemented/partial/gap/unassessed
2. **Six Pillars** — Tests failing, Controls needing evidence, Policies overdue, People MFA gaps, Vendors review overdue, Evidence needing review
3. **KPI Row** (4 cards) — Readiness gauge, Controls passing, Evidence collected, Open risks
4. **Posture by Framework** — stacked bar breakdown per framework
5. **Integration Health** — connected providers with last success/error
6. **What-Now Lists** — Recent activity, Critical items, Evidence review queue

**Empty State Handling:**
- Every region shows actionable CTA when no data
- "Add Framework" / "Connect Integration" / "Add Evidence" etc.
- No fake zeros or misleading percentages

**Attention Banner:**
- Aggregates: overdue/expired evidence + high/critical risks + due-soon evidence
- Ranked: overdue first, then by due date
- Links to evidence/risks pages

---

## 8. Trust Center & Questionnaire Automation

### 8.1 Trust Center
**Entry Point:** `/trust`

**Functional Requirements:**
- Public profile config: company name, logo, description, frameworks
- Public page: `/t/{slug}` — readiness scores, evidence highlights, subprocessor list
- Access request flow: prospect submits → admin approves → NDA → document access
- Document library: upload/download with access control
- Subprocessor list published on public page

### 8.2 Questionnaire Automation
**Entry Point:** `/questionnaires`

**Functional Requirements:**
- Import questionnaire (Excel/CSV/JSON)
- Map questions to framework controls
- Auto-respond: pull evidence from control register
- Track response status: draft, submitted, approved
- Export completed questionnaire

---

## 9. Audit & Reporting

### 9.1 Audit Binder
**Endpoint:** `POST /api/audit-binder`

**Output:** PDF with:
- Cover page: company, frameworks, date, auditor
- Readiness scores per framework (with methodology)
- Control register: all controls with state, evidence, notes
- Evidence index: filename, hash, control mapping, review state
- Auditor sign-off page
- Hash-chain proof: binder hash recorded in audit log

### 9.2 Reports
**Entry Point:** `/reports`

**Templates:**
- Readiness summary (executive)
- Gap analysis (per framework)
- Evidence inventory
- Vendor risk report
- Risk register
- Personnel access review

---

## 10. Settings & Administration

### 10.1 Workspace Settings
- General: name, sector, headcount, domain
- Frameworks: add/remove from active scope
- Members: invite, role (admin/member/employee/auditor), control assignments
- SSO: SAML/OIDC config, JIT provisioning, SCIM
- MFA Policy: enforce_mfa toggle (tenant-level)
- Billing: plan, payment method, invoices, usage

### 10.2 Platform Admin (Enterprise)
- Tenant list, impersonation
- Global entitlements
- System integrations (SMTP, TestMail)
- Audit log viewer (cross-tenant for platform_admin)

---

## 11. Cross-Cutting Concerns

### 11.1 Internationalization
- English / French (Morocco market)
- All UI strings in `lib/messages/*.ts`
- Date formatting: locale-aware (en-GB / fr-MA)
- RTL not required

### 11.2 Accessibility
- Semantic HTML, ARIA labels
- Focus management in drawers/modals
- Color contrast (WCAG AA)
- Keyboard navigation throughout
- Screen reader announcements for live regions

### 11.3 Audit Trail
- Every mutation: audit_log entry (hash-chained)
- Fields: action, object_type, object_id, actor, payload, prev_hash, hash
- Immutable: DELETE not allowed, only soft-delete via status

### 11.4 Data Residency (Morocco)
- PostgreSQL in Morocco (Casablanca/Rabat region)
- MinIO/S3 in Morocco
- No cross-border data transfer without consent
- Loi 09-08 compliance: DPA required for processors

---

## 12. Acceptance Criteria Summary

| Feature | Key Acceptance Criteria |
|---------|------------------------|
| Integrations | 13 providers, 369 checks, honest status states |
| Monitor Run | <3 min, drift detection, remediation actions |
| Controls | Human/auto separation, weighted scoring, override rules |
| Readiness | Methodology in API, auditor-reproducible |
| Vendors | Additive risk score, DPA logic, subprocessor join |
| Risks | 5×5 matrix, inherent/residual, accepted requires reason |
| Personnel | Computed flags, derived offboarding checklist |
| Evidence | SHA-256 verified download, versioning, freshness |
| Dashboard | 12 endpoints, independent failure, actionable empties |
| Trust Center | Public page, access requests, NDA workflow |
| Questionnaires | Import, map, auto-respond, export |
| Audit Binder | PDF + hash-chain proof |
| Multi-tenancy | Row-level tenant_id, 404 not 403 cross-tenant |
| RBAC | 5 roles, employee assignment scope |
| Security | Argon2id, Fernet secrets, SHA-256 evidence, nosniff |

---

**End of Feature Specifications**

*All specifications derived from KratosSec v14 implementation which achieves Vanta-parity for core compliance surfaces.*