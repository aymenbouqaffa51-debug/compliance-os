# Reimplementation Plan — KratosSec v14 (Vanta-Parity Compliance Platform)

**Objective:** Build a production-ready, multi-tenant B2B SaaS compliance platform for the Moroccan market, achieving feature parity with Vanta's core application surfaces while adding Morocco-specific capabilities (Loi 09-08, CNDP, Arabic/French UI, local data residency).

**Base:** KratosSec v14 codebase at `/home/charo/Downloads/project/kratossec-v14` — already implements Vanta-parity features.

---

## Phase 0: Foundation & Morocco Localization (Weeks 1-2)

### 0.1 Infrastructure Setup (Morocco)
- [ ] **Data Residency:** Provision PostgreSQL + MinIO in Casablanca (Maroc Telecom Cloud / AWS MES1 / Azure Morocco)
- [ ] **Domain & TLS:** `kratossec.ma` + `app.kratossec.ma` with Let's Encrypt / Caddy
- [ ] **Email:** Configure SMTP via Mailgun/SendGrid with Moroccan IP reputation
- [ ] **Monitoring:** Prometheus + Grafana + Loki (self-hosted in same VPC)
- [ ] **CI/CD:** GitHub Actions → Docker images → Coolify / Portainer on Moroccan VPS

### 0.2 Internationalization (i18n)
- [ ] **Languages:** English (en), French (fr), Arabic (ar) — RTL support for Arabic
- [ ] **Locale Files:** Extend `frontend/lib/messages/*.ts` with `ar` translations
- [ ] **Date/Number:** `fr-MA` / `ar-MA` formatting (DD/MM/YYYY, space thousands separator)
- [ ] **Currency:** MAD (Moroccan Dirham) for billing display
- [ ] **RTL CSS:** Add `[dir="rtl"]` variants in `globals.css` + Tailwind `rtl:` modifiers

### 0.3 Legal & Compliance (Morocco)
- [ ] **Loi 09-08:** DPA enforcement for all processors (already in vendor risk logic)
- [ ] **CNDP Registration:** Add CNDP declaration number field in workspace settings
- [ ] **Data Localization:** Enforce storage backend in Morocco (config flag)
- [ ] **Audit Trail:** Hash-chained audit log meets Article 19 requirements
- [ ] **Privacy Policy:** Moroccan law-compliant template in `/legal/privacy`

---

## Phase 1: Core Platform Hardening (Weeks 3-4)

### 1.1 Authentication & Authorization
- [ ] **MFA:** TOTP (existing) + SMS (existing) + **WebAuthn/FIDO2** (new — Moroccan banks require)
- [ ] **SSO:** SAML 2.0 + OIDC (existing) + **Morocco e-ID integration** (future)
- [ ] **SCIM 2.0:** Full provisioning/deprovisioning (existing)
- [ ] **Session Security:** Rotate refresh tokens on privilege change, device fingerprinting
- [ ] **Rate Limiting:** Per-tenant adaptive limits (stricter for auth endpoints)

### 1.2 Multi-Tenancy & RBAC
- [ ] **Tenant Isolation:** Verify all queries scope to `tenant_id` (audit with SQL comments)
- [ ] **Role Matrix:** Platform Admin > Consultant > Client Admin > Client Member > External Auditor > **Employee (scoped)**
- [ ] **Employee Assignments:** Control-level assignments (existing) + **Policy/Task assignments**
- [ ] **Impersonation:** Platform admin can impersonate tenant admin (audit logged)

### 1.3 Database & Migrations
- [ ] **Alembic:** All migrations tested on PostgreSQL 16
- [ ] **Indexes:** Add composite indexes for dashboard queries (client_id + framework_id + state)
- [ ] **Partitioning:** `audit_logs` partitioned by month (retention: 7 years per Loi 09-08)
- [ ] **Backup:** Daily logical (pg_dump) + continuous WAL archiving to MinIO

---

## Phase 2: Compliance Engine Enhancement (Weeks 5-7)

### 2.1 Framework Registry (Morocco-Specific)
- [ ] **Add Moroccan Frameworks:**
  - `loi-09-08` — Personal Data Protection (Morocco)
  - `cndp-guidelines` — CNDP Security Guidelines
  - `bam-circulaire-40-g-2007` — Banking (Bank Al-Maghrib)
  - `bam-crowdfunding-internal-control-4-w-2022` — Bank Al-Maghrib Circular 4/W/2022 (crowdfunding company internal control; reference-only, not cloud outsourcing)
  - `morocco-law-07-03` — Cybersecurity Law
  - `morocco-law-31-08` — Consumer Protection
  - `morocco-law-43-20` — Digital Trust
  - `morocco-dnssi` — DNSSI Guidelines
  - `morocco-national-cybersecurity-strategy-2030` — National Strategy
- [ ] **Bilingual Controls:** Control titles/guidance in French + Arabic
- [ ] **Mapping:** Auto-map Moroccan frameworks → ISO 27001 / SOC 2 / GDPR

### 2.2 Scoring & Reconciliation
- [ ] **Weighted Scoring:** Already implemented — verify methodology export for auditors
- [ ] **Automated Override:** Critical/High/KEV veto (existing) — add **Moroccan CVE feed** integration
- [ ] **Applicability Engine:** Client facts (sector, headcount, region) + **Moroccan sector codes** (NACE Morocco)
- [ ] **Evidence Freshness:** 90-day default cadence, configurable per framework

### 2.3 Collector Framework (13 Providers + Morocco)
- [ ] **Existing 13:** AWS, GCP, Azure, Google Workspace, Cloudflare, Entra, K8s, Okta, DB, MDM, Perimeter, GitHub, CI/CD
- [ ] **Add Moroccan Collectors:**
  - `maroc-telecom-cloud` — Maroc Telecom Cloud API
  - `aws-morocco` — AWS Middle East (Bahrain) region checks
  - `azure-morocco` — Azure UAE North (closest)
  - `ovh-morocco` — OVHcloud Casablanca
- [ ] **Credentialless Perimeter:** Enhanced for `.ma` domains (SSL, DNS, CNDP compliance headers)

---

## Phase 3: Product Surfaces — Feature Parity + Morocco (Weeks 8-12)

### 3.1 Dashboard (`/dashboard`)
- [ ] **KPI Localization:** MAD currency, French/Arabic labels
- [ ] **Attention Banner:** Include CNDP-specific alerts (overdue DPA = Loi 09-08 violation)
- [ ] **Empty States:** CTA text in French/Arabic
- [ ] **RTL Layout:** Mirror dashboard for Arabic

### 3.2 Controls (`/controls`)
- [ ] **Framework Selector:** Group by region (International / Morocco / Custom)
- [ ] **Control Detail:** Bilingual objective/guidance
- [ ] **Evidence Types:** Add Moroccan-specific evidence (CNDP declaration, DNSSI attestation)
- [ ] **Export:** PDF/Excel with French/Arabic headers

### 3.3 Evidence (`/evidence`)
- [ ] **Storage:** Enforce Morocco data residency (config flag)
- [ ] **Artifact Types:** Add `cndp_declaration`, `dnssi_attestation`, `bam_approval`
- [ ] **Review Cadence:** Default 90 days, Loi 09-08 requires annual review
- [ ] **SHA-256:** Existing — verify with Moroccan forensic standards

### 3.4 Vendors / TPRM (`/vendors`)
- [ ] **Moroccan Categories:** Add `telco`, `banking`, `government`, `payment` (CMI, HPS)
- [ ] **Data Residency Flag:** Vendor stores data in Morocco? (Y/N/Partial)
- [ ] **DPA Template:** Pre-filled Moroccan DPA (Loi 09-08 Article 7 compliant)
- [ ] **Subprocessor Join:** Include Moroccan subprocessors from trust center

### 3.5 Risks (`/risks`)
- [ ] **Moroccan Risk Categories:** `regulatory`, `data-sovereignty`, `cndp-enforcement`
- [ ] **Likelihood Factors:** CNDP audit probability, sector-specific
- [ ] **Treatment Options:** Add `localize-data`, `obtain-cndp-approval`

### 3.6 Personnel (`/personnel`)
- [ ] **Moroccan Employment Types:** `permanent`, `contractor`, `stagiaire`, `freelance`
- [ ] **CNSS Integration:** Background check includes CNSS verification
- [ ] **Offboarding:** Add Moroccan labor law steps (preavis, indemnités)
- [ ] **Access Review:** Annual mandatory for privileged (Loi 09-08)

### 3.7 Trust Center (`/trust`)
- [ ] **Public Page:** `/t/{slug}` in French/Arabic/English
- [ ] **CNDP Badge:** Display CNDP registration number
- [ ] **Data Residency Badge:** "Hosted in Morocco 🇲🇦"
- [ ] **Access Request:** NDA in French/Arabic, e-signature via DocuSign/Yousign

### 3.8 Questionnaires (`/questionnaires`)
- [ ] **Moroccan Templates:** CNDP vendor assessment, BMCE/Bank Al-Maghrib due diligence
- [ ] **Auto-Response:** Map to Moroccan framework controls
- [ ] **Export:** PDF with Moroccan legal formatting

---

## Phase 4: Morocco-Specific Features (Weeks 13-15)

### 4.1 CNDP Compliance Module
```
New Page: /cndp-compliance
- Declaration status tracker (initial, annual, modification)
- Data processing inventory (Article 14)
- DPIA workflow (Article 19) — trigger, assess, document, consult CNDP
- Data subject rights portal (access, rectification, erasure, portability)
- Breach notification: 72-hour CNDP + affected individuals
- Cross-border transfer: CNDP authorization tracker
```

### 4.2 Banking Compliance (Bank Al-Maghrib)
```
New Page: /banking-compliance
- Circulaire 40-G-2007: Outsourcing register
- Cloud outsourcing: underlying Bank Al-Maghrib source must be independently identified; Circular 4/W/2022 is crowdfunding internal control and is not a generic cloud-outsourcing rule.
- Intrusion testing (3-W-16): Annual pen test tracker
- PSD2/M-Payment: API security, strong customer authentication
```

### 4.3 Government & Public Sector
```
New Page: /public-sector
- DNSSI homologation workflow
- PGSI (Politique Générale de Sécurité des Systèmes d'Information)
- Cloud decree (2-24-921): Qualified provider verification
- RGPD Morocco alignment tracker
```

### 4.4 Arabic/French Document Generation
- [ ] **PDF Templates:** Jinja2 + WeasyPrint with RTL support
- [ ] **Fonts:** Amiri (Arabic), Inter (Latin) — self-hosted
- [ ] **Legal Numbering:** Moroccan legal document numbering (e.g., `PV-CNDP-2024-00123`)

---

## Phase 5: Billing, Entitlements & Go-to-Market (Weeks 16-18)

### 5.1 Pricing Tiers (MAD)
| Tier | Monthly (MAD) | Annual (MAD) | Frameworks | Integrations | Users | Support |
|------|---------------|--------------|------------|--------------|-------|---------|
| **Startup** | 2,500 | 25,000 | 3 | 5 | 5 | Email |
| **Professional** | 7,500 | 75,000 | 10 | 13 | 20 | Priority |
| **Enterprise** | 20,000 | 200,000 | Unlimited | 13 + Custom | Unlimited | Dedicated |
| **Gov/Bank** | Custom | Custom | Regulatory | All + On-prem | Unlimited | 24/7 |

### 5.2 Payment Integration
- [ ] **CMI / HPS:** Moroccan payment gateway (cards, CMI 3D Secure)
- [ ] **Bank Transfer:** Auto-reconcile with invoice reference
- [ ] **Facture.ma:** Electronic invoicing (Morocco mandate)
- [ ] **VAT:** 20% TVA handling, auto-calculate on invoices

### 5.3 Entitlements (Feature Flags)
- [ ] **Per-tier limits:** Frameworks, integrations, users, API calls, storage
- [ ] **Add-ons:** Auditor room, custom frameworks, on-prem collector, CNDP module
- [ ] **Usage Metering:** Daily aggregation → billing events

---

## Phase 6: Testing, Security & Launch (Weeks 19-22)

### 6.1 Test Coverage
| Layer | Target | Tools |
|-------|--------|-------|
| Unit | 80%+ | pytest, vitest |
| Integration | 70%+ | pytest + testcontainers |
| E2E | Critical paths | Playwright (en/fr/ar) |
| Contract | 100% API | schemathesis |
| Load | 1000 concurrent | k6 |
| Security | SAST/DAST | bandit, OWASP ZAP |

### 6.2 Security Hardening
- [ ] **Penetration Test:** Third-party (Moroccan CREST-certified)
- [ ] **Dependency Scan:** `pip-audit`, `npm audit`, `cargo audit`
- [ ] **Secrets:** Rotate all keys, use HashiCorp Vault / AWS Secrets Manager
- [ ] **WAF:** Cloudflare / ModSecurity rules for Morocco threat intel
- [ ] **DDoS:** Cloudflare Pro / AWS Shield

### 6.3 Compliance Validation
- [ ] **Loi 09-08 Audit:** Internal audit against Articles 14, 19, 20, 24, 28
- [ ] **CNDP Pre-Assessment:** Simulated CNDP inspection
- [ ] **ISO 27001:** Stage 1 readiness (for own certification)
- [ ] **SOC 2 Type 1:** Readiness for auditor review

### 6.4 Launch Checklist
- [ ] **Documentation:** User guides (FR/AR/EN), API docs, admin guide
- [ ] **Support:** Intercom/Crisp with FR/AR support, SLA per tier
- [ ] **Status Page:** status.kratossec.ma (Cachet / Statping)
- [ ] **Onboarding:** Automated email sequence, video tutorials (FR/AR)
- [ ] **Migration Tool:** Vanta/Drata → KratosSec import (CSV + API)

---

## Phase 7: Post-Launch Roadmap (Months 6-12)

### 7.1 Advanced Features
- [ ] **AI Governance:** EU AI Act + Morocco AI readiness (NIST AI RMF localized)
- [ ] **Continuous Compliance:** Real-time drift → Slack/Teams/Email alerts
- [ ] **Policy Generator:** AI-assisted policy drafting (Moroccan legal templates)
- [ ] **Vendor Portal:** Self-service vendor questionnaire + evidence upload
- [ ] **Audit Marketplace:** Connect with Moroccan CNDP-approved auditors

### 7.2 Platform Expansion
- [ ] **On-Prem Collector:** Docker appliance for air-gapped / sovereign clouds
- [ ] **Multi-Region:** Deploy to EU (Frankfurt) for international customers
- [ ] **Partner Program:** MSP/MSSP reseller portal with white-label
- [ ] **API Marketplace:** Webhook catalog, Zapier/Make connectors

### 7.3 Morocco Ecosystem
- [ ] **CNDP API:** Direct integration for declaration submission
- [ ] **CNSS/CNIAE:** Employment verification APIs
- [ ] **OMPIC:** Business registry verification for vendor onboarding
- [ ] **Admin Digital:** Integration with `admin.digital.gov.ma` services

---

## Resource Requirements

### Team (Minimum Viable)
| Role | Count | Focus |
|------|-------|-------|
| **Full-Stack Engineer (Python/React)** | 3 | Core platform, collectors, UI |
| **Backend Engineer (Python/FastAPI)** | 2 | Compliance engine, API, integrations |
| **Frontend Engineer (Next.js/Tailwind)** | 2 | Dashboard, i18n, RTL, accessibility |
| **DevOps/Platform** | 1 | Infra, CI/CD, security, monitoring |
| **Security/Compliance** | 1 | Morocco regulations, audits, CNDP liaison |
| **Product Designer** | 1 | UI/UX, Arabic/French design system |
| **Technical Writer** | 0.5 | Documentation, legal templates |

### Infrastructure (Monthly Estimate - Morocco)
| Component | Specification | Est. Cost (MAD/month) |
|-----------|---------------|----------------------|
| **PostgreSQL** | 8 vCPU, 32 GB, 500 GB SSD, HA | 8,000 |
| **MinIO** | 3 nodes, 10 TB raw, erasure coding | 6,000 |
| **Redis** | 4 vCPU, 16 GB, cluster | 3,000 |
| **API Workers** | 4 × 4 vCPU, 8 GB (K8s) | 5,000 |
| **Frontend** | 2 × 2 vCPU, 4 GB (Vercel/Coolify) | 2,000 |
| **Monitoring** | Prometheus+Grafana+Loki (3 nodes) | 3,000 |
| **Email/SMS** | Mailgun + Twilio (Morocco) | 2,000 |
| **CDN/WAF** | Cloudflare Pro | 2,000 |
| **Backup** | Daily + WAL to MinIO | Included |
| **Total** | | **~31,000 MAD/month (~$3,100)** |

---

## Risk Register

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| CNDP regulatory change | Medium | High | Modular compliance engine, config-driven rules |
| Data residency enforcement failure | Low | Critical | Infrastructure-as-Code, automated compliance checks |
| Arabic RTL bugs | High | Medium | Dedicated RTL testing, RTL-first component library |
| Moroccan payment gateway instability | Medium | High | Dual gateway (CMI + HPS), bank transfer fallback |
| Talent shortage (Morocco Python/React) | Medium | Medium | Remote-first hiring, upskilling, partner with UM6P/1337 |
| Competitor entry (Vanta/Drata localize) | Medium | High | Morocco-first features, CNDP integration, price advantage |
| Security breach | Low | Critical | Defense in depth, regular pentests, incident response plan |

---

## Success Metrics (KPIs)

### Product
- [ ] **Time to First Value:** < 2 hours (framework selection → first monitor run)
- [ ] **Monitor Run Success Rate:** > 95%
- [ ] **Evidence Collection Rate:** > 80% of applicable controls with evidence
- [ ] **Readiness Score Accuracy:** Auditor sign-off without methodology disputes

### Business
- [ ] **MRR Target (Month 12):** 500,000 MAD/month
- [ ] **Customer Acquisition Cost:** < 15,000 MAD
- [ ] **Net Revenue Retention:** > 110%
- [ ] **Churn (Logo):** < 5% annually
- [ ] **NPS:** > 50

### Compliance
- [ ] **CNDP Audit Pass Rate:** 100% for customers using CNDP module
- [ ] **Bank Al-Maghrib Readiness:** 100% for banking customers
- [ ] **ISO 27001 Certification:** Achieved by Month 18

---

## Appendix: KratosSec v14 → Production Checklist

### Code Quality
- [ ] TypeScript `strict: true` — zero `any`
- [ ] Python `mypy --strict` — zero errors
- [ ] ESLint + Prettier + Ruff — CI gate
- [ ] Conventional commits + semantic release

### Observability
- [ ] Structured JSON logs (tenant_id, user_id, request_id)
- [ ] Distributed tracing (OpenTelemetry → Jaeger)
- [ ] Business metrics (Prometheus): `readiness_score`, `monitor_run_duration`, `evidence_uploaded_total`
- [ ] Alerting: PagerDuty/Opsgenie for API errors, monitor failures, storage full

### Documentation
- [ ] API docs (OpenAPI → Scalar/Redoc)
- [ ] Architecture decision records (ADRs)
- [ ] Runbooks for: monitor failure, reconciliation conflict, storage outage, CNDP audit
- [ ] Developer onboarding guide

---

**End of Reimplementation Plan**

*This plan transforms the Vanta-parity KratosSec v14 codebase into a Morocco-market-ready B2B SaaS platform with regulatory compliance as a first-class feature.*