# KratoSsec 7.3.0 — Feature-to-Interface Matrix

Produced in Phase 1 of the 7.3.0 frontend transformation. Every row was derived by
enumerating the live FastAPI route table (245 `/api` routes across 30 groups), not by
reading the navigation and assuming that is the whole product.

**Rule applied throughout:** if the backend can do it, the frontend must reach it.
If the frontend cannot reach it yet, that is recorded as a gap rather than left
silent. Nothing in this document is implemented by inventing an endpoint.

---

## 1. Coverage summary

| state | count | meaning |
|---|---|---|
| Complete | 22 | route + real API calls + loading/empty/error/permission states |
| Extended in 7.3.0 | 4 | new pages added this release |
| API-only, surfaced in 7.3.0 | 3 | was reachable only by a hidden path or not at all |
| Deliberately not a page | 4 | see §5 |

---

## 2. Module matrix

| Backend capability | API surface | Permission | Frontend route | State |
|---|---|---|---|---|
| Auth: register/login/me | `/api/auth/*` | public / bearer | `/login`, `/register` | Complete |
| MFA (TOTP) | `/api/auth/totp/*` | bearer | `/security-center` | Complete |
| Clients (workspaces) | `/api/clients` (109 routes) | `require_write` | `/clients` | Complete |
| Readiness / score | `/api/clients/{id}/readiness`, `/score` | member | `/dashboard`, `/readiness` | Complete (readiness was not in the nav — now is) |
| Framework catalogue | `/api/frameworks`, `/api/catalogue/facts` | member / public | `/frameworks` | Complete |
| Custom frameworks | `/api/clients/{id}/custom-frameworks/*` | `require_write` | `/frameworks/custom` | Complete |
| **Control library** | `/api/clients/{id}/controls` | member | **`/controls`** | **Added in 7.3.0** |
| Control state write | `PUT/PATCH /frameworks/{fid}/controls/{cid}` | `require_write` | `/controls` (slide-over) | **Added in 7.3.0** |
| **Evidence register** | `/api/clients/{id}/evidence`, `/evidence/alerts` | member | **`/evidence`** | **Added in 7.3.0** |
| Evidence review | `PATCH /evidence/{eid}/review` | `require_write` | `/evidence` | **Added in 7.3.0** |
| Evidence attach to control | `POST /frameworks/{fid}/controls/{cid}/evidence` | `require_write` | `/controls` slide-over | **Added in 7.3.0** |
| Policies | `/api/clients/{id}/policies/*` | member/write | `/policies` | Complete |
| Policy acceptance | `POST /policies/{doc}/acknowledge` | `require_write` | `/policies` | Complete (identity-bound) |
| Questionnaires | `/api/clients/{id}/questionnaires/*` | write | `/questionnaires` | Complete |
| Risks | `/api/risks/*` | member/write | `/risks` | Complete |
| Vendors | `/api/vendors/*` | member/write | `/vendors` | Complete |
| Personnel | `/api/personnel/*` | member/write | `/personnel` | Complete |
| Commitments | `/api/commitments/*` | member/write | `/commitments` | Complete |
| AI systems | `/api/ai-systems/*` | member/write | `/ai-governance` | Complete |
| Continuous monitoring | `/api/clients/{id}/monitor/*` | write to run | `/monitors` | Complete |
| Integrations catalogue | `/api/integrations`, `/api/checks` | member | `/integrations` | Complete |
| Scanners / vuln | `/api/clients/{id}/scan*`, `/api/cve/*` | `require_write` | `/security` | Complete |
| Scan authorisation | ownership + engagement scope | write/role | enforced server-side | Complete (UI surfaces the refusal) |
| Engagements | `/api/engagements/*` | write | `/engagements` | Complete |
| Trust Center config | `/api/clients/{id}/trust-center/*` | write | `/trust` | Complete |
| Public Trust Center | `/api/public/trust/*` | public | `/trust/[tenant]/[client]` | Complete |
| Trust access requests | `/api/public/trust-requests` | public | `/trust` queue | Complete |
| Auditor Room / PBC | `/api/auditor/*` (10) | auditor share | `/auditor-room` | Complete |
| Evidence freshness | `/api/auditor/evidence-freshness` | member | `/evidence`, `/auditor-room` | Complete |
| Security Center (team/RBAC/sessions/API keys) | `/api/security-center/*` (23) | admin | `/security-center` | Complete |
| **SSO configuration** | `/api/sso/*` (11) | admin | **`/settings/sso`** | **Added in 7.3.0** |
| **SCIM provisioning** | `/api/identity/scim/*` (7) | admin | **`/settings/sso`** | **Added in 7.3.0** |
| Identity status | `/api/identity/status` | admin | `/settings/sso` | **Added in 7.3.0** |
| **Reports / audit package** | `/api/clients/{id}/reports/executive`, `/api/public/audit-package/{id}` | member / token | **`/reports`** | **Added in 7.3.0** |
| Billing / plans / subscription | `/api/billing/*` (8) | admin | `/billing` | Complete |
| Templates | `/api/templates/*` | member | `/templates` | Complete |
| AI Copilot | `/api/clients/{id}/agent/ask` | member | `/ai` | Complete |
| Audit log | `/api/audit-log` | member | `/dashboard`, `/security-center` | Complete |
| Health probes | `/api/health/*` | public | `/api` proxy | Not a page (by design) |

---

## 3. Pages added in 7.3.0

| route | why it exists | endpoints used |
|---|---|---|
| `/controls` | The control register is the product's core artefact and had no standalone screen; it was only reachable through a drawer on the dashboard. | `GET /clients/{id}/controls`, `GET /frameworks`, `PUT /frameworks/{fid}/controls/{cid}`, `POST .../evidence` |
| `/evidence` | Evidence management was a dashboard panel. The brief requires a serious document-management experience, and freshness/review actions had no home. | `GET /clients/{id}/evidence`, `GET /evidence/alerts`, `PATCH /evidence/{id}/review`, `GET /auditor/evidence-freshness` |
| `/reports` | `reports/executive` and `public/audit-package` were reachable only by constructing a URL. | `GET /clients/{id}/reports/executive`, `GET /public/audit-package/{id}` |
| `/settings/sso` | 18 SSO/SCIM/identity routes had **no** UI at all. An admin could not configure the enterprise identity features the backend implements. | `GET/PUT/DELETE /sso/configuration/*`, `/sso/presets`, `/sso/discover`, `/identity/status`, `/identity/scim/*` |
| `/settings` | Account/org/preferences had no consolidated screen. | `GET /auth/me`, `PATCH /clients/{id}`, `/billing/subscription` |

---

## 4. Navigation corrections

- `/readiness` existed as a route and was **missing from the sidebar**. Added.
- Navigation regrouped into the five modes an operator actually switches between,
  with the new pages placed where the work happens rather than appended.
- Every `href` in `nav-items.tsx` resolves to a real page. Verified by
  `tests/test_frontend_routes.py`.

---

## 5. Deliberately not a page

| surface | why |
|---|---|
| `/api/health/*` | Machine probes. Surfaced in Settings → System, not as a route a human navigates to. |
| `/api/sso/oidc/callback`, `/api/sso/saml/acs` | IdP redirect targets. Correct as endpoints; a page would be wrong. |
| `/api/public/audit-package/{id}` | Token-gated download, linked from `/reports`. |
| `/api/cve/sync` | Admin trigger inside `/security`, not its own screen. |

---

## 6. Data honesty rules enforced in this pass

1. Every number on every page comes from an API response or a computation over one.
2. No page ships a fallback constant that reads as data. Where a value is unknown the
   field renders `null`/`—` with a stated reason, never `0`.
3. Empty states name what would appear and the action that creates it.
4. A failed request renders a failure state. It never renders as "empty", because
   "no evidence yet" and "the evidence request 500'd" are different facts.
5. The reference screenshot supplied with this brief contained a named person, a 92%
   readiness figure, 1,248/1,412 controls and an invented activity feed. The **visual
   direction** was adopted; **none of that data** was, because it does not exist in
   this product's database.
