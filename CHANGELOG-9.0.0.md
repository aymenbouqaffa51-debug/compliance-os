# KratoSsec 9.0.0 — Enterprise Launch Edition

**Artifact:** `kratossec-9.0.0-enterprise.zip` · 967 files
**Integrity:** verify against `SHA256-9.0.0.txt` alongside the archive with `sha256sum -c SHA256-9.0.0.txt`. The hash is NOT embedded here, because editing this file changes the archive that contains it -- a self-referential checksum is always either wrong or one build out of date.

**Status: PILOT READY — not production certified.** Read "Known limitations" before any
customer-facing claim. Every number below was measured on this commit, not estimated.

---

## What this release changes

### Enterprise B2B onboarding (Phase 1)

Registration was three fields — tenant name, email, password — and it issued a session
immediately. It is now a three-step wizard that captures a real organisation profile and
leaves the customer in a populated workspace.

| Change | Detail |
| --- | --- |
| `tenants` gains 5 columns | `legal_name`, `company_size`, `country_code`, `industry`, `target_frameworks` |
| `users` gains 3 columns | `first_name`, `last_name`, `job_title` (phone reuses the existing E.164 column) |
| Migration | `f3a4b5c6d7e8` — single Alembic head |
| `/register` | 3-step wizard: identity → organisation/scope → verify |
| `GET /api/catalogue/signup-frameworks` | the 64 curated frameworks the wizard may offer |
| `POST /api/auth/discover` | work-email SSO discovery, enumeration-safe |

**The seeding rule.** A declared scope creates exactly ONE workspace carrying that scope in
`ClientRecord.footprint`. Registration writes **zero** `ControlState` rows — an assessment
must be a human act, and pre-creating state would fabricate the appearance of one. A
registration with no declared scope creates no workspace at all, so a client record is
never invented as a convenience.

**A real bug this fixed.** The wizard originally hardcoded display names, so a customer
picking "SOC 2" sent `soc2` while the catalogue calls it `soc2-tsc` — the selection was
silently discarded. The catalogue endpoint now supplies the ids, and a round-trip test
proves every id it offers actually resolves.

### Sign-in state machine

`/login` now handles SSO auto-discovery on email blur, TOTP, SMS (with resend), and
recovery codes in one flow. It also gained a **link to `/register`**, which it did not have
after registration moved to the wizard — a navigation dead-end found by the browser test,
not by a unit test.

### Security P0s closed

| Item | Was | Now |
| --- | --- | --- |
| **P0-07** CSP | none | `middleware.ts` sets CSP, HSTS, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` |
| **P0-09/10** Redis | one instance, `allkeys-lru` for both broker and cache | `redis-broker` (`noeviction`) + `redis-cache` (`allkeys-lru`) |
| **P0-10** throttle | per-process dict — allowance was 5 × workers | Redis db 1, shared, **fails closed** in production |
| **P0-13** entitlements | `seats` advertised, enforced nowhere | enforced at invite (402) and SCIM (403 `tooMany`) |
| **P0-15** audit chain | bare SHA-256 — rewritable by anyone with DB access | HMAC-SHA256 keyed from `COMPLIANCE_AUDIT_HMAC_KEY` |
| **P0-06** package tokens | GET with token in the query string | POST only; `Authorization: Bearer` or JSON body |
| **P0-16** CI | ruff unpinned, no config, `backend/app` unlinted, `lxml` never installed | pinned, configured, all three linted, green |

**On the CSP.** Three policies were measured in Chrome against a production build:
`nonce + strict-dynamic` blocked all 38 Next chunks (the page painted and never hydrated);
`nonce` alone still blocked 14 inline RSC flight-data scripts that Next 14.2 emits without
nonce attributes. The shipped policy therefore allows `'unsafe-inline'` for scripts and is
**documented as such** rather than described as a nonce policy. The directives that do
real work — `frame-ancestors`, `object-src`, `base-uri`, `form-action`, `connect-src` — are
all enforced.

### Six real defects found by finally linting `backend/app`

Adding `backend/app` to the ruff selection surfaced defects that had survived a green test
suite:

1. `security.py` used `Optional`/`Tuple` with **no typing import** — `get_type_hints()` would raise.
2. `reconcile.__all__` exported `reconcile_client`, which **does not exist** — `import *` would `AttributeError`.
3. `questionnaire.py` closed over a loop variable, one refactor from returning another question's answer.
4. `monitoring.py` called `verify_ledger()` and **discarded the result** — a broken evidence chain was reported as a successful collection.
5. `scanners.py` walked the template directory on every status request for nothing.
6. `report.py` ran a full scoring pass over every control and dropped it.

---

## Verification

Measured on this commit, in this environment.

| Gate | Result |
| --- | --- |
| `pytest tests/` | **2,883 passed** |
| `pytest backend/tests_api/` | **889 passed** |
| **Total** | **3,772 passed**, 0 failed |
| `ruff check compliance_os tests backend/app` | **All checks passed** |
| `tsc --noEmit` | **0 errors** |
| `npm run lint` | **0 warnings** |
| `npm run build` | **passes**, 34 routes |
| `alembic heads` | **exactly one**: `f3a4b5c6d7e8` |
| Fresh `alembic upgrade head` | **passes** from empty |
| Browser (Chrome 157, light + dark) | `/register` 3-step flow and `/login` verified, **0 console errors** |
| Contrast (measured) | input 15:1 dark / 19:1 light; CTA 4.83:1 — WCAG AA |
| Archive extracted and re-tested | **3,772 passed from the extracted copy**, ruff clean, migration single-head |

### Test counts by area added this release

| Suite | Tests |
| --- | --- |
| `test_b2b_onboarding.py` | 15 |
| `test_shared_throttle.py` | 12 |
| `test_audit_hmac.py` | 9 |
| `test_token_not_in_url.py` | 6 |
| `test_seat_entitlements.py` | 5 |

---

## Known limitations — read before pitching this

**1. No production launch claim is supported.** Four gaps are unchanged:

- **PostgreSQL was never exercised.** All 3,772 tests ran on SQLite. Production Compose targets PostgreSQL 16.
- **No browser test of the authenticated app.** `/register` and `/login` were driven in Chrome; the 33 internal pages were not. 33 of 34 pages still do not use `DesignSystem`.
- **SMS has never sent a message.** Hashing, expiry, attempt-cap and replay are tested; no gateway credential exists here.
- **Session tokens live in `localStorage`.** Any XSS reads them. This is the highest-value remaining security item, and it is why the CSP weakening above matters: `HttpOnly` cookies remove the payoff.

**2. Docker was not built or run.** The volume is 9.7 GB and cannot hold Postgres + 2×Redis + MinIO + backend + frontend + Caddy. `docker-compose.prod.yml` is syntactically valid and its Redis split is asserted by test, but **no container started**. Do not report a validated deployment.

**3. Mery (AI copilot) is unchanged.** Phase 2 was not started. The existing deterministic agent endpoints remain as they were.

**4. Phases 2–3 are not implemented.** No copilot drawer, no persisted conversations, no SSE, no page migration.

**5. Two dependency advisories remain** (`next` critical, `postcss` high), both requiring Next 16, which needs async `cookies()` and route-handler refactors. The critical advisory is a `next/image` disk-cache issue and this app never imports `next/image`.

**6. Backup scripts were not hardened.** AEAD/KMS envelope encryption and a signed manifest are still outstanding; no restore drill was run.

---

## Required configuration before anyone signs up

Without these the product either fails closed or degrades visibly:

| Variable | Consequence if unset |
| --- | --- |
| `COMPLIANCE_JWT_SECRET` | sessions do not survive a restart |
| `COMPLIANCE_SECRET_KEY` | generated to `.credential_key`; **not portable across hosts** |
| `COMPLIANCE_SMTP_HOST` | the mailer logs the message and reports `transport="log"` — a real customer would never receive the verification link |
| `COMPLIANCE_AUDIT_HMAC_KEY` | audit chain falls back to the unkeyed legacy digest and reports that mode |
| `REDIS_URL` / `COMPLIANCE_THROTTLE_REDIS_URL` | login fails closed in production |

---

## Upgrade notes

1. **Migration is additive.** All new columns are nullable or defaulted; no backfill is required. Existing users keep working.
2. **`mfa_method` backfill** sets `'totp'` only where `totp_enabled = 1` — a derivation from stored state, not a guess.
3. **Audit chain:** historical rows verify against the legacy digest, new rows against the HMAC. Upgrading does not accuse existing customers of tampering.
4. **`/api/public/audit-package/{id}` is now POST.** Any caller using `?token=` must move to the header or body; the old form is refused by design so the credential cannot linger in access logs.

---

## Honest classification of each capability

| Capability | Status |
| --- | --- |
| B2B onboarding wizard | **Implemented and browser-verified** |
| Sign-in (password, TOTP, SMS, recovery, SSO discovery) | **Implemented and tested**; SMS transport unbound |
| Session security | **Partially implemented** — tokens in `localStorage` |
| Audit chain integrity | **Implemented and tested**; anchoring task not scheduled |
| Entitlements | **Implemented and tested** |
| Redis isolation | **Implemented**; not exercised in a running stack |
| CSP / headers | **Implemented**; script policy weakened and documented |
| Evidence artifact storage | **Not implemented** (P1-1) |
| Mery copilot | **Not implemented** |
| Page design migration | **Not implemented** (33 of 34 pages) |
| Docker deployment | **Not verified** |
| PostgreSQL | **Not verified** |
