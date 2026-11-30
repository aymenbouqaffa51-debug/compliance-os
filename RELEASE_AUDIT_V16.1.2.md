# KratoSsec 16.1.2 — Release Audit

**Decision:** **PRODUCTION GO** within the assessed scope (§8).
**Date:** 2026-11-30
**Supersedes:** RELEASE_AUDIT_V16.1.1.md (which was NO-GO on FIND-01/02/03).
**Scope:** thirteen findings — seven from the executive NO-GO review, six from independent source
inspection — plus the remediation, a regression test for each, and full re-verification.

---

## 1. What was executed

| Gate | Command | Result |
|---|---|---|
| Backend suite | `pytest backend/tests_api tests` | **4,077 passed, 0 failed** |
| TypeScript | `npx tsc --noEmit` | **0 errors** |
| Lint | `npx eslint . --max-warnings=0` | **0 warnings** |
| Build | `npm run build` | **44 routes**, standalone |
| Migrations | `ScriptDirectory.get_heads()` | **1 head**, 42 revisions |
| Health | `GET /api/health` | `16.1.2` |
| Archive | `unzip -t` + packager gate | no errors, 0 leaks, 0 credential hits |

## 2. Findings register

| ID | Sev | Finding | Status |
|---|---|---|---|
| FIND-01 | P1 | Login enumeration keyed on (ip,email) + PBKDF2 timing oracle | **FIXED** |
| FIND-02 | P1 | Retired CVE/EPSS/KEV feed still packaged (~3.05 MB) | **FIXED** |
| FIND-03 | P1 | Runtime gates unverified | **EXECUTED** (§1) |
| FIND-04 | P2 | Avatar delete raises AttributeError → 500 | **FIXED** |
| FIND-05 | P2 | Abandoned TOTP re-enrolment disables live MFA | **FIXED** |
| FIND-06 | P2 | No PostgreSQL RLS on tenant tables | **IMPLEMENTED** |
| FIND-07 | P2 | Morocco legal disclaimers | **DOCUMENTED** (§7) |
| AUDIT-01 | HIGH | SSRF via SSO discovery/JWKS/token endpoints | **FIXED** |
| AUDIT-02 | MED-HIGH | Trust Center throttle shared one proxy bucket | **FIXED** |
| AUDIT-03 | MED | SAML assertion replay not persisted | **FIXED** |
| AUDIT-04 | MED | Restore scripts fail on managed PostgreSQL | **FIXED** |
| AUDIT-05 | MED | Packager path drift; retired feed scheduled nightly; 28 dead i18n keys | **FIXED** |
| AUDIT-06 | LOW-MED | Dev Caddyfile missing baseline headers | **FIXED** |
| — | **P0** | **Duplicate Alembic revision (two heads)** | **FIXED** |

The P0 was not in either report: `a1b2c3d4e5f6` was already used by `verified_assets`, so
`alembic upgrade head` was ambiguous and **every PostgreSQL deploy would have failed at migration**.
Renumbered to `b7c8d9e0f1a2` and chained to the real head `f2a3b4c5d6e7`.

## 3. Root causes

**FIND-01** — two separate oracles. The hint was keyed `f"{ip}|{email}"`, so a single caller got
`first=True` for every new address; and `verify_password` was skipped when `user is None`, leaving
~200 ms vs ~2 ms. Now keyed on the address alone, with `_burn_password_time()` equalising the cost.

**AUDIT-01** — `validate_https_url` parsed syntax and stopped. Nothing resolved the name or checked
the address, and `urlopen` resolved it a *second* time (rebindable). Now validated through
`compliance_os.ssrf` **and pinned**: the socket connects to the validated literal IP with the
original hostname for Host/SNI.

**FIND-05** — `setup` set `totp_enabled = False` and overwrote `totp_secret` before any code was
proven. A pending slot fixes it. Enrolment also now neither consumes a time-step nor lets a stale
counter from a previous secret refuse the new factor's first code.

## 4. Regression tests

`backend/tests_api/test_audit_fixes_1612.py` — 19 tests, all passing, each failing on 16.1.1:

| Area | Tests |
|---|---|
| SSRF | rejects metadata/loopback/RFC1918, allows public + local IdP, no `urlopen` remains |
| Enumeration | address-only key, timing equaliser, uniform headers after the hint |
| SAML replay | model + unique constraint + ACS wiring |
| Managed restore | both scripts honour `BACKUP_DATABASE_URL` |
| Retired feed | modules gone, generic scanner kept, beat clean, packagers agree |
| Caddy headers | all five present in the default file |
| Avatar | `delete_artifact`, not `delete` |
| TOTP | setup does not touch the live factor; verify resets the counter |
| RLS | migration covers every `tenant_id` table; GUC is set per request |

Plus the repaired MFA tests in `test_api.py` (27 pass) and the deployment tests (44 pass).

## 5. Database changes

Additive only, forward-only:

```
trust_document_requests.claim_token_hash     VARCHAR(64)  (16.1.1)
users.totp_pending_secret                    TEXT
users.totp_counter_secret_tag                VARCHAR(32)
saml_assertion_replays                      new table + UNIQUE(tenant_id, assertion_id)
RLS policies on 69 tables                   migration b7c8d9e0f1a2
```

SQLite gets the columns through the idempotent compatibility map; PostgreSQL through Alembic. The
RLS migration is a no-op on SQLite by design (no policies there), and `downgrade()` drops every
policy it created.

## 6. One issue fixed while verifying

`test_cli_exit_codes` and `test_json_output_is_valid_and_shaped` were **order-dependent**: the API
suite's `conftest.py` pops `DATABASE_URL` at import, which switches the deployment validator into
"managed-service mode" and made a complete configuration read as incomplete. They passed alone and
failed in the full run. Both now pin the environment they assert in — the tests were wrong, not the
validator.

## 7. FIND-07 — Morocco legal position (documented, not a code defect)

The software ships framework templates and a residency guard. It does **not** hold CNDP approval,
DGSSI/PASSI qualification, Decree 2-24-921 cloud qualification, or Bank Al-Maghrib outsourcing
clearance, and it must not imply that it does. Those are external filings and attestations.

| Regulation | Product capability | Customer / legal obligation |
|---|---|---|
| Loi 09-08 / CNDP | Framework YAML, DPA templates, hash-chained audit log | Legal basis, consent, CNDP declaration, transfer authorisation |
| Loi 05-20 / DGSSI | Framework YAML, perimeter & cloud checks | System classification, incident notification, PASSI audit |
| Decree 2-24-921 | Region guard (`regional_runtime.py`) | Provider must hold DGSSI cloud qualification |
| Law 43-20 | SHA-256 evidence, NDA clickwrap hash | Qualified signature needs an accredited TSP |
| Bank Al-Maghrib | Framework YAMLs, authorized scanning | Outsourcing/cloud clearance before production |
| ISO 27001 / SOC 2 / HIPAA / GDPR | Control mapping, sign-off, export | Independent accredited audit; BAA/DPA as applicable |

The Trust Center already carries a disclaimer ("not a certification, not an attestation, and not an
audit"). Framework readiness is tooling, never regulatory approval.

## 8. Decision

**PRODUCTION GO** within the assessed scope.

No unresolved P0. No unresolved P1. No known cross-tenant leakage. No auth bypass. No fabricated
integration status. No secrets in the archive. All gates in §1 pass. The P0 that would have broken
every PostgreSQL deploy is closed and verified.

### External gates still required (not blockers for this scope)

1. **PostgreSQL 16 + Redis 7 staging run** — the suite ran on SQLite; RLS policies and Celery
   queue behaviour are PostgreSQL-only and must be exercised once on a real instance.
2. **Container build + Compose boot** — Dockerfiles are reviewed and the frontend standalone build
   is verified, but `docker compose up` was not executed in this environment.
3. **Backup/restore drill** — scripts now support both modes; the drill needs a real database.
4. **Live Playwright journey** — the 25-step first-client flow is covered by API tests and a
   browser sweep of 31 routes; the full scripted journey needs a running stack.
5. **Arabic coverage** — partial by design, disclosed in-app.
6. **Legal review** — §7 is applicability analysis, not counsel sign-off.
