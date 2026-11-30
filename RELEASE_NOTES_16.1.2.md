# KratoSsec 16.1.2 — Release Notes

## Summary

16.1.2 closes **thirteen** audit findings against 16.1.1: seven raised by the executive NO-GO
review (FIND-01…07) and six raised by the independent source inspection (AUDIT-01…06). Two were
release blockers that had not been noticed: a **two-head Alembic chain** that would have failed any
PostgreSQL deploy, and an **SSRF** through which a tenant administrator could make the server fetch
cloud instance metadata.

No feature was added. Every change is a defect repair or a scope correction.

---

## Release blockers fixed

### FIND-01 — Login enumeration and timing oracle [P1]

The one-time actionable hint was keyed on `(ip, email)`, so one caller probing ten thousand
addresses received ten thousand hints — the oracle was intact at volume. An unknown address also
returned in ~2 ms while a real one spent ~200 ms in PBKDF2, so response time alone revealed
existence.

- Keyed on the **address only**: each address is described once in its lifetime, by anyone.
- `_burn_password_time()` spends one real PBKDF2 round against a fixed dummy digest when the
  account is unknown, so both failures cost the same.
- The factor is still never disclosed before a correct password.

### FIND-02 — Retired CVE/EPSS/KEV feed still shipped [P1]

~3.05 MB of a subsystem the product no longer has.

| Removed | |
|---|---|
| `compliance_os/cve.py`, `epss.py`, `epss_history.py`, `exploitdb.py` | 115 KB |
| `compliance_os/data/cve/cves.json` | 2.9 MB |
| `scripts/enrich_cve_catalogue.py`, `docs/research/VULNERABILITY_FEEDS_REFERENCE.md` | 79 KB |
| 6 CVE-only test modules + 6 `/api/cve/*` routes + 5 nightly worker tasks | — |
| `cve_store` from `/api/scanners/status` | — |

Preserved exactly as required: `vuln_engine.py`, the 102-template corpus, CWE/severity/evidence
workflows, all generic scanner routes. `test_audit_fixes_1612.py` asserts both halves.

### FIND-03 — Unverified runtime gates [P1]

Now executed on the build host; see §Verification.

---

## Security fixes

### AUDIT-01 — SSRF in SSO outbound fetches [HIGH]

`validate_https_url` checked syntax only. A tenant administrator supplies `discovery_url`,
`jwks_uri`, `token_endpoint` and `saml_sso_url`, and the server fetched each **before any login** —
so `https://169.254.169.254/` read cloud metadata and `http://127.0.0.1:8000/` reached the API's own
loopback.

- `validate_https_url` now resolves and validates every address through `compliance_os.ssrf`
  (RFC1918, loopback, link-local, CGNAT, IPv4-mapped IPv6, single-label internal names).
- New `sso.fetch_json` / `sso.fetch_json_form` **pin** the validated IP, so a DNS rebind between
  validation and connect cannot move the socket. All four `urlopen` sites replaced; zero remain.
- An unresolvable hostname is a pass at save time (split-horizon DNS, staging IdPs) and is judged
  at fetch time, where the address is then pinned.
- `localhost` still works for a local IdP: the shape rule is relaxed only under the explicit
  loopback allowance, and the address is still required to be loopback.

### AUDIT-03 — SAML assertion replay [MEDIUM]

The ACS logged `assertion_id` but never enforced uniqueness, so a captured `SAMLResponse` could be
replayed until `NotOnOrAfter`. New `saml_assertion_replays` table with
`UNIQUE (tenant_id, assertion_id)`; the insert either wins or returns `assertion_already_used`.

### FIND-05 — Abandoned re-enrolment disabled MFA [P2]

`/totp/setup` wrote `totp_enabled = False` immediately, so closing the wizard left an MFA-protected
account with the factor switched off. Setup now writes `totp_pending_secret`; the live secret and
`totp_enabled` change only in `/totp/verify` after a code is proven. Enrolment also no longer
consumes a time-step (it is proof-of-possession, not a login), and the replay counter is bound to
its secret via `totp_counter_secret_tag` so a reseeded account is not mistaken for a replay.

---

## Correctness and operability

### AUDIT-04 — Restore failed on Azure PostgreSQL [MEDIUM]

`restore.sh` / `restore-drill.sh` hardcoded `docker compose exec postgres`, which does not exist on
a managed deployment. Both now honour `BACKUP_DATABASE_URL`/`DATABASE_URL` and use host
`pg_restore`/`psql`, matching `backup.sh`.

### AUDIT-02 — Trust Center throttle collapsed to one bucket [MEDIUM]

`trust_requests._client_ip` read `request.client.host`, which behind Caddy is always the proxy — so
20 requests in 15 minutes from one visitor blocked every other visitor. Now uses
`auth._client_ip` (trusted-proxy depth).

### AUDIT-05 — Packager drift and unused i18n [MEDIUM]

`build_release_v16.py` wrote to `release/v161/`, `package_release.py` to `release/`; both now write
to `release/v161/`. The **28** unused CVE/EPSS/KEV i18n keys were removed from both EN and FR in
`lib/messages/security.ts` (56 entries), so no translation copy describes a retired feature. EN/FR
parity is asserted by `scripts/verify_frontend_static.py` and the build still compiles 44 routes.

### AUDIT-06 — Dev Caddyfile missing baseline headers [LOW-MEDIUM]

`compose.yaml` mounts `Caddyfile`, not `Caddyfile.prod`. Added `X-Frame-Options`,
`Permissions-Policy` and `Content-Security-Policy` to match prod.

### FIND-04 — Avatar deletion returned 500 [P2]

`storage.delete` does not exist at module level; the call is `delete_artifact`. The old code raised
**after** the row was updated, leaving the file orphaned.

### FIND-06 — PostgreSQL Row-Level Security [P2]

Isolation was application-layer only. New migration `b7c8d9e0f1a2` enables RLS with a
`tenant_id = current_setting('app.current_tenant_id', true)` policy on **all 69** tenant-scoped
tables; `deps.get_principal` sets the GUC with `set_config(..., true)` (transaction-scoped, so a
pooled connection cannot carry a tenant across requests). `test_rls_coverage` asserts the migration
covers every table that has a `tenant_id`, so a new table cannot quietly ship unprotected.

### Undiscovered blocker — duplicate Alembic revision [P0]

`a1b2c3d4e5f6` was already used by `verified_assets`. Two heads meant `alembic upgrade head` was
ambiguous and any PostgreSQL deploy would fail at migration. Renumbered to `b7c8d9e0f1a2`, chained
to the real head `f2a3b4c5d6e7`. Verified: **one head, 42 revisions**.

---

## Verification

| Gate | Result |
|---|---|
| `pytest backend/tests_api tests` | **4,077 passed, 0 failed** |
| `tsc --noEmit` | 0 errors |
| `eslint . --max-warnings=0` | 0 warnings |
| `npm run build` | 44 routes, standalone |
| Alembic | 1 head, 42 revisions |
| `/api/health` | 16.1.2 |
| Archive | 0 path leaks, 0 credential hits, 0 `evidence/`, 0 `*.tsbuildinfo` |

New regression tests: `backend/tests_api/test_audit_fixes_1612.py` (19) plus the repaired MFA and
deployment tests. Every one fails against 16.1.1.

### Also fixed while verifying

- `test_cli_exit_codes` / `test_json_output_is_valid_and_shaped` were **order-dependent**: the API
  suite's `conftest.py` pops `DATABASE_URL`, which switches the deployment validator into
  "managed-service mode" and made a complete config read as incomplete. Both tests now pin the
  environment they assert in.

## Known limitations (unchanged, stated)

- Arabic workspace copy is partial; the app displays its own coverage.
- The CVE catalogue is removed by design; no server-side feed remains.
- PostgreSQL/Redis/Celery were exercised via the test suite on SQLite; a staging run on PostgreSQL
  16 with live workers remains the external gate for queue behaviour. RLS policies are likewise
  installed only on PostgreSQL (SQLite has no RLS).
- Readiness evidence, not certification.
