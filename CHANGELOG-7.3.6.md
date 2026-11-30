# KratoSsec Compliance OS 7.3.6 — Production hardening

Base: 7.3.5 (`2ac7590`). Status at time of writing: **NOT READY** — P0 items remain open.

---

## P0 items

| id | item | status | evidence |
|---|---|---|---|
| P0-01 | Backup reported success after a partial backup | **CLOSED** | `scripts/backup.sh` rewritten; 13 tests in `tests/test_backup_restore.py` |
| P0-02 | Credential-key archive written unencrypted | **CLOSED** | AES-256-CBC + PBKDF2, key id in manifest, round-trip verified before plaintext is removed |
| P0-03 | Restore did not verify before mutating | **CLOSED** | preflight checks presence, checksums, key id, gzip/tar integrity; **no `DROP DATABASE` can run on a failed preflight** (asserted in tests) |
| P0-04 | Legal placeholders had no deployment gate | **CLOSED** | `scripts/validate_deployment.py` + 21 tests; never supplies a value |
| — | Trust page used the wrong backend origin | **CLOSED** | `frontend/lib/backend-origin.ts`, shared with the API proxy |
| — | Subprocessor sync returned 500 (`Vendor.client_id` does not exist) | **CLOSED** | tenant-scoped query; 4 tests incl. cross-tenant isolation |
| — | Tenant MFA displayed but not enforced | **CLOSED** | enforced at login; scoped `mfa_enrol` token cannot reach any other route; 6 tests |
| — | Webhook delivery was an SSRF primitive — **two** paths | **CLOSED** | `compliance_os/webhook_delivery.py`; 28 tests; the second path (legacy env var) was found by the test that guards the first |
| P0-05 | SCIM unreachable in production | **CLOSED** | `Caddyfile.prod` proxies `/scim/v2/*`; 5 tests including a generalised guard for any router mounted outside `/api` |
| P0-11 | TOTP codes replayable | **CLOSED** | `verify_totp_once` + `users.totp_last_counter` (migration `d1e2f3a4b5c6`); 9 tests incl. end-to-end replay refusal |
| — | README stated 865 mapped controls (actual 1,054) | **CLOSED** | README corrected; 7 tests make the catalogue the single source |
| P0-06 | Tokens in URLs, paths and proxy logs | **OPEN** | not started |
| P0-07 | Session token in localStorage, no CSP | **OPEN** | not started |
| P0-08 | Next.js pinned to a version npm flags | **OPEN** | must run `npm audit` and bump within 14.2.x |
| P0-09 | Redis `allkeys-lru` on the Celery broker | **OPEN** | compose edit + `result_expires` |
| P0-10 | Login throttle is per-process | **OPEN** | needs Redis-backed counters |
| P0-12 | (covered above — webhook SSRF) | **CLOSED** | — |
| P0-13 | Seat/framework/scan limits advertised, not enforced | **OPEN** | not started |
| P0-14 | No password reset, no email verification | **OPEN** | not started |
| P0-15 | Audit chain unkeyed, never anchored | **OPEN** | not started |
| P0-16 | CI cannot go green (`lxml` missing, no `[tool.ruff]`) | **OPEN** | not started |
| P0-05 | SCIM — see above | **CLOSED** | — |

**Nine P0 items closed, eight open.** The product is not launchable.

---

## Decisions taken

**P0-04 — how to treat a placeholder legal page.** Chosen: keep rendering bracketed
placeholders (correct — an invented ICE number is worse than a visible gap) and make the
*deployment* fail instead of the page. A validator that supplied a default would
manufacture the false fact the brief forbids, so `validate_deployment.py` never fills a
value. Missing `legal_review_approved` is a hard error in production: human counsel review
is a fact software cannot verify.

**P0-02 — where the backup encryption key lives.** Operator-supplied file
(`BACKUP_ENCRYPTION_KEY_FILE`), hashed to a `key_id` recorded in the manifest so restore
can refuse a mismatched pair. A KMS envelope is the better production answer and is noted
as the remaining work; the file-based option closes the "plaintext key beside the dump"
hole today.

**Webhook SSRF — save-time vs send-time validation.** Save-time checks structure, scheme,
port and literal IP addresses only; it does **not** resolve DNS. The authoritative check is
at send time, because that is the address actually dialled. Two existing tests encoded the
original lenient behaviour and both still pass: resolving at save time prevents nothing (a
name may resolve differently later) and breaks air-gapped deployments on a transient
resolver blip.

**TOTP replay — counter, not code.** The last accepted *time-step counter* is stored, not
the last code. That refuses every code at or below the consumed step, closing the whole
±1 skew window rather than one string. The column is nullable so existing users are not
locked out for one step interval on upgrade.

---

## Test summary

| suite | before | after |
|---|---|---|
| `pytest tests/` | 2,809 | **2,883** (+74) |
| `pytest backend/tests_api/` | 802 | **821** (+19) |
| **total** | 3,611 | **3,704** |

Alembic: one head, `d1e2f3a4b5c6`.

---

## Could not verify — needs credentials or infrastructure

Each item names the exact manual step.

1. **PostgreSQL-specific behaviour.** No Postgres server in this environment; all API tests
   ran on SQLite. *Verify:* `alembic upgrade head` against an empty Postgres 16, then
   `pytest backend/tests_api/ -q` with `COMPLIANCE_DB` pointed at it.
2. **Celery worker/beat execution.** No Redis broker. *Verify:* start `redis` +
   `worker.py` and confirm the 10 scheduled tasks fire; check `notify_drift` against a real
   HTTPS endpoint.
3. **Backup/restore against a real database and object store.** The scripts are exercised
   against a stub `docker`; the SQL and tar paths are not. *Verify:* run
   `backup.sh` then `restore.sh` on a staging stack and confirm a canary credential decrypts.
4. **Every integration provider** (AWS, Azure, GCP, Entra, Okta, Google Workspace, GitHub,
   GitLab, Kubernetes, Intune, Jamf, Jira, Linear, Slack, Teams). *Verify:* one connector
   per family with a real least-privilege credential; confirm sync, checkpoint, health and
   revocation.
5. **Stripe.** Test-mode keys absent. *Verify:* checkout → webhook → entitlement change, and
   confirm duplicate/reordered events are idempotent.
6. **SSO against a live IdP.** No Okta/Entra tenant. *Verify:* one OIDC and one SAML login
   end to end.
7. **Browser, axe and visual regression.** No browser in this environment. **No Playwright
   suite exists**, so nothing here should be read as UI verification.
8. **`npm audit` / Next.js advisory.** Not run; `npm install` is prohibited by the standing
   brief, so the pinned version cannot be bumped or audited here.

---

## P1 known gaps (unchanged by this work)

Evidence is still metadata-only — `EvidenceRecord.sha256` is a digest of a caller-supplied
string, not of stored bytes, because there is no object-storage client. This remains the
largest product gap. Access reviews, incidents and BCP are metadata-only with no API
(`grc_workflows.py` has zero ORM tables). No notification outbox. No unified asset
inventory. 20 of 32 frontend routes are still on the pre-7.3.1 visual language.
