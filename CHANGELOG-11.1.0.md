## Production database: PostgreSQL is now actually exercised

**Previously stated as "PostgreSQL never exercised — all tests ran on SQLite."** That is no
longer true, and the reason it mattered is that the suite could not see four deployment
blockers.

Ran real PostgreSQL 16.16 in Docker and pointed `alembic` and the test harness at it. Every
item below broke `alembic upgrade head` — i.e. a **fresh production install could not be
initialised at all** — while the SQLite suite stayed green:

| # | Location | Failure on PostgreSQL |
| --- | --- | --- |
| 1 | migration `7a0b1c2d3e4f` | `WHERE is_active = 1` on BOOLEAN → `operator does not exist: boolean = integer` |
| 2 | migration `f3a4b5c6d7e8` | same class, on `totp_enabled = 1` |
| 3 | 6 columns / 4 migrations | `server_default=text("0"/"1")` → `column is of type boolean but default expression is of type integer`, so `ALTER TABLE` failed |
| 4 | `models.py`, `models_identity.py` | the same bug via `create_all()` |

All replaced with dialect-aware `sa.true()` / `sa.false()`. **SQLite DDL is byte-identical**, so
existing databases are unaffected. `accepted_version` was deliberately left on `text("1")` —
it is `Integer`, not `Boolean`, and changing it would have been a guess.

**Made it non-recurring:** `backend/tests_api/conftest.py` now accepts `KRATOS_TEST_PG_URL` and
runs the *same* suite against PostgreSQL with a private schema per module. The production
database is exercised rather than assumed.

| Backend | Result |
| --- | --- |
| SQLite (default) | **3,892 passed** |
| PostgreSQL 16.16 (`KRATOS_TEST_PG_URL`) | **1,005 passed** (full API suite) |
| `alembic upgrade head` on PostgreSQL | **58 tables, single head** |

Docker note: the daemon here cannot create bridge networks (`iptables raw` table is missing in
this kernel), so containers run with `--network host`. That is an environment constraint, not a
product one.

---

## Plan limits: one metric was defined and never read

`entitlements.require_capacity` describes itself as *"the single gate every write path calls"*.
Only **seats** and **clients** were wired to it. `scans_per_month` exists in every plan and was
read by **nothing**, so a tenant on the smallest tier could start unlimited scans regardless of
what they paid for — the server-side version of "hiding the button is not a limit".

Added `entitlements.monthly_scan_usage()` — it counts `scan_runs` inside the current UTC month
rather than keeping a counter, because a counter drifts (a failed run increments, a deleted row
does not decrement) and once it drifts nobody can tell whether the tenant is over quota or the
counter is wrong. A stored number would also be unreproducible for an auditor.

**Honest scope of that fix:** `scans_per_month` is a **soft** metric by design
(`entitlements.SOFT_METRICS`) — a scan already run is history, not a billed resource — so the
gate now *surfaces* the overage instead of refusing. The test proves the gate is **wired and
consults real usage**, not that a 409 occurs, because a 409 would not legitimately occur.

`frameworks` is a hard metric but the catalogue is read-only (no per-workspace adoption write
path), so there is nothing to gate yet.

---

## Phase 5 items that were already done

The `docs/release/PRODUCTION_GAP_REGISTER.md` in the tree is from **7.3.5** and is stale. Checked
by execution rather than reading:

| Claim in the old register | Actual state in 11.0.0 |
| --- | --- |
| Billing is a manual-invoice fallback | Stripe checkout **and** a signature-verified webhook exist (`stripe_gateway.verify_webhook`) |
| No entitlement enforcement | Enforced at 3 call sites (clients, SCIM seats, Security Center seats) + 2 scan paths added here |
| Backup fails open | Fails closed; state archive encrypted with a separate operator key recorded as `key_id` |
| Restore has no preflight | Refuses bad checksums, truncated archives, key mismatch **and schema mismatch** (added this release) |
| Evidence hash is a caller string | Digest of stored bytes, re-verified on read |

**Still open in Phase 5:** legal entity details (blocked — requires the company to be
registered, `validate_deployment.py` refuses to publish without them, which is correct) and the
onboarding funnel (no instrumentation; `onboarding` has no backend router).
