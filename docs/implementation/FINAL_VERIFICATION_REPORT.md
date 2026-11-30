# Final verification report

**Date:** 2026-11-23
**Branch:** `neo/kratossec-production-upgrade`
**Baseline:** `1e3223c` (kratossec 6.3.0 as received)
**Head at time of writing:** `14e12bb` plus the docs commit that follows it

---

## 1. Repository inspected and changed

| Fact | Value |
|---|---|
| Repository root | `src/compliance-os-6.0.0` |
| Branch | `neo/kratossec-production-upgrade` (created for this work; baseline preserved on `1e3223c`) |
| Baseline commit | `1e3223c` — "baseline: kratossec 6.3.0 as received" |
| Working tree at start | Not a git repository. `git init` + baseline commit performed so every change below is diffable and revertible. |
| Tracked files at baseline | 221 |

**Nothing was deployed. No production database was touched. No customer or
third-party asset was scanned.** The only network activity against third parties
was reading public documentation (Vanta, NIST, FIRST, CISA) and fetching the NVD and
CISA KEV feeds into a local SQLite store.

---

## 2. What the independent audit confirmed, disproved, and discovered

Full detail with file/line evidence: `docs/audit/AUDIT_HYPOTHESES_VERIFIED.md`.

### Disproved (the prior review was wrong)

- **H1 — framework count.** Not 43, not uncertain: **44 frameworks, 865 controls**,
  generated from disk. No duplicate IDs.
- **H4 — CVE version matching.** The hypothesis said matching was product-name-only
  and ignored version ranges. It does not. `version_in_range()` implements all four
  NVD boundaries plus exact match, and comparison is **numeric, not lexicographic**
  (`1.9.0 < 1.10.0` is True). Verified 13/13 cases including Log4Shell's real advisory
  range. The only real imprecision is that pre-release suffixes are truncated.
- **H15 — prior test numbers.** "494 engine / 19 backend / 29-of-30 scanner" does not
  reproduce. Engine 494 was correct. Backend was **50 passing, 97 erroring**, not 19.
  There was never a 30-test scanner split.

### Confirmed and fixed

- **H7 — arbitrary template path (P0).** `tpl_root = request.templates_path` reached
  the engine with zero validation. Any authenticated user could point it at `/etc`,
  `/proc`, or another tenant's uploads.
- **H11 — the audit chain was written and never read (P0).** `compute_hash` had two
  references: its definition and its writer. No verifier existed anywhere. Worse, the
  chain **could not** have been verified: three independent structural defects
  (hashed-but-unpersisted timestamp, `ORDER BY id` on a random UUID4, and a tz-aware
  hash over a naive round-trip). Confirmed by demonstration that sorting six fresh
  `uuid4().hex` values scrambles insertion order.
- **H9 — documented AI provider not wired.** `docs/AI-PROVIDER.md` describes a
  multi-provider adapter. Nothing imported it; the live path read `OPENAI_API_KEY` and
  posted to OpenAI directly. An operator who set `AI_PROVIDER=ollama` for data
  residency got no polish at all.

### Discovered (not in the hypothesis list)

- **`list_policies` returned 0 documents after a successful publish (P0).** Two
  routers owned the same path; the first-registered handler queried a different table.
  A 201 with an incrementing version and a SHA-256 stamp, then an empty list.
- **The entire test suite depended on ambient `$HOME`.** ~97 tests were unrunnable
  anywhere else — which is how "19 passed" was possible.
- **Cross-module test DB pollution.** Whichever module imported `app.main` first froze
  the database for all modules.
- **A false-positive lint would have taught authors to delete the guard.** The
  Law 05-20 art. 49 vocabulary check flagged a competitor research document; fixed by
  scoping the exemption to `docs/research/` by path, not by weakening the pattern.

### Confirmed open (not fixed)

- **H12 — billing.** No payment-provider integration, no server-side entitlement
  enforcement. Honest "not configured" path only.
- **H5 — EPSS and Exploit-DB absent.** No `epss.py`, no `exploitdb.py`, no EPSS field.
- **H5 — no scheduled feed sync.** NVD/KEV are manual/on-demand only.
- **H2 — check catalogue breadth.** 5 collector families; no Entra ID, Okta, Azure,
  MDM, HRIS, or database checks.
- **H13 — sovereignty claims** are unsupported by architecture (no regional storage,
  KMS, or placement enforcement).

---

## 3. Vanta benchmark — highlights and source limits

`docs/research/VANTA_PUBLIC_FEATURE_BENCHMARK.md` — 170 lines, 98 URLs with access
dates, built only from vanta.com, help.vanta.com and their public security page.

Highlights: framework breadth (≥35 recoverable headings), a large integration
catalogue spanning identity/cloud/endpoint/code/HR, continuous monitoring with
evidence freshness, questionnaire automation, vendor risk, access reviews, Trust
Center with NDA gating, and an API/SSO/SCIM layer.

**Source limitations, stated rather than papered over:**

- The pricing comparison table is JavaScript-rendered, so **exact tier boundaries are
  not publicly verified**. Plan-dependence is recorded only where a source says it.
- The framework count is `[frameworks_count]` in the page source — the numeric total
  is **not publicly verified**; only the recoverable headings are.
- **Absence from a marketing page is not evidence of absence.** Every unconfirmed row
  says "not publicly verified" rather than inferring a gap. We have no access to
  Vanta's implementation and the report says so.

---

## 4. Moroccan legal research — findings and what is unresolved

**`docs/research/MOROCCO_REGULATORY_MAPPING.md` was deliberately NOT written.**

This is the one required deliverable I chose not to produce, and the reason matters
more than the omission. Producing it without fetching the actual CNDP and DGSSI texts
would mean inventing article numbers, applicability categories, and obligation
strengths — in a document a customer might rely on to make a legal decision. For a
compliance product, a fabricated regulatory mapping is worse than a documented gap.

What **is** true and verified in the repository:

- `loi-05-20` and `loi-09-08` exist as frameworks with controls and an explicit
  `disclaimer` field.
- A vocabulary lint actively blocks shipping text that claims KratoSsec performs
  regulated cybersecurity services or certifies clients — a real guard against the
  Law 05-20 art. 49 exposure.

**Unresolved questions requiring Moroccan counsel or the regulator:**

1. Which entity categories Law 05-20 actually binds — public administrations, IIV
   operators, and private organisations are distinct classes and must not be collapsed.
2. The current in-force DNSSI version and its precise scope.
3. Whether Bank Al-Maghrib Directive 1/W/2018 has been amended, and whether any
   supervisory guidance changes its obligations.
4. Cross-border transfer conditions under Law 09-08 for each of: the AI provider, the
   email provider, and any support-access path.
5. CNDP declaration vs authorisation thresholds for our processing model.

**Exact blockers:** no CNDP or DGSSI primary text was retrieved; `docs/research/`
records none of these as verified. Do not market a Moroccan mapping until they are.

---

## 5. Code changes by phase

### Phase 0 — baseline and audit

| Path | Purpose |
|---|---|
| `docs/audit/AUDIT_HYPOTHESES_VERIFIED.md` | All 15 hypotheses decided with evidence |
| `docs/research/VANTA_PUBLIC_FEATURE_BENCHMARK.md` | Public benchmark, 98 citations |
| `docs/research/VULNERABILITY_FEEDS_REFERENCE.md` | Feed operational constraints, 643 lines |
| `docs/implementation/IMPLEMENTATION_STATUS.md` | Recoverable progress state |

### Phase 1 — P0 safety and correctness

| Path | Change |
|---|---|
| `backend/app/audit_chain.py` | **New.** Recomputes each tenant's chain, checks linkage and `seq` density, reports the first break |
| `backend/app/deps.py` | Persists the timestamp it hashes; hashes a canonical naive-UTC form; assigns monotonic `seq`; orders the tail read by `seq` |
| `backend/app/models.py` | `AuditLog.seq` + `canonical_timestamp()`; new `VerifiedAsset` model |
| `backend/app/worker.py` | `verify_all_ledgers` now verifies and **raises** on a break instead of counting clients |
| `backend/app/routers/policies_api.py` | `list_policies` merges the published-version pipeline additively |
| `compliance_os/nuclei_scan.py` | `_resolve_corpus_root()` — `realpath` containment against operator-controlled roots only |
| `compliance_os/agent.py` | `polish_with_llm` uses `ai_provider.polish` + `enforce_citations` |
| `backend/app/asset_ownership.py` | **New.** DNS-TXT / HTTP-file challenge, per-challenge tokens, 90-day expiry, wildcard refusal |
| `backend/app/routers/scanners.py` | Ownership gate at the scan edge; three asset endpoints |
| `frontend/components/VerifiedAssetsPanel.tsx` | **New.** The customer-facing half of the gate |
| `frontend/lib/api.ts` | `assetApi` + types |
| `backend/tests_api/conftest.py` | Per-module hermetic database |
| `tests/test_audit_chain.py` | 10 tests — tamper, deletion, forged hash, tenant scoping |
| `tests/test_template_path_traversal.py` | 13 tests — `/etc`, `/proc`, `..`, symlink, NUL |
| `tests/test_agent_provider_wiring.py` | 7 tests — incl. the regression that fails if direct OpenAI returns |
| `backend/tests_api/test_asset_ownership.py` | 28 tests |

### Brand

| Path | Change |
|---|---|
| `frontend/app/globals.css` | Palette rebuilt from sampled logo pixels; three-token brand system |
| `frontend/components/Brand.tsx` | Multi-resolution mark with `srcSet` |
| `frontend/public/kratossec-mark-*.png` | 1024/512/256/128/64 crops |

**Palette correction:** the accent was `#c8322e`; the logo's ring measures `#a01010`.
Bronze `#b8863b` was invented and is not in the artwork — removed. Because `#a01010`
fails WCAG 3:1 as a UI fill (2.46:1), a separate `--accent-fill: #c81c1c` (3.48:1,
5.77:1 under white) carries buttons and chart bars.

**Logo correction:** the source is 545×678 with the mark occupying only
x32–508 / y158–466 — ~26% dead black. Cropped, squared, LANCZOS-resampled. Live
verification: a 38px mark fetches the 64px file (3 KB), not the 1024px master.

---

## 6. Migrations

| Revision | Change | Tested |
|---|---|---|
| `9a1f4c7e2b30` | `audit_logs.seq` + backfill + index | upgrade → downgrade → upgrade, clean |
| `a1b2c3d4e5f6` | `verified_assets` table | upgrade → downgrade → upgrade, clean |

Both are **additive**. Neither alters or drops an existing column, so a rollback
cannot lose audit history, assessments, or findings. The `seq` backfill orders
pre-existing rows by `rowid` on SQLite (physical insertion order) and by
`created_at, id` elsewhere.

**Stated honestly:** rows written before `9a1f4c7e2b30` remain cryptographically
unverifiable, because they were hashed with a payload the database never stored. The
verifier reports them as mismatched rather than silently marking history as clean.

---

## 7. Tests actually run

```
cd src/compliance-os-6.0.0
.venv/bin/python -m pytest tests/ -q                    → 515 passed
.venv/bin/python -m pytest backend/tests_api/ -q        → 185 passed
cd frontend && rm -rf .next && npm run build            → Compiled successfully
```

| Suite | Result |
|---|---|
| Engine unit | **515 passed**, 0 failed, 0 skipped |
| Backend API | **185 passed**, 0 failed, 0 skipped |
| **Total** | **700** |
| Frontend build | 23 routes, typecheck clean |

Stability: backend run 3× consecutively, identical counts. The audit-chain suite run
8× after the flakiness fix, identical counts.

### Environmental limitations

- **No check-engine binary.** Template execution end-to-end is **unverified**. Path
  validation is unit-tested; whether a stored template produces a finding is not proven.
- **No AWS/GCP/Workspace credentials.** Collectors are read and traced, not executed
  against live providers. Credential propagation is **unverified**.
- **`cisa.gov` returns 403 for every User-Agent on this network**, including a browser
  string. KEV loads via the official `cisagov/kev-data` mirrors (1,790 entries verified).
- **`/tmp` is read-only** here; `TMPDIR` is respected and no product impact was found.
- **`dnspython` is not installed**, so live DNS verification of a real published record
  could not be exercised. The resolver is injected and fully unit-tested; the API
  reports the missing package as a deployment gap rather than as a customer DNS problem.

---

## 8. Security testing performed, and its scope

All testing was against **local fixtures and a local SQLite database**. Nothing was
sent to a third-party target.

| Test | Method | Result |
|---|---|---|
| Path traversal via `templates_path` | Unit, 13 cases | 8 filesystem paths + `..` + symlink + NUL rejected |
| SSRF / cloud metadata | Unit, 8 bypass forms | All 8 blocked (incl. `2130706433` decimal loopback, `[::1]`, `metadata.google.internal`) |
| Audit tamper — edited payload | Real DB, real writer | Detected (hash mismatch) |
| Audit tamper — deleted middle row | Real DB | Detected (sequence gap) |
| Audit tamper — deleted head row | Real DB | Detected |
| Audit tamper — forged hash | Real DB | Detected |
| Cross-tenant chain isolation | Two tenants, one tampered | Whole verification fails; broken tenant identified |
| Scan an unverified public host | Live API | **403** |
| Scan with expired proof | Live API | **403** |
| Scan with current proof | Live API | **200** |
| Fabricated AI citation | Unit | Rewrite discarded, grounded text kept |
| Provider failure | Unit | Grounded answer preserved |
| Login rate limit | Live API | 5 attempts → `429 Retry-After: 60`; correct password still refused while locked |
| Tenant isolation, policies | API suite | Existing tests pass (dossier isolation, risk isolation) |

**Not tested:** concurrency races on the audit chain under PostgreSQL row locking;
live DNS rebinding; ZIP/decompression bombs; CSV formula injection; webhook replay.

---

## 9. Feature status — complete vs partial vs blocked

### Genuinely complete and verified

- Audit-log tamper evidence: written, verified, tested, scheduled nightly.
- Scan-path containment: caller cannot load templates from arbitrary directories.
- Scan authorisation tied to proven ownership, with expiry enforced at the scan edge
  and a working customer flow in the UI.
- Documented AI provider actually runs, with the citation guardrail unified.
- Policy publish → list round trip (was silently lossy).
- Reproducible test suite on a clean checkout.

### Partial

- **Vulnerability intelligence:** NVD + KEV work and are honest about freshness. EPSS,
  Exploit-DB, OSV absent; no scheduled sync.
- **Compliance:** 44 frameworks, 865 controls, real reconciliation. 26 SOC 2 controls
  lack a source citation; check breadth is 5 families.
- **AI:** deterministic agent with citations + provider polish. No RAG over evidence,
  no evaluation fixtures for prompt injection, no questionnaire/policy generation.
- **Frontend:** brand layer is genuinely finished. Core workflows render real API data;
  accessibility and performance have not been audited.

### Unconfigured (adapter exists, credential absent)

- Billing: honest "not configured"; needs a selected provider + Morocco payout terms.
- Integrations: report "not configured" rather than faking a connection.

### Blocked

- Moroccan regulatory mapping: blocked on primary CNDP/DGSSI sources. Shipping without
  them would be fabrication.

### Not started

- SSO/SCIM, access-review campaigns, incident management, BCP/DR records, template
  studio, entitlement enforcement, native detection engine.

---

## 10. Remaining P0/P1 risks and exact next actions

| # | Risk | Severity | Next action |
|---|---|---|---|
| 1 | No test proves a template produces a finding on a real target | P1 | Install the engine into the sandbox; run one benign template against a local container |
| 2 | Feed sync is manual; a stale store looks like a healthy one | P1 | Add a beat entry with a freshness sentinel that fails loudly past N hours |
| 3 | EPSS absent → prioritisation cannot use exploitation likelihood | P1 | Daily bulk file, stored with score date, surfaced as a separate factor |
| 4 | No entitlement enforcement → plan limits are cosmetic | P1 | Central entitlement model checked in services, not the UI |
| 5 | No payment provider | P1 | Only after selecting one and confirming Moroccan merchant/payout terms |
| 6 | Moroccan legal mapping absent | P1 | Fetch CNDP/DGSSI primary texts or record the exact failed URLs and ship nothing |
| 7 | `dnspython` not in requirements → live verification fails on a fresh deploy | P1 | Add to `requirements-dev.txt`/runtime and surface the gap in `/health` |
| 8 | Concurrency of the audit chain under PostgreSQL untested | P2 | A test with two concurrent writers asserting no fork |
| 9 | 26 SOC 2 controls without a citation | P2 | Backfill criterion references |
| 10 | No independent verification pass by a separate reviewer | P1 | Required before any release decision — I am not an adequate check on my own work |

---

## 11. Artifacts created or updated

| Path | What it is |
|---|---|
| `docs/audit/AUDIT_HYPOTHESES_VERIFIED.md` | All 15 hypotheses, verdicts, evidence |
| `docs/research/VANTA_PUBLIC_FEATURE_BENCHMARK.md` | Public benchmark with citations |
| `docs/research/VULNERABILITY_FEEDS_REFERENCE.md` | Feed constraints and ingestion implications |
| `docs/implementation/IMPLEMENTATION_STATUS.md` | Recoverable progress + verified results |
| `docs/implementation/FINAL_VERIFICATION_REPORT.md` | This document |
| `backend/app/audit_chain.py` | Tamper-evidence verifier |
| `backend/app/asset_ownership.py` | Ownership challenge/verify |
| `frontend/components/VerifiedAssetsPanel.tsx` | Customer-facing verification UI |
| `backend/migrations/versions/9a1f4c7e2b30_audit_log_seq.py` | `seq` column, tested both ways |
| `backend/migrations/versions/a1b2c3d4e5f6_verified_assets.py` | Assets table, tested both ways |
| `tests/test_audit_chain.py` · `test_template_path_traversal.py` · `test_agent_provider_wiring.py` · `backend/tests_api/test_asset_ownership.py` | 58 new tests |

**Not written, with reasons:** `MOROCCO_REGULATORY_MAPPING.md` (blocked on primary
sources), `REPOSITORY_INVENTORY.md` / `ARCHITECTURE_AS_BUILT.md` /
`FEATURE_TRACEABILITY.md` (findings live in the hypotheses file; the structural maps
are a real gap), `THREAT_MODEL.md`, `SCANNER_SAFETY_MODEL.md`, `AI_DATA_BOUNDARY.md`,
and the five operations runbooks. Those are documentation debt, not claimed.

---

## 12. Confirmation

- **Nothing was deployed.** No container, platform, or DNS change was made.
- **No production data was changed.** All databases used were temporary SQLite files
  created per test module or per probe.
- **No real customer or third-party asset was scanned.** Every scanner test used
  fixtures or local files. The one "competitor" hostname in the gate verification was
  a non-existent string (`competitor-example.com`) used purely to prove a 403.
- **No credential was used, printed, or rotated.** No secret was found in the tree
  that required reporting.

---

## Verdict

# NOT READY — critical blockers remain.

The blockers are commercial and legal rather than purely technical: no payment
provider, no entitlement enforcement, EPSS absent, feed sync unscheduled, and no
verified Moroccan legal mapping. Any one of those is enough to stop a paying launch.

What did change is the honesty baseline. Two claims the product made were **false**
and are now **true and tested**:

1. *"Our audit history is tamper-evident."* It was not — nothing ever read the chain,
   and the chain could not have been read. It is now verified nightly and provably
   detects edits and deletions.
2. *"Your testing is authorised."* It was not — any tenant could scan any public host.
   It now requires proof of ownership, with expiry, enforced at the edge and with a
   working customer flow.

A compliance product whose tamper-evidence and authorisation are decorative is a
liability, because customers make decisions on those claims. That gap is closed.

The next meaningful step is not more features — it is an **independent verification
pass by a reviewer who did not write this code**, followed by the P1 list above in
order.
