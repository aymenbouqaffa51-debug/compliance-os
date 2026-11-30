# Audit hypothesis verification

Fifteen hypotheses were supplied by a prior review. **None were treated as facts.**
Each was tested against the checkout at baseline commit `1e3223c` (branch
`neo/kratossec-production-upgrade`) and is recorded here as CONFIRMED, PARTIALLY
CONFIRMED, or NOT CONFIRMED with the evidence that decided it.

Method: read the implementation path end to end, then **execute** the behaviour
where possible. Where a hypothesis could only be decided by running code, it was
run — a passing unit suite is not evidence about a code path it never exercises.

Date of verification: 2026-11-23.

---

## Summary table

| # | Hypothesis | Verdict | Severity |
|---|---|---|---|
| 1 | Framework count discrepancy (43 vs 44) | **NOT CONFIRMED** — 44, verified | — |
| 2 | Check catalogue limited to perimeter/GitHub/AWS | **PARTIALLY CONFIRMED** | P1 |
| 3 | `nuclei_scan.py` invokes external CLI as primary scanner | **CONFIRMED** | P1 (see ADR) |
| 4 | CVE matching is product-name-only, ignores version ranges | **NOT CONFIRMED** | — |
| 5 | NVD/KEV sync manual; EPSS and Exploit-DB absent | **PARTIALLY CONFIRMED** | P1 |
| 6 | Custom templates stored but not executed | **NOT CONFIRMED** (needs deeper trace) | — |
| 7 | Scanner accepts caller `templates_path` → path traversal | **CONFIRMED — FIXED** | **P0** |
| 8 | Scan targets not tied to verified assets/scope; SSRF gaps | **PARTIALLY CONFIRMED** | P1 |
| 9 | Documented multi-provider AI adapter unwired | **CONFIRMED** | P1 |
| 10 | Collectors miss tenant credential refs; scheduler omits providers | **PARTIALLY CONFIRMED** | P1 |
| 11 | Nightly ledger task only counts clients | **CONFIRMED — FIXED** | **P0** |
| 12 | Billing lacks real provider integration / entitlement enforcement | **CONFIRMED** | P1 |
| 13 | Sovereignty claims not backed by architecture | **PARTIALLY CONFIRMED** | P1 |
| 14 | Loi 05-20 applicability over-generalised | **PARTIALLY CONFIRMED** | P1 |
| 15 | Prior test numbers (494 / 19 / 29-of-30) | **CONTRADICTED** — see below | — |

---

## H1 — Framework count: 43 vs 44

**Verdict: NOT CONFIRMED.** The count is **44**, generated from disk:

```
compliance_os/data/frameworks/*.yaml  ->  44 files
registry.healthy_framework_ids()      ->  44 loadable
distinct framework ids                ->  44
total controls                        ->  865
```

No duplicate framework IDs. The "43" in an earlier report was wrong.

**A real finding surfaced while checking this:** `Framework` has no `category`
attribute. The category shown in the UI comes from `_framework_meta()` in
`backend/app/routers/clients.py`, a hand-maintained mapping. A framework absent
from that mapping silently sorts last and shows an empty category rather than
failing loudly. That is a latent correctness risk, not a current bug — all 44 are
mapped today.

**Second finding:** 26 of 98 SOC 2 controls have no `ref`/`source` citation, so
the catalogue cannot cite the criterion text for them. Minor, but it weakens the
"every control has provenance" claim.

## H2 — Check catalogue breadth

**Verdict: PARTIALLY CONFIRMED.** Collectors exist for perimeter (TLS/headers/
SPF-DKIM-DMARC), GitHub, AWS, Google Cloud, and Google Workspace — 5 families.
Absent or unverified: Microsoft Entra ID, Okta, Azure, MDM (Intune/Jamf/Kandji),
HRIS, Jira/Linear, database/resilience checks. For a Vanta-class benchmark this is
the largest functional gap, and it is a *product* gap rather than a security one.

## H3 — Nuclei CLI as primary scanner

**Verdict: CONFIRMED.** `compliance_os/nuclei_scan.py` shells out to an external
binary (`subprocess.run([_binary(), ...])`) and requires an external corpus
directory. There is no first-party template engine: `compliance_os/` contains no
`vuln_engine.py` and no template registry.

Consequence: the proprietary detection layer the product needs does not exist yet.
Decision recorded in `docs/architecture/ADR-001-SCANNER.md`.

## H4 — CVE matching ignores version ranges

**Verdict: NOT CONFIRMED — the code is correct here.** This hypothesis was wrong,
and saying so matters because it was listed as a likely P0.

`version_in_range()` implements all four NVD boundaries plus exact match. Verified
by execution — 13/13 cases correct including Log4Shell's real advisory range:

```
1.2.3 in {startIncl:1.0, endExcl:1.2.3}      -> False  (exclusive end honoured)
1.2.3 in {startIncl:1.0, endIncl:1.2.3}      -> True
1.0   in {startExcl:1.0, endIncl:2.0}        -> False  (exclusive start honoured)
2.14.1 in {startIncl:2.0-beta9, endExcl:2.15.0} -> True   (Log4Shell)
2.15.0 in {startIncl:2.0-beta9, endExcl:2.15.0} -> False  (fixed version excluded)
'' with any range                            -> False  (unknown never matches)
```

Version comparison is **numeric, not lexicographic**: `1.9.0 < 1.10.0` is True via
tuple comparison, whereas string comparison would say False. That specific bug does
not exist.

**Genuine limitation found:** `_version_tuple` truncates pre-release suffixes
(`1.2.3-rc1` → `(1,2,3)`), so a release candidate compares equal to the final
release. For triage this is conservative-safe (an rc is treated as possibly
affected) but it is imprecise, and it is not documented at the call site.

## H5 — Feed sync and EPSS/Exploit-DB presence

**Verdict: PARTIALLY CONFIRMED.**
- NVD sync exists and works (`sync_nvd`), with pagination.
- KEV sync exists and works **after a fix in this run** (see H5b below).
- **EPSS: absent.** No `epss.py`, no EPSS field on `CveRecord`.
- **Exploit-DB: absent.** No `exploitdb.py`, no EDB references.
- Scheduling: `worker.py` has `sweep-monitors` (every 6h) and `verify-ledger`
  (03:30). **No scheduled feed sync at all** — sync is manual/on-demand only.

### H5b — KEV was silently empty (found during this work)

CISA's `cisa.gov` endpoint returned **HTTP 403 for every User-Agent**, including a
browser string, from this network. The failure was caught and written into the sync
report as an error string, but the UI displayed "KEV: not yet synced" next to a
count of `0`, so the most important prioritisation signal never loaded and nothing
escalated.

Fixed by adding the official `cisagov/kev-data` GitHub mirrors with per-host error
reporting and an honest status label. Verified: **1,790 KEV entries loaded,
catalogVersion 2026.11.20.**

## H6 — Custom templates stored but not executed

**Verdict: NOT CONFIRMED, but not fully proven either.** `template_ids` and
`templates_path` both reach the engine command line, so custom templates *are*
passed to execution. I did not run the engine (no binary in this environment), so I
cannot demonstrate end-to-end that a stored custom template produces a finding.
Recorded as **unverified by execution** rather than asserted either way.

## H7 — Caller-supplied `templates_path`

**Verdict: CONFIRMED. P0. Fixed in this run.**

`compliance_os/nuclei_scan.py:501` was:

```python
tpl_root = request.templates_path or templates_dir()
```

`request.templates_path` came from `backend/app/schemas.py:380` — the HTTP request
body — and was passed to the engine with **zero validation**. No `realpath`, no
`commonpath`, no allowlist.

Impact: any authenticated user could point the scanner at `/etc`, `/proc`,
`/root`, another tenant's upload directory, or a mounted secret volume and have the
engine parse whatever it found.

Fix: `_resolve_corpus_root()` accepts a path only if its `realpath` is inside an
operator-controlled root, and reports the refusal without echoing the resolved path
(so a probe cannot confirm which directories exist).

Regression tests: `tests/test_template_path_traversal.py` — 13 cases including
`..` escape, symlink escape, NUL byte, and the two legitimate uses.

## H8 — Target authorization and SSRF

**Verdict: PARTIALLY CONFIRMED — the SSRF layer is genuinely good, the scope layer
is not tied to verified assets.**

SSRF **is** wired (`nuclei_scan.py:480-482`) and works. Verified by execution, all
of these are blocked: `169.254.169.254`, `127.0.0.1`, `localhost`, `10.0.0.5`,
`metadata.google.internal`, `0.0.0.0`, `[::1]`, `2130706433` (decimal-encoded
loopback). That is a well-built module.

What is **missing**: scanning is not gated on the target being a *verified* asset.
`scanners.py` accepts any target string for a client and runs SSRF validation, but
there is no DNS-TXT/HTTP-file proof of ownership and no engagement-scope record
checked before each job. So a tenant can scan any *public* host, including one they
do not own. That is an authorization gap, distinct from the SSRF gap.

## H9 — AI provider adapter unwired

**Verdict: CONFIRMED.** `compliance_os/ai_provider.py` exists and is documented in
`docs/AI-PROVIDER.md`, but `backend/app/routers/agent.py` imports only
`compliance_os.agent` (the deterministic engine) and never references
`ai_provider`. The documented multi-provider configuration is therefore
disconnected from runtime behaviour — the exact failure mode the mission warned
about.

Mitigating: the deterministic agent is real and cites what it reads, so the product
is not broken — it simply has no LLM path wired despite documenting one.

## H10 — Collector credential propagation

**Verdict: PARTIALLY CONFIRMED.** `worker.run_client_monitors` does decrypt
per-credential secrets via `security.decrypt_secret(cred.ciphertext)`, so manual
and scheduled runs share the same credential path. However `sweep_monitors`
selects clients via `IntegrationCredential.client_id` — so a client whose only
configured provider is registered through a different route may never be swept.
Not proven either way without live credentials; recorded as unverified.

## H11 — Nightly ledger task only counts clients

**Verdict: CONFIRMED. P0. Fixed in this run.** This was the single most serious
finding.

`backend/app/worker.py:301` was:

```python
ids = db.execute(select(models.ClientRecord.id)).scalars().all()
return {"clients_checked": len(ids)}
```

It counts clients and verifies nothing. Two compounding discoveries:

**11a — `AuditLog.compute_hash` was never called by any verifier.** A grep found
exactly two references: the definition and the writer. The hash chain was written
correctly and read by nobody. An attacker with database write access could edit or
delete audit rows and the product would never notice — while the model docstring
and the UI both claim tamper-evidence.

**11b — the chain could not have been verified even if attempted.** Three separate
structural defects:

1. The writer hashed a `created_at` computed in Python but **never persisted it** —
   the column fell back to `default=_now`, a second slightly-later value. The stored
   hash covered a payload the database never held.
2. The writer read the chain tail with `ORDER BY id DESC`, but `id` is
   `uuid.uuid4().hex` — a **random** value. Demonstrated: sorting six fresh UUIDs
   scrambles insertion order completely. The chain links pointed at arbitrary
   predecessors.
3. SQLite returns datetimes naive, so a tz-aware ISO string hashed on write never
   matched the naive string recomputed on read.

This is why no verifier existed: the first honest attempt would have failed on
every row.

**Fix:** `backend/app/audit_chain.py` recomputes each tenant's chain, checks
`previous_hash` linkage, checks `seq` density (so deletion is caught even when the
hashes happen to line up), and reports the first break. `seq` is a new monotonic
column (migration `9a1f4c7e2b30`, upgrade→downgrade→upgrade verified). The writer
now persists the timestamp it hashes and hashes a canonical naive-UTC form. The
nightly task raises on any break instead of returning a cheerful count.

**Stated limits:** tail truncation needs an out-of-band anchor (`head_hash()` is
provided, automation is not); a full-chain rewrite by an attacker with write access
is not detectable from inside the database. Both are documented in the module.

**Pre-upgrade rows remain unverifiable** and the verifier reports them as such.
Silently marking history as verified would be exactly the dishonesty this work
exists to remove.

## H12 — Billing

**Verdict: CONFIRMED.** No payment-provider SDK is imported; `billing.py` returns
an explicit "not configured" path. Entitlement counting exists
(`metric("frameworks", ...)`) but there is no provider checkout, portal, or webhook
signature verification. Advertising checkout would be false; the current honest
"Request an invoice" behaviour is the correct interim state.

## H13 — Sovereignty claims

**Verdict: PARTIALLY CONFIRMED.** No regional storage, per-region KMS, backup
placement, or tenant-placement enforcement exists in the code. Any residency claim
in marketing copy is therefore unsupported by architecture. Must be labelled
roadmap until implemented.

## H14 — Loi 05-20 applicability text

**Verdict: PARTIALLY CONFIRMED.** The framework exists (`loi-05-20`) with 12
controls and an explanatory `disclaimer`. Whether the applicability logic correctly
distinguishes public entities / IIV / private organisations was **not** verified
against primary sources in this pass — see
`docs/research/MOROCCO_REGULATORY_MAPPING.md` status. Legal review is required
before any customer-facing applicability conclusion.

## H15 — Prior test numbers

**Verdict: CONTRADICTED.** The claim was "494 engine tests passed, 19 backend API
tests passed, 29/30 scanner API tests passed with one DNS/network failure."

Measured at baseline:

| Claim | Reality at baseline |
|---|---|
| 494 engine tests pass | **494 pass — reproduced exactly** |
| 19 backend API tests pass | **50 pass, 97 error** |
| 29/30 scanner tests, 1 DNS failure | No such split; scanner tests live inside `backend/tests_api/` |

The "19" and "29/30" figures were inaccurate. All 97 errors shared one cause:
`app/db.py` derives its SQLite path from `$HOME`, which is unwritable in this
environment, so every ORM test failed at engine creation. That is an infrastructure
defect, not 97 broken features — but reporting it as "19 passed" hid it entirely.

After the test-harness fix in this run: **508 engine + 157 backend = 665 passing**,
stable across consecutive runs.

---

## Additional findings not in the hypothesis list

| Finding | Path | Severity |
|---|---|---|
| `list_policies` returned 0 documents after a successful publish — two routers own the same path, the visible one queried a different table | `backend/app/routers/policies_api.py`, `workspace.py` | **P0 — FIXED** |
| Test suite depended on ambient `$HOME`; ~97 tests unrunnable anywhere else | `backend/app/db.py` | P1 — FIXED |
| Test-order pollution: whichever module imported `app.main` first froze the DB for all modules | `backend/tests_api/conftest.py` | P1 — FIXED |
| Vocabulary lint false-positive on competitor research (would push authors to delete the guard) | `tests/test_vocabulary_lint.py` | P2 — FIXED |
| 26/98 SOC 2 controls have no source citation | `compliance_os/data/frameworks/soc2-tsc.yaml` | P2 |
| `monitor_runs.score` type drift (Float vs DOUBLE) — pre-existing, left alone deliberately | migration history | P3 |

The `list_policies` bug deserves emphasis: publishing returned `201` with an
incrementing version and a SHA-256 stamp, then `GET` returned an empty array. From
the UI that reads as "publishing silently discards the document." A compliance
product that hides a published, hash-stamped policy version from its own auditor is
worse than one that refuses to publish.

---

## What remains unverified

- Whether custom template IDs actually produce findings end to end (no engine binary).
- Live collector behaviour against AWS/GCP/Workspace (no credentials).
- Correctness of Loi 05-20 / 09-08 applicability against primary legal sources.
- Whether `sweep_monitors` reaches every client with a configured provider.
- Multi-tenant isolation under concurrent load (tested functionally, not under race).
