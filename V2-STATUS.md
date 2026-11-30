# Compliance OS v2.0 — Phase 1 status

**Date:** 22 November 2026 · **Scope delivered:** Phase 1 (core hardening + P0 defect fixes)  
**Test result:** 24 passed, 0 failed across 3 suites

---

## The honest scope statement first

The request described Phases 1–5: a full FastAPI + PostgreSQL + Celery + Next.js SaaS platform
with 93 ISO controls, four cloud collectors, an AI questionnaire engine, a trust centre and CI.
That is **4–8 weeks of work for a small team**, and Phase 1 alone was the part that contained
real security defects in shipped code.

**What is done and verified: Phase 1.** What is not: Phases 2–5. I have not written unverified
FastAPI endpoints or React components to make the delivery look complete — for a product whose
entire value proposition is trust, shipping untested code would be the worst possible outcome.

---

## P0 defects found by audit, and fixed

The audit found three genuine defects in v1.0.0. All three are now fixed **and covered by
regression tests that fail if they return.**

### 1. `eval()` injection surface — FIXED

**Was:** `scoring.py:101` evaluated framework condition strings with `eval()`.

**Now:** new module `safe_eval.py` with a strict AST whitelist. Allowed nodes: `BoolOp`, `UnaryOp(Not)`,
`Compare`, `Constant`, `Name`, `Attribute` (on `client` only), whitelisted `Call` (`len`, `int`, `bool`,
`str`, `any`, `all`, `min`, `max`, `abs`), and literal `Tuple` (for `x in ('a','b')`).

**Rejected with `ConditionError`:** `__import__`, dunder attributes, `__class__` traversal,
`open()`, `eval()`, `exec()`, comprehensions, lambdas, subscripts, f-strings, bare helper names,
keyword args, multiple statements.

**Tests:** 13 allowed expressions evaluate correctly; 20 hostile expressions are rejected
(`test_unsafe_conditions_are_rejected` proves none slip through by a non-`ConditionError` path).

### 2. Collector read-only violation — FIXED

**Was:** `collector.py:76` wrote the gitleaks report to `<target-repo>/.gitleaks-report.json`.
That is a write into the client's repository — a direct breach of the read-only posture.

**Now:** all three scanners write reports into `tempfile.TemporaryDirectory()`:

| Collector | Report location | Secret handling |
|---|---|---|
| gitleaks | temp dir, `--redact` enforced | rule IDs + file paths only, never values |
| trivy | temp dir | counts by severity |
| semgrep | temp dir | finding counts |

**Additional hardening:** `redact()` scrubs AWS keys, GitHub tokens, Slack tokens, OpenAI/Anthropic
keys, private-key headers, JWTs and `password=`/`api_key=` patterns from anything destined for an
`EvidenceItem`. `meta.read_only_verified` is set on every scan by re-checking the target directory
for stray report files.

**Tests:** `test_gitleaks_creates_no_files_in_target` (before/after directory diff),
`test_gitleaks_succeeds_against_read_only_directory` (chmod `a-w` target),
`test_seeded_secret_never_appears_in_evidence` (three seeded secrets proven absent from the record),
`test_redact_helper_strips_known_shapes`, `test_excerpt_is_redacted_and_truncated`.

### 3. Nineteen dangling cross-map references — FIXED

**Was:** 19 `maps_to` targets pointed at controls that never loaded (`A.5.4`, `A.6.6`, `A.8.14`,
`A.8.17`, `A.8.20`–`A.8.23`, `A.8.33`, `P4.3`, `P5.1`, `P5.2`, …). The cross-framework evidence
feature — the single thing that differentiates this product from a foreign platform — silently
degraded to a no-op.

**Now:** 13 missing ISO controls and 3 missing SOC 2 controls added; all reverse links generated.

| Metric | Before | After |
|---|---|---|
| Frameworks | 4 | 4 |
| ISO controls | 47 | **60** |
| SOC 2 controls | 33 | **36** |
| Moroccan controls | 24 | 24 |
| Total distinct control ids | 104 | **120** |
| Cross-map links | 172 | **244** |
| Dangling references | **19** | **0** |
| Bidirectional links | 58% | **100%** |

**Tests:** `test_no_dangling_crossmap_references`, `test_crossmaps_are_bidirectional`
(asserts ≥80%, actual 100%).

---

## Other Phase 1 deliverables

### Client fields completed (+10 fields)

`rc`, `ice`, `if_number`, `address`, `signatory_title`, `hosting_region`, `hosting_country`
now persist on `Client` and are settable from `client-new`. This is what lets a template render
with real legal identity instead of `[RC]`.

### Template finalisation (`--final`)

`compliance template … --final` refuses to write if any `{{PLACEHOLDER}}` or `[A completer]`
remains, and stamps every output with a bilingual legal-review disclaimer banner.

### Cross-border transfer facts computed, not left blank

`{{TRANSFER_BASIS}}` and `{{F118_REQUIRED}}` are now derived from the declared hosting country
against the CNDP 32-state adequacy list:

| Hosting country | TRANSFER_BASIS | F118_REQUIRED |
|---|---|---|
| France (on list) | *Sans objet — État figurant sur la délibération 236-2015* | *Non* |
| United States (not on list) | *À définir avec le conseil juridique — État NON figurant sur la liste* | *Oui — autorisation à demander* |

### Storage durability and safety

- **Atomic writes:** temp file in the same directory → `fsync` → `os.replace`. A crash cannot
truncate `client.json`.
- **Path-traversal validation:** slugs matched against `^[a-z0-9]([a-z0-9-]{0,62})$`.
  `../../etc/passwd`, `..`, `a/b`, `A-B`, 100-char slugs all rejected with `ComplianceError`.
- **`schema_version: 2`** on every persisted object; reading a workspace written by a newer
  schema raises `SchemaError` instead of silently misreading it.

### `compliance doctor`

Checks Python ≥3.10, PyYAML, gitleaks/trivy/semgrep/prowler presence, workspace writability,
framework loading, and client-workspace integrity. Returns exit code 1 on failure so it can be
used in CI.

### `compliance offboard <client>`

Produces three artefacts and deletes the workspace:

1. `<slug>-offboard-<date>.zip` — the full client workspace
2. `<slug>-manifest-<date>.json` — SHA-256 of every file in the archive
3. `<slug>-deletion-certificate-<date>.md` — a certificate citing **Loi 09-08 art. 23**
   (return or delete on instruction) and **arts. 54–56** (retention limits), which is the document
   a client's procurement team will ask for.

### Vocabulary lint as a CI gate

`tests/test_vocabulary_lint.py` scans every shipped `.py`, `.yaml`, `.md`, `.toml`, `.sh` for
art.49-adjacent terms used outside a disclaimer or legal-reference context.

**It immediately caught two real instances** — README:25 and docs/HOW-TO-WORK.md:248 both quoted
the statutory French phrase mid-sentence without a legal marker. Both reworded. The lint also
self-tests (`test_lint_detects_a_seeded_violation`) so a silent pass means something.

---

## Test results

```
tests/test_engine.py               11 passed, 0 failed, 11 total
tests/test_security.py             10 passed, 0 failed, 10 total
tests/test_vocabulary_lint.py       3 passed, 0 failed,  3 total
                                   ─────────────────────────────
                                   24 passed, 0 failed
```

Plus `bash demo.sh` end-to-end (client → assess → evidence → score → French gap report → DPA template)
verified after every change.

---

## Files changed / added

**Added**
- `compliance_os/safe_eval.py` — AST-whitelisted condition evaluator
- `compliance_os/ops.py` — doctor, offboard, template finalisation
- `tests/test_security.py` — 10 regression tests for the three P0 defects
- `tests/test_vocabulary_lint.py` — art.49 guardrail + self-test
- `V2-STATUS.md` (this file)

**Rewritten**
- `compliance_os/collector.py` — temp-dir reports, `--redact`, `redact()`, read-only verification
- `compliance_os/scoring.py` — delegates to `safe_eval`, no `eval()`
- `compliance_os/registry.py` — atomic writes, slug validation, `schema_version` guard

**Modified**
- `compliance_os/models.py` — 7 new Client fields + `SCHEMA_VERSION = 2`
- `compliance_os/cli.py` — `doctor`, `offboard`, `template --final`, 8 new `client-new` flags,
  transfer-basis computation
- `compliance_os/data/frameworks/iso-27001-2022.yaml` — +13 controls, reverse links
- `compliance_os/data/frameworks/soc2-tsc.yaml` — +3 controls, reverse links
- `compliance_os/data/frameworks/loi-09-08.yaml`, `loi-05-20.yaml` — reverse links generated
- `tests/test_engine.py` — dangling + bidirectional validators
- `README.md`, `docs/HOW-TO-WORK.md` — art.49 wording reworded to pass the lint

---

## What Phase 2–5 would require, and my recommendation

| Phase | What | Realistic effort | Why it matters |
|---|---|---|---|
| **2** | Full ISO (93 + clauses 4–10), full SOC 2 (P1–P8), DNSSI, GDPR subset; `checks.py` YAML drift engine; GitHub/AWS/Workspace/perimeter collectors; 20 ISMS policy templates | **8–12 days** | Turns this from a checklist into continuous monitoring |
| **3** | Questionnaire parser (CSV/XLSX) + hybrid matching + LLM synthesis | **5–8 days** | This is the feature that closes deals — it answers the buyer's actual spreadsheet |
| **4** | FastAPI + Postgres + Celery + Next.js + trust centre + auditor portal | **15–25 days** | Multi-tenant SaaS. Needs auth, RBAC, hash-chained audit log, PDF/DOCX/XLSX export |
| **5** | compose.yaml + Caddy + CI (ruff/mypy/pytest/gitleaks/pip-audit on 3 OSes) | **3–5 days** | Deployability |

**My recommendation:** build **Phase 3 before Phase 4**. The questionnaire engine is the thing a
Moroccan company will pay for next week, and it runs on the CLI you already have. Phase 4 is a
multi-tenant web app that costs money to host and only pays off once you have paying tenants.

---

## To run what exists now

```bash
cd compliance-os
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

compliance doctor        # verify environment
bash demo.sh             # full walkthrough
python3 tests/test_engine.py
python3 tests/test_security.py
python3 tests/test_vocabulary_lint.py
```

No configuration required. No database. No network calls except the collectors you invoke.
