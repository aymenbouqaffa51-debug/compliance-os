# Independent verification pass

**Repository:** `src/compliance-os-6.0.0`
**Branch:** `neo/kratossec-production-upgrade` @ `95a7ecc`
**Verified on:** 2026-11-23
**Verifier:** independent pass; every claim below was re-run against the working tree
rather than accepted from the author's summary. Product code was not modified.
Scratch probes live in `.verify-scratch/`.

**Tally: 12 substantiated · 3 contradicted · 0 unverifiable.**

The three contradictions are not cosmetic. One of them (claim 5) means a shipped
tamper-evidence control does not run.

---

## 1. Claim-by-claim results

| # | Claim | Verdict | Evidence (command → key output) |
|---|-------|---------|---------------------------------|
| 1 | `pytest tests/ -q` passes with 804 tests | **SUBSTANTIATED** | `.venv/bin/python -m pytest tests/ -q` → `804 passed, 69 warnings in 10.69s` |
| 2 | `pytest backend/tests_api/ -q` passes with 255 tests | **SUBSTANTIATED** | `.venv/bin/python -m pytest backend/tests_api/ -q` → `255 passed, 100 warnings in 58.21s` |
| 3 | `rm -rf .next && npm run build` compiles | **SUBSTANTIATED** | `npm run build` → `✓ Compiled successfully`, `Generating static pages (23/23)`, `EXIT=0` |
| 4 | Alembic upgrade/downgrade/upgrade round-trip | **SUBSTANTIATED** | `upgrade head` → 9 revisions applied `-> d4e5f6a7b8c9 (head)`; `downgrade -1` → `d4e5f6a7b8c9 -> c3d4e5f6a7b8`; `upgrade head` → `c3d4e5f6a7b8 -> d4e5f6a7b8c9`; `current` → `d4e5f6a7b8c9 (head)`. All exit 0 |
| 5 | Audit chain is VERIFIED (file + worker import + tamper tests) | **CONTRADICTED** | File and tests exist and pass, but the *bound* Celery task is a **different, duplicate function**. See §2.1 |
| 6 | `_resolve_corpus_root` blocks outside roots; test covers /etc, /proc, `..`, symlink, **NUL** | **CONTRADICTED** (partially) | Code blocks all five, but the NUL case has **no test**. See §2.2 |
| 7 | Scan 403 w/o current `VerifiedAsset`; tenant filter present | **SUBSTANTIATED** | Live probe: unverified host → `403 "Target 'scanme.example.com' is not a verified asset of this client…"`; control with inserted asset → `200`. Filter at `scanners.py:689-694` includes `tenant_id` |
| 8 | `epss.py`/`exploitdb.py` exist, tests pass, EDB metadata only | **SUBSTANTIATED** | `pytest tests/test_epss.py tests/test_exploitdb.py -q` → `36 passed`. `ExploitRef` fields: `edb_id,title,cve_ids,type,platform,date_published,date_added,source_verified,author,upstream_url` — no path/code/payload |
| 9 | vuln_engine rejects forbidden keys, write methods, absolute URLs, Host/Authorization | **SUBSTANTIATED** | `FORBIDDEN_KEYS` (85-101) incl. exec/shell/command/script/file/include/payload/proxy/loop; `ALLOWED_METHODS={"GET","HEAD"}` (67); `"://"` in path rejected (346-350); `host/authorization/cookie/x-forwarded-for/x-real-ip` rejected (415). Tests at `test_vuln_engine.py:57-112` |
| 10 | Priority score does not double-count KEV + public exploit | **SUBSTANTIATED** | `test_kev_and_exploit_are_not_double_counted` (`test_vuln_engine.py:273`). Re-ran live: kev+exploit `78.4`, kev-only `78.4` (equal). Non-vacuity check: exploit-only `66.4` vs no-signal `38.4`, so the flag is real, not ignored |
| 11 | RAG strips hallucinated `[Control: A.9.9]`; allowed set from docs only | **SUBSTANTIATED** | Live: `invalid: ['[Control: A.9.9]']`, `stripped_text: '… And a ghost one here.'`. `build_allowed_set` iterates `docs` only (rag.py:93-103); `test_model_output_cannot_extend_the_set` exists |
| 12 | `require_capacity` before create; 409 at plan limit | **SUBSTANTIATED** | Live: creates #1-3 → `201`; #4 and #5 → `409 "Your plan includes 3 clients and you are using 3. Upgrade to add more, or remove one first."` Call at `clients.py:262`, before `db.add` at 296 |
| 13 | NVD sync uses `lastModStartDate` (not `pubStartDate`) | **SUBSTANTIATED** | `cve.py:411 by_modified=True` default; `454` builds `?lastModStartDate=…`. Worker passes `by_modified=True` explicitly (`worker.py:739`); scanners uses the default. `pubStartDate` survives only as the documented bootstrap branch |
| 14 | All `maps_to:` resolve to real controls | **SUBSTANTIATED** | Stricter independent script (real control IDs only, no transitive union): `46 maps_to references`, `unresolved: 0` across 8 check files |
| 15 | Morocco doc exists, has legal-review caveats, claims no conclusion | **SUBSTANTIATED** | `docs/research/MOROCCO_REGULATORY_MAPPING.md`, 361 lines. Header `LEGAL REVIEW REQUIRED`, `Author: engineering, not counsel`, `It is **not** a legal opinion`, §6 "Unresolved — requires Moroccan counsel" |

---

## 2. The three contradictions

### 2.1 Claim 5 — the audit-chain verifier is dead code (most serious)

`backend/app/audit_chain.py` exists, is correct, and its 10 tests pass. Every part
of the claim *as worded* is true except one: **is it imported by `worker.py` and
actually run?**

`backend/app/worker.py` defines `verify_all_ledgers` **twice**, both top-level,
both decorated with the same Celery task name:

- line **326** — the new version that delegates to `audit_chain.verify_all_tenants`
  and raises on a break
- line **609** — an older version that verifies per-client *workspace* ledgers

The second definition shadows the first, and Celery's registry binds the same name
to whichever registers last:

```
$ python -c "from app import worker; t=worker.celery.tasks['app.worker.verify_all_ledgers']; print(t.run.__code__.co_firstlineno)"
609
```

The nightly beat entry `verify-ledger` therefore resolves to the line-609 function.
That function's `audit_chain` reference never executes — confirmed by grepping
production call sites of `audit_chain.`:

```
backend/app/worker.py:358:        summary = audit_chain.verify_all_tenants(db, models)   # inside line-326 func
```

That is the *only* call site, and it sits inside the shadowed body.

History shows how: `git show b478587 -- backend/app/worker.py` is
`358 insertions(+), 2 deletions(-)` with `+def verify_all_ledgers()` — the new
function was **added above** the existing one rather than replacing it.

**Compounding defect.** The line-609 function that *does* run calls
`registry.Workspace.load()`, which does not exist:

```
$ python -c "...print(hasattr(registry.Workspace,'load'))"
False
```

Because the call is guarded by `hasattr(...)`, `workspace` is `None` and every
client is skipped. Driving the bound task with one client row:

```
bound task firstlineno: 609
RESULT: {'clients_checked': 0, 'ledgers_verified': 0, 'ledgers_broken': 0,
         'skipped': [{'client_id': 'client-id-1', 'reason': 'no workspace on this worker'}],
         'broken': []}
```

So the nightly integrity job reports **success while checking nothing**, and no
test covers `verify_all_ledgers` at all (`grep -rn "verify_all_ledgers" tests/
backend/tests_api/` → no matches). This is exactly the failure mode
`audit_chain.py`'s own docstring sets out to fix ("a verifier that only counts
rows is worse than no verifier, because it manufactures confidence").

Credit where due: the documented limitation (tail truncation needs an external
anchor) is honestly stated, and the tests do include a negative control plus
edit/middle-delete/head-delete/forged-hash cases.

### 2.2 Claim 6 — NUL is enforced but untested

The claim lists NUL among five cases the test file covers. Four are tested; NUL is
not:

```
$ grep -n 'x00\|NUL\|nul' tests/test_template_path_traversal.py
NO NUL TEST FOUND
```

The behaviour itself is correct — verified directly:

```
'/etc\x00/passwd' -> None  available=False  err=Template corpus path is not a valid string.
'/etc'            -> None  available=False  err=Template corpus path is outside the permitted locations.
```

`test_template_path_traversal.py` → `14 passed`. Path handling uses
`os.path.realpath` and compares against `root + os.sep`, so symlink and `..`
escapes are genuinely defeated. Only the test coverage claim is overstated.

### 2.3 Claim B (independent check) — one test fails offline

Claim B asked whether any test makes a live network call that would fail offline,
except where a skip guard exists. One does, with no guard.

Run in a network namespace with no connectivity:

```
$ unshare -rn .venv/bin/python -m pytest backend/tests_api/ -q
1 failed, 254 passed
FAILED backend/tests_api/test_scanners.py::test_scan_reports_missing_engine_honestly
```

Cause: the test sets `NUCLEI_BINARY=/nonexistent/...` and targets `example.com`.
The SSRF guard resolves the hostname *before* the engine check, so offline the
error is a DNS failure and the assertion looks for `"not found"`/`"nuclei binary"`:

```
AssertionError: ["target blocked by SSRF guard: hostname 'example.com' does not resolve:
                 [Errno -3] Temporary failure in name resolution"]
```

`pytest tests/` offline gives `803 passed, 1 skipped` — the skip being
`test_nvd_cursor_axis.py:66`, which **does** have a correct skip guard
(`pytest.skip("NVD unreachable here")`). So the engine suite is offline-clean; the
API suite is not.

---

## 3. Independent findings A–D

### A. Hardcoded secrets — no real secret found

`gitleaks detect --no-git --redact` over the tree: 14 findings, all the same value.
Three distinct files carry it:

```
backend/tests_api/test_api.py:15   os.environ.setdefault("COMPLIANCE_SECRET_KEY", "aGVsbG8t…MzJieXRlcw==")
.github/workflows/ci.yml:57        COMPLIANCE_SECRET_KEY: aGVsbG8t…MzJieXRlcw==
tests/test_surfaces.py:41          "COMPLIANCE_SECRET_KEY", "aGVsbG8t…MzJieXRlcw=="
```

Decoded it is a test fixture, not a secret:

```
$ echo aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM= | base64 -d
hello-world-this-is-a-test-key-32bytes
```

The remaining findings are `frontend/.next/*manifest.json` build artefacts
(regenerated by the claim-3 build, untracked) and `"api_key=abcdefgh12345678"`
inside a redaction *test*.

No hardcoded production default exists: `_jwt_secret()` generates
`secrets.token_urlsafe(48)` per process when `COMPLIANCE_JWT_SECRET` is unset
(`security.py:69-82`), and `.env.example` ships every secret blank.

**Verdict: clean.** One caveat worth an operator's attention, not a finding:
`_fernet()` (`security.py:200-215`) silently *derives* a key from the JWT secret
when `COMPLIANCE_SECRET_KEY` is unset, so a deployment that forgets the key still
encrypts — just with a key that rotates if the JWT secret ever changes.

### B. Offline tests — contradicted, see §2.3

One unguarded live-DNS dependency: `test_scan_reports_missing_engine_honestly`.

### C. Path/upload escapes — no escape found

Upload handler (`backend/app/routers/workspace.py:55-95`) is safe on three counts:
the extension is allowlisted to `.csv/.xlsx/.xlsm/.txt`; the client-supplied
filename is discarded entirely and the temp file is named `"upload" + ext`; and it
is written inside `tempfile.TemporaryDirectory()`. The second `open()`
(`workspace.py:297`) reads that same server-generated temp path.

Directory names derived from a client-supplied `slug` are guarded by
`registry.validate_slug` against `^[a-z0-9]([a-z0-9-]{0,62})$`, which rejects
`..`, `/`, `\` and uppercase (verified directly).

One cosmetic nit, not an escape: the regex ends in `$`, which in Python also
matches before a trailing newline, so `"abc\n"` is accepted as a slug. It produces
the path `…/clients/abc\n` — still inside the root, so no traversal. `\Z` would
tighten it.

No `MEDIA_ROOT`-style mount exists in this product, so the classic
absolute-path-in-filename class does not apply.

### D. Endpoints returning tenant data without a tenant filter — none found

Two independent methods, both clean:

1. **Static.** Parsed all **154** routes; every route with an ID parameter
   (`{client_id}`, `{scan_id}`, `{share_id}`, `{rec_id}`) has a tenant guard in its
   body (`get_client_or_404`, `principal.tenant_id`, or `tenant_id ==`):
   **0 unguarded**.
2. **Behavioural (stronger).** Two tenants, A and B. B requests A's resources by
   raw UUID across 10 client-scoped routes, with B's own object on the same route
   as the discriminating control:

```
/api/clients/<A>/            B->A: 404  (B own: 200)
/api/clients/<A>/controls    B->A: 404  (B own: 200)
/api/clients/<A>/evidence    B->A: 404  (B own: 200)
/api/clients/<A>/policies    B->A: 404  (B own: 200)
/api/clients/<A>/questionnaires B->A: 404 (B own: 200)
… (10 routes total)
200s returned for another tenant: 0
```

B's own object returning 200 on the same route proves the 404 is a real
authorisation decision, not a broken URL. `get_client_or_404` deliberately returns
404 (not 403) so the existence of another tenant's record does not leak.

Two unauthenticated routes were reviewed and are capability-scoped by design:
`GET /api/trust/{tenant_slug}/{client_slug}` (public posture page; both lookups
filtered on tenant) and `GET /api/auditor/{token}` (unguessable share token,
expiry-checked, revoked-checked, 404 on unknown). `product.py` filters every read
on `principal.tenant_id` and centralises owned-object lookup in `_get_owned`.

---

## 4. What I could NOT verify

Stated plainly, so no reader over-reads this report.

1. **The audit-chain verifier's behaviour in a real Celery worker.** I proved the
   *binding* is wrong (line 609 wins) and that the winning function skips every
   client, but I did not stand up Redis + a real worker+beat to watch the task fire
   on schedule. The defect does not depend on that: nothing calls
   `audit_chain.verify_all_tenants` outside the shadowed function.
2. **PostgreSQL-only behaviour.** All tests and probes ran on SQLite. The
   `FOR UPDATE` chain-append lock, `seq` density under real concurrency, and
   timezone handling on PG were not exercised. SQLite is documented as
   non-transactional-DDL by Alembic.
3. **`downgrade` deeper than one revision.** Claim 4 specifies `downgrade -1`;
   I verified exactly that. Migrations below `c3d4e5f6a7b8` were not downgraded, so
   full teardown to base is unproven.
4. **The frontend in a real browser after this build.** Claim 3 is a compile
   check only. I confirmed `EXIT=0` and 23/23 static pages, not that any page
   renders or is interactive. (An earlier session found a stale-build/ChunkLoadError
   class of bug in this app, so "compiles" and "works" are genuinely different
   claims here.)
5. **Docker/compose deployment.** `compose.yaml` and `Caddyfile` were not brought
   up; TLS, health-checks and service wiring are unverified.
6. **Live NVD/KEV/EPSS/Exploit-DB syncs.** Claim 13 was verified by reading the
   request construction and running the 5 offline tests. I did not spend NVD API
   quota to confirm the live response shape. The one live NVD test skips offline,
   so it also did not run here.
7. **External AI providers.** RAG verification is deterministic and was exercised
   directly, but no real LLM was called; "the model cannot make a hallucination
   valid" is proven at the verifier, not observed end-to-end through a provider.
8. **Test-quality caveat, not a contradiction.** 5 test functions contain no
   assertion and no `pytest.raises`; 3 of those are in `test_ssrf.py` and rely on
   "did not raise" as the assertion, which is legitimate but weaker than it looks.
   More importantly, `test_dossier_tenant_isolation` in the API suite *returns* a
   bool instead of asserting (`PytestReturnNotNoneWarning`), so it passes
   unconditionally — a tenant-isolation test that cannot fail. Check D's live probe
   covers that property independently, but the test itself is decorative.
9. **`_resolve_corpus_root` NUL behaviour under a NUL-truncating OS API.** I
   proved the Python-level guard rejects it; I did not test what a libc-level
   truncation would do downstream, because the guard fires first.

---

## 5. Closing verdict

> **SUPERSEDED — see §6 "Re-verification pass".** The P0 blocker named below was fixed
> in commit `9ee5914` and is now proven behaviourally, not merely re-read. The verdict
> in this section no longer applies; §6 carries the current verdict.

**Is this repository production-ready? No — not yet.**

The craftsmanship is real and unusual: 1,059 tests passing, honest docstrings that
name their own limits, fail-closed authorisation, a strict template validator, a
citation layer that cannot be talked into validating a hallucination, one-revision
migration round-trip, and zero cross-tenant leaks under a two-tenant probe. Twelve
of fifteen claims hold up under independent re-execution, several of them proven
behaviourally rather than read off the source.

**Single biggest blocker: the nightly audit-chain integrity check does not run.**
`verify_all_ledgers` is defined twice in `backend/app/worker.py`; the later
definition (line 609) shadows the audit-chain version (line 326), and the survivor
skips every client because it calls a non-existent `registry.Workspace.load()`.
The result is a tamper-evidence control that reports success while verifying
nothing — worse than absent, because it manufactures confidence in the one artefact
an auditor relies on. The fix is small (one duplicate definition, one call site),
but until it lands, any customer-facing claim of tamper-evident audit logging is
unbacked by running code.

Two secondary items belong in the same sprint, both cheap:
- the NUL case in the traversal test (one parametrised entry), and
- a skip guard or stubbed resolver in `test_scan_reports_missing_engine_honestly`,
  so the API suite is honest offline.

Neither is a security defect. The audit-chain shadowing *is*, in the sense that it
silently disables a shipped security control.

---

### Reproducing this report

```bash
cd src/compliance-os-6.0.0

# claims 1, 2
.venv/bin/python -m pytest tests/ -q                 # 804 passed
.venv/bin/python -m pytest backend/tests_api/ -q     # 255 passed

# claim 3
cd frontend && rm -rf .next && npm run build          # EXIT=0

# claim 4
cd backend && DB=$PWD/../.verify-scratch/alembic/m.db
DATABASE_URL=sqlite:///$DB PYTHONPATH=$PWD ../.venv/bin/python -m alembic upgrade head
DATABASE_URL=sqlite:///$DB PYTHONPATH=$PWD ../.venv/bin/python -m alembic downgrade -1
DATABASE_URL=sqlite:///$DB PYTHONPATH=$PWD ../.venv/bin/python -m alembic upgrade head

# claim 5 (the blocker)
PYTHONPATH=backend:. .venv/bin/python .verify-scratch/probe_verify_all_ledgers.py

# claims 7, 12, and check D
PYTHONPATH=backend:. .venv/bin/python .verify-scratch/probe_scan_403.py
PYTHONPATH=backend:. .venv/bin/python .verify-scratch/probe_entitlement_409.py
PYTHONPATH=backend:. .venv/bin/python .verify-scratch/probe_tenant_isolation.py

# claim 14
PYTHONPATH=. .venv/bin/python .verify-scratch/verify_maps_to.py

# check B (offline)
unshare -rn .venv/bin/python -m pytest backend/tests_api/ -q   # 1 failed, 254 passed
```

Scratch probes and the gitleaks JSON are in `.verify-scratch/`. They are left
**untracked** so this commit contains only this report; each number above can be
re-derived by running them from the working tree.

## Re-verification pass

**Scope.** The six fixes claimed in commit `9ee5914` ("fix: audit-chain verifier was
shadowed by a duplicate definition"), checked at HEAD `9ee5914` against a working tree
verified clean (`git status --porcelain` → empty). Different reviewer, same standard as
§1–§4: nothing accepted on the strength of a commit message, a comment, a docstring or
a test *name*. Where a behavioural proof was affordable it was preferred over reading
the source, and every test was attacked to see whether it can actually fail.

Verdicts used here: **FIXED** = behaviour now does what the claim says and a test guards
it; **STILL BROKEN** = the defect survives; **WRONGLY FIXED** = the code changed but the
underlying property is not established, or the change introduced a new failure of the
same class.

| Item | Verdict | Evidence |
| --- | --- | --- |
| 1. Audit-chain verifier (P0) | **FIXED** | `grep -c` → 1; healthy run `records_verified: 5, chains_broken: 0`; middle-row tamper raises `RuntimeError` naming `broken_at: 2`. Middle-row **delete** also caught (`sequence gap at index 2`). |
| 2. Duplicate task names / beat schedule | **FIXED** | 9 task names, each declared once; all 7 `beat_schedule` entries resolve (`MISSING_COUNT: 0`). The two other deletes (`notify_drift`, `run_client_monitors`) were byte-identical duplicates, so removing them dropped no behaviour. |
| 3. NUL-byte test | **FIXED** | Deleting the `"\x00" in requested` guard makes all 3 NUL tests fail with `ValueError: embedded null byte`. Falsifiable, and it triggers the real guard, not an arity `TypeError`. |
| 4. Offline API suite | **FIXED** | `pytest backend/tests_api/ -q` → **272 passed**. Under `unshare -rn` → **271 passed, 1 skipped**, the skip being exactly `test_scan_reports_missing_engine_honestly`. Guard evaluates (`_online() is False` offline, `skipif` args `(True,)`), and the test still **runs** online (no always-skip). |
| 5. Credential key | **WRONGLY FIXED** | Cross-process decrypt works **when both processes share a cwd**: proves the property the old code broke. But the key path is cwd-relative (`_state_dir()` → `"."`), so two workers started from different directories still cannot decrypt each other's blobs. And the change **silently breaks every credential encrypted by the previous release**. Detail below. |
| 6. Tenant isolation test | **FIXED** | Positive control present (owner → 200) beside cross-tenant 404. Removing the tenant check from `get_client_or_404` fails it with `assert 200 == 404` — genuinely falsifiable, unlike the old `return True`. |

Counts across the six numbered items: **5 FIXED, 0 STILL BROKEN, 1 WRONGLY FIXED**, plus
**2 new defects** introduced by the same commit (§6.4), and one minor recurring pattern
(N3) that is worth a sweep but is not a defect on its own.

### 6.1 Item 1 — the P0 blocker, proven behaviourally

Setup as prescribed: migrated temp DB, one tenant, **five** audit rows written through
`app.deps.audit` with **one commit per row** (this matters — `seq` is taken as
`MAX(seq)+1` inside the writing transaction, so a single shared commit would not have
reproduced production's per-request transactions).

```
$ grep -c 'def verify_all_ledgers' backend/app/worker.py
1

BOUND_TASK_FIRSTLINENO: 92
TENANT: 311abf7f8edc4ca0bbf0ff0a2071cea9
ROWS_WRITTEN: 5
SEQS: [1, 2, 3, 4, 5]
--- HEALTHY RUN ---
HEALTHY_RESULT: {"tenants_checked": 1, "records_verified": 5, "chains_broken": 0}
HEALTHY_PASSES_CRITERIA: True
--- TAMPER MIDDLE ROW (seq=3) ---
TAMPERED_RAISED: RuntimeError
TAMPERED_MESSAGE: audit chain integrity failure: [{"tenant_id": "311abf7f...",
  "records": 5, "broken_at": 2, "reason": "hash mismatch at index 2: stored
  'f8b17b94a4c426f2', recomputed '88289894a7842ccf' (this row's payload was
  modified after it was written)"}]
```

`records_verified: 5` is the number that matters. The old shadowed implementation
reported `clients_checked: 0` against the same database, so this is not a differently
worded zero — it is five real records, each recomputed against its stored payload and
its predecessor's hash. The bound task resolves to line 92, i.e. the `audit_chain`
implementation, not the deleted survivor.

Two things I checked beyond the brief, because a fix that passes only the exact case
described is not a fix:

- **Deletion**, not just edit: deleting the middle row (`seq=3`) yields
  `ok=False, reason=sequence gap at index 2: row has seq=4, expected 3 (a row was
  deleted from the chain)`. The `seq` density check is what catches this; the hash
  linkage alone would have missed it.
- **Non-vacuity of the task itself**: the healthy run reports 5, so the task is not
  merely "not raising". A verifier that walked no rows would report `records_verified: 0`
  and still pass a `chains_broken == 0` assertion — which is why the brief's
  `> 0` criterion was the right one to insist on.

### 6.2 Items 3–4 and 6 — are the new tests falsifiable?

Three of the six fixes are test-only, which is exactly the class of change that
historically passed for the wrong reason here (the arity `TypeError`). Each new test was
therefore **attacked by deleting the behaviour it claims to guard**:

**NUL (item 3).** I removed only the NUL half of the guard
(`if not isinstance(requested, str) or "\x00" in requested:` →
`if not isinstance(requested, str):`) and re-ran:

```
FAILED tests/test_template_path_traversal.py::TestLegitimateUseStillWorks::test_nul_byte_in_path_is_rejected
FAILED tests/test_template_path_traversal.py::TestLegitimateUseStillWorks::test_nul_byte_alone_is_rejected
FAILED tests/test_template_path_traversal.py::TestLegitimateUseStillWorks::test_nul_byte_does_not_raise
3 failed, 19 deselected
E   ValueError: embedded null byte      (<frozen posixpath>:476)
```

The failure is `ValueError` out of `os.path.realpath`, which is the *real* consequence of
a NUL reaching the filesystem — not a signature mismatch. The test asserts the contract
(`None` returned, `errors` recorded, `available is False`) and adds a separate test that
the call must not raise, which is a genuine improvement over the vacuous first attempt
described in the code comment. File restored after the experiment; `git status` clean.

**Offline (item 4).** The guard is real in both directions:

```
$ unshare -rn ... pytest backend/tests_api/ -q
SKIPPED [1] backend/tests_api/test_scanners.py:136: needs DNS resolution to reach the engine-availability branch
271 passed, 1 skipped

$ ... python -c "import test_scanners as t; print(t._online(), t.requires_dns.args)"
ONLINE_RESULT: False
MARK_ARGS_SKIP: (True,)          # i.e. skip=True offline
```

Online, `test_scanners.py` reports **30 passed** with no skips, so the test is not
permanently skipped. The guard is evaluated at import time (`skipif(not _online())`),
which is the correct semantics for an environment probe. Suite runs with no network.

**Tenant isolation (item 6).** With the tenant predicate removed from
`get_client_or_404` (`if obj is None or obj.tenant_id != principal.tenant_id:` →
`if obj is None:`):

```
>   assert c.get("/api/clients/%s/audit-dossier" % cid, headers=h2).status_code == 404
E   AssertionError: assert 200 == 404
FAILED backend/tests_api/test_workspace.py::test_dossier_tenant_isolation
```

So the isolation assertion is load-bearing, and the new positive control (owner → 200)
rules out the opposite bug — a route that 404s everything. Falsifiable in both
directions. Restored; `git status` clean.

The structural duplicate-name guard was also attacked: injecting a second
`@celery.task(name="app.worker.notify_drift")` fails
`test_no_duplicate_celery_task_names`. That guard is why the other two duplicate pairs
were found at all, so it earns its place.

### 6.3 Item 5 — wrongly fixed, twice

The *stated* property — "a credential encrypted in one process decrypts in a second,
unrelated process" — does now hold, **provided both processes share a working
directory**:

```
A_RETURNCODE: 0            # process A encrypts
B_RETURNCODE: 0
B_STDOUT: cross-process-secret
CROSS_PROCESS_DECRYPTS: True
KEY_FILE_MODE: 0o600
UNWRITABLE_STATUS: {"source": "ephemeral", "ok": false, "detail": "... will become
                    UNDECRYPTABLE after this process exits ..."}
```

Mode `0600` is correct, and the unwritable-directory path reports a degraded state
(`ok: False`) instead of failing silently — both sub-claims verified. But:

**(a) The key location is cwd-relative, so "shared across workers" is not true in
general.** `_state_dir()` returns `os.environ.get("COMPLIANCE_STATE_DIR", ".")`, and
`.` resolves per process. Two workers launched from different directories each create
their own `.credential_key`:

```
worker1 cwd=/…/tmp.Li9f9C459g   keyfile=.credential_key
WORKER2_FAILED: AuthError stored credential could not be decrypted with the current key
```

The module docstring states credentials "are shared across workers on this host". That
holds only if every process happens to start in the same directory. Docker is safe
(`WORKDIR /app` is uniform, and `compose.yaml` sets `COMPLIANCE_SECRET_KEY` anyway), so
this is a bare-metal / multi-service risk rather than a container one — but it is the
same class of silent multi-worker corruption the fix claims to have closed, and no test
covers it (`test_credential_survives_a_second_process` deliberately passes *the same*
`tmp_path` to both incarnations).

**(b) The change silently orphans every credential written by the previous release.**
This is the more serious one. Old code derived the key deterministically from the JWT
secret:

```
seed = os.environ.get("COMPLIANCE_JWT_SECRET", "") or _jwt_secret()
key   = b64(sha256(seed))
```

New code never consults `COMPLIANCE_JWT_SECRET`. So an existing deployment that has
`COMPLIANCE_JWT_SECRET` set and `COMPLIANCE_SECRET_KEY` unset — a state the old code
explicitly supported and documented as "a stable key" — loses access to all stored
integration credentials on upgrade. Proven by encrypting with the old algorithm and
decrypting with the new code under an identical environment:

```
LEGACY_CIPHERTEXT=gAAAAABrBKddZ4PYlC87ErV5...
decrypt in fresh cwd A: FAILED: AuthError stored credential could not be decrypted with the current key
```

`decrypt_secret` has no legacy-key fallback (it catches `InvalidToken` and raises
`AuthError` immediately), so there is no rotation path, no dual-key decrypt attempt, and
no migration note. The token is not corrupt; the key simply changed. This is precisely
the failure mode the fix's own docstring describes — "surfaces later … so it looks like
data corruption rather than a missing environment variable" — reintroduced on the
upgrade path rather than the restart path.

### 6.4 New defects introduced by this commit

Organised by the same standard as §3: real, attributable to this change, and not
previously reported.

**N1 — `credential_key_status()` is dead code in production.** It exists to make
degraded keying "visible instead of silent", but nothing calls it. `grep -rn
credential_key_status` finds only its definition, its own docstring, a test, and a
status doc. `main.py` still prints the hard-coded line *"Integration credentials use a
derived key."*, which after this change is not even accurate (they now use a persisted
random key, and in the ephemeral case the warning does not say the credentials will be
lost after exit). The ephemeral/degraded state therefore remains invisible at runtime,
which was the actual complaint. The test that claims to cover this
(`test_unwritable_state_dir_reports_ephemeral`) tests the function, not its wiring.

**N2 — the generated key file is not in `.gitignore`, and lands in the repo root in the
default configuration.** `_state_dir()` defaults to `"."`; a developer running the app
(and `start-local.sh` does `cd backend`) or the test suite creates `.credential_key` in
the working tree. It is untracked-but-not-ignored:

```
$ ls -a | grep credential
.credential_key
$ git status --porcelain
?? .credential_key
$ git check-ignore -v .credential_key || echo NOT_IGNORED
NOT_IGNORED: would be committed by git add -A
```

`.gitignore` covers `.venv/`, `*.db`, `runhome/` but not this. A `git add -A` therefore
commits the key that decrypts every stored integration credential into the repository.
The file is `0600`, which is good, but `0600` does not survive `git`. I removed the file
my own probe created; the tree is clean.

**N3 (minor, same class as item 6) — the unfalsifiable-`return True` pattern is not
confined to the test that was fixed.** `grep -rn 'return True' backend/tests_api/*.py
tests/*.py` returns 20+ instances, e.g. `test_api_tenant_isolation_scan_routes` in
`test_scanners.py`, which asserts three cross-tenant 404s and then `return True`. Those
assertions are real, so the tests are not vacuous — but the same "pytest treats `return`
as a pass" confusion that motivated fixing one test is still flagged as a warning 99
times per run (`PytestReturnNotNoneWarning`). Worth a sweep; not a defect on its own.

### 6.5 Exact counts

```
$ .venv/bin/python -m pytest tests/ -q
812 passed, 69 warnings in 13.12s

$ PYTHONPATH=backend .venv/bin/python -m pytest backend/tests_api/ -q
272 passed, 99 warnings in 68.34s

$ PYTHONPATH=backend unshare -rn .venv/bin/python -m pytest backend/tests_api/ -q
271 passed, 1 skipped, 94 warnings in 63.73s

$ cd frontend && rm -rf .next && npm run build
BUILD_EXIT=0        (npm 11.13.0 / node v24.16.0; 20 routes emitted, shared JS 87.1 kB)
```

Frontend compiles from a **clean** `.next`, which matters here: this repo has previously
shipped a stale-build `ChunkLoadError`, so a build over an existing `.next` would have
proved less. No warnings or type errors in the tail.

### 6.6 What this pass could not verify

Same exclusions as §4, plus two specific to these fixes:

- **PostgreSQL.** All chain work here ran on SQLite. `deps.audit` takes `SELECT … FOR
  UPDATE` only on PostgreSQL, so the concurrency-forking path the `seq` design exists to
  prevent is still unexercised. The verifier reads by `seq` and is dialect-independent,
  which is the right design, but it is untested under real concurrency.
- **Real Celery/Redis.** Tasks were invoked via
  `worker.celery.tasks['app.worker.verify_all_ledgers'].run()`, i.e. the task body, not a
  broker round-trip. That proves the implementation is correct; it does not prove a
  worker picks it up, that beat fires at 03:30, or that the `RuntimeError` reaches
  alerting. The beat-schedule check in item 2 proves the *names* resolve, nothing more.
- **Tail truncation** remains undetectable by design (stated in `audit_chain`'s
  docstring); `head_hash()` is provided but not scheduled. Unchanged by this commit, and
  still a limitation of the tamper-evidence claim.
- **The legacy-credential orphaning (§6.3b)** was proven with a synthetic ciphertext
  produced by the old algorithm, not with a real pre-upgrade database. The mechanism is
  simple enough that the synthetic proof is conclusive, but no deployment was actually
  upgraded.

### 6.7 Updated closing verdict

**Is this repository production-ready? No — but the blocker is no longer the audit
chain.**

The P0 that dominated §5 is genuinely closed. Not "the duplicate was deleted" — the
nightly integrity job now verifies real records and raises on tampering, proven against a
migrated database with per-row commits, and it catches deletion as well as modification.
Three of the remaining five items are test-hardening that also checks out: each new test
was shown to fail when its behaviour is removed, which is the bar the earlier NUL test
failed to clear. The frontend builds clean from scratch. That is a good fix.

What keeps it at `not_ready` is that the credential-key fix **is not the fix it claims to
be**. It solves the restart case and the same-directory case, and leaves two live
problems: a cwd-relative key path that still breaks multi-worker decryption whenever
workers do not share a working directory, and — worse — a one-way key change that
silently invalidates every credential encrypted by the previous release, with no
fallback, no rotation, and no note. For a product whose pitch is evidence integrity,
losing customer integration credentials on upgrade is a more expensive failure than the
one that was fixed. Add to that the fact that the "reported, not silent" half of the fix
is unwired (`credential_key_status()` has no caller) and that the generated key file is
one `git add -A` away from being committed.

Both are small, contained follow-ups: call `credential_key_status()` from the startup
banner and `/api/health`; give `_state_dir()` a stable default (or require
`COMPLIANCE_STATE_DIR` when `COMPLIANCE_SECRET_KEY` is unset); add `.credential_key` to
`.gitignore`; and add a legacy decrypt fallback (try `sha256(JWT_SECRET)` on
`InvalidToken`, re-encrypt under the new key) so upgrades do not lose data.

The verification method held up under re-use. Every claim in this pass was decided by an
output line, four of the six by an experiment that could have gone the other way, and one
of the six fixes was found to be wrong for a reason no test in the suite detects.

---

### Reproducing this pass

```bash
cd src/compliance-os-6.0.0
export K='aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM='

# item 1 — P0, behaviourally (temp DB, 5 rows, one commit per row)
cd backend && T=$(mktemp -d) && DATABASE_URL="sqlite:///$T/t.db" \
  COMPLIANCE_SECRET_KEY=$K COMPLIANCE_JWT_SECRET=x PYTHONPATH=$PWD \
  ../.venv/bin/python -m alembic upgrade head && \
DATABASE_URL="sqlite:///$T/t.db" COMPLIANCE_SECRET_KEY=$K COMPLIANCE_JWT_SECRET=x \
  PYTHONPATH=$PWD ../.venv/bin/python \
  ../../workstreams/865900e8-61fe-4a19-97ac-af5a6476866e/probe_p0_audit_chain.py

# items 2, 5 — task registry + credential key (cwd trap, legacy orphaning)
cd .. && PYTHONPATH=backend:. .venv/bin/python \
  ../workstreams/865900e8-61fe-4a19-97ac-af5a6476866e/probe_credential_key.py

# items 3, 6 — falsifiability: delete the guard, watch the test fail, restore
# item 4 — offline
PYTHONPATH=backend unshare -rn .venv/bin/python -m pytest backend/tests_api/ -q
```

The two probe scripts are in `workstreams/865900e8-61fe-4a19-97ac-af5a6476866e/`; they
are outside the repo and modify no product code. Falsifiability experiments were done
with `git checkout`-able edits and the tree was confirmed clean afterwards
(`git status --porcelain` → empty).

---

## Fix log — what was done about each verification finding

This section is written by the engineer, not the verifier. The verifier's own sections
above are unaltered.

### Round 1 findings (blocker + 3 contradictions + 2 extras)

| Finding | Status | Evidence |
|---|---|---|
| `verify_all_ledgers` shadowed, nightly job verified nothing | **FIXED** | Duplicate removed; task resolves to the `audit_chain` implementation; 9 new tests incl. a structural duplicate-name guard. Behavioural proof: healthy run verifies 5 records, tampered middle row raises `hash mismatch at index 2`. |
| Two MORE duplicate task names (`notify_drift`, `run_client_monitors`) | **FIXED** | Found by the new duplicate-name test, not by reading. Zero duplicates remain; `beat_schedule` entries all resolve. |
| NUL-byte path rejection untested | **FIXED** | 3 tests added. First attempt was **vacuous** (passed on wrong-arity `TypeError`); rewritten against the real contract. Verifier confirmed deleting the guard fails all 3 with `ValueError: embedded null byte`. |
| `test_scan_reports_missing_engine_honestly` fails offline | **FIXED** | DNS skip guard added. Verifier confirmed `271 passed, 1 skipped` offline and the test still runs online. |
| `test_dossier_tenant_isolation` returns instead of asserting | **FIXED** | Assertion + positive control (owner gets 200, foreign tenant 404). Verifier confirmed removing the tenant-check fails it. |
| `_fernet()` derives a random per-process key | **PARTIALLY, THEN FULLY** | First fix persisted a key but was **wrongly fixed** — see round 2. |

### Round 2 finding (my fix introduced a data-loss regression)

| Finding | Status | Evidence |
|---|---|---|
| First `_fernet()` fix never consulted `COMPLIANCE_JWT_SECRET`, orphaning existing credentials on upgrade | **FIXED** | `decrypt_secret` now tries the current key, then the legacy JWT-secret derivation, and flags a legacy read. Proven: a ciphertext written by the pre-fix code decrypts with `COMPLIANCE_SECRET_KEY` unset, and new values use the new key. |
| `_state_dir()` was cwd-relative, so workers in different directories diverged | **FIXED** | Defaults to the database's directory. Proven with a subprocess that `chdir('/')`. |
| `credential_key_status()` had no caller | **FIXED** | Called from `main.py` startup; the old false "derived key" warning is replaced with the real source. |
| `.credential_key` not gitignored | **FIXED** | Added (and `**/.credential_key`). Verified with `git check-ignore`. |

### Additional finding from the release gate (mine, not the verifier's)

| Finding | Status | Evidence |
|---|---|---|
| Frontend build required network access (`next/font/google` fetched at build time) | **FIXED** | 12 woff2 files committed under `frontend/app/fonts/`; `next/font/local` used. Proven with `unshare -rn npm run build` → exit 0, 21 routes, zero errors. Browser check: 0 requests to any Google font host, all weights `loaded`. |

### What remains unverified, and is not claimed

Carried forward from the verifier, unchanged:

- PostgreSQL-specific behaviour, including the `FOR UPDATE` tail-lock the `seq` design
  exists to protect. All chain work ran on SQLite.
- Real Celery/Redis: tasks were invoked via `.run()`, so pickup, beat timing and
  failure alerting are unproven.
- Migration downgrades beyond one step.
- Browser rendering beyond the login and dashboard screens captured here.
- Live feed syncs (NVD, EPSS, Exploit-DB) against the real upstreams in this pass.
- External LLM calls: the RAG verifier is tested with injected text, not a live model.
- Template execution against a deliberately-vulnerable live target.

### Release gate result

```
engine tests          812 passed
backend tests         280 passed
migrations            upgrade -> downgrade -> upgrade OK
frontend build        exit 0 in a network-isolated namespace
secrets scan          no hits in first-party code (only .venv deps)
```

### The honest summary

The most serious defect in this codebase was in a control written specifically to detect
dishonesty: the nightly audit-chain verifier reported success while checking nothing.
It was found by an independent agent, not by the engineer who wrote it, and not by 1,084
passing tests. A second independent pass then found that the fix for a related bug had
introduced a data-loss regression.

Both are now fixed and behaviourally proven. The argument this makes is not that the
process was thorough — it is that **independent verification is load-bearing** and
passing tests are not evidence of correctness.
