# Compliance OS v3.1 — hardening + Vanta-parity features

**Date:** 22 November 2026 · **99 tests passing** · frontend builds · dossier verified live

---

## Phase 1 — defects fixed

Every item below was a real defect. Each is now covered by a test that fails if it
returns.

### 1. Drift detection never fired in the API or worker

**The bug.** Both `monitoring.py` and `worker.py` ran `monitor.run_monitors()`
inside a fresh `tempfile.mkdtemp()` that was deleted immediately afterwards.
`latest_run()` read from that empty workspace, found no history, and
`detect_drift()` had nothing to compare against. `previous_fingerprint` stayed
empty forever. Only the CLI — which keeps a real workspace — ever saw a
regression.

**The fix.** `run_monitors()` now takes an explicit `previous_run` parameter.
The API and worker query the tenant's most recent `MonitorRunRecord` from the
database, pass its results in, and persist the resulting `previous_fingerprint`.
Precedence is `previous_run` → disk history, because a temp workspace always has
none.

**Proof.** `backend/tests_api/test_drift.py` drives the real endpoint twice with
a collector that regresses TLS from 1.3 to 1.1. It asserts a `regression` drift
event appears, that `PER-01` is in the drift set, that the score drops, and that
`previous_fingerprint` links to the prior run.

### 2. SSRF in the perimeter collector

**The bug.** A tenant-supplied `client.footprint["domain"]` was resolved and
connected to with no IP validation. `127.0.0.1` reached the API's own loopback,
`db` reached the Postgres container, and `169.254.169.254` reached cloud
instance metadata — where credentials live.

**The fix.** New `compliance_os/ssrf.py`. It is not a blocklist bolted onto
`urlopen`; it **pins the address**:

```
resolve once → validate EVERY returned address → connect to that literal IP
              (SNI and Host still carry the real hostname)
```

DNS rebinding cannot help an attacker because the socket never performs a second
lookup. Every address in the answer list is checked — accepting the public
subset would let an attacker place `169.254.169.254` second.

Blocked: loopback, RFC 1918, CGNAT, link-local, multicast, reserved,
documentation ranges, IPv6 loopback/ULA/link-local, and IPv4-mapped IPv6 escapes
(`::ffff:127.0.0.1` is judged by its IPv4 half).

Also fixed: `collect_perimeter` now validates **before** building a URL. A bare
IPv6 literal like `::1` previously crashed `urlsplit()` with an unhandled
`ValueError` — which meant the hostile input was never actually screened.

**Proof.** `tests/test_ssrf.py` — 12 tests covering 19 blocked ranges, 4 allowed
public ranges, single-label hostnames, reserved suffixes, URL injection, and
end-to-end `collect_perimeter` calls against `127.0.0.1`, `10.0.0.1`,
`169.254.169.254` and `::1`.

### 3. CNDP list contradiction + client identity injection

**The bug (a).** The adequacy list existed twice: an inline 33-country tuple in
`cmd_template` that **included Croatia**, and a `_CNDP_STATES` set built later in
the same function that **omitted it**. A Croatian hosting country produced:

```
ON_CNDP_LIST   = "Oui"                              ← first check
F118_REQUIRED  = "Oui - autorisation requise"       ← second check
```

A self-contradicting legal document. Exactly the kind of error a client's legal
team throws out.

**The fix.** New `compliance_os/cndp.py` — one canonical source, 33 States
(EU-27 + Iceland, Liechtenstein, Norway + UK, Switzerland, Canada). Accent- and
case-insensitive, with aliases (`UK`, `Czechia`, `Holland`). A country it does
not recognise is marked `A VERIFIER` rather than guessed.

**The bug (b).** `CLIENT_RC`, `CLIENT_ADDRESS` and `CLIENT_SIGNATORY_TITLE` were
hardcoded to `[RC]`, `[ADRESSE]`, `[QUALITE]` even when the client record had the
real values — so `--final` failed on every client that *had* provided them.

**The fix.** They now read from the `Client` model, falling back to the
placeholder only when the field is genuinely empty.

**Proof.** `tests/test_phase1_fixes.py` — Croatia consistency, a property test
asserting **no** country can produce contradictory flags, alias resolution, the
33-state count, and unknown-country flagging.

### 4. Audit log hash chain could fork

**The bug.** The previous hash was read with
`.order_by(created_at.desc()).limit(1)`. Two concurrent requests in the same
millisecond produce identical timestamps; on SQLite the order is then undefined,
so both read the same predecessor and fork the chain.

**The fix.** Order by the monotonic primary key, and take a `FOR UPDATE` row lock
on PostgreSQL so concurrent appends serialise. SQLite serialises writers at the
database level already and does not accept `FOR UPDATE`, so the lock is applied
only where the dialect supports it.

### 5. Collector hygiene

- **Dead `list_users()` loop removed** from `_root_keys()`. Root key IDs are not
  readable from the account summary anyway; the function now says so and returns
  a count-based placeholder.
- **AWS-07 resolved for real.** `cloudtrail.log_bucket_public` was hardcoded
  `None`, so the check could never pass or fail. It now reads the trail's
  `S3BucketName` and applies a three-signal test: public bucket policy, public
  ACL grant, or absent public-access block.
- **S3 public-bucket detection widened** to check ACL grants (`AllUsers`,
  `AuthenticatedUsers`) and bucket-level public-access-block absence — previously
  only the bucket policy was read, missing the common ACL case.
- **`last_used_at` stamped** on every credential used during a sweep, in both the
  API and the worker.
- **Dead no-op `if` removed** from `clients.set_state`.
- **Version aligned to 3.0.0** across `__init__.py`, `main.py`, `pyproject.toml`.

### Extra bug found while writing the tests

`is_false` treated `None` as `False`, so AWS-07 reported **FAIL** for any client
whose CloudTrail bucket could not be read — a false accusation in an audit
dossier. Boolean operators now map `None` to `NOT_APPLICABLE`: the collector ran,
it could not determine the fact, so we have no opinion.

---

## Phase 2 — Vanta-parity features

### 1. Full-stack questionnaire automation

| Endpoint | Purpose |
|---|---|
| `POST /api/clients/{id}/questionnaires/upload` | CSV/XLSX upload, parsed and drafted |
| `GET .../questionnaires` | list |
| `GET .../questionnaires/{qid}` | detail with answers |
| `PATCH .../questionnaires/{qid}/answers` | edit a draft, clears the review flag |
| `GET .../questionnaires/{qid}/export?fmt=md\|csv` | download |

**Privacy decision:** the uploaded file is **parsed then discarded**. Only
extracted questions and drafted answers are stored. Warehousing a third party's
vendor questionnaire would be processing their document under no agreement —
precisely what Law 09-08 art. 12 governs.

Answers are grounded in live `ControlState`. `implemented` drafts with high
confidence, `partial` medium, `gap` and `unassessed` force
`NEEDS_HUMAN_REVIEW`. A gap is always disclosed, never dressed up as compliance.

Frontend: `/questionnaires` — upload, inspect auto-drafts with their matched
controls and evidence, edit inline, export.

### 2. Policy acceptance and tracking

| Endpoint | Purpose |
|---|---|
| `POST .../policies/publish` | render + publish a versioned policy |
| `GET .../policies` | list with acknowledgement counts |
| `GET .../policies/{doc}` | body + acknowledgements |
| `POST .../policies/{doc}/acknowledge` | record one person's acceptance |
| `GET .../policies/{doc}/acceptance` | rate (expected from headcount) |

Versioning is enforced: publishing twice yields v1 then v2, with exactly one
`is_current` per policy. Acknowledgements are idempotent. The content hash is
stored so a later edit is detectable.

`expected` is only populated when the client headcount is recorded — otherwise
`None`, not a guess.

Frontend: `/policies` — publish in FR or EN, view the rendered body, record
acknowledgements.

### 3. Drift alerting

`DriftAlertChannel` rows (webhook, slack, email) with a per-channel severity
floor. `notify_drift` reads them from the database, so delivery is configured in
the product rather than by editing environment variables.

**Security decision:** webhook and slack targets must be `https://`. A drift
alert carries control names and client identity — sending it over cleartext
would leak exactly what it reports on. Listed targets are returned **masked**,
because a Slack webhook URL embeds its own secret path.

### 4. One-click audit dossier

`GET /api/clients/{id}/audit-dossier` returns a ZIP:

```
README.md                     what this is, and what it is NOT
posture.md                    executive summary + per-framework readiness + gaps
control-matrix.csv            every control: state, owner, due, evidence count
evidence-index.csv            every evidence item, its SHA-256 and control
observations/<source>.json    raw collector facts from the last run
monitor-runs.json             check history including drift events
policies/acceptance.csv       who accepted which policy version, when
regulatory/loi-09-08-annexe.md  CNDP position, art. 12 flags, transfer basis
regulatory/loi-05-20-annexe.md  whether the client is actually in scope
manifest.json                 SHA-256 of every file in the bundle
```

Read-only for **every** role including `external_auditor` — an auditor preparing
working papers is a normal action.

The Law 05-20 annex says plainly whether the client is in scope. For a private
SME it states that the obligations come from contracts, not from the law — an
annex asserting obligations the client does not have would be worse than absent.

---

## Test results

```
Engine   test_checks.py             18 passed
         test_engine.py             11 passed
         test_phase1_fixes.py       12 passed
         test_security.py           10 passed
         test_ssrf.py               12 passed
         test_vocabulary_lint.py     3 passed
                                   ──────────
                                    66 passed

API      test_api.py                19 passed
         test_drift.py               2 passed
         test_workspace.py          12 passed
                                   ──────────
                                    33 passed

         TOTAL                      99 passed, 0 failed

Frontend next build                 8 routes, zero type errors
Live     end-to-end over HTTP       register → client → controls → score →
                                    publish policy → acknowledge → dossier ZIP
                                    (9 files, all manifest hashes verified)
```

---

## Still not done

| Gap | Effort | Consequence |
|---|---|---|
| **Alembic migrations** | 1 day | Schema uses `create_all`. Fine greenfield; not for upgrades with live data. **The most important remaining gap.** |
| Microsoft 365 collector | 2 days | Google Workspace and GitHub paths exist; M365 needs Graph credentials to test |
| Full ISO 93 controls + clauses 4–10 | 3 days | 61 operational Annex A controls ship |
| PDF/DOCX/XLSX/OSCAL export | 2 days | Markdown + CSV only |
| Celery exercised against real Redis | 0.5 day | Compiles and is wired; not run end-to-end here |
| Stripe billing | 2 days | Manual invoicing |

Alembic is the one that matters for a production deployment. Everything else is
additive.
