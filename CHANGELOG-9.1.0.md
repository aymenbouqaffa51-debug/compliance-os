# KratoSsec 9.1.0 — Mery & Real Evidence

**Builds on 9.0.0** (3,772 tests, Alembic head `f3a4b5c6d7e8`). This release adds nothing to
the 9.0.0 surface except the two slices below. Everything else is unchanged.

**Integrity:** verify against `SHA256-9.1.0.txt` beside the archive with
`sha256sum -c SHA256-9.1.0.txt`. The hash is not embedded here — editing this file changes
the archive that contains it.

---

## Slice 1 — httpOnly cookie sessions + real evidence storage

### The session no longer lives where a script can read it

The token was in `localStorage`. **No CSP directive prevents reading storage**, so any XSS
payload could exfiltrate a session — this was the highest-value remaining security item in
9.0.0 and it is now closed.

| | Was | Now |
|---|---|---|
| Browser session | `localStorage` (readable by any script) | `kratos_session` cookie, **HttpOnly**, `SameSite=Lax` |
| `Secure` flag | n/a | **production only** — on a plain-HTTP dev origin a Secure cookie is silently dropped, producing "login works but nothing persists" |
| API clients | Bearer | **Bearer still works, unchanged** |
| Logout | client discarded the token | `POST /api/auth/logout` **revokes the `sid` server-side AND clears the cookie** |
| Forensic channel | unknown | `Principal.auth_channel` = `bearer` or `cookie` |

**CSRF is the cost of a cookie, and it is paid explicitly.** The browser attaches a cookie
automatically, so every state-changing method additionally requires either
`X-Requested-With: XMLHttpRequest` or a same-origin `Origin`. Both directions are tested:
the cookie must work, and a cookie POST without the signal must be **refused with 403**.

Logout revokes server-side *as well as* clearing the cookie. Clearing alone is cosmetic —
a captured token stays valid until expiry, and that half-fix is the more dangerous one
because nobody would go looking for it.

### Evidence is now bytes on disk, not a hash of something you typed

`evidence` recorded a control id, a summary and a hash. There was nowhere to put the
document. An auditor does not accept "we have a policy" — they want the PDF.

| Control | Implementation |
|---|---|
| Backends | S3/MinIO (boto3) when `S3_BUCKET` is set; local disk otherwise, behind one interface |
| Type allowlist | pdf, png, jpg, webp, csv, json, txt, md, xlsx, docx — **no archives, no executables, no HTML** |
| Size limit | 25 MB, enforced **while streaming**, not from `Content-Length` |
| Path traversal | storage keys resolved with a containment check against the root |
| Key collision | keys are `<tenant>/<client>/<random>.<ext>` — two customers can both upload `policy.pdf` |
| Integrity | SHA-256 computed from the **received bytes**, never from a client claim |
| Tamper | download re-hashes; a mismatch returns **409 and is never served** |
| Stored XSS | `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` |
| Versioning | re-upload is a **new row**, not an overwrite, so history is preserved |

Migration `a4b5c6d7e8f9` adds 7 columns; all nullable/defaulted, so existing
attestation-only rows keep working.

**15 tests**, including cross-tenant download returning 404 (not 403, which would confirm
the id exists) and an explicit tamper test that overwrites the stored object behind the
API's back.

---

## Slice 2 — Mery, the compliance copilot

### What she is

Mery is grounded in the tenant's real data through the **existing deterministic agent**. No
`OPENAI_API_KEY` is required; the deterministic path is the default and the only path when
no provider is configured. A configured model may reword an answer; it may not add a fact,
change a number, or alter a citation — enforced and tested since 7.x.

### Guardrails, each tested in both directions

| Rule | Behaviour |
|---|---|
| Injection / malware / intrusion / exploit prompts | **Refused before retrieval**, so a hostile prompt never reaches a provider or costs a token |
| Legitimate security questions | `"how do I protect against a phishing attack"` and `"explain privilege escalation risk to my board"` **pass** — narrow patterns, not word-blocks |
| Certification claims | `scrub_claims()` rewrites `"you are now ISO 27001 certified"` → `"only an accredited auditor can certify compliance"` |
| Approval | She may **draft** and **propose**; approving a policy or accepting a risk stays a human act with an audit trail |
| Missing data | Says *"not assessed — no data on record"*, never *"looks fine"* |
| Secrets | Every message passes `redaction.redact()` before anything could leave the process |
| Cross-tenant | Retrieval is scoped by a client resolved against the caller's tenant |

### Two surfaces, one implementation

* **The drawer** — 420px slide-over in `AppShell`, opens from the topbar or **Cmd/Ctrl+J**
  from any page without losing page state. Escape closes.
* **`/ai`** — the long-form command centre with persisted thread history.

Both call the same `_answer_turn()`, so an answer cannot differ by where you asked it.

**One copilot, not two.** The shell already had an `AgentPanel` with different guardrails
and a different conversation store. Shipping Mery alongside it would leave a customer unable
to tell which assistant answered, so the sparkles button now opens Mery and the old panel is
unmounted.

### Streaming, honestly

`POST /api/ai/chat/stream` emits SSE frames (`meta`, `delta`, `sources`, `done`) carrying
the **actual** payload. The answer is produced by a deterministic function, so it is already
complete on arrival — a word-by-word animation would fake latency for visual effect, which
this product must not ship. What streaming buys is real: citations render before the prose
finishes, and a long answer does not block.

### Persistence

`ai_conversations` + `ai_messages`, scoped to **tenant AND user**. Two colleagues in the
same workspace cannot read each other's threads (404, not 403). Citations, intent, the
grounding flag and the engine are stored **with** the message, so an answer a customer acted
on stays exactly what it was even if the catalogue later changes.

Migration `b5c6d7e8f9a0`.

---

### Action Cards — propose, confirm, execute

Mery may **propose**; a human **confirms**. The three steps are separate endpoints with a
database row between them.

| Property | How it is enforced |
|---|---|
| No auto-execution | `propose` writes a `pending` row and mutates **nothing**. Tested by counting created rows before and after a proposal. |
| Single use | `confirm` transitions the row from `pending` **once**; a replay is 409. Without this, a retried request on a flaky connection would double-create. |
| Expiry | 30 minutes. A stale card cannot act on a workspace that has moved on. |
| Per-user | The row is scoped to tenant **and** user — a colleague in the same workspace gets 404. |
| No back door | The stored payload is re-validated through the **same Pydantic model** the manual endpoint uses, and the real handler is called. There is one creation path in the product. |
| No judgements | A proposed risk is forced to `open` even if the payload says `accepted`. |
| Audit | `mery.action.proposed` / `.confirmed` / `.cancelled`, with `result_id` linking proposal to created row. |

**Why a persisted row and not a `confirmed: true` field:** a flag is a value the *client*
supplies, so a caller could pre-set it and remove the human entirely. A status transition on a
server-owned row cannot be forged by a request body.

**UI rules, each protecting against a real failure:** the card never auto-confirms (not on
mount, not on scroll); the button names the consequence — "Create draft policy", not "OK" —
because a generic confirm teaches people to click through; and the card states "Nothing has
been created yet" so the state is unambiguous before and after.

Migration `c6d7e8f9a0b1`. **14 tests**, browser-verified end to end.

## Verification

Measured on this commit. Every gate below was run, not estimated.

| Gate | Result |
|---|---|
| `pytest tests/` | **2,883 passed** |
| `pytest backend/tests_api/` | **947 passed** |
| **Total** | **3,830 passed**, 0 failed |
| `ruff check compliance_os tests backend/app` | **All checks passed** |
| `tsc --noEmit` | **0 errors** |
| `npm run build` | **passes** |
| `alembic heads` | **exactly one**: `c6d7e8f9a0b1` |
| Fresh upgrade from empty | **passes** |
| Live server + browser (Chrome) | login → drawer → real answer → injection refused → Escape, **0 console errors** |

### New tests by file

| File | Tests |
|---|---|
| `test_cookie_auth_and_evidence.py` | 15 |
| `test_mery.py` | 29 |
| `test_mery_actions.py` | 11 |
| `test_dashboard_shapes.py` | 3 |

---

## Three real bugs the verification caught


Both were found by looking at screenshots, not by unit tests — which is the point of taking
them.

1. **The sidebar shipped a raw i18n key.** Three of five role→key mappings in `AppShell`
   pointed at keys that do not exist (`shell.role.platformAdmin` camelCase vs snake_case,
   and `manager` vs `compliance_manager`), and `platform_admin` had no key at all. Because
   `t()` echoes the key on a miss, the customer saw the literal string
   `shell.role.platformAdmin`. Fixed, and the missing key added in EN and FR.
2. **The copy-lint guard caught hardcoded English** in the new `/ai` page. Now routed
   through `t()`.
3. **THE DASHBOARD WAS DEAD — pre-existing, and worse than either of the above.**
   `/api/clients/{id}/evidence/alerts` returns an envelope `{"count", "alerts"}`, but the
   frontend typed it as `EvidenceAlert[]` and iterated it with
   `for (const a of alerts.data)`. Iterating an object throws
   `TypeError: object is not iterable`, which aborted the render — the dashboard painted an
   empty shell on **every workspace**. It was live in the 9.1.0 candidate and in the 9.0.0
   baseline; it was found by a browser screenshot, not by a test.

   **Why nothing caught it:** `tsc` was clean because a generic cast is trusted; the backend
   tests asserted the endpoint's shape correctly *from the server side*; no test crossed the
   boundary. `test_dashboard_shapes.py` now closes that class: it runs the real API and
   asserts each endpoint's JSON container type against what the hook declares, plus a source
   guard that the client still unwraps the envelope. `tsc` cannot catch this; that is the
   whole lesson.

---

## Known limitations

**Unchanged from 9.0.0 — do not let a demo imply otherwise:**

1. **No production launch claim.** PostgreSQL was never exercised (all 3,816 tests ran on
   SQLite); no browser test of the authenticated app beyond the flow above; SMS has never
   sent a message; **Docker was not built or run** (the volume cannot hold the full stack).
2. **33 of 34 internal pages still do not use `DesignSystem`.**
3. **Two dependency advisories remain** (`next` critical, `postcss` high), both requiring
   Next 16.
4. **Backup scripts were not hardened**; no restore drill was run.

**New in this release:**

5. **`boto3` is an optional dependency.** S3 storage raises a clear, actionable
   `StorageError` naming the install command when `S3_BUCKET` is set without it. Local disk
   is the default, so nothing breaks — but a production deployment installing only
   `requirements.txt` will not have S3. Documented in the error message rather than a silent
   fallback to disk, because a silent fallback means a customer believes their evidence is
   in object storage when it is on a container filesystem.
6. **Mery's Arabic copy is written but not reviewed by a native speaker.** The greeting,
   quick actions and refusals are translated; a native review before a MENA launch is
   strongly advised.
7. **Action Cards ship, but cover only two creations.** Mery can propose
   `create_policy` (a DRAFT, never published) and `log_risk` (always `open`, never accepted).
   She cannot propose approve / accept / publish / close / certify, by design and asserted by
   test. Any further action needs its own confirmation UX review.

---

## Required configuration

| Variable | Consequence if unset |
|---|---|
| `COMPLIANCE_JWT_SECRET` | sessions do not survive a restart |
| `COMPLIANCE_SECRET_KEY` | generated to `.credential_key`; **not portable across hosts** |
| `COMPLIANCE_SMTP_HOST` | the mailer logs the message — a customer never receives the verification link |
| `COMPLIANCE_AUDIT_HMAC_KEY` | audit chain falls back to the unkeyed legacy digest and reports that mode |
| `S3_BUCKET` (+ `S3_ENDPOINT_URL` for MinIO) | evidence goes to local disk, not object storage |
| `REDIS_URL` / `COMPLIANCE_THROTTLE_REDIS_URL` | login fails closed in production |

---

## Upgrade notes

1. **Three additive migrations** (`a4b5c6d7e8f9`, `b5c6d7e8f9a0`, `c6d7e8f9a0b1`). No backfill;
   existing rows keep working.
2. **Cookie auth is additive.** Bearer clients need no change. A browser that was relying
   on `localStorage` will get a cookie on its next login.
3. **The `/api/public/audit-package` endpoint remains POST-only** from 9.0.0.
4. **One copilot.** Any bookmark or deep link to the old agent panel now opens Mery.

---

## Honest capability classification

| Capability | Status |
|---|---|
| httpOnly cookie sessions + CSRF | **Implemented, tested, browser-verified** |
| Evidence upload/download/integrity | **Implemented and tested**; S3 path not exercised against a live bucket |
| Mery identity, greeting, chips (EN/FR/AR) | **Implemented, browser-verified**; Arabic unreviewed |
| Mery guardrails (injection, exploit, certification, redaction) | **Implemented and tested in both directions** |
| Mery persistence + SSE streaming | **Implemented and tested** |
| Mery Action Cards | **Implemented, tested, browser-verified** — 2 actions only |
| Page design migration | **Not implemented** (33 of 34) |
| Docker deployment | **Not verified** |
| PostgreSQL | **Not verified** |
