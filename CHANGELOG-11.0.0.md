# KratoSsec 11.0.0 — Ka3kou3, Live CVE Feed, Account Hub, Crimson

**Builds on 10.1.0.** Release candidate; see *Honest limitations* before quoting figures.

**Integrity:** `sha256sum -c SHA256-11.0.0.txt` beside the archive.

---

## 1. Ka3kou3 — the third-party scanner is gone

`compliance_os/nuclei_scan.py` **no longer exists as a scanner.** It is a 40-line shim that
raises `AttributeError` on every attribute, so a stale import cannot reach a removed code path.

What runs now is **`compliance_os/ka3kou3.py`** — a typed product facade over the existing
1,508-line first-party interpreter (`vuln_engine`): template parsing, a primitive allowlist,
DNS pinning, bounded HTTP, matching, evidence capture.

**No subprocess. No external binary. No vendor runtime dependency.** A test asserts that zero
processes are spawned by any scanner call.

### Why this was a cleanup, not a rewrite

The corpus was already first-party: all 102 YAML templates carry `source: first-party` and
`safety: read_only`, and the native engine was already the default. Deleting the adapter
removed a second, unreachable path rather than a working feature.

| | |
| --- | --- |
| Built-in templates | **102** (11 critical · 25 high · 32 medium · 27 low · 7 info) |
| Match kinds | status, header, header_absent, body_contains, regex |
| Methods | GET and HEAD only |
| Engine status | always available — nothing to install |

### `/api/ka3kou3/*`

`GET /status` · `GET /templates` (severity/tag/search; built-in and custom returned separately)
· `POST /templates` (validated at creation) · `POST /scan` · `GET /runs` · `GET /runs/{id}` ·
`POST /findings/{id}/promote-risk`

**Promotion is one click but not automatic.** A scan result is an *observation*; a risk is a
*judgement* about consequence. Auto-promoting would fill the register with rows nobody
assessed — exactly the silent compliance this product forbids. The endpoint does the
paperwork (seeds likelihood/impact, copies evidence) and a human adjusts. It is idempotent via
`scan_findings.promoted_risk_id` (migration `d7e8f9a0b1c2`), because a one-click action *will*
be clicked twice and a duplicate destroys the register's value.

---

## 2. Live + historical CVE feed

`GET /api/cve/feed?window=today|7d|30d|all` with `severity`, `kev_only`, `q`, `limit`,
`offset`. Returns `published_today_count`, `total_count`, `total_indexed`, `last_synced_at`,
`as_of`.

### Ordering is KEV → EPSS → CVSS, deliberately

Not CVSS-first. A CVSS 9.8 nobody exploits is **less urgent today** than a 7.5 with EPSS 0.94
and a CISA due date. A severity-sorted list buries the one item that needed attention this
morning.

### `today` is computed per request, never cached

A cached "today" is wrong the instant midnight passes, and the bug is invisible until someone
misses an urgent patch.

### Counts describe the store, not the page

A UI reporting "3 today" because it read only the first 50 rows lies about the one thing people
filter on.

### Added

* `CveRecord.epss_score` / `epss_percentile`. `None` = **not scored**; `0.0` = scored, very
  unlikely. The UI renders them differently (`—` versus `0%`) because they mean different things.
* `meta.synced_at` on every successful save. `nvd_last_sync` only moved on NVD success, so a
  KEV-only sync left a stale timestamp while the KEV data was fresh.

The existing sync already used the correct `lastModStartDate` axis. A publication-window cursor
misses a 2006 CVE whose CPE applicability is amended today — measured against the live API, 189
of 200 sampled modified CVEs were published before 2026.

---

## 3. Account hub and avatars

`GET/PATCH /api/users/me`, `POST/DELETE /api/users/me/avatar`, `GET /api/users/{id}/avatar`;
seven columns behind migration `e8f9a0b1c2d3`.

### Three security decisions

1. **Avatars are served through an authorization check**, not static-mounted. `avatar_path` is a
   *storage key*; there is no public URL. A mounted upload directory leaks every photo to anyone
   who can guess a filename — and filenames come from uploads an attacker may also have made.
2. **File type comes from magic bytes.** Not the name, not the `Content-Type`: both are
   attacker-controlled. A `totally.png` beginning `<?php` is refused. **SVG is refused** because
   it can carry script.
3. **Size is measured on bytes read**, not the declared `Content-Length`, which a client can lie
   about.

Storage reuses the existing `store_upload` / `fetch_artifact` (tenant-scoped keys, byte-derived
hash) rather than adding a second writer with a second set of rules.

`PATCH` uses `exclude_unset`, so a form submitting three fields cannot blank the other six.
Locale validates against a closed set; timezone against the real tz database — a silently
ignored setting looks like a bug to the user forever after.

**Sidebar card:** real uploaded photo or name-derived initials (`NF` tells a colleague who it is;
the old first-letter-of-email did not), full name, job title, and a menu leading with
*My profile & photo*.

---

## 4. Crimson `#8B1E2D`

Applied at the **token layer**, so all 34 pages re-skin at once rather than page-by-page.

Measured before choosing: `#8B1E2D` is **9.05:1 on white**, 8.65:1 on `#F8FAFC`, 8.26:1 on a
sunken surface, and 9.05:1 for white text on the fill. That is why one hex serves as both the
primary action fill and the accent micro-label colour — the previous `#DC2626` could not
(4.62:1, marks only).

### A deliberate departure from the brief

The brief specifies `#E11D48` for dark mode. Measured, it is **4.08:1 on the `#0B0F17` canvas
and 3.78:1 on a `#111827` card — below the 4.5:1 AA floor for small text.** The token system
already splits fill from text for exactly this reason, so:

| Role | Value | Ratio |
| --- | --- | --- |
| Dark fills and marks | `#E11D48` (as specified) | 4.08:1 — marks only (≥3:1) |
| Dark small text | `#F43F5E` | 5.22:1 canvas / 4.83:1 card — passes AA |

Verified by reading the **computed** value from the live page, not the stylesheet:
`light --accent=#8b1e2d`, `dark --accent=#e11d48`.

---

## 5. Bugs found by looking at the running product

None of these were caught by `tsc`, `ruff`, or the test suite. Two were **silent no-ops** — the
most dangerous kind, because nothing goes red.

1. **`templates_root()` accepted `/etc`, `/root`, `/` and `/tmp` as the template corpus.** Anyone
   able to influence that path could make the scanner parse arbitrary filesystem YAML as
   detection logic — and it failed *silently* (truthy path, wrong corpus, nothing found, reads as
   clean). Now containment-checked by `realpath` against the packaged root or an
   operator-declared root only.
2. **Severity was optional and silently defaulted to `info`.** An unclassified detection would
   file as informational — the quietest place for a real finding to hide. Now required.
3. **Custom-template creation called the validator as if it returned a dict.** A *good* body
   raised `AttributeError`; a *bad* body leaked a raw YAML `ParserError`. Both surfaced as
   HTTP 500 for what is a user input error. Now 400 with the validator's explanation.
4. **`lib/api.ts` hardcoded `Content-Type: application/json` on every request.** FormData
governs out as JSON; the server answered 422. **This broke every file upload in the product**
while every JSON call worked and the suite stayed green. Fixed by omitting the header when the
body is FormData so the browser sets `multipart/form-data` *with its boundary*.
5. **The router declared `prefix="/ka3kou3"` while mounting under `/api`.** `test_proxy_routing`
caught that the group had **no Caddy proxy block** and would 404 in production while every test
passed.
6. **My own tenant-isolation test proved nothing.** It reused the same `TestClient` and therefore
carried the registration session cookie — it *was* authenticated, so 200 was correct. Rewritten
with a separate anonymous client.

---

## Verification

Measured on this commit, and re-measured from the extracted archive.

| Gate | Result |
| --- | --- |
| `pytest tests/` | **2,882 passed** |
| `pytest backend/tests_api/` | **987 passed** |
| **Total** | **3,869 passed**, 0 failed |
| `ruff check compliance_os tests backend/app` | **All checks passed** |
| `tsc --noEmit` | **0 errors** |
| `npm run lint` | **No ESLint warnings or errors** |
| `npm run build` | **Compiled successfully** |
| `alembic heads` | **exactly one**: `e8f9a0b1c2d3` |

### Browser matrix — Light and Dark, 0 console errors

| Route | Light | Dark |
| --- | --- | --- |
| `/dashboard` | ✓ | ✓ |
| `/ka3kou3` | ✓ 102 templates | ✓ 102 templates |
| `/security` | ✓ feed, 12 rows | ✓ feed, 12 rows |
| `/account` | ✓ upload verified | ✓ |
| `/login`, `/register` | ✓ | ✓ |
| `/controls`, `/evidence`, `/policies`, `/risks` | ✓ | ✓ |
| `/integrations`, `/ai`, `/settings` | ✓ | ✓ |

**Avatar upload verified end-to-end in a real browser:** upload → `img` renders → sidebar card
updates to the new photo and the real name/job title.

**SSRF refusal verified in the UI:** scanning `127.0.0.1` shows the refusal and does **not** show
"No detections". A scanner that renders a refused target as clean is worse than useless.

Screenshots in `release/v11-shots/`.

---

## Honest limitations

* **The CVE store trails today.** The page says so itself: "0 new today", "Not today's data ·
  2026-11-20". No NVD sync has succeeded since the 20th (network/rate limits in this
  environment). The feed *code path* is tested against seeded data; the **live today-fetch is
  unproven**. Sync reports exact counts and never crashes when NVD is unreachable.
* **32 of 34 pages are unmigrated in markup.** Crimson reaches them through tokens (colour,
  borders, fills) but their *layout* is not rebuilt to the reference.
* **Docker was not built or run** (the volume cannot hold the stack). Compose/Caddy/Makefile are
  present and syntactically valid; startup is unverified.
* **PostgreSQL never exercised** — all 3,869 tests ran on SQLite.
* **SAML/OIDC/SCIM were not implemented in this release.** The SSO router and `identity_api`
  exist from a prior release; this release did not extend them.
* **Two dependency advisories remain** (`next` critical, `postcss` high), both requiring Next 16.
* **MFA/session/token management** on `/account` links to the existing Security Center rather
  than re-implementing it.

---

## Configuration

`COMPLIANCE_SECRET_KEY` (not portable across hosts if generated) and `COMPLIANCE_SMTP_HOST`
(invitations silently only log without it) remain the two that break a deployment quietly.
`COMPLIANCE_CVE_STORE` relocates the CVE mirror. `COMPLIANCE_VULN_TEMPLATE_DIR` accepts an
extra corpus root **inside** an operator-declared directory — containment is enforced, not
assumed.

---

## Classification

| Capability | Status |
| --- | --- |
| Ka3kou3 engine, first-party, no subprocess | **Implemented, tested, browser-verified** |
| 102-template corpus | **Implemented, all parse with 0 problems** |
| Custom template validation | **Implemented, tested (YAML string + dict)** |
| Scan → Risk Register promotion | **Implemented, idempotent, tested** |
| SSRF refusal (loopback/RFC1918/metadata) | **Implemented, tested at API and in browser** |
| CVE feed windows, KEV/EPSS ordering | **Implemented, tested with seeded data** |
| Live NVD today-fetch | **Implemented, NOT verified live** (store trails today) |
| Account hub, profile, avatar | **Implemented, browser-verified end-to-end** |
| Crimson tokens, both themes | **Implemented, browser-verified (computed values)** |
| `/ka3kou3` workbench | **Implemented, both themes, 0 errors** |
| 34-page layout migration | **Partial — tokens only** |
| Docker/PostgreSQL | **Not verified** |
| SAML/OIDC/SCIM | **Not in this release** |
