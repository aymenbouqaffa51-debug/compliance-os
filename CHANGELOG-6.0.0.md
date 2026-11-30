# KratoSsec 6.0.0 — Commercial platform release

This release moves the product from an internal prototype posture to a commercial
B2B SaaS surface, and fixes the frontend-to-backend proxy defect that made the
workspace intermittently unusable.

---

## 1. The proxy resets (`socket hang up` / `ECONNRESET`)

### What was actually wrong

The reported failures were on `GET /api/scanners/status` and the three
`/api/clients/{id}/questionnaires*` routes. Those routes answered `200` when
called directly against uvicorn, so the defect was **not** in the route handlers
— it appeared only through the frontend's `/api` rewrite proxy, which is the path
a real browser takes. Three separate conditions combined:

1. **Synchronous work on the request path.** `/api/scanners/status` spawned a
   subprocess (`nuclei -version`, 20s timeout), walked and YAML-parsed the entire
   template corpus, and loaded the whole CVE JSON store from disk — on every
   request. Under a burst, FastAPI's bounded sync worker threadpool was fully
   occupied, requests queued past the client's deadline, and the client tore down
   the socket mid-flight. That is the reset.
2. **Keep-alive disagreement.** Uvicorn's default `--timeout-keep-alive 5` closes
   an idle upstream socket after five seconds. The Node rewrite proxy reuses
   pooled sockets, so a request dispatched onto a socket the server had already
   closed produces exactly `socket hang up`.
3. **No latency budget.** Nothing prevented (1) from being reintroduced.

### What changed

- `/api/scanners/status` answers from a process-level cache with a TTL. The
  engine probe, the corpus inventory and the store counts are computed once and
  reused; the subprocess and the directory walk no longer run on a warm request.
  Measured warm latency is well under the 200 ms budget, and a regression test
  fails if either the subprocess or the tree walk reappears on the request path.
- Uvicorn is tuned in `start-local.sh` with an explicit, documented keep-alive
  that outlives the proxy's socket reuse, plus proxy headers and no `--reload`
  in the local-run script.
- `scripts/smoke_e2e.py` exercises **every** endpoint the product calls, through
  the Next proxy, including an 80-request burst and a 6-second idle-then-reuse
  case designed to reproduce both failure modes. It exits non-zero on a single
  reset, so this cannot silently regress.

---

## 2. The theme system: dark and light are now genuinely different

### What was actually wrong

`:root` held the **dark** palette. `.dark` — applied by default — redeclared a
near-identical dark palette. Light mode therefore inherited dark values for
almost every token, and the handful of light declarations that existed were
overridden on every load. The toggle changed a few borders and nothing else.

### What changed

- `:root` is now the **light** palette and `.dark` is the **dark** palette, with
  no token inherited across the boundary. Every token exists in both blocks.
- **Dark — Tactical Obsidian & Spartan Crimson:** canvas `#06070A`, sidebar
  `#0B0E14`, card `#111622` on a `#1E2638` border, accent `#DC2626` (hover
  `#EF4444`, tint `rgba(220,38,38,.12)`, border glow `rgba(239,68,68,.35)`),
  status `#10B981` / `#F59E0B` / `#EF4444` / `#06B6D4`, text `#F8FAFC` /
  `#94A3B8` / `#64748B`.
- **Light — Crisp Executive Daylight:** canvas `#F8FAFC`, sidebar and card
  `#FFFFFF` on a `#E2E8F0` border with real elevation, accent `#DC2626` (hover
  `#B91C1C`, tint `#FEF2F2`, border `#FECACA`), text `#0F172A` / `#475569` /
  `#64748B`.
- Every status colour is split into a **fill** token (the exact brand hue, for
  dots, bars and rings) and a **text** token (the same hue adjusted until it
  clears WCAG AA 4.5:1 as small text on that theme's surfaces). Painting
  `#10B981` directly on white fails contrast; this split is why the palette can
  be the specified one *and* readable.
- `localStorage` persistence, no flash: an inline synchronous `<head>` script
  applies the stored choice (else the OS preference, else dark) before first
  paint. There is no code path that paints the wrong theme first.
- `tests/test_theme_tokens.py` enforces all of it mechanically: token parity
  between the two blocks, actual divergence (with a small, reasoned allowlist for
  genuinely theme-constant values), the specified hexes, source order, and the
  absence of two classes of utility that silently emit nothing.

---

## 3. Brand: one drawing, theme-adaptive, crisp at 16px

- `components/BrandLogo.tsx` exports `BrandMark` (hand-built SVG: Omega ring whose
  feet rest on a baseline, five circuit traces per side with via pads, engraved
  X and diamond cuts, central shield with checkmark), `BrandPlate` (the
  alpha-extracted photographic artwork, for hero surfaces), `BrandWordmark` and
  the composed `BrandLogo`.
- The raster was alpha-extracted from the supplied artwork and **un-premultiplied**
  against black, so edge pixels no longer carry a grey halo on light surfaces.
  Two masters ship — a dark-mode mark and a deeper-crimson light-mode mark —
  rather than one file plus a CSS filter, which would have lifted the mark's dark
  field into grey.
- Dark mode: glowing crimson `#DC2626`/`#EF4444` mark, `#F8FAFC` wordmark with
  `Ssec` in crimson. Light mode: deep crimson `#B91C1C`/`#DC2626` mark, obsidian
  `#0F172A` wordmark. Never washed out, never invisible.
- Assets at `frontend/public/brand/` (1024 master plus 64/128/256/512 for both
  themes, and an OG mark), plus `app/icon.svg` and a multi-resolution
  `favicon.ico`. The favicon carries its own obsidian plate because browser
  chrome colour is unknown.
- The navbar, sidebar header, sign-in/register panel and Trust Center all import
  the same component.

---

## 4. Bilingual EN/FR, enforced rather than promised

- `lib/messages/*.ts` — one typed module per surface group (`core`, `marketing`,
  `dashboard`, `governance`, `security`, `business`), merged by `lib/i18n.ts`.
- `defineMessages({ en, fr })` types the French side as an exact mirror of the
  English side, so **a missing or orphaned French key is a compile error**. A
  French user cannot reach an English string through a code path that compiles.
- `t()` takes typed keys and `{placeholder}` substitutions; `d()` and `n()` format
  dates and numbers through `Intl` for the active locale.
- The switcher is a two-state EN/FR control, each label rendered in its own
  language.
- Arabic was removed from the interface. It shipped half-RTL, which is worse than
  an honest two-language UI: `dir="rtl"` flips flex order, table column order, the
  sidebar side and scroll origins, and the layout only partly used logical
  properties. Arabic stays supported for **content** (the font and the bidi rules
  remain) and is tracked as its own piece of work rather than faked.

## 5. Vocabulary: commercial B2B voice

| removed | replaced with | French |
|---|---|---|
| "No opinion" | "Not Connected" / "Awaiting Source" | "Non connecté" / "En attente de source" |
| "early stage" | "Initial Posture" / "Foundation" | "Phase initiale" / "Fondation" |
| "Re-derive states" | "Recalculate Posture" | "Recalculer la posture" |
| "Dossier" | "Audit Package" (action: "Export Audit Package") | "Exporter le dossier d'audit" |
| "programme" | "Program" | "Programme" |
| "maturity" | "Readiness" / "Posture" | "Posture" |
| "authorised offence" | removed (defensive posture product) | removed |

`tests/test_copy_lint.py` fails the build on any of these reappearing, and also
catches hardcoded English sentences left in page markup.

---

## 6. Integrations: 13 providers, wired end to end

`GET /api/integrations` exposes the full catalogue — `github`, `aws`, `gcp`,
`google_workspace`, `azure`, `entra`, `okta`, `cloudflare`, `kubernetes`, `mdm`,
`databases`, `cicd`, `perimeter` — with **check counts derived from the YAML
catalogues** (never hardcoded), so they cannot drift:

| provider | checks | provider | checks |
|---|---|---|---|
| AWS | 89 | Kubernetes | 24 |
| Google Cloud | 52 | Okta | 20 |
| Microsoft Azure | 36 | Databases | 18 |
| Google Workspace | 34 | MDM | 16 |
| Cloudflare | 30 | Perimeter | 13 |
| Microsoft Entra ID | 25 | GitHub | 8 |
| | | CI/CD | 4 |

**369 total.** Each entry carries category, read-only permission guidance, a JSON
config template and live connection state. The writable credential allowlist was
extended from four providers to the full set, but only for providers that also
have a registered collector — a provider that is advertised, accepted by the API
and never collected is a silent zero-evidence trap, and
`tests/test_integrations.py` exists to prevent exactly that.

---

## 7. Verification performed

- `pytest tests/ -q` and `pytest backend/tests_api/ -q` — green.
- `scripts/smoke_e2e.py` through the Next proxy — every endpoint `200`, zero
  resets across a 140-request burst and an idle-reuse probe.
- `unshare -rn npm run build` in `frontend/` — exit 0.
- `tests/test_theme_tokens.py`, `tests/test_copy_lint.py`,
  `tests/test_vocabulary_lint.py` — the three static contracts above.

## 8. Packaging

`scripts/package_release.py` produces `compliance-os-6.0.0-final.zip`. It excludes
`.venv`, `node_modules`, `.next`, `.git`, build caches, local databases, logs and
`.env*`; it keeps `frontend/public/brand/`, the committed `.woff2` fonts, the
Alembic migrations and both test suites. After writing, it re-opens the archive
and **asserts** that no excluded artefact is present and that the required brand
and font assets are — so a packaging mistake fails loudly instead of shipping a
database.

---

## 9. Second pass: five defects found by actually running the product

The first pass above was verified by tests, static contracts and a build. Running
the production build behind a real browser and a fresh database found five
further defects that no test in the suite could have caught. All are fixed, and
each now has a regression guard.

### 9.1 `BACKEND_ORIGIN` was silently inert (the real cause of "socket hang up")

The `/api` proxy was a `rewrites()` entry in `next.config.mjs`:

```js
destination: (process.env.BACKEND_ORIGIN || 'http://127.0.0.1:8000') + '/api/:path*'
```

`process.env` inside `rewrites()` is evaluated by **`next build`**, and the result
is frozen into `.next/routes-manifest.json`. Starting that same build with
`BACKEND_ORIGIN=http://127.0.0.1:8071` still proxied to port 8000: every `/api`
call answered `500`, the server log said `connect ECONNREFUSED`, and the browser
reported `socket hang up` — which is precisely the symptom this release existed to
remove. Setting the variable looked right and did nothing.

- The proxy is now `frontend/app/api/[...path]/route.ts`, a runtime route handler
  that reads `process.env` per request. One build serves any backend origin.
- `rewrites()` was removed entirely rather than left alongside it, so there is one
  proxy implementation and no precedence ambiguity.
- An unreachable backend now returns a `502` with a JSON `detail` naming the
  origin it tried, which the UI already knows how to render — instead of an opaque
  Next 500.
- Authorization, cookies, `Content-Type`/`Content-Disposition`, binary bodies,
  query strings and status codes are forwarded verbatim, so authenticated ZIP
  downloads still work.
- Verified: a fresh build with no `BACKEND_ORIGIN` starts cleanly against a backend
  on a different port, and all 43 smoke checks pass through it.

### 9.2 Nine of thirteen integrations were accepted and never collected

`POST /api/clients/{id}/monitor/run` built its collector map with three `if/elif`
branches — github, aws, workspace — plus perimeter from the client domain. The API
accepted thirteen providers and the UI advertised all thirteen with 369 checks, so
an operator could connect Okta, Entra, Cloudflare, Kubernetes, MDM, the database
family, CI/CD, Azure and GCP, see "Connected" on each, run a cycle and receive
evidence from none of them. Silently, forever.

- New `backend/app/monitor_dispatch.py`: one explicit `PROVIDER_BUILDERS` table,
  all thirteen providers plus the legacy `workspace` alias, each mapping the
  stored config (the same key names as the published `config_template`) onto that
  collector's real signature.
- A provider without enough configuration is reported as unusable instead of being
  registered as a thunk guaranteed to fail, and the "nothing to scan" 400 now names
  which connection is hollow.
- Verified live: six credentials stored for providers that previously collected
  nothing (okta, kubernetes, cloudflare, entra, database, cicd) all appear in
  `sources` after one `POST /monitor/run`.
- `backend/tests_api/test_monitor_dispatch.py` guards the dispatch table.

### 9.3 `GET /api/monitors` and `GET /api/readiness` did not exist

Both were named in the defect report and both answered `404`. The smoke script
tolerated that (`expect=(200, 404)`) because a 404 is a legitimate answer for a
per-client collection with no rows — so a missing route looked like an empty
portfolio.

- `GET /api/monitors` — latest cycle per client, one row per client always, with
  `has_run: false` for a client that has never run. The aggregate score is the MEAN
  of per-client scores, not a pooled pass ratio, so one large client cannot outvote
  five small ones.
- `GET /api/readiness` — workspace readiness with `assessed_clients` beside
  `clients`, so a percentage can never hide that nothing has been assessed.
- Both are tenant-scoped in the query, and both are now asserted strictly in
  `scripts/smoke_e2e.py` rather than tolerated as 404.
- `backend/tests_api/test_portfolio_endpoints.py` covers presence, the averaging
  rule, the empty workspace and cross-tenant isolation.

### 9.4 The wordmark was clipped (`KratoSse`)

In the sticky marketing header the logo sat in a flex row with `min-w-0` and
`overflow-hidden`, so the text box shrank ~10px below its content width and
`text-overflow: clip` cut the final `c`. It read as a broken asset, in both
locales, at ordinary desktop widths.

- `BrandWordmark` and the marketing link are now `shrink-0`; the wordmark is
  `whitespace-nowrap`.
- Below `sm` the header shows the mark alone and from `sm` up the full lockup, so
  the logo is always COMPLETE — the responsive decision is "which lockup", never
  "truncate the brand".
- Verified in-browser: `anchor.scrollWidth === anchor.clientWidth` at 1440px and
  at 375px.

### 9.5 The integrations screen still had four hard-coded providers

`frontend/app/integrations/page.tsx` was a 270-line single-credential form listing
four providers in a TypeScript array, with no i18n at all — understating the
product by two thirds and offering no way to connect the other nine.

- Rewritten against `GET /api/integrations`: category filters, search, real
  per-provider check counts, connection state, the exact read-only grant, an
  editable config template, connect/replace/disconnect, and a posture-cycle button
  so a buyer can watch a connection produce evidence.
- Copy is local, not the API's English prose: new `lib/messages/integrations.ts`
  (125 keys, EN/FR). `tests/test_integrations_copy.py` asserts every provider id in
  the backend catalogue has copy in *both* locales, so a fourteenth provider fails
  the suite instead of reaching a user as a raw key.
- `frontend/app/monitors/page.tsx` no longer claims nine providers have "no
  connector in this release" — provider coverage now matches the accepted
  integration ids, including both Workspace names.

### 9.6 Also fixed in this pass

- The backend's lowest readiness band was the string `early stage`, which surfaced
  in `/api/readiness`, `/api/clients/{id}/score` and the printed audit report. It is
  now `initial posture` (`Phase initiale` in French was already correct).
  Thresholds unchanged; `compliance_os/report.py` follows.
- `scripts/package_release.py` shipped `.credential_key` — the live Fernet key that
  encrypts every stored integration credential — in the first archive. It is now in
  `PRUNE_NAMES` and the post-write assertion set. The archive also no longer
  contains a copy of itself.
- The four remaining English-only components (`ControlDrawer`, `VerifiedAssetsPanel`,
  `agent/AgentPanel`, `CreateClient`) are fully bilingual via a new
  `lib/messages/components.ts` (262 keys). Combined with the modules above, the
  merged dictionary is **2,887 keys with exact EN/FR parity**.

### 9.7 Verification, second pass

| Check | Result |
|---|---|
| `pytest tests/ -q` | **1736 passed**, 0 failed |
| `pytest backend/tests_api/ -q` | **352 passed**, 0 failed |
| `unshare -rn npm run build` | exit **0**, 24 routes, `/api/[...path]` present |
| `scripts/smoke_e2e.py` through the proxy | **43/43**, 0 failures |
| 140-request burst | **200:140**, 0 resets, p95 **7 ms** |
| `/api/scanners/status` warm | **7 ms** (budget 200 ms) |
| ECONNRESET / socket hang up / Failed to proxy | **0 / 0 / 0** |
| Browser: dark vs light | `#06070A` obsidian vs `#F8FAFC` alabaster, verified by computed style |
| Browser: EN ↔ FR | `<html lang>` flips, headline/nav/subhead all translated |
| Browser: logo | `scrollWidth == clientWidth` at 1440px and 375px |
| Archive | 460 files, 4,306,402 bytes, SHA-256 `8db2ff4d…b13d84`, leak scan clean |
