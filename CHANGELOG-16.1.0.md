# KratoSsec 16.1.0 — Client-Ready Release

Production-candidate patch over 16.0.1. Every gate below was executed on this tree, in a real
browser against a real domain, with a real GitHub org connected. Nothing here is a claim about
what "should" work.

## Verified gates

| Gate | 16.0.1 as shipped | 16.1.0 |
|---|---|---|
| `tsc --noEmit` | 12 errors | **0** |
| `eslint --max-warnings=0` | 5 warnings | **0** |
| `next build` | never ran | **45 routes** |
| `pytest backend/tests_api` | 7 failed / 1137 | **1144 passed, 0 failed** |
| Browser sweep | n/a | **30/30 routes, 0 defects** |

## Client-experience defects fixed

### Sign-in now tells the user what to do (KS16-11)
`POST /api/auth/login` answered the bare string `invalid credentials` for both a wrong password
and an address with no workspace. Correct for enumeration defence, useless for a buyer who
registered with the other of their two work addresses. The API now attaches `X-Auth-Error:
wrong_password | unknown_account` (plus the mailbox) **while still returning one 401**, so it is
not an enumeration oracle. The form maps that to the single useful next action:

- wrong password → *"That password does not match this account."* + **Reset password**
- unknown account → *"No workspace uses <email> yet."* + **Create this workspace**

### Two-factor is enrolable from the account panel (KS16-12)
The panel reported *"Two-factor: Not enrolled"* with a link to another screen. It now enrols in
place: `Add two-factor` → QR + manual key → 6-digit verify → **two-factor on** with ten
single-use recovery codes shown exactly once. Re-enrolment demands the current password and code,
so a stolen session cannot install an attacker's authenticator.

**The TOTP routes rejected browser sessions.** `get_principal_or_enrolment` read only the
`Authorization` header and ignored the httpOnly session cookie, so every cookie-authenticated
user got `not authenticated` and enrolment could never work — the one caller its own docstring
described first. Fixed to use the same cookie + CSRF path as `get_principal`.

## Production-serving defects fixed

### The frontend served no CSS or JS under `next start` (KS16-13)
`output: "standalone"` plus `npm run start` returned **HTTP 500 / text/plain** for every
`/_next/static/*` request. The browser received no stylesheet and no bundle: the login page
painted as unstyled Times New Roman with no interactivity, and every asset appeared broken. Next
warns about this on every boot. Fixed in the Dockerfile, which now copies `.next/static` and
`public` into the standalone tree and runs `node .next/standalone/server.js`.

### Arabic rendered as empty boxes (KS16-14)
The RTL layout mirrored correctly and every word was tōfu. The cause was one selector:
`globals.css` styled `html[lang="ar"]`, but the locale bootstrap sets `lang="ar-MA"` — an exact
match that never applied, so Arabic fell back to a Latin face with no Arabic glyphs. Changed to
`html[lang|="ar"]` (language-subtag match). The font file was always correct and always served
(verified: `200 font/woff2`, 123,796 bytes, Noto Kufi Arabic, 1,336 glyphs).

## Scoring and data integrity (carried from the live audit)

- **Critical-observation veto restored.** A signed `implemented` control with a decisive
  critical/high open finding earned full credit; `automated_overrides` was permanently `0`.
- **The veto now reaches the database.** Reconciliation called `R.resolve_state` directly and
  bypassed `scored_control_state`, so an outage could **raise** the score (measured 0.0 → 3.0).
  Fail-closed credit is published as `score_totals` / `weight_for_score`.
- **`/morocco` renders.** It passed `variant` + children to `<Badge>`, which takes
  `value`/`label`, so it threw on `value.replace()` and could never paint.
- **Framework selection returns 422, not 500.** `HTTP_422_UNPROCESSABLE_CONTENT` does not exist in
  pinned Starlette 0.38.6.
- **CVE severities are real.** `upsert` was a full overwrite (an NVD refresh deleted CISA KEV
  flags); CVSS v4.0 was unparsed. Now a field-level merge + v4.0 + `severity_from_cvss`, with
  KEV-first enrichment wired into `POST /api/cve/sync` and both nightly workers. Proven:
  Log4Shell/MOVEit/PAN-OS → critical, EternalBlue → high, KEV preserved.

## Measured on the live tenant

- Domain `styxsec.tech` proven by DNS TXT, then scanned: **10 checks, 5 PASS / 5 FAIL**
  (no SPF, no DMARC, no CSP, no X-Frame-Options, no DKIM) — each FAIL independently confirmed
  with `dig`/`curl`.
- GitHub `aymenbouqaffa51-debug` collected: **6 checks**, `GH-02` FAIL correctly (branch
  protection returns 404), `GH-06` PASS with `lte 5 (observed 0)`.
- Readiness **recomputed from the API's own published weights and matched to the decimal**
  (client 1.6, ISO 3.7); unassessed frameworks report `None`, never a fake `0%`.
- Billing is Moroccan-correct: MAD + TVA 20%, ICE / RC / IF, proforma → bank transfer → finance
  verification, EUR indicative at 10.8.

## Known limitations (unchanged, stated honestly)

- **Arabic workspace coverage is 11%** and the app says so in a banner. Nav and the public funnel
  are fully translated; workspace body copy falls back to English.
- **`configurations[]` is thin** (95 of 3,330 CVE records). `match()` also uses `affected[]`
  (486). A full publication-window bootstrap is still required for complete exposure matching.
- **EPSS is not pulled** on this instance (`0 of 3,330`); the engine and nightly task exist.
- **1,875 CVEs remain `unknown`** — old records outside NVD's 120-day window. The nightly worker
  drains them (~10 nights) and reports `enrichment.remaining`.
- **Proforma issuing is paused** until issuer bank details are configured. This is a deployment
  setting, not a code defect, and the UI says so rather than failing silently.
- **`GET /api/entitlements` still returns 404** and is still documented.

## Upgrade notes

1. Rebuild the frontend image; the container now runs the standalone server.
2. If you deploy outside Docker, run `node .next/standalone/server.js` **after** copying
   `.next/static` and `public` into `.next/standalone/`. `next start` will serve broken assets.
3. Rotate any GitHub PAT shared during testing; the account panel's MFA enrolment makes the
   session it protects worth stealing.
