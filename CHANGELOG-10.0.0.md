# KratoSsec 10.0.0 — Enterprise Release Candidate

**Status: PILOT READY — not production certified.** Read "What is NOT done" before any
customer-facing claim. Every number below was measured on this commit.

**Integrity:** verify against `SHA256-10.0.0.txt` with `sha256sum -c SHA256-10.0.0.txt`.

---

## What this release changes

### 1. An enforced design standard, not a style guide

`docs/design/vanta-enterprise-ui-skill.md` states the rules. `tests/test_design_system.py`
**enforces** them — seven gates, because a rule that is only written down decays.

It immediately found real violations that had been shipped:

* a bare `✓` / `–` glyph pair in `clients/page.tsx` — cannot inherit `currentColor`, wrong
  baseline, renders differently per OS;
* **five** off-standard icon stroke widths (1.8, 2.4, and 1.75 ×3) across `MeryDrawer`,
  `AuthScreen` and `ThemeLocale` — all now 1.5.

Gated: no emoji in UI source · no runtime `bg-[var(--${x})]` interpolation (which Tailwind
purges, rendering the element transparent **only in the production build**) · `lucide-react`
declared · every required brand mark exported · stroke width 1.5 outside the curated icon
file · the skill document exists and is substantive.

### 2. Real brand marks instead of invented shapes

`components/BrandIcons.tsx` — **21 deliberately drawn marks**: the AWS smile, the Azure
angular A, the Kubernetes heptagon with its seven spokes, GitLab's five tanuki facets, the
Moroccan pentagram, the SOC 2 seal. Monochrome via `currentColor` so one definition works on
both themes, `strokeWidth 1.5`, `aria-hidden` unless titled, plus a `BRAND_MARKS` slug table
so integration cards are data-driven.

A mark means "this framework is in the catalogue". It never means "this workspace is
certified" — that comes from an accredited auditor.

### 3. Mery `/ai` — the actual root cause

The copilot looked broken on its own page in 9.1.0. The cause was not the UI: `/ai` sent no
`client_id`, and `_client_for` returned `None` for an absent id, so **every** answer degraded
to "select a workspace first".

Now: an omitted `client_id` resolves to the caller's own tenant's oldest workspace. The
fallback is tenant-scoped, so it cannot read another customer's data — and an **explicit**
id belonging to another tenant still resolves to nothing rather than being silently
substituted with a different workspace (`test_explicit_foreign_client_id_is_not_silently_substituted`).

### 4. `/ai` navigation trap closed

`/ai` was the **only** page not wrapped in `AppShell` — no sidebar, no breadcrumb, no link
back. A user who arrived from a bookmark had no in-product way out but the browser's back
button. It is now mounted inside the shell like every other route, **plus** an explicit
visible "← Dashboard" link so the escape route does not depend on recognising a sidebar.

### 5. Design composition layer

`PageHeader`, `StatRow`, `Toolbar`, `DetailDrawer` in `components/ui/Page.tsx`, re-exported
from `DesignSystem.tsx` so every page imports one module.

`StatRow` always renders `tabular-nums` — proportional digits jitter on re-render, which
reads as instability in a product whose job is trust — and renders an em dash for `null`,
never `0`, because "0%" and "no data" are different facts and conflating them is how a
dashboard lies.

### 6. Production infrastructure

* `output: "standalone"` — the image ships traced files and `server.js`, not
  `node_modules`, which is what lets the runner be non-root with no toolchain.
* `Makefile` — `install` `dev` `test` `lint` `migrate` `backup` `restore` `prod-build`
  `prod-up` `prod-down` `prod-logs` `package` `clean`. Each is a command an operator
  actually runs; none is a placeholder.
* `boto3` was already pinned in `backend/requirements.txt`, so S3/MinIO storage works on a
  standard install.

---

## Verification

All gates below were run against the **extracted ZIP**, not the working tree.

| Gate | Result |
| --- | --- |
| Root directory in archive | `kratossec-10.0.0/` |
| Version (pyproject / package.json / APP_VERSION) | **10.0.0** everywhere |
| `pytest tests/` | **2,890 passed** |
| `pytest backend/tests_api/` | **949 passed** |
| **Total** | **3,839 passed**, 0 failed |
| `ruff check compliance_os tests backend/app` | **All checks passed** |
| `tsc --noEmit` | **0 errors** |
| `npm run build` | **compiles** |
| `alembic upgrade head` from empty | **passes** |
| `alembic heads` | **exactly one**: `c6d7e8f9a0b1` |
| Leaked artifacts in archive | **0** |

### Browser matrix — both themes

11 routes × light + dark = **22 page loads**, all with **0 console errors and 0 page
errors**. Screenshots in `release/v10-shots/`.

```
/  /login  /register  /dashboard  /controls  /evidence
/policies  /risks  /integrations  /ai  /settings
```

`/ai` interaction verified: sidebar present · back link present · a message sent and a real
answer rendered · clicking back returns to `/dashboard`.

Light mode is the default (`lib/bootstrap.ts` falls back to light, not the OS preference).
Theme token parity across both themes is enforced by `tests/test_theme_tokens.py`.

---

## Bugs found and fixed during this release

1. **`/ai` degraded every answer.** Sections 3–4 above.
2. **A packaging bug that only appeared after extraction.** My first zip excluded
   `*/evidence/*` to drop stored artifacts — which also deleted
   `frontend/app/evidence/page.tsx`, so four route tests failed **only** from the extracted
   copy and passed in the working tree. Narrowed to the two real data directories. This is
   exactly why the release is verified from the archive rather than the source tree.
3. **I clobbered a shared module.** I wrote a new `components/ui/DataTable.tsx` without
   checking that the name was already taken by the 399-line register vocabulary
   (`Table/Tr/Td/StatusBadge`) imported by eight pages. `tsc` caught it immediately;
   reverted from git and left the existing file untouched. The design system composes with
   what exists, it does not shadow it.

---

## What is NOT done — read this before pitching

**The page redesign is largely NOT delivered.** The spec asked for all 34 pages rebuilt on
`DesignSystem.tsx`. The honest state:

* **29,268 lines across 34 pages.** Two pages are now on the composition layer; the rest
  are not. A full rewrite was not achievable safely in this cycle, and attempting it would
  have broken working pages rather than improved them.
* The **Vanta-style dashboard** described in the spec (framework readiness cards, six-pillar
  strip, remediation queue) is **not built**. The existing dashboard was repaired (its crash
  is fixed and it renders real data) but not redesigned.
* The **AppShell IA** was not restructured into the 240px grouped rail with PROGRAM /
  GOVERNANCE / ASSURANCE / ADMINISTRATION sections and live count pills. The existing
  sidebar navigates correctly and is used by every page.
* **DeepSource** appears in `BrandIcons.tsx` but has **no collector** — the integration card
  would be a configuration form with no working check behind it, which the brief explicitly
  forbids describing as "supported".

**Infrastructure:**

* **Docker was not built or run.** The volume cannot hold Postgres + 2×Redis + MinIO +
  backend + frontend + Caddy. `docker-compose.prod.yml` is not newly verified in this
  cycle; `Makefile` targets `prod-up` / `prod-build` will fail in this sandbox for lack of
  space, not lack of correctness — but that means **no container was started** and no
  deployment claim is supported.
* **PostgreSQL was never exercised.** All 3,839 tests ran on SQLite.
* `scripts/validate_deployment.py` was **not re-run** against a production config in this
  cycle.

**Product:**

* Two dependency advisories remain (`next` critical, `postcss` high), both requiring Next 16.
* SMS has never sent a message (no gateway credential here).
* Mery's Arabic copy is translated but **not reviewed by a native speaker**.
* Backup scripts were not re-hardened; no restore drill was run.

---

## Configuration required before anyone signs up

| Variable | Consequence if unset |
| --- | --- |
| `COMPLIANCE_JWT_SECRET` | sessions do not survive a restart |
| `COMPLIANCE_SECRET_KEY` | generated to `.credential_key`; **not portable across hosts** |
| `COMPLIANCE_SMTP_HOST` | the mailer logs the message — a customer never receives the verification link |
| `COMPLIANCE_AUDIT_HMAC_KEY` | audit chain falls back to the unkeyed legacy digest and reports that mode |
| `S3_BUCKET` | evidence goes to local disk, not object storage |
| `REDIS_URL` | login fails closed in production |

---

## Honest classification

| Capability | Status |
| --- | --- |
| Design standard + enforcement | **Implemented, 7 gates passing** |
| Brand icon set (21 marks) | **Implemented, typechecked** |
| Mery `/ai` context resolution | **Implemented and tested** |
| `/ai` navigation | **Implemented, browser-verified** |
| Composition layer (4 components) | **Implemented** |
| Page redesign (34 pages) | **2 of 34 — not delivered** |
| Vanta-style dashboard | **Not built** |
| AppShell IA restructure | **Not built** |
| DeepSource collector | **Mark only, no collector** |
| Docker deployment | **Not verified** |
| PostgreSQL | **Not verified** |
