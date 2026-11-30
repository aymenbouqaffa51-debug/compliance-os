# KratoSsec 10.1.0 — Vanta Dashboard & Grouped Rail

**Builds on 10.0.0.** This release is the focused redesign: the dashboard and the left rail.
Nothing else in the product changed.

**Integrity:** `sha256sum -c SHA256-10.1.0.txt` beside the archive.

---

## 1. Grouped rail IA

The flat 25-item list became four sections, ordered by the question an operator is answering:

| Section | Items |
| --- | --- |
| **PROGRAM** | Home · Readiness · Frameworks · Controls · Tests & Monitors · Evidence |
| **GOVERNANCE** | Policies · Risk Register · Vendors · People · Templates |
| **ASSURANCE & OPS** | Integrations · Auditor Room · Trust Center · Questionnaires · Reports |
| **ADMINISTRATION** | AI Copilot · AI Governance · Security Center · Clients · Billing · Settings · SSO |

### Live count pills

Six items carry a count pill: Controls, Monitors, Evidence, Policies, Risks, Vendors.

**The nav file holds a KEY, never a number.** `countKey: "controls"` is resolved against live
data at render time, so a stale figure cannot be baked into the bundle.

**Pills resolve from the same endpoints the pages use** — `/readiness`, `/policies/summary`,
`/risks/summary`, `/vendors/summary`, `/evidence/alerts`, `/monitor/status`. A dashboard number
that disagrees with the page it links to is worse than no number.

**A pill is absent, not `0`, when the count is unknown.** Two different situations were being
collapsed: a healthy workspace with nothing outstanding, and a *failed request*. A confident
"0" next to Evidence after a network error is a lie. `null` renders nothing; only a known
non-zero count renders a pill, so a quiet workspace is quiet.

---

## 2. The dashboard

### Row 1 — Active framework readiness

Up to four frameworks **that have controls to assess**. A reference-only standard has
`total: 0` and no readiness, so it is filtered out rather than shown as a 0% card — that would
be exactly the fake progress bar this product forbids.

Each card: framework name, readiness %, **segmented bar**, and `X / Y controls ready`, linking
to `/controls?framework=<id>`.

**Why the bar is segmented rather than a single fill:** a lone percentage cannot distinguish
"60% passing, 40% failing" from "60% passing, 40% never assessed". Those are opposite
situations — one needs remediation, the other needs assessment — and an operator acts
differently on each. The bar is `ok` / `warn` / `bad` by segment, with an `aria-label` spelling
out all four counts.

### Row 2 — Six operational pillars

`Automated Tests` (failing/passing) · `Controls` (need work/ready) · `Policies`
(overdue/approved) · `People` (MFA gaps/active) · `Vendors` (review overdue/tracked) ·
`Evidence` (need review/fresh). Every card links to its page.

A pillar with no data renders an **em dash** and "no data on record" — never `0`. In the
screenshots the Tests pillar correctly shows `—` because that workspace has never been
scanned.

### Empty workspace

Renders an onboarding CTA ("Browse frameworks"), never a sample card and never a crash.
Verified separately in headless Chrome: 0 console errors, 0 page errors.

---

## 3. Three real bugs found while verifying

All three were caught by looking at the running product, not by `tsc` — and two of them were
**silent no-ops**, the most dangerous kind because nothing goes red.

1. **The Controls pill never rendered.** I typed `ReadinessLite.totals.total`, but the payload
   carries `denominator` at the **top level** and `totals` holds only the state buckets. The
   wrong field resolved to `null`, and `null` correctly renders no pill — so a broken binding
   looked exactly like a healthy empty state.
2. **The freshness sub-label was blank.** `Freshness` exposes `counts.current`; I had used
   `current`.
3. **A 404 in the console on every healthy new workspace.** `/monitor/latest` answers 404 when
   no run exists. That is correct REST, but **a browser fetch of a 404 always logs to the
   console and no `.catch()` can suppress it.** Added `GET /monitor/status` returning
   `200 {has_run}` and gated the fetch on it: a never-scanned workspace now issues *zero*
   failing requests, `/monitor/latest` keeps its contract for existing callers, and the Tests
   pillar still renders an honest em dash.

**A fourth issue, caught by an existing test:** restructuring the nav orphaned `/readiness` and
`/settings/sso` — two working pages with no remaining link. `test_frontend_routes.py` failed on
both; they are restored under PROGRAM and ADMINISTRATION. That test earned its place this
release.

---

## Verification

Measured on this commit, and re-measured from the extracted archive.

| Gate | Result |
| --- | --- |
| `pytest tests/` | **2,890 passed** |
| `pytest backend/tests_api/` | **949 passed** |
| **Total** | **3,839 passed**, 0 failed |
| `ruff check compliance_os tests backend/app` | **All checks passed** |
| `tsc --noEmit` | **0 errors** |
| `npm run build` | **compiles** |
| `alembic heads` | **exactly one**: `c6d7e8f9a0b1` |

### Browser matrix — both themes

11 routes × light + dark = **22 page loads, 0 console errors, 0 page errors**.

```
/  /login  /register  /dashboard  /controls  /evidence
/policies  /risks  /integrations  /ai  /settings
```

Dashboard assertions, per theme: Active-frameworks heading present · Programme heading present
· segmented bar rendered · six pillar links · rail pill rendered · **0 errors**.

`/ai`: sidebar present · back link present · a message sent and a real answer rendered · click
returns to `/dashboard`.

Screenshots: `release/v10-shots/v10-dashboard-{light,dark}.png`,
`v10-dashboard-noworkspace.png`.

**Light mode is the default** (`lib/bootstrap.ts` falls back to light, not the OS preference`).
Theme token parity is enforced by `tests/test_theme_tokens.py`.

---

## What this release does NOT include

Unchanged from 10.0.0 and still true:

* **32 of 34 pages still have no `DesignSystem` migration.** This release touched the
dashboard and the shell only.
* **Docker was not built or run** (the volume cannot hold the stack).
* **PostgreSQL never exercised** — all 3,839 tests ran on SQLite.
* Two dependency advisories remain (`next` critical, `postcss` high), both requiring Next 16.

New in this release:

* **Pillar figures on a busy workspace are unproven.** The verification server had zero
policies, zero vendors, zero personnel and no monitoring run, so five of six pillars rendered
`0` or `—`. The binding is correct and tested for shape, but a workspace with *non-zero*
counts was not available to eyeball.
* **The rail is not collapsible at 240px** as the spec described; it uses the existing width
and the existing mobile drawer behaviour.
* **The workspace switcher has no plan badge.** The active-workspace name and role are shown;
no plan/entitlement badge was added, because entitlement data is not exposed to the shell.

---

## Configuration

Unchanged from 10.0.0. See `CHANGELOG-10.0.0.md` for the full table; the two that break a
silent deployment are `COMPLIANCE_SECRET_KEY` (not portable across hosts if generated) and
`COMPLIANCE_SMTP_HOST` (invitations silently only log without it).

---

## Honest classification

| Capability | Status |
| --- | --- |
| Grouped rail IA (4 sections) | **Implemented, browser-verified both themes** |
| Live count pills | **Implemented**; non-zero values unverified |
| Dashboard framework cards + segmented bar | **Implemented, browser-verified** |
| Six-pillar strip | **Implemented, browser-verified (mostly empty workspace)** |
| Empty-workspace path | **Implemented, browser-verified, 0 errors** |
| Collapsible 240px rail | **Not implemented** (existing width kept) |
| Plan badge in switcher | **Not implemented** |
| 32-page DesignSystem migration | **Not implemented** |
| Docker / PostgreSQL | **Not verified** |
