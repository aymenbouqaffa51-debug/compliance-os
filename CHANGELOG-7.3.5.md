# KratoSsec Compliance OS 7.3.5 — Dashboard rebuild and landing page

Released 2026-11-25. Supersedes 7.3.0.

7.3.0 made unreachable capabilities reachable. 7.3.5 is the **visual** rebuild: the
application shell and dashboard are rebuilt to a supplied reference, and the public
landing page is rebuilt from a study of three live competitors.

---

## 1. Design foundation

`docs/design/DESIGN-CONTRACT-7.3.1.md` records the structural decisions taken from the
reference screen before any code was written: sidebar width, org-selector placement,
topbar composition, the four-tile KPI row, the 2/3 + 1/3 chart row, the three-up footer
row, the type scale, the colour rules, and an explicit **rejection list**
(gradient cards, glow borders, glassmorphism, colour-only status, uppercase above 10px).

`components/ui/DesignSystem.tsx` — 315 lines of primitives: `Card`, `CardHead`,
`MicroLabel`, `StatusPill`, `ProgressBar`, `Sparkline`, `Gauge`, `Stat`, `Skeleton`,
`CardError`, `CardEmpty`. All compose existing CSS tokens, so both themes are correct
without a second override set.

Two primitives refuse to fabricate:

- `Sparkline` returns `null` for fewer than two points. A single sample has no shape,
  and drawing a curve from it is invention.
- `Stat` never coerces `null` into `0`. Unknown stays unknown.

---

## 2. Application shell

Rebuilt (492 lines). Org selector sits **above** the navigation because it scopes every
number on every page. One continuous nav list rather than group headings — at 15 items a
heading adds height without aiding the scan. Breadcrumb, ⌘K command palette, theme and
language toggles, notification bell, and a user card with the real role.

No icon-rail mode: with 15 destinations a rail hides more than it saves.

---

## 3. Dashboard

Rebuilt (550 lines) to the reference layout, wired to **eight** endpoints:

`/readiness` · `/evidence/alerts` · `/auditor/evidence-freshness` · `/risks` ·
`/risks/summary` · `/clients/{id}/integrations` · `/audit-log` · `/clients/{id}/evidence`

Each of the eight is an independent slot with its own loading, empty, failed and
permission state. A dead risk endpoint cannot blank the readiness gauge, and a failed
request renders as a failure rather than as "no data".

**One deliberate departure, stated plainly.** The reference's posture card is a 30-day
line chart. This backend stores *current* control state, not a readiness history, so
there is no series to plot. That card renders the per-framework posture breakdown —
implemented / partial / gap / unassessed per framework — instead of a decorative curve.

---

## 4. Landing page

Rebuilt from a study of Vanta, Drata and Secureframe
(`docs/design/LANDING-REFERENCE-ANALYSIS.md`). All three run the same spine: promise →
proof → pillars → differentiator → frameworks → segments → social proof → CTA. That is
category-standard information architecture, so it is adopted.

**The substitution.** Every competitor fills the social-proof slot with claims about
customers. We have none, so the slot is filled with claims about the product that a
visitor can verify:

| slot | competitors | KratoSsec |
|---|---|---|
| hero proof | "trusted by 20,000" | 200 frameworks · 1,054 controls · 369 checks · 13 providers |
| outcome metric | "3x productivity" | none — omitted, not invented |
| testimonial | named person + photo | none |
| analyst badge | Forrester Wave | none |

A new **"What we will not claim"** section states four refusals, each backed by a test or
a schema constraint: we do not certify you, we do not invent a score, we do not
auto-approve policy, we do not fake continuity.

### Removed from the hero

- Radial accent bloom and architectural grid backdrop — the clearest "generated hero"
  signal, and it competes with the copy.
- `text-gradient` headline — unreadable at low contrast and invisible in forced-colors.
  The tail is now solid `--accent`.
- The floating emblem plate behind the preview — a decorative element doing no work.

Verified gone from the served HTML, not merely from the source.

### Hero copy

| | before | after |
|---|---|---|
| headline | "Audit-Ready Compliance & Continuous Security Posture — Without the Busywork." | "Get your compliance **under control.**" |
| subline | an 8-clause inventory of every framework name | what the product does, in one sentence |
| CTA | "Launch Workspace" | "Start free" |

Both languages rewritten, not just English.

---

## 5. Bugs found in my own work

1. `CreateClientDialog` does not exist — the component is `CreateClient` with a
   different prop shape.
2. `IconBuild` and `IconHelp` are not exported (`IconBuilding` exists; there is no help
   icon).
3. The workspace switcher wrote `localStorage` with its own copy of the key, so a rename
   of `CLIENT_KEY` would have left every page scope-less. Extracted `setSelectedClient`
   next to its reader.
4. `Tone` had no `"accent"` member, so `Stat`'s sparkline comparison could never be true.
   Introduced a separate `SeriesTone` rather than widening the status vocabulary — a
   status should never be expressed in brand colour.

---

## 6. Verification

| gate | result |
|---|---|
| `pytest tests/` | **2,809 passed** |
| `tsc --noEmit` | **0 errors** |
| `npm run build` | **32/32 routes** |
| `npm run lint` | **0 errors, 0 warnings** |
| marketing i18n | parity + full consumption + no hardcoded JSX prose |
| copy lint + marketing truth | 14 passed |

**Live, with a real tenant on a real database:**

| check | result |
|---|---|
| all 8 dashboard endpoints | **200** |
| `/readiness` payload | 47,960 bytes · **1,054 controls · 200 frameworks** |
| `/audit-log` | 340 bytes of real entries |
| zero-state honesty | `overall_pct: 0.0`, totals all zero — reported as unassessed, not invented |
| landing page `/` | 200 |
| new hero + honesty section in served HTML | present |
| `text-gradient` / `hero-backdrop` / `ks-hero-emblem` in served HTML | **absent** |
| runtime errors in either server log | **0** |

---

## 7. Still not done

Honest scope statement, because the request was every page and this is not every page.

| page | state |
|---|---|
| `/dashboard`, AppShell | **Rebuilt** |
| landing page | **Rebuilt** |
| `/controls`, `/evidence`, `/reports`, `/settings`, `/settings/sso` | built in 7.3.0 to the earlier language — **not yet converted** to the new primitives |
| ~20 remaining pages (`/frameworks`, `/policies`, `/risks`, `/vendors`, `/personnel`, `/integrations`, `/monitors`, `/security`, `/trust`, `/auditor-room`, `/questionnaires`, `/commitments`, `/ai`, `/ai-governance`, `/clients`, `/billing`, `/readiness`, `/templates`, `/engagements`, `/security-center`) | **untouched** |
| auth screens | **untouched** |

Also not done: browser visual QA, device testing, WCAG audit, and a Storybook catalogue.
Contrast is enforced by `tests/test_theme_tokens.py`; keyboard operability is by
construction (native elements, `aria-selected`, visible focus rings) but was not
screen-reader tested.
