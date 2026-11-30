# Design contract — KratoSsec 7.3.1 dashboard rebuild

Derived from the supplied reference screen, per the `frontend-ui-engineering` skill
rule: *study the reference, record decisions, then rebuild the useful structure in
the product's own components and tokens.* Nothing here copies another product's
branding, proprietary text, or artwork.

---

## 1. The screen's job

**Job:** answer "where do we stand and what needs me today" in one scan, then let the
operator act without leaving the page.

**Primary action:** `Generate report`. Secondary: `Add integration`.

**Reading order the layout must enforce:**

1. What is my posture?  → four KPI tiles, one of which is a gauge
2. What is at risk?     → the amber attention banner, immediately under the header
3. How is each framework doing? → coverage bars with status pills
4. What changed?        → activity timeline
5. What must I do?      → critical items with owner + due date
6. Are my feeds healthy? → integration health with last-sync time

---

## 2. Structural decisions taken from the reference

| decision | value | why |
|---|---|---|
| Sidebar width | 256px fixed, `--sidebar` ground | Persistent orientation; the reference never collapses it on desktop |
| Sidebar grouping | flat list of 15 items, no group labels | The reference uses one continuous list; group headings add height without aiding scan at this item count |
| Org selector | top of sidebar, above the nav, in its own bordered cell | It changes the meaning of every number below it, so it must sit above them |
| Active nav item | accent-tinted fill + accent text, 6px radius | Matches `--accent-tint` / `--accent-soft-text` already in the palette |
| Sidebar footer | Help & support, then a user card with avatar, name, role | Two destinations that are not navigation; separating them is correct |
| Topbar | breadcrumb, search, sync status, bell + count, avatar | 64px, hairline bottom border, no shadow |
| Page header | title + one-line subtitle on the left, two actions right | Actions are right-aligned because they are terminal |
| Attention banner | amber, full width, inline action link | Only rendered when there is something to act on |
| KPI row | 4 equal tiles; tile 1 is a gauge, tiles 2–4 are value + badge + sparkline | Mixed card types are what stop the page reading as a card grid |
| Chart row | 2/3 trend + 1/3 coverage | The trend is the主 question; coverage is supporting |
| Footer row | 3 equal cards: activity, critical, integrations | Three parallel "what now" lists |

---

## 3. Typography contract

| role | size / weight / treatment |
|---|---|
| Page title | 24px, 600, `-0.02em` |
| Page subtitle | 13px, 400, `--text-dim` |
| Card title | 13px, 600 |
| KPI value (large) | 26px, 600, `tabular-nums`, `-0.02em` |
| KPI label | 10px, 600, uppercase, `0.1em`, `--text-mute` |
| Table/row primary | 12.5px |
| Row secondary | 11px, `--text-mute` |
| Badge | 9.5px, 600, uppercase, `0.06em` |
| Timestamps / counts | `font-mono`, `tabular-nums` |

Micro-labels are uppercase and letter-spaced **only** at ≤10px; at body sizes the
reference uses sentence case. Uppercasing 12px body text is the single most common
way this kind of design goes wrong.

---

## 4. Colour rules

- Crimson (`--accent`) marks: active nav, primary button, progress fill, gauge arc.
  **Never** a whole card background, never body text.
- Emerald = passing / on-track / connected. Amber = needs attention / in-progress /
  expiring. Rose = failing / expired / high risk. Slate = unknown / not assessed.
- Status is **always** icon + word, never colour alone (WCAG 1.4.1).
- Surfaces: page `--bg`, card `--surface`, sidebar/topbar `--sidebar`, inset
  `--bg-soft`. One hairline `--line` between them, no shadow stacks.

---

## 5. States each region must handle

Every card: **loading** (skeleton at the same height, no layout shift), **empty**
(one sentence + the action that fills it), **error** (what failed + retry),
**permission-denied** (when the endpoint is role-gated).

A failed request may never render as an empty state. "No evidence yet" and "the
evidence request failed" are different facts and the second one is actionable.

---

## 6. Responsive rules

| breakpoint | behaviour |
|---|---|
| ≥1280px | KPI row 4-up; chart row 2/3 + 1/3; footer row 3-up |
| 1024–1279 | KPI row 2×2; chart row stacked; footer 2-up then 1 |
| 768–1023 | sidebar becomes a drawer; topbar keeps search; cards stack |
| <768 | one column; tables scroll horizontally with a sticky first column; actions wrap under the header |

The sidebar never becomes an icon rail — at 15 items a rail hides more than it saves.

---

## 7. Patterns explicitly rejected

- Gradient card backgrounds, glow borders, glassmorphism.
- A gauge on every tile (only the posture tile earns one).
- Sparklines with invented data — every series comes from a real endpoint or is
  omitted entirely.
- Uniform card grids with equal visual weight; the page must rank its information.
- Uppercase for anything above 10px.
- Colour-only status.

---

## 8. Data honesty for this screen

The reference shows `86%`, `1,248/1,412`, `932/1,080`, `18 open risks`, four
framework percentages, four activity events, three critical items and four
integrations with sync times. **Every one of those is illustrative.**

This build renders the same *structure*, populated only from:

| region | real source |
|---|---|
| readiness gauge | `GET /clients/{id}/score` (weighted, server-computed) |
| controls passing | `GET /clients/{id}/readiness` → per-state counts |
| evidence collected | `GET /clients/{id}/evidence` + `/auditor/evidence-freshness` |
| open risks | `GET /risks` filtered to open |
| posture trend | `GET /clients/{id}/score` history where stored; otherwise the card states that no history exists yet and shows no line |
| framework coverage | `GET /clients/{id}/readiness` per framework |
| activity | `GET /audit-log` |
| critical items | evidence alerts + overdue reviews + high risks |
| integration health | `GET /integrations` + per-provider last-collected |

When a source is empty the region shows its empty state. When it fails, the region
says it failed. No region invents a number to look complete.
