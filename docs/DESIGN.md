# KratoSsec design system

The reference for anyone touching `frontend/`. It exists because three specific
defects in this codebase were caused by a missing written contract, not by a
missing skill: a dark palette sitting in `:root`, a logo that vanished on light
backgrounds, and a UI that read like an internal tool.

---

## 1. Two themes, one vocabulary

`app/globals.css` defines two complete palettes. The rule is absolute:

```
:root  ->  LIGHT   (the unspecified default, no JS required)
.dark  ->  DARK    (the flagship default, opted into by a class)
```

Neither block inherits a colour from the other. A token that exists in one exists
in both. `tests/test_theme_tokens.py` enforces that parity, and also asserts that
the two palettes actually **differ** — because "both blocks exist" is exactly what
was true when the themes looked identical.

**Why a class, not `prefers-color-scheme`.** A media query makes the OS the only
authority. An operator on a light-themed laptop may still want the dark workspace
and must be able to choose it once and keep it. The OS is consulted exactly once:
as the starting value for a visitor with no stored choice. An inline synchronous
`<head>` script applies the decision before first paint, so there is no flash.

### Dark — Tactical Obsidian & Spartan Crimson

| role | token | value |
|---|---|---|
| canvas | `--bg` | `#06070A` |
| sidebar / topbar | `--sidebar` | `#0B0E14` |
| card | `--surface` | `#111622` |
| card border | `--line` | `#1E2638` |
| sunken (inputs, wells) | `--bg-soft` | `#0B0E14` |
| accent | `--accent` | `#DC2626` |
| accent hover | `--accent-hover` | `#EF4444` |
| accent tint | `--accent-tint` | `rgba(220,38,38,.12)` |
| accent border | `--accent-border` | `rgba(239,68,68,.35)` |
| text / dim / mute | `--text` `--text-dim` `--text-mute` | `#F8FAFC` `#94A3B8` `#64748B` |

### Light — Crisp Executive Daylight

| role | token | value |
|---|---|---|
| canvas | `--bg` | `#F8FAFC` |
| sidebar / card | `--sidebar` `--surface` | `#FFFFFF` |
| border | `--line` | `#E2E8F0` |
| sunken | `--bg-soft` | `#F1F5F9` |
| accent | `--accent` | `#DC2626` |
| accent hover | `--accent-hover` | `#B91C1C` |
| accent tint | `--accent-tint` | `#FEF2F2` |
| accent border | `--accent-border` | `#FECACA` |
| text / dim / mute | `--text` `--text-dim` `--text-mute` | `#0F172A` `#475569` `#64748B` |

### The fill / text split, and why it exists

The brief specifies status colours `#10B981`, `#F59E0B`, `#EF4444`, `#06B6D4`.
Those are beautiful as **marks** and fail WCAG AA as **11px text** on white. So each
status has two tokens:

- `--ok-fill` `--warn-fill` `--bad-fill` `--info-fill` — the exact brand hue. Dots,
bars, rings, chart series, the left rule of a callout. Non-text threshold (3:1).
- `--ok` `--warn` `--bad` `--info` — the same hue adjusted per theme until it
clears 4.5:1 as small text on that theme's surfaces. Every word, number and icon
inside a status pill.

The same split applies to the brand crimson: `--accent` is a fill (3:1), and
`--accent-soft-text` is the accent-as-text token (AA+ in both themes). This is why
`.eyebrow` and `.citation` use `--accent-soft-text` and never `--accent`.

**Measured exceptions, stated rather than hidden.** `--text-mute` (`#64748B`) is
the value the product spec mandates for both themes. It measures 4.34:1 on the
light sunken surface and 3.80:1 on the dark card — below AA for small text. It is
retained because it is specified, and confined to what it can legally carry:
10–11px uppercase section labels, in-row timestamps, disabled states. It never
carries a sentence or a value a user must read to act. `tests/test_theme_tokens.py`
asserts the floor so it cannot silently get worse.

---

## 2. The brand mark

`components/BrandLogo.tsx` is the only brand renderer in the product.

| export | what it is | where |
|---|---|---|
| `BrandMark` | hand-built SVG: Omega ring, circuit traces with via pads, engraved cuts, shield + check | sidebar, topbar, favicon, every chrome surface |
| `BrandPlate` | the alpha-extracted photographic artwork, dark + light variants | hero, sign-in |
| `BrandWordmark` | mark + `Krato`/`Ssec` two-tone type | anywhere the name appears |
| `BrandLogo` | composed; `variant="mark" \| "plate"` | import this |

**Why vector, not the raster.** The artwork is a 545×678 photographic render of a
textured painted ring. It is a good hero image and a bad interface asset: at 18px
the Omega's foot gap closes, the traces merge, and the shield becomes a dot. Every
stroke in `BrandMark` is a path, so it is sharp at 16px and at 400px, and its
colours are CSS custom properties so one component is correct in both themes.

**Why not a filter for the raster.** A `brightness()` filter meant to lift the
light-mode mark also lifts the mark's own dark field into a grey halo, and it
cannot recolour the two halves of the wordmark independently. Two alpha-extracted
files (a dark master and a deeper-crimson light master) plus `dark:block` /
`dark:hidden` swap is correct and costs one extra request on hero surfaces only.

**Alpha extraction.** The supplied PNG is a crimson mark on pure black. Alpha is
derived from luminance, and the colour is then **un-premultiplied** (`C = c / α`).
Skipping that step is the classic mistake: every semi-transparent edge pixel keeps
its black-mixed value and the mark acquires a grey halo on light surfaces.

| theme | mark | wordmark |
|---|---|---|
| dark | `#DC2626` ring, `#EF4444` rim, crimson bloom | `#F8FAFC` + `Ssec` in `#EF4444` |
| light | `#B91C1C` ring, `#DC2626` rim | `#0F172A` + `Ssec` in `#DC2626` |

---

## 3. Tokens to classes: the map

Use classes; reach for `var(--token)` only inside an inline style where a utility
cannot express it.

| need | use | never |
|---|---|---|
| page ground | `body` sets it | a hardcoded `bg-*` |
| card | `.card`, `.surface`, `.metric`, `.bento` | `bg-white shadow-md` |
| hairline | `.divider`, `.hairline`, `border-line` | `border-gray-200` |
| quiet label | `.panel-title`, `.text-mute` (10–11px caps only) | `text-gray-400` |
| prose | `.muted` / `.text-dim` | `.text-mute` for a sentence |
| accent text | `.text-accent` (`--accent-soft-text`) | `.text-[var(--accent)]` on 11px text |
| translucent surface | `color-mix()` inline, or `.bg-sidebar-80` | `bg-[var(--x)]/70` — **emits nothing** |
| status pill | `<Badge value={enum} />` | a bespoke coloured span |
| severity + score | `<SeverityChip />` | a pill with the number in the label |
| readiness | `<ScoreRing pct muted />` | a bare percentage string |
| progress | `<Bar pct tone />`, `<StackedBar />` | a div with an inline width |
| empty state | `<Empty title body action />` | the word "No data" |
| loading | `.shimmer` | a spinner with no layout |

**The `bg-[var(--x)]/70` trap.** Tailwind implements an alpha modifier by rewriting
the colour to `rgb(var(--x) / 0.7)`, which only works for a channel-triplet token.
On a full colour value the utility is silently dropped, so the element keeps
whatever background it inherited. This shipped as broken translucent surfaces in
six files. `tests/test_theme_tokens.py` now fails on the pattern.

---

## 4. Type

One family. Inter for everything — it was designed for dense UI text at 12–14px,
and this product surface is almost nothing but dense UI text. Weight and tracking
carry hierarchy: `.h1` 27px/600/-0.028em, `.panel-title` 11px/600/0.13em caps.

Earlier revisions set headings in a high-contrast Greek Didot as a nod to the
name's origin. At 26px it was beautiful; everywhere it leaked into (12px table
headers, badges, drawer titles) it was a legibility defect. An enterprise security
console should look engineered, not editorial.

JetBrains Mono is for identifiers and figures — `A.5.1` vs `A.5.7`,
`CVE-2021-44228`, SHA-256 digests — which must never be proportionally spaced.
Noto Kufi Arabic is retained for Arabic **content** (a tenant will paste Arabic
into a policy) even though the interface ships EN/FR; Inter has no Arabic glyphs
at all.

All fonts are self-hosted `.woff2` under `app/fonts/`, loaded by `next/font/local`:
no third-party request at runtime, so no visitor data reaches a font CDN.

---

## 5. Language

English and French, both complete. The mechanism, not the promise:

```
lib/messages/core.ts        nav, shell, sign-in, status vocabulary, evidence
lib/messages/marketing.ts   landing page, pricing, footer
lib/messages/dashboard.ts   dashboard, clients, frameworks, monitors
lib/messages/governance.ts  policies, questionnaires, vendors, risks, people,
                            commitments, AI governance
lib/messages/security.ts    threat intel, testing, copilot, trust, legal
lib/messages/business.ts    plans and billing
```

`defineMessages({ en, fr })` types the French object as an exact mirror of the
English one, so **a missing or orphaned key is a compile error**. There is no
compile-clean path where a French user receives an English sentence.

`tests/test_copy_lint.py` adds two guards the type system cannot: it re-checks key
parity from the emitted source (catching an `fr` built by spreading `en`, which
would type-check and produce English), and it fails on hardcoded English sentences
in page markup.

**What is deliberately not translated:** API enum values (`implemented`,
`not_assessed`), control identifiers (`A.5.1`), and standard names (ISO 27001, SOC 2,
Loi 09-08). These are data. Translating an enum breaks the request that sent it;
translating a standard's name makes it unsearchable. Only the visible WORD is
mapped, through `status.*`, so a control register reads in French while the
underlying state stays exactly what the backend reported.

**Vocabulary.** The commercial decision, enforced by `tests/test_copy_lint.py`:

| removed | replaced with | French |
|---|---|---|
| No opinion | Not Connected / Awaiting Source | Non connecté / En attente de source |
| early stage | Initial Posture / Foundation | Phase initiale / Fondation |
| Re-derive states | Recalculate Posture | Recalculer la posture |
| Dossier | Audit Package | Exporter le dossier d'audit |
| programme | Program | Programme |
| maturity | Readiness / Posture | Posture |
| authorised offence | — removed — | — |

---

## 6. Layout and states

- Shell: fixed 236px sidebar (`--sidebar`) + 56px sticky topbar (same surface) +
  scrolling main. `lg:` breakpoints; the sidebar becomes a drawer below it.
- One `h1` per page; sections labelled with `.panel-title`; density over air.
- Every list has a real `Empty` state that names what would appear and offers the
  action that creates it. For a new tenant this IS the product.
- Every async panel has a `.shimmer` skeleton, so layout does not jump.
- Icon-only buttons carry `aria-label`; focus is a 2px `--accent-lit` ring; the
  whole shell is keyboard-navigable and ⌘K opens the Copilot.
- `prefers-reduced-motion` kills animation; `@media print` forces the light
  palette, because an audit package is printed.

---

## 7. The three contracts, and how to run them

```bash
python3 -m pytest tests/test_theme_tokens.py -q   # palette parity, divergence, contrast, logo
python3 -m pytest tests/test_copy_lint.py -q      # vocabulary, EN/FR parity, no hardcoded copy
python3 -m pytest tests/test_vocabulary_lint.py -q # Loi 05-20 art. 49 restriction
```

Each one is a real assertion with a printed reason, and each one has been
verified to FAIL when the defect it guards is reintroduced — a guard that cannot
fire is not a guard.
