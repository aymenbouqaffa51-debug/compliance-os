# Enterprise UI & Iconography Skill

**Enforced, not advisory.** Every rule below has a mechanical check in
`tests/test_design_system.py`. A rule that is only written down is a rule that decays.

Modelled on the information density and restraint of Vanta, Linear and Stripe. We copy the
*discipline*, never the proprietary content, branding or page design.

---

## 1. Iconography

### 1.1 No emoji, ever

An emoji renders differently on every OS, cannot inherit `currentColor`, has no baseline
alignment, and reads as a consumer chat app. A compliance product is presented to bank
auditors.

**Banned:** any codepoint in the emoji ranges (`U+1F300–U+1FAFF`, `U+2600–U+27BF`) in any
`.tsx`, `.ts` or message catalogue. `✓`, `→`, `•` are also banned as *icons*; use the icon
component.

**Allowed:** text punctuation in prose. A bullet list uses `•` only inside a `<ul>` with CSS
markers, never as a hand-typed glyph in a label.

### 1.2 One icon family

`lucide-react` only, always:

```tsx
import { ShieldCheck } from "lucide-react";
<ShieldCheck size={16} strokeWidth={1.5} aria-hidden="true" />
```

- **`strokeWidth={1.5}`** — 1px reads as fine hairline at 16px, 2px reads as a consumer app.
- **`16px`** in tables, pills, nav, buttons. **`18px`** for page-level actions. **`20px`** maximum.
- **`aria-hidden="true"`** whenever the icon sits next to a text label. An icon alone inside a
  button needs `aria-label` on the button.
- **Never** hand-author an SVG path for a UI glyph. Hand-drawn paths are the single clearest
  tell of an AI-generated interface.

### 1.3 Brand marks are a separate, curated set

Vendor and framework logos live in `components/BrandIcons.tsx` and are **drawn once, reviewed
once**. They are monochrome and inherit `currentColor` so they work on both themes. They are
never recoloured per-context, and never animated.

```tsx
import { AwsMark, Soc2Mark } from "@/components/BrandIcons";
<AwsMark size={20} />
```

Rules for a brand mark:

1. **Recognisable silhouette at 16px.** If it is not identifiable when tiny, it is decoration.
2. **Monochrome by default.** Brand colour only where the mark is meaningless without it
   (and then a single accent, never a gradient).
3. **No blob, no gradient mesh, no "abstract AI" swirl.** Those are the visual signature of
   generated filler.
4. **Never imply a partnership.** Displaying a framework mark means "this framework exists in
   the library", not "we are certified by them". The UI must not place a certification mark
   next to a workspace that has not been certified.

---

## 2. Typography

| Role | Face | Notes |
|---|---|---|
| UI | **Inter** | already bundled locally under `app/fonts/` |
| Data | **JetBrains Mono** | control IDs (`A.5.15`), hashes, CVE ids, check codes, SHA-256 |

Rules:

- **`tabular-nums` on every number that can change.** Readiness percentages, counts, dates,
  scores, durations, hashes. Proportional digits make a column of percentages jitter as
  values update, which reads as instability in a product whose entire job is to be trusted.
- **Monospace is semantic, not decorative.** A value in `font-mono` means "this is an
  identifier you might copy". Never monospace a sentence.
- Three type sizes on a page is enough: page title, section title, body/micro-label.
- Micro-labels: `text-[10px] uppercase tracking-wider text-mute`. Never bold, never > 11px.

---

## 3. Surfaces & borders

- **`1px` hairline borders.** `border border-line`. A 2px border on a card looks like a
  warning state.
- **Restrained layering.** Canvas → card → sunken. At most three levels. No nested cards.
- **No glassmorphism, no glow, no neon.** A `box-shadow` that glows is a 2019 SaaS trope.
- **Radius:** `--radius` for cards, `6px` for controls, `9999px` only for pills and avatars.
- **Crimson is an accent, not a theme.** Primary buttons, selected nav, the brand mark. Never
  a border on every card, never an icon colour, never a background wash.

---

## 4. Colour semantics

| Token | Meaning | Never used for |
|---|---|---|
| `--accent` (crimson) | brand, primary action | a failed control |
| `--ok` | passing, verified, fresh | a neutral count |
| `--warn` | expiring, needs review | an error |
| `--bad` | failing, expired, breach | a primary button |
| `--info` | informational | a verdict |

Every status colour has a **fill** token (dots, bars) and a **text** token (small labels).
The text token is darkened/lifted until it clears **WCAG AA 4.5:1** on every surface it can
land on. The split exists so `#10B981` can be the compliant green without 10px labels failing
contrast on white.

**Contrast is measured, not eyeballed.** `tests/test_theme_tokens.py` computes the ratios and
fails the build below AA. Both themes must pass; a value added to one must be added to both.

---

## 5. Layout

- **Page structure is fixed:** `PageHeader` → optional `StatRow` → `Toolbar` → content.
  Every page that deviates makes the product feel assembled from parts.
- **Tables over cards** for anything with more than three rows and more than two fields. A
  card grid of records hides the comparison the user came for.
- **Empty states are mandatory and specific.** "No evidence yet — upload your first item" 
  beats "No data". A generic empty state is indistinguishable from a broken query.
- **Loading is a skeleton**, never a spinner in the middle of the page, never a fake progress
  bar. A skeleton that matches the final layout prevents the layout jump.
- **Every page handles five states:** loading, success, empty, error, permission-denied.

---

## 6. Interaction

- **`focus-visible` ring on everything interactive.** Keyboard users are not optional.
- **`aria-label` on icon-only buttons.**
- **Dialogs and drawers:** `role="dialog"`, `aria-modal`, Escape closes, focus is trapped and
  restored to the trigger.
- **Destructive actions are never the primary button colour.** They are `--bad` and require a
  named confirmation.
- **No animation over ~150ms.** Motion is feedback, not entertainment.

---

## 7. What is explicitly forbidden

| Forbidden | Why |
|---|---|
| `bg-[var(--${x})]` built at runtime | Tailwind cannot see it, so it is purged in production and the element renders transparent |
| Fake charts / fake KPI values | Fabricated data in a compliance product is a liability |
| Fake customer logos or testimonials | Misrepresentation |
| Invented terminal output | Reads as fake to anyone technical |
| Decorative gradient blobs | The "AI slop" tell |
| Emoji in UI copy | See §1.1 |
| Hardcoded English in a page | Breaks EN/FR parity; enforced by `tests/test_copy_lint.py` |
| A number without `tabular-nums` | Columns jitter |

---

## 8. How this is enforced

`tests/test_design_system.py` asserts:

1. No emoji codepoints in `frontend/app` or `frontend/components`.
2. No `bg-[var(--${` runtime interpolation anywhere in `frontend/`.
3. `lucide-react` is a declared dependency.
4. `BrandIcons.tsx` exists and exports every required mark.
5. No `strokeWidth` other than `1.5` in icon usage (allowlist for the 2.4 check glyph in the
   logo only).
6. Theme token parity across light and dark.

Run it with `pytest tests/test_design_system.py -q`. If a rule is added here, add the check
in the same commit — otherwise this document is fiction.
