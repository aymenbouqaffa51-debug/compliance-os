# Landing page — reference analysis and rebuild contract

Research performed 2026-11-25 against three live competitor sites, per the
`frontend-ui-engineering` skill rule: study the references, record decisions, then
rebuild in the product's own language. **No competitor's copy, branding, imagery or
exact layout is reproduced.**

---

## 1. What the three references actually do

| | Vanta | Drata | Secureframe |
|---|---|---|---|
| Hero promise | "Get your compliance together" | "Command the Mission" | "Build trust. Unlock growth." |
| Hero proof | form + trusted-by 20,000 | metric blocks (3x, 75%) | subline + UI |
| Pillar count | 6 | 5 | 5 |
| Differentiation section | "The Vanta Agent" | "Govern Every AI Agent" | "Built and run by the best in the business" |
| Framework grid | 8 named | mentioned | 4 named |
| Segments | 3 (startup/mid/enterprise) | 3 (startup/growth/enterprise) | — |
| Social proof | named testimonials + Forrester | named testimonials | named case studies |
| FAQ | no | no | no |

### The convergent pattern

All three run the same spine: **promise → proof → capability pillars →
differentiator → framework coverage → who it's for → social proof → CTA.** That spine
is industry-standard information architecture for this category, not any one
company's invention, so adopting it is correct.

---

## 2. What I must NOT copy, and why

| reference element | why it cannot be reused |
|---|---|
| "Trusted by 20,000 businesses" | We have no customers. Inventing a number here is the single most damaging lie a trust product can tell. |
| "3x productivity", "75% reduced audit duration" | Outcome metrics require a measured customer base. We have none. |
| Named testimonials with photos | Fabricated people. Illegal-adjacent in some jurisdictions and indefensible. |
| Forrester Wave placement | We have not been evaluated. |
| Customer logos | No permission, no customers. |
| "35+ frameworks" | We ship **200** — but I will state the real split (64 assessed / 136 reference) rather than the flattering single number. |

---

## 3. The substitution: verifiable product facts

This is the core design decision of the page. Every competitor fills the social-proof
slot with claims about **customers**. We do not have customers, so the slot is filled
with claims about **the product** that a visitor can check in ten seconds by using the
free tier:

| slot | competitor | KratoSsec |
|---|---|---|
| hero proof bar | 20,000 businesses | 200 frameworks · 1,054 mapped controls · 369 executable checks · 13 providers |
| outcome metric | 3x productivity | none — omitted rather than invented |
| testimonial | named person | none — replaced with a statement of what the product will not do |
| analyst badge | Forrester Wave | none |

A visitor can verify the framework count against `/api/catalogue/facts` before
signing up. That is a stronger proof than an unverifiable customer count, and it is
the only proof we are entitled to make.

---

## 4. Page structure adopted

1. **Header** — logo, Product, Frameworks, Who it serves, Trust, FAQ, Sign in, Request access
2. **Hero** — promise, subline, primary + secondary CTA, live product preview panel
3. **Numbers bar** — four real catalogue counts, server-rendered from `/api/catalogue/facts`
4. **Pillars** — six capabilities, each naming the screen that implements it
5. **The ledger** (differentiator) — evidence chain, hash verification, no-auto-certify rule
6. **Frameworks** — real counts + the regional specialisation (Morocco/MENA/EU)
7. **Who it serves** — four audiences (already built)
8. **Honesty section** — what this product refuses to claim
9. **FAQ** — six pre-signing questions (already built)
10. **Final CTA** — one action
11. **Footer** — links, legal, status

---

## 5. Typography and rhythm

Same scale as the app (design contract §3) so the marketing site and the product read
as one company:

- Hero headline: 40/48px, weight 600, `-0.03em` tracking, max 18 words
- Section headline: 26/32px, weight 600, `-0.026em`
- Eyebrow: 9.5px uppercase, `0.14em`, `--text-mute`
- Body: 13–14px, `--text-dim`, max 68ch
- Section padding: 64px mobile / 80px desktop, one hairline rule between sections

No gradient hero, no floating 3D shapes, no glassmorphism, no glowing borders.

---

## 6. Responsive

| breakpoint | hero | pillars | numbers |
|---|---|---|---|
| <640 | stacked, preview below copy | 1 col | 2×2 |
| 641–1024 | stacked | 2 col | 4 across |
| >1024 | copy left 55%, preview right 45% | 3 col | 4 across |
