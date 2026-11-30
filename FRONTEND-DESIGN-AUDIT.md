# KratoSsec frontend engineering audit — v7.2.1

## Scope and evidence

This report describes the v7.2.1 source tree and the frontend/backend contracts inspected for this patch. It is not a live external security assessment or a successful production build.

## Current product surfaces

The Next.js App Router frontend contains 27 page routes and the FastAPI backend contains 26 router modules. Major product surfaces include the executive dashboard, framework catalogue, client workspaces, evidence, integrations, AI assistant, AI governance, policies, personnel, vendors, questionnaires, auditor workflows, billing, Security Center and the public Trust Center.

The shipped catalogues currently contain 200 framework records (64 curated assessments and 136 reference entries), 1,054 mapped controls, 13 technical-check provider packs with 369 checks, and 102 vulnerability-detection templates. Public marketing facts are served by `/api/catalogue/facts`; the v7.2.1 patch extends that endpoint to include the validated vulnerability-template total and validation state.

## Frontend changes in 7.2.1

- Light mode is now the first-visit default, closer to a professional audit-workpaper and enterprise GRC workspace. A saved dark preference remains supported and is applied before first paint.
- Removed ambient page glows, background grids, glass blur, red glow shadows and high-depth marketing preview effects.
- Standardized major application surfaces around solid backgrounds, hairline borders, restrained elevation and compact radii.
- Kept the KratoSsec crimson accent and semantic status palette; status colours are not used as decoration.
- Marketing and sign-in metrics now use shared API facts rather than hardcoded counts. Failed catalogue requests render an em dash rather than a plausible zero.
- ProductPreview reuses the landing page's facts response rather than making a second public catalogue request.
- Removed an invented example AI answer about 12 production buckets and a fabricated three-field redaction counter. The AI section now describes the actual evidence-grounded assistant without implying XLSX questionnaire automation is complete.
- Replaced marketing copy that implied hourly collection, 15-minute connector setup, always-online connectors or a pre-verified audit chain with configuration-dependent, verifiable descriptions.
- Framework names shown on the marketing page are explicitly a featured subset; they are not used as the source of the total catalogue count.

## Design direction

The direction is inspired by the information hierarchy used by mature enterprise GRC products: persistent navigation, clear page titles, scoped filters, table-first records, compact status metadata, and right-side detail inspection. KratoSsec keeps its own logo and crimson/obsidian identity. This is not a Vanta clone.

Avoid reintroducing: neon cyber gradients, glowing cards, glassmorphism as a default surface, fake charts, fabricated customer metrics, decorative terminal output, invented audit records, or customer logos that do not have permission.

## Remaining frontend work

- A visual regression review at desktop, laptop and mobile breakpoints is still required in a browser with the pinned dependencies installed.
- Full WCAG 2.2 AA validation needs automated and manual keyboard/screen-reader testing.
- Some older page-level components may still use bespoke spacing, shadows or card patterns; the shared surface calibration is a foundation, not proof that every route has passed visual QA.
- EN/FR translation parity should remain a release gate for future UI changes.

## Build limitation

The uploaded archive does not include `node_modules`, and the offline review environment cannot install packages. Therefore no claim is made that `next build`, ESLint or the full frontend test suite passed for this patch.

## Follow-up refinement and verification

- Removed the remaining inline crimson radial wash and logo glow from the sign-in proof panel.
- Removed the glass utility from the marketing navigation markup; its shared surface is now explicitly solid.
- Updated the release packager to emit the current 7.2.1 archive name and root folder.
- Core catalogue/design/vocabulary/version/theme tests pass in this review environment (1,048 tests).
- The complete source suite currently reports 2,796 passed, 3 skipped and 1 environment dependency failure. The frontend build and Docker validation remain unverified; see `RELEASE-READINESS-7.2.1.md`.

- Static frontend verification now passes; the missing `mk.bento.ledger.linkedRecord` translation was added in both EN and FR. Full Next.js build remains a launch gate.
