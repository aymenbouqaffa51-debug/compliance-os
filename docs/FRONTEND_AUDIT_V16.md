# Frontend Audit — v16

## Shipped surfaces

The source includes Next.js App Router pages for marketing, authentication, onboarding, dashboard, compliance controls, evidence, security posture, scanner/workbench, GRC registers, vendor risk, personnel, policies, questionnaires, Trust Center, reports, billing, `/morocco` and `/regional`.

The API client uses same-origin `/api` calls through the Next proxy. Protected route inventory, robot exclusions and sidebar navigation are explicit contracts. Workspace data uses the selected client; API errors are surfaced rather than fabricated as clean or zero values.

## v16 changes

- EN/FR/AR locale identifiers, Moroccan locale tags and `lang`+`dir` synchronised together.
- Pre-paint locale bootstrap prevents an LTR flash when Arabic is selected.
- Strict `defineMessagesRtl` contracts for marketing (294), onboarding (65), auth (52): 411 unique Arabic keys mirrored against English/French.
- Arabic Noto Kufi font and bidi isolation for IDs, hashes, CVEs and control references.
- Arabic-only completeness notice states that workspace screens still fall back to English.
- Static verifier now enforces key parity for strict Arabic modules; `check:bidi` rejects physical left/right CSS layout rules.
- `/morocco` and `/regional` are sidebar routes behind the protected route proxy.
- CVE security screen uses real `/api/cve/stats` coverage values for CVSS, CPE configurations and EPSS.

## Verification performed

`python scripts/verify_frontend_static.py` and `python scripts/check_bidi.py` pass. The combined v16 focused regression set includes 58 Arabic SSR/translation/cookie tests. The first-client E2E script preflight passes with synthetic staging values. These are source/configuration checks, not TypeScript validation, Next.js compilation or a deployed browser journey.

## Open gates

- Run `npm ci`, `npm run typecheck`, `npm run lint`, `npm run check:bidi` and `npm run build` on the pinned Node runtime.
- Full browser E2E with real SMTP/Mailpit and a verified, authorized customer scan domain.
- Native Arabic review by a Moroccan Arabic translator; accessibility and RTL screenshots on mobile/desktop.
- Review fallback routes and all dynamic error/empty state strings; current Arabic coverage is not full workspace localization.
