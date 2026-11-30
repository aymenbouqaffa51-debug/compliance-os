# KratoSsec Compliance OS 7.3.0 — Enterprise Frontend Transformation

Released 2026-11-25. Supersedes 7.2.1.

7.3.0 is a frontend release. No backend capability was removed or rewritten; the
work was to make capabilities that already existed **reachable**, and to stop the
interface from implying things the data says otherwise.

---

## 1. The measurement that drove it

Enumerated the live FastAPI route table: **245 `/api` routes across 30 groups.**
Then compared that against the navigation and the 27 existing pages. The gap was
the release:

| finding | consequence |
|---|---|
| **18 SSO/SCIM/identity routes had no UI at all** | An administrator could not configure the OIDC/SAML/SCIM features the backend implements and tests without hand-writing HTTP requests. |
| **`/controls` did not exist as a page** | The product's core artefact was reachable only as a dashboard drawer. |
| **`/evidence` did not exist as a page** | Evidence review, cadence and expiry had no home. |
| **`reports/executive` and `public/audit-package` had no surface** | Reachable only by constructing a URL by hand. |
| **`/readiness` existed but was absent from the sidebar** | Orphaned route. |

`docs/design/FEATURE-ROUTE-MATRIX-7.3.0.md` records every module, its endpoints,
its permission gate, and whether it has a screen.

---

## 2. Five new pages

### `/controls` — the control register

Search, framework filter, status filter, "only what needs attention", and a
slide-over inspector. The inspector shows the objective, the guidance, the
expected evidence, cross-framework mappings, and — the part that matters — the
server's own `why` sentence and ranked `signals`.

Those come from `GET /clients/{id}/controls`, which re-derives the deciding claim
from live evidence tables on every request. The UI **never composes its own
justification**, because a browser-assembled reason drifts from the stored state
the moment evidence changes.

`not_assessed` is rendered `muted`, not `bad`. An unassessed control is an absence
of information; a gap is a known failure. Painting 900 untouched controls red is
how a register stops being read.

### `/evidence` — the evidence register

Not a file list — a list of claims with provenance and a shelf life: summary,
source, control, kind, collected date, review state, SHA-256.

Three states are kept distinct because conflating them is a lie a procurement
reviewer will catch:
- `expires_at: null` renders **"no expiry recorded"**, not "does not expire".
- `next_review_at: null` renders **"never reviewed"**, not a blank cell.
- A failed alert request renders **a failure**, not "nothing needs attention".

The freshness panel reads `/auditor/evidence-freshness` and prints the server's
counts. It does not compute a score from the filtered rows it happens to hold.

### `/reports` — the two reports that actually exist

An executive summary (HTML, fetched with the bearer token and saved as a Blob, so
the 403 for a non-auditor surfaces as a permission message rather than a broken
download) and the token-gated audit-package manifest.

There is no report builder, no saved definitions and no schedule table on the
server, so this page does not pretend to offer them. **Two real actions, no fake
catalogue.**

### `/settings/sso` — the 18 unreachable routes

Four tabs covering all of it:

- **Sign-in** — guided setup per provider from `GET /sso/presets` (Entra, Okta,
  Google Workspace, generic OIDC, generic SAML), with the exact redirect/ACS/entity
  values to paste, then per-provider OIDC or SAML configuration, enable/disable,
  and a validation call.
- **Provisioning** — SCIM bearer tokens: issue, rotate, revoke, with expiry and
  last-used.
- **Group mapping** — directory group → workspace role, per-group role change.
- **Activity** — provisioning events.

Two refusals, both deliberate:

1. **No client secret is ever displayed.** `oidc_client_secret` is write-only on the
   server; the field renders "a secret is stored" and an empty input. No code path
   can imply the value is readable.
2. **`administrator` is not offered** in the default-role or group-mapping
   selectors. A provisioning rule that can grant admin turns the identity provider
   into a privilege-escalation path. The server refuses it too — the UI simply does
   not tempt anyone into the 422.

### `/settings` — profile, organization, preferences, deployment

Sections organised by what the user came to change. Email and role are shown but
not editable, with the reason stated: the backend has no endpoint to change them,
and a form that posts nowhere is worse than a labelled value.

---

## 3. Navigation

Regrouped, with `Readiness` restored and the five new routes placed where the work
happens rather than appended. Admin-only entries (`/settings/sso`, `/reports`) are
filtered out for roles that cannot use them — as a courtesy, not a control: every
such endpoint is `require_admin` server-side, and the pages render a real
permission-denied state.

**No dead links.** `tests/test_frontend_routes.py` parses every `href` out of
`nav-items.tsx` and asserts each resolves to a real `page.tsx`.

---

## 4. Two real bugs found and fixed

### `EvidenceRow` declared fields the API never sends

The type declared `created_at` and omitted `collected_at`, `sha256`,
`review_cadence_days`, `next_review_at`, `expires_at` and `review_state` — all of
which `schemas.EvidenceOut` has always returned.

Consequence: **the dashboard and the auditor room both read `created_at`, which is
always `undefined`, so every evidence row rendered a blank date.** Nobody noticed
because a missing date looks like a styling choice. Corrected at the type, and both
call sites repointed to `collected_at`.

`addEvidence` was separately typed as returning `{ id: string }`, forcing the
dashboard to fabricate an optimistic row. It now returns the real `EvidenceRow`.

### `evidence-freshness` was called without its required parameter

`GET /api/auditor/evidence-freshness` takes `client_id` as a **query** parameter,
not a path segment. This release's first draft called it without one, got a 422,
and the `.catch(() => null)` rendered that failure as "no evidence recorded" — a
failure shown as an empty state. Caught during live verification, fixed, and the
comment at the call site records why.

---

## 5. Test-harness resource leak

`backend/tests_api/conftest.py` created a per-module SQLite database with
`mkdtemp()` and **never removed it**. A full run leaked one file per module —
**927 MB observed on a 2 GB `/tmp`** — and the tail of the suite failed with
`database or disk is full`. That presents as hundreds of broken features and is
actually a harness leak.

Fixed with a finalizer registered before anything can fail, so a module that errors
part-way through still cleans up. `df` after a full run: **1% used**, was 66%.

This is the same class of defect the fixture's own docstring describes: a harness
problem that accuses the wrong component.

---

## 6. Design foundation

- Corner radii tightened (10px → 8px, 7px → 6px, new 4px step) for a denser,
  more engineered feel than the rounded-card default.
- Elevation rebuilt as a two-layer shadow (tight contact + soft spread) in light,
  and a near-invisible lift in dark that relies on the hairline border instead of a
  glow.
- `--radius`, `--radius-sm`, `--radius-xs` declared **theme-independent geometry**
  in `tests/test_theme_tokens.py`, with a stated reason. Every colour token must
  still differ between themes; the corner of a button is not a property of the light.

Light remains the first-paint default (matching the server-rendered HTML), with dark
as a complete independent palette applied by a pre-paint class — no flash.

---

## 7. Marketing

Two sections the brief required and the page lacked:

- **Who it serves** — four audiences (SaaS, regulated entities, outsourcing
  providers, assessors), each with what they actually need.
- **Questions** — six pre-signing questions, answered honestly. Includes "Does this
  certify us?" → **no**, and "Where is our data stored?" → single-region,
  self-hostable, **regional residency is roadmap and is not yet available**.

Built with native `<details>` per question: keyboard operable, find-in-page works on
a collapsed answer, no JavaScript, no hydration state.

The FAQ answer about automation states the real rule: a passing cloud or identity
check contributes evidence, but implementation status is only set automatically when
mapping, scope, freshness and coverage all hold, and governance controls wait for a
named human.

---

## 8. Verification

| gate | result |
|---|---|
| `pytest tests/` | **2,809 passed** (baseline 2,800) |
| `pytest backend/tests_api/` | **802 passed** |
| `tsc --noEmit` | **0 errors** |
| `npm run build` | **32/32 routes** compiled |
| `npm run lint` | **0 errors, 0 warnings** |
| marketing i18n | parity + full consumption + no hardcoded JSX prose |
| single Alembic head | unchanged (`c9d1e2f3a4b5`) — no schema change |

**Live verification**, real tenant, real API:

| check | result |
|---|---|
| `/`, `/login`, `/register` | 200 |
| `/controls`, `/evidence`, `/reports`, `/settings`, `/settings/sso` | 200 |
| `/dashboard`, `/readiness` | 200 |
| `GET /clients/{id}/controls` | 200, **862 KB, 1,054 controls** |
| `GET /sso/presets` | 200, **5 providers**, real callback URL |
| `GET /identity/status` | 200, honest zero state |
| `GET /identity/scim/tokens`, `/groups` | 200 |
| `GET /auditor/evidence-freshness?client_id=…` | 200 after the fix |
| runtime errors in either server log | **0** |

---

## 9. Not done, and why

- **Dashboard redesign.** The dashboard is 2,500 lines and already implements
  distinct readiness / excluded / unassessed states with per-panel failure
  reporting. It was extended (real evidence dates) rather than rewritten, because a
  rewrite of the flagship screen is the highest-risk change available and it was not
  the gap. Its visual language was left consistent with the new pages.
- **Trust Center and Auditor Room redesigns.** Both are substantial working
  surfaces. Neither was redesigned in this pass; they were left functional.
- **Mobile-specific layouts beyond the existing responsive shell.** The shell
  collapses to a drawer below `lg`; the new pages use `sm:`/`lg:` grids and
  horizontally scrollable tables. Not verified on a physical device.
- **Browser visual QA and WCAG audit.** Not performed in a real browser. Contrast is
  enforced by `tests/test_theme_tokens.py`; keyboard operability is by construction
  (native elements, `aria-selected`, `aria-current`, visible focus rings) but was
  not screen-reader tested.
- **Storybook / component catalogue.** Not added.
- **`administrator` in provisioning selectors.** Deliberately impossible.

The four pages that were redesigned are coherent with each other; the product is
**not yet uniformly redesigned**. Saying otherwise would be the kind of claim this
codebase spends 2,800 tests refusing to make.
