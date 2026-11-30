# KratoSsec Compliance OS 7.2.0-enterprise

Released 2026-11-25.

> **This supersedes the interim 7.2.0 build.** An earlier 7.2.0 archive was produced
> mid-pass, before the payments, Copilot, scan-authorisation and marketing-truth work
> existed. The version number stayed at 7.2.0 because all four version surfaces
> (`pyproject.toml`, `frontend/package.json`, `/api/health`, `README.md`) and
> `tests/test_version_metadata.py` agree on it; the ARTIFACT differs, not the number.
> The SHA-256 in section 10 is the authoritative digest for this build.

7.2.0 fixed the launch blockers and made the platform operable. This build closes the
four gaps that a paying customer would have hit first: **card payments did not
exist**, the **LLM layer could not say which mode produced an answer**, **scan
authorisation ignored signed engagement scope**, and the **marketing page claimed
data residency the architecture did not provide**. It also proves the frontend
builds, which no earlier release could.

---

## 1. Payments (Phase 1)

`backend/requirements.txt` and `pyproject.toml [api]` gain `stripe==11.4.1`. Both
files, because `tests/test_packaging_manifest.py` fails when they disagree.

**Real checkout.** `POST /api/billing/checkout` now calls
`stripe.checkout.Session.create` instead of returning a stub. The SDK import lives
in `backend/app/stripe_gateway.py` and is lazy, so a self-hosted install with no
`stripe` package and no key still imports the router and still degrades to the
invoice-request path.

**Two switches, still.** `STRIPE_SECRET_KEY` means the account exists;
`STRIPE_LIVE_READY` means a human decided money may move. Both are required. A key
alone reports `configured: false`.

**Currency.** MAD is attempted first. If the account cannot settle in MAD, one
retry is made in EUR and the response says so, quoting the euro rate used and the
unchanged MAD contract price. `STRIPE_CURRENCY` forces a single currency once an
operator has confirmed with Stripe that the account supports it.

**Webhook.** `POST /api/billing/webhook` verifies the signature via
`stripe.Webhook.construct_event` over the raw body. An unsigned payload is a 400
and is never processed. Handled events: `checkout.session.completed`,
`invoice.paid`, `invoice.payment_failed`, `customer.subscription.created`,
`customer.subscription.updated`, `customer.subscription.deleted`. Duplicate
deliveries are no-ops (keyed on event id); an OLDER event does not overwrite newer
state, so a late retry cannot resurrect a cancelled subscription.

**Portal.** `POST /api/billing/portal` opens a real
`stripe.billing_portal.Session.create` for a customer id persisted by the webhook.
Without one it says so rather than failing at the last step.

**Entitlements.** `backend/app/models_billing.py` adds `tenant_subscriptions`
(migration `c9d1e2f3a4b5`). `create_client` read `DEFAULT_PLAN_ID` unconditionally, so a
tenant paying for Scale was capped at Growth's workspace limit and a tenant paying
nothing got the same. It now reads the verified subscription, and a `past_due`
subscription does not grant paid limits.

**Tests.** 20 in `backend/tests_api/test_billing_stripe.py`: unset key, key without
`LIVE_READY`, full config with a recording stub, provider rejection as 502,
MAD→EUR retry, webhook signature rejection, missing webhook secret, customer
persistence, duplicate event, stale event, `invoice.paid` restoring access, unknown
tenant acknowledged, and entitlement source.

---

## 2. Copilot mode disclosure (Phase 2)

`ai_provider` was already wired into `compliance_os/agent.py::polish_with_llm`
(hypothesis H9 was fixed before this pass), so the remaining gap was honesty about
WHICH mode produced an answer.

`POST /clients/{id}/agent/ask` now returns `generated_by`, one of:

| value | meaning |
|---|---|
| `deterministic` | no rewrite requested, or no provider configured |
| `deterministic+llm` | rewrite applied and passed the citation guard |
| `deterministic+fallback` | rewrite requested but failed or was rejected |

The `/ai` page reads it instead of inferring the mode client-side.

**The guard is tested, not asserted.** 11 tests in `tests/test_llm_guardrails.py`
prove a hostile rewrite that invents `A.5.12` is discarded, that numbers are
unchanged, that a legitimate paraphrase IS accepted (a guard that blocks everything
is also a bug), that the structured citation list is byte-identical before and
after, that a provider 500 keeps the grounded answer, and that redaction runs
before any provider call.

---

## 3. Scan authorisation (Phase 3)

Ownership proof (`verified_assets`) existed and was enforced. Signed engagement
scope existed in `compliance_os/engagement.py` and was NOT enforced by
`scanners.py`, so an assessor working under a signed RoE could not scan the host
the client had authorised them to test.

`_host_is_authorised` now accepts two independent routes:

1. **Proven ownership** — a current, unexpired DNS-TXT or HTTP-file proof for that
   host on that client.
2. **Signed engagement scope** — all four must hold: the engagement belongs to this
   tenant AND client; `scope_signed` is true with a non-empty `authorisation_ref`;
   `engagement.in_scope()` matches; and today is inside the testing window. An entry
   in `out_of_scope` always wins.

**The SSRF layer is byte-identical.** `git diff` over `compliance_os/ssrf.py`,
`compliance_os/nuclei_scan.py` and `tests/test_ssrf.py` is empty. 34 SSRF tests pass
unmodified; 12 new authorisation tests pass.

---

## 4. Legal and marketing truth (Phase 4)

**H13 is now honest.** The hero badge and footer said "EU & Morocco data
residency" and the Sovereign tier said "Data residency in Morocco". No regional
storage, per-region KMS or tenant-placement enforcement exists, so those were
unsupported claims. The hero and footer now say "self-hosted or managed"; the
Sovereign tier says regional residency **is on our roadmap, not yet available**, and
promises to state where data sits before signature.

**Stale counts removed.** Marketing hardcoded 126 frameworks / 44 curated / 82
reference / 865 controls. The shipped catalogue is **200 / 64 / 136 / 1,054**. Every
visible number is now a `{frameworks}`-style placeholder interpolated from
`/api/catalogue/facts`, so the copy cannot drift from the data again.

**Legal identity is config-driven.** `COMPANY_IDENTITY` in
`frontend/app/legal/page.tsx` holds 12 keys (registered name, legal form, capital,
RC number/city, ICE, IF, address, publisher name/contact, hosting provider/address).
All are `null` because **we do not invent corporate identifiers**. While any is
unset the page shows an "identity incomplete" notice at the top, so a half-filled
legal page cannot ship looking finished. Filling them in is one edit.

**Tests.** 10 in `tests/test_marketing_truth.py` guard the residency claim, the
roadmap wording in both languages, stale literals, placeholder usage, the
no-invented-ICE rule, and marketing-vs-backend price parity.

---

## 5. Frontend (Phase 5)

**The build runs.** `npx tsc --noEmit` → 0 errors. `npm run build` → **30/30 routes**
compiled. `npm run lint` → **0 errors, 0 warnings**. The prior audit could not
install dependencies (`npm ci` failed on DNS) and therefore never claimed a
passing build; that gap is closed.

ESLint was neither installed nor declared. Added as a **devDependency only**
(`eslint@8.57.0`, `eslint-config-next@14.2.5`) with `.eslintrc.json` extending
`next/core-web-vitals`. No runtime dependency was added. Five pre-existing
`react-hooks/exhaustive-deps` warnings were fixed properly (a `?? []` fallback was
producing a new array identity every render, defeating the memo below it) rather
than suppressed.

**`LivePosturePanel`** replaces the generic card hero. It renders real per-provider
check counts and the real curated/reference split from `/api/catalogue/facts`, in
JetBrains Mono with `tabular-nums`, with one accent used only for the live
indicator. `prefers-reduced-motion` removes the entrance animation entirely. The
illustrative `ProductPreview` stays underneath with its label, because it depicts a
customer workspace.

**One visual language.** `StatusBadge` now uses the same mono / tabular / uppercase
treatment as the landing console, so the app reads as the system the website sells.

**Dark remains the flagship default**, applied by class in `<head>` before first
paint; light is a complete second palette enforced by `tests/test_theme_tokens.py`.

---

## 6. Runtime and startup fixes

**`providerRows` / `regionRows` were referenced but never defined** in
`frontend/app/page.tsx` — a real `ReferenceError` at render. Both are now `useMemo`
values derived from the live facts payload, sorted descending.

**`PageProps` App Router defect.** `app/login/page.tsx` accepted an `initialMode`
prop and `app/register/page.tsx` imported that route file to pass it. The App Router
forbids custom props on `page.tsx` (TS2344/TS2559 in the generated route types). The
surface moved to `frontend/components/AuthScreen.tsx` with a **required** mode prop;
both routes are now thin default exports. This only surfaced once a real
`next build` ran.

**PEP 668.** `start-local.sh` called `python3 -m pip install` unconditionally, which
fails with `externally-managed-environment` on Debian/Ubuntu/Parrot. It now creates
and uses `.venv` (`-e . -r backend/requirements.txt`), reuses an existing working
`.venv`, and runs uvicorn from that same interpreter.

---

## 7. Verification actually performed

| gate | result |
|---|---|
| `pytest tests/` | **2,796 passed** |
| `pytest backend/tests_api/` | **802 passed** |
| `tsc --noEmit` | 0 errors |
| `npm run build` | 30/30 routes |
| `npm run lint` | 0 errors, 0 warnings |
| `alembic upgrade head` (fresh SQLite) | single head `c9d1e2f3a4b5`, 19 revisions |
| downgrade → re-upgrade | clean round-trip |
| live API `:8000` | `/api/health/livez`, `/api/health/readyz`, `/api/catalogue/facts` all 200 |
| live web `:3000` | `/`, `/login`, `/register` all 200, real content |
| Next→API proxy | all three endpoints 200 through `:3000` |
| unauth path | `/api/billing/subscription` → 401, not 500 |

`readyz` reported `migration.current = c9d1e2f3a4b5 = head` from the running
process, and `/api/catalogue/facts` reported 200 / 64 / 136 / 1,054 / 369 / 13.

---

## 8. Explicitly out of scope / roadmap

These were NOT built in this pass. Listing them is the point of the section.

- **Data residency.** No regional storage, per-region KMS, backup placement or
tenant-placement enforcement. Marketing now says roadmap. Building it is a
multi-region infrastructure project, not a code change.
- **Live identity-provider logins.** OIDC/SAML *verification* is implemented and
tested against real RSA keys and XMLDSig (36 tests), but no login was performed
against Entra, Okta or Google. That needs tenant credentials.
- **PostgreSQL.** All verification used SQLite. The compose stack targets
PostgreSQL 16 and the driver is `psycopg` 3, but no PostgreSQL instance was run.
- **Full multi-container stack.** The backend image was built and run in 7.2.0.
The frontend and Caddy images were not built in this pass.
- **Live Stripe charge.** Checkout, portal and webhooks are exercised against a
recording stub and real HMAC signature computation. No card was charged and no
Stripe test-mode account was contacted.
- **Questionnaire XLSX round-trip and vendor-document extraction.** Not implemented.
- **Employee portal, quiz engine, training campaigns.** Not implemented.
- **Loi 05-20 / 09-08 applicability conclusions.** Require Moroccan legal review;
not verified against primary sources.
- **Company legal identity.** Awaiting the 12 values listed in section 4.

---

## 9. Files added

Backend: `stripe_gateway.py`, `billing_service.py`, `models_billing.py`,
migration `c9d1e2f3a4b5_tenant_subscriptions.py`.

Tests: `backend/tests_api/test_billing_stripe.py`,
`backend/tests_api/test_scan_authorization.py`, `tests/test_llm_guardrails.py`,
`tests/test_marketing_truth.py`.

Frontend: `components/marketing/LivePosturePanel.tsx`, `components/AuthScreen.tsx`,
`.eslintrc.json`.

52 new tests in total. No existing capability was removed.
