# Stripe card checkout (optional, merchant-country gated)

Moroccan B2B billing is **bank-transfer first**. The beneficiary RIB/IBAN is configured once on the KratoSsec legal entity; a customer initiates an ordinary domestic transfer through its own Moroccan bank, using the proforma number as the payment reference. This is not a collection of bespoke integrations with every Moroccan bank. Finance must match cleared funds to the bank statement before activating the plan.

Stripe is an optional hosted-card provider for customers paying an eligible merchant. Eligibility is determined by the **merchant's actual legal entity country**, not the customer's country or the location of the SaaS user. As checked against Stripe's official global availability page on 2026-11-28, Morocco is not listed for direct Stripe Payments merchant accounts. A Moroccan-registered entity must therefore keep bank transfer enabled; do not set a different country unless the operator actually has a genuine legal entity that satisfies Stripe's current onboarding requirements there.

## Fail-closed configuration

The default `BILLING_PROVIDER=virement` disables Stripe checkout and the Stripe webhook route. `hybrid` or `stripe` is permitted only when all of these are true:

- `STRIPE_MERCHANT_COUNTRY` is a current direct-account supported ISO 3166-1 alpha-2 country code for the legal merchant entity.
- `STRIPE_MERCHANT_ELIGIBLE=1` is an operator attestation that the real entity meets Stripe's entity, tax ID, physical-presence and local-bank requirements. This flag does not create eligibility.
- `STRIPE_SECRET_KEY` is configured; production requires a live secret key.
- `STRIPE_LIVE_READY=1` is an explicit approval to accept real payments after test checkout and webhook verification.
- `STRIPE_WEBHOOK_SECRET` is the endpoint signing secret (`whsec_...`).
- `COMPLIANCE_PUBLIC_ORIGIN` is the public HTTPS origin used for success/cancel redirects.

Set these values in the deployment secret store, not in source control. `scripts/validate_deployment.py` fails production validation when these values are missing, malformed or contradictory. The application independently gates checkout, portal and webhook operations so bypassing the deployment validator does not bypass merchant-country checks.

## Supported country list maintenance

The list used by `compliance_os/payment_countries.py` deliberately contains Stripe's direct merchant-account countries only. It excludes extended-network markets and preview-only launches because those do not have the same account model. Recheck the official page before every release that updates this list. A static allowlist can drift as providers change coverage; it is a launch guard, not a guarantee of account approval.

## Test workflow

1. Keep `BILLING_PROVIDER=virement` for Moroccan entities without an eligible foreign legal entity. Verify invoice request, proforma generation, PDF download, receipt upload, and manual bank-statement matching.
2. For an actually eligible merchant, use Stripe test-mode credentials in a non-production environment and populate the merchant-country and attestation settings.
3. Verify checkout creation and redirect-host validation.
4. Send signed test webhook events; verify event idempotency and stale-event protection.
5. Validate the production environment with `python scripts/validate_deployment.py --env-file .env.prod` before enabling `STRIPE_LIVE_READY=1`.

Do not manually create subscription records from untrusted request bodies, expose secret keys to the browser, or mark bank transfers as paid solely because a receipt was uploaded.
