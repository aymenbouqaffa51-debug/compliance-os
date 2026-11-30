# Moroccan & MENA B2B billing — bank transfer runbook

KratoSsec v12 treats bank transfer (`Virement Bancaire`) as the primary commercial workflow. Stripe is optional and is only eligible when `BILLING_PROVIDER=hybrid` or `stripe`, the Stripe key is present, and `STRIPE_LIVE_READY=1`. The default is `BILLING_PROVIDER=virement`.

## Commercial record and amounts

`POST /api/billing/invoices` is tenant-admin-only. The authenticated tenant and requester are stamped by the server; the request cannot select either. It creates a unique `FAC-YYYY-NNNN` invoice number from a database counter, records an auditable `drafted` then `issued` transition, snapshots issuer and client legal data, plan/interval, billing period and due date, and stores integer minor-unit amounts. The public API returns exact decimal strings for `subtotal_ht`, `tva`, and `total_ttc`, plus the underlying integer `*_minor` values. MAD is the primary currency; EUR/USD require operator-supplied `BILLING_MAD_PER_EUR` / `BILLING_MAD_PER_USD` quote rates. No live or guessed FX rate is used. TVA defaults to 20% (`BILLING_TVA_BPS=2000`); finance/accounting must confirm applicability and any exemptions before issuing a tax invoice.

Issuer identity is server-side only: `COMPANY_NAME`, `COMPANY_ICE`, `COMPANY_RC`, `COMPANY_IF`, `COMPANY_ADDRESS`, `COMPANY_BANK_NAME`, `COMPANY_RIB`, `COMPANY_IBAN`, and `COMPANY_SWIFT`. The invoice row snapshots these values so later company/bank detail changes do not rewrite historic invoices. The production deployment validator requires bank details for `virement`/`hybrid`; the API additionally refuses to issue if core issuer details are absent or the RIB is not 24 digits. Client legal data is submitted by the tenant billing admin and stored on that tenant's invoice.

## Payment lifecycle

```text
draft -> issued_pending_transfer -> proof_submitted -> paid_verified
                                         |                 |
                                         v                 v
                                   rejected_proof       active manual subscription
                                         |
                                         +---- retry proof

issued_pending_transfer -> cancelled
issued_pending_transfer -> overdue (operator action after due_at)
```

- `POST /api/billing/invoices/{id}/proof`: authenticated tenant admin only; PDF/PNG/JPG, 8 MB hard cap, extension/MIME and file-signature checks, transfer reference and ISO date required. Tenant scoping is part of the database query. The object is written through the configured evidence storage backend and SHA-256 is persisted.
- `GET /api/operator/billing/invoices`: platform-superadmin queue.
- `GET /api/operator/billing/invoices/{id}/proof`: verifies stored SHA-256 before returning the receipt.
- `POST /api/operator/billing/invoices/{id}/verify`: only a `proof_submitted` invoice can be approved. It re-verifies stored bytes, changes status to `paid_verified`, creates/updates the `manual` subscription, and applies the invoice period end. It does not fabricate Stripe identifiers.
- `POST /api/operator/billing/invoices/{id}/reject`: requires a reason of at least five characters; tenant can submit a corrected proof.
- `POST /api/billing/invoices/{id}/cancel`: tenant admin can cancel only unpaid invoices.
- `POST /api/operator/billing/invoices/{id}/overdue`: operator-only state transition after the configured due date.
- `GET /api/billing/invoices/{id}/pdf`: proforma PDF; add `?paid=true` after verified payment for the `FACTURE ACQUITTEE` PDF.

Each material transition writes a tenant hash-chain audit event and a deduplicated notification outbox record in the same database transaction. Outbox delivery uses the existing worker fan-out; missing SMTP/webhook transports are not represented as successful external delivery. Tenant admins receive in-app notices; configured email is sent to tenant admin roles.

## Production setup

Populate these values from official company/bank records (never examples):

```dotenv
BILLING_PROVIDER=virement
BILLING_TVA_BPS=2000
BILLING_INVOICE_DUE_DAYS=30
COMPANY_NAME=...
COMPANY_ICE=...
COMPANY_RC=...
COMPANY_IF=...
COMPANY_ADDRESS=...
COMPANY_BANK_NAME=...
COMPANY_RIB=012345678901234567890123
COMPANY_IBAN=MA...
COMPANY_SWIFT=...
# Optional; set only with a finance-approved quote rate.
BILLING_MAD_PER_EUR=
BILLING_MAD_PER_USD=
```

Then run:

```bash
python scripts/validate_deployment.py --env-file .env.prod
cd backend && alembic upgrade head && cd ..
python -m pytest backend/tests_api/test_billing_bank_transfer.py backend/tests_api/test_operator_billing.py -q
```

The superadmin queue is embedded in `/billing` for platform operators. Use a separate operator account and verify the transfer amount/reference against the bank statement before clicking Verify. The UI does not automatically treat an uploaded receipt as proof of settlement.

## Operational and legal controls still required

- Configure durable S3-compatible/Azure Blob storage for receipts in production; Azure uses `AZURE_STORAGE_ACCOUNT_URL`, `AZURE_STORAGE_CONTAINER`, `AZURE_CLIENT_ID` and `INSTALL_AZURE_EXTRAS=1`. Local disk is for development/self-hosted setups with backups. Configure malware scanning/AV before allowing finance staff to open untrusted receipts; the API enforces type/signature/size but does not claim antivirus inspection.
- Configure retention and deletion policies for payment proofs and financial records with accounting/legal counsel. Do not delete audit evidence solely because an invoice is cancelled/rejected.
- Confirm the issuer's actual legal entity, tax treatment, TVA registration, mandatory invoice fields, numbering rules, foreign-currency policy and credit-note process with a Moroccan accountant/counsel. This technical implementation is not a tax/legal compliance opinion.
- Configure SMTP for email delivery. Testmail is a sandbox inbox/API integration; it is not a production SMTP relay. Use a production SMTP provider for real delivery.
- Stripe is not assumed available for a Moroccan entity. Enable it only for a legally eligible merchant entity and after test/live webhook validation.
