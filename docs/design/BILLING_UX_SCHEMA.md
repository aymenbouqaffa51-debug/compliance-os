# KratoSsec billing UX schema

**Audience:** tenant billing administrators, finance approvers, and platform finance operators.  
**Primary commercial route:** Moroccan/MENA B2B bank transfer (`Virement Bancaire`) and purchase-order-led procurement.  
**Design rule:** one visible billing lifecycle, backed by the existing tenant-scoped invoice and subscription APIs. Stripe is an optional payment rail, not the default entry point.

## 1. Information architecture

```text
Billing & plan
├── Current subscription
│   ├── Plan, term, status, renewal / period end
│   └── Usage and entitlement limits
├── New order (primary)
│   ├── Plan + monthly / annual term
│   ├── Settlement method: bank transfer / PO + transfer / certified cheque
│   ├── Price preview: HT → tax (server-confirmed on issue) → TTC
│   └── Customer legal details: legal name, ICE, RC, IF, address, billing email
├── Payment instructions
│   ├── Issuer / bank beneficiary
│   ├── RIB, IBAN, SWIFT (only when configured)
│   └── Exact invoice number as transfer reference
├── Invoice history
│   ├── Proforma PDF
│   ├── Transfer receipt submission + transfer reference/date
│   ├── Finance-review / rejection state
│   └── Paid invoice PDF only after verified settlement
└── Finance operator queue (superadmin only)
    ├── Proof retrieval and integrity check
    ├── Match against bank statement
    ├── Verify → paid_verified + manual subscription
    └── Reject with reason → tenant can retry
```

## 2. Primary tenant journey

| Stage | Customer action | UI response | Server truth |
|---|---|---|---|
| Choose | Select eligible plan, term and settlement route | Live catalogue estimate, clear HT/TTC labels | Plan and prices are server catalogue data |
| Order | Submit company legal details | Pending state, validation and retryable errors | `POST /api/billing/invoices`; server stamps tenant/requester and snapshots issuer data |
| Issued | Open invoice and copy remittance details | Invoice number, due date, bank coordinates, PDF | `issued_pending_transfer`; no subscription activation |
| Paid externally | Transfer using invoice number | Explicit reminder to use exact FAC reference | No automatic payment claim |
| Proof | Upload receipt with reference and transfer date | Upload progress, receipt-received state | `proof_submitted`; receipt is not settlement |
| Review | Wait for finance decision | Under-review or rejection reason with retry | Superadmin verifies/rejects after inspecting the bank statement |
| Active | Finance verifies funds | Paid state and acquitted invoice PDF | `paid_verified`; manual subscription is created/updated |

## 3. State vocabulary and actions

- `issued_pending_transfer`: show invoice PDF, due date, bank reference, submit receipt, cancel.
- `proof_submitted`: show review-in-progress; do not show a payment-success badge or activation CTA.
- `rejected_proof`: show operator reason, permit corrected proof, permit cancellation.
- `paid_verified`: show paid invoice PDF and verified state; no resubmission action.
- `overdue`: show overdue state and allow receipt submission; do not imply automatic suspension.
- `cancelled`: immutable historical display; no payment actions.

The finance queue is a separate privileged surface. Tenant admins must not see the cross-tenant queue. Verification requires an explicit confirmation that the transfer was matched against the bank statement; rejection requires a meaningful reason.

## 4. Form and interaction rules

- The first visible payment route is bank transfer. No card logos or card-acceptance claims appear in this flow.
- A purchase order is procurement documentation; the selected label clarifies that settlement is still by bank transfer unless the agreement says otherwise.
- Customer ICE is validated as 15 digits in the Moroccan B2B form; RC and IF are collected when available. Server validation remains authoritative.
- A plan marked `price_on_application` cannot create an automated invoice; use the quote workflow instead.
- Amount preview is explicitly indicative. The issued invoice response is authoritative for subtotal, tax rate, tax amount, total, due date and invoice number.
- Bank details are shown only when the API reports the issuer configuration as complete and the RIB has the required 24 digits.
- Copy actions are explicit, with accessible labels and success/failure feedback.
- Receipt form accepts PDF/PNG/JPG, displays selected file size and mirrors the server's 8 MB limit.
- Empty, loading, error, success, blocked-configuration, rejected and pending-review states are designed as first-class states.
- English and French labels are paired; API enums remain untranslated data values.

## 5. Security and accounting invariants

1. The API derives tenant and requester from the authenticated principal; client payloads cannot choose them.
2. Invoice reads, PDF downloads, proof uploads and cancellations are tenant-scoped.
3. Operator queue, proof retrieval, verification and rejection require the platform superadmin dependency.
4. Uploaded proof is type/signature/size checked and stored through the configured evidence storage. SHA-256 is persisted and rechecked before operator retrieval/verification.
5. Material lifecycle changes write audit events and notification outbox records transactionally.
6. Only finance verification creates/updates a `manual` subscription. Never fabricate Stripe IDs or treat receipt upload as proof of cleared funds.
7. Issuer identity and bank details are server-side environment configuration and are snapshotted onto each invoice.
8. TVA and invoice legal treatment are configuration/accounting decisions; a UI estimate is not a tax opinion.

## 6. Release acceptance criteria

- [x] Bank transfer is the first-class primary route in the billing surface.
- [x] Invoice and receipt actions remain bound to tenant-scoped APIs.
- [x] UI clearly distinguishes proforma, receipt submitted, finance verified, rejected, overdue and cancelled.
- [x] Finance operator workflow is separated and guarded by the superadmin API.
- [x] Bank-details readiness matches the invoice endpoint's issuer requirements and 24-digit RIB check.
- [x] Backend bank-transfer, operator billing, invoice-request, Stripe and billing-ledger regression tests pass.
- [x] Billing component TSX transpiles without syntax diagnostics.
- [ ] Full semantic TypeScript check, ESLint and Next production build (blocked until frontend dependencies are installed).
- [ ] Browser E2E against a deployed environment with configured issuer bank details and real finance review.
- [ ] Accountant/legal approval of issuer identity, tax settings, invoice numbering, exemptions and credit-note workflow.
- [ ] Production malware scanning, durable evidence storage, SMTP and backups configured and exercised.
