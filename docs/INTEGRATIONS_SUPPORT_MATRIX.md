# Integration support and maturity matrix — v15.0.0

## How to read this matrix

KratoSsec only reports a provider as a working native security integration when its
collector is dispatched by `backend/app/monitor_dispatch.py` and is part of the shipped
check catalogue. A logo or planned provider entry is not a connected integration.

### Native read-only security collectors shipped in v15

| Provider ID | Provider | Capability | Notes |
|---|---|---|---|
| `aws` | Amazon Web Services | Read-only cloud posture | Existing collector; customer-supplied cross-account read-only role recommended |
| `gcp` | Google Cloud Platform | Read-only cloud posture | Existing collector; service account permissions required |
| `azure` | Microsoft Azure | Read-only cloud posture | Existing collector; some checks require additional read-only scopes |
| `google_workspace` | Google Workspace | Identity/workspace posture | Existing collector; delegated read scopes required |
| `entra` | Microsoft Entra ID | Identity posture | Existing Graph collector |
| `okta` | Okta | Identity posture | Existing collector |
| `cloudflare` | Cloudflare | DNS/network posture | Existing collector |
| `kubernetes` | Kubernetes | Cluster posture | Existing collector; safe read-only access required |
| `database` | Database | Database configuration posture | Existing supported database family |
| `mdm` | MDM | Device posture | Existing generic MDM adapter; vendor-specific coverage varies |
| `github` | GitHub | Repository posture | Existing collector |
| `cicd` | CI/CD | Pipeline posture | Existing collector for its documented provider contract |
| `perimeter` | Verified public domain | External TLS/DNS/header posture | Only runs for a verified and active asset; authorization gate remains mandatory |

The check count is derived from the YAML catalogue at runtime. It is not an integration
count, and a catalogue check is not proof that a given customer's source was collected.

### Planned/partner security connector backlog

The regional capability endpoint lists Microsoft 365, Atlassian/Jira, ServiceNow, GitLab,
Bitbucket, Slack, Microsoft Teams, Salesforce, Oracle Cloud, Huawei Cloud, Alibaba Cloud,
CrowdStrike, SentinelOne, Microsoft Defender, Wiz, Snyk, Tenable, Qualys, Rapid7, Splunk,
Elastic, Datadog, JumpCloud, OneLogin, Jamf Pro, Kandji, Maroc Telecom Cloud, OVHcloud, Orange Business Cloud and Inwi Cloud as planned/partner connectors.

These are deliberately **not** marked native. Each needs its own adapter, exact API
permission matrix, credential lifecycle, pagination/rate-limit handling, read-only
contract tests, error/partial-data semantics, UI connect flow and tenant-isolation tests.

## Morocco and MENA payments

The first-class bank-transfer/invoice/purchase-order workflow remains the shipped default
for a Moroccan customer. CMI, HPS/PowerCARD, Payzone, NAPS, PayTabs, Amazon Payment Services,
Tap Payments, HyperPay, Paymob, Fawry, mada, BENEFIT, KNET, OmanNet, QPay, MyFatoorah and
Moyasar are listed as commercial enablement targets only.

Payment providers require a direct merchant/acquirer contract, KYC, production credentials,
webhook signing, settlement and refund tests, currency/FX review, scheme certification where
applicable, PCI scope analysis and finance reconciliation. No payment provider is live
merely because it appears in the catalogue.

## Adding a native provider

1. Define a least-privilege, read-only permission matrix and provider config schema.
2. Implement a collector that returns explicit PASS/FAIL/ERROR/NOT_APPLICABLE evidence;
   absence of permissions or data must never be interpreted as PASS.
3. Register a dispatcher builder and catalogue metadata.
4. Add offline unit tests, API contract fixtures, pagination, rate-limit, partial failure,
   secret-redaction and wrong-tenant tests.
5. Prove that `Connected` means the actual collector can run, and expose last success/error.
6. Add end-to-end UI tests for connect, test, run, disconnect and credential rotation.
7. Do not enable production until provider credentials and sandbox/customer account tests pass.
