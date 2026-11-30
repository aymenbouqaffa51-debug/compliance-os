# Morocco and MENA market-readiness foundation — v15.0.0

## Product objective

KratoSsec targets technology companies, SaaS providers, fintech, financial institutions,
managed service providers and regulated suppliers operating in Morocco and the wider MENA
region, including cross-border businesses selling into the EU.

The platform should offer one product core with country-specific policy packs, regional
billing and deployment choices. It must not claim that a market pack is a legal opinion,
certification or regulator approval.

## Shipped v15 foundations

- Existing Moroccan compliance and cybersecurity framework assets remain in the catalogue.
- Existing bank-transfer, invoice and purchase-order billing remains the Moroccan B2B first
  payment path; this release does not claim automated settlement/reconciliation with a bank.
- Regional market metadata covers Morocco, GCC markets and North Africa/Levant markets with
  local currency, locale, time zone and coverage maturity.
- The integration endpoint separates the existing 13 dispatched read-only collectors from
  planned/partner connectors.
- Morocco CNDP transfer-assessment API uses the project's CNDP 236-2015 adequacy-list helper
  to create a review checklist. It never returns transfer approval.
- Arabic locale, RTL document direction and a visible Arabic-preview indicator are available.
  Common shell actions are translated; remaining detailed copy falls back to English. This
  is not yet a complete Arabic localization release.
- Optional required-mode data-residency configuration fails closed when regional resource
  declarations are absent or disagree.

## Morocco: privacy and cybersecurity controls

### CNDP and Law 09-08

The official CNDP procedures describe prior notification/authorisation requirements and
cross-border transfer procedures under Articles 43 and 44. The CNDP transfer page identifies
form F-118 and states that the underlying processing must itself have been submitted for the
relevant declaration/authorisation process. The v15 workflow records destination, selected
basis and evidence reference, and produces a human-review checklist. It does not automatically
make legal determinations.

Official sources:

- https://www.cndp.ma/procedures-de-notification-process/
- https://www.cndp.ma/transfert-de-donnees-a-letranger/
- https://www.cndp.ma/wp-content/uploads/2023/11/Loi-09-08-Fr.pdf

### Bank Al-Maghrib and cloud outsourcing

The product should support financial-sector outsourcing registers, cloud service-provider
assessments, access/audit rights, business continuity, data-location evidence, concentration
risk, exit strategies and regulator-facing evidence. Applicability depends on the regulated
entity and current Bank Al-Maghrib instruments. The product stores assessments and references;
it does not represent that it is itself approved by Bank Al-Maghrib.

Official source directory: https://www.bkam.ma/

### Public sector and national security baseline

The existing DNSSI-related framework assets are retained. A future operational workflow should
track scope, system classification, provider qualification, homologation evidence, exceptions,
remediation and periodic reassessment. No `hosted in Morocco`, `DNSSI compliant` or `CNDP
approved` badge is to be shown without customer-specific verified evidence.

## Regional coverage

The market catalogue includes:

- Morocco: MA / MAD / French and Arabic (plus English)
- GCC: UAE, Saudi Arabia, Bahrain, Kuwait, Qatar and Oman
- North Africa: Egypt, Tunisia, Algeria, Libya and Mauritania
- Levant/other MENA profiles: Jordan, Lebanon, Iraq, Palestine, Sudan, Yemen and Syria

Outside Morocco, v15 records market metadata and the named framework reference assets listed below. These assets are catalogue references, not complete country-specific privacy rulebooks, operational regulator-submission workflows or legally approved control mappings. Those require local counsel and country-by-country source verification.

| Market | Catalogue reference assets in v15 | What is not included |
|---|---|---|
| UAE | `uae-pdpl`, `uae-ia-regulation` | Operational regulator filing workflows and counsel-approved mappings |
| Saudi Arabia | `saudi-pdpl`, `saudi-nca-cscc-1-2019`, `saudi-nca-dcc-1-2022`, `saudi-nca-ecc-1-2018`, `saudi-nca-ecc-2-2020`, `saudi-nca-otcc-1-2022` | NCA submission/attestation workflows and sector-specific legal review |
| Bahrain | `bahrain-pdpl-2018` | Operational PDPL workflows and regulator integration |
| Qatar | `qatar-nia-2` | Complete privacy-law controls and regulatory workflows |
| Oman | `oman-pdpl-2022` | Operational privacy and regulator workflows |
| Egypt | `egypt-pdpl-2020` | Operational regulator workflows and sector mappings |
| Jordan | `jordan-pdpl-2023` | Operational regulator workflows and counsel-approved mappings |

Kuwait, Tunisia, Algeria, Libya, Mauritania, Lebanon, Iraq, Palestine, Sudan, Yemen and Syria are market profiles only in this release; do not infer framework coverage from their appearance in the market catalogue.

## Payments and billing deployment

The Moroccan B2B transfer/invoice/PO flow is the default. Card processors and local schemes
are commercial integrations: CMI, HPS/PowerCARD, Payzone, NAPS, PayTabs, Amazon Payment
Services, Tap, HyperPay, Paymob, Fawry, mada, BENEFIT, KNET, OmanNet, QPay, MyFatoorah and
Moyasar need live contracts and sandbox/production validation before activation.

Do not infer legal merchant eligibility from a country appearing in the regional market
catalogue. Verify each provider's merchant onboarding, licensed acquirer, settlement currency,
chargeback/refund procedures and production-country list directly with that provider.

## Data residency operating contract

Set `COMPLIANCE_DATA_RESIDENCY_MODE=required` and declare the country for each of the following
boundaries: database, evidence/object storage, backups, logs, task queues, AI processing,
email, support, analytics, edge/CDN, identity and payment processing.
The application rejects startup when any declaration is missing or does not match the selected
country.

This is a configuration-consistency gate, not independent proof of physical geography. A
production operator must connect each variable to infrastructure-as-code outputs/provider
attestation, include observability, support access and subprocessors in the data map, and test
backup/restore in the declared region. Do not advertise regional residency from these environment
variables alone.

## Before selling in each country

- Legal counsel signs off the applicable privacy, cybersecurity, outsourcing, retention,
  employment and financial-sector pack.
- Local language translations and right-to-left layout receive native-speaker and browser QA.
- Payment onboarding, tax treatment, invoicing and local settlement are verified with the
  merchant/acquirer and finance team.
- Hosting, backups, logs, support access and AI subprocessors are mapped and attested.
- Country-specific customer contract, DPA, subprocessor annex, SLA and incident process are
  approved.
