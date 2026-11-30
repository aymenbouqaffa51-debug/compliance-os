# KratoSsec 15.0.0 — Regional Enterprise Foundation

## Security and release engineering
- Removed the accidentally distributed `.credential_key` from the source/release tree.
- Added a canonical v15 archive builder that excludes key material, local data, runtime state and build artefacts, then reopens and verifies the final ZIP.
- Synchronized Python package, API, frontend package/lock and README release metadata at `15.0.0`.

## Morocco and MENA
- Added a regional market metadata catalogue for Morocco, GCC, North Africa and Levant markets.
- Added authenticated market and connector capability endpoints and a Regional Operations workspace page.
- Added a Morocco CNDP cross-border transfer review helper and UI based on the existing adequacy-list implementation. It never marks a transfer approved.
- Added an optional fail-closed startup guard requiring matching country declarations for database, evidence, backups, logs, queues, AI processing, email, support, analytics, edge/CDN, identity and payment processing.
- Added an Arabic RTL locale preview with core navigation/common-action translations and explicit English fallback for untranslated domain copy.
- Documented payment processors and local rails as contract/certification-gated; Moroccan transfer/invoice/PO remains the first-class path.

## Enterprise product foundations
- Added integration maturity documentation separating shipped read-only collectors from roadmap/partner integrations.
- Preserved existing multi-tenant GRC, evidence, monitoring, vuln-intelligence, Trust Center, questionnaire and Moroccan B2B billing surfaces.

## Known limitations
- The Arabic UI is a preview, not full translation coverage.
- Outside Morocco, selected markets have named catalogue reference assets; all remain incomplete as legal packs and lack operational regulator workflows and counsel-approved mappings. Other listed countries are profile metadata only.
- Regional payment processor entries are not live adapters and require contracts, credentials, certification and reconciliation tests.
- No new third-party SaaS security connector is represented as native unless it is dispatched by the existing collector engine.
- Production readiness still depends on the gates in `RELEASE_AUDIT_V15.0.0.md`.
