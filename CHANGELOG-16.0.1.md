# KratoSsec 16.0.1 — Patch Changelog

## Customer-observed defects fixed

- Automated monitor runs now create redacted, per-control evidence snapshots with deterministic SHA-256 integrity verification.
- PASS/FAIL/ERROR reconciliation produces implemented/gap/not-assessed decisions only from exact, declared check-to-control mappings; collector errors block false pass credit.
- Explicit signed human assessments are never overwritten. Conflicts are counted and exposed separately from the human rationale.
- Control drawer now shows the automated conflict explanation alongside the human assessment, without merging the two fields.
- GH-06 uses the numeric comparison operator for an integer collaborator count.
- Missing optional Cloudflare facts return NOT_APPLICABLE rather than raising a type error.
- Perimeter now has an explicit post-verification **Connect to perimeter** action, tenant/client/expiry validation, connection status, disconnect and monitor gating.
- Integrations now offers All / Connected / Needs attention / Available filters with live counts across EN/FR/AR.
- Integration KPIs and connection rows use one client-scoped snapshot; provider templates contain no default customer-domain credentials.
- The monitor proxy uses the extended timeout budget.
- Control state and interpolation messages are corrected in English, French and the translated Arabic surfaces.

## Client-facing improvements

- Automated evidence can be expanded to inspect redacted check facts, status, timestamps, remediation and verified digest.
- Control status separates automated posture, signed human assessment and reconciler conflict.
- Perimeter ownership verification and Perimeter connection are separate, explicit steps.

## Verification boundary

This patch has focused source-level and API regression tests. It does not claim a successful Next.js production build, live NVD/FIRST enrichment, or live production integrations unless separately recorded in the release audit.
