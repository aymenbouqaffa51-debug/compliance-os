# KratoSsec 16.0.1 — Release Notes

This is a customer-observed defect-fix release for KratoSsec 16.0.0.

### Included

- Trustworthy automated posture and evidence generation.
- Exact, scope-bound check-to-control mappings; no transitive framework scoring.
- Immutable signed assessments with explicit review-conflict tracking.
- Redacted, hash-verified monitor evidence details in the Evidence page.
- Perimeter connection button after successful DNS/HTTP ownership verification.
- Integrations directory filters for All, Connected, Needs attention and Available sources, with localized live counts.
- Consistent client-scoped integration status and blank configuration templates.
- GitHub and Cloudflare evaluator defect fixes.
- Extended reverse-proxy timeout for long monitor/scan requests.
- Correct English/French/Arabic status text and customer-facing conflict copy.

### Operational requirements

Connect providers using least-privilege credentials. Verify a domain, then explicitly connect it to Perimeter. A verified domain is not automatically connected. Run a posture cycle and inspect evidence details before relying on readiness results.

### Release decision

Release candidate pending a successful locked frontend install/build, live PostgreSQL/Redis/Celery validation, complete browser E2E against staging, and external provider/security verification.
