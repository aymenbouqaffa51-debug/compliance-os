# Security Audit — v16

## Shipped controls

- Tenant-bound principal and resource lookup; protected frontend routes.
- Role/assignment checks for sensitive writes.
- Authenticated email verification and refresh-session flows.
- MFA/TOTP and SSO/SCIM capabilities in the existing source.
- Encrypted integration secrets and password hashing.
- Evidence size/type limits, server-side SHA-256, download re-verification and safe content headers.
- Append-only/hash-chained audit events.
- Scan SSRF checks, verified-asset ownership proof and explicit scan-scope authorization.
- CVE/KEV/EPSS data provenance and unscored states; no synthetic severity inference.
- AI data-boundary/redaction facilities and tenant-scoped retrieval boundaries.
- Release packager excludes `.credential_key`, env secrets, key files, runtime data and baseline evidence, with credential-pattern checks.

## Critical operational actions

1. Rotate the v14 Fernet key if used outside a local isolated tree; re-encrypt integration/TOTP secrets with a controlled migration and verify decryptability before destroying old key material.
2. Set production secrets using a vault/KMS; never distribute `.credential_key`, `.env` or private keys in a ZIP or container layer.
3. Validate secure cookies, HTTPS/HSTS, CORS, CSP, proxy trust, rate limits and origin checks behind the actual reverse proxy.
4. Commission an independent third-party security assessment; run SAST/DAST, dependency vulnerability audit, SBOM and container image scanning.
5. Exercise restore, breach/incident response, key rotation, account recovery and tenant deletion.
6. Test authorization for Trust Center public projection, auditor links, exports, support access and platform-admin impersonation.

## Open gates

No independent third-party security assessment, production secret-manager integration, production key rotation, backup restore or deployed control-plane verification was executed for v16 here. Do not market “enterprise secure” based only on unit tests or source inspection.
