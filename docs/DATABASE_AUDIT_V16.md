# Database Audit — v16

## Data model boundaries

Tenant-owned models use tenant/client ownership and are retrieved through authenticated principal dependencies. Core tables cover tenants/users/memberships, clients, frameworks/control states, evidence, integration secrets/configuration, monitor runs, risks, vendors, personnel, policies, questionnaire campaigns, public trust configuration, scan runs/findings, verified assets, billing and audit logs.

## Score integrity

The canonical readiness service calculates framework and roll-up readiness from selected scope, applicability, control weights, human-assessed states and reconciled automated observations. Evidence count and review freshness are separate dimensions. The `/morocco` view derives article scores from this same source and deduplicates controls in the overall framework score.

CVE intelligence lives in a separate JSON catalogue store with source metadata; CPE configuration trees and EPSS values are not currently populated for the full catalogue. The enrichment scripts persist checkpoints and atomic file replacement. Production should consider moving this high-write feed store to a managed database or immutable object snapshots with an operator-reviewed migration.

## Release requirements

- Apply migrations against PostgreSQL 16, not only SQLite test engines.
- Validate indexes and query plans for dashboard/readiness/evidence/vendor/scan history.
- Verify encrypted backup and point-in-time restore; test object-store version recovery.
- Establish retention/erasure controls, legal holds and audit-log export/anchor retention with counsel.
- Confirm that partitioning/retention policies meet actual contractual and statutory needs; no arbitrary seven-year retention is assumed.
- Verify tenant ownership constraints and row-level isolation tests across every new table.

## Open gates

No live PostgreSQL 16 migration or restore was executed in this source-building environment. Do not treat database audit as production certification.
