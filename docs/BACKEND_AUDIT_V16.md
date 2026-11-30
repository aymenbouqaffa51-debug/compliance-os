# Backend Audit — v16

## Core architecture

FastAPI routers share authenticated dependencies, tenant-aware client resolution, SQLAlchemy models, a canonical compliance/readiness service, object storage abstraction, audit events and Redis-backed limits/workers. The frontend calls these APIs through a same-origin proxy.

## v16 additions and changes

- `/api/morocco/assessment/{client_id}` uses `get_principal`, tenant-scoped client lookup, the canonical readiness builder and control register. Article grouping handles comma lists, ranges and subsection notation. Overall score counts each control once; Article cards can show multi-article mappings.
- `/api/cve/stats` exposes catalogue counts/coverage and EPSS freshness from the CVE store.
- `CveStore.apply_epss_store()` materialises real FIRST EPSS score/percentile values only when present; absent rows remain null.
- NVD CVSS v2/v3 scores map to severity using the relevant published metric bands when baseSeverity is absent; missing CVSS is `unscored`, not a guessed category.
- `scripts/enrich_cve_catalogue.py` supports resumable NVD publication-date windows (max 120 days), rate limiting, retry/backoff, checkpoints and EPSS refresh.
- MENA catalogue distinguishes native connector dispatch from planned/partner entries and commercial payment rails.

## Test evidence

The latest combined current-tree v16 focused acceptance run passed 155 tests, including locale-cookie SSR, navigation, packager, CVE/EPSS, MENA and Morocco/regional contracts. Additional individually executed API module results are listed in `RELEASE_AUDIT_V16.0.1.md`; they overlap and must not be summed. A newest broad root-suite rerun timed out at about 87% without a summary, so only its last fully completed earlier run is reported there. The complete API/worker suite still needs CI with the declared `.[api]` extra, PostgreSQL and Redis/Celery.

## Open gates

- Run full backend root/API suites on PostgreSQL 16 and Redis/Celery, including worker scheduling tests.
- Run live NVD publication bootstrap and FIRST EPSS download; inspect unmatched/failed CVEs and CPE applicability coverage.
- Exercise actual SMTP, object storage, ClamAV and provider connector credentials.
- Confirm Alembic upgrade/downgrade from the exact production schema snapshot.
- Independent third-party security assessment and tenant isolation review.
