# Product research provenance and interpretation

These research files were supplied with the KratoSsec v14 release and were used as
product-design references for v15. They are preserved as source material, not adopted
as a statement of Vanta's private architecture.

Important classification rules:

- `VANTA_REVERSE_ENGINEERING_REPORT.md` records observations of Vanta's public site,
  selected public materials and limited browser inspection. It explicitly says the
  authenticated Vanta application traffic was not captured.
- The application route inventory, API examples, detailed schemas, collector contracts,
  and implementation status in the other documents are predominantly derived from the
  KratoSsec v14 codebase or inferred from its reimplementation.
- A route, endpoint, schema or workflow documented from KratoSsec is not proof that
  Vanta exposes the same internal implementation.
- References to private Vanta databases, microservices, prices, collector internals or
  authenticated APIs must remain classified as unknown unless independently verified
  from an authorized public source.

The v15 architecture uses these files as feature and workflow requirements, while
separating actual shipped functionality from roadmap entries and commercial integrations.
