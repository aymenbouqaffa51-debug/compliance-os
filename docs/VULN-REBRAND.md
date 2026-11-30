# Vulnerability-intelligence rebrand — every occurrence, classified

This file exists because the product owner asked for the third-party scanner's
brand name to be gone from anything a customer or operator reads, without
removing the working engine. It records **every** occurrence that was found in
the repository, what bucket it fell into, and what happened to it — so a future
reader can tell a deliberate retention from an oversight.

The name in question is the upstream signature-scanning engine. It is referred
to below as *the brand* rather than repeated, because this document itself is
part of the shipped tree and the point is to keep the name out of the product.
The precise provenance is recorded once, at the end, under
[Provenance](#provenance-the-one-place-the-name-is-allowed).

## The rule that drove every decision

| Bucket | Meaning | Action |
|---|---|---|
| **1. User-visible** | A label, message, error string, or rendered JSON field | Renamed. Nothing in bucket 1 may survive. |
| **2. Internal identifier** | Module, function, variable, DB column, API path | Renamed only where it was cheap and safe. Where a rename would need a schema migration or break a deployed client, the identifier stays and carries a comment saying the wire name is legacy. |
| **3. Provenance / legal** | Docstrings naming the engine, licence references, dependency names | Kept. Removing provenance for third-party software is a licence and honesty problem. |

The hard gate is **bucket 1 only**:

```bash
grep -rn 'nuclei\|Nuclei' --include=*.tsx --include=*.ts \
  frontend/app frontend/components
# -> no output
```

## Summary of the outcome

| | Count |
|---|---|
| Files containing the brand before the change | 17 |
| Files containing it in the frontend before the change | 2 |
| Frontend occurrences after the change | **0** |
| Frontend files changed | 2 |
| Backend / engine files changed | 9 |
| Docs changed | 4 |

## Frontend — bucket 1, all renamed

### `frontend/app/security/page.tsx`

Was the main leak: a status strip literally printed the brand next to a version
string. Rewritten from the ground up as a vulnerability-intelligence page (see
"Why the page was rewritten" below).

| Was | Now |
|---|---|
| `status.nuclei` (TS type member) | `status.check_engine` |
| `<span>nuclei</span>` status label | `Check engine` |
| `{status.nuclei.version}` beside it | `{engine.version}` — the value is unchanged, only the label moved |
| `{status.nuclei.template_count} templates` | `{engine.check_count} active checks` |
| `"The engine uses the full nuclei template library…"` | `"The engine executes read-only, rate-limited checks…"` |
| Table column header `Template` | `Check` |
| Column header `CVE exposures` / `Scan history` | `CVE exposure` / `Scan history` (copy polish, not a rename) |

### `frontend/components/ControlDrawer.tsx`

The evidence-source map turned a stable source key into a customer-facing label.

```diff
-  nuclei: "Nuclei scan",
+  active_check: "Active check engine",
```

## Backend — bucket 1 (renamed) and bucket 2 (kept, with a reason)

### `backend/app/routers/scanners.py` — bucket 1 + 2

* **Renamed (bucket 1):** every docstring and message that a client can read:
  * `"nuclei is not on PATH; set NUCLEI_BINARY"` → a full sentence naming the
    engine binary and the neutral env var. This string is served to the UI by
    `GET /api/scanners/status` and rendered on the security page, so it counted
    as user-visible even though it lives in Python.
  * `"template is not valid"` → `"check definition is not valid"`.
  * `"template not found"` → `"check not found"`.
  * `"Known CVE signatures and exploit templates"` → `"…exploitation checks"`.
  * Docstrings on `run_scan`, `update_scan_finding`, `upload_template`,
    `offensive_capability` reworded to "check engine" / "check".
* **Added (new contract, bucket 1-safe):** the status payload now also returns
  `check_engine`, and `cve_store.newest_published` — the newest publication date
  actually held in the store, with the records for that day. The security page
  needs this to label its newest panel honestly instead of assuming "today".
* **Kept (bucket 2):** the `"nuclei"` key inside the status payload. Renaming a
  wire key is a breaking change for any integration parsing it, and the key is
  not rendered — it is only a JSON property. It is now a *duplicate* of
  `check_engine` (same object), documented as the legacy alias, and the new
  consumer reads `check_engine`.

### `compliance_os/reconcile.py` — bucket 2, one value renamed with an alias

The evidence-source vocabulary is persisted and appears in the API's `by_source`
map and in every `explain()` sentence.

* **Renamed:** the active check layer now reports `source="active_check"`.
* **Kept:** `"nuclei"` in `SOURCES` and `_PRECEDENCE`, plus a `_SOURCE_ALIASES`
  table and an `EvidenceClaim.__post_init__` hook that normalises it on
  construction. Rationale: rows already written and older callers still send the
  legacy spelling, and both spellings must behave identically. Normalising at
  construction means the rest of the codebase only ever sees one value.
* **Renamed (bucket 1):** `explain()`'s label `"Nuclei security scan"` →
  `"Active check engine"`. This string is rendered verbatim by the dashboard's
  ControlDrawer as the "why this state" line, so it was user-visible.

### `backend/app/reconcile_service.py` — bucket 2

* `_claims_from_nuclei` → `_claims_from_active_checks` (private function, cheap
  rename, no external caller).
* `source="nuclei"` → `source="active_check"` for the emitted claim.

### `compliance_os/cve.py` — bucket 1-adjacent, additive

No brand occurrence. Changed `CveStore.counts()` to add a `by_severity` map so
the security page can show the real severity spread rather than deriving it from
a paged search (which would undercount). `total`, `kev`, `critical` and `high`
are unchanged, so every existing consumer still works.

### `compliance_os/nuclei_scan.py` — bucket 2 + bucket 1 (error strings)

The module file itself is **not renamed.** It is engine provenance, its tests
import it directly, and it is not user-visible — renaming it would churn
imports across the codebase for no customer benefit.

* **Renamed (bucket 1):** the `ScanResult.errors` strings. These travel to the
  UI verbatim (the security page prints `r.errors[0]` on a failed scan), so they
  counted as user-visible:
  * `"nuclei binary not found on PATH…"` → `"The check engine binary was not
    found on PATH. Install it, or set COMPLIANCE_CHECK_ENGINE_BINARY…"`
  * `"no nuclei templates installed… Run `nuclei -update-templates`…"` →
    `"No check corpus installed…"`
  * `"nuclei exited %d"` → `"check engine exited %d"`
  * `"could not execute nuclei…"` → `"could not execute the check engine…"`
  * `"nuclei ran but executed zero templates…"` → `"The check engine ran but
    executed zero checks…"`
* **Added (bucket 1-safe):** neutral env vars `COMPLIANCE_CHECK_ENGINE_BINARY`
  and `COMPLIANCE_CHECK_ENGINE_CORPUS`, resolved *before* the vendor-prefixed
  ones so an existing `.env` keeps working after upgrade.
* **Kept (bucket 3):** the module docstring, class names (`NucleiFinding`,
  `NucleiUnavailable`), function names (`run_nuclei`, `nuclei_available`) and the
  `NUCLEI_*` env var names. All are internal or provenance.

### `backend/app/models.py` — bucket 3

Two class docstrings reworded to "check engine". No column renamed.

### `backend/app/schemas.py` — bucket 2, kept

`nuclei_template: str = ""` on `OffensiveFindingIn`. This is a **request field
name** that the wire contract and the DB column share. It is not rendered, and
renaming it would break any API client posting findings. Kept; the docstring on
the matching dataclass field now explains why.

### `compliance_os/offensive.py` — bucket 2 + 3

* `nuclei_template` field kept (see above), now with an explanatory docstring.
* Module docstring: `"nuclei's template matched a banner"` → `"the check engine
  matched a signature against a banner"`.

### `compliance_os/engagement.py` — bucket 3

`"Nuclei matches signatures; it does not chain…"` → `"A signature engine matches
known patterns; it does not chain…"`.

### `backend/app/routers/reconcile_api.py` — bucket 1

Module docstring example sentence a developer reads as the design rationale:
`"gap: Nuclei reports an open high issue…"` → `"gap: Active check engine
reports an open high issue…"`.

### `backend/migrations/versions/13512090affe_v4_scanning_cve_offensive.py` — bucket 2

`sa.Column('nuclei_template', …)`. A historical migration file must not be edited
to rename a column — deployed databases already ran it. Comment added saying the
wire name is legacy.

## Docs

### `SETUP.md` — bucket 1, reworded

`"Nuclei is used with safe, non-destructive defaults."` →
`"The check engine runs with safe, non-destructive defaults."`

Per the brief, the precise engine provenance lives in this file rather than in
SETUP.md, so an operator meets the capability first. Kept one honest line in
SETUP.md that the engine is third-party open source (see Provenance below) —
the requirement is that it is not the *headline a customer reads*, not that it
is hidden from an operator who needs to know what to install.

### `CHANGELOG-6.1.0.md` — bucket 1

`"**Offensive/Nuclei console**"` → `"**Offensive security console**"`.

### `docs/VULN-REBRAND.md` — this file

### `tests` — unchanged, deliberately

`tests/` contains no occurrence. `backend/tests_api/test_reconcile.py` and
`test_scanners.py` do use the literal source key and the `"nuclei"` status key as
*test fixtures* asserting backward compatibility. Those are bucket 3 (they assert
the legacy wire value still works), and one of them was extended to also assert
that the neutral key exists and that no brand name reaches the operator through
the status payload.

## Why the security page was rewritten, not patched

The owner's complaint was that the product "looks very demo". A one-word label
swap on the old page would have left three demo-shaped problems in place:

1. **"Sync CVE feeds" is a button, but the page never showed what the store
   actually contains.** Now there is a CVE feed panel: record count, severity
   spread as bars, known-exploited count, NVD and KEV last-sync timestamps, and
   the newest publication date held.
2. **No "what landed today" view existed at all.** Now there is a *Newest in
   store* table, labelled with the store's real newest publication date. If that
   date is not today, the panel says so in an amber note. It is never labelled
   "today" by assumption — a demo-looking date that is secretly months old was
   explicitly called out as the failure mode to avoid.
3. **Exposure did not distinguish a known-exploited CVE from a merely high one.**
   Now exposures sort KEV-first with a banner counting them, and an unexploited
   match is labelled `exposure only` rather than being dressed up as urgent.

Supporting backend additions (all additive, nothing removed):

| Change | Why |
|---|---|
| `GET /api/scanners/status` returns `check_engine` (and keeps `nuclei` as an alias) | Neutral field name for new consumers, no broken client |
| `GET /api/scanners/status` and `GET /api/cve/stats` return `newest_published` | The page can label its newest panel with the truth |
| `GET /api/cve/search?sort=published` | Newest-first records without downloading the store |
| `GET /api/checks/status` | An alias path so the neutral vocabulary exists on the wire too |
| `CveStore.counts()` returns `by_severity` | Honest severity spread in one call |
| `POST /api/cve/sync` unchanged, but the UI now reports `new_critical` and `new_kev` counts | The sharp end of a refresh, which was already in the response and unused |

No new dependencies. No data fabricated: every number on the page comes from a
response, and every empty state says what would populate it.

## Provenance: the one place the name is allowed

The engine underneath is **Nuclei** (ProjectDiscovery), used under its own
licence, invoked as an external binary — it is not vendored into this repository.
Its signature corpus is installed separately and is not redistributed here.

Keeping that fact written down is not a branding failure; it is what lets an
operator install the right binary, and it is what an attribution notice would
need. The requirement was that customers do not meet the name in the product
surface, and they do not:

* `frontend/app/**` and `frontend/components/**` contain zero occurrences.
* Every string the API serves to be rendered is neutral.
* The env vars an operator sets are neutral-first (`COMPLIANCE_CHECK_ENGINE_*`),
  with the vendor-prefixed names accepted for compatibility.

What remains in the tree, all bucket 2/3 and all intentional:

| Where | What | Why it stays |
|---|---|---|
| `compliance_os/nuclei_scan.py` | filename, `NucleiFinding`, `run_nuclei`, module docstring | Engine provenance; tests import it; not user-visible |
| `NUCLEI_BINARY`, `NUCLEI_TEMPLATES_DIR` | env var names | Existing deployments set them; neutral aliases now take precedence |
| `nuclei_template` | DB column + JSON field | Persisted schema; renaming needs a migration for no benefit |
| `"nuclei"` | status payload key, evidence-source value | Wire compatibility; both are aliases of a neutral value now |
| `SOURCES`, `_PRECEDENCE` | tuple/dict entries | Same; normalised via `_SOURCE_ALIASES` |
| `backend/migrations/versions/13512090affe_…py` | column name | Historical migration; already applied in deployed DBs |
| `backend/tests_api/test_*.py` | fixtures | They assert the legacy alias still resolves |
| this file | the provenance section | Deliberate, single, documented home for the name |
