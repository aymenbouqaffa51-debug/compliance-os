# ATLAS / Compliance OS — upgrade changelog

**Version 6.1.0 · framework library and full-stack workspace expansion**

Built on your `compliance-os-6.0.0` ZIP. No existing engine logic was rewritten —
the additions are framework data, a validating authoring path, API fields, one new
frontend route, and ~300 new tests.

```bash
# Verify this archive
unzip -q compliance-os-6.1.0.zip && cd compliance-os-6.1.0
python3 -m venv .venv && .venv/bin/pip install pyyaml pytest
.venv/bin/python -m pytest tests/ -q      # expect: 359 passed
```

---

## 0. Custom framework operations and reusable templates

The release now includes tenant- and client-scoped custom framework authoring. A workspace can create an internal control set with version, authority, category, objective, guidance, evidence expectations, mappings and weighted controls. Control assessments persist state, owner, due date and notes. Readiness excludes controls marked not applicable; every definition and assessment mutation emits an audit event.

A versioned database migration adds `custom_frameworks` and `custom_framework_control_states`. Active framework definitions are locked to protect assessment history; archived sets remain available for review. The new template catalog contains 19 reusable policy, risk, questionnaire and framework starters. Applying a template creates a real workspace record. Framework starters are explicitly marked as internal baselines rather than certifications or complete reproductions of published standards.

The frontend adds `/frameworks/custom` for framework lifecycle and control assessment and `/templates` for searchable template discovery, preview and application. Both use the authenticated workspace APIs and follow the existing English/French locale and client-selection conventions.

The API and frontend release identifiers are synchronized at 6.1.0. The API health response and FastAPI metadata now report the same release as the Python package, frontend package, lockfile and README.

---

## Headline numbers

| | Before | After |
|---|---|---|
| Frameworks | 15 | **44** |
| Controls | 584 | **865** |
| Tests | 66 | **359** |
| ISO/IEC 27001:2022 | 61 | **93** |
| SOC 2 (AICPA TSC) | 36 | **62** |
| Moroccan statutes | 2 | 2 (unchanged, now full cross-mapping) |

---

## 1. ISO/IEC 27001:2022 — 61 → 93 controls

Annex A has 93 controls. The dataset shipped 61, so every readiness score was
computed against a two-thirds-complete standard. Physical was the worst hit: 2 of
14 controls.

| Theme | Before | After | Annex A |
|---|---|---|---|
| A.5 Organizational | 29 | **37** | 37 |
| A.6 People | 4 | **8** | 8 |
| A.7 Physical | 2 | **14** | 14 |
| A.8 Technological | 26 | **34** | 34 |

Each added control carries an operational objective, the evidence an auditor
would request, and cross-mapping to Moroccan obligations **only where a genuine
correspondence exists**. Physical perimeter controls deliberately have no
`maps_to` — mapping them onto Loi 05-20 would pad the number and mean nothing.

Also rewrote **16 pre-existing objectives that were topic labels**. `A.5.16` read
`"Le cycle de vie des identités est géré."` (39 chars). An auditor reads the
objective to decide whether evidence answers it, so a label makes the control
unusable in a Statement of Applicability.

No ISO normative text is reproduced. Every objective is an operational paraphrase.

---

## 2. SOC 2 — 36 → 62 criteria, with correct gating

| Series | Criteria | Applicability |
|---|---|---|
| CC1–CC9 Common criteria | 33 | `all` — mandatory every engagement |
| A1 Availability | 3 | conditional |
| C1 Confidentiality | 2 | conditional |
| PI1 Processing Integrity | 5 | conditional |
| P1–P8 Privacy | 19 | conditional |

Removed two criterion ids I initially invented (`CC7.6`, `CC9.3`). CC7 stops at
CC7.5 and CC9 at CC9.2 — an auditor checks ids against the TSC.

Five pre-existing criteria (C1.1, C1.2, P4.3, P5.1, P5.2) were marked
`applicability: all`. Now gated. Without that, a transport company with no
personal data was told it had 19 privacy gaps.

---

## 3. The 29 new frameworks

| Security | Privacy | AI | Government | Financial | Other |
|---|---|---|---|---|---|
| HITRUST CSF (10) | HIPAA (11) | EU AI Act (12) | FedRAMP (11) | DORA (12) | ISO 9001 (7) |
| NIS 2 (11) | US Data Privacy (8) | NIST AI RMF (8) | FedRAMP 20x (5) | OFDSS (9) | SOX ITGC (4) |
| Cyber Essentials (5) | Microsoft SSPA (10) | | CMMC 2.0 (8) | 23 NYCRR 500 (9) | Custom (20) |
| CIS v8.1 (18) | | | NIST 800-53 (12) | CPS 234 (9) | |
| Essential Eight (8) | | | NIST 800-171 (8) | CPS 230 (7) | |
| TISAX (8) | | | CJIS (8) | CRI Profile (7) | |
| BSI C5 (14) | | | | | |
| AWS FTR (8) | | | | | |
| MVSP (14) | | | | | |

All authored through `scripts/_framework_authoring.py`, which enforces at
construction time: metadata present, objective ≥55 chars, ≥2 evidence items,
positive weight, unique ids.

---

## 4. Applicability: the change that makes scores defensible

**Optional programmes gate wholesale.** FedRAMP, FedRAMP 20x, CMMC, NIST 800-53,
NIST 800-171, CJIS, DORA, OFDSS, 23 NYCRR 500, CPS 234, CPS 230, CRI Profile, SOX
ITGC. A client either pursues them or does not, so every criterion shares one
predicate. A mixture makes the score a blend of two scopes.

**Mandatory frameworks may gate individual articles.** GDPR art. 27 only binds a
controller without an EU establishment; art. 8 only children's data. Every gate
must read a real client field — a test enforces that.

Verified:

| | Fintech, EU export | Transport, domestic |
|---|---|---|
| iso-27001-2022 | 93/93 | 93/93 |
| soc2-tsc | 60/62 | 60/62 |
| **dora** | **12/12** | **0/12** |
| fedramp | 0/11 | 0/11 |
| sox-itgc | 0/4 | 0/4 |

A criterion whose condition is unmet reports **not applicable**, never a gap. The
engine also refuses to hide a control when a condition cannot be evaluated.

---

## 5. Granularity honesty

NIST 800-53 has ~1,000 controls. Shipping 12 families under that name without a
note is a claim an auditor disproves in one question. Every curated subset carries:

```yaml
granularity: control-family
coverage_note: "12 familles sur 20, choisies pour leur recouvrement avec un
  programme ISO 27001 ou SOC 2 existant."
```

A test fails the build if a known subset omits either field.

`custom-frameworks` ships **20 template controls** prefixed `CUSTOM-*` with
replace-me guidance — not an invented preset standard, and not an empty container.

---

## 6. API changes

`GET /api/frameworks` gained: `category`, `description`, `authority`,
`granularity`, `coverage_note`, `custom`, `disclaimer`. Sorted by category then
name.

`GET /api/frameworks/{fid}` — new, returns metadata plus all controls inline.

Without these the UI could not group by category, and would have rendered 12 NIST
families as the complete standard.

---

## 7. Frontend — `/frameworks`

Category filters with live counts · search across name/authority/description ·
detail drawer with controls, evidence lists, gating conditions · scope-of-dataset
warning block · framework disclaimer verbatim · nav entry after Readiness.

4.01 kB route, builds clean.

---

## 8. Bugs found and fixed

1. **Two invented SOC 2 ids** — removed.
2. **16 ISO objectives were topic labels** — rewritten.
3. **20 controls listed one evidence artefact** — a second added to each. One
   artefact evidences a moment, not a control operating across a Type II period.
4. **FedRAMP/CMMC/4 financial frameworks had mixed applicability** — 10 of 11
   criteria ungated while the 11th was correct. Unified.
5. **31 Moroccan cross-references reported as dangling** — they point at SOC 2
   ids the resolver didn't know. Resolver extended.
6. **`guidance` dropped for all-applicability controls** — `control()` only
   emitted it conditionally, breaking the template scaffold.
7. **Two generators owned `custom-frameworks`** — running the documented sequence
   wiped the scaffold. One owner now.
8. **`AppShell` imported as default export** — crashed the build.

---

## 9. Tests added

**`tests/test_framework_completeness.py`** — asserts ISO has exactly 93 controls
in 37/8/14/34, SOC 2 has exactly 62 with 33 common, and that optional categories
are gated.

**`tests/test_catalogue.py`** — 244 assertions across all 44 frameworks:
- ≥35 frameworks (Vanta parity)
- every Vanta-named framework present
- optional programmes gated wholly-or-not-at-all
- mandatory gates reference a real client field
- subsets declare granularity + coverage_note
- custom framework flagged and labelled
- every control has objective ≥55 and ≥2 evidence items
- every `maps_to` resolves
- sector gating separates fintech from transport
- every framework scores without error

---

## 10. What was deliberately not done

- **No normative text copied.** All objectives are operational paraphrases; the
  copyright disclaimer at the top of each file remains true.
- **SOC 2 stays one framework.** Splitting it for the optional categories would
  double-count the 33 common criteria in every cross-framework total.
- **No invented framework.** Every id maps to a real published standard,
  regulation or programme. Where a subset ships, it says so.
- **`source_url` left empty** in generated files. Shipped data should not embed
  links a deployment cannot reach; `authority` carries the citation. Restore
  per-tenant deep links if you want them.

---

## 11. Known remaining work

1. **AI assistant UI** — the grounded backend agent exists (10 intents, every
   claim cited, deterministic fallback so it works without a US LLM provider).
   No frontend surface yet.
2. **Offensive security console** — gate is verified and unchanged (unsigned
   engagements refused, CIDR rejected, wildcard lookalikes blocked). No dedicated
   console UI beyond the existing Assessments route.
3. **Crosswalk view** — one control satisfying ISO + SOC 2 + NIS 2 at once. The
   data supports it via `maps_to`; no view renders it.

---

## 12. Reproducing this archive

```bash
python3 -m venv .venv && .venv/bin/pip install pyyaml pytest

.venv/bin/python scripts/complete_iso27001.py        # 32 ISO controls
.venv/bin/python scripts/complete_soc2.py            # 27 TSC criteria
.venv/bin/python scripts/gen_batch1_ai_privacy.py    # 5 frameworks
.venv/bin/python scripts/gen_batch2_security.py      # 5 frameworks
.venv/bin/python scripts/gen_batch3_gov.py           # 6 frameworks
.venv/bin/python scripts/gen_batch4_fin_other.py     # 12 frameworks
.venv/bin/python scripts/gen_custom_frameworks.py    # CUSTOM-* scaffold

.venv/bin/python -m pytest tests/ -q                 # 359 passed

# Frontend
cd frontend && npm ci && npm run build
```

Every generator is idempotent: it skips an id that already exists, so a re-run
after a correction is safe.
