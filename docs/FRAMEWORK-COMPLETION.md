# Framework catalogue

**44 curated control sets · 865 controls · 82 reference-only entries · 126 catalogue entries**

This is the framework library shipped with the platform. It covers every
framework Vanta lists by name, the two Moroccan statutes, and two AI governance
regimes that a Moroccan vendor selling into the EU increasingly receives in
buyer questionnaires.

The organising principle throughout is **honesty about scope**. A framework
dataset is a claim: when a customer repeats "we are 78% ISO 27001 ready" to their
auditor, the auditor will count the rows. So every file states what it actually
contains, and where it is a curated subset of a larger published catalogue, it
says so.

---

## The catalogue

### Security (9)

| Framework | Controls | Notes |
|---|---|---|
| HITRUST CSF | 10 | Domain-level. HITRUST publishes hundreds of requirements at control level. |
| NIS 2 | 11 | Art. 21(2) ten measure areas plus art. 23 notification. |
| Cyber Essentials | 5 | The five NCSC control areas. |
| CIS v8.1 | 18 | All 18 controls. Safeguards not individualised. |
| Essential Eight | 8 | All eight mitigations. Maturity levels ML1–ML3 not individualised. |
| TISAX | 8 | Assessment areas, incl. prototype protection. |
| BSI C5 | 14 | Criterion areas for German cloud attestation. |
| AWS FTR | 8 | Partner review check areas. |
| MVSP | 14 | All fourteen B2B procurement domains. |

### Privacy (3)

| Framework | Controls | Notes |
|---|---|---|
| HIPAA | 11 | Security Rule standards, Privacy Rule and Breach Notification. |
| US Data Privacy | 8 | Consolidated common obligations across state laws, not per-state duplication. |
| Microsoft SSPA | 10 | Supplier requirements for Microsoft data. |

### AI (2)

| Framework | Controls | Notes |
|---|---|---|
| EU AI Act | 12 | Art. 5 prohibitions through art. 27 FRIA, by role. |
| NIST AI RMF 1.0 | 8 | GOVERN / MAP / MEASURE / MANAGE categories. |

### Government (6)

| Framework | Controls | Notes |
|---|---|---|
| FedRAMP Rev 5 | 11 | Control families plus authorization artefacts. |
| FedRAMP 20x | 5 | Continuous-validation requirements. Separate programme, separate file. |
| CMMC 2.0 | 8 | Practice domains, levels 1–2. |
| NIST 800-53 Rev 5 | 12 | 12 of 20 families, chosen for ISO/SOC overlap. |
| NIST 800-171 Rev 3 | 8 | All 14 requirement families collapsed to 8 groupings. |
| CJIS | 8 | Policy areas applicable to a vendor. |

### Financial (6)

| Framework | Controls | Notes |
|---|---|---|
| DORA | 12 | All five pillars. |
| OFDSS | 9 | Open finance, cloud-first. |
| 23 NYCRR 500 | 9 | Sections applicable to a technology vendor. |
| CPS 234 | 9 | APRA information security. |
| CPS 230 | 7 | APRA operational risk. |
| CRI Profile | 7 | Financial sector cyber risk profile. |

### Other (3)

| Framework | Controls | Notes |
|---|---|---|
| Custom Frameworks | 20 | **Template scaffold.** Every control is labelled replace-me. |
| ISO 9001 | 7 | Clause-level. |
| SOX ITGC | 4 | The four ITGC domains. |

### Core (15)

ISO/IEC 27001:2022 (93), SOC 2 (62), OWASP ASVS 5.0 (61), NIST CSF 2.0 (53),
PCI DSS 4.0.1 (51), GDPR (37), ISO 27701 (34), ISO 42001 (34), ISO 27017 (30),
ISO 22301 (30), SOC 1 (28), ISO 27018 (26), SOC 3 (21), Loi 05-20 (12),
Loi 09-08 (12).

---

## Applicability: the part that decides whether the score is true

A naive implementation marks every control in every framework as a gap. That
produces a number that is arithmetically correct and commercially useless: a
Casablanca logistics company with no personal data, no cloud workloads and no US
federal ambitions would be told it has 19 SOC 2 privacy gaps, 5 Processing
Integrity gaps, and 11 FedRAMP gaps — work it was never required to do.

So applicability is computed per client from their real facts. Two shapes:

**Optional programmes are gated wholly.** FedRAMP, FedRAMP 20x, CMMC, NIST
800-53, NIST 800-171, CJIS, DORA, OFDSS, 23 NYCRR 500, CPS 234, CPS 230, CRI
Profile and SOX ITGC are opt-in. A client either pursues them or does not, so
every criterion in the framework shares one predicate. A mixture would make the
score a blend of two different scopes, which is meaningless.

**Mandatory frameworks may gate individual criteria.** GDPR art. 27 only binds a
controller without an EU establishment; art. 8 only applies to children's data;
art. 47 only to binding corporate rules. Forcing whole-framework gating there
would charge every client for obligations that never touch them. What is not
allowed is an arbitrary gate — every condition must read a real client field,
and a test enforces that.

### Verified separation

| Client | iso-27001 | soc2 | dora | fedramp | sox-itgc |
|---|---|---|---|---|---|
| Fintech, 60 staff, EU export | 93/93 | 60/62 | **12/12** | 0/11 | 0/4 |
| Transport, 20 staff, domestic | 93/93 | 60/62 | **0/12** | 0/11 | 0/4 |

A criterion whose condition is unmet is reported as **not applicable**, never as
a gap.

Critically, the engine refuses to *hide* a control when a condition cannot be
evaluated: `scoring.applicability` returns it as applicable and flags it for
attention. Silently dropping an unevaluable condition would be the easiest way to
make a programme look complete.

---

## Granularity: why every subset declares itself

NIST 800-53 contains roughly a thousand controls and enhancements. Shipping 12
families under the name "NIST 800-53" without a note is a claim an auditor
disproves in one question, and it damages everything else the report says.

Every curated subset therefore carries two fields:

```yaml
granularity: control-family
coverage_note: "12 familles sur 20, choisies pour leur recouvrement avec un
  programme ISO 27001 ou SOC 2 existant. Le catalogue 800-53 complet reste la
  référence pour une autorisation fédérale."
```

`tests/test_catalogue.py::TestGranularityHonesty` fails the build if a known
subset omits either field. Adding the 45th framework cannot quietly make the 44th
dishonest.

---

## Custom frameworks

`custom-frameworks` ships **20 template controls, not a preset standard**. Each
carries a `guidance` note saying it is a scaffold to be replaced, and the ids are
prefixed `CUSTOM-` so nobody cites them as a published framework.

The twenty are the questions that recur in almost every buyer security
questionnaire a Moroccan vendor receives: access, MFA, encryption in transit and
at rest, vulnerability and patch management, logging, backups, incident response,
breach notification, subprocessor contracts, data location, retention, secure
development, awareness, continuity.

A customer imports the scaffold, keeps what applies, and rewrites the rest. An
empty container would have given them nothing to react to; an invented
"authoritative" custom standard would have been worse than empty.

---

## Moroccan layer

Loi 05-20 (cybersecurity) and Loi 09-08 (personal data / CNDP) are first-class
frameworks, and 81 of the 93 ISO 27001 controls cross-reference them.

Two constraints shaped this:

1. **Vocabulary is legally load-bearing.** Law 05-20 art. 49 makes unqualified
   provision of certain cybersecurity services a 200,000–400,000 MAD offence. The
   shipped strings therefore describe control *requirements*, never services we
   sell. `tests/test_vocabulary_lint.py` enforces this across every YAML, Python
   and Markdown file, with an allow-list for genuine legal-reference contexts.

2. **Cross-references must resolve.** A `maps_to` pointing at a control that does
   not exist produces an empty column in the Statement of Applicability that
   nobody notices until an auditor asks. Every target is validated against the
   actual Moroccan and ISO control sets.

A note the reports carry verbatim, because it prevents a specific and expensive
mistake:

> Les contrôles marocains sont fournis comme référentiel de bonnes pratiques. La
> loi 05-20 ne crée pas d'obligation générale pour les sociétés privées
> ordinaires ; elle vise les entités publiques, les infrastructures d'importance
> vitale et certaines catégories d'opérateurs.

The demand in Morocco is **contractual** — an EU client's questionnaire, a bank's
vendor file, a public tender — not statutory for an ordinary SME. Saying
otherwise would be a misrepresentation a customer would repeat to their auditor.

---

## Test coverage

`tests/test_catalogue.py` (244 assertions) plus `tests/test_framework_completeness.py`.

| Property | Test |
|---|---|
| At least 35 frameworks (Vanta parity) | `test_meets_vanta_parity_count` |
| Every Vanta-named framework present | `test_vanta_named_frameworks_are_all_present` |
| Every framework loads | `test_every_framework_loads` |
| Optional programme gated wholly | `test_optional_programme_is_gated_wholly_or_not_at_all` |
| Mandatory gate reads a client field | `test_mandatory_framework_gates_reference_the_client` |
| Every condition is evaluable | `test_conditional_controls_have_evaluable_conditions` |
| Sector gating separates fintech from transport | `test_sector_gating_actually_separates_sectors` |
| Federal programmes off for private firms | `test_federal_programmes_off_for_private_firms` |
| Subsets declare granularity | `test_curated_subsets_declare_granularity` |
| Custom framework flagged and labelled | `test_custom_framework_is_flagged_custom` |
| Every control is actionable | `test_every_control_is_actionable` |
| Every `maps_to` resolves | `test_maps_to_resolves` |
| Every framework scores without error | `test_every_framework_scores_without_error` |

---

## Regenerating

The datasets are data, not hand-edited YAML. Each generator is idempotent — it
skips an id that already exists — so a re-run after a correction is safe.

```bash
.venv/bin/python scripts/complete_iso27001.py        # 32 missing ISO controls
.venv/bin/python scripts/complete_soc2.py            # 27 missing TSC criteria
.venv/bin/python scripts/gen_batch1_ai_privacy.py    # EU AI Act, NIST AI RMF, HIPAA, USDP, SSPA
.venv/bin/python scripts/gen_batch2_security.py      # HITRUST, NIS 2, CE, CIS, E8
.venv/bin/python scripts/gen_batch3_gov.py           # FedRAMP, 20x, CMMC, 800-53, 800-171, CJIS
.venv/bin/python scripts/gen_batch4_fin_other.py     # DORA, OFDSS, NYCRR, CPS, CRI, SOX, TISAX, C5, FTR, MVSP, 9001
.venv/bin/python scripts/gen_custom_frameworks.py    # the CUSTOM-* scaffold (sole owner)
.venv/bin/python -m pytest tests/ -q                 # 359 passed
```

All generators write through `scripts/_framework_authoring.py`, which enforces
the invariants at construction time: metadata present, objective length, minimum
evidence count, positive weight, unique ids.

---

## Deliberate non-changes

- **No normative text reproduced.** Every objective is an operational paraphrase
  for assessment. Both ISO and AICPA publish under copyright, and the disclaimer
  at the top of each file states this.
- **SOC 2 stays one framework.** Splitting it into four files for the optional
  categories would double-count the 33 common criteria in every cross-framework
  total.
- **No invented framework.** Every id corresponds to a real published standard,
  regulation or programme. Where we ship a subset, we say so.
