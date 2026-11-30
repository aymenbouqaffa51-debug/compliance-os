# KratoSsec

**Version 20.0.0** 

**Continuous compliance and attack-surface intelligence for teams under audit pressure.**

KratoSsec is a commercial B2B security and compliance platform. It automates
evidence collection across a searchable **200-entry standards and references catalogue** (64 curated control sets and 136 reference-only entries), runs **369
read-only posture checks** across cloud, identity, code, Kubernetes, MDM and
database providers, maintains a **tamper-evident SHA-256 evidence ledger**, and
produces a **one-click audit package** with a cryptographic manifest — so the next
security questionnaire, audit window or enterprise procurement review is an
export rather than a project.

It is built for companies that sell to Europe and operate under Moroccan law, and
it is honest about which of those two things is a legal obligation.

---

## What it does

| Capability | Detail |
|---|---|
| **Framework coverage** | 200 catalogue entries: 64 curated control sets with 1,054 mapped controls and 136 reference-only standards, laws and guidance records. Cross-mappings are shown where published references support them. Reference-only entries do not generate readiness scores. |
| **Custom frameworks** | Create tenant-scoped control sets with versions, mappings, evidence expectations, control owners, due dates, weighted readiness and immutable assessment history. Activated definitions are locked; teams create a new draft version to change scope. |
| **Template library** | 19 reusable policy, risk, questionnaire and internal framework starters. Applying a template creates a real workspace record; framework starters are identified as internal baselines, not certifications or complete reproductions of published standards. |
| **Automated checks** | 369 checks across 13 providers — AWS 89, Google Cloud 52, Microsoft Azure 36, Google Workspace 34, Cloudflare 30, Microsoft Entra ID 25, Kubernetes 24, Okta 20, Databases 18, MDM 16, Perimeter 13, GitHub 8, CI/CD 4. Every one is read-only. |
| **Vulnerability intelligence** | 102 read-only detection templates, plus NVD, CISA KEV and EPSS with historical trend, matched against what the tenant actually runs. |
| **Evidence ledger** | Append-only, hash-chained SHA-256 records. A verification endpoint re-walks the chain; a broken link is reported as broken, never silently repaired. |
| **Audit package** | One click produces a ZIP with a cryptographic manifest of every included artefact, so a recipient can verify the package was not altered. |
| **AI Copilot** | Answers are grounded in the tenant's own control register and check results, with citations to specific controls, checks and scores. PII and secrets are redacted deterministically *before* any model call. When the evidence does not support an answer, it says so. |
| **Trust Center** | A public, optionally NDA-gated page showing live posture, framework coverage and subprocessors — the artefact a buyer's security team actually asks for. |
| **Localization** | English and French across the application. Arabic RTL is supported for the public marketing, signup and authentication funnel; workspace coverage remains explicitly partial and visible. |

---

## Install

This source tree is release **20.0.0**. The frontend uses Next.js 16 and therefore
requires Node.js 20.9 or newer; use the committed `frontend/package-lock.json` and
`npm ci` for reproducible installs.


Requires **Python 3.11+** and **Node.js 20.9+** for the web app.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r backend/requirements.txt -r requirements-dev.txt

cd frontend && npm ci && cd ..
```

**One command runs both services:**

```bash
./start-local.sh
```

That generates `.env.local` with fresh secrets on first run, starts the API on
`:8000` and the web app on `:3000`, and stops both together on Ctrl-C. Open
<http://localhost:3000>, create a workspace, then add a client.

## Morocco and MENA capabilities in v16

- Regional Operations (`/regional`) and the Morocco Loi 09-08 assessment (`/morocco`) are tenant-scoped authenticated application pages.
- The Morocco assessment reads the canonical control/readiness engine and separates human assessment, technical observation and scored state. It does not grant CNDP approval or determine legal applicability without customer review.
- The regional catalogue has 19 country profiles. Moroccan legal/reference assets are separated from curated scored control sets; catalogue presence is not an operational module or legal certification.
- Arabic RTL uses strict compile-time mirror dictionaries for the public marketing, signup and authentication funnel (411 unique Arabic keys in v16). Remaining workspace content is visibly identified as English fallback and requires translation/RTL QA.
- CVE stats expose actual CVSS, CPE and EPSS data coverage. Historical NVD enrichment and EPSS refresh are resumable operator jobs; missing upstream scores remain unscored rather than being guessed.
- The 13 existing native read-only security collector families remain the only integrations described as native. MENA hosting, endpoint, SIEM, payment and local cloud connections need provider credentials, partner contracts and end-to-end tests before being advertised as live.
- Moroccan B2B bank transfer/invoice/PO remains the first-class billing route. CMI/HPS and regional payment rails are not enabled merely by appearing in the connector/market roadmap.
- Required-mode residency checks cover configured locations for database, evidence storage, backup, logs, queues, AI processing, email, support, analytics, edge/CDN, identity and payment processing. This verifies declared configuration, not physical residency or cloud qualification.

See `docs/CLIENT_QUICKSTART_V16.0.1.md` for the customer workflow. Also see `docs/KRATOSSEC_MOROCCO_MENA_STRATEGY.md`, `docs/INTEGRATIONS_SUPPORT_MATRIX.md`, `docs/ARCHITECTURE_MAP_V16.md`, the six `docs/*_AUDIT_V16.md` reports and `docs/ROADMAP_V16.md` for implementation boundaries and evidence.

**Build and verify the v16 release archive** (this does not substitute for a frontend production build or external infrastructure validation):

```bash
python scripts/build_release_v16.py
```

The canonical packager writes `release/v161/kratossec-16.0.1.zip`, reopens it, checks ZIP integrity, forbidden paths and credential-shaped content, and writes `SHA256SUMS`. The customer-first browser journey is `scripts/e2e_first_client_v16.py`; it requires disposable staging, a real verification mailbox and a test-owned host with DNS/HTTP ownership proof plus explicit written scan authorization. Never scan a customer/third-party host without permission.

The v16 archive remains a release candidate until the external gates in `RELEASE_AUDIT_V16.0.1.md` are complete.

**CLI only**, without the web app:

```bash
python3 -m compliance_os init
```

**Optional collectors** — the platform works without them, they just add
automated evidence: `gitleaks` (committed secrets), `trivy` (vulnerable
dependencies), `semgrep` (dangerous code patterns), `nuclei` (the check engine).

---

## The 60-second tour

```bash
# 1. Create a client. Flags change which controls apply.
compliance client-new "Atlas Software SARL" \
  --sector SaaS --headcount 42 \
  --contact "Yassine B." --email yassine@atlas.ma \
  --export-markets France,Germany \
  --cin

# 2. See the working checklist. Controls that do not apply are excluded
#    automatically — and the exclusion reason is printed.
compliance assess atlas-software-sarl loi-09-08

# 3. Work through it.
compliance set atlas-software-sarl loi-09-08 MA09-08-01 implemented \
  --notes "Recepisse CNDP no. 12345/2026 du 12/03/2026" \
  --owner Yassine --due 2026-12-15

compliance set atlas-software-sarl loi-09-08 MA09-08-02 gap \
  --notes "Autorisation art.12 absente alors que des copies de CIN sont collectees"

# 4. Attach evidence.
compliance evidence atlas-software-sarl loi-09-08 MA09-08-01 \
  --kind attestation --summary "Recepisse CNDP F211 delivre" \
  --source "Registre national CNDP"

# 5. Produce the deliverable you send the client.
compliance report atlas-software-sarl --framework loi-09-08 --kind gap --lang fr
```

The report lands in
`~/compliance-workspace/clients/<slug>/reports/gap-loi-09-08-<date>.md`.

---

## Scoring that survives an auditor

- **`not_applicable` is excluded from the denominator**, not scored zero. A client
  who legitimately excludes a control is not punished for it — and the exclusion
  reason is on the record.
- **Controls are weighted (1.0–3.0).** Losing a weight-3 control costs more than
  losing a weight-1 one, so the gap list is a genuine priority order rather than
  an alphabetical one.
- **A collector never flips a control to passing.** It records an observation. A
  named human sets the state. That separation is what makes the output
  defensible: an auditor asks "who decided this control passes?", and the answer
  is a person, not a script.
- **Drift is a first-class signal.** A `PASS → FAIL` transition between runs is
  reported as a regression, because "we fixed it and then it broke again" is the
  alert a customer actually pays for.

---

## The Moroccan layer

These are behaviour, not documentation:

| Rule | Where it lives |
|---|---|
| CNDP adequacy list = 32 states, **USA excluded** | Templates require an explicit transfer basis; the DPA names the hosting region |
| Art. 12 prior authorisation for CIN / sensitive data | `MA09-08-02`, conditional on `handles_cin` / `handles_sensitive_data` |
| Art. 23 mandatory written processor contract | `MA09-08-03` + the DPA template |
| Art. 14(i) forces the client to declare subcontracting | `MA09-08-04` + the "declarez-moi" pack |
| **No** breach-notification duty in Law 09-08 | Stated in DPA clause 7.3 and the SOC 2 / Law mapping, so nobody sells it as law |
| Law 05-20 does not bind ordinary private companies | The `loi-05-20` framework header and every rendered report say so |
| Art. 49 vocabulary trap | No report, template, CLI string or UI label describes the work as an audit or as a regulated cybersecurity service |

---

## Privacy posture

Everything is plain files or a local database. A client workspace is a folder:

```
~/compliance-workspace/clients/atlas-software-sarl/
  client.json                       # profile + applicability flags
  assessments/loi-09-08.json        # states, notes, owners, evidence
  reports/                          # generated deliverables
```

That means a client can be **zipped, backed up, handed over, or deleted** in one
command. Integration credentials are encrypted at rest with Fernet; the API never
returns a secret, only whether one is set and when it was last used. There is no
telemetry. The self-hosted fonts mean no visitor data reaches a third-party CDN.

**Recommended deletion-on-exit:** when an engagement ends, export the client's
audit package, hand it over, then delete the client from the workspace. That is
what makes the data-minimisation claim true rather than aspirational.

---

## Tests

```bash
python3 -m pytest tests/ -q                # engine, contracts, static checks
python3 -m pytest backend/tests_api/ -q    # API surface
cd frontend && unshare -rn npm run build   # production build, offline
```

Beyond the functional suites, three static contracts fail the build on regression:

| Test | Guards |
|---|---|
| `tests/test_theme_tokens.py` | Dark and light palettes both exist, differ, and match the spec; no utility that silently emits nothing |
| `tests/test_copy_lint.py` | No prototype vocabulary; no hardcoded English in page markup; EN/FR key parity |
| `tests/test_vocabulary_lint.py` | The Loi 05-20 art. 49 vocabulary restriction, across Python, YAML, Markdown and docs |

Live end-to-end verification, including the burst and idle-reuse cases that
historically caused proxy resets:

```bash
python3 scripts/smoke_e2e.py --base http://127.0.0.1:3000
```

The v16 source archive must be built with the canonical packager above:

```bash
python3 scripts/build_release_v16.py
```

---

## What this is NOT

- **Not an audit.** Certification comes from an independent accredited body.
- **Not a SOC 2 report.** That is an attestation from a licensed CPA firm.
- **Not legal advice.** Every framework carries a disclaimer.
- **Not a DGSSI qualification.** You cannot review IIV sensitive systems without it.
- **Not a replacement for your judgement.** It organises evidence; you decide.

Read the disclaimers in each YAML file before using any of this with a client.

---

## Extending it

Add a framework by dropping a YAML file in `compliance_os/data/frameworks/`:

```yaml
id: my-framework
name: "My framework"
version: "2026"
locale: en
authority: "Whoever issues it"
disclaimer: "What this is not."
controls:
  - id: MY-01
    title: "A requirement"
    ref: "art. 1"
    theme: "Theme name"
    objective: "What it actually requires."
    weight: 2.0
    applicability: conditional        # or "all"
    condition: "client.handles_cin"   # evaluated against the client profile
    evidence:
      - "What a reviewer would accept as proof"
    maps_to: [A.5.34, MA09-08-01]
```

Add a check by dropping a YAML file in `compliance_os/data/checks/` and
registering its collector in `compliance_os/monitor.py`. A provider that is
advertised but not registered is a silent zero-evidence trap, so
`tests/test_integrations.py` checks all three links — collector exists, dispatcher
registers it, API accepts it.

Conditions have access to every client field plus `headcount_num` and
`transfers_abroad`. Available helpers: `len`, `int`, `bool`, `str`, `any`, `all`,
`min`, `max`.

---

## Licence

MIT. See `LICENSE`.

Moroccan legal facts verified against primary texts on 21 November 2026. See
`docs/MOROCCO-RULES.md` for the source list and the claims that could **not** be
verified.
