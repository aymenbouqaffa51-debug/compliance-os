# KratoSsec — setup

Continuous compliance and authorised security assessment for Moroccan companies
that must satisfy EU and US buyers.

**Release 7.2.1-enterprise** · 200 catalogue entries · 1054 controls across 64
curated control sets · 24 frontend routes

Estimated setup: 10 minutes.

---

## What ships in 7.1.0

| | Count | Meaning |
|---|---|---|
| **Catalogue entries** | **200** | Every standard, regulation or reference body the product can show you |
| Curated control sets | 64 | Fully authored, control-by-control, and therefore *assessable* |
| Reference-only standards | 136 | Recognised and citable, but with no assessment controls — the UI says so |
| Morocco & regional | 23 | DGSSI / CNDP / Loi 09-08 / Loi 05-20 and regional supervisory instruments. Two of these (Loi 09-08, Loi 05-20) carry no region key and are identified by their CNDP and DGSSI authorities, so this is the facet a user sees rather than the raw region field count |
| Controls | 1054 | Weighted assessable controls across the 64 curated sets |

The 64/136 split is a deliberate honesty boundary, not an unfinished catalogue. A
curated set has controls that can be marked implemented, partial, gap or
not-applicable. A reference-only entry is a standard you can point a buyer at and
map to, but which has no assessment surface — so `/frameworks` renders
"Informational Reference · No Assessment Controls" instead of a misleading
**0% ready** bar.

---

## Requirements

- Python 3.11 or newer
- Node.js 20 or newer (24 works)
- ~600 MB disk after dependency install
- No database server needed for local work: SQLite is the default.
  **PostgreSQL is what production runs** (see [Database](#database))

---

## 1. Python

```bash
cd kratossec-7.0.1-enterprise
python3 -m venv .venv

# Three files, and all three are needed to run the suite:
#   requirements.txt          runtime (the engine CLI: PyYAML, dnspython)
#   backend/requirements.txt  runtime (FastAPI, SQLAlchemy, psycopg, celery)
#   requirements-dev.txt      test-only (pytest, httpx, pytest-timeout)
#
# httpx is required, not optional: starlette's TestClient is built on it, and the
# router-level auth tests use TestClient on purpose so a missing import in a login
# path fails in CI instead of returning 500 in production. Skip it and you get
# collection errors that look like broken tests.
.venv/bin/pip install \
  -r requirements.txt \
  -r backend/requirements.txt \
  -r requirements-dev.txt
```

Verify the engine suite:

```bash
PYTHONPATH=. .venv/bin/python -m pytest tests/ -q
# expect: 2300+ passed
```

Verify the API, RBAC and security suites (these need the two secrets below):

```bash
export PYTHONPATH=.
export COMPLIANCE_JWT_SECRET=local-dev-jwt-secret
export COMPLIANCE_SECRET_KEY=aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=
.venv/bin/python -m pytest backend/tests_api/ -q
# expect: 596 passed
```

## 2. Frontend

```bash
cd frontend
npm ci                 # lockfile-exact; fails if package.json and the lock disagree
npx tsc --noEmit       # strict type-check, zero tolerance
npm run build          # expect: Compiled successfully, 22 routes, exit code 0
```

## 3. Run it

Three processes for the full experience (API + worker + web). The worker is only
needed for asynchronous dispatch — monitors, scans, intel refresh — so you can run
the API and web alone to click through the product.

**Terminal 1 — API**

```bash
cd kratossec-7.0.1-enterprise
export PYTHONPATH=backend
export COMPLIANCE_JWT_SECRET=local-dev-jwt-secret
export COMPLIANCE_SECRET_KEY=aGVsbG8td29ybGQtdGhpcy1pcy1hLXRlc3Qta2V5LTMyYnl0ZXM=
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — Celery worker** (asynchronous jobs)

```bash
cd kratossec-7.0.1-enterprise
export PYTHONPATH=backend
export REDIS_URL=redis://127.0.0.1:6379/0
.venv/bin/celery -A app.worker worker --loglevel=info --concurrency=4
```

**Terminal 3 — Celery beat** (scheduled monitors, EPSS/KEV refresh)

```bash
cd kratossec-7.0.1-enterprise
export PYTHONPATH=backend
export REDIS_URL=redis://127.0.0.1:6379/0
.venv/bin/celery -A app.worker beat --loglevel=info
```

**Terminal 4 — Web**

```bash
cd kratossec-7.0.1-enterprise/frontend
export NEXT_PUBLIC_API_URL=http://127.0.0.1:8000
npm start
```

Open <http://127.0.0.1:3000>. The first visit redirects to `/login`; create the
first account there — the first registration becomes the tenant owner.

The database is created on first boot at `compliance-os.db` in your working
directory. Delete it to start over.

The API also accepts an **in-process** mode with no Redis at all: leave
`REDIS_URL` unset and Celery's eager mode runs each dispatched task inline. That is
what the test suite does; it is not what you should run in production.

## 4. Demo data (recommended for a first look)

```bash
PYTHONPATH=. .venv/bin/python scripts/seed_demo.py --reset
```

Seeds a realistic **Northwind Security SAS** workspace: eight assessed frameworks,
passing and failing monitor checks, CVE/KEV exposures with EPSS scores, policies
with acknowledgements, risks, vendors, personnel, commitments, AI systems, a
published Trust Center and a hash-chained audit history.

It also signs in immediately:

| Field | Value |
|---|---|
| Email | `demo@kratossec.example` |
| Password | `demo-password-1234` |
| 2FA | **disabled** (`totp_enabled=0`, empty secret) |

That last row is deliberate. An evaluator who is asked for a 6-digit code they
did not enrol cannot get past the door, and a demo that starts with a 2FA lockout
is a demo of the lockout. `--reset` re-asserts the TOTP-off state on every run, so
a workspace that was hardened earlier does not silently re-lock.

## 5. CLI (optional but useful)

```bash
export HOME=$PWD/runhome
.venv/bin/python -m compliance_os init                 # create a workspace
.venv/bin/python -m compliance_os frameworks           # list all 200 entries
.venv/bin/python -m compliance_os client-new "Acme SARL" --sector saas --headcount 40
.venv/bin/python -m compliance_os assess acme-sarl iso-27001-2022
.venv/bin/python -m compliance_os report acme-sarl --framework iso-27001-2022
```

---

## Database

SQLite is the zero-configuration default so a checkout runs immediately.
**PostgreSQL is the supported production database**, and the driver is
**psycopg 3** — not psycopg2.

```bash
export DATABASE_URL="postgresql+psycopg://compliance:${POSTGRES_PASSWORD}@db:5432/compliance"
```

The dialect segment must read `+psycopg`. `+psycopg2` requires the psycopg2 package,
which this project does not install, so the connection fails at import time rather
than at query time — and a stack trace that begins in the dialect loader is
unhelpful at 2 a.m.

### Migrations (Alembic)

```bash
cd kratossec-7.0.1-enterprise/backend
../.venv/bin/alembic upgrade head              # apply all migrations
../.venv/bin/alembic current                   # show the applied revision
../.venv/bin/alembic revision --autogenerate -m "describe the change"
```

`alembic.ini` lives in `backend/`, so run Alembic from there (or pass `-c
backend/alembic.ini`).

---

## Configuration

Nothing is required to run. These are optional, and each degrades honestly when
absent — no feature silently pretends to work.

### Core (required for any real deployment)

| Variable | Purpose |
|---|---|
| `COMPLIANCE_JWT_SECRET` | Signs session tokens. Generate: `python3 -c "import secrets;print(secrets.token_urlsafe(48))"` |
| `COMPLIANCE_SECRET_KEY` | Fernet key encrypting stored integration credentials. Losing it means re-entering them; leaking it means rotating them. Generate: `python3 -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"` |
| `DATABASE_URL` | SQLAlchemy URL. Omit for SQLite, or `postgresql+psycopg://…` for Postgres |
| `PUBLIC_ORIGIN` | Absolute origin used in emails, Trust Center links and the Stripe return URL |
| `REDIS_URL` | Celery broker/result backend, e.g. `redis://redis:6379/0` |

### Async pipeline (Celery)

| Variable | Purpose |
|---|---|
| `REDIS_URL` | Broker + result backend. Unset ⇒ tasks run eagerly in-process |
| `CELERY_TASK_ALWAYS_EAGER` | Force inline execution (tests, single-container demos) |
| `MONITOR_SCHEDULE_CRON` | Beat schedule for continuous monitor runs |

Run the worker and beat as shown in step 3. The worker executes collectors, the
vulnerability engine and intel refreshes; **beat** is what makes monitoring
*continuous* rather than something a user has to click. Running the API without
beat is a valid read-only deployment — the UI simply never sees a scheduled run
arrive.

### AI provider — see `docs/AI-PROVIDER.md`

The assistant works with **no LLM at all**: a deterministic agent answers ten
intent classes from your real assessment data and cites what it read. Adding a
provider only changes wording.

```bash
export AI_PROVIDER=groq          # groq | gemini | cerebras | openrouter | ollama
export AI_API_KEY=gsk_...
export AI_MODEL=llama-3.3-70b-versatile
```

For Moroccan data residency, `AI_PROVIDER=ollama` keeps everything on your own
infrastructure.

### Billing — see `docs/STRIPE.md`

```bash
export STRIPE_SECRET_KEY=sk_live_...
export STRIPE_WEBHOOK_SECRET=whsec_...
export STRIPE_LIVE_READY=1        # explicit opt-in to real checkout
```

Checkout is gated behind all three. Without `STRIPE_LIVE_READY=1` the pricing page
never offers a redirect that would fail: it routes you to the **Request Invoice /
Activate Plan** flow instead, which writes an auditable request your team can act
on. `STRIPE_SECRET_KEY` alone is not consent to charge a card.

### Integrations — read-only by construction

Each source registers only when its configuration is present, so a run never
reports a source it could not reach.

| Source | Environment | What it collects |
|---|---|---|
| Perimeter | `PERIMETER_DOMAIN` | TLS, security headers, SPF/DKIM/DMARC |
| GitHub | `GITHUB_ORG`, `GITHUB_TOKEN` | org 2FA, branch protection, secret scanning, Dependabot, outside collaborators |
| AWS | `AWS_PROFILE` or `AWS_ACCESS_KEY_ID` | root MFA, root keys, S3 public access, CloudTrail, encryption, open SSH/RDP, GuardDuty |
| Google Cloud | `GOOGLE_CLOUD_PROJECT` | primitive owner/editor holders, user-managed SA keys, public buckets, audit sinks |
| Google Workspace | `WORKSPACE_DOMAIN` | 2SV enrolment, suspended-user hygiene |
| Cloudflare | `CLOUDFLARE_API_TOKEN` | WAF, TLS mode, DNSSEC, zone exposure |
| Kubernetes | `KUBECONFIG` | privileged pods, default-deny policy, RBAC breadth |
| Database | `DATABASE_AUDIT_URL` | encryption at rest, public reachability, backup policy |

AWS needs `SecurityAudit` (AWS-managed, read-only). GCP needs `roles/viewer` or
`roles/iam.securityReviewer` + `roles/cloudasset.viewer` and the read-only scope.

`tests/test_integrations.py` enforces that every advertised provider is (a)
implemented, (b) dispatched by the monitor, and (c) accepted by the API. A provider
that satisfies only two of three is the bug that test exists to catch — the UI would
say "connected" while nothing ever collected.

---

## Export safety

Every tabular export (CSV, XLSX) and every archive (ZIP audit package) is treated
as hostile input to the receiving desktop software:

- **Formula injection.** A cell beginning `=`, `+`, `-`, `@`, tab or carriage
  return is prefixed with a single quote, so a stored value such as
  `=HYPERLINK("http://attacker","click")` opens as text rather than executing in
  Excel or LibreOffice.
- **Archive path traversal.** Names containing `..` or absolute paths are
  rejected before the archive is written, so extracting a package cannot drop
  files outside the chosen directory.

`tests/test_export_safety.py` and `tests/test_template_path_traversal.py` fail the
build if either guard is removed.

---

## Access control model

Two independent layers, both enforced server-side:

1. **Tenant role** — `platform_admin`, `consultant`, `client_admin`,
   `client_member`, `external_auditor`.
2. **Workspace role**, per client — `admin`, `compliance_manager`, `auditor`,
   `employee`.

A workspace `auditor` reads everything in their client and mutates nothing: not
billing, not membership, not an approval sign-off. An `employee` sees their own
actions and evidence requests only. Cross-tenant reads return **404**, not 403, so
a tenant cannot enumerate another tenant's identifiers by probing status codes.

`backend/tests_api/test_rbac.py` and `test_workspace.py` assert the negative cases;
the header switcher hides a destination when your role cannot use it, but hiding a
link is never the control.

---

## What to look at first

| Surface | Why |
|---|---|
| `/clients` | Create a client. The **"Which obligations apply to you"** section is the product: those answers decide which of the 1,054 controls you are assessed against. |
| `/dashboard` | Readiness after a client exists. Note that **Excluded** is its own tile — a control ruled not-applicable is not a gap. |
| `/frameworks` | All 200 entries. Curated sets show readiness; reference-only sets show no assessment state at all rather than 0%. |
| `/ai` | Ask "what are my gaps". Every answer cites the control it read. |
| `/vendors`, `/risks`, `/personnel`, `/commitments`, `/ai-governance` | The registers a buyer's due-diligence asks for. |
| `/trust` | Publish a shareable posture page. The public URL needs no login and exposes only what you tick. |
| `/billing` | Three tiers (Starter / Growth / Enterprise), MAD + indicative EUR, hosted or self-hosted, with an auditable invoice-request flow. |

---

## Offensive module

Active testing is gated on a signed scope authorisation, and the gate is code, not
copy:

- An engagement cannot move to `in_progress` without `scope_signed` and an
  authorisation reference.
- CIDR ranges are rejected as scope entries.
- `*.corp.com` does **not** authorise `evil.corp.com.attacker.net`.

```bash
.venv/bin/python -c "
from compliance_os import engagement as e
from compliance_os.engagement import Engagement
print('unsigned allowed:', e.can_start(Engagement()).get('allowed'))   # False
print('wildcard lookalike blocked:', not e.in_scope('evil.corp.com.attacker.net', ['*.corp.com']))
"
```

The check engine runs with safe, non-destructive defaults. Nothing in this repository
asserts that an assessment has been performed, and no report claims certification.

---

## Traps worth knowing

**A control ruled not-applicable is not a gap.** The dashboard keeps them apart
because collapsing them inflates every number on the page. If you ever see
"Excluded" folded into "Gaps", that is a bug.

**A curated subset must say so.** NIST 800-53 ships a subset of the full control
families and declares it via `granularity` + `coverage_note`.
`tests/test_catalogue.py` fails the build if a known subset omits either.

**A reference-only standard has no readiness.** Rendering `0%` for a standard with
zero assessment controls claims a measurement that does not exist. The card says
"Informational Reference · No Assessment Controls" and links to details instead.

**The Moroccan layer is contractual, not statutory for most SMEs.** Loi 05-20 does
not create a general obligation for ordinary private companies; it targets public
entities, vital infrastructure and certain operator categories. The reports say this
verbatim. The real demand in Morocco is an EU client's questionnaire or a bank's
vendor file.

**Law 05-20 art. 49 is a criminal provision.** Unqualified provision of certain
cybersecurity services carries a 200,000–400,000 MAD fine. Shipped strings describe
control requirements, never services sold.
`tests/test_vocabulary_lint.py` enforces this across every file.

---

## Troubleshooting

| Symptom | Cause |
|---|---|
| `ModuleNotFoundError: pydantic` in tests | Backend deps not installed — see step 1 |
| Frontend calls 404 | `NEXT_PUBLIC_API_URL` unset, or backend not on that port |
| `/billing` offers "Request an invoice" instead of checkout | `STRIPE_LIVE_READY` unset — expected, not a bug |
| AI Polish toggle disabled | No `AI_PROVIDER` — expected; the assistant still answers |
| Integration says connected but collects nothing | Should be impossible; `tests/test_integrations.py` guards it |
| Monitors never run on their own | Celery **beat** is not running — see step 3 |
| `psycopg2` / dialect error | `DATABASE_URL` says `+psycopg2`; it must say `+psycopg` |
| Duplicate client name | 409 by design; slugs are tenant-unique |
| Evaluator cannot sign in to the demo | Re-run `scripts/seed_demo.py --reset` to restore TOTP-off |

---

## Reset

```bash
rm -f compliance-os.db compliance-os.db-shm compliance-os.db-wal
rm -rf runhome/compliance-workspace
```

Everything is local. No data leaves your machine unless you configure an external
AI provider or an integration.
