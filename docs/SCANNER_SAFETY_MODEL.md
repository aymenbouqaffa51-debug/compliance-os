# Scanner safety model

**Scope:** the first-party detection engine (`compliance_os/vuln_engine.py`), the
Nuclei adapter still used for cross-validation (`compliance_os/nuclei_scan.py`), and the
scope checks around both.

This document states what the code *enforces*, not what it intends. Every claim below
has a test.

---

## 1. What may be scanned, and by whom

Two independent gates must both pass before a single request leaves the platform.

### Gate 1 — SSRF: is the address safe to fetch?

`compliance_os/ssrf.py` blocks:

| Category | Examples |
|---|---|
| Loopback | `127.0.0.1`, `[::1]`, decimal-encoded `2130706433` |
| Private ranges | `10/8`, `172.16/12`, `192.168/16`, `fc00::/7` |
| Link-local / cloud metadata | `169.254.0.0/16`, `metadata.google.internal` |
| Reserved / multicast | `0.0.0.0/8`, `224/4`, `240/4` |

Verified with 8 bypass forms including the decimal-encoded loopback, which defeats naive
string checks.

### Gate 2 — Ownership: is this host the tenant's?

SSRF answers "is this address dangerous to fetch?" It does **not** answer "does this
tenant own this host?" Before Gate 2 existed, any authenticated user could point the
scanner at any public hostname, including a competitor's website.

`backend/app/asset_ownership.py` implements an out-of-band proof:

* **DNS TXT** — publish `kratossec-verify-<32 hex>` at `_kratossec-challenge.<host>`
* **HTTP file** — serve the token at `/.well-known/kratossec-verification.txt`

Design decisions that matter:

| Decision | Reason |
|---|---|
| Token per **challenge**, not per tenant | A tenant-wide token could be replayed against any host they later added |
| 90-day expiry, checked **at scan time** | Domain control changes hands; a two-year-old proof is not evidence about today's owner |
| Wildcards refused | Verifying `example.com` must not authorise `anything.example.com` — subdomain takeover is the attack that makes that unsafe |
| `verified_until` is NULL on creation | A default of "now + 90d" would authorise the row the moment it was created |
| Helper filters on `tenant_id` explicitly | That is exactly the query where a missing tenant filter lets tenant A scan using tenant B's asset |

**Order matters:** SSRF is checked before the ownership gate. Both reject, but the
diagnostic differs — "that address is in a denied range" is actionable, whereas "you have
not verified this host" invites someone to try to verify a metadata address.

**Proven end to end:**

| Scenario | Result |
|---|---|
| Scan an unverified public host | **403** |
| Register → challenge issued | 201, exact TXT record + token |
| Scan while unverified | **403** |
| Scan with an **expired** proof | **403** |
| Scan with a **current** proof | **200** |

---

## 2. What the first-party engine can do

Deliberately tiny, because every primitive added is an attack surface.

**Permitted — complete list:**

* Methods: `GET`, `HEAD` only
* Matchers: `status`, `header`, `header_absent`, `body_contains`, `regex`, `word`
* Extractors: bounded regex, hard-capped at 200 characters

**Nothing else exists.** No shell, no file access, no code interpolation, no loops, no
template includes, no arbitrary destination.

### Rejected at load time, not ignored

| Rejection | Count | Why |
|---|---|---|
| Forbidden keys | 12 (`exec`, `shell`, `command`, `script`, `file`, `read_file`, `include`, `import`, `payload`, `proxy`, `loop`, `interactsh`) | Each maps to a capability the engine must never grow |
| Unknown keys | any | Silently ignoring an unknown key runs a template that does not do what its author believes |
| Write methods | `POST`, `PUT`, `DELETE`, `PATCH` | Detection is read-only |
| Absolute URL in `path` | any `://` or `//` prefix | A template must never choose its own destination |
| Scope/credential headers | `Host`, `Authorization`, `Cookie`, `X-Forwarded-For`, `X-Real-IP` | `Host` bypasses scope; the rest leak or forge credentials |
| Template expression syntax | `{{ }}`, `{% %}` | A tiny engine must not become a template language |
| ReDoS shapes | nested quantifiers `(a+)+` | Catastrophic backtracking has no place in a matcher |
| Over-budget requests | >180 HTTP requests in one run | A template corpus cannot create unbounded work |
| Execution safety declaration | anything other than `safety: read_only` | Explicitly intrusive templates are rejected centrally before execution |

60 tests, the majority of them rejections, because a format that only *documents* what it
forbids is not a constraint.

### Execution-time bounds

| Bound | Value | Enforced |
|---|---|---|
| Requests per run | 180 | Checked **before** each request |
| Body bytes per response | 256 KiB | Read with `read(max_bytes)` |
| Total bytes per run | 2 MiB | Checked before each request |
| Per-request timeout | 10 s maximum | Clamped to remaining scan budget |
| Whole-scan wall-clock budget | 1–600 s, default 300 s | Checked before each request |
| Per-host pacing | 0.1–5 requests/s, default 5 | Monotonic pacing between live HTTP calls |
| Templates per run | 128 | Slice |
| Scan starts | 5 per tenant per 60 s | Shared Redis counter, fail-closed in production |

**Redirects are not followed.** A `HTTPRedirectHandler` subclass returns `None`, so a 30x
surfaces as data. Following a redirect is how an authorised host becomes a request to an
unauthorised one.

**Response bodies are data, never instructions.** Extracted text is truncated and never
passed to an interpreter.

---

## 3. The Nuclei adapter, and why it is not the core loop

The adapter remains for cross-validation and for customers who already run Nuclei. It is
*not* the runtime the product depends on, because a core loop that requires a globally
installed third-party binary cannot be tested in CI, cannot be reasoned about for SSRF,
and cannot be shipped as a proprietary capability.

**Path containment** (`_resolve_corpus_root`): a caller-supplied `templates_path` is
resolved to a real path and must be inside an operator-controlled root. This closes a P0:
previously any authenticated user could point the engine at `/etc`, `/proc`, or another
tenant's uploads.

Covered by 13 tests: `/etc`, `/proc`, `..`, symlink escape, NUL byte, relative traversal.

---

## 4. What the engine deliberately does NOT claim

* **No exploitation.** It detects the presence of a condition; it never exploits it.
* **No finding is proof of exploitability.** A matched header means the header matched.
  Whether the underlying flaw is exploitable in a given deployment needs a human.
* **Coverage is not asserted.** The shipped corpus and its enabled profile define the
  checks that run; that is not a claim of comprehensive coverage. A low finding count
  means "these checks found nothing", not "you are secure".
* **Execution against a live target is unverified in this repository.** Template execution
  was proven with an injected fetcher; no deliberately-vulnerable container was run.

---

## 5. Safety posture summary

| Property | Status |
|---|---|
| Cannot reach private/metadata addresses | Enforced, 8 bypass forms tested |
| Cannot scan a host it has not proven the tenant owns | Enforced, 5 scenarios proven |
| Cannot choose an arbitrary destination from a template | Enforced, validator |
| Cannot make unbounded requests | Enforced, budget before each request |
| Cannot follow a redirect off-scope | Enforced, redirect handler disabled |
| Cannot load templates from outside the corpus root | Enforced, 13 traversal cases |
| Cannot execute code or shell | No such primitive exists |

**One honest gap:** template execution end-to-end against a real target is not proven.
Path validation is unit-tested; whether a stored template produces a finding on a live
host is not.
