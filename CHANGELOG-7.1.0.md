# KratoSsec Compliance OS 7.1.0-enterprise

Released 2026-11-24. Supersedes 7.0.1.

7.0.1 made the platform build, look like an enterprise product, and tell the
truth about billing and exports. 7.1.0 is the release that makes it **operable by
the people who actually run compliance**: the security team that has to prove who
has access, the auditor who has to ask for evidence and receive it, and the buyer
who has to be able to check you out before signing.

---

## 1. Security & Access Control Center (`/security-center`)

A new console for the four things every enterprise buyer's security questionnaire
asks about, each backed by real database rows rather than a settings page that
looks configured.

**Team & granular RBAC.** Members are listed from real `users` +
`workspace_memberships` rows, including each member's per-control, per-policy and
per-task assignment scopes. Admins can invite by email (a random token is
generated, only its SHA-256 is persisted, and the raw value is returned exactly
once), change a workspace role between `admin` / `compliance_manager` /
`auditor` / `employee`, or suspend and reactivate a member. One guard rail is
deliberate: **the last active admin cannot be demoted or suspended**, because a
tenant that locks itself out of its own configuration has no recovery path from
inside the product.

**Real MFA management.** The caller sees their genuine `totp_enabled` state. Enrolment
issues a secret and an `otpauth://` URI but does **not** enable MFA until a code is
verified. Disabling requires the current password *and* a valid code or recovery
code — and is refused while the tenant enforces MFA, so an admin cannot opt out of
a policy they are subject to. Workspace admins can turn on `enforce_mfa` on the
tenant, and the response states how many current members would be affected before
they commit.

**Active sessions, with revocation that actually revokes.** Every login now writes a
`user_sessions` row and embeds its id as the token's `sid` claim. `get_principal`
checks that row on **every authenticated request**, so revoking a session returns
401 on the next call instead of leaving a stolen token valid until it expires. The
UI shows the current session clearly, revokes one, or revokes all others. Tokens
minted by the CLI, seed scripts and tests carry no `sid` and are grandfathered, so
revocation is strict exactly where it can be.

**Scoped API keys (`ks_live_…`).** Generated with `secrets.token_urlsafe(32)`; only
the SHA-256 hash and a short display prefix are stored. The raw key is shown once at
creation and is unrecoverable afterwards, which is the property that makes a
database dump non-replayable. Scopes are `read:posture`, `write:evidence` and
`ci:ingest`; revocation is idempotent.

**Audit log explorer.** The existing SHA-256 hash-chained log is now searchable and
filterable by actor, action, object type and date range, with a **Verify hash chain**
action that runs the real `verify_tenant_chain`, a slide-over JSON payload
inspector, and CSV/JSON export routed through the 7.0.1 formula-injection
sanitiser so a stored `=cmd|' /C calc'!A0` cannot execute in the reviewer's Excel.

---

## 2. Continuous compliance workflows

**Trust Center.** The admin page is a real configurator with a preview and a queue
of inbound requests; the public portal is served without authentication and shows
only what was published. It carries live posture badges computed from genuinely
assessed frameworks, a security-controls overview, the live subprocessors
directory drawn from approved vendors, and a **Request audit package / NDA** modal
that files a real `trust_access_requests` row. A visitor never sees another
visitor's request, and an unpublished tenant gets an honest empty state rather than
invented posture numbers.

**Auditor Room & PBC tracker.** A workspace where an auditor raises
Provided-By-Client evidence requests against **specific controls** — the control id
is validated against the shipped catalogue, so a request can never point at a
control that does not exist — and moves them through `open` →
`evidence_submitted` → `in_review` → `accepted` / `needs_revision`. Each request
exposes the real evidence rows attached to its control, and the room can emit a
**SHA-256 manifest audit binder ZIP** built through the same validated archiver the
audit dossier uses (`..` and absolute member names rejected before writing).

**Evidence freshness and one-click remediation.** Freshness is computed from real
timestamps into `Fresh` / `Expiring Soon` / `Expired`, and the payload states the
**basis** per row — a stored `expires_at` is a fact, a state derived from a review
cadence (monthly/quarterly/annual) is an inference, and the API says which. Failing
monitor checks and critical CISA KEV exposures can be turned into a remediation
task in one action.

---

## 3. Catalogue expansion

The library grows from 126 entries to **185+**, adding Moroccan and MENA regulatory
depth (Bank Al-Maghrib, DGSSI, ANRT, Saudi NCA ECC, SAMA, UAE IA, Qatar NIA), cloud
and DevSecOps (CSA CCM/CAIQ, CIS Benchmarks, NIST SSDF, OWASP SAMM/MASVS, SLSA,
BSIMM), global privacy regimes (UK GDPR, Swiss nFADP, China PIPL, Japan APPI, POPIA,
India DPDPA, Singapore PDPA, Australian APPs, Quebec Law 25), financial and OT/ICS
(SWIFT CSCF, Basel III resilience, PSD2/PSR, IEC 62443 series, NERC CIP, NIS2
implementing regulation, ENISA EUCS, COBIT, ITIL 4), and AI governance (NIST AI
600-1, ISO/IEC 23894, ISO/IEC 42005, OWASP LLM Top 10 v2, OECD AI Principles, GPAI
Code of Practice).

The **Curated Assessment** vs **Reference Standard** distinction is preserved and is
not cosmetic: a curated entry ships real mapped controls and a readiness figure; a
reference-only entry ships authoritative metadata and renders
"Informational Reference · No Assessment Controls" instead of a fabricated `0%`.

---

## 4. Interface

The sidebar regroups into five scannable sections — `COMMAND`, `COMPLIANCE`,
`TRUST & AUDIT`, `ATTACK SURFACE`, `SECURITY & ADMIN` — and gains `/auditor-room`
and `/security-center`. New shared primitives (a 520px `SlideOver`, the existing
`DataTable`/`StatusBadge`) are applied across the new surfaces so table density,
status semantics, drawer behaviour and toast feedback match the rest of the
product. Every screen carries skeleton loading, a purposeful empty state for a
brand-new workspace, `tabular-nums` on counts and dates, and WCAG 2.2 AA keyboard
and dialog behaviour.

---

## 5. Schema

One migration, `f1a2b3c4d5e6`, adds `api_keys`, `user_sessions`,
`trust_access_requests`, `pbc_requests` and `tenants.enforce_mfa`. It is additive and
reversible — `downgrade` drops all five without touching tenants, users,
subscriptions or the audit chain. Enum-ish columns carry CHECK constraints as well
as `Literal` validation: the router protects the HTTP surface, the constraint stops
a seed script writing `status='revoekd'`, a row that would silently never match its
revocation filter. `enforce_mfa` defaults to **false**, because defaulting it true
would lock every existing member out on upgrade.

---

## 6. Configuration added

No new required variables. `STRIPE_LIVE_READY` from 7.0.1 still gates real checkout.

## Upgrade notes

- Run `alembic upgrade head` from `backend/` to create the five new tables.
- Existing sessions are unaffected: tokens without a `sid` claim keep working and are
  simply not revocable. Users who want revocation control should sign in again.
- `enforce_mfa` starts `false`. Enabling it states how many members lack MFA first.

## Verification

Gates are recorded in the release report shipped beside the archive.
