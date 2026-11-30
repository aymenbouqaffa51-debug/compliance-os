# KratoSsec 16.1.2 — Client Quickstart

Everything a first customer needs, in the order they need it. No developer required.

## 1. Create the workspace

Open your KratoSsec URL and choose **Create a workspace**.

1. **Your details** — name, work email, role, password (10+ characters, a letter and a number).
2. **Organisation** — legal company name, workspace name, company size, country, optional mobile.
   Pick the frameworks you are pursuing. Only frameworks with a real control set are listed.
3. **Verify** — open the confirmation link sent to your address.

> If the address already has a workspace, sign-in tells you so and offers **Create this workspace**
> or **Reset password** — it does not leave you guessing.

## 2. Protect the account

Go to **Account → Two-factor**.

1. Press **Add two-factor**.
2. Scan the QR with any authenticator app (Google Authenticator, 1Password, Authy).
3. Enter the 6-digit code.
4. **Save the ten recovery codes now.** Only salted hashes are stored, so they are shown once.
   Each works once; they are how you get back in if the phone is lost.

Enrolling a phone number for SMS later requires your password plus a current code, so a stolen
session cannot quietly point your second factor somewhere else.

## 3. Prove you own the domain

This is the first task that unlocks everything else. It is on **Overview → Setup,
Step 1**, already open, and also at the top of **Integrations**.

1. Enter the domain, e.g. `styxsec.tech` (apex only — no `https://`, no path).
2. Press **Generate record**. You get three values, each with its own **Copy** button:
   - **Record type** `TXT`
   - **Host** `_kratossec-challenge.styxsec.tech`
   - **Value** `kratossec-verify-…`
3. Add that TXT record at your DNS provider. Cloudflare and Route 53 publish instantly; most
   others take under a minute.
4. Press **Verify domain**. The status changes from *Pending DNS propagation* to **Verified** and
   shows the expiry date (proof is valid for about 90 days).
5. Press **Connect to perimeter** — right next to Verify. The domain becomes the scan target.

Publishing the record does **not** start a scan. Scanning needs one explicit action, so nobody
is ever scanned by surprise.

## 4. Connect a source

**Integrations → Connect a source.**

- **Internet Perimeter** — needs only the verified domain above. No credentials.
- **GitHub** — a personal access token. Scope it to the org you name; connection is tested before
  it is reported as connected.
- **Cloud (AWS / GCP / Azure)** — a read-only key or role.
- **Identity (Google Workspace, Okta, Entra)** — a read-only admin credential.

A source shows **Connected** only after a real authenticated call succeeded. A failed collector
reports an error and a reconnect prompt, never a green badge over empty rows.

## 5. Run the first posture cycle

**Monitors → Run checks.** This collects from every connected source and stores an observation per
check. It is read-only.

Expect three outcomes per check: **PASS**, **FAIL**, or **Not applicable** (the source did not
report the fact). *Not applicable is not a pass.*

## 6. Turn observations into control state

**Controls → Sync to controls** (the button also appears on Monitors).

This maps automated observations onto the controls they actually evidence. A host-level header
finding does not "prove" a governance control, so mapping is explicit rather than transitive.

## 7. Assess what a machine cannot

For each control you own:

- Read the evidence beside it.
- Set **Implemented / Partial / Gap** and add a rationale.
- **Sign off.** Your name and timestamp are recorded.

A signed control earns credit only while no open **critical or high** finding contradicts it. If one
does, the score shows the control as a gap while your signed assessment stays visible — the number
and the evidence never disagree.

Re-running *Sync to controls* never overwrites your sign-off.

## 8. Read the score honestly

**Overview** and **Readiness** show:

- **Overall readiness** — weighted percentage across your applicable controls.
- **Per framework** — ISO 27001, Loi 09-08, Loi 05-20, OWASP ASVS…
- **Not assessed** — controls with no human sign-off and no decisive automated evidence. They count
  at zero credit, so a fresh workspace starts low and rises as you work. That is deliberate.

A framework with nothing assessed shows **—**, not a misleading `0%`.

## 9. Evidence

**Evidence** holds two kinds:

- **Automated snapshots** — SHA-256 hashed at capture, so tampering is detectable.
- **Manual uploads** — PDF, PNG, JPEG, WebP up to 2 MB per file; the type is checked from the file
  contents, not its extension.

Link evidence to the control it supports. The auditor report lists what is linked and what is not.

## 10. Share with a buyer or an auditor

- **Trust Center** — publish a page with your posture, framework coverage and gated documents
  (SOC 2 report, security assessment summary). A visitor requests access, accepts the NDA, an admin approves,
  and only then can they download. Approval expires.
- **Auditor Room** — a scoped, read-only, time-limited link for an external auditor.
- **Reports** — one-click audit package with a SHA-256 manifest.

## 11. Billing (Morocco)

**Billing** is built for Moroccan B2B: prices in **MAD**, **TVA 20%**, and **ICE / RC / IF** on the
proforma. Payment is by bank transfer — finance verifies the transfer, then the invoice is marked
paid. An indicative EUR figure is shown for reference only.

## 12. Languages

Switch **EN / FR / AR** in the header. Arabic is fully mirrored right-to-left. Workspace body copy
is partially translated; the app shows a coverage banner rather than pretending otherwise.

---

## The five-minute version

1. Register → verify email
2. Account → add two-factor, save recovery codes
3. Overview Step 1 → enter domain → copy the TXT record → publish → **Verify** → **Connect**
4. Integrations → connect one more source
5. Monitors → **Run checks**
6. Controls → **Sync to controls** → sign off a few controls
7. Read your score

If a step is blocked, the checklist says which prerequisite is missing and links to it.
