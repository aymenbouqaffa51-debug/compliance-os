# KratoSsec 16.0.1 — Client Quick Start

This guide describes the normal customer workflow. The application must be deployed to a secured staging/production environment, configured with real provider credentials and email delivery, before using real customer records.

## 1. Sign in and select the customer workspace

1. Open the KratoSsec application URL supplied by your administrator.
2. Sign in with your verified account. If the account requires MFA, complete the second factor.
3. Select the customer workspace in the workspace selector.
4. Confirm the legal entity, sector, countries of operation and assessment scope before collecting evidence.

Never use a shared administrator account for a customer's day-to-day work. Invite named users and assign the minimum role and framework access required.

## 2. Select the framework scope

Open **Frameworks** and select the standards and legal requirements the customer is actually pursuing. The catalogue contains both scored control sets and reference-only material; reference-only entries do not create a readiness score. Review the applicability facts and document any human not-applicable decision with its rationale and sign-off.

## 3. Connect data sources

Open **Integrations**. Use the connection-health filters:

- **All sources** — the complete provider catalogue.
- **Connected** — sources connected to the selected customer workspace.
- **Needs attention** — connected sources whose latest operational state is an error.
- **Available** — supported sources not yet connected.

Select a source to review what it collects, required permissions and configuration fields. Use read-only credentials and follow the provider-specific least-privilege instructions. A catalogue entry is not proof that a live integration is operational; the source must connect and complete a collection successfully.

### Connect Internet Perimeter after domain verification

Perimeter does not use a provider API token. It requires a domain the customer has proved they control. **Verification and connection are two separate steps:**

1. In the Perimeter source panel, enter the customer's exact public hostname.
2. Request a DNS TXT ownership challenge (or the supported HTTP-file challenge).
3. Publish the exact challenge value at the displayed record name/path.
4. Select **Verify domain**.
5. After the domain is verified, return to the Integrations page. A verified, unconnected domain appears in **Verified domains ready to connect**.
6. Select **Connect to perimeter**. KratoSsec checks tenant ownership, client association, proof validity and expiry before attaching the domain to that workspace.
7. Confirm Perimeter now appears as **Connected** in the selected workspace.
8. Select **Run posture cycle** to collect public DNS, TLS, certificate and HTTP-header observations.

A successful DNS TXT verification alone does not start collection or connect the integration. The explicit connection action is required. An expired, foreign-tenant or mismatched hostname proof cannot be connected. Disconnecting the source does not delete the customer's ownership proof.

## 4. Run a posture cycle

Select **Run posture cycle** from Integrations. The monitor runs only sources connected to the selected customer. Review the run summary and each source's latest status. An unavailable source or failed collection is not a clean result. Correct the source configuration and retry.

The reverse proxy allows the monitor endpoint a longer response budget than normal workspace API requests. If a run is interrupted, inspect its run record and last-successful collection before starting a duplicate operation.

## 5. Review automated evidence and control readiness

Open **Monitors** to review check outcomes. Open **Evidence** to inspect the records created by monitoring. A monitor-generated evidence row can be expanded to inspect its redacted snapshot, check identifier, source, outcome, severity, observed/expected data, timestamp, remediation hint and SHA-256 verification state. If the digest does not verify, the snapshot is withheld and marked unverified.

Open **Controls** to see the effective readiness state and weighted score. Automated control scoring uses explicit check-to-control references scoped to the check's declared frameworks; it does not infer a score through generic transitive framework mappings.

- Decisive mapped PASS claims can contribute implementation credit when no signed human assessment exists and no mapped check is unavailable.
- A mapped FAIL creates an open control gap.
- A collector ERROR blocks pass credit; it is not a clean result and does not become a fabricated gap.
- A check without a direct, in-scope control mapping does not change that control's score.
- Controls without applicable automated coverage remain **Not assessed** for human review.

A human sign-off is never silently overwritten by automation. If a new technical observation conflicts with a signed decision, the control drawer shows an **Automated review conflict** separately from the human rationale. A reviewer must explicitly reassess and sign the control to change that decision.

## 6. Prepare an audit and share trust information

Assign control owners and due dates, resolve gaps, refresh stale evidence, complete policy approvals and review vendor/personnel items. Generate reports only after verifying the underlying control scope and evidence. Publish the Trust Center only after reviewing what information will be public and what requires NDA/access approval.

## Status semantics

- **Connected** means the source is explicitly configured for the current customer.
- **Healthy** means the latest collection succeeded.
- **Needs attention** means the source has an operational error requiring investigation.
- **Awaiting source** means the necessary integration is not connected.
- **Not assessed** means available information is insufficient for a defensible decision.
- **Not applicable** means the control is excluded only through an applicable client fact or a signed, justified human decision.

These workflows provide evidence and readiness support. They do not confer certification, legal approval or an independent audit opinion.
