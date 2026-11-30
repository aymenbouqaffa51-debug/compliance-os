# Release key exposure and rotation procedure

## Finding

The supplied v14 ZIP contained a root `.credential_key` file. It was a valid Fernet-format
key file, not a placeholder. It has been excluded from the v15 source tree and release
archive. The secret value is intentionally not repeated here.

## Required response

Treat the key as compromised if it was ever used by a deployed, shared, customer-facing or
otherwise persistent environment. Do not simply replace it and discard access to existing
encrypted integration credentials.

1. Restrict access to the original v14 archive and preserve it only in the incident evidence
   location under the organization's approved access controls.
2. Identify every environment that mounted or copied the key, and every credential encrypted
   with it. Record the affected tenants and the time window.
3. Provision a new unique Fernet key from the approved secret manager. Deliver it only through
   the production secret-injection mechanism; never place it in the ZIP, repository, logs or
   support ticket.
4. Use a controlled migration utility/process to decrypt existing credential ciphertext with
   the old key in memory and re-encrypt it with the new key. Do not log plaintext credentials.
   If controlled re-encryption cannot be completed safely, require affected customers to
   reconnect their integrations.
5. Rotate upstream provider secrets/tokens as appropriate. Revoke old tokens at AWS, GitHub,
   Google, Microsoft, Okta and any other connected provider.
6. Deploy with the new key and verify a representative integration can decrypt and collect.
   Confirm old key material no longer appears in any runtime, backup, build artifact or secret
   manager version that should have been retired.
7. Record approver, migration evidence, affected integrations, provider revocations and
   customer notifications in the incident record.

## v15 handling

- `.credential_key` is removed from the working tree and excluded by the release packager.
- `COMPLIANCE_SECRET_KEY` must be injected at runtime from a secret manager.
- The package scanner rejects `.credential_key`, private-key extensions and common live
  credential shapes.

This document is a response runbook. It does not establish whether a real deployed environment
used the exposed key; the operator must determine that from deployment history.
