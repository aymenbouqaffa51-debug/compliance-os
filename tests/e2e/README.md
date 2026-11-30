# First-client E2E

Run against a disposable staging deployment only:

```bash
export KRATOSSEC_BASE_URL=https://staging.example.ma
export KRATOSSEC_E2E_EMAIL=unique-test-mailbox@example.test
export KRATOSSEC_E2E_PASSWORD='...'
export KRATOSSEC_E2E_COMPANY='KratoSsec E2E Test SARL'
export KRATOSSEC_E2E_MAILPIT_URL=http://127.0.0.1:8025
export KRATOSSEC_E2E_SCAN_HOST=e2e-owned-domain.example.test
export KRATOSSEC_E2E_ALLOW_ACTIVE_SCAN=I_OWN_THIS_TARGET_AND_HAVE_WRITTEN_AUTHORIZATION
python scripts/e2e_first_client_v16.py --preflight
python scripts/e2e_first_client_v16.py --headed --pause-for-manual-authorization
```

The email must be fresh. The headed run pauses after signup, email verification, login,
workspace creation and evidence upload so the operator can use the same browser to add the
test-owned host at `/security`, publish the DNS TXT/HTTP proof, then record the exact scope
at `/security-testing`. After Enter, the script re-reads the backend asset and authorization
records; it scans only if both gates are confirmed for the exact host. It never bypasses
ownership, SSRF or authorization checks. It then publishes a Trust Center page and verifies
the public projection. Use a staging database and remove the disposable tenant/evidence
after capturing acceptance.

The current source-build environment has no running staging app, database, SMTP mailbox or
client-authorized scan host, so the journey has not been executed here.
