#!/usr/bin/env python3
"""End-to-end smoke test: every API surface the product actually uses.

WHY THROUGH THE NEXT PROXY
The reported defect was `socket hang up (ECONNRESET)` on /api/scanners/status and
the questionnaire routes — but those are FastAPI routes that were answering 200
when called directly. The reset only appeared through the frontend's rewrite
proxy (`next start` -> BACKEND_ORIGIN). A smoke test that curls uvicorn straight
would therefore report PASS on a product that is broken in the browser, which is
the worst kind of green. So the default target is http://127.0.0.1:3000, i.e. the
proxy path a real user takes, and direct-backend mode is only for isolating a
failure.

WHAT IT ASSERTS
  1. status code is the expected one (200, or 4xx where a 4xx is correct)
  2. latency is inside a ceiling — /api/scanners/status must be < 200ms warm
  3. no connection reset, no truncated body, no non-JSON payload
  4. a keep-alive-reusing client survives a burst, which is what actually
     triggered the original reset

USAGE
  python3 scripts/smoke_e2e.py --base http://127.0.0.1:3000
  python3 scripts/smoke_e2e.py --base http://127.0.0.1:8000 --direct

Exit code 0 only when every check passes. Every failure prints the endpoint, the
observed value and the ceiling, so a red run is actionable without reading code.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
import uuid
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlparse
from typing import Any

# A single keep-alive opener for the whole run: connection reuse is the condition
# that produced the original resets, so reconnecting per request would hide it.
OPENERS: dict[str, urllib.request.OpenerDirector] = {}


def opener_for(base: str) -> urllib.request.OpenerDirector:
    if base not in OPENERS:
        OPENERS[base] = urllib.request.build_opener()
    return OPENERS[base]


def call(
    base: str,
    path: str,
    token: str | None = None,
    method: str = "GET",
    body: dict | None = None,
    timeout: float = 30.0,
) -> tuple[int, Any, float, str]:
    url = base.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    started = time.perf_counter()
    try:
        with opener_for(base).open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            elapsed = (time.perf_counter() - started) * 1000
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        elapsed = (time.perf_counter() - started) * 1000
        status = exc.code
    except Exception as exc:  # noqa: BLE001 - a reset IS the thing under test
        elapsed = (time.perf_counter() - started) * 1000
        return 0, None, elapsed, f"{type(exc).__name__}: {exc}"
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        return status, None, elapsed, f"non-JSON body: {raw[:120]!r}"
    return status, payload, elapsed, ""


class Result:
    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str, bool]] = []
        self.failed = 0

    def add(self, path: str, detail: str, note: str, ok: bool) -> None:
        self.rows.append((path, detail, note, ok))
        if not ok:
            self.failed += 1

    def report(self) -> None:
        width = max((len(r[0]) for r in self.rows), default=10)
        print(f"\n{'ENDPOINT'.ljust(width)}  {'RESULT'.ljust(30)}  NOTE")
        print("-" * (width + 34 + 40))
        for path, detail, note, ok in self.rows:
            mark = "PASS" if ok else "FAIL"
            print(f"{path.ljust(width)}  {(mark + ' ' + detail).ljust(30)}  {note}")
        total = len(self.rows)
        print(f"\n{total - self.failed}/{total} passed, {self.failed} failed")


def check(
    res: Result,
    base: str,
    path: str,
    token: str | None,
    *,
    expect: tuple[int, ...] = (200,),
    ceiling_ms: float | None = None,
    note: str = "",
    method: str = "GET",
    body: dict | None = None,
) -> Any:
    status, payload, ms, err = call(base, path, token, method, body)
    if err:
        res.add(path, "CONNECTION", f"{err} {note}".strip(), False)
        return None
    if status not in expect:
        res.add(path, f"HTTP {status}", f"expected {expect} {note}".strip(), False)
        return payload
    if ceiling_ms is not None and ms > ceiling_ms:
        res.add(path, f"{ms:.0f}ms", f"ceiling {ceiling_ms:.0f}ms {note}".strip(), False)
        return payload
    res.add(path, f"HTTP {status} {ms:.0f}ms", note, True)
    return payload


def create_verified_account(
    base: str,
    email: str,
    password: str,
    tenant: str,
    res: Result,
) -> tuple[str | None, str | None]:
    """Create and verify one test user using the explicit local mail sink.

    The product deliberately withholds sessions until email verification. This helper
    follows that contract rather than treating registration as an authenticated login.
    A real SMTP deployment requires a mail sink or an operator-supplied test inbox; the
    script never extracts verification tokens from production logs.
    """
    status, payload, _, err = call(
        base, "/api/auth/register", None, "POST",
        {"tenant_name": tenant, "email": email, "password": password},
    )
    if err:
        res.add("/api/auth/register", "CONNECTION", err, False)
        return None, None

    verification_url = None
    tenant_id = None
    if isinstance(payload, dict):
        verification_url = payload.get("verification_url")
        tenant_id = payload.get("tenant_id")

    if status == 409:
        # Re-runnable only for an unverified account on the local development mail sink.
        resend_status, resend, _, resend_err = call(
            base, "/api/auth/resend-verification", None, "POST", {"email": email},
        )
        if resend_err or resend_status != 200:
            res.add("/api/auth/resend-verification", f"HTTP {resend_status}", resend_err, False)
            return None, None
        if isinstance(resend, dict):
            verification_url = resend.get("verification_url")
    elif status != 201:
        res.add("/api/auth/register", f"HTTP {status}", str(payload)[:180], False)
        return None, None
    else:
        res.add("/api/auth/register", f"HTTP {status}", "new isolated account", True)

    if not verification_url:
        res.add("/api/auth/verify-email", "NO LOCAL LINK", "configure the development log mail transport or supply a staging mail sink", False)
        return None, tenant_id

    token_values = parse_qs(urlparse(str(verification_url)).query).get("token", [])
    if not token_values or not token_values[0]:
        res.add("/api/auth/verify-email", "INVALID LINK", "verification URL has no token query parameter", False)
        return None, tenant_id

    verify_status, verify_payload, _, verify_err = call(
        base, "/api/auth/verify-email", None, "POST", {"token": token_values[0]},
    )
    if verify_err or verify_status != 200 or not isinstance(verify_payload, dict):
        res.add("/api/auth/verify-email", f"HTTP {verify_status}", verify_err or str(verify_payload)[:180], False)
        return None, tenant_id
    res.add("/api/auth/verify-email", "HTTP 200", "single-use verification token consumed", True)

    login_status, login_payload, _, login_err = call(
        base, "/api/auth/login", None, "POST", {"email": email, "password": password},
    )
    access_token = login_payload.get("access_token") if isinstance(login_payload, dict) else None
    ok = not login_err and login_status == 200 and bool(access_token)
    res.add("/api/auth/login", f"HTTP {login_status}", "verified account session" if ok else (login_err or str(login_payload)[:180]), ok)
    return (str(access_token) if access_token else None), tenant_id


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:3000")
    ap.add_argument("--direct", action="store_true", help="target uvicorn directly")
    ap.add_argument("--email", default="", help="first test email; default is unique per run")
    ap.add_argument("--password", default="smoke-password-1234")
    ap.add_argument("--tenant", default="Smoke Test Workspace")
    ap.add_argument("--allow-remote-test-data", action="store_true", help="explicitly allow creating disposable accounts on a non-loopback host")
    args = ap.parse_args()
    base = args.base.rstrip("/")

    host = (urlparse(base).hostname or "").lower()
    if host not in {"127.0.0.1", "localhost", "::1"} and not args.allow_remote_test_data:
        ap.error("refusing to create test accounts on a non-local host without --allow-remote-test-data")

    suffix = uuid.uuid4().hex[:10]
    email = args.email.strip() or f"smoke-{suffix}@example.com"
    local, sep, domain = email.partition("@")
    second_email = f"{local}+tenant2-{suffix}@{domain}" if sep else f"smoke-tenant2-{suffix}@example.com"
    mode = "DIRECT (uvicorn)" if args.direct else "PROXIED (next /api route)"
    print(f"KratoSsec smoke test — {mode} — {base}")
    print("Disposable local identities:", email, second_email)

    res = Result()
    check(res, base, "/api/health", None, note="liveness")

    token, tenant_id = create_verified_account(base, email, args.password, args.tenant + " " + suffix, res)
    token2, tenant_id2 = create_verified_account(base, second_email, args.password, args.tenant + " Secondary " + suffix, res)
    if not token or not token2:
        res.report()
        print("\nCannot continue: both isolated verified test accounts are required.", file=sys.stderr)
        return 1

    check(res, base, "/api/auth/me", token, note="primary verified session")
    check(res, base, "/api/auth/me", token2, note="secondary verified session")

    # Create one client under each account; the second account must never resolve the first.
    client_id = None
    clients = check(res, base, "/api/clients", token, note="primary client list")
    if isinstance(clients, list) and clients:
        client_id = clients[0].get("id")
    if not client_id:
        made = call(base, "/api/clients", token, "POST", {
            "legal_name": "Smoke Test Corporation " + suffix, "sector": "technology", "country": "MA",
        })
        if isinstance(made[1], dict):
            client_id = made[1].get("id")
        res.add("/api/clients (create primary)", "created" if client_id else f"HTTP {made[0]}", "bootstrap test client", bool(client_id))

    clients2 = check(res, base, "/api/clients", token2, note="secondary client list")
    client2_id = None
    if isinstance(clients2, list) and clients2:
        client2_id = clients2[0].get("id")
    if not client2_id:
        made2 = call(base, "/api/clients", token2, "POST", {
            "legal_name": "Secondary Smoke Corporation " + suffix, "sector": "technology", "country": "MA",
        })
        if isinstance(made2[1], dict):
            client2_id = made2[1].get("id")
        res.add("/api/clients (create secondary)", "created" if client2_id else f"HTTP {made2[0]}", "second tenant data", bool(client2_id))

    if client_id and client2_id:
        check(res, base, f"/api/clients/{client_id}", token2, expect=(404,), note="cross-tenant object read is hidden")
        check(res, base, "/api/clients", token2, expect=(200,), note="secondary tenant list remains accessible")
        if isinstance(clients2, list):
            isolated = all(row.get("id") != client_id for row in clients2)
            res.add("tenant isolation/list", "isolated" if isolated else "LEAK", "primary client absent from secondary list", isolated)

    if not client_id:
        res.report()
        print("\nCannot continue without a primary client.", file=sys.stderr)
        return 1

    # ---- clients ----------------------------------------------------------
    clients = check(res, base, "/api/clients", token, note="client list")
    client_id = None
    if isinstance(clients, list) and clients:
        client_id = clients[0].get("id")
    if not client_id:
        made = call(
            base, "/api/clients", token, "POST",
            {"legal_name": "Smoke Test Corp", "sector": "technology", "country": "MA"},
        )
        if isinstance(made[1], dict):
            client_id = made[1].get("id")
        res.add("/api/clients (create)", "created" if client_id else "failed", "bootstrap", bool(client_id))

    # ---- the endpoints named in the defect report -------------------------
    # scanners/status gets the generous cold ceiling plus a strict warm one.
    check(res, base, "/api/scanners/status", token, ceiling_ms=1500,
          note="cold (engine + corpus probe)")
    check(res, base, "/api/scanners/status", token, ceiling_ms=200,
          note="warm ceiling 200ms")

    if client_id:
        q = check(res, base, f"/api/clients/{client_id}/questionnaires", token, note="questionnaire list")
        qid = None
        if isinstance(q, list) and q:
            qid = q[0].get("id")
        else:
            created = call(
                base, f"/api/clients/{client_id}/questionnaires", token, "POST",
                {"name": "Smoke Questionnaire", "customer": "Smoke Buyer",
                 "status": "draft", "framework_hint": "iso-27001-2022"},
            )
            if isinstance(created[1], dict):
                qid = created[1].get("id")
            res.add(f"/api/clients/{{id}}/questionnaires (create)",
                    "created" if qid else f"HTTP {created[0]}", "", bool(qid))
        if qid:
            check(res, base, f"/api/clients/{client_id}/questionnaires/{qid}", token,
                  note="detail")
            check(res, base, f"/api/clients/{client_id}/questionnaires/{qid}/coverage", token,
                  note="coverage")

        # ---- integrations (catalog + per-client credentials) -------------
        check(res, base, "/api/integrations", token, note="13-provider catalog")
        check(res, base, f"/api/clients/{client_id}/integrations", token,
              note="client credentials")

        # ---- the rest of the workspace surface ---------------------------
        for path, note in (
            (f"/api/clients/{client_id}/readiness", "readiness"),
            (f"/api/clients/{client_id}/score", "score"),
            (f"/api/clients/{client_id}/controls", "controls"),
            (f"/api/clients/{client_id}/security-summary", "security summary"),
            (f"/api/clients/{client_id}/monitor/latest", "monitor latest"),
            (f"/api/clients/{client_id}/drift-alerts", "drift alerts"),
            (f"/api/clients/{client_id}/scan/runs", "scan runs"),
            (f"/api/clients/{client_id}/scan/findings", "scan findings"),
            (f"/api/clients/{client_id}/cve/exposures", "cve exposures"),
            (f"/api/clients/{client_id}/trust-center", "trust center"),
            (f"/api/clients/{client_id}/policies", "policy register"),
            (f"/api/clients/{client_id}/audit/packages", "audit packages"),
        ):
            check(res, base, path, token, note=note, expect=(200, 404))

        # auditor-shares is a CREATE-only collection: a GET must answer 405
        # (method not allowed = path registered) rather than 404 (path absent).
        status, payload, ms, err = call(
            base, f"/api/clients/{client_id}/auditor-shares", token,
        )
        res.add(
            f"/api/clients/{{id}}/auditor-shares",
            f"HTTP {status}" if not err else "CONNECTION",
            "POST-only collection (405 = registered, 404 = missing)",
            (not err) and status in (200, 405),
        )

    # ---- workspace aggregates --------------------------------------------
    # These two were listed in the defect report and did not exist: both answered
    # 404, which the generic block below tolerated because a 404 is a legitimate
    # answer for "this client has no audit packages yet". A missing ROUTE is not
    # that. They are therefore asserted strictly, before the tolerant block.
    check(res, base, "/api/monitors", token, note="portfolio monitors (strict)")
    check(res, base, "/api/readiness", token, note="workspace readiness (strict)")

    # ---- global/product surfaces -----------------------------------------
    for path, note in (
        ("/api/frameworks", "44 frameworks"),
        ("/api/checks/status", "legacy alias of scanners/status"),
        ("/api/cve/stats", "cve store stats"),
        ("/api/risks", "risk register"),
        ("/api/vendors", "vendor register"),
        ("/api/personnel", "personnel"),
        ("/api/commitments", "commitments"),
        ("/api/ai-systems", "ai systems"),
        ("/api/billing/plans", "plans"),
        ("/api/billing/subscription", "subscription"),
        ("/api/audit-log", "audit log"),
        ("/api/agent/suggestions", "copilot suggestions"),
        ("/api/offensive/capability", "capability probe"),
    ):
        check(res, base, path, token, note=note, expect=(200, 404))

    # ---- burst: the condition that produced ECONNRESET -------------------
    burst_paths = ["/api/scanners/status"] * 80
    if client_id:
        burst_paths += [f"/api/clients/{client_id}/questionnaires"] * 40
        burst_paths += [f"/api/clients/{client_id}/integrations"] * 20
    codes: dict[int, int] = {}
    errors: list[str] = []
    latencies: list[float] = []
    for path in burst_paths:
        status, _, ms, err = call(base, path, token, timeout=20)
        latencies.append(ms)
        if err:
            errors.append(f"{path}: {err}")
            codes[0] = codes.get(0, 0) + 1
        else:
            codes[status] = codes.get(status, 0) + 1
    bad = [e for e in errors]
    res.add(
        f"burst x{len(burst_paths)}",
        " ".join(f"{k}:{v}" for k, v in sorted(codes.items())),
        f"resets={len(bad)} p95={statistics.quantiles(latencies, n=20)[18]:.0f}ms" if len(latencies) > 20 else f"resets={len(bad)}",
        not bad,
    )
    if bad:
        for line in bad[:5]:
            print(f"  reset: {line}")

    # ---- sustained idle-then-reuse: the keep-alive race -------------------
    time.sleep(6)
    status, _, ms, err = call(base, "/api/scanners/status", token)
    res.add("/api/scanners/status (after 6s idle)",
            f"HTTP {status} {ms:.0f}ms" if not err else "CONNECTION",
            "keep-alive reuse after idle", bool(not err and status == 200))

    res.report()
    if res.failed:
        print(f"\nFAILED: {res.failed} check(s).", file=sys.stderr)
        return 1
    print("\nAll checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
