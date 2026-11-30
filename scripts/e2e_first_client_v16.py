#!/usr/bin/env python3
"""First-client browser acceptance journey for KratoSsec v16.

This deliberately requires a disposable STAGING tenant and, for active scanning, an
already verified asset plus a previously recorded written scan authorization. It will
never create authorization or scan a host merely because an environment variable names it.

Required environment:
  KRATOSSEC_BASE_URL                 e.g. https://staging.kratossec.ma
  KRATOSSEC_E2E_EMAIL                fresh test mailbox
  KRATOSSEC_E2E_PASSWORD             >=10 chars
  KRATOSSEC_E2E_COMPANY              test legal entity name
  KRATOSSEC_E2E_SCAN_HOST            pre-verified host in the new workspace

Verification delivery: set KRATOSSEC_E2E_VERIFICATION_URL or
  KRATOSSEC_E2E_MAILPIT_URL (Mailpit API base URL, e.g. http://127.0.0.1:8025).

Active scan gate:
  KRATOSSEC_E2E_ALLOW_ACTIVE_SCAN=I_OWN_THIS_TARGET_AND_HAVE_WRITTEN_AUTHORIZATION
The script also checks the backend asset registry and authorization record before scan.
It does not issue authorization, perform DNS verification, or bypass ownership checks.

Run:
  python scripts/e2e_first_client_v16.py --preflight
  python scripts/e2e_first_client_v16.py --headed --pause-for-manual-authorization
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from playwright.sync_api import Browser, BrowserContext, Page, TimeoutError as PlaywrightTimeout, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
MAILPIT_URL = (os.environ.get("KRATOSSEC_E2E_MAILPIT_URL") or "").rstrip("/")
ACTIVE_SCAN_ACK = "I_OWN_THIS_TARGET_AND_HAVE_WRITTEN_AUTHORIZATION"


def required_env(name: str) -> str:
    value = (os.environ.get(name) or "").strip()
    if not value:
        raise RuntimeError("missing required environment variable: " + name)
    return value


def request_json(url: str, *, headers: dict[str, str] | None = None, timeout: int = 20) -> Any:
    req = urllib.request.Request(url, headers=headers or {"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    return payload


def mailpit_verification_link(email: str, deadline_seconds: int = 180) -> str:
    if not MAILPIT_URL:
        raise RuntimeError(
            "SMTP verification URL was not returned by the backend. Configure "
            "KRATOSSEC_E2E_VERIFICATION_URL or KRATOSSEC_E2E_MAILPIT_URL; production "
            "mail is not bypassed by this test."
        )
    deadline = time.time() + deadline_seconds
    while time.time() < deadline:
        try:
            response = request_json(MAILPIT_URL + "/api/v1/messages?limit=50")
            messages = response.get("messages") or []
            for message in messages:
                recipients = " ".join(str(x) for x in (message.get("To") or []))
                recipients += " " + str(message.get("ToFull") or "")
                if email.lower() not in recipients.lower():
                    continue
                message_id = str(message.get("ID") or message.get("Id") or "")
                if not message_id:
                    continue
                detail = request_json(MAILPIT_URL + "/api/v1/message/" + urllib.parse.quote(message_id, safe=""))
                body = "\n".join(str(detail.get(key) or "") for key in ("Text", "HTML", "text", "html", "Snippet"))
                links = re.findall(r"https?://[^\s\"'<>]+/verify-email\?token=[^\s\"'<>]+", body)
                if links:
                    return links[0].rstrip(".,)")
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError):
            pass
        time.sleep(2)
    raise RuntimeError("verification email did not arrive in Mailpit within the configured window")


def expect_ok(response, label: str) -> dict[str, Any]:
    body = response.json()
    if not response.ok:
        raise RuntimeError(f"{label} failed: HTTP {response.status} {body}")
    if not isinstance(body, dict):
        raise RuntimeError(f"{label} returned unexpected JSON: {body!r}")
    return body


def preflight() -> None:
    required_env("KRATOSSEC_BASE_URL")
    required_env("KRATOSSEC_E2E_EMAIL")
    required_env("KRATOSSEC_E2E_PASSWORD")
    required_env("KRATOSSEC_E2E_COMPANY")
    parsed = urlparse(required_env("KRATOSSEC_BASE_URL"))
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise RuntimeError("KRATOSSEC_BASE_URL must be an absolute HTTP(S) URL")
    password = os.environ["KRATOSSEC_E2E_PASSWORD"]
    if len(password) < 10 or not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        raise RuntimeError("KRATOSSEC_E2E_PASSWORD must satisfy the signup password policy")
    email = os.environ["KRATOSSEC_E2E_EMAIL"]
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise RuntimeError("KRATOSSEC_E2E_EMAIL is not a valid mailbox address")
    if not os.environ.get("KRATOSSEC_E2E_VERIFICATION_URL") and not MAILPIT_URL:
        print("NOTE: set a verification URL or Mailpit API to finish email confirmation")
    if not os.environ.get("KRATOSSEC_E2E_SCAN_HOST"):
        print("NOTE: active scan stage will be BLOCKED until a pre-verified test host is configured")
    print("PREFLIGHT PASS: URL, test identity and signup password policy are valid")


def assert_page_loaded(page: Page, path: str, title_fragment: str) -> None:
    page.goto(urljoin(required_env("KRATOSSEC_BASE_URL") + "/", path.lstrip("/")), wait_until="domcontentloaded")
    page.get_by_text(re.compile(re.escape(title_fragment), re.I)).first.wait_for(timeout=20_000)


def browser_api(page: Page, method: str, path: str, *, json_body: dict[str, Any] | None = None, file_name: str | None = None, file_text: str = "", timeout_ms: int = 30_000) -> Any:
    """Send through the browser's same-origin proxy so cookies/proxy route are in play.

    `timeout_ms` is retained as a documented stage budget; page.evaluate awaits the
    fetch promise directly and does not accept a per-call timeout in Playwright Python.
    """
    _ = timeout_ms
    body = page.evaluate(
        """async ({method, path, jsonBody, fileName, fileText, timeoutMs}) => {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), timeoutMs);
          try {
            let init = {method, credentials: 'same-origin', headers: {Accept: 'application/json'}, signal: controller.signal};
            if (fileName) {
              const data = new FormData();
              data.set('file', new File([fileText], fileName, {type: 'text/plain'}));
              data.set('kind', 'artifact');
              data.set('summary', 'First-client E2E evidence upload');
              init.body = data;
            } else if (jsonBody) {
              init.headers['Content-Type'] = 'application/json';
              init.body = JSON.stringify(jsonBody);
            }
            const response = await fetch(path, init);
            const text = await response.text();
            let payload;
            try { payload = text ? JSON.parse(text) : {}; } catch { payload = {raw: text}; }
            return {ok: response.ok, status: response.status, payload};
          } finally {
            clearTimeout(timer);
          }
        }""",
        {"method": method, "path": path, "jsonBody": json_body, "fileName": file_name, "fileText": file_text, "timeoutMs": timeout_ms},
    )
    if not body["ok"]:
        raise RuntimeError(f"browser API {method} {path} failed: HTTP {body['status']} {body['payload']}")
    if isinstance(body["payload"], (dict, list)):
        return body["payload"]
    raise RuntimeError(f"browser API {method} {path} returned unexpected payload")


def run(browser: Browser, *, pause_for_manual_authorization: bool = False) -> dict[str, Any]:
    base = required_env("KRATOSSEC_BASE_URL").rstrip("/") + "/"
    email = required_env("KRATOSSEC_E2E_EMAIL").strip().lower()
    password = required_env("KRATOSSEC_E2E_PASSWORD")
    company = required_env("KRATOSSEC_E2E_COMPANY")
    results: dict[str, Any] = {"base_url": base.rstrip("/"), "email": email, "stages": {}}
    context = browser.new_context(locale="en-GB", timezone_id="Africa/Casablanca", viewport={"width": 1440, "height": 960})
    page = context.new_page()
    responses: list[tuple[str, int]] = []
    page.on("response", lambda response: responses.append((response.url, response.status)) if "/api/" in response.url else None)

    try:
        # 1. Registration UI: create a fresh first-client workspace using a real curated framework.
        page.goto(urljoin(base, "register"), wait_until="domcontentloaded")
        page.get_by_label(re.compile("first name", re.I)).fill("KratoSsec")
        page.get_by_label(re.compile("last name", re.I)).fill("E2E Operator")
        page.get_by_label(re.compile("work email", re.I)).fill(email)
        page.get_by_label(re.compile("your role", re.I)).select_option("founder")
        page.get_by_label(re.compile("password", re.I)).fill(password)
        page.get_by_role("button", name=re.compile("continue", re.I)).click()
        page.get_by_label(re.compile("legal company name", re.I)).fill(company)
        page.get_by_label(re.compile("workspace name", re.I)).fill(company + " Security Workspace")
        page.get_by_label(re.compile("company size", re.I)).select_option("1-10")
        page.get_by_label(re.compile("country / jurisdiction", re.I)).select_option("MA")
        framework_label = page.get_by_text(re.compile("Loi 09-08", re.I)).first
        framework_label.wait_for(timeout=20_000)
        framework_label.click()
        with page.expect_response(lambda r: "/api/auth/register" in r.url and r.request.method == "POST") as response_info:
            page.get_by_role("button", name=re.compile("create account", re.I)).click()
        register_response = response_info.value
        if not register_response.ok:
            raise RuntimeError(f"registration failed: {register_response.status} {register_response.text()}")
        registration = register_response.json()
        results["stages"]["register"] = {"status": register_response.status, "tenant_id": registration.get("tenant_id"), "email_delivered": registration.get("email_delivered")}
        page.get_by_text(re.compile("Account created", re.I)).wait_for(timeout=15_000)

        # 2. Email verification: only a real returned link or test mailbox message is accepted.
        verification_url = (os.environ.get("KRATOSSEC_E2E_VERIFICATION_URL") or registration.get("verification_url") or "").strip()
        if not verification_url:
            verification_url = mailpit_verification_link(email)
        verification_url = urljoin(base, verification_url)
        if urlparse(verification_url).netloc != urlparse(base).netloc:
            raise RuntimeError("verification link origin differs from the configured staging origin")
        page.goto(verification_url, wait_until="domcontentloaded")
        page.get_by_role("heading", name=re.compile("Address confirmed", re.I)).wait_for(timeout=30_000)
        # Verification is expected to issue the same HttpOnly session cookie as login.
        # Inspect the browser cookie jar rather than racing the page's automatic dashboard
        # redirect with a fetch from the verification screen.
        session_cookie = next((c for c in context.cookies(base) if c.get("name") == "kratos_session"), None)
        if not session_cookie or not session_cookie.get("httpOnly"):
            raise RuntimeError("email verification did not issue the expected HttpOnly kratos_session cookie")
        results["stages"]["verify_email"] = {"confirmed": True, "http_only_session_cookie": True}

        # 3. Clear the verification session and test the interactive login screen.
        context.clear_cookies()
        page.goto(urljoin(base, "login"), wait_until="domcontentloaded")
        page.get_by_label(re.compile("work email", re.I)).fill(email)
        page.get_by_label(re.compile("password", re.I)).fill(password)
        with page.expect_response(lambda r: "/api/auth/login" in r.url and r.request.method == "POST") as login_info:
            page.get_by_role("button", name=re.compile("sign in", re.I)).click()
        login_response = login_info.value
        if not login_response.ok:
            raise RuntimeError(f"login failed: {login_response.status} {login_response.text()}")
        page.wait_for_url(re.compile(r".*/dashboard(?:\?.*)?$"), timeout=30_000)
        me = browser_api(page, "GET", "/api/auth/me")
        results["stages"]["login"] = {"status": login_response.status, "authenticated": bool(me.get("id")), "role": me.get("role")}

        # 4. Workspace and real scores: select the first server-created client.
        clients_response = browser_api(page, "GET", "/api/clients")
        # The API contract is a raw list in this release; accept an envelope for
        # forward-compatible staging deployments without making a second request.
        clients = clients_response if isinstance(clients_response, list) else (clients_response.get("items", []) if isinstance(clients_response, dict) else [])
        if not clients:
            raise RuntimeError("registration succeeded but no initial workspace was provisioned")
        client = clients[0]
        client_id = str(client.get("id") or "")
        if not client_id:
            raise RuntimeError("workspace API returned a row without id")
        readiness = browser_api(page, "GET", f"/api/clients/{client_id}/readiness")
        results["stages"]["workspace"] = {"client_id": client_id, "readiness_available": bool(readiness.get("score_available")), "overall_pct": readiness.get("overall_pct"), "frameworks": len(readiness.get("frameworks") or [])}
        page.goto(urljoin(base, "dashboard"), wait_until="domcontentloaded")
        page.locator("main").wait_for(timeout=20_000)

        # 5. Upload evidence through the same-origin browser API. Verify the backend hash exists.
        upload = browser_api(
            page, "POST", f"/api/clients/{client_id}/evidence/upload",
            file_name="first-client-e2e-evidence.txt",
            file_text="KratoSsec v16 first-client E2E evidence. Generated for a disposable staging workspace.\n",
        )
        if not upload.get("sha256") and not upload.get("artifact_sha256"):
            raise RuntimeError("evidence upload returned without a server-computed SHA-256")
        results["stages"]["evidence"] = {"id": upload.get("id"), "sha256_present": True}
        page.goto(urljoin(base, "evidence"), wait_until="domcontentloaded")
        page.get_by_text("first-client-e2e-evidence.txt", exact=False).wait_for(timeout=20_000)

        # 6. CVE coverage and scan require real upstream records and an explicitly authorised domain.
        cve_stats = browser_api(page, "GET", "/api/cve/stats")
        counts = cve_stats.get("counts") or {}
        coverage = cve_stats.get("coverage") or {}
        total_cves = int(counts.get("total") or 0)
        severity = counts.get("by_severity") or {}
        if total_cves <= 0 or sum(int(v or 0) for v in severity.values()) != total_cves:
            raise RuntimeError("CVE stats are missing or severity buckets do not reconcile to total catalogue size")
        results["stages"]["cve_catalogue"] = {
            "total": total_cves,
            "cvss_coverage_pct": coverage.get("cvss_pct"),
            "cpe_coverage_pct": coverage.get("cpe_pct"),
            "epss_coverage_pct": coverage.get("epss_pct"),
            "cvss_scored": counts.get("cvss_scored"),
            "cpe_configured": counts.get("with_configurations"),
            "epss_scored": counts.get("epss_scored"),
            "awaiting_nvd": counts.get("awaiting_nvd"),
            "by_severity": severity,
        }
        page.goto(urljoin(base, "security"), wait_until="domcontentloaded")
        page.locator("main").wait_for(timeout=20_000)

        scan_host = (os.environ.get("KRATOSSEC_E2E_SCAN_HOST") or "").strip().lower()
        scan_gate = os.environ.get("KRATOSSEC_E2E_ALLOW_ACTIVE_SCAN")
        if not scan_host or scan_gate != ACTIVE_SCAN_ACK:
            raise RuntimeError(
                "scan stage blocked: set KRATOSSEC_E2E_SCAN_HOST to a verified test-owned domain and "
                "KRATOSSEC_E2E_ALLOW_ACTIVE_SCAN=" + ACTIVE_SCAN_ACK
            )
        def verify_scan_gate() -> tuple[list[dict[str, Any]], dict[str, Any]]:
            assets = browser_api(page, "GET", f"/api/clients/{client_id}/assets")
            auth_state = browser_api(page, "GET", f"/api/clients/{client_id}/scan-authorization")
            if not isinstance(assets, list):
                raise RuntimeError("asset registry returned an unexpected response shape")
            verified_assets = [a for a in assets if str(a.get("hostname", "")).lower() == scan_host and a.get("verified") and a.get("current")]
            return verified_assets, auth_state

        verified, auth = verify_scan_gate()
        if (not verified or not auth.get("authorization_confirmed") or scan_host not in str(auth.get("scope") or "").lower()) and pause_for_manual_authorization:
            print("\nMANUAL SAFETY GATE: using the open staging browser, add/verify the test-owned asset at /security and record the exact scan scope at /security-testing.")
            print("Do not proceed unless you control this host and have written permission to scan it.")
            input("Press Enter only after the backend shows verified/current asset AND confirmed authorization for this exact host: ")
            verified, auth = verify_scan_gate()
        if not verified:
            raise RuntimeError("scan stage blocked: target must already be verified and current in the new workspace")
        if not auth.get("authorization_confirmed") or scan_host not in str(auth.get("scope") or "").lower():
            raise RuntimeError("scan stage blocked: backend has no matching written authorization for this host")
        scan = browser_api(page, "POST", f"/api/clients/{client_id}/scan", json_body={"target": scan_host, "severity": ["medium", "high", "critical"], "rate_limit": 2, "concurrency": 1, "timeout": 300}, timeout_ms=330_000)
        if scan.get("target") and scan_host not in str(scan["target"]).lower():
            raise RuntimeError("scanner response target did not match the authorized host")
        results["stages"]["scan"] = {"run_id": scan.get("id"), "available": scan.get("available"), "exit_code": scan.get("exit_code"), "findings": scan.get("counts")}
        page.goto(urljoin(base, "security-testing"), wait_until="domcontentloaded")
        page.locator("main").wait_for(timeout=20_000)

        # 7. Publish Trust Center through the tenant-scoped backend, then verify public projection.
        config = browser_api(page, "GET", f"/api/clients/{client_id}/trust-center")
        trust_config = {
            "headline": config.get("headline") or (company + " Security & Trust"),
            "summary": "Security and compliance evidence for approved customer due diligence.",
            "contact_email": email,
            "show_frameworks": True,
            "show_controls_count": True,
            "show_evidence_categories": True,
            "show_policies": False,
            "show_subprocessors": False,
            "show_uptime": False,
            "published": False,
        }
        browser_api(page, "PUT", f"/api/clients/{client_id}/trust-center", json_body=trust_config)
        published = browser_api(page, "POST", f"/api/clients/{client_id}/trust-center/publish")
        public_view = browser_api(page, "GET", published.get("api_path") or f"/api/public/trust/{published.get('slug')}")
        if not published.get("published") or not public_view:
            raise RuntimeError("Trust Center was not publicly verifiable after publish")
        results["stages"]["trust_center"] = {"published": True, "slug": published.get("slug"), "public_path": published.get("public_path")}

        results["api_responses"] = {"count": len(responses), "non_2xx": [{"url": u, "status": status} for u, status in responses if status >= 400]}
        if results["api_responses"]["non_2xx"]:
            raise RuntimeError("one or more frontend API requests returned 4xx/5xx during the journey")
        return results
    finally:
        context.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true", help="validate prerequisites without creating an account or scanning")
    parser.add_argument("--headed", action="store_true", help="show Chromium; useful for the explicit asset-ownership/authorization checkpoint")
    parser.add_argument("--pause-for-manual-authorization", action="store_true", help="pause for a human to complete asset proof and scan authorization in the same browser")
    args = parser.parse_args()
    try:
        preflight()
        if args.preflight:
            return 0
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=not args.headed)
            try:
                if args.pause_for_manual_authorization and not args.headed:
                    raise RuntimeError("--pause-for-manual-authorization requires --headed")
                result = run(browser, pause_for_manual_authorization=args.pause_for_manual_authorization)
            finally:
                browser.close()
        print(json.dumps(result, indent=2, ensure_ascii=False))
        print("FIRST-CLIENT E2E: PASS")
        return 0
    except (RuntimeError, PlaywrightTimeout, urllib.error.URLError) as exc:
        print("FIRST-CLIENT E2E: BLOCKED/FAIL: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
