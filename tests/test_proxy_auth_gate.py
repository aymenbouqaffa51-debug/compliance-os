"""Next.js 16 Proxy + server-render AuthGate protect the workspace navigation boundary."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROXY = ROOT / "frontend" / "proxy.ts"
GATE = ROOT / "frontend" / "components" / "auth" / "AuthGate.tsx"
LAYOUT = ROOT / "frontend" / "app" / "layout.tsx"
API = ROOT / "frontend" / "lib" / "api.ts"


def test_proxy_is_fast_and_only_performs_an_optimistic_cookie_gate():
    source = PROXY.read_text(encoding="utf-8")
    assert "export async function proxy(" in source
    assert 'const SESSION_COOKIE = "kratos_session"' in source
    assert "function hasSessionCookie(request: NextRequest)" in source
    assert "if (protectedPage && !hasSessionCookie(request))" in source
    assert "fetch(" not in source
    assert 'requestHeaders.set("x-kratos-auth-required", "1")' in source
    assert 'requestHeaders.set("x-kratos-return-to", returnPath(request))' in source
    assert 'query.delete("_rsc")' in source
    assert 'requestHeaders.delete("x-kratos-auth-required")' in source


def test_server_auth_gate_validates_actual_session_before_rendering_children():
    source = GATE.read_text(encoding="utf-8")
    assert 'fetch(`${backendOrigin()}/api/auth/me`' in source
    assert 'cache: "no-store"' in source
    assert 'response.status === 401' in source
    assert 'response.status === 403' in source
    assert 'redirect("/access-unavailable")' in source
    assert 'redirect(`/service-unavailable?returnTo=' in source
    assert 'redirect(`/login?reason=session_expired&next=' in source


def test_root_layout_wraps_all_page_content_in_server_auth_gate():
    source = LAYOUT.read_text(encoding="utf-8")
    assert 'import { AuthGate } from "@/components/auth/AuthGate"' in source
    assert 'const authRequired = requestHeaders.get("x-kratos-auth-required") === "1"' in source
    assert '<AuthGate required={authRequired} returnTo={returnTo}>' in source
    assert '</AuthGate>' in source


def test_anonymous_user_is_redirected_with_safe_return_path():
    source = PROXY.read_text(encoding="utf-8")
    assert 'new URL("/login", request.url)' in source
    assert 'login.searchParams.set("next", returnPath(request))' in source
    assert 'login.searchParams.set("reason", "session_required")' in source


def test_public_auth_and_shared_trust_routes_are_not_gated():
    source = PROXY.read_text(encoding="utf-8")
    for path in ('"/"', '"/register"', '"/login"', '"/verify-email"', '"/reset-password"'):
        assert path in source
    assert 'normalized.startsWith("/trust/")' in source
    assert 'pathname.replace(/\\/+$/, "")' in source
    assert 'pathname === "/api" || pathname.startsWith("/api/")' in source
    assert 'pathname === "/robots.txt"' in source
    assert r'/\.[^/]+$/.test(pathname)' in source


def test_expired_api_session_redirects_but_rbac_forbidden_does_not_log_user_out():
    source = API.read_text(encoding="utf-8")
    assert "res.status === 401" in source
    assert '!path.startsWith("/api/auth/")' in source
    assert "window.location.assign(`/login?reason=session_expired&next=" in source
    assert "A 403 is NOT" in source and "legitimate RBAC denial" in source


def test_nonce_csp_is_attached_to_both_request_and_response_for_next_hydration():
    source = PROXY.read_text(encoding="utf-8")
    assert 'requestHeaders.set("x-nonce", nonce)' in source
    assert 'requestHeaders.set("Content-Security-Policy", csp)' in source
    assert 'response.headers.set("Content-Security-Policy", csp)' in source
    assert 'NextResponse.next({ request: { headers: requestHeaders } })' in source
