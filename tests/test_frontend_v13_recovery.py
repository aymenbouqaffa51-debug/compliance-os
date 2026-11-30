"""V13 route recovery and navigation-auth contracts.

Unknown paths are not protected application pages: they must reach Next's 404
screen. This does not relax authentication for any declared route, and the
explicit allowlist is checked against the actual App Router inventory.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "frontend" / "app"
PROXY = ROOT / "frontend" / "proxy.ts"
RECOVERY = ROOT / "frontend" / "components" / "system" / "SystemRecovery.tsx"

PUBLIC_EXACT = {
    "/", "/legal", "/register", "/login", "/verify-email",
    "/reset-password", "/access-unavailable", "/service-unavailable",
}
PUBLIC_DYNAMIC = {"/trust/[tenant]/[client]"}


def _route_files() -> set[str]:
    routes: set[str] = set()
    for page in APP.glob("**/page.tsx"):
        rel = page.relative_to(APP).as_posix()
        routes.add("/" if rel == "page.tsx" else "/" + rel[: -len("/page.tsx")])
    return routes


def _protected_allowlist() -> set[str]:
    source = PROXY.read_text(encoding="utf-8")
    match = re.search(r"const PROTECTED_EXACT = new Set\(\[(.*?)\]\);", source, re.S)
    assert match, "the explicit protected route inventory is missing"
    return set(re.findall(r'"(/[^" ]*)"', match.group(1)))


def test_every_declared_workspace_route_is_covered_by_proxy_auth_gate():
    actual = _route_files()
    protected_expected = actual - PUBLIC_EXACT - PUBLIC_DYNAMIC
    found = _protected_allowlist()
    assert found == protected_expected, (
        "proxy auth inventory drifted; missing=%r unexpected=%r" %
        (sorted(protected_expected - found), sorted(found - protected_expected))
    )


def test_unknown_paths_are_not_promoted_to_protected_routes():
    source = PROXY.read_text(encoding="utf-8")
    assert "function isKnownProtectedRoute(pathname: string)" in source
    assert "const protectedPage = isKnownProtectedRoute(pathname) && !isPublicRoute(pathname) && !isNonPageRequest;" in source
    assert "const protectedPage = !isPublicRoute(pathname)" not in source
    assert "if (protectedPage && !hasSessionCookie(request))" in source


def test_real_404_and_safe_error_boundaries_are_present():
    assert (APP / "not-found.tsx").is_file()
    assert (APP / "error.tsx").is_file()
    assert (APP / "global-error.tsx").is_file()
    assert (APP / "loading.tsx").is_file()
    recovery = RECOVERY.read_text(encoding="utf-8")
    assert 't("system.notFound.title")' in recovery
    assert 't("system.error.title")' in recovery
    assert "error.message" not in recovery
    assert "stack" not in recovery.lower()


def test_recovery_copy_is_translated_in_both_locales():
    source = (ROOT / "frontend" / "lib" / "messages" / "core.ts").read_text(encoding="utf-8")
    for key in (
        "system.recovery.workspace", "system.recovery.securityNote",
        "system.notFound.eyebrow", "system.notFound.title", "system.notFound.body",
        "system.notFound.workspaceAction", "system.notFound.homeAction",
        "system.error.eyebrow", "system.error.title", "system.error.body",
        "system.error.reference", "system.error.retry", "system.error.workspaceAction",
    ):
        assert source.count(f'"{key}"') == 2, f"{key} must exist in English and French"


def test_monitor_provider_tiles_use_same_real_brand_marks_as_integrations():
    source = (APP / "monitors" / "page.tsx").read_text(encoding="utf-8")
    assert 'import { BrandMark } from "@/components/brand/BrandMark";' in source
    assert "<BrandMark provider={p.source}" in source
    assert "@/components/ProviderIcon" not in source


def test_signup_picker_uses_the_server_trial_framework_limit():
    catalogue = (ROOT / "backend" / "app" / "routers" / "catalogue_api.py").read_text(encoding="utf-8")
    api = (ROOT / "frontend" / "lib" / "api.ts").read_text(encoding="utf-8")
    wizard = (ROOT / "frontend" / "components" / "OnboardingWizard.tsx").read_text(encoding="utf-8")
    assert '"selection_limit": selection_limit' in catalogue
    assert "selection_limit: number" in api
    assert "frameworkSelectionLimit" in wizard
    assert "picked.length <= frameworkSelectionLimit" in wizard
    assert "disabled={limitReached}" in wizard
