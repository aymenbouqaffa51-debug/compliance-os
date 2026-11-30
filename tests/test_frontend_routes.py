"""Frontend structure gates: no dead navigation, no fake data, theme parity intact.

WHY THESE ARE PYTHON TESTS
The frontend itself is verified by `tsc`, `next build` and `next lint`, which run in
the Node toolchain. What they cannot check is *cross-file intent*: that every nav
href resolves to a real page, that a route was not quietly dropped, and that the
new pages do not smuggle in hardcoded business data. Those are cheap string facts
over the source tree, so they live here where they run with the rest of the suite.

Each assertion names the defect it prevents, because a guard whose failure message
says "assert False" gets deleted by the next person.
"""

from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"
APP = FRONTEND / "app"
NAV = FRONTEND / "components" / "nav-items.tsx"


def _routes() -> set[str]:
    """Every page route the App Router will serve, as a path string."""
    out = set()
    for page in APP.rglob("page.tsx"):
        rel = page.parent.relative_to(APP).as_posix()
        out.add("/" if rel == "." else "/" + rel)
    return out


def _nav_hrefs() -> list[str]:
    text = NAV.read_text(encoding="utf-8")
    return re.findall(r'href:\s*"([^"]+)"', text)


# ------------------------------------------------------- navigation integrity
def test_every_nav_href_resolves_to_a_real_page():
    """A sidebar link to a 404 is the fastest way to lose a buyer's trust."""
    routes = _routes()
    dead = [h for h in _nav_hrefs() if h not in routes]
    assert not dead, (
        "Navigation points at routes with no page.tsx: %r\n"
        "Available routes: %r" % (dead, sorted(routes))
    )


def test_control_and_evidence_registers_are_navigable():
    """Both are core artefacts; neither may become dashboard-only again."""
    hrefs = set(_nav_hrefs())
    assert "/controls" in hrefs, "the control register must be reachable from the sidebar"
    assert "/evidence" in hrefs, "the evidence register must be reachable from the sidebar"


def test_identity_settings_is_navigable():
    """18 SSO/SCIM routes had no UI before 7.3.0; the page must stay reachable."""
    hrefs = set(_nav_hrefs())
    assert "/settings/sso" in hrefs, "SSO/SCIM configuration must be reachable"


def test_readiness_route_is_not_orphaned():
    """`/readiness` existed as a page and was absent from the nav."""
    hrefs = set(_nav_hrefs())
    assert "/readiness" in hrefs, "the readiness page must be linked, not orphaned"


# ------------------------------------------------------------- page presence
def test_the_new_pages_exist():
    for route in ("/controls", "/evidence", "/reports", "/settings", "/settings/sso"):
        assert (APP / route.strip("/") / "page.tsx").exists(), (
            "%s is declared in the feature matrix but has no page" % route
        )


# ------------------------------------------------------------- data honesty
FAKE_PATTERNS = (
    # A named person is the single clearest sign of fabricated demo data.
    r"\b(Sarah|Ahmed|John Doe|Jane Doe|Acme Corporation)\b",
    # Round invented readiness percentages used as literal copy.
    r'"9[0-9]%"',
)


def test_new_pages_contain_no_fabricated_business_data():
    """The brief forbids mock metrics. The reference screenshot's data is NOT data."""
    offenders = []
    for route in ("controls", "evidence", "reports", "settings", "settings/sso"):
        path = APP / route / "page.tsx"
        text = path.read_text(encoding="utf-8")
        # Strip comments: a docstring may legitimately explain what we refused to do
        # (this codebase documents its defects inline, and several of those notes name
        # the fabricated values that were removed).
        stripped = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        stripped = re.sub(r"//[^\n]*", "", stripped)
        for pattern in FAKE_PATTERNS:
            for match in re.finditer(pattern, stripped):
                offenders.append((route, match.group(0)))
    assert not offenders, (
        "Fabricated business data found in a page body: %r. "
        "Empty and unavailable states are correct; invented figures are not." % offenders
    )


def test_every_new_page_has_a_permission_or_failure_state():
    """A page that can only render success is a page that lies when the API fails."""
    required = {
        "controls": ["loadFailed", "noWrite"],
        "evidence": ["loadFailed", "noWrite"],
        "reports": ["executiveForbidden", "packageExpired", "packageUnauthorized"],
        "settings": ["loadFailed", "systemUnavailable"],
        "settings/sso": ["permissionDenied", "loadFailed"],
    }
    for route, keys in required.items():
        text = (APP / route / "page.tsx").read_text(encoding="utf-8")
        for key in keys:
            assert key in text, (
                "%s does not handle the %r state" % (route, key)
            )
    # The notification feed is owned by AppShell, not duplicated on the evidence page.
    # The evidence route mounts that shell and the shell must visibly identify a failed feed.
    shell = (FRONTEND / "components" / "AppShell.tsx").read_text(encoding="utf-8")
    assert "alertsFailed" in shell and '"shell.alerts.failed"' in shell


# --------------------------------------------------------------- theme parity
def test_theme_tokens_still_declare_both_palettes():
    """A redesign that drops a token half-way leaves one theme broken."""
    css = (APP / "globals.css").read_text(encoding="utf-8")
    assert ":root {" in css, "light palette block is missing"
    assert ".dark {" in css, "dark palette block is missing"
    for token in ("--bg:", "--surface:", "--text:", "--accent:", "--line:"):
        assert css.count(token) >= 2, (
            "%s is declared fewer than twice, so one theme is missing it" % token
        )


def test_light_remains_the_first_paint_default():
    """A returning dark-mode user is switched by the inline script; a new visitor
    must not be flashed dark first."""
    theme = (FRONTEND / "lib" / "theme.tsx").read_text(encoding="utf-8")
    assert 'useState<Theme>("light")' in theme, (
        "the initial theme state must match the server-rendered light HTML"
    )


def test_all_synchronous_scan_proxy_routes_have_long_budget():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    proxy = (root / "frontend/app/api/[...path]/route.ts").read_text(encoding="utf-8")
    schema = (root / "backend/app/schemas.py").read_text(encoding="utf-8")
    assert "SCAN_PROXY_TIMEOUT_MS = 660_000" in proxy
    assert 'segments[0] === "ka3kou3" && segments[1] === "scan"' in proxy
    assert 'segments[0] === "scanners" && segments[1] === "scan"' in proxy
    assert 'segments[0] === "clients" && segments[2] === "scan"' in proxy
    assert 'segments[0] === "clients" && (segments[2] === "monitor" || segments[2] === "monitors")' in proxy
    assert "timeout: int = Field(default=300, ge=1, le=600)" in schema


def test_legal_identity_is_read_at_runtime_not_during_image_build():
    """Runtime Compose legal values must not be frozen into a static Next artifact."""
    legal_page = (APP / "legal" / "page.tsx").read_text(encoding="utf-8")
    identity = (FRONTEND / "lib" / "company-identity.ts").read_text(encoding="utf-8")
    assert 'export const dynamic = "force-dynamic"' in legal_page
    assert 'import "server-only"' in identity
    assert "process.env[name]" in identity
    without_comments = re.sub(r"/\*.*?\*/", "", identity, flags=re.S)
    assert "NEXT_PUBLIC_" not in without_comments


def test_production_frontend_proxy_targets_runtime_backend():
    """The built Next app must route same-origin API calls to FastAPI at runtime."""
    import yaml

    compose = yaml.safe_load((ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8"))
    frontend_env = compose["services"]["frontend"]["environment"]
    proxy = (APP / "api" / "[...path]" / "route.ts").read_text(encoding="utf-8")
    helper = (FRONTEND / "lib" / "backend-origin.ts").read_text(encoding="utf-8")
    assert frontend_env["BACKEND_ORIGIN"] == "http://backend:8000"
    assert 'export const dynamic = "force-dynamic"' in proxy
    assert 'process.env.BACKEND_ORIGIN' in helper
    assert 'export const GET = proxy' in proxy and 'export const POST = proxy' in proxy
    assert 'handle /api/*' in (ROOT / "Caddyfile.prod").read_text(encoding="utf-8")


def test_verified_perimeter_asset_has_an_explicit_connect_action():
    """DNS proof is not a connection; verified clients need a visible Connect action."""
    page = (APP / "integrations" / "page.tsx").read_text(encoding="utf-8")
    api = (FRONTEND / "lib" / "api.ts").read_text(encoding="utf-8")
    backend = (ROOT / "backend" / "app" / "routers" / "monitoring.py").read_text(encoding="utf-8")
    assert "quickConnectAssets" in page
    assert "connectPerimeterDomain(asset)" in page
    assert "assetApi.connectPerimeter(clientId, asset.id)" in page
    assert 't("int.perimeter.connectButton")' in page
    assert '"int.perimeter.connectButton": "Connect to perimeter"' in (
        (FRONTEND / "lib" / "messages" / "integrations.ts").read_text(encoding="utf-8")
    )
    assert '"int.perimeter.connectButton": "Connecter au périmètre"' in (
        (FRONTEND / "lib" / "messages" / "integrations.ts").read_text(encoding="utf-8")
    )
    assert '"int.perimeter.connectButton": "ربط بمراقبة المحيط"' in (
        (FRONTEND / "lib" / "i18n.ts").read_text(encoding="utf-8")
    )
    assert '/api/clients/${clientId}/integrations/perimeter/connect' in api
    assert '@router.post("/clients/{client_id}/integrations/perimeter/connect")' in backend


def test_integration_directory_has_connection_health_filters():
    """Clients can jump straight to healthy, unhealthy or unconnected sources."""
    page = (APP / "integrations" / "page.tsx").read_text(encoding="utf-8")
    messages = (FRONTEND / "lib" / "messages" / "integrations.ts").read_text(encoding="utf-8")
    arabic = (FRONTEND / "lib" / "i18n.ts").read_text(encoding="utf-8")
    for state in ("all", "connected", "attention", "available"):
        assert f'"int.connectionFilter.{state}"' in messages
        assert f'"int.connectionFilter.{state}"' in arabic
    assert 'setConnectionFilter(key)' in page
    assert 'p.status === "error"' in page
    assert 'p.collector_available' in page
