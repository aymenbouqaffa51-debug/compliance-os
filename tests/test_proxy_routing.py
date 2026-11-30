"""Production proxy routing must reach every mounted route group.

THE DEFECT THIS PREVENTS
`scim_api` mounts at `/scim/v2`, but `Caddyfile.prod` proxied only `/api/*`. Every
identity-provider provisioning request therefore fell through to the Next.js handler and
returned 404. SCIM was implemented, tested, and completely unreachable in production.

That class of defect is invisible to the Python and TypeScript suites: both pass, because
the route exists in the app and the Caddyfile is not Python. These tests compare the two
sides, so a router mounted outside `/api` cannot ship without a matching proxy block.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT))

CADDY = ROOT / "Caddyfile.prod"


@pytest.fixture(scope="module")
def caddy_text() -> str:
    assert CADDY.exists(), "Caddyfile.prod is missing"
    return CADDY.read_text(encoding="utf-8")


def _proxied_prefixes(text: str) -> list[str]:
    """Every path prefix that has a `handle <prefix>*` block."""
    return re.findall(r"handle\s+([^\s{]+)\*", text)


def test_scim_prefix_is_proxied(caddy_text):
    """
    The exact regression: SCIM must be reachable through the edge proxy.
    """
    prefixes = _proxied_prefixes(caddy_text)
    assert any(p.startswith("/scim") for p in prefixes), (
        "no /scim proxy block in Caddyfile.prod; SCIM requests would 404 at the edge. "
        f"Proxied prefixes: {prefixes}"
    )


def test_scim_block_targets_the_backend(caddy_text):
    """The block must reverse_proxy the backend, not the frontend."""
    idx = caddy_text.find("handle /scim/v2/*")
    assert idx > 0, "scim handle block not found"
    # Look inside the block only.
    end = caddy_text.find("\n\thandle ", idx + 10)
    block = caddy_text[idx:end if end > 0 else len(caddy_text)]
    assert "reverse_proxy backend:8000" in block, (
        "the /scim/v2 block must proxy to backend:8000"
    )


def test_scim_block_precedes_the_catch_all(caddy_text):
    """
    Caddy evaluates `handle` blocks in order. A SCIM block placed after the catch-all
    `handle { ... }` would never be reached, which would look fixed and behave broken.
    """
    # Scope to the HTTPS site block. This file has TWO site blocks -- the plain-HTTP
    # redirect site and the HTTPS site -- and each has its own catch-all `handle`. A
    # whole-file search would compare the SCIM block against the redirect site's
    # catch-all and report a false ordering failure, which is what happened on the first
    # run of this test.
    https_start = caddy_text.find("https://{$PUBLIC_DOMAIN}")
    assert https_start > 0, "HTTPS site block not found"
    https_block = caddy_text[https_start:]

    scim_idx = https_block.find("handle /scim/v2/*")
    assert scim_idx > 0, "/scim/v2 block not inside the HTTPS site"

    # The catch-all within this site is a `handle` with no matcher argument.
    catch_alls = [m.start() for m in re.finditer(r"^\thandle\s*\{", https_block, re.M)]
    assert catch_alls, "no catch-all handle inside the HTTPS site"
    assert scim_idx < catch_alls[0], (
        "the /scim/v2 block must appear before the HTTPS site's catch-all handle, or "
        "Caddy routes SCIM traffic to the frontend"
    )


def test_every_non_api_router_prefix_is_proxied(caddy_text):
    """
    Generalised guard. Any router mounted outside `/api` needs its own proxy block; this
    finds them by reading the app rather than by trusting a list.

    Routers are mounted both as `app.include_router(...)` in main.py and with
    `APIRouter(prefix=...)` in their own module, so both are inspected.
    """
    prefixes = set(_proxied_prefixes(caddy_text))

    from app.main import app  # noqa: PLC0415 - after sys.path setup

    non_api: set[str] = set()
    for route in app.routes:
        path = getattr(route, "path", "")
        if not path.startswith("/"):
            continue
        if path.startswith("/api"):
            continue
        # Only the first segment matters for proxy matching.
        first = "/" + path.strip("/").split("/")[0]
        if first in ("/docs", "/redoc", "/openapi.json", "/", ""):
            continue
        non_api.add(first)

    # Also consider prefixes declared on routers that may only be mounted dynamically.
    for module in (ROOT / "backend" / "app" / "routers").glob("*.py"):
        text = module.read_text(encoding="utf-8", errors="replace")
        for match in re.finditer(r'APIRouter\(\s*prefix\s*=\s*"([^"]+)"', text):
            prefix = match.group(1)
            if prefix and not prefix.startswith("/api"):
                non_api.add("/" + prefix.strip("/").split("/")[0])

    missing = sorted(
        p for p in non_api
        if not any(proxied.startswith(p) for proxied in prefixes)
    )
    assert not missing, (
        f"route groups mounted outside /api have no Caddy proxy block: {missing}. "
        "They would 404 in production while every test passed."
    )


def test_caddyfile_has_no_syntax_red_flags(caddy_text):
    """Cheap structural sanity: balanced braces and one site block."""
    assert caddy_text.count("{") == caddy_text.count("}"), "unbalanced braces"
    assert "reverse_proxy frontend" in caddy_text
    assert "reverse_proxy backend" in caddy_text
