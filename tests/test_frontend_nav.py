"""Phase 3: the sidebar must expose every route, and only the four mandated groups.

WHY THIS IS A PYTHON TEST
There is no JS test runner installed in this project (no vitest/jest dependency), so a
`.test.ts` file would never execute -- a test that cannot run is worse than no test, because it
looks like coverage. This parses the TypeScript source instead and runs in the suite that
actually exists.

WHAT IT CATCHES
A new `page.tsx` that nobody added to the nav is a feature that ships invisible: reachable only
by typing a URL. That is the most common way a page is "done" and still unfindable.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"
NAV = FRONTEND / "components" / "nav-items.tsx"

#: Routes deliberately absent from the sidebar, each for a stated reason.
NOT_IN_NAV = {
    "/",                         # public marketing landing
    "/login", "/register", "/reset-password", "/verify-email",  # auth flows
    "/legal",                    # footer link, not navigation
    "/trust/[tenant]/[client]",  # public trust page reached by a shared link
    "/access-unavailable", "/service-unavailable",  # middleware access/error surfaces
}

EXPECTED_GROUPS = [
    "nav.group.overview",
    "nav.group.securityassessment",
    "nav.group.grc",
    "nav.group.operations",
]


def _nav_source() -> str:
    assert NAV.exists(), "nav-items.tsx is missing"
    return NAV.read_text(encoding="utf-8")


def _nav_hrefs() -> list[str]:
    """Every `href: "..."` in the NAV array, in source order."""
    return re.findall(r'href:\s*"([^"]+)"', _nav_source())


def _route_files() -> list[str]:
    """Every page.tsx as a route path."""
    out = []
    for page in sorted(FRONTEND.glob("app/**/page.tsx")):
        rel = page.relative_to(FRONTEND / "app").as_posix()
        route = "/" + rel[: -len("/page.tsx")] if "/" in rel else "/"
        if rel == "page.tsx":
            route = "/"
        out.append(route)
    return out


def test_route_count_is_the_agreed_inventory():
    """The route count is a stated deliverable, so a silent addition must be DELIBERATE.

    Phase 3 began with 37 routes. `/registers` was added for operational evidence workflows and
    `/regional` is the v15 Morocco/MENA market operations surface and `/morocco` is the v16 Loi 09-08 readiness view. The count is asserted here so
    future additions are deliberate rather than accidental.
    """
    routes = _route_files()
    # 42 -> 41 in 16.1.1: `/security` (the Threat Intel / CVE catalogue) was removed from the
    # product, so the count moves with it. Kept asserted so the next addition is deliberate.
    assert len(routes) == 41, "expected 41 page.tsx routes, found %d: %s" % (
        len(routes), ", ".join(routes)
    )


def test_every_route_is_in_the_sidebar():
    hrefs = set(_nav_hrefs())
    missing = [r for r in _route_files() if r not in NOT_IN_NAV and r not in hrefs]
    assert missing == [], "routes with no sidebar entry (invisible features): %s" % ", ".join(missing)


def test_no_route_is_listed_twice():
    hrefs = _nav_hrefs()
    dupes = sorted({h for h in hrefs if hrefs.count(h) > 1})
    assert dupes == [], "hrefs listed more than once: %s" % ", ".join(dupes)


def test_exactly_the_four_mandated_groups_in_order():
    """The scanner and its workbench must sit in ONE group, not two."""
    found = re.findall(r'key:\s*"(nav\.group\.[a-z]+)"', _nav_source())
    assert found == EXPECTED_GROUPS, "sidebar groups are %s, expected %s" % (
        found, EXPECTED_GROUPS
    )


def test_security_assessment_group_contains_both_the_scanner_and_the_workbench():
    """WHY: these are two halves of one workflow.

    The previous layout put `/ka3kou3` and `/security-testing` in DIFFERENT groups, so a user
    had to learn a filing system to move from a scan to its results.
    """
    src = _nav_source()
    # Slice the security-assessment group out of the source and assert both hrefs are inside it.
    start = src.index('key: "nav.group.securityassessment"')
    end = src.index('key: "nav.group.grc"')
    block = src[start:end]
    assert '"/security-testing"' in block, "the workbench is not in the security-assessment group"
    assert '"/ka3kou3"' in block, "the scanner is not in the security-assessment group"


def test_group_labels_are_translated_in_both_locales():
    """A raw key rendered as a heading is worse than no heading.

    The headings were previously not rendered at all -- `group.key` was only a React `key`, so
    the sidebar looked like one undifferentiated list of 28 links.
    """
    core = (FRONTEND / "lib" / "messages" / "core.ts").read_text(encoding="utf-8")
    for key in EXPECTED_GROUPS:
        assert core.count('"%s"' % key) == 2, (
            "%s must appear once in the EN block and once in FR, found %d"
            % (key, core.count('"%s"' % key))
        )


def test_shell_renders_the_group_heading():
    """The heading must actually be in the JSX, not merely available in messages."""
    shell = (FRONTEND / "components" / "AppShell.tsx").read_text(encoding="utf-8")
    assert "t(group.key)" in shell, (
        "AppShell does not render a translated group heading, so the sidebar has no structure"
    )


def test_navbody_is_declared_at_module_scope():
    """The static-component defect: a component created during render remounts its subtree.

    `NavBody` was declared INSIDE `AppShell`, so every parent render created a new component
    TYPE and React remounted the whole sidebar -- losing scroll position, open menus and focus.
    """
    shell = (FRONTEND / "components" / "AppShell.tsx").read_text(encoding="utf-8")
    lines = shell.split("\n")
    shell_start = next(i for i, ln in enumerate(lines) if ln.startswith("export function AppShell"))
    nav_start = next(i for i, ln in enumerate(lines) if ln.startswith("function NavBody"))
    assert nav_start > shell_start, (
        "NavBody is declared before AppShell begins, which cannot be right"
    )
    # AppShell's body must END before NavBody begins: find the first top-level "}" after
    # shell_start, which closes AppShell.
    close = next(i for i in range(shell_start, len(lines)) if lines[i] == "}")
    assert nav_start > close, (
        "NavBody is declared INSIDE AppShell (line %d > AppShell closing brace at %d), so it is "
        "recreated on every render" % (nav_start + 1, close + 1)
    )


def test_static_components_rule_is_not_suppressed():
    """The ESLint override existed ONLY to hide the NavBody defect; it must be gone."""
    cfg = (FRONTEND / "eslint.config.mjs").read_text(encoding="utf-8")
    assert "react-hooks/static-components" not in cfg, (
        "the static-components rule is still overridden, so the defect could return unnoticed"
    )


def test_authenticated_shell_has_bilingual_keyboard_skip_link():
    shell = (FRONTEND / "components" / "AppShell.tsx").read_text(encoding="utf-8")
    core = (FRONTEND / "lib" / "messages" / "core.ts").read_text(encoding="utf-8")
    assert 'href="#main"' in shell, "authenticated shell is missing its skip-to-content link"
    assert 't("shell.skipToContent")' in shell, "skip link must use the locale dictionary"
    assert core.count('"shell.skipToContent"') == 2, "skip link needs EN and FR labels"


def test_threat_intel_cve_catalogue_is_gone_from_the_product():
    """16.1.1 removed Threat Intel entirely.

    The CVE/NVD/KEV/EPSS catalogue was a separate product surface that no longer belongs to
    the offering. Asserting its absence is what stops it creeping back: a reintroduced page
    would also have to be re-added to the sidebar, and `test_every_route_is_in_the_sidebar`
    would then fail until it was.
    """
    assert not (FRONTEND / "app" / "security" / "page.tsx").exists(), (
        "the Threat Intel page is back; the product no longer ships a CVE catalogue"
    )
    nav = _nav_source()
    assert '"/security"' not in nav, "the sidebar still links to the removed Threat Intel page"
    # The group the request specified must contain exactly four surfaces and nothing else.
    src = nav
    start = src.index('key: "nav.group.securityassessment"')
    end = src.index('key: "nav.group.grc"')
    block = src[start:end]
    for href in ("/security-testing", "/ka3kou3", "/engagements", "/monitors"):
        assert '"%s"' % href in block, "%s missing from SECURITY ASSESSMENT & EXPOSURE" % href
    assert block.count('href: "') == 4, (
        "SECURITY ASSESSMENT & EXPOSURE must hold exactly four items, found %d"
        % block.count('href: "')
    )
