"""Keep the original certification seals and distinguish reference records."""

from __future__ import annotations

import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRAMEWORK_DIR = os.path.join(ROOT, "compliance_os", "data", "frameworks")
ICON = os.path.join(ROOT, "frontend", "components", "FrameworkIcon.tsx")
PROVIDER_ICON = os.path.join(ROOT, "frontend", "components", "ProviderIcon.tsx")


def _catalogue_slugs() -> set[str]:
    return {
        fn[:-5] for fn in os.listdir(FRAMEWORK_DIR) if fn.endswith(".yaml")
    }


def _icon_source() -> str:
    assert os.path.exists(ICON), f"missing {ICON}"
    return open(ICON, encoding="utf-8").read()


def _specs() -> dict[str, tuple[str, str]]:
    """slug -> (frame, glyph), read out of the FRAMEWORK_SPECS literal."""
    src = _icon_source()
    start = src.index("export const FRAMEWORK_SPECS")
    end = src.index("};", start)
    block = src[start:end]
    out: dict[str, tuple[str, str]] = {}
    for m in re.finditer(
        r'"?([a-z0-9][a-z0-9.\-]*)"?\s*:\s*\{\s*frame:\s*"(\w+)",\s*glyph:\s*"(\w+)"',
        block,
    ):
        out[m.group(1)] = (m.group(2), m.group(3))
    return out


def _declared(prefix: str) -> set[str]:
    """Names declared in a `const X: Record<...>` union type."""
    src = _icon_source()
    m = re.search(r"type " + prefix + r"\s*=\s*((?:\s*\|\s*\"\w+\")+)", src)
    assert m, f"could not find the {prefix} union type"
    return set(re.findall(r'"(\w+)"', m.group(1)))


def _catalogue_types() -> dict[str, str]:
    import yaml

    out = {}
    for slug in _catalogue_slugs():
        with open(os.path.join(FRAMEWORK_DIR, slug + ".yaml"), encoding="utf-8") as source:
            data = yaml.safe_load(source) or {}
        out[slug] = data.get("catalogue_type", "curated")
    return out


def test_all_curated_frameworks_keep_their_multi_layer_seals():
    curated = {slug for slug, kind in _catalogue_types().items() if kind == "curated"}
    assert curated == set(_specs())
    assert len(curated) == 64


def test_reference_frameworks_use_the_explicit_reference_mark():
    references = {slug for slug, kind in _catalogue_types().items() if kind == "reference"}
    src = _icon_source()
    assert len(references) >= 60
    assert "REFERENCE CATALOGUE ENTRY" in src
    assert "CATALOGUE REF" in src


def test_catalogue_has_curated_and_reference_entries():
    types = _catalogue_types()
    assert len(types) >= 100
    assert sum(kind == "curated" for kind in types.values()) == 64
    assert sum(kind == "reference" for kind in types.values()) >= 60


def test_no_emblem_without_a_catalogue_entry():
    extra = set(_specs()) - _catalogue_slugs()
    assert not extra, f"FRAMEWORK_SPECS carries dead emblems: {sorted(extra)}"


def test_every_framework_has_a_distinct_frame_and_glyph_pair():
    specs = _specs()
    seen: dict[tuple[str, str], str] = {}
    clashes: list[str] = []
    for slug, pair in sorted(specs.items()):
        if pair in seen:
            clashes.append(f"{slug} and {seen[pair]} both use {pair}")
        seen[pair] = slug
    assert not clashes, (
        "two standards render the same drawing, which makes the icon grid a lie:\n  "
        + "\n  ".join(clashes)
    )


def test_specs_only_reference_declared_primitives():
    frames = _declared("Frame")
    glyphs = _declared("Glyph")
    bad: list[str] = []
    for slug, (frame, glyph) in _specs().items():
        if frame not in frames:
            bad.append(f"{slug}: frame {frame!r} is not declared")
        if glyph not in glyphs:
            bad.append(f"{slug}: glyph {glyph!r} is not declared")
    assert not bad, "specs reference primitives that do not exist:\n  " + "\n  ".join(bad)


def test_every_declared_primitive_is_drawn():
    """A declared-but-unpainted primitive means a spec renders nothing."""
    src = _icon_source()
    for name in _declared("Frame"):
        assert re.search(rf"^  {name}: \(s, d\) =>", src, re.M), (
            f"frame {name!r} is declared but has no painter"
        )
    for name in _declared("Glyph"):
        assert re.search(rf"^  {name}: \(s\) =>", src, re.M), (
            f"glyph {name!r} is declared but has no painter"
        )


# Provider painters receive a small ink object; the parameter name is incidental.
_PROVIDER_PAINTER = re.compile(r"^  (\w+): \(\w+\) =>", re.M)


def test_all_fifteen_integrations_have_a_provider_mark():
    src = open(PROVIDER_ICON, encoding="utf-8").read()
    drawn = set(_PROVIDER_PAINTER.findall(src))
    expected = {
        "aws", "gcp", "azure", "google_workspace", "entra", "okta", "cloudflare",
        "github", "kubernetes", "mdm", "database", "cicd", "perimeter",
        # Added with the WS3 operational collectors.
        "ticketing", "hris",
    }
    assert drawn == expected, (
        f"provider marks drifted. missing={sorted(expected - drawn)} "
        f"extra={sorted(drawn - expected)}"
    )


def test_provider_marks_match_the_backend_catalogue():
    """The UI covers exactly the providers the API advertises."""
    backend = os.path.join(ROOT, "backend")
    if backend not in sys.path:
        sys.path.insert(0, backend)
    from app import integration_catalog

    src = open(PROVIDER_ICON, encoding="utf-8").read()
    drawn = set(_PROVIDER_PAINTER.findall(src))
    aliases = set(re.findall(r'^  (\w+): "\w+",', src, re.M))
    missing = set(integration_catalog.PROVIDER_IDS) - (drawn | aliases)
    assert not missing, (
        f"the API advertises providers with no drawn mark: {sorted(missing)}"
    )


@pytest.mark.parametrize("path", [ICON, PROVIDER_ICON])
def test_icon_components_use_tokens_not_literal_palette(path):
    """A hex in an icon breaks one of the two themes."""
    src = open(path, encoding="utf-8").read()
    hexes = re.findall(r'["\']#[0-9a-fA-F]{3,8}["\']', src)
    assert not hexes, (
        f"literal colours in {os.path.basename(path)} cannot follow the theme: {hexes[:5]}"
    )


@pytest.mark.parametrize("path", [ICON, PROVIDER_ICON])
def test_icon_components_are_memoised(path):
    """These render in 44- and 13-item grids; a re-render per parent frame is waste."""
    src = open(path, encoding="utf-8").read()
    assert "memo(function" in src, f"{os.path.basename(path)} should memoise its export"


# ---------------------------------------------------------------- marketing ids

def _marketing_ids() -> set[str]:
    """The landing page's own framework ids, read from its data module."""
    path = os.path.join(ROOT, "frontend", "components", "marketing", "data.ts")
    src = open(path, encoding="utf-8").read()
    start = src.index("export const FRAMEWORKS")
    end = src.index("];", start)
    return set(re.findall(r'\{ id: "([a-z0-9-]+)"', src[start:end]))


def _marketing_aliases() -> dict[str, str]:
    src = _icon_source()
    start = src.index("export const MARKETING_ALIASES")
    end = src.index("};", start)
    return dict(re.findall(r'(\w+):\s*"([a-z0-9.\-]+)"', src[start:end]))


def test_marketing_page_has_forty_four_frameworks():
    ids = _marketing_ids()
    assert len(ids) == 44, f"landing page lists {len(ids)} frameworks, expected 44"


def test_every_marketing_id_resolves_to_a_real_emblem():
    """The landing chip must not fall back to the dashed placeholder."""
    specs = _specs()
    aliases = _marketing_aliases()
    unresolved = sorted(
        fw for fw in _marketing_ids()
        if fw not in specs and aliases.get(fw) not in specs
    )
    assert not unresolved, (
        "these landing-page framework ids resolve to no emblem and would render as "
        f"a placeholder chip: {unresolved}. Add them to MARKETING_ALIASES."
    )


def test_marketing_aliases_point_at_real_catalogue_slugs():
    specs = _specs()
    bad = sorted(f"{k} -> {v}" for k, v in _marketing_aliases().items() if v not in specs)
    assert not bad, f"aliases target slugs that do not exist: {bad}"


def test_marketing_aliases_are_all_used():
    """An alias for an id the landing page dropped is dead weight."""
    unused = sorted(set(_marketing_aliases()) - _marketing_ids())
    assert not unused, f"MARKETING_ALIASES carries ids the page does not use: {unused}"
