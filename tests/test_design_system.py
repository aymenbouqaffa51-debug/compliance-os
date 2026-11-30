"""The design skill is enforced, not advisory.

Every rule this asserts is written in `docs/design/vanta-enterprise-ui-skill.md`. A rule that
is only documented decays within two sprints; these checks are what make the document true.

Each test names the failure it prevents, because a test whose purpose is not obvious gets
deleted by the next person who sees it go red.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_FRONTEND = _ROOT / "frontend"
_APP = _FRONTEND / "app"
_COMPONENTS = _FRONTEND / "components"

# Scanned for UI copy violations. Excludes fonts (binary), and test fixtures.
_SKIP_DIRS = {"node_modules", ".next", "fonts", "__tests__"}


def _ui_sources() -> list[Path]:
    out: list[Path] = []
    for base in (_APP, _COMPONENTS):
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if not p.is_file() or p.suffix not in {".tsx", ".ts"}:
                continue
            if any(part in _SKIP_DIRS for part in p.parts):
                continue
            out.append(p)
    return out


# ══════════════════════════════════════════════════════ no emoji in the UI

# Explicit codepoint ranges. NOTE: do NOT use a broad \x{2600}-\x{27BF} sweep over binary
# files -- the earlier investigation matched .woff2 font blobs and produced five false
# positives. Text sources only, and the check is on real UI copy.
_EMOJI = re.compile(
    "["
    "\U0001F300-\U0001FAFF"   # pictographs, emoticons, symbols
    "\U0001F000-\U0001F2FF"   # enclosed / supplemental symbols
    "\u2700-\u27BF"           # dingbats
    "\u2B00-\u2BFF"           # arrows and stars
    "]"
)


def test_no_emoji_in_ui_source():
    """An emoji renders differently per OS, cannot inherit currentColor, and reads as a
    consumer chat app in front of a bank auditor. Use a lucide icon."""
    offenders = []
    for p in _ui_sources():
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if _EMOJI.search(line):
                rel = p.relative_to(_FRONTEND)
                offenders.append(f"{rel}:{i}  {line.strip()[:80]}")
    assert not offenders, "emoji found in UI source:\n  " + "\n  ".join(offenders[:10])


def test_no_bare_checkmark_or_dash_glyph_as_icon():
    """`✓` and `–` typed as content are emoji-adjacent glyphs that will not tint or align.

    Allowlists legitimate prose usage: a dash inside a string used as a placeholder for
    "no value" is fine and common. What is banned is a bare glyph sitting where an icon
    belongs, which only appears inside JSX text or a ternary that renders it.
    """
    pattern = re.compile(r'\?\s*"[\u2713\u2714\u2717]"\s*:\s*"[\u2013\u2014]"')
    offenders = []
    for p in _ui_sources():
        text = p.read_text(encoding="utf-8")
        for i, line in enumerate(text.splitlines(), 1):
            if pattern.search(line):
                offenders.append(f"{p.relative_to(_FRONTEND)}:{i}")
    assert not offenders, (
        "checkmark/dash glyphs used as icons (use a lucide icon with aria-hidden):\n  "
        + "\n  ".join(offenders)
    )


# ═════════════════════════════════════ runtime Tailwind interpolation

def test_no_runtime_tailwind_class_interpolation():
    """`bg-[var(--${x})]` cannot be seen by Tailwind's scanner, so the class is purged in a
    production build and the element renders TRANSPARENT.

    This is the nastiest of the visual bugs because it passes `tsc`, passes lint, looks
    correct in `next dev` (which has a different scanner path), and only fails in the
    shipped build -- exactly where it is hardest to notice.
    """
    bad = re.compile(r"(?:bg|text|border|ring|fill|stroke)-\[var\(--\$\{")
    offenders = []
    for p in _ui_sources():
        text = p.read_text(encoding="utf-8")
        for i, line in enumerate(text.splitlines(), 1):
            if bad.search(line):
                offenders.append(f"{p.relative_to(_FRONTEND)}:{i}  {line.strip()[:70]}")
    assert not offenders, (
        "runtime-interpolated Tailwind classes will be purged in the production build:\n  "
        + "\n  ".join(offenders)
    )


# ══════════════════════════════════════════════════ icon family discipline

def test_lucide_react_is_a_declared_dependency():
    pkg = json.loads((_FRONTEND / "package.json").read_text(encoding="utf-8"))
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    assert "lucide-react" in deps, (
        "lucide-react must be declared; hand-drawn SVG paths are the clearest tell of a "
        "generated interface"
    )


def test_brand_icons_exports_every_required_mark():
    """The integration and framework surfaces need all of these. A missing mark means a
    card falls back to a coloured blob, which is the thing this release removes."""
    src = (_COMPONENTS / "BrandIcons.tsx").read_text(encoding="utf-8")
    required = [
        "AwsMark", "GcpMark", "AzureMark", "GithubMark", "GitlabMark", "DeepSourceMark",
        "OktaMark", "GoogleWorkspaceMark", "JiraMark", "SlackMark", "CloudflareMark",
        "KubernetesMark", "PostgresMark", "CrowdStrikeMark", "Iso27001Mark", "Soc2Mark",
        "GdprMark", "HipaaMark", "PciDssMark", "NistMark", "MoroccoLoi0908Mark",
    ]
    missing = [m for m in required if f"export function {m}" not in src]
    assert not missing, f"BrandIcons.tsx is missing: {', '.join(missing)}"

    # And every slug must be reachable through the lookup table used by the UI.
    table = src[src.find("BRAND_MARKS"):]
    for slug in ("aws", "gcp", "azure", "github", "deepsource", "okta", "soc2", "gdpr"):
        assert f'{slug}:' in table, f"slug {slug!r} is not in BRAND_MARKS"


def test_icon_stroke_width_is_1_5():
    """2px at 16px reads as a consumer app; 1px disappears on a retina display. 1.5 is the
    enterprise standard, and consistency across 19 integration cards is what makes the
    product look like one system.

    EXEMPTION: BrandIcons.tsx legitimately varies stroke weight (a logo's internal
    proportions are part of the mark). It is a curated, reviewed file.
    """
    bad = re.compile(r"strokeWidth=\{(?!1\.5\})([0-9.]+)\}")
    offenders = []
    for p in _ui_sources():
        if p.name == "BrandIcons.tsx":
            continue
        text = p.read_text(encoding="utf-8")
        for i, line in enumerate(text.splitlines(), 1):
            m = bad.search(line)
            if m:
                offenders.append(
                    f"{p.relative_to(_FRONTEND)}:{i}  strokeWidth={{{m.group(1)}}}"
                )
    assert not offenders, (
        "icon stroke width must be 1.5 outside BrandIcons.tsx:\n  " + "\n  ".join(offenders[:12])
    )


# ════════════════════════════════════════ the design skill document exists

def test_the_design_skill_document_exists_and_is_substantive():
    """The rules are only enforceable if they are written down where a new contributor will
    find them. A stub document is worse than none: it implies the rules were considered."""
    doc = _ROOT / "docs" / "design" / "vanta-enterprise-ui-skill.md"
    assert doc.exists(), "docs/design/vanta-enterprise-ui-skill.md is missing"
    text = doc.read_text(encoding="utf-8")
    assert len(text) > 3000, "the design skill document is too thin to be a real standard"
    for required in ("Emoji", "tabular-nums", "ISO", "WCAG", "BrandIcons", "forbidden"):
        assert required.lower() in text.lower(), f"the skill document does not cover {required!r}"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
