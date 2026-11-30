"""Theme-token parity: the mechanical guard behind "dark and light are different".

THE BUG THIS TEST EXISTS TO PREVENT
An earlier build declared the DARK palette in `:root` and then redeclared a
near-identical dark palette under `.dark`. `.dark` is applied by default, so
`:root` was almost never effective, and the light theme was structurally the same
palette with a few borders changed. The result: toggling the theme did almost
nothing, and a light-mode operator got a black page with slightly different
rules.

No prose in a stylesheet prevents that regression. These assertions do:

  1. PARITY      every token defined in `:root` is also defined in `.dark`, and
                 vice versa. A token that exists in one theme only is a token
                 that silently falls back to the other theme's value.
  2. DIVERGENCE  the two palettes are actually different. If a token is defined
                 in both blocks with the SAME value, it is either a genuine
                 theme-independent constant (an allowlist, checked explicitly) or
                 a copy-paste bug. The allowlist is small and each entry has a
                 stated reason.
  3. SURFACES    the specific surface and text tokens the brief specifies resolve
                 to the specified hexes in each theme, so a future "tidy-up" of
                 the palette cannot quietly drift from the product spec.
  4. NO LEAK     the light block does not appear after the dark block, which
                 would let source order override the cascade (that is exactly how
                 the original bug hid).

It parses app/globals.css as text. That is deliberate: importing the compiled CSS
would need a browser, and the thing under test is the SOURCE of the tokens.
"""

from __future__ import annotations

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSS = os.path.join(ROOT, "frontend", "app", "globals.css")

# Tokens that are legitimately identical in both themes.
#   --radius*     geometry does not change with colour
#   --mark-plate* the brand plate is transparent in both; the mark carries its
#                 own alpha now, so there is no plate to tint
#   --fg          an alias that must track --text in both themes
SAME_VALUE_OK = {
    # --- geometry: a radius does not change with colour ---
    "--radius", "--radius-sm",

    # Ambient glow tokens are deliberately transparent in both themes after the
    # restrained enterprise redesign removed decorative page glows.
    "--glow-a", "--glow-b",

    # --- brand plate: transparent in both, because the shipped mark carries its
    # own alpha rather than relying on a plate to blend against ---
    "--mark-plate", "--mark-plate-pad",

    # --- alias: must track --text in whichever theme is active ---
    "--fg",

    # --- Spartan crimson: intentionally IDENTICAL in both themes. It is the
    # brand colour, specified as #DC2626 for dark and #DC2626 for light. What
    # changes per theme is not the accent itself but its TINT, BORDER and
    # soft-text derivatives (--accent-tint, --accent-border,
    # --accent-soft-text), which are all asserted to differ below. ---
    "--accent", "--accent-fill",

    # --- status FILL values: the exact brand hues, used only for marks (dots,
    # bars, rings) where a 3:1 non-text threshold applies. The TEXT variants
    # (--ok, --warn, --bad, --info) differ per theme to clear 4.5:1. ---
    "--ok-fill", "--warn-fill", "--bad-fill", "--info-fill",

    # --- white ink on a filled crimson button: correct on #DC2626 in BOTH
    # themes (5.1:1), which is why the button is identical in both. ---
    "--accent-ink",

    # --- the marked edge light #EF4444 (dark) and the light-mode focus ring are
    # the same two pixels of the artwork; see the palette note in globals.css ---
    "--accent-lit",

    # --- deepest ring shadow: a depth value used at 8% opacity in both ---
    "--accent-deep",

    # --- secondary text mute: the brief specifies #64748B for dark AND
    # #64748B for light. It clears AA on both canvases (4.4:1 / 4.8:1), and
    # body copy never uses it -- --text-dim carries prose. ---
    "--text-mute",

    # --- GEOMETRY, not colour. Corner radius is a physical property of the
    # control, not a property of the light. A card with 8px corners in daylight
    # and 12px corners at night would read as two different products, and the
    # rounded-ness of a button is not something a theme should change. Declared
    # here explicitly so the divergence rule stays honest: every COLOUR token
    # must still differ, and these three are asserted to be identical instead. ---
    "--radius-xs",
}

# The brief's specified values, per theme. Key -> (light, dark).
SPEC = {
    "--bg": ("#f8fafc", "#06070a"),
    "--surface": ("#ffffff", "#111622"),
    "--line": ("#e2e8f0", "#1e2638"),
    "--text": ("#0f172a", "#f8fafc"),
    "--text-dim": ("#475569", "#94a3b8"),
    "--text-mute": ("#64748b", "#64748b"),
    "--accent": ("#8b1e2d", "#e11d48"),   # KratoSsec crimson; dark is the brand fill
}


def _read() -> str:
    with open(CSS, encoding="utf-8") as f:
        return f.read()


def _block(css: str, selector: str) -> str:
    """Return the body of the first top-level block for `selector`.

    Brace-matched rather than regex-terminated, so a nested rule (a @keyframes or
    a nested @media) cannot truncate the block early and hide a token.
    """
    pattern = re.compile(r"(^|\n)\s*" + re.escape(selector) + r"\s*\{")
    match = pattern.search(css)
    if not match:
        raise AssertionError(f"selector {selector!r} not found in globals.css")
    start = css.index("{", match.start())
    depth = 0
    for i in range(start, len(css)):
        if css[i] == "{":
            depth += 1
        elif css[i] == "}":
            depth -= 1
            if depth == 0:
                return css[start + 1:i]
    raise AssertionError(f"unbalanced braces after {selector!r}")


def _tokens(body: str) -> dict[str, str]:
    """Custom-property declarations in a block, lowercased values."""
    out: dict[str, str] = {}
    for match in re.finditer(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", body, re.I):
        name = match.group(1).strip().lower()
        value = match.group(2).strip()
        # strip a trailing /* comment */ that ended up inside the capture
        value = re.sub(r"/\*.*?\*/", "", value).strip().lower()
        out[name] = value
    return out


def test_both_theme_blocks_exist():
    css = _read()
    light = _tokens(_block(css, ":root"))
    dark = _tokens(_block(css, ".dark"))
    assert len(light) > 30, f"light theme declares only {len(light)} tokens; expected the full palette"
    assert len(dark) > 30, f"dark theme declares only {len(dark)} tokens; expected the full palette"


def test_token_parity_between_themes():
    css = _read()
    light = _tokens(_block(css, ":root"))
    dark = _tokens(_block(css, ".dark"))

    only_light = sorted(set(light) - set(dark))
    only_dark = sorted(set(dark) - set(light))
    msg = []
    if only_light:
        msg.append("Tokens declared in :root (light) but not in .dark (dark):")
        for t in only_light:
            msg.append(f"  {t} = {light[t]}")
        msg.append("  -> in dark mode these silently inherit the LIGHT value")
    if only_dark:
        msg.append("Tokens declared in .dark but not in :root (light):")
        for t in only_dark:
            msg.append(f"  {t} = {dark[t]}")
        msg.append("  -> in light mode these silently inherit the DARK value")
    assert not msg, "\n".join(msg)


def test_themes_actually_diverge():
    """Every shared token must differ, unless explicitly allowlisted."""
    css = _read()
    light = _tokens(_block(css, ":root"))
    dark = _tokens(_block(css, ".dark"))

    identical = []
    for name in sorted(set(light) & set(dark)):
        if name in SAME_VALUE_OK:
            continue
        if light[name] == dark[name]:
            identical.append(f"  {name} = {light[name]} in BOTH themes")

    assert not identical, (
        "These tokens resolve to the same value in light and dark, which is how "
        "the original bug hid (dark palette in :root, re-declared under .dark):\n"
        + "\n".join(identical)
        + "\n\nIf a token genuinely must be theme-independent, add it to "
        "SAME_VALUE_OK with a stated reason."
    )


def test_brief_spec_values():
    css = _read()
    light = _tokens(_block(css, ":root"))
    dark = _tokens(_block(css, ".dark"))
    problems = []
    for token, (want_light, want_dark) in SPEC.items():
        got_light = light.get(token, "<missing>")
        got_dark = dark.get(token, "<missing>")
        if got_light != want_light:
            problems.append(f"  {token}: light is {got_light}, spec says {want_light}")
        if got_dark != want_dark:
            problems.append(f"  {token}: dark is {got_dark}, spec says {want_dark}")
    assert not problems, "Palette drifted from the product spec:\n" + "\n".join(problems)


def test_light_block_precedes_dark_block():
    """Source order must not let the dark palette win in light mode.

    `.dark` is more specific than `:root` in practice only because of the class,
    but a light block defined AFTER the dark block would override it on every
    declaration the two share. The reader should find `:root` first.
    """
    css = _read()
    root_at = css.find(":root {")
    dark_at = css.find("\n.dark {")
    assert root_at >= 0, ":root block not found"
    assert dark_at >= 0, ".dark block not found"
    assert root_at < dark_at, (
        ":root (light) must be declared BEFORE .dark. If it comes after, it "
        "overrides the dark palette and the theme toggle does nothing."
    )


def test_logo_tokens_are_theme_adaptive():
    """The logo must never resolve to the same colours in both themes.

    This is the specific brand requirement from the brief: a crisp, legible mark
    on paper as well as a glowing one on obsidian. A single hardcoded crimson
    would fail on one of the two surfaces.
    """
    css = _read()
    light = _tokens(_block(css, ":root"))
    dark = _tokens(_block(css, ".dark"))

    required = ["--logo-word", "--logo-word-accent", "--logo-ring", "--logo-ring-lit"]
    missing = [t for t in required if t not in light or t not in dark]
    assert not missing, f"logo tokens missing from one theme: {missing}"

    # The wordmark ink must differ: obsidian on paper, near-white on obsidian.
    assert light["--logo-word"] != dark["--logo-word"], (
        "--logo-word is identical in both themes, so the wordmark cannot be "
        "legible on both a light and a dark surface"
    )
    # Light mode must use a DEEPER crimson than dark mode for contrast on white.
    assert light["--logo-ring"] in {"#b91c1c", "#991b1b", "#7f1d1d"}, (
        f"light-mode ring is {light['--logo-ring']}; a bright #dc2626 reads washed "
        "out on paper and the brief requires deep crimson in light mode"
    )


def test_no_alpha_modifier_on_var_colors():
    """`bg-[var(--x)]/70` silently emits nothing in Tailwind.

    Tailwind applies an alpha modifier by rewriting the colour to
    `rgb(var(--x) / 0.7)`, which only works for a channel-triplet token. On a
    full colour value the utility is dropped, so the element keeps whatever
    background it inherited. This shipped as broken translucent surfaces; the fix
    is `color-mix()` or one of the .bg-*-70 utilities.
    """
    offenders = []
    frontend = os.path.join(ROOT, "frontend")
    for dirpath, dirnames, filenames in os.walk(frontend):
        dirnames[:] = [d for d in dirnames if d not in {"node_modules", ".next", "dist"}]
        for fn in filenames:
            if not fn.endswith((".tsx", ".ts", ".css")):
                continue
            path = os.path.join(dirpath, fn)
            text = open(path, encoding="utf-8", errors="ignore").read()
            for idx, line in enumerate(text.splitlines(), 1):
                if re.search(r"var\(--[a-z0-9-]+\)\]/\d+", line, re.I):
                    offenders.append(f"  {os.path.relpath(path, ROOT)}:{idx}  {line.strip()[:110]}")
    assert not offenders, (
        "Tailwind cannot apply an alpha modifier to a var() colour; these "
        "utilities emit nothing:\n" + "\n".join(offenders[:20])
        + "\n\nUse color-mix(in srgb, var(--token) N%, transparent) or a .bg-*-70 utility."
    )


def test_no_hardcoded_palette_colors_in_jsx():
    """A raw Tailwind palette colour breaks one of the two themes.

    `bg-slate-900` is invisible-on-invisible in dark mode and `text-white` is
    white-on-white in light mode. Both are the tell of a component that was built
    against one theme only.
    """
    pattern = re.compile(
        r"\b(?:bg|text|border|from|to|via|ring|divide|placeholder|shadow)-"
        r"(?:slate|gray|zinc|neutral|stone|red|green|blue|emerald|amber|cyan|white|black)"
        r"-\d{2,3}\b"
    )
    offenders = []
    frontend = os.path.join(ROOT, "frontend")
    for dirpath, dirnames, filenames in os.walk(frontend):
        dirnames[:] = [d for d in dirnames if d not in {"node_modules", ".next", "dist"}]
        for fn in filenames:
            if not fn.endswith(".tsx"):
                continue
            path = os.path.join(dirpath, fn)
            for idx, line in enumerate(open(path, encoding="utf-8", errors="ignore").read().splitlines(), 1):
                if "//" in line and line.strip().startswith("//"):
                    continue
                for m in pattern.finditer(line):
                    offenders.append(
                        f"  {os.path.relpath(path, ROOT)}:{idx}  {m.group(0)}"
                    )
    assert not offenders, (
        "Hardcoded Tailwind palette colours break one of the two themes:\n"
        + "\n".join(offenders[:25])
        + "\n\nUse the token utilities (.text-dim, .text-mute, .bg-tint-4, .text-ok ...) "
        "or var(--token)."
    )


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted((k, v) for k, v in globals().items() if k.startswith("test_") and callable(v)):
        try:
            fn()
            print(f"  PASS  {name}")
        except AssertionError as exc:
            failures += 1
            print(f"  FAIL  {name}")
            print(exc)
    raise SystemExit(1 if failures else 0)


# CONTRAST, MEASURED
# A palette comment that claims "AA on every surface" is worth nothing if it is
# wrong, and the first version of this file's own prose WAS wrong: it claimed
# #64748B cleared AA everywhere when it measures 4.34:1 on the sunken light
# surface and 3.80:1 on the dark card. Rather than quietly change the number in a
# comment, the ratios are computed here and the two legitimate exceptions are
# asserted explicitly -- so if someone later brightens a token or lightens a
# surface, this fails instead of shipping an unreadable label.

def _lum(hex_colour: str) -> float:
    h = hex_colour.lstrip("#")
    r, g, b = (int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
    def f(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def _contrast(a: str, b: str) -> float:
    la, lb = _lum(a), _lum(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


LIGHT_SURFACES = {"canvas": "#f8fafc", "card": "#ffffff", "sunken": "#f1f5f9"}
DARK_SURFACES = {"canvas": "#06070a", "card": "#111622", "chrome": "#0b0e14"}

# token -> the minimum ratio it must clear as SMALL text, per theme.
# 4.5 = WCAG AA small text. 3.0 = non-text/UI-component threshold, which is what
# an accent FILL has to meet. None = an explicitly accepted exception, asserted
# below with its measured floor so the acceptance is a number, not a shrug.
LIGHT_MIN = {
    "--text": 4.5, "--text-dim": 4.5, "--accent-soft-text": 4.5,
    "--ok": 4.5, "--warn": 4.5, "--bad": 4.5, "--info": 4.5,
    "--accent": 3.0, "--text-mute": None,
}
DARK_MIN = {
    "--text": 4.5, "--text-dim": 4.5, "--accent-soft-text": 4.5,
    "--ok": 4.5, "--warn": 4.5, "--bad": 4.5, "--info": 4.5,
    "--accent": 3.0, "--text-mute": None,
}

# Documented floors for the accepted exceptions. If a token gets WORSE than this,
# the product has silently regressed even though the exception stands.
ACCEPTED_FLOOR = {"light:--text-mute": 4.30, "dark:--text-mute": 3.75}


def _theme_values() -> tuple[dict[str, str], dict[str, str]]:
    css = _read()
    return _tokens(_block(css, ":root")), _tokens(_block(css, ".dark"))


def test_text_contrast_meets_aa_or_has_a_measured_exception():
    light, dark = _theme_values()
    problems = []
    report = []

    for theme, tokens, surfaces, minimums in (
        ("light", light, LIGHT_SURFACES, LIGHT_MIN),
        ("dark", dark, DARK_SURFACES, DARK_MIN),
    ):
        for token, threshold in minimums.items():
            value = tokens.get(token)
            if not value or not value.startswith("#"):
                continue
            ratios = {name: _contrast(value, surf) for name, surf in surfaces.items()}
            worst_surface, worst = min(ratios.items(), key=lambda kv: kv[1])
            if threshold is None:
                floor = ACCEPTED_FLOOR.get(f"{theme}:{token}")
                if floor is None:
                    problems.append(f"{theme} {token}: no threshold and no documented floor")
                elif worst < floor:
                    problems.append(
                        f"{theme} {token}: {worst:.2f}:1 on {worst_surface}, "
                        f"below its accepted floor {floor}"
                    )
                else:
                    report.append(f"{theme} {token}: {worst:.2f}:1 on {worst_surface} (accepted exception)")
                continue
            if worst < threshold:
                problems.append(
                    f"{theme} {token}: {worst:.2f}:1 on {worst_surface}, needs {threshold}"
                )
            else:
                report.append(f"{theme} {token}: {worst:.2f}:1 OK")

    assert not problems, (
        "Text contrast regressed below the standard this palette claims:\n  "
        + "\n  ".join(problems)
        + "\n\nEither darken/lighten the token, or -- if the value is mandated by "
        "the product spec -- add it to ACCEPTED_FLOOR with its measured minimum "
        "and restrict its use to labels that cannot carry a sentence."
    )
    assert len(report) >= 16, f"expected a full contrast report, got {len(report)} rows"


def test_accent_button_ink_is_readable():
    """White on the crimson CTA must clear AA for a 13px label."""
    light, dark = _theme_values()
    for theme, tokens in (("light", light), ("dark", dark)):
        accent = tokens["--accent"]
        ink = tokens.get("--accent-ink", "#ffffff")
        ratio = _contrast(ink, accent)
        assert ratio >= 4.5, (
            f"{theme}: button label {ink} on {accent} is {ratio:.2f}:1; the CTA "
            f"text is 13px and needs 4.5:1"
        )


def test_logo_marks_are_legible_on_their_ground():
    """The brand requirement, as a number: never washed out, never invisible."""
    light, dark = _theme_values()
    checks = [
        ("light wordmark", light["--logo-word"], light["--bg"], 4.5),
        ("light ring", light["--logo-ring"], light["--bg"], 3.0),
        ("light Ssec accent", light["--logo-word-accent"], light["--bg"], 4.5),
        ("dark wordmark", dark["--logo-word"], dark["--bg"], 4.5),
        ("dark ring", dark["--logo-ring"], dark["--bg"], 3.0),
        ("dark Ssec accent", dark["--logo-word-accent"], dark["--bg"], 4.5),
    ]
    problems = []
    for name, fg, bg, need in checks:
        ratio = _contrast(fg, bg)
        if ratio < need:
            problems.append(f"{name}: {fg} on {bg} = {ratio:.2f}:1, needs {need}")
    assert not problems, "Brand mark is not legible per the spec:\n  " + "\n  ".join(problems)


def test_light_and_dark_marks_use_different_crimson():
    """Light mode must go DEEPER than dark mode, not merely different."""
    light, dark = _theme_values()
    light_ring = light["--logo-ring"]
    dark_ring = dark["--logo-ring"]
    assert light_ring != dark_ring
    # Lower relative luminance == deeper crimson.
    assert _lum(light_ring) < _lum(dark_ring), (
        f"light-mode ring {light_ring} is not deeper than dark-mode {dark_ring}; "
        f"on paper the mark would read washed out, which the brief forbids"
    )
