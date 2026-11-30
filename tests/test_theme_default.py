"""First-time visitors receive the light enterprise workspace; saved dark remains supported."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_server_html_defaults_to_light_theme():
    source = (ROOT / "frontend/app/layout.tsx").read_text(encoding="utf-8")
    assert 'className={`${sans.variable}' in source
    assert 'className={`dark ' not in source


def test_prepaint_bootstrap_defaults_to_light_and_respects_saved_dark():
    source = (ROOT / "frontend/lib/bootstrap.ts").read_text(encoding="utf-8")
    assert "?s:'light'" in source
    assert "r.classList.toggle('dark', t==='dark')" in source


def test_theme_provider_hydrates_light_and_can_adopt_saved_dark():
    source = (ROOT / "frontend/lib/theme.tsx").read_text(encoding="utf-8")
    assert 'useState<Theme>("light")' in source
    assert 'setThemeState(isDark ? "dark" : "light")' in source
