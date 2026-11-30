from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_locale_cookie_is_the_server_and_prepaint_source_of_truth():
    layout = (ROOT / "frontend/app/layout.tsx").read_text(encoding="utf-8")
    bootstrap = (ROOT / "frontend/lib/bootstrap.ts").read_text(encoding="utf-8")
    provider = (ROOT / "frontend/lib/locale.tsx").read_text(encoding="utf-8")
    assert 'requestHeaders.get("cookie")' in layout
    assert 'localeCookie.slice("kratos-locale=".length)' in layout
    assert '<LocaleProvider initialLocale={initialLocale}>' in layout
    assert "var cookie=(document.cookie||'')" in bootstrap
    assert "var l=(c&&shipped.indexOf(c)>=0)?c:" in bootstrap
    assert 'r.setAttribute(\'dir\',meta[l].dir)' in bootstrap
    assert "initialLocale = \"en\"" in provider
    assert "document.cookie = `${LOCALE_KEY}=" in provider
    assert 'locale === "ar"' in provider


def test_arabic_translation_contract_covers_the_requested_funnel_surfaces():
    i18n = (ROOT / "frontend/lib/i18n.ts").read_text(encoding="utf-8")
    for marker in ("auth.ar", "marketing.ar", "onboarding.ar", 'ar: { label: "العربية"', 'new Set<Locale>(["ar"])'):
        assert marker in i18n
    for rel in (
        "frontend/lib/messages/auth.ts",
        "frontend/lib/messages/marketing.ts",
        "frontend/lib/messages/onboarding.ts",
    ):
        assert "defineMessagesRtl" in (ROOT / rel).read_text(encoding="utf-8")
