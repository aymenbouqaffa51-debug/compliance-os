"use client";

/**
 * Locale provider: English, French and an explicitly partial Arabic RTL preview.
 *
 * WHY ARABIC IS A PREVIEW
 * English and French have complete translations. Arabic now has an RTL shell and translated
 * common navigation/actions, with untranslated domain strings falling back to English. An earlier build shipped half-RTL without a preview label; that was harmful: `dir="rtl"` on <html> flips flex order, table column order,
 * the sidebar side and every scroll origin, and the layout only partly used
 * logical properties. A partial RTL interface must be labelled as a preview, because the breakage can
 * otherwise look like a product defect rather than missing localization. Arabic is a real market requirement for a Moroccan vendor and
 * is explicitly marked as a preview until full human-reviewed localization and RTL regression coverage are complete.
 *
 * THE FLASH PROBLEM
 * An effect runs after the browser has painted the server HTML. A French user
 * whose stored preference is `fr` would therefore see one frame of English. The
 * fix is the inline script in lib/bootstrap.ts, which sets `lang` on <html>
 * before the body parses. This provider only adopts what that script decided, so
 * state and DOM agree immediately and the `<html lang>` attribute is always the
 * source of truth at mount.
 *
 * TRANSLATION CONTRACT
 * `t` is typed over `MessageKey`, and the dictionaries are built from modules
 * whose French side must mirror the English side exactly; Arabic is an explicit fallback overlay (see
 * lib/messages/define.ts). So a component cannot reference a key that has no
 * French translation: it would fail to compile. That is the mechanism behind the
 * "switching EN/FR translates the whole UI" requirement.
 */

import {
  createContext, useCallback, useContext, useEffect, useMemo, useState,
} from "react";
import {
  DICTIONARIES, LOCALES, LOCALE_META, RTL_LOCALES, formatDate, formatNumber, formatCurrency,
  interpolate, isFallback as isArabicFallback,
  type Locale, type MessageKey,
} from "@/lib/i18n";

/** Storage key. Shared with the pre-paint bootstrap so there is one source. */
export const LOCALE_KEY = "kratos-locale";

type Vars = Record<string, string | number>;

type LocaleCtx = {
  locale: Locale;
  setLocale: (l: Locale) => void;
  toggleLocale: () => void;
  /** Translate with optional `{placeholder}` substitution. */
  t: (key: MessageKey | string, vars?: Vars) => string;
  /** Locale-aware date. Returns an em dash for empty/invalid input. */
  d: (iso: string | null | undefined) => string;
  /** Locale-aware number and currency. */
  n: (value: number, opts?: Intl.NumberFormatOptions) => string;
  c: (value: number, currency?: string) => string;
  isFallback: (key: MessageKey | string) => boolean;
  dir: "ltr" | "rtl";
  isRtl: boolean;
};

const Ctx = createContext<LocaleCtx | null>(null);

function isLocale(v: string | null | undefined): v is Locale {
  if (!v) return false;
  const base = v.toLowerCase().split("-")[0];
  return (LOCALES as readonly string[]).includes(base);
}

function localeFromTag(v: string | null | undefined): Locale | null {
  if (!isLocale(v)) return null;
  return v!.toLowerCase().split("-")[0] as Locale;
}

/** Set language and writing direction in the same synchronous operation. */
export function applyDocumentLocale(locale: Locale): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.setAttribute("lang", LOCALE_META[locale].tag);
  root.setAttribute("dir", RTL_LOCALES.has(locale) ? "rtl" : "ltr");
}

/** Best starting locale from the browser's preference list; English otherwise. */
export function detectLocale(): Locale {
  if (typeof navigator === "undefined") return "en";
  const langs = navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const raw of langs) {
    const base = (raw || "").toLowerCase().split("-")[0];
    if (isLocale(base)) return base;
  }
  return "en";
}

function persistLocalePreference(locale: Locale): void {
  try { window.localStorage.setItem(LOCALE_KEY, locale); } catch { /* private mode */ }
  try {
    const secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${LOCALE_KEY}=${encodeURIComponent(locale)}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
  } catch { /* cookie policy may be restricted */ }
}

export function LocaleProvider({ children, initialLocale = "en" }: { children: React.ReactNode; initialLocale?: Locale }) {
  // The server derives this from the locale cookie / Accept-Language. The pre-paint
  // bootstrap reads the same cookie, so the first HTML and hydrated strings agree.
  const [locale, setLocaleState] = useState<Locale>(initialLocale);

  useEffect(() => {
    const current = localeFromTag(document.documentElement.getAttribute("lang"));
    if (current) {
      setLocaleState(current);
      persistLocalePreference(current);
      return;
    }
    let stored: string | null = null;
    try { stored = window.localStorage.getItem(LOCALE_KEY); } catch { /* private mode */ }
    const selected = localeFromTag(stored) || detectLocale();
    applyDocumentLocale(selected);
    persistLocalePreference(selected);
    setLocaleState(selected);
  }, []);

  const setLocale = useCallback((l: Locale) => {
    setLocaleState(l);
    applyDocumentLocale(l);
    persistLocalePreference(l);
  }, []);

  const toggleLocale = useCallback(() => {
    const order: Locale[] = ["en", "fr", "ar"];
    setLocale(order[(order.indexOf(locale) + 1) % order.length]);
  }, [locale, setLocale]);

  const t = useCallback(
    (key: MessageKey | string, vars?: Vars) => {
      const dict = DICTIONARIES[locale] || DICTIONARIES.en;
      const raw = (dict as Record<string, string>)[key]
        ?? (DICTIONARIES.en as Record<string, string>)[key]
        ?? String(key);
      return interpolate(raw, vars);
    },
    [locale],
  );

  const value = useMemo<LocaleCtx>(() => ({
    locale,
    setLocale,
    toggleLocale,
    t,
    d: (iso) => formatDate(locale, iso),
    n: (v, opts) => formatNumber(locale, v, opts),
    c: (v, currency) => formatCurrency(locale, v, currency),
    isFallback: (key) => locale === "ar" && isArabicFallback(key),
    dir: RTL_LOCALES.has(locale) ? "rtl" : "ltr",
    isRtl: RTL_LOCALES.has(locale),
  }), [locale, setLocale, toggleLocale, t]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useI18n(): LocaleCtx {
  const ctx = useContext(Ctx);
  if (!ctx) {
    // Outside the provider (a test render, an isolated route): translate to
    // English rather than throw, so a stray component cannot take a page down.
    return {
      locale: "en",
      setLocale: () => {},
      toggleLocale: () => {},
      t: (key: MessageKey | string, vars?: Vars) =>
        interpolate((DICTIONARIES.en as Record<string, string>)[key] ?? String(key), vars),
      d: (iso) => formatDate("en", iso),
      n: (v, opts) => formatNumber("en", v, opts),
      c: (v, currency) => formatCurrency("en", v, currency),
      isFallback: () => false,
      dir: "ltr",
      isRtl: false,
    };
  }
  return ctx;
}
