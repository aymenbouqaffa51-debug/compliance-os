"use client";

/**
 * Theme and language controls.
 *
 * Two compact, always-visible controls rather than one settings modal: an
 * operator switches theme and language often enough that burying them costs a
 * click every time. Both are keyboard-operable, announce their state with
 * `aria-pressed`, and keep the platform focus ring.
 *
 * The theme control is a two-state segmented pair, not a dropdown — with exactly
 * two options, showing both is faster AND states which is active, which a
 * dropdown does not. The language control is an EN/FR pair for the same reason;
 * with two locales a menu would be a menu for the sake of looking like a menu.
 */

import { useTheme, type Theme } from "@/lib/theme";
import { useI18n } from "@/lib/locale";
import { LOCALES, LOCALE_META, type Locale } from "@/lib/i18n";

/**
 * The locale list is centralized in lib/i18n.ts. Arabic is explicitly labelled as a
 * preview because only core navigation/common actions are translated in this release.
 */
const SHIPPED: readonly Locale[] = LOCALES;

/** Focus treatment shared by every button in these two controls. */
const FOCUS =
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-lit)] focus-visible:ring-offset-1 focus-visible:ring-offset-[var(--sidebar)]";

const IconSun = ({ size = 15 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none"
       stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" aria-hidden="true">
    <circle cx="12" cy="12" r="4" />
    <path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M19.1 4.9l-1.4 1.4M6.3 17.7l-1.4 1.4" />
  </svg>
);

const IconMoon = ({ size = 15 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none"
       stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M21 12.8A8.5 8.5 0 1 1 11.2 3a6.6 6.6 0 0 0 9.8 9.8Z" />
  </svg>
);

export function ThemeToggle({ compact = false }: { compact?: boolean }) {
  const { theme, setTheme } = useTheme();
  const { t } = useI18n();

  function render(next: Theme, Icon: typeof IconSun, label: string) {
    const active = theme === next;
    return (
      <button
        key={next}
        type="button"
        onClick={() => setTheme(next)}
        aria-pressed={active}
        aria-label={label}
        title={label}
        className={`inline-flex h-7 items-center gap-1.5 rounded-[6px] px-2 text-[11.5px] font-medium transition ${FOCUS} ${
          active
            ? "bg-[var(--surface)] text-[var(--text)] shadow-[var(--shadow-1)]"
            : "text-mute hover:text-[var(--text)]"
        }`}
      >
        <Icon size={13} />
        {!compact && <span>{label}</span>}
      </button>
    );
  }

  return (
    <div
      role="group"
      aria-label={t("shell.theme")}
      className="inline-flex items-center gap-0.5 rounded-[8px] border border-line bg-[var(--surface-2)] p-0.5"
    >
      {render("dark", IconMoon, t("shell.themeDark"))}
      {render("light", IconSun, t("shell.themeLight"))}
    </div>
  );
}

/**
 * Language switcher: a two-state segmented control (EN | FR).
 *
 * Each label is rendered in its OWN language ("English" / "Français"), because a
 * language menu that says "French" to a French speaker is a small but real
 * discourtesy — and because an operator scanning for their own language
 * recognises the native spelling instantly. These two endonyms are the only
 * non-English strings that ever appear while English is active, and they are
 * data about the languages themselves, not translated interface copy.
 */
export function LanguageToggle({ compact = false }: { compact?: boolean }) {
  const { locale, setLocale, t } = useI18n();

  return (
    <div
      role="group"
      aria-label={t("shell.language")}
      className="inline-flex items-center gap-0.5 rounded-[8px] border border-line bg-[var(--surface-2)] p-0.5"
    >
      {SHIPPED.map((l: Locale) => {
        const active = l === locale;
        return (
          <button
            key={l}
            type="button"
            onClick={() => setLocale(l)}
            aria-pressed={active}
            aria-label={l === "ar" ? "Arabic preview; some detailed copy remains in English" : LOCALE_META[l].label}
            title={l === "ar" ? "Arabic preview — full translation coverage is in progress" : LOCALE_META[l].label}
            lang={LOCALE_META[l].tag}
            className={`inline-flex h-7 items-center rounded-[6px] px-2 font-mono text-[10.5px] font-semibold tracking-[.06em] transition ${FOCUS} ${
              active
                ? "bg-[var(--surface)] text-[var(--text)] shadow-[var(--shadow-1)]"
                : "text-mute hover:text-[var(--text)]"
            }`}
          >
            <span className={l === "ar" ? "font-arabic" : undefined}>
              {compact ? LOCALE_META[l].short : LOCALE_META[l].label}
            </span>
          </button>
        );
      })}
    </div>
  );
}
