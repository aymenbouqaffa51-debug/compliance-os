"use client";

/**
 * Theme provider.
 *
 * About forty lines, no dependency. The hard part is not the toggle — it is
 * applying the choice BEFORE first paint so a light-mode user never sees a black
 * flash. That is `themeBootstrapScript()` inlined in <head> (see
 * app/layout.tsx). This provider only keeps React state in sync with what that
 * script already decided, so the two never disagree at a moment the user can see.
 *
 * The switch is a `dark` CLASS on <html> — not a data attribute, not a media
 * query. See the long note in app/globals.css for why: a media query makes the
 * OS the only authority, and an operator must be able to override it. Persisted
 * under `kratos-theme`.
 */

import {
  createContext, useCallback, useContext, useEffect, useMemo, useState,
} from "react";
import { THEME_KEY } from "@/lib/bootstrap";

export type Theme = "dark" | "light";

export { THEME_KEY };

type ThemeCtx = {
  theme: Theme;
  setTheme: (t: Theme) => void;
  toggle: () => void;
  /** False until the effect has adopted the value the inline script set. */
  resolved: boolean;
};

const Ctx = createContext<ThemeCtx | null>(null);

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  // Starts at light to match the server-rendered HTML. The pre-paint bootstrap
  // applies a saved dark preference before rendering; this effect adopts it.
  const [theme, setThemeState] = useState<Theme>("light");
  const [resolved, setResolved] = useState(false);

  useEffect(() => {
    const isDark = document.documentElement.classList.contains("dark");
    setThemeState(isDark ? "dark" : "light");
    setResolved(true);
  }, []);

  const setTheme = useCallback((t: Theme) => {
    setThemeState(t);
    const root = document.documentElement;
    root.classList.toggle("dark", t === "dark");
    root.style.colorScheme = t;
    try { window.localStorage.setItem(THEME_KEY, t); } catch { /* private mode */ }
  }, []);

  const toggle = useCallback(
    () => setTheme(theme === "dark" ? "light" : "dark"),
    [theme, setTheme],
  );

  const value = useMemo(
    () => ({ theme, setTheme, toggle, resolved }),
    [theme, setTheme, toggle, resolved],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useTheme(): ThemeCtx {
  const ctx = useContext(Ctx);
  if (!ctx) {
    // Outside the provider: a working default rather than a crash, so an
    // isolated route or a test render cannot take a page down.
    return { theme: "light", setTheme: () => {}, toggle: () => {}, resolved: false };
  }
  return ctx;
}
