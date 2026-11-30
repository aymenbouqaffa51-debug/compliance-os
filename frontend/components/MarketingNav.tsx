"use client";

/**
 * Marketing navigation — the sticky glassmorphic header on `/`, `/legal` and
 * every other public surface that reuses this chrome.
 *
 * THREE DECISIONS WORTH KNOWING ABOUT
 *
 * 1. AUTHENTICATION IS READ IN AN EFFECT, NOT DURING RENDER.
 *    `getToken()` touches `localStorage`. Reading it in the render body would make
 *    the server HTML differ from the first client HTML and produce a hydration
 *    mismatch — React would then throw away and re-render the header, which is
 *    visible as a flicker on the most-viewed element of the page. The effect runs
 *    after hydration, so the server render stays static and the swap from
 *    "Sign In" to "Open Workspace" is a state update React is allowed to make.
 *
 * 2. THE MOBILE MENU IS A REAL DISCLOSURE.
 *    It is a button with `aria-expanded` + `aria-controls`, the panel is a `<nav>`
 *    with its own label, and Escape closes it. A buyer opening this page on a
 *    phone at a conference is a genuine traffic source, so the menu is not an
 *    afterthought: it repeats the language and theme controls, because the header
 *    row is the first thing that has to collapse at 360px.
 *
 * 3. NO HARDCODED COLOURS.
 *    Every surface is a token (`.glass`, `border-line`, `text-dim`). The same
 *    header is therefore correct in both themes, and a light-mode visitor gets
 *    the white topbar with a slate hairline instead of a dark bar with invisible
 *    dark-on-dark links.
 */

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { BrandLogo } from "@/components/BrandLogo";
import { LanguageToggle, ThemeToggle } from "@/components/ui/ThemeLocale";
import { IconArrowRight, IconClose, IconMenu } from "@/components/ui/Icons";
import { useI18n } from "@/lib/locale";

import type { MessageKey } from "@/lib/i18n";

type NavLink = { href: string; key: MessageKey };

/**
 * Anchor links into the landing page's own sections. They are section ids on `/`,
 * so the hrefs are absolute-with-hash (`/#platform`) rather than bare hashes:
 * on `/legal` a bare `#pricing` would scroll nowhere, and `/#pricing` navigates
 * home and lands on the section — one component, correct on both routes.
 */
const LINKS: NavLink[] = [
  { href: "/#platform", key: "mk.nav.platform" },
  { href: "/#frameworks", key: "mk.nav.frameworks" },
  { href: "/#security-engine", key: "mk.nav.securityEngine" },
  { href: "/#pricing", key: "mk.nav.pricing" },
  { href: "/#trust", key: "mk.nav.trustCenter" },
  { href: "/#who", key: "mk.nav.who" },
  { href: "/#why", key: "mk.nav.why" },
  { href: "/#faq", key: "mk.nav.faq" },
];

export function MarketingNav() {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const [authed, setAuthed] = useState(false);
  const panelRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);

  // Post-hydration only: see note 1 in the file header.
  //
  // The session is an httpOnly cookie, so script cannot see whether one exists. Asking the
  // server is the only honest answer, and it stays correct after a server-side logout (the
  // cookie may survive in the jar but the endpoint refuses it). A failure of any kind is
  // treated as anonymous: the worst case is a "Sign in" link shown to a signed-in user, which
  // is recoverable; the reverse would be a header implying a session that does not exist.
  useEffect(() => {
    let alive = true;
    fetch("/api/auth/me", { credentials: "include" })
      .then((r) => { if (alive) setAuthed(r.ok); })
      .catch(() => { if (alive) setAuthed(false); });
    return () => { alive = false; };
  }, []);

  // Escape closes the mobile panel and returns focus to the trigger, so a
  // keyboard user is never stranded inside a closed panel.
  const close = useCallback(() => {
    setOpen(false);
    triggerRef.current?.focus();
  }, []);

  useEffect(() => {
    if (!open) return;
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") close();
    }
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, close]);

  return (
    <header className="ks-marketing-nav sticky top-0 z-50 border-b border-line">
      <div className="shell flex h-[68px] items-center justify-between gap-4">
        {/* ---- brand ---- */}
        {/* At 360px something has to give way, and it must not be the brand mark.
            The previous version clipped a shrinking box with `overflow-hidden`,
            which cut the final `c` off "KratoSsec" at every width where the box
            was 10px too narrow — a broken-looking asset rather than a responsive
            decision. Instead the mark alone is shown below `sm`, and the full
            lockup from `sm` up, so the logo is always COMPLETE, never truncated. */}
        <Link
          href="/"
          className="flex shrink-0 items-center rounded-[8px] transition hover:opacity-90"
          aria-label="KratoSsec"
        >
          <span className="sm:hidden">
            <BrandLogo size={30} subtitle={null} showWordmark={false} />
          </span>
          <span className="hidden sm:inline-flex">
            <BrandLogo size={30} subtitle={null} />
          </span>
        </Link>

        {/* ---- desktop links ---- */}
        <nav aria-label={t("mk.common.mainNav")} className="hidden items-center gap-6 lg:flex">
          {LINKS.map((l) => (
            <Link
              key={l.href}
              href={l.href}
              className="rounded-[6px] text-[13px] font-medium text-dim transition hover:text-[var(--text)]"
            >
              {t(l.key)}
            </Link>
          ))}
        </nav>

        {/* ---- desktop actions ---- */}
        <div className="hidden items-center gap-2 lg:flex">
          <LanguageToggle compact />
          <ThemeToggle compact />
          <span aria-hidden="true" className="mx-1 h-5 w-px bg-[var(--line)]" />
          {authed ? (
            <Link href="/dashboard" className="btn-primary px-4 py-2">
              {t("mk.common.openWorkspace")}
              <IconArrowRight size={13} />
            </Link>
          ) : (
            <>
              <Link href="/login" className="btn-subtle px-3 py-2 text-[13px] text-dim">
                {t("mk.common.signIn")}
              </Link>
              <Link href="/register" className="btn-primary px-4 py-2">
                {t("mk.common.startFree")}
                <IconArrowRight size={13} />
              </Link>
            </>
          )}
        </div>

        {/* ---- mobile controls: language + theme stay reachable at 360px ---- */}
        <div className="flex flex-none items-center gap-1.5 lg:hidden">
          <LanguageToggle compact />
          <ThemeToggle compact />
          <button
            ref={triggerRef}
            type="button"
            onClick={() => setOpen((v) => !v)}
            aria-expanded={open}
            aria-controls="marketing-mobile-menu"
            aria-label={open ? t("mk.common.closeMenu") : t("mk.common.openMenu")}
            className="inline-flex h-9 w-9 items-center justify-center rounded-[9px] border border-line bg-[var(--surface)] text-dim transition hover:text-[var(--text)]"
          >
            {open ? <IconClose size={16} /> : <IconMenu size={16} />}
          </button>
        </div>
      </div>

      {/* ---- mobile panel ---- */}
      <div
        id="marketing-mobile-menu"
        ref={panelRef}
        hidden={!open}
        className="border-t border-line bg-[var(--surface)] lg:hidden"
      >
        <nav aria-label={t("mk.common.mobileNav")} className="shell flex flex-col gap-1 py-4">
          {LINKS.map((l) => (
            <Link
              key={l.href}
              href={l.href}
              onClick={() => setOpen(false)}
              className="rounded-[8px] px-2 py-2.5 text-[14px] font-medium text-dim transition hover:bg-[var(--tint-4)] hover:text-[var(--text)]"
            >
              {t(l.key)}
            </Link>
          ))}

          <div className="divider my-2" />

          {authed ? (
            <Link
              href="/dashboard"
              onClick={() => setOpen(false)}
              className="btn-primary justify-center py-2.5"
            >
              {t("mk.common.openWorkspace")}
              <IconArrowRight size={13} />
            </Link>
          ) : (
            <div className="flex flex-col gap-2">
              <Link
                href="/login"
                onClick={() => setOpen(false)}
                className="btn-ghost justify-center py-2.5"
              >
                {t("mk.common.signIn")}
              </Link>
              <Link
                href="/register"
                onClick={() => setOpen(false)}
                className="btn-primary justify-center py-2.5"
              >
                {t("mk.common.startFree")}
                <IconArrowRight size={13} />
              </Link>
            </div>
          )}
        </nav>
      </div>
    </header>
  );
}

export default MarketingNav;
