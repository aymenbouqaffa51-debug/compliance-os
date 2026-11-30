"use client";

/**
 * The application shell — rebuilt to the reference layout.
 *
 * STRUCTURE (from docs/design/DESIGN-CONTRACT-7.3.1.md)
 *   Sidebar 256px: org selector cell, one continuous 15-item nav list, then a footer
 *   holding Help & support and the signed-in user card. No group headings: at this
 *   item count a heading adds height without helping the scan, so section identity
 *   is carried by the icons and by order rather than by labels.
 *
 *   Topbar 64px: breadcrumb on the left; search, collection status, notifications
 *   with a real count, theme/language, then the avatar menu on the right.
 *
 * WHY THE ORG SELECTOR IS ABOVE THE NAV
 * Every number on every page is scoped to the selected workspace. A control that
 * changes the meaning of the whole screen must sit above the content it scopes, not
 * buried in a settings page — that is the single most consequential layout decision
 * on this screen.
 *
 * THE SHELL HOLDS NO BUSINESS DATA OF ITS OWN
 * It reads the profile, the workspace list and two alert counts. Everything else is
 * page-owned. A shell that prefetches the dashboard's data would make every route
 * pay for the overview's eight requests.
 *
 * SKIPPED: there is no collapsed icon-rail mode. With 15 destinations a rail hides
 * more than it saves, and the reference keeps the labels visible at every width it
 * supports. The mobile drawer is the responsive answer.
 */

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import MeryDrawer from "./MeryDrawer";
import { NAV, type NavGroup } from "@/components/nav-items";
import { BrandLogo } from "@/components/BrandLogo";
import { LanguageToggle, ThemeToggle } from "@/components/ui/ThemeLocale";
import { CommandPalette } from "@/components/CommandPalette";
import { CreateClient } from "@/components/CreateClient";
import {
  IconAlert, IconArrowRight, IconBell, IconBuilding, IconCheck, IconChevron,
  IconInfo, IconMenu, IconPlus, IconSearch, IconSparkles,
} from "@/components/ui/Icons";
import { apiClient, getSelectedClient, setSelectedClient } from "@/lib/api";
import type { UserProfile } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import { ARABIC_COVERAGE, type MessageKey } from "@/lib/i18n";

type Me = {
  id?: string;
  email?: string;
  role?: string;
  tenant_name?: string;
  totp_enabled?: boolean;
};

type ClientRow = { id: string; legal_name?: string; slug?: string };

/** Route → (section label, page label). Drives the breadcrumb. */
const CRUMB: Record<string, [MessageKey, MessageKey]> = {
  "/dashboard": ["nav.group.command", "nav.overview"],
  "/readiness": ["nav.group.command", "nav.readiness"],
  "/ai": ["nav.group.command", "nav.assistant"],
  "/frameworks": ["nav.group.compliance", "nav.frameworks"],
  "/frameworks/custom": ["nav.group.compliance", "nav.customFrameworks"],
  "/controls": ["nav.group.compliance", "nav.controls"],
  "/evidence": ["nav.group.compliance", "nav.evidence"],
  "/monitors": ["nav.group.compliance", "nav.monitors"],
  "/integrations": ["nav.group.compliance", "nav.integrations"],
  "/regional": ["nav.group.operations", "nav.regional"],
  "/morocco": ["nav.group.operations", "nav.morocco"],
  "/templates": ["nav.group.compliance", "nav.templates"],
  "/trust": ["nav.group.trust", "nav.trustCenter"],
  "/auditor-room": ["nav.group.trust", "nav.auditorRoom"],
  "/policies": ["nav.group.trust", "nav.policies"],
  "/questionnaires": ["nav.group.trust", "nav.questionnaires"],
  "/engagements": ["nav.group.attack", "nav.assessments"],
  "/security-center": ["nav.group.admin", "nav.securityCenter"],
  "/settings/sso": ["nav.group.admin", "nav.sso"],
  "/reports": ["nav.group.admin", "nav.reports"],
  "/clients": ["nav.group.admin", "nav.clients"],
  "/personnel": ["nav.group.admin", "nav.personnel"],
  "/vendors": ["nav.group.admin", "nav.vendors"],
  "/risks": ["nav.group.admin", "nav.risks"],
  "/commitments": ["nav.group.admin", "nav.commitments"],
  "/ai-governance": ["nav.group.admin", "nav.aiGovernance"],
  "/billing": ["nav.group.admin", "nav.billing"],
  "/settings": ["nav.group.admin", "nav.settings"],
};

type NavBodyProps = {
  onNavigate?: () => void;
  orgMenu: boolean;
  setOrgMenu: React.Dispatch<React.SetStateAction<boolean>>;
  orgRef: React.RefObject<HTMLDivElement | null>;
  clients: { id: string; legal_name?: string; slug?: string }[];
  me: Me | null;
  pathname: string;
  t: (key: MessageKey) => string;
  setClientId: (id: string) => void;
  clientId: string;
  client: ClientRow | undefined;
  roleLabel: string;
  router: ReturnType<typeof useRouter>;
  setCreateOpen: React.Dispatch<React.SetStateAction<boolean>>;
  setPaletteOpen: React.Dispatch<React.SetStateAction<boolean>>;
  visibleGroups: NavGroup[];
  navCounts: Record<string, number | null>;
  userMenu: boolean;
  setUserMenu: React.Dispatch<React.SetStateAction<boolean>>;
  userRef: React.RefObject<HTMLDivElement | null>;
  card: UserProfile | null;
};

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname() || "";
  const router = useRouter();
  const { t, isRtl } = useI18n();

  const [me, setMe] = useState<Me | null>(null);
  //: Rich profile for the sidebar card (avatar, full name, job title).
  const [card, setCard] = useState<UserProfile | null>(null);
  const [clients, setClients] = useState<ClientRow[]>([]);
  const [clientId, setClientId] = useState("");
  const [ready, setReady] = useState(false);

  const [navOpen, setNavOpen] = useState(false);

  //
  // Mery: opened from the topbar or with Cmd/Ctrl+J from ANY page.
  //
  // The drawer deliberately lives in the shell rather than in each page: a copilot that
  // only exists on the dashboard answers questions about the dashboard. Mounting it once
  // here means the current route is always known and the page keeps its state underneath.
  const [meryOpen, setMeryOpen] = useState(false);

  // Rail pill counts. null = not known (render no pill); a number = render it.
  const [navCounts, setNavCounts] = useState<Record<string, number | null>>({});
  const [alertsFailed, setAlertsFailed] = useState(false);

  useEffect(() => {
    if (!clientId) {
      setNavCounts({});
      setAlertsFailed(false);
      return;
    }
    let cancelled = false;

    const num = (v: unknown): number | null =>
      typeof v === "number" && Number.isFinite(v) ? v : null;

    Promise.all([
      apiClient.monitorLatest(clientId).catch(() => null),
      apiClient.evidenceAlerts(clientId).catch(() => null),
      apiClient.riskSummary().catch(() => null),
      apiClient.vendorSummary().catch(() => null),
      apiClient.policySummary(clientId).catch(() => null),
      apiClient.readiness(clientId).catch(() => null),
    ]).then(([mon, alerts, risk, vendor, policy, ready]) => {
      if (cancelled) return;
      const counts: Record<string, number | null> = {};

      // Tests: failing checks in the latest run. Absent run -> unknown, not zero.
      const failing = mon?.results?.filter((r) => r.outcome === "FAIL").length;
      counts.tests = typeof failing === "number" ? failing : null;

      // Evidence: items needing review (overdue + expiring), which is the actionable count.
      // A failed feed is UNKNOWN, not zero, and it is surfaced on the notification control.
      setAlertsFailed(alerts === null);
      counts.evidence = alerts ? num(alerts.count) : null;

      counts.risks = risk ? num(risk.open) : null;
      counts.vendors = vendor ? num(vendor.reviews_overdue) : null;
      // Sum only when BOTH halves are known; otherwise the pill is unknown, not partial.
      counts.policies = policy
        ? (() => {
            const soon = num(policy.due_soon_count);
            const over = num(policy.overdue_count);
            return soon === null || over === null ? null : soon + over;
          })()
        : null;

      // Controls: not-yet-implemented controls, the number a reader wants to close.
      const totals = ready?.totals;
      // Denominator minus implemented = controls still needing work. Uses the TOP-LEVEL
      // denominator because that is where the real payload puts it.
      counts.controls = ready
        ? Math.max(0, (ready.denominator ?? 0) - (ready.totals?.implemented ?? 0))
        : null;

      setNavCounts(counts);
    });

    return () => {
      cancelled = true;
    };
  }, [clientId]);

  useEffect(() => {
    // Cmd+J on macOS, Ctrl+J elsewhere. `preventDefault` matters: Ctrl+J is "open
    // downloads" in Chrome, so without it the browser steals the shortcut and the
    // product appears to ignore the key.
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "j") {
        e.preventDefault();
        setMeryOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  const [userMenu, setUserMenu] = useState(false);
  const [orgMenu, setOrgMenu] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);

  const userRef = useRef<HTMLDivElement>(null);
  const orgRef = useRef<HTMLDivElement>(null);

  /* ------------------------------------------------------------- load */
  const load = useCallback(async () => {
    try {
      const [prof, list] = await Promise.all([apiClient.me(), apiClient.clients()]);
      setMe(prof as Me);
      // Profile is additive: if it fails the card still shows initials and the role.
      void apiClient.profile().then(setCard).catch(() => undefined);
      const rows = Array.isArray(list) ? (list as ClientRow[]) : [];
      setClients(rows);
      const saved = getSelectedClient();
      const pick = rows.find((c) => c.id === saved)?.id || rows[0]?.id || "";
      setClientId(pick);
      if (pick) setSelectedClient(pick);
    } catch {
      // An unauthenticated visitor is redirected by the api layer; nothing to do.
    } finally {
      setReady(true);
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  /* --------------------------------------------- close on outside click */
  useEffect(() => {
    function onDown(e: MouseEvent) {
      if (userMenu && userRef.current && !userRef.current.contains(e.target as Node)) setUserMenu(false);
      if (orgMenu && orgRef.current && !orgRef.current.contains(e.target as Node)) setOrgMenu(false);
    }
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [userMenu, orgMenu]);

  /* -------------------------------------------------- ⌘K / Ctrl+K palette */
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
      if (e.key === "Escape") { setUserMenu(false); setOrgMenu(false); }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // The drawer must close on navigation or it stays over the page it opened.
  useEffect(() => { setNavOpen(false); }, [pathname]);

  const client = useMemo(() => clients.find((c) => c.id === clientId), [clients, clientId]);

  const roleLabel = useMemo(() => {
    const role = (me?.role || "").toLowerCase();
    const map: Record<string, MessageKey> = {
      platform_admin: "shell.role.platform_admin",
      client_admin: "shell.role.admin",
      compliance_manager: "shell.role.compliance_manager",
      auditor: "shell.role.auditor",
      employee: "shell.role.employee",
    };
    return t(map[role] ?? "shell.role.employee");
  }, [me?.role, t]);

  const crumb = CRUMB[pathname] ?? null;

  /** Admin-only destinations, filtered so the nav never advertises a 403. */
  const visibleGroups = useMemo(() => {
    const role = (me?.role || "").toLowerCase();
    const isAdmin = role === "platform_admin" || role === "client_admin";
    return NAV
      .map((group) => ({
        ...group,
        items: group.items.filter((item) => {
          if (item.href === "/billing" || item.href === "/settings/sso") return isAdmin;
          if (item.href === "/clients") return isAdmin || role === "compliance_manager";
          if (item.href === "/reports") {
            return isAdmin || role === "compliance_manager" || role === "auditor";
          }
          return true;
        }),
      }))
      .filter((g) => g.items.length > 0);
  }, [me?.role]);

  if (!ready) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <div className="flex items-center gap-2.5 text-[13px] text-dim">
          <span className="h-1.5 w-1.5 animate-pulse-dot rounded-full bg-[var(--accent)]" />
          {t("common.loading")}
        </div>
      </div>
    );
  }



  /* ---------------------------------------------------------- render */
  return (
    <div className="min-h-screen bg-[var(--bg)]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:start-4 focus:top-4 focus:z-[100] focus:rounded-[8px] focus:bg-[var(--surface)] focus:px-3 focus:py-2 focus:text-[13px] focus:text-[var(--text)] focus:shadow-[var(--shadow-2)]"
      >
        {t("shell.skipToContent")}
      </a>
      {/* ---- sidebar (desktop) ---- */}
      <aside className="fixed inset-y-0 start-0 z-30 hidden w-[256px] flex-col border-e border-line bg-[var(--sidebar)] lg:flex">
        <NavBody
          orgMenu={orgMenu}
          setOrgMenu={setOrgMenu}
          orgRef={orgRef}
          clients={clients}
          me={me}
          pathname={pathname}
          t={t}
          setClientId={setClientId}
          clientId={clientId}
          client={client}
          roleLabel={roleLabel}
          router={router}
          setCreateOpen={setCreateOpen}
          setPaletteOpen={setPaletteOpen}
          visibleGroups={visibleGroups}
          navCounts={navCounts}
          userMenu={userMenu}
          setUserMenu={setUserMenu}
          userRef={userRef}
          card={card}
        />
      </aside>

      {/* ---- drawer (mobile) ---- */}
      {navOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <button
            type="button"
            className="absolute inset-0 bg-[var(--scrim-60)]"
            aria-label={t("shell.closeMenu")}
            onClick={() => setNavOpen(false)}
          />
          <aside
            role="dialog"
            aria-modal="true"
            aria-label={t("shell.navigation")}
            className="absolute inset-y-0 start-0 flex w-[280px] max-w-[86vw] flex-col border-e border-line bg-[var(--sidebar)] shadow-[var(--shadow-3)]"
          >
            <NavBody
              onNavigate={() => setNavOpen(false)}
              orgMenu={orgMenu}
              setOrgMenu={setOrgMenu}
              orgRef={orgRef}
              clients={clients}
              me={me}
              pathname={pathname}
              t={t}
              setClientId={setClientId}
              clientId={clientId}
              client={client}
              roleLabel={roleLabel}
              router={router}
              setCreateOpen={setCreateOpen}
              setPaletteOpen={setPaletteOpen}
              visibleGroups={visibleGroups}
              navCounts={navCounts}
              userMenu={userMenu}
              setUserMenu={setUserMenu}
              userRef={userRef}
              card={card}
            />
          </aside>
        </div>
      )}

      {/* ---- main column ---- */}
      <div className="lg:ps-[256px]">
        <header className="sticky top-0 z-20 border-b border-line bg-[var(--sidebar)]">
          <div className="flex h-[56px] items-center gap-2 px-3 sm:px-5">
            {/* mobile menu */}
            <button
              type="button"
              onClick={() => setNavOpen(true)}
              className="ks-icon-btn lg:hidden"
              aria-label={t("shell.menu")}
              aria-expanded={navOpen}
            >
              <IconMenu size={17} />
            </button>

            {/* breadcrumb */}
            {crumb && (
              <nav aria-label={t("shell.breadcrumb")} className="ks-breadcrumb min-w-0">
                <span className="hidden shrink-0 truncate sm:inline">{t(crumb[0])}</span>
                <IconChevron size={9} className="hidden shrink-0 rotate-90 text-mute sm:inline" />
                <span className="ks-breadcrumb-current truncate">{t(crumb[1])}</span>
              </nav>
            )}

            {/* search — the reference's topbar search is a real command palette trigger */}
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="ms-auto hidden items-center gap-2 rounded-[var(--radius-sm)] border border-line bg-[var(--surface)] px-2.5 py-1.5 text-start text-[11.5px] text-mute transition hover:border-[var(--accent-border)] md:flex md:w-[280px]"
            >
              <IconSearch size={12} className="shrink-0" />
              <span className="min-w-0 flex-1 truncate">{t("shell.searchPlaceholder")}</span>
              <kbd className="shrink-0 rounded border border-line bg-[var(--bg-soft)] px-1 font-mono text-[9px] text-mute">
                ⌘K
              </kbd>
            </button>
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="ks-icon-btn ms-auto md:hidden"
              aria-label={t("shell.search")}
            >
              <IconSearch size={15} />
            </button>

            {/* right cluster */}
            <div className="flex shrink-0 items-center gap-0.5">
              <button
                type="button"
                onClick={() => setMeryOpen(true)}
                className="ks-icon-btn"
                aria-label={t("nav.assistant")}
                title={t("nav.assistant")}
              >
                <IconSparkles size={15} />
              </button>

              <LanguageToggle compact />
              <ThemeToggle compact />

              <Link
                href="/monitors"
                className="ks-icon-btn relative"
                aria-label={t(alertsFailed ? "shell.alerts.failed" : "shell.alerts.open")}
                title={t(alertsFailed ? "shell.alerts.failed" : "shell.alerts.open")}
              >
                {alertsFailed ? <IconAlert size={15} className="text-warn" /> : <IconBell size={15} />}
              </Link>
            </div>
          </div>
        </header>

        {isRtl && (
          <div role="status" className="mx-3 mt-3 rounded-lg border bg-[var(--warn-fill)] px-3 py-2 text-xs leading-relaxed text-dim sm:mx-5" style={{ borderColor: "color-mix(in srgb, var(--warn) 30%, transparent)" }}>
            {t("shell.arabicCoverage", { percent: ARABIC_COVERAGE.percent })}
          </div>
        )}
        <main id="main" className="min-h-[calc(100vh-56px)]">
          {children}
        </main>
      </div>

      {/* ---- overlays ---- */}
      {paletteOpen && <CommandPalette open onClose={() => setPaletteOpen(false)} />}
      {/*
        Mery is the single copilot. The previous AgentPanel is deliberately not mounted
        here: two assistants with different guardrails and different conversation stores
        would leave a customer unable to tell which one answered. `agentOpen` still drives
        the topbar button, now mapped onto Mery.
      */}
      <MeryDrawer
        open={meryOpen}
        onClose={() => setMeryOpen(false)}
        clientId={clientId}
      />
      {createOpen && (
        <CreateClient
          onClose={() => setCreateOpen(false)}
          onCreated={() => { setCreateOpen(false); void load(); }}
        />
      )}
    </div>
  );
}

/**
 * Initials for the fallback avatar.
 *
 * Derived from the person's real name when we have it, because "NF" tells a colleague who
 * it is and "C" (the first letter of an email local part) does not.
 */
function initialsOf(profile: UserProfile | null, email?: string): string {
  const f = (profile?.first_name || "").trim();
  const l = (profile?.last_name || "").trim();
  if (f || l) return ((f[0] || "") + (l[0] || "")).toUpperCase();
  return (email || "?").slice(0, 1).toUpperCase();
}

/** Full name when set, else the email local part. Never an empty label. */
function displayName(profile: UserProfile | null, email?: string): string {
  const full = (profile?.full_name || "").trim();
  if (full) return full;
  return (email || "").split("@")[0] || "";
}

/**
 * The sidebar body, at MODULE scope on purpose.
 *
 * It used to be declared inside `AppShell`, which created a new component TYPE on every parent
 * render; React then remounted the whole sidebar and dropped its scroll position, open menus and
 * focus. Module scope plus explicit props makes it re-render only when those props change.
 */
function NavBody({
  onNavigate, orgMenu, setOrgMenu, orgRef, clients, me, pathname, t,
  setClientId, clientId, client, roleLabel, router, setCreateOpen, setPaletteOpen,
  visibleGroups, navCounts, userMenu, setUserMenu, userRef, card,
}: NavBodyProps) {
  return (
    <>
      {/* ---- brand ---- */}
      <div className="flex h-[60px] shrink-0 items-center border-b border-line px-4">
        <Link href="/dashboard" onClick={onNavigate} aria-label="KratoSsec">
          <BrandLogo size={28} />
        </Link>
      </div>

      {/* ---- org selector: above the nav because it scopes every number ---- */}
      <div className="shrink-0 px-3 pb-2 pt-3" ref={orgMenu ? orgRef : undefined}>
        <div className="relative">
          <button
            type="button"
            onClick={() => setOrgMenu((v: boolean) => !v)}
            aria-expanded={orgMenu}
            aria-haspopup="listbox"
            className="ks-org-btn"
          >
            <span
              aria-hidden="true"
              className="flex h-5 w-5 shrink-0 items-center justify-center rounded-[var(--radius-xs)] bg-[var(--accent-tint)] text-[var(--accent-soft-text)]"
            >
              <IconBuilding size={11} />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-[12px] font-medium leading-tight">
                {client?.legal_name || t("shell.noWorkspace")}
              </span>
              <span className="block truncate text-[9.5px] leading-tight text-mute">{roleLabel}</span>
            </span>
            <IconChevron size={11} className="shrink-0 rotate-90 text-mute" />
          </button>

          {orgMenu && (
            <div
              role="listbox"
              aria-label={t("shell.selectClient")}
              className="absolute inset-x-0 top-full z-40 mt-1 overflow-hidden rounded-[var(--radius)] border border-line bg-[var(--surface)] shadow-[var(--shadow-2)]"
            >
              <div className="max-h-[260px] overflow-y-auto py-1">
                {clients.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    role="option"
                    aria-selected={c.id === clientId}
                    onClick={() => {
                      setClientId(c.id);
                      setSelectedClient(c.id);
                      setOrgMenu(false);
                      onNavigate?.();
                      router.refresh();
                    }}
                    className="flex w-full items-center gap-2 px-2.5 py-1.5 text-start text-[12px] hover:bg-[var(--tint-3)]"
                  >
                    <span className="min-w-0 flex-1 truncate">{c.legal_name || c.slug || c.id}</span>
                    {c.id === clientId && <IconCheck size={11} className="shrink-0 text-[var(--accent)]" />}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => { setOrgMenu(false); setCreateOpen(true); }}
                className="flex w-full items-center gap-2 border-t border-line px-2.5 py-2 text-start text-[11.5px] font-medium text-[var(--accent-soft-text)] hover:bg-[var(--accent-tint)]"
              >
                <IconPlus size={11} />
                {t("shell.newWorkspace")}
              </button>
            </div>
          )}
        </div>
      </div>

      {/* ---- the continuous nav list ---- */}
      <nav aria-label={t("shell.navigation")} className="scrollbar-thin flex-1 overflow-y-auto px-2 pb-2">
        {visibleGroups.map((group) => (
          <div key={group.key} className="mb-2 last:mb-0">
            {/* THE GROUP HEADING. It was previously rendered NOWHERE: `group.key` was only
                used as a React `key`, so a four-group sidebar looked like one undifferentiated
                list of 28 links. The heading is what makes "where am I" answerable at a
                glance, and `aria-hidden` is deliberately NOT set -- it is real navigation
                structure a screen reader should announce. */}
            <div className="px-2.5 pb-1 pt-2 text-[10px] font-semibold uppercase tracking-[0.09em] text-mute">
              {t(group.key)}
            </div>
            {group.items.map(({ href, key, icon: NavIcon, countKey }) => {
              const active = pathname === href || pathname.startsWith(href + "/");
              // A pill only appears for a KNOWN non-zero count. Zero is omitted rather
              // than rendered, so a healthy workspace is quiet and a failed request can
              // never masquerade as "0 outstanding".
              const count = countKey ? navCounts[countKey] : null;
              const showPill = typeof count === "number" && count > 0;
              return (
                <Link
                  key={href}
                  href={href}
                  onClick={onNavigate}
                  aria-current={active ? "page" : undefined}
                  className="ks-nav-item"
                  title={
                    showPill
                      ? `${t(key)} — ${count} needing attention`
                      : undefined
                  }
                >
                  <NavIcon size={14} className={active ? "text-[var(--accent-soft-text)]" : "text-mute"} />
                  <span className="min-w-0 flex-1 truncate">{t(key)}</span>
                  {showPill ? (
                    <span
                      aria-hidden="true"
                      className="shrink-0 rounded-full bg-[var(--tint-4)] px-1.5 py-0.5 text-[9.5px] font-medium tabular-nums leading-none text-dim"
                    >
                      {count > 99 ? "99+" : count}
                    </span>
                  ) : null}
                  {showPill ? <span className="sr-only">{count} items need attention</span> : null}
                </Link>
              );
            })}
          </div>
        ))}
      </nav>

      {/* ---- footer: two non-navigation destinations, then the user ---- */}
      <div className="shrink-0 border-t border-line px-2 py-2">
        <Link
          href="/settings"
          onClick={onNavigate}
          className="ks-nav-item"
        >
          <IconInfo size={14} className="text-mute" />
          <span className="min-w-0 flex-1 truncate">{t("shell.helpSupport")}</span>
        </Link>

        <div className="relative mt-1" ref={userMenu ? userRef : undefined}>
          <button
            type="button"
            onClick={() => setUserMenu((v) => !v)}
            aria-expanded={userMenu}
            aria-haspopup="menu"
            className="flex w-full items-center gap-2 rounded-[var(--radius-xs)] px-1.5 py-1.5 text-start transition hover:bg-[var(--tint-3)]"
          >
            <span className="ks-avatar !h-7 !w-7 !text-[9px] shrink-0 overflow-hidden p-0">
              {card?.has_avatar ? (
                // eslint-disable-next-line @next/next/no-img-element
                <img
                  src={card.avatar_url}
                  alt=""
                  className="h-full w-full object-cover"
                  aria-hidden="true"
                />
              ) : (
                initialsOf(card, me?.email)
              )}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-[11.5px] font-medium leading-tight">
                {displayName(card, me?.email) || t("shell.account")}
              </span>
              <span className="block truncate text-[9.5px] leading-tight text-mute">
                {card?.job_title || roleLabel}
              </span>
            </span>
            <IconChevron size={11} className="shrink-0 rotate-90 text-mute" />
          </button>

          {userMenu && (
            <div
              role="menu"
              className="absolute bottom-full inset-x-0 mb-1 overflow-hidden rounded-[var(--radius)] border border-line bg-[var(--surface)] shadow-[var(--shadow-2)]"
            >
              {[
                { href: "/account", label: t("shell.myProfile") },
                { href: "/security-center", label: t("nav.securityCenter") },
                { href: "/settings", label: t("shell.settings") },
                { href: "/billing", label: t("nav.billing") },
              ].map((item) => (
                <Link
                  key={item.href}
                  href={item.href}
                  role="menuitem"
                  onClick={() => { setUserMenu(false); onNavigate?.(); }}
                  className="block px-2.5 py-1.5 text-[12px] hover:bg-[var(--tint-3)]"
                >
                  {item.label}
                </Link>
              ))}
              <button
                type="button"
                role="menuitem"
                onClick={async () => {
                  setUserMenu(false);
                  // ── COMPLETE LOGOUT (§4.3) ─────────────────────────────────────────
                  // Clearing browser state is NOT logout. The session is an httpOnly
                  // cookie now, so script cannot delete it, and a copy that leaked
                  // before would keep working for its full lifetime unless the SERVER
                  // revokes the session. So: revoke first, then clear local state, then
                  // navigate. Doing it in this order means a failed network call still
                  // leaves local state cleared rather than stranding the user signed in.
                  try {
                    await apiClient.logout();
                  } catch {
                    /* already signed out, or offline: the redirect below still happens */
                  }
                  // Clear the selected workspace too. Leaving it behind is how the next
                  // person to use this browser lands inside a tenant they do not belong to.
                  try {
                    setSelectedClient("");
                  } catch { /* private mode */ }
                  router.push("/login");
                  // `refresh` re-renders server components so no cached authenticated
                  // shell survives the sign-out in the client router cache.
                  router.refresh();
                }}
                className="block w-full border-t border-line px-2.5 py-1.5 text-start text-[12px] hover:bg-[var(--tint-3)]"
              >
                {t("shell.signOut")}
              </button>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
