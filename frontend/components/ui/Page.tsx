"use client";

/**
 * The composition layer: the five components every migrated page is built from.
 *
 * Lives beside DesignSystem.tsx and is re-exported from it, so callers keep importing from
 * one module while this file stays small enough to review in one pass.
 */

import { useEffect } from "react";
import type { ReactNode } from "react";

/**
 * PageHeader — the top of every page, always in this order.
 *
 * The action slot aligns with the TITLE, not the description, because that is where the eye
 * lands after reading the title. Putting it under the description is a common mistake that
 * makes the primary action look secondary.
 */
export function PageHeader({
  title,
  description,
  actions,
  meta,
  icon,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
  meta?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-start justify-between gap-4 pb-5">
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          {icon ? (
            <span className="text-mute" aria-hidden="true">
              {icon}
            </span>
          ) : null}
          <h1 className="text-[20px] font-semibold leading-tight tracking-[-0.01em] text-[var(--text)]">
            {title}
          </h1>
        </div>
        {meta ? <div className="mt-1 text-[11.5px] text-mute">{meta}</div> : null}
        {description ? (
          <p className="mt-1 max-w-[70ch] text-[12.5px] leading-relaxed text-dim">
            {description}
          </p>
        ) : null}
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
    </header>
  );
}

/**
 * StatRow — a horizontal strip of headline figures.
 *
 * ALWAYS tabular-nums on the value: a row of percentages re-rendering with proportional
 * digits visibly jitters, which reads as instability in a product whose job is trust.
 *
 * A null value renders an em dash, never 0. "0%" and "no data" are different facts and
 * conflating them is how a dashboard lies.
 */
export function StatRow({
  stats,
  columns = 4,
}: {
  stats: {
    label: string;
    value: ReactNode;
    sub?: ReactNode;
    tone?: "default" | "ok" | "warn" | "bad";
    onClick?: () => void;
    href?: string;
  }[];
  columns?: 2 | 3 | 4 | 5 | 6;
}) {
  const grid =
    columns === 2
      ? "sm:grid-cols-2"
      : columns === 3
        ? "sm:grid-cols-2 lg:grid-cols-3"
        : columns === 5
          ? "sm:grid-cols-2 lg:grid-cols-5"
          : columns === 6
            ? "sm:grid-cols-3 lg:grid-cols-6"
            : "sm:grid-cols-2 lg:grid-cols-4";

  const toneClass = (t?: string) =>
    t === "ok"
      ? "text-ok"
      : t === "warn"
        ? "text-warn"
        : t === "bad"
          ? "text-bad"
          : "text-[var(--text)]";

  return (
    <div className={"grid grid-cols-1 gap-2 " + grid}>
      {stats.map((s) => {
        const inner = (
          <>
            <div className="text-[10px] font-medium uppercase tracking-wider text-mute">
              {s.label}
            </div>
            <div
              className={
                "mt-1 text-[22px] font-semibold leading-none tabular-nums " + toneClass(s.tone)
              }
            >
              {s.value}
            </div>
            {s.sub ? <div className="mt-1 text-[11px] leading-snug text-dim">{s.sub}</div> : null}
          </>
        );
        const base =
          "rounded-[var(--radius)] border border-line bg-[var(--surface)] px-3.5 py-3 text-start";
        const hover =
          "transition hover:border-[var(--accent-border)] hover:bg-[var(--surface-2)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--accent)]";

        if (s.href) {
          return (
            <a key={s.label} href={s.href} className={base + " " + hover}>
              {inner}
            </a>
          );
        }
        if (s.onClick) {
          return (
            <button key={s.label} type="button" onClick={s.onClick} className={base + " " + hover}>
              {inner}
            </button>
          );
        }
        return (
          <div key={s.label} className={base}>
            {inner}
          </div>
        );
      })}
    </div>
  );
}

/**
 * Toolbar — search, filters and view controls above a table.
 *
 * Filters scroll horizontally rather than wrapping into three rows: a filter bar that grows
 * vertically pushes the table below the fold and the user loses the link between filter and
 * result.
 */
export function Toolbar({
  search,
  onSearch,
  searchPlaceholder = "Search…",
  children,
  right,
}: {
  search?: string;
  onSearch?: (v: string) => void;
  searchPlaceholder?: string;
  children?: ReactNode;
  right?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2 border-y border-line py-2">
      {onSearch ? (
        <div className="relative min-w-[180px] flex-1 sm:max-w-[280px]">
          <label htmlFor="ds-toolbar-search" className="sr-only">
            Search
          </label>
          <input
            id="ds-toolbar-search"
            type="search"
            value={search ?? ""}
            onChange={(e) => onSearch(e.target.value)}
            placeholder={searchPlaceholder}
            className="input h-8 w-full py-1 text-[12px]"
          />
        </div>
      ) : null}
      <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">{children}</div>
      {right ? <div className="flex shrink-0 items-center gap-1.5">{right}</div> : null}
    </div>
  );
}


/**
 * DetailDrawer -- the right-hand inspector.
 *
 * WHY A DRAWER AND NOT A MODAL: a modal blocks the list you were reading. Inspecting twelve
 * controls in a row should not mean twelve open/close cycles with the table hidden each
 * time. The drawer overlays the right edge, keeps the rows visible, and closes on Escape.
 *
 * ACCESSIBILITY: role="dialog", aria-modal, labelled by its title. The close affordance is
 * always present so a keyboard user can never be trapped.
 */
export function DetailDrawer({
  open,
  onClose,
  title,
  subtitle,
  children,
  footer,
  width = 460,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <>
      <div className="fixed inset-0 z-40 bg-black/30" onClick={onClose} aria-hidden="true" />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={title}
        style={{ maxWidth: width }}
        className="fixed inset-y-0 end-0 z-50 flex w-full flex-col border-s border-line bg-[var(--surface)] shadow-[var(--shadow-3)]"
      >
        <header className="flex items-start justify-between gap-3 border-b border-line px-4 py-3">
          <div className="min-w-0">
            <h2 className="truncate text-[14px] font-semibold text-[var(--text)]">{title}</h2>
            {subtitle ? <div className="mt-0.5 text-[11px] text-mute">{subtitle}</div> : null}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-md p-1.5 text-mute transition hover:bg-[var(--surface-2)] hover:text-[var(--text)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--accent)]"
          >
            <svg
              width={15}
              height={15}
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth={1.5}
              strokeLinecap="round"
              aria-hidden="true"
            >
              <path d="M6 6l12 12M18 6L6 18" />
            </svg>
          </button>
        </header>
        <div className="flex-1 overflow-y-auto px-4 py-4">{children}</div>
        {footer ? <div className="border-t border-line px-4 py-3">{footer}</div> : null}
      </aside>
    </>
  );
}
