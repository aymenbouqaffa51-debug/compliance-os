"use client";

/**
 * The register table, as one presentational vocabulary.
 *
 * WHY THIS EXISTS
 * Eight data-heavy registers (policies, vendors, risks, questionnaires,
 * commitments, AI governance, threat intelligence, engagements) each shipped its
 * own <table> markup. The result was eight slightly different products: header
 * letter-spacing drifted, some numeric columns were tabular and some were not,
 * the first and last cell padding was chosen per author, and every page invented
 * its own status pill geometry. None of those differences carried meaning, so all
 * of them read as sloppiness.
 *
 * WHAT THIS IS, AND WHAT IT IS NOT
 * This is a *presentational* layer, not a data grid. It owns header styling, cell
 * padding, row hover, horizontal scrolling and the empty row. It owns no state,
 * no fetching, no sorting algorithm and no column definitions - every register
 * keeps its own columns, filters, actions and empty copy. A page adopts it by
 * swapping markup for components, nothing more.
 *
 * The classes below deliberately restate what `globals.css` already gives
 * `.table` (uppercase, tracked, muted headers; hairline row separators; row
 * hover). Restating them here means the canonical look travels with the
 * component, so a surface that is not inside a `.card` (the threat-intel tables
 * sit inside their own bordered panels) still lands on the same header treatment.
 *
 * NUMBERS ARE TABULAR. `tabular-nums` on every numeric or date cell is not
 * decoration: proportional digits make a column of scores impossible to compare
 * by eye, which is the one thing a readiness register is for.
 *
 * STATUS IS ONE COMPONENT. `StatusBadge` maps a status word to one of five
 * semantic tones with fixed pill geometry. A page passes its own tone for its own
 * domain (a policy's `published` is informational; a vendor's `missing` DPA is
 * bad) and its own translated label, so the *meaning* stays exactly what the page
 * decided. Only the geometry and the colour ramp are shared. The raw API value
 * rides along as `title` and `aria-label`, so the datum is always discoverable
 * even when the visible word is French.
 */

import type { ReactNode } from "react";

/* ────────────────────────────────────────────────────────────── tones */

/** The five semantic tones. Everything status-shaped resolves to one of these. */
export type Tone = "ok" | "warn" | "bad" | "info" | "neutral" | "muted";

/**
 * Default tone per well-known API enum.
 *
 * Pages override this when their domain inverts a word (`high` risk on a policy
 * maturity scale is *good* - the pre-existing mapping in Badge.tsx is preserved
 * rather than "fixed" here). The table exists so the common cases need no
 * per-page mapping at all, and so no page can introduce a sixth colour.
 */
export const DEFAULT_TONE: Record<string, Tone> = {
  // check / control verdicts
  PASS: "ok",
  FAIL: "bad",
  ERROR: "warn",
  SKIPPED: "muted",
  NOT_APPLICABLE: "muted",
  implemented: "ok",
  partial: "warn",
  gap: "bad",
  not_assessed: "muted",
  excluded: "neutral",
  applicable: "neutral",
  not_applicable: "muted",
  // document lifecycle
  draft: "muted",
  published: "info",
  approved: "ok",
  retired: "muted",
  in_review: "warn",
  superseded: "muted",
  // severity
  critical: "bad",
  high: "warn",
  medium: "warn",
  low: "ok",
  info: "info",
  none: "muted",
  unknown: "muted",
  neutral: "neutral",
  // workflow state
  open: "bad",
  in_progress: "warn",
  resolved: "ok",
  accepted: "info",
  mitigated: "ok",
  active: "ok",
  inactive: "muted",
  pending: "warn",
  blocked: "bad",
  reviewed: "info",
  monitoring: "info",
  connected: "ok",
  not_connected: "neutral",
  awaiting_source: "muted",
  available: "ok",
  unavailable: "muted",
};

const TONE_CLASS: Record<Tone, string> = {
  ok: "border-ok-soft bg-ok-soft text-ok",
  warn: "border-warn-soft bg-warn-soft text-warn",
  bad: "border-bad-soft bg-bad-soft text-bad",
  info: "border-[var(--info-border)] bg-info-soft text-info",
  neutral: "border-line bg-tint-4 text-dim",
  muted: "border-line-soft bg-tint-3 text-mute",
};

/** Resolve a tone, from an explicit choice or the shared default table. */
export function toneFor(value: string, tone?: Tone): Tone {
  if (tone) return tone;
  return DEFAULT_TONE[value] ?? DEFAULT_TONE[value.toLowerCase()] ?? "neutral";
}

/** The class string for a tone. Exported for the rare cell that needs it raw. */
export function toneClass(tone: Tone): string {
  return TONE_CLASS[tone];
}

/* ────────────────────────────────────────────────────────────── status pill */

/**
 * The single status badge.
 *
 * `label` is what the reader sees and must already be translated by the page
 * (pages own their `status.*` / `*.status.*` mapping). `value` is the API datum
 * and becomes both `title` and `aria-label`, so hovering or listening to the pill
 * yields the exact string the server reported even when the visible word is
 * French. Never translate `value`.
 */
export function StatusBadge({
  value,
  label,
  tone,
  dot = false,
  title,
  className = "",
}: {
  /** Raw API enum, or any status word the page renders. Never translated. */
  value: string;
  /** Visible, already-translated word. Falls back to the humanised raw value. */
  label?: string;
  /** Semantic tone. Omit to use the shared default table. */
  tone?: Tone;
  /** Render a small current-colour dot (dense tables). */
  dot?: boolean;
  /** Override for the discoverable raw value (e.g. a fuller explanation). */
  title?: string;
  className?: string;
}) {
  const resolved = toneFor(value, tone);
  const text = label ?? value.replace(/_/g, " ");
  /*
    ONE VISUAL LANGUAGE WITH THE MARKETING PAGE.

    The landing hero renders its status with a monospace, tabular, uppercase
    micro-label. Before this, an in-app badge was a proportional mixed-case pill, so
    the two surfaces looked like two different products. Adopting the same treatment
    here -- `font-mono`, `tabular-nums`, uppercase, tight tracking -- is what makes
    the app read as the system the website is selling.

    `tabular-nums` is not decoration: these labels sit in table columns beside
    counts, and proportional digits make a column of status cells ragged.

    Only the ADDED dot is animated, and only for `warn`. A pulsing dot on a healthy
    row trains people to ignore the pulse.
  */
  return (
    <span
      className={`pill font-mono uppercase tabular-nums tracking-[.055em] ${TONE_CLASS[resolved]} ${className}`}
      title={title ?? value}
      aria-label={title ?? value}
    >
      {dot && (
        <span
          aria-hidden="true"
          className={`h-1.5 w-1.5 shrink-0 rounded-full bg-current ${
            resolved === "warn" ? "animate-pulse-dot" : ""
          }`}
        />
      )}
      {text}
    </span>
  );
}

/* ────────────────────────────────────────────────────────────── table shell */

/**
 * `frame="card"` draws the register inside its own card (the default, and what
 * seven of the eight pages already did). `frame="flush"` is for a table that
 * already sits inside a bordered panel or a grouped card, so we do not nest two
 * borders one pixel apart.
 *
 * The scroll container is part of the shell on purpose: a wide register must
 * scroll horizontally *inside* its card on a tablet rather than push the page
 * layout sideways.
 */
export function Table({
  children,
  label,
  frame = "card",
  minWidth,
  className = "",
}: {
  children: ReactNode;
  /** Accessible name for the table (translated by the caller). */
  label?: string;
  frame?: "card" | "flush";
  /** e.g. "720px" - keeps columns readable instead of squeezing them. */
  minWidth?: string;
  className?: string;
}) {
  const wrapper = frame === "card" ? "card overflow-x-auto p-0" : "overflow-x-auto";
  return (
    <div className={wrapper}>
      <table
        className={`table ${className}`}
        style={minWidth ? { minWidth } : undefined}
        aria-label={label}
      >
        {children}
      </table>
    </div>
  );
}

/** `<thead>` with the canonical header row. */
export function THead({ children }: { children: ReactNode }) {
  return <thead>{children}</thead>;
}

/**
 * A header cell.
 *
 * `align="end"` is the actions column convention used across every register.
 * `edge` restates the first/last cell padding that the pages were each choosing
 * by hand; the component only needs to know which end of the row it is on.
 *
 * When `onSort` is supplied the cell becomes a real button and the `<th>` carries
 * `aria-sort`, per table semantics. Registers that do not sort simply omit it and
 * no `aria-sort` is emitted - an `aria-sort="none"` on a column that cannot be
 * sorted is worse than no attribute, because it promises an interaction.
 */
export function Th({
  children,
  align = "start",
  edge,
  sort,
  onSort,
  className = "",
  srLabel,
  width,
}: {
  children?: ReactNode;
  align?: "start" | "end";
  edge?: "start" | "end";
  sort?: "asc" | "desc" | "none";
  onSort?: () => void;
  className?: string;
  /** Accessible name for the sort button when the header is a short word. */
  srLabel?: string;
  width?: string;
}) {
  const pad = edge === "start" ? "ps-4 pe-3" : edge === "end" ? "pe-4" : "px-3";
  const alignCls = align === "end" ? "text-end" : "text-start";
  const ariaSort: "ascending" | "descending" | "none" | undefined =
    sort && onSort
      ? sort === "asc"
        ? "ascending"
        : sort === "desc"
          ? "descending"
          : "none"
      : undefined;

  return (
    <th
      scope="col"
      aria-sort={ariaSort}
      style={width ? { width } : undefined}
      className={`pb-2.5 text-[11px] font-semibold uppercase tracking-[.08em] text-mute ${alignCls} ${pad} ${className}`}
    >
      {onSort ? (
        <button
          type="button"
          onClick={onSort}
          aria-label={srLabel}
          className={`inline-flex items-center gap-1 uppercase tracking-[.08em] transition hover:text-[var(--text)] focus-visible:ring-2 focus-visible:ring-[var(--accent)] ${
            align === "end" ? "flex-row-reverse" : ""
          }`}
        >
          {children}
          <span aria-hidden="true" className="text-[9px] leading-none opacity-70">
            {sort === "asc" ? "▲" : sort === "desc" ? "▼" : "◇"}
          </span>
        </button>
      ) : (
        children
      )}
    </th>
  );
}

/**
 * A body row.
 *
 * `interactive` marks a row that opens a drawer on click: pointer cursor plus a
 * slightly stronger hover than the stylesheet default, because a row that does
 * something must look like it does something. The row stays a `<tr>` (not a
 * button) so that cell-level buttons and links keep their own semantics.
 */
export function Tr({
  children,
  onClick,
  interactive = false,
  className = "",
}: {
  children: ReactNode;
  onClick?: () => void;
  interactive?: boolean;
  className?: string;
}) {
  const clickable = interactive || Boolean(onClick);
  return (
    <tr
      onClick={onClick}
      className={`${clickable ? "cursor-pointer hover:bg-[var(--tint-4)]" : ""} ${className}`}
    >
      {children}
    </tr>
  );
}

/**
 * A body cell. `numeric` turns on `tabular-nums` - use it for every score, count,
 * percentage, duration and date column, so figures line up vertically.
 */
export function Td({
  children,
  align = "start",
  edge,
  numeric = false,
  className = "",
  title,
  colSpan,
}: {
  children?: ReactNode;
  align?: "start" | "end";
  edge?: "start" | "end";
  numeric?: boolean;
  className?: string;
  title?: string;
  colSpan?: number;
}) {
  const pad = edge === "start" ? "ps-4 pe-3" : edge === "end" ? "pe-4" : "px-3";
  return (
    <td
      colSpan={colSpan}
      title={title}
      className={`py-2.5 align-top ${align === "end" ? "text-end" : "text-start"} ${pad} ${
        numeric ? "tabular-nums" : ""
      } ${className}`}
    >
      {children}
    </td>
  );
}

/**
 * The empty row.
 *
 * A register with no rows has two very different causes - nothing recorded yet,
 * or nothing matching the current filter - and the copy for each already lives on
 * the page. This component only guarantees that whichever one the page renders
 * lands inside the same table frame with the same rhythm, instead of a bare table
 * header floating above a void.
 */
export function TableEmpty({
  colSpan,
  children,
  compact = false,
}: {
  colSpan: number;
  children: ReactNode;
  compact?: boolean;
}) {
  return (
    <tr>
      <td colSpan={colSpan} className={`text-center ${compact ? "py-6" : "py-10"}`}>
        {children}
      </td>
    </tr>
  );
}
