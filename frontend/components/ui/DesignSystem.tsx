"use client";

/**
 * Design-system primitives for the 7.3.1 shell.
 *
 * WHY THESE EXIST AS COMPONENTS
 * The reference screen has one repeated vocabulary: a card, a card header with an
 * optional trailing action, a micro-label, a big tabular number, a status pill, a
 * progress bar, a sparkline. Rebuilding that vocabulary per page is how a product
 * ends up with four subtly different card paddings — the exact "AI template" tell
 * the brief forbids. These compose from the tokens in globals.css so a change lands
 * everywhere at once.
 *
 * WHAT THESE DELIBERATELY DO NOT DO
 *   * No component takes a `variant` that changes its entire visual language. A card
 *     is a card; differences come from what you put inside it.
 *   * No sparkline renders synthetic data. `Sparkline` requires a real series and
 *     renders nothing when the series is shorter than two points — because a flat
 *     "trend" line drawn from one sample is an invented shape.
 *   * No status is conveyed by colour alone. `StatusPill` always renders a dot OR an
 *     icon plus a word.
 */

import { useId } from "react";

export { PageHeader, StatRow, Toolbar, DetailDrawer } from "./Page";

// Composition layer for page chrome. NOTE: components/ui/DataTable.tsx is the
// pre-existing register vocabulary (Table/Tr/Td/StatusBadge) used by eight registers;
// it is deliberately NOT re-exported here -- shadowing it would break those pages.
import type { ReactNode } from "react";

/* ───────────────────────────────────────────────────────────────── card */

export function Card({
  children, className = "", as: As = "section",
}: {
  children: ReactNode;
  className?: string;
  as?: "section" | "div" | "article";
}) {
  return <As className={`ks-card ${className}`}>{children}</As>;
}

export function CardHead({
  title, icon, action, subtitle, id,
}: {
  title: string;
  icon?: ReactNode;
  action?: ReactNode;
  subtitle?: string;
  id?: string;
}) {
  return (
    <div className="ks-card-head">
      <div className="min-w-0">
        <h2 id={id} className="flex items-center gap-1.5 ks-card-title">
          {icon && <span aria-hidden="true" className="text-mute">{icon}</span>}
          <span className="truncate">{title}</span>
        </h2>
        {subtitle && <p className="mt-0.5 text-[11px] leading-relaxed text-mute">{subtitle}</p>}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

/** A small uppercase label. Never used above 10px — see the design contract. */
export function MicroLabel({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <span className={`ks-micro ${className}`}>{children}</span>;
}

/* ─────────────────────────────────────────────────────────────── status */

/** Status vocabulary. Deliberately excludes accent: a status is never
 *  expressed as brand colour, because brand colour means selected. */
export type Tone = "ok" | "warn" | "bad" | "info" | "mute";

/** Chart series tone. Narrower, and separate from Tone on purpose. */
export type SeriesTone = "ok" | "bad" | "accent";

/**
 * A status pill: dot + word.
 *
 * The dot is `aria-hidden` because the WORD carries the meaning; a screen reader
 * announcing "green dot on track" is worse than "on track".
 */
export function StatusPill({
  tone, children, dot = true,
}: { tone: Tone; children: ReactNode; dot?: boolean }) {
  return (
    <span className={`ks-pill ks-pill-${tone}`}>
      {dot && <span aria-hidden="true" className="ks-pill-dot" />}
      {children}
    </span>
  );
}

/* ──────────────────────────────────────────────────────────── progress */

/**
 * A determinate progress bar.
 *
 * `value` is 0–100 and is REQUIRED. There is no "indeterminate" mode here on
 * purpose: an animated stripe where a percentage belongs is how a dashboard implies
 * progress it cannot compute.
 */
export function ProgressBar({
  value, tone = "accent", label,
}: { value: number; tone?: "accent" | "ok" | "warn" | "bad"; label?: string }) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(value) ? value : 0));
  return (
    <div
      className="ks-bar"
      role="progressbar"
      aria-valuenow={Math.round(clamped)}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-label={label}
    >
      <span className={`ks-bar-fill ks-bar-${tone}`} style={{ width: `${clamped}%` }} />
    </div>
  );
}

/* ──────────────────────────────────────────────────────────── sparkline */

/**
 * A polyline sparkline from a REAL series.
 *
 * Returns `null` for fewer than two points. A single sample has no shape, and the
 * reference's decorative curves are exactly what this refuses to fabricate.
 */
export function Sparkline({
  data, tone = "ok", width = 96, height = 26,
}: { data: number[]; tone?: SeriesTone; width?: number; height?: number }) {
  if (!Array.isArray(data) || data.length < 2) return null;

  const min = Math.min(...data);
  const max = Math.max(...data);
  // A perfectly flat series has no range; centre it rather than dividing by zero.
  const span = max - min || 1;
  const stepX = width / (data.length - 1);

  const points = data
    .map((v, i) => {
      const x = i * stepX;
      const y = height - ((v - min) / span) * (height - 2) - 1;
      return `${x.toFixed(2)},${y.toFixed(2)}`;
    })
    .join(" ");

  const stroke = tone === "bad" ? "var(--bad)" : tone === "accent" ? "var(--accent)" : "var(--ok)";

  return (
    <svg
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      aria-hidden="true"
      focusable="false"
      className="overflow-visible"
    >
      <polyline
        points={points}
        fill="none"
        stroke={stroke}
        strokeWidth={1.5}
        strokeLinecap="round"
        strokeLinejoin="round"
        opacity={0.9}
      />
    </svg>
  );
}

/* ─────────────────────────────────────────────────────────────── gauge */

/**
 * A radial gauge for the ONE metric that deserves one.
 *
 * Rendered as an SVG arc plus the number as real text (not inside the SVG), so it
 * is selectable, translatable and legible to a screen reader. `aria-hidden` on the
 * arc; the surrounding figure carries the label and value.
 */
export function Gauge({
  value, size = 74, thickness = 6,
}: { value: number; size?: number; thickness?: number }) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(value) ? value : 0));
  const r = (size - thickness) / 2;
  const c = 2 * Math.PI * r;
  const dash = (clamped / 100) * c;
  const gid = useId();

  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${size} ${size}`}
      aria-hidden="true"
      focusable="false"
      className="shrink-0"
    >
      <defs>
        <linearGradient id={gid} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="var(--accent)" />
          <stop offset="100%" stopColor="var(--accent-deep)" />
        </linearGradient>
      </defs>
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke="var(--tint-4)"
        strokeWidth={thickness}
      />
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke={`url(#${gid})`}
        strokeWidth={thickness}
        strokeLinecap="round"
        strokeDasharray={`${dash} ${c - dash}`}
        /* Start at 12 o'clock instead of 3 o'clock. */
        transform={`rotate(-90 ${size / 2} ${size / 2})`}
      />
    </svg>
  );
}

/* ──────────────────────────────────────────────────────────────── stat */

/**
 * One KPI tile.
 *
 * `value` is pre-formatted by the caller so a page can decide whether an unknown
 * metric reads as an em dash, "not assessed", or a number. This component never
 * coerces `null` into `0` — that coercion is how "no data" becomes "zero percent".
 */
export function Stat({
  label, value, sub, tone = "mute", gauge, spark, icon, footnote,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  tone?: Tone;
  gauge?: number;
  spark?: number[];
  icon?: ReactNode;
  footnote?: ReactNode;
}) {
  return (
    <div className="ks-stat">
      <div className="flex items-start justify-between gap-2">
        <MicroLabel>{label}</MicroLabel>
        {icon && <span aria-hidden="true" className={`ks-stat-icon ks-stat-icon-${tone}`}>{icon}</span>}
      </div>

      <div className="mt-2 flex items-end justify-between gap-3">
        <div className="min-w-0">
          <div className="ks-stat-value">{value}</div>
          {sub && <div className="mt-1 text-[11px] leading-relaxed text-mute">{sub}</div>}
        </div>
        {gauge !== undefined && (
          <div className="relative shrink-0">
            <Gauge value={gauge} />
            <span className="absolute inset-0 flex items-center justify-center font-mono text-[12.5px] font-semibold tabular-nums">
              {Math.round(gauge)}%
            </span>
          </div>
        )}
        {gauge === undefined && spark && spark.length > 1 && (
          <div className="shrink-0 pb-0.5">
            <Sparkline data={spark} tone={tone === "bad" ? "bad" : "ok"} />
          </div>
        )}
      </div>

      {footnote && <div className="mt-2 border-t border-line-soft pt-2 text-[10.5px] text-mute">{footnote}</div>}
    </div>
  );
}

/* ─────────────────────────────────────────────────────────── skeleton */

/** A loading block at a caller-chosen height, so nothing shifts when data lands. */
export function Skeleton({ h = 16, className = "" }: { h?: number; className?: string }) {
  return <div className={`shimmer rounded-[var(--radius-xs)] ${className}`} style={{ height: h }} aria-hidden="true" />;
}

/** An inline failure with a retry. Never rendered as an empty state. */
export function CardError({
  title, onRetry, retryLabel = "Try again",
}: { title: string; onRetry?: () => void; retryLabel?: string }) {
  return (
    <div role="alert" className="flex flex-wrap items-center gap-2 rounded-[var(--radius-sm)] border border-bad-border bg-bad-soft px-2.5 py-2 text-[11.5px] text-bad">
      <span className="min-w-0 flex-1">{title}</span>
      {onRetry && (
        <button type="button" onClick={onRetry} className="shrink-0 font-medium underline underline-offset-2">
          {retryLabel}
        </button>
      )}
    </div>
  );
}

/** An empty state with the one action that would fill it. */
export function CardEmpty({
  title, body, action,
}: { title: string; body?: string; action?: ReactNode }) {
  return (
    <div className="py-4 text-center">
      <p className="text-[12px] font-medium text-dim">{title}</p>
      {body && <p className="mx-auto mt-1 max-w-[46ch] text-[11px] leading-relaxed text-mute">{body}</p>}
      {action && <div className="mt-2.5 flex justify-center">{action}</div>}
    </div>
  );
}
