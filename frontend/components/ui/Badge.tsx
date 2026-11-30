"use client";

/**
 * Status pill.
 *
 * Every colour comes from the theme tokens, so the same badge is legible on the
 * obsidian ground and on alabaster. The previous version built its own
 * translucent fills with `color-mix` at a hardcoded 12%; that worked but it could
 * not distinguish a MARK colour from a TEXT colour, and the difference matters:
 * the specified status fills (#10B981, #F59E0B, #EF4444, #06B6D4) fail WCAG AA as
 * 11px text on a white card, while their dedicated -text tokens clear it. So the
 * fill goes in the background and the -text token goes in the foreground, both
 * from the palette.
 *
 * TWO RAMPS, BOTH INTENTIONAL
 *   - control/severity state (gap, partial, implemented, critical…) uses the
 *     verdict ramp: bad / warn / ok / info.
 *   - policy risk levels (high / medium / low) are INVERTED: for a maturity
 *     rating, "high" is good. That mapping is pre-existing behaviour and is
 *     preserved rather than "fixed", because changing it would silently flip the
 *     meaning of every policy score already on screen.
 *
 * LABELS ARE TRANSLATED, VALUES ARE NOT. `value` is the API's enum (implemented,
 * not_assessed, PASS, CVE…), which must never change — it is a datum. Only the
 * visible WORD is mapped through `status.*`, so a control register reads
 * correctly in French while the underlying state stays exactly what the backend
 * reported. An unknown value is humanised rather than left blank, so a new server
 * state degrades to readable text.
 */

import { useI18n } from "@/lib/locale";
import type { MessageKey } from "@/lib/i18n";

/**
 * A tone pair: tinted background + matching border, with the AA-safe text hue.
 *
 * WRITTEN OUT FOUR TIMES ON PURPOSE. The previous implementation interpolated the
 * token name into a utility class, which cannot work: Tailwind
 * extracts class names by scanning source text, so a class assembled at runtime is
 * never generated. The badges rendered unstyled, and the failure was invisible because
 * the missing utility simply produced no rule rather than an error.
 *
 * Next 16's stricter CSS parser surfaced it during the upgrade (a literal `${name}`
 * reached PostCSS). The fix is a static record, not an escape: Tailwind must be able to
 * see each class in the source, so each one is spelled out.
 */
const TONE_CLASSES: Record<string, string> = {
  ok: "bg-[var(--ok-soft)] text-[var(--ok)] border-[var(--ok-border)]",
  bad: "bg-[var(--bad-soft)] text-[var(--bad)] border-[var(--bad-border)]",
  warn: "bg-[var(--warn-soft)] text-[var(--warn)] border-[var(--warn-border)]",
  info: "bg-[var(--info-soft)] text-[var(--info)] border-[var(--info-border)]",
};

/**
 * Resolve a tone name to its literal class string.
 *
 * An unknown name falls back to the neutral treatment rather than producing an empty
 * `className`, so a new server state degrades to readable text instead of an
 * unstyled badge.
 */
const tone = (name: string): string => TONE_CLASSES[name] ?? TONE_CLASSES.info;

const NEUTRAL = "bg-[var(--tint-4)] text-[var(--text-dim)] border-[var(--line)]";
const MUTED = "bg-[var(--tint-3)] text-[var(--text-mute)] border-[var(--line-soft)]";

const STYLES: Record<string, string> = {
  PASS: tone("ok"),
  FAIL: tone("bad"),
  ERROR: tone("warn"),
  SKIPPED: MUTED,
  NOT_APPLICABLE: MUTED,

  implemented: tone("ok"),
  partial: tone("warn"),
  gap: tone("bad"),
  not_assessed: MUTED,
  excluded: NEUTRAL,
  applicable: NEUTRAL,
  not_applicable: MUTED,

  draft: MUTED,
  published: tone("info"),
  approved: tone("ok"),
  retired: MUTED,

  // ---- policy risk levels (INVERTED ramp: high is good) ----
  high: tone("ok"),
  medium: tone("warn"),
  low: tone("bad"),

  critical: tone("bad"),
  info: tone("info"),
  none: MUTED,
  unknown: MUTED,
  neutral: NEUTRAL,

  open: tone("bad"),
  in_progress: tone("warn"),
  resolved: tone("ok"),
  accepted: tone("info"),
  mitigated: tone("ok"),
  active: tone("ok"),
  inactive: MUTED,
  pending: tone("warn"),
  blocked: tone("bad"),
  reviewed: tone("info"),
  monitoring: tone("info"),

  connected: tone("ok"),
  not_connected: NEUTRAL,
  awaiting_source: MUTED,
  available: tone("ok"),
  unavailable: MUTED,
};

/**
 * API enum -> message key. Explicit rather than `"status." + camelCase(value)`:
 * a lookup table is greppable, and a typo is a type error at the key site
 * instead of a silent English fallback at runtime.
 */
const LABEL_KEY: Record<string, MessageKey> = {
  PASS: "status.pass",
  FAIL: "status.fail",
  ERROR: "status.error",
  SKIPPED: "status.skipped",
  NOT_APPLICABLE: "status.notApplicable",
  implemented: "status.implemented",
  partial: "status.partial",
  gap: "status.gap",
  not_assessed: "status.notAssessed",
  excluded: "status.excluded",
  applicable: "status.applicable",
  not_applicable: "status.notApplicable",
  draft: "status.draft",
  published: "status.published",
  approved: "status.approved",
  retired: "status.retired",
  critical: "status.critical",
  high: "status.high",
  medium: "status.medium",
  low: "status.low",
  info: "status.info",
  none: "status.none",
  unknown: "status.unknown",
  open: "status.open",
  in_progress: "status.inProgress",
  resolved: "status.resolved",
  accepted: "status.accepted",
  mitigated: "status.mitigated",
  active: "status.active",
  inactive: "status.inactive",
  pending: "status.pending",
  blocked: "status.blocked",
  reviewed: "status.reviewed",
  monitoring: "status.monitoring",
  connected: "common.connected",
  not_connected: "common.notConnected",
  awaiting_source: "common.awaitingSource",
  available: "status.available",
  unavailable: "status.unavailable",
};

/**
 * `dot` adds a small filled circle in the status fill colour — useful in dense
 * tables where the word alone is easy to skim past. `pulse` animates that dot for
 * in-flight states (in_progress, pending, monitoring) and is suppressed under
 * prefers-reduced-motion by the global rule in globals.css.
 */
export function Badge({
  value,
  label,
  dot = false,
  className = "",
}: {
  value: string;
  label?: string;
  dot?: boolean;
  className?: string;
}) {
  const { t } = useI18n();
  const cls = STYLES[value] || STYLES.neutral;
  const key = LABEL_KEY[value];
  // An explicit label always wins (it may be a computed string); otherwise
  // translate; otherwise humanise the raw enum.
  const text = label ?? (key ? t(key) : value.replace(/_/g, " "));
  const pulse = value === "in_progress" || value === "pending" || value === "monitoring";

  return (
    <span className={`pill ${cls} ${className}`}>
      {dot && (
        <span
          aria-hidden="true"
          className={`h-1.5 w-1.5 shrink-0 rounded-full bg-current ${pulse ? "animate-pulse-dot" : ""}`}
        />
      )}
      {text}
    </span>
  );
}

/**
 * A severity chip that also renders the numeric score, for CVE tables where the
 * ramp word and the number carry different information (EPSS 0.94 on a "medium"
 * still outranks a "critical" nobody exploits).
 */
export function SeverityChip({
  severity,
  score,
}: {
  severity: string;
  score?: number | null;
}) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <Badge value={severity} dot />
      {typeof score === "number" && score > 0 ? (
        <span className="font-mono text-[10.5px] text-mute tabular-nums">{score.toFixed(1)}</span>
      ) : null}
    </span>
  );
}
