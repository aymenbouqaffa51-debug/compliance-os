import { ReactNode } from "react";

/**
 * KPI tile.
 *
 * The number is the largest thing in the tile and is set in tabular figures, so a
 * column of these tiles aligns digit-for-digit — which is what makes a KPI row
 * scannable rather than decorative.
 *
 * `tone` maps to the verdict ramp, and `delta` carries a change indicator for
 * metrics that move (readiness up, open gaps down). The delta's arrow is derived
 * from the sign, but `goodDirection` decides the colour: more readiness is good,
 * more open gaps is bad. Colouring purely by sign would paint a rising gap count
 * green.
 */
export function Metric({
  label, value, hint, tone = "neutral", icon, delta, goodDirection = "up", suffix,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: "neutral" | "ok" | "warn" | "bad" | "accent" | "info";
  icon?: ReactNode;
  /** Change since the previous period, as a signed number in the metric's unit. */
  delta?: number | null;
  /** "up" = a rising value is an improvement (readiness); "down" = a fall is. */
  goodDirection?: "up" | "down";
  suffix?: string;
}) {
  const colour =
    tone === "ok" ? "text-ok"
    : tone === "warn" ? "text-warn"
    : tone === "bad" ? "text-bad"
    : tone === "info" ? "text-info"
    : tone === "accent" ? "text-accent"
    : "text-[var(--text)]";

  const showDelta = typeof delta === "number" && Number.isFinite(delta) && delta !== 0;
  const improving = showDelta
    ? (goodDirection === "up" ? (delta as number) > 0 : (delta as number) < 0)
    : false;

  return (
    <div className="metric">
      <div className="flex items-start justify-between gap-2">
        <span className="panel-title truncate">{label}</span>
        {icon && <span className="shrink-0 text-mute">{icon}</span>}
      </div>

      <div className="mt-2 flex items-baseline gap-1.5">
        <span className={`font-display text-[28px] leading-none tabular-nums ${colour}`}>
          {value}
        </span>
        {suffix && <span className="text-[12px] font-medium text-mute">{suffix}</span>}
        {showDelta && (
          <span
            className={`ms-auto inline-flex items-center gap-0.5 rounded-[5px] px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums ${
              improving
                ? "bg-[var(--ok-soft)] text-[var(--ok)]"
                : "bg-[var(--bad-soft)] text-[var(--bad)]"
            }`}
            title={`${delta! > 0 ? "+" : ""}${delta}`}
          >
            <span aria-hidden="true">{delta! > 0 ? "▲" : "▼"}</span>
            {Math.abs(delta!)}
          </span>
        )}
      </div>

      {hint && <div className="mt-1.5 text-[11.5px] leading-snug text-mute">{hint}</div>}
    </div>
  );
}
