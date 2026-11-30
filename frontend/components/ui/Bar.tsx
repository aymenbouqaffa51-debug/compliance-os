/**
 * Thin progress bar.
 *
 * Composes from the same tokens the badges use, so a bar and the verdict pill
 * beside it always agree. The previous version's default track used a gradient
 * between --accent and --accent-2, which meant an untoned bar always read as
 * "brand" rather than "unmeasured" — misleading on a dashboard where most bars
 * are coverage percentages.
 *
 * `tone` omitted means neutral coverage (accent), which is the common case; pass
 * ok/warn/bad when the bar represents a verdict rather than an amount.
 */
export function Bar({
  pct,
  tone,
  height = 6,
  label,
}: {
  pct: number;
  tone?: "ok" | "warn" | "bad" | "accent" | "info" | "neutral";
  height?: number;
  label?: string;
}) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(pct) ? pct : 0));
  const background =
    tone === "ok" ? "var(--ok-fill)"
    : tone === "warn" ? "var(--warn-fill)"
    : tone === "bad" ? "var(--bad-fill)"
    : tone === "info" ? "var(--info-fill)"
    : tone === "neutral" ? "var(--text-mute)"
    : "var(--accent)";

  return (
    <div
      className="track"
      style={{ height }}
      role="progressbar"
      aria-valuenow={Math.round(clamped)}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-label={label}
    >
      <span style={{ width: `${clamped}%`, background }} />
    </div>
  );
}

/**
 * Stacked composition bar: several segments in one track.
 *
 * Used where the interesting fact is the MIX (implemented / partial / gap across
 * a control family) rather than a single percentage. Segments are passed as
 * `{value, tone}` and normalised to 100%, so a caller can pass raw counts.
 */
export function StackedBar({
  segments,
  height = 8,
  label,
}: {
  segments: { value: number; tone: "ok" | "warn" | "bad" | "neutral" | "info"; title?: string }[];
  height?: number;
  label?: string;
}) {
  const total = segments.reduce((sum, s) => sum + Math.max(0, s.value), 0) || 1;
  const colour = (tone: string) =>
    tone === "ok" ? "var(--ok-fill)"
    : tone === "warn" ? "var(--warn-fill)"
    : tone === "bad" ? "var(--bad-fill)"
    : tone === "info" ? "var(--info-fill)"
    : "var(--text-mute)";

  return (
    <div
      className="flex w-full overflow-hidden rounded-full bg-[var(--tint-4)]"
      style={{ height }}
      role="img"
      aria-label={label}
    >
      {segments.map((s, i) => (
        <span
          key={i}
          title={s.title}
          style={{
            width: `${(Math.max(0, s.value) / total) * 100}%`,
            background: colour(s.tone),
          }}
        />
      ))}
    </div>
  );
}
