/**
 * Readiness gauge.
 *
 * A single number is the least informative way to show a percentage. The ring
 * gives the value a physical extent, so 42% looks different from 88% at a glance
 * across a room — which is how a readiness score is actually consumed in a
 * compliance review.
 *
 * The tone follows the same thresholds as the rest of the product (>=90 ok, >=70
 * accent, >=40 warn, else bad) so a ring can never disagree with the badge next
 * to it. The track is drawn in the neutral tint rather than a hardcoded grey, so
 * it disappears appropriately in both themes instead of glowing on obsidian.
 *
 * `label` overrides the printed text when the caller wants a grade word or an em
 * dash for "not assessed" rather than a misleading 0%.
 */
export function ScoreRing({
  pct, size = 64, stroke = 6, label, sublabel, muted = false,
}: {
  pct: number;
  size?: number;
  stroke?: number;
  label?: string;
  sublabel?: string;
  /** Render the ring as "not measured" rather than 0% — an honest empty state. */
  muted?: boolean;
}) {
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const clamped = muted ? 0 : Math.max(0, Math.min(100, pct));
  const dash = (clamped / 100) * c;

  const tone = muted
    ? "var(--text-mute)"
    : clamped >= 90 ? "var(--ok-fill)"
    : clamped >= 70 ? "var(--accent)"
    : clamped >= 40 ? "var(--warn-fill)"
    : "var(--bad-fill)";

  const text = label ?? (muted ? "—" : `${Math.round(clamped)}%`);
  const textSize = Math.max(10, Math.round(size * 0.21));

  return (
    <div
      className="relative inline-flex shrink-0 items-center justify-center"
      style={{ width: size, height: size }}
      role="img"
      aria-label={`${text}${sublabel ? ` ${sublabel}` : ""}`}
    >
      <svg width={size} height={size} className="-rotate-90" aria-hidden="true">
        <circle
          cx={size / 2} cy={size / 2} r={r} fill="none"
          stroke="var(--tint-5)" strokeWidth={stroke}
        />
        {!muted && (
          <circle
            cx={size / 2} cy={size / 2} r={r} fill="none"
            stroke={tone} strokeWidth={stroke} strokeLinecap="round"
            strokeDasharray={`${dash} ${c}`}
            style={{ transition: "stroke-dasharray .65s cubic-bezier(.2,.8,.2,1)" }}
          />
        )}
      </svg>
      <span
        className="absolute font-semibold tabular-nums"
        style={{ color: muted ? "var(--text-mute)" : "var(--text)", fontSize: textSize }}
      >
        {text}
      </span>
      {sublabel && (
        <span
          className="absolute text-mute"
          style={{ top: `calc(50% + ${textSize * 0.72}px)`, fontSize: Math.max(7.5, size * 0.115) }}
        >
          {sublabel}
        </span>
      )}
    </div>
  );
}
