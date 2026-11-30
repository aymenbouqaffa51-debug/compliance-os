/**
 * KratoSsec brand system — the single source of brand rendering.
 *
 * THE MARK, REBUILT AS VECTOR
 * The founder's artwork is a raster (545x678) of a brushed Spartan crimson Omega
 * ring, circuit traces fanning left and right, and a shield with a checkmark in
 * the aperture. It is a good hero image and a bad interface asset: at 18px in a
 * sidebar, or 16px in a favicon, a downsampled raster of a textured painted ring
 * is a red smudge with no readable geometry — the Omega gap closes, the traces
 * merge into a smear, and the shield becomes a dot.
 *
 * So there are two renderings of one drawing:
 *
 *   <BrandMark />   hand-built SVG geometry — an Omega arc whose two feet rest on
 *                   a baseline, five circuit traces per side with via pads, and a
 *                   shield + checkmark centred in the aperture. Every stroke is a
 *                   path, so it is sharp at 16px and at 400px, and its colours are
 *                   CSS custom properties, so one component is correct in both
 *                   themes.
 *
 *   <BrandPlate />  the photographic artwork, alpha-extracted from the supplied
 *                   PNG, for the surfaces where material depth is the point — the
 *                   marketing hero and the sign-in panel.
 *
 * THEME ADAPTIVITY, AND WHY IT IS NOT A FILTER
 * Dark mode: ring `--logo-ring` #DC2626 with a `--logo-ring-lit` #EF4444 rim,
 * wordmark #F8FAFC with `Ssec` in crimson. Light mode: the same slots resolve to
 * #B91C1C / #DC2626 with an obsidian #0F172A wordmark. A `filter: brightness()`
 * cannot do that — it shifts the field as well as the mark, and it cannot
 * recolour the two halves of the wordmark independently. Tokens can. This is a
 * direct requirement: the logo must never be washed out or invisible on paper.
 *
 * The bloom is an `<feGaussianBlur>` on a duplicate of the ring path rather than
 * a CSS `drop-shadow`, so it is identical in-server-render, in print (disabled),
 * and when the same drawing is rasterised for the favicon.
 */

import { memo } from "react";

/* --------------------------------------------------------------- geometry */

/**
 * The Omega: one arc from the right foot, counter-clockwise over the top, down to
 * the left foot, then two short baseline extensions. Drawn on a 48x48 grid so a
 * 16px favicon and a 64px hero share exactly one path set.
 *
 * It is a stroke path, not a filled annulus, because a stroked open arc keeps a
 * constant visual weight at every size — a fill loses its inner radius at 16px
 * and reads as a solid disc.
 */
const OMEGA_PATH = "M34 33A14.5 14.5 0 1 0 14 33M14 33H6.5M34 33H41.5";

/**
 * Five traces per side. `x` is where the trace emerges from behind the ring, so
 * the runs are drawn underneath it and appear to pass through — which is what
 * makes the mark read as a component on a board rather than a badge with lines.
 */
const TRACES: { y: number; inner: number; outer: number }[] = [
  { y: 17.6, inner: 10.9, outer: 5.2 },
  { y: 21.2, inner: 9.6, outer: 4.6 },
  { y: 24.8, inner: 9.7, outer: 4.4 },
  { y: 28.4, inner: 10.8, outer: 4.8 },
  { y: 31.8, inner: 12.9, outer: 6.2 },
];

/* -------------------------------------------------------------- the mark */

export function BrandMark({
  size = 32,
  className = "",
  /** Crimson bloom. Off at small sizes, where it would only muddy the edges. */
  glow = false,
  title = "KratoSsec",
  /** Unique DOM ids — two marks on one page must not share a gradient id. */
  uid = "a",
}: {
  size?: number;
  className?: string;
  glow?: boolean;
  title?: string;
  uid?: string;
}) {
  const g = `ks-${uid}`;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      fill="none"
      role="img"
      aria-label={title}
      className={className}
      /* A logo inside a flex row must never shrink, and the glow needs room
         outside the 48x48 box. */
      style={{ flexShrink: 0, overflow: "visible" }}
    >
      <title>{title}</title>
      <defs>
        {/* Rim light follows the artwork's light source: bright at the upper
            right shoulder, settling into the ring body toward the base. */}
        <linearGradient id={`${g}-ring`} x1="10" y1="4" x2="38" y2="44" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="var(--logo-ring-lit)" />
          <stop offset="45%" stopColor="var(--logo-ring)" />
          <stop offset="100%" stopColor="var(--logo-ring)" />
        </linearGradient>
        <linearGradient id={`${g}-shield`} x1="18" y1="16" x2="30" y2="33" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="var(--logo-ring-lit)" />
          <stop offset="100%" stopColor="var(--logo-ring)" />
        </linearGradient>
        <filter id={`${g}-blur`} x="-45%" y="-45%" width="190%" height="190%">
          <feGaussianBlur stdDeviation="1.7" />
        </filter>
      </defs>

      {glow && (
        <g opacity="0.5" filter={`url(#${g}-blur)`} aria-hidden="true">
          <path d={OMEGA_PATH} stroke="var(--logo-ring-lit)" strokeWidth="3.6" strokeLinecap="round" />
        </g>
      )}

      {/* Circuit traces + via pads, under the ring. */}
      <g
        stroke="var(--logo-ring-lit)"
        strokeWidth="0.85"
        strokeLinecap="round"
        strokeLinejoin="round"
        fill="none"
        opacity="0.95"
        aria-hidden="true"
      >
        {TRACES.map(({ y, inner, outer }) => (
          <g key={y}>
            <path d={`M${inner} ${y}H${outer}`} />
            <path d={`M${48 - inner} ${y}H${48 - outer}`} />
            <circle cx={48 - outer - 1} cy={y} r="1.05" />
            <circle cx={outer + 1} cy={y} r="1.05" />
          </g>
        ))}
      </g>

      {/* The Omega itself. */}
      <path
        d={OMEGA_PATH}
        stroke={`url(#${g}-ring)`}
        strokeWidth="2.7"
        strokeLinecap="round"
        strokeLinejoin="round"
      />

      {/* The two incised cuts the artwork carries: an X on the left shoulder and
          a diamond notch on the right. Texture at 32px, noise at 16px — which is
          exactly how engraved detail should behave. */}
      <g stroke="var(--logo-ring)" strokeWidth="0.75" strokeLinecap="round" opacity="0.7" aria-hidden="true">
        <path d="m13.4 19.2 2 2M15.4 19.2l-2 2" />
        <path d="m32.6 28.6 1.4 1.4-1.4 1.4-1.4-1.4Z" />
      </g>

      {/* Shield + checkmark, centred in the aperture with the artwork's hairline
          gap. The check is the only element allowed to be pure white in dark
          mode: it is the focal point of the whole mark. */}
      <path
        d="M24 14.6c2.2 1.5 4.3 2.1 6.2 2.4v5.5c0 3.5-2.4 6.3-6.2 8-3.8-1.7-6.2-4.5-6.2-8V17c1.9-.3 4-.9 6.2-2.4Z"
        fill="none"
        stroke={`url(#${g}-shield)`}
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <path
        d="m20.8 23.4 2.3 2.4 4.4-4.8"
        stroke="var(--logo-check)"
        strokeWidth="1.9"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/* ------------------------------------------------------------- the plate */

/**
 * The photographic artwork, for hero and sign-in surfaces.
 *
 * Ships two files rather than one plus a filter, because the light variant needs
 * a DEEPER crimson (#B91C1C) than dark mode's #DC2626 to hold up on alabaster,
 * and a CSS filter that lifts the red would also lift the mark's own dark field
 * into a grey halo. Each file is alpha-extracted, so neither needs the old
 * `mix-blend-mode: screen` trick — which turned the mark into a white ghost the
 * moment it was placed on a light surface.
 *
 * `dark:block hidden` / `block dark:hidden` is a pure-CSS theme swap: no JS, no
 * hydration mismatch, correct on first paint.
 */
export function BrandPlate({
  size = 96,
  className = "",
  priority = false,
}: {
  size?: number;
  className?: string;
  priority?: boolean;
}) {
  const srcSet = (name: string) =>
    [64, 128, 256, 512].map((s) => `/brand/${name}-${s}.png ${s}w`).join(", ");

  return (
    <span
      className={`relative inline-flex shrink-0 items-center justify-center ${className}`}
      style={{ width: size, height: size }}
    >
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img
        src="/brand/kratossec-mark.png"
        srcSet={srcSet("kratossec-mark")}
        sizes={`${size}px`}
        width={1024}
        height={1024}
        alt="KratoSsec"
        decoding={priority ? "sync" : "async"}
        {...(priority ? { fetchPriority: "high" as const } : { loading: "lazy" as const })}
        className="hidden h-full w-full object-contain dark:block"
      />
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img
        src="/brand/kratossec-mark-light.png"
        srcSet={srcSet("kratossec-mark-light")}
        sizes={`${size}px`}
        width={1024}
        height={1024}
        alt=""
        aria-hidden="true"
        decoding={priority ? "sync" : "async"}
        {...(priority ? { fetchPriority: "high" as const } : { loading: "lazy" as const })}
        className="block h-full w-full object-contain dark:hidden"
      />
    </span>
  );
}

/* ---------------------------------------------------------- the wordmark */

/**
 * `KratoSsec` set in type. The artwork is a symbol with no lettering, so deriving
 * letterforms from it would be inventing identity rather than reproducing it;
 * weight and the two-tone split carry the hierarchy instead.
 *
 * `Krato` in --logo-word, `Ssec` in --logo-word-accent, per the brand spec. Both
 * halves live in one element so assistive tech reads "KratoSsec" as a single
 * word rather than as two fragments.
 */
export function BrandWordmark({
  size = 32,
  className = "",
  subtitle,
  glow = true,
  uid = "wm",
}: {
  size?: number;
  className?: string;
  subtitle?: string | null;
  glow?: boolean;
  uid?: string;
}) {
  return (
    <span className={`flex shrink-0 items-center gap-2.5 ${className}`}>
      <BrandMark size={Math.round(size * 0.94)} glow={glow && size >= 24} uid={uid} />
      {/*
        `shrink-0` on this block, and `whitespace-nowrap` on the wordmark below,
        are both load-bearing. The wrapper used to be `min-w-0` only: inside a
        flex row that lets the text box shrink BELOW its content width, and the
        inherited `text-overflow: clip` then cut the final `c` off "KratoSsec" on
        every surface that nests the logo in a tight header. It was visible in
        both locales and read as a broken asset rather than a layout bug. A logo
        is never the thing that should shrink to fit; the controls beside it are.
      */}
      <span className="min-w-0 shrink-0 leading-none">
        <span
          className="block select-none whitespace-nowrap font-semibold"
          style={{
            fontSize: Math.round(size * 0.56 * 10) / 10,
            letterSpacing: "-0.034em",
            color: "var(--logo-word)",
          }}
        >
          Krato<span style={{ color: "var(--logo-word-accent)" }}>Ssec</span>
        </span>
        {subtitle ? (
          <span
            className="mt-[5px] block truncate font-medium uppercase"
            style={{
              fontSize: Math.max(8.5, size * 0.24),
              letterSpacing: "0.15em",
              color: "var(--text-mute)",
            }}
          >
            {subtitle}
          </span>
        ) : null}
      </span>
    </span>
  );
}

/* ---------------------------------------------------------------- export */

/**
 * The one component every surface imports: the navbar, the sidebar header, the
 * sign-in and register panels, the Trust Centre and the favicon all render this
 * same drawing from the same tokens. A new surface cannot drift, because there is
 * nothing to copy — it imports.
 *
 * `variant="plate"` swaps the vector mark for the photographic artwork where
 * material depth matters.
 */
export const BrandLogo = memo(function BrandLogo({
  size = 32,
  variant = "mark",
  showWordmark = true,
  subtitle = null,
  className = "",
  glow = true,
  priority = false,
}: {
  size?: number;
  variant?: "mark" | "plate";
  showWordmark?: boolean;
  subtitle?: string | null;
  className?: string;
  glow?: boolean;
  priority?: boolean;
}) {
  if (variant === "plate") {
    return (
      <span className={`flex min-w-0 items-center gap-3 ${className}`}>
        <BrandPlate size={size} priority={priority} />
        {showWordmark ? (
          <span className="min-w-0 leading-none">
            <span
              className="block select-none font-semibold"
              style={{
                fontSize: Math.round(size * 0.44),
                letterSpacing: "-0.034em",
                color: "var(--logo-word)",
              }}
            >
              Krato<span style={{ color: "var(--logo-word-accent)" }}>Ssec</span>
            </span>
            {subtitle ? (
              <span
                className="mt-1.5 block truncate font-medium uppercase"
                style={{
                  fontSize: Math.max(8.5, size * 0.145),
                  letterSpacing: "0.15em",
                  color: "var(--text-mute)",
                }}
              >
                {subtitle}
              </span>
            ) : null}
          </span>
        ) : null}
      </span>
    );
  }

  if (!showWordmark) {
    return <BrandMark size={size} className={className} glow={glow && size >= 24} uid="mark" />;
  }

  return <BrandWordmark size={size} subtitle={subtitle} glow={glow} className={className} uid="logo" />;
});

export default BrandLogo;
