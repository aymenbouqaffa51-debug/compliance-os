/**
 * `BrandMark` — renders a provider's REAL brand logo at any size, crisp at 4K.
 *
 * WHY SVG AND NOT PNG
 * A raster logo blurs on a 4K display or a retina laptop, and a 4x export is a large download per
 * provider. These marks are vectors in a 24x24 viewBox, so they stay sharp at every size and cost
 * a few hundred bytes. "4K ready" for a logo means vector, not a bigger bitmap.
 *
 * WHY THE PATH IS NOT IN THIS FILE
 * The paths in `RealBrandMarks.ts` are generated from `simple-icons` and must not be retyped. A
 * hand-transcribed logo path is a lookalike — it reads as the brand but is not the brand, which
 * is precisely the defect this replaces (the old `ProviderIcon` drew "AWS: the cube plus the
 * signature swoosh" by hand).
 *
 * THE FALLBACK IS A LABEL, NOT A DRAWING
 * When a provider has no licensed mark (Microsoft/Entra/Intune), this renders a neutral chip
 * carrying the provider's INITIALS. It does not invent a logo. A fabricated mark on a B2B
 * integrations page is a credibility problem, and a label is honest.
 */
"use client";

import { memo } from "react";

import { BRAND_MARKS, MISSING_BRANDS } from "./RealBrandMarks";

export type BrandProvider = string;

function initialsOf(label: string): string {
  return label
    .replace(/[^A-Za-z ]/g, "")
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((w) => w.charAt(0).toUpperCase())
    .join("");
}

/**
 * Render one provider mark.
 *
 * `mono` renders the glyph in `currentColor` (for a muted grid); the default uses the brand's own
 * hex, which is what makes a grid of integrations instantly readable.
 *
 * A `<title>` gives the mark an accessible name, so a screen reader announces
 * "Amazon Web Services" rather than skipping an unlabelled graphic.
 */
export const BrandMark = memo(function BrandMark({
  provider,
  size = 28,
  mono = false,
  className = "",
}: {
  provider: BrandProvider;
  size?: number;
  mono?: boolean;
  className?: string;
}) {
  const mark = BRAND_MARKS[provider];

  if (!mark) {
    const label = MISSING_BRANDS[provider] || provider;
    return (
      <span
        role="img"
        aria-label={label}
        title={label}
        className={
          "inline-flex shrink-0 items-center justify-center rounded-[6px] border border-line " +
          "bg-[var(--bg-soft)] font-semibold text-dim " +
          className
        }
        style={{ width: size, height: size, fontSize: Math.max(9, size * 0.36) }}
      >
        {initialsOf(label) || "?"}
      </span>
    );
  }

  const fill = mono ? "currentColor" : "#" + mark.hex;

  return (
    <svg
      role="img"
      aria-label={mark.title}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      className={"shrink-0 " + className}
      focusable="false"
    >
      <title>{mark.title}</title>
      <path d={mark.path} fill={fill} />
    </svg>
  );
});

/**
 * A provider with its mark AND its name — the lockup used in a card or a table row.
 *
 * A bare logo forces the reader to recognise 13 marks; a logo plus a name works on first sight,
 * which is what a B2B buyer needs.
 */
export function BrandLockup({
  provider,
  name,
  size = 24,
  className = "",
}: {
  provider: BrandProvider;
  name: string;
  size?: number;
  className?: string;
}) {
  return (
    <span className={"inline-flex min-w-0 items-center gap-2 " + className}>
      <BrandMark provider={provider} size={size} />
      <span className="truncate text-ink">{name}</span>
    </span>
  );
}
