"use client";

/**
 * Certification seals for the 64 curated control sets in the catalogue.
 *
 * A seal is built in layers, in this order: a guilloché tick ring, two hairlines,
 * a gradient badge plate, a top sheen, the family frame, the centrepiece glyph,
 * then the typography (standard name on the upper arc, catalogue number below the
 * glyph). That stack is what makes a mark read as an official stamp rather than a
 * line icon.
 *
 * Colour is derived from theme tokens with `color-mix`, never from literal hex.
 * Two reasons: a hex breaks one of the two themes, and the palette is already
 * asserted per theme by tests/test_theme_tokens.py. Each family draws its ink
 * from a semantic token — ISO from the brand crimson, SOC and EU from warning
 * gold, healthcare and sovereign marks from success emerald, technical baselines
 * from info cyan — so the seals follow the theme automatically.
 *
 * Every slug owns a distinct (frame, glyph) pair. tests/test_framework_icons.py
 * asserts that, plus set equality with the YAML catalogue in both directions, so
 * a 65th framework cannot ship as a dashed placeholder.
 */

import { memo, useId } from "react";

export type FrameworkVariant = "badge" | "seal" | "inline";

type Frame =
  | "ring" | "seal" | "star8" | "star12" | "shield" | "hex" | "diamond"
  | "rounded" | "chevron" | "bracket" | "orbit" | "grid" | "torus" | "crest";

type Glyph =
  | "vault" | "cloudlock" | "keyhole" | "globe" | "neural" | "pulse"
  | "caliper" | "cross" | "star" | "shieldcheck" | "radar" | "lock"
  | "chip" | "database" | "doc" | "layers" | "bolt" | "eye" | "scale"
  | "network" | "key" | "beacon" | "compass" | "waves";

/** Everything a painter needs. Passed by value so painters stay pure. */
type Ctx = {
  ink: string;
  soft: string;
  faint: string;
  hair: string;
  sheen: string;
  plate: string;
  label: string;
  edge: string;
  uid: string;
};

const K = 96;          // viewBox edge
const C = 48;          // centre
const R_OUT = 45.2;    // guilloché radius
const R_PLATE = 33;    // badge plate radius

// Keep generated SVG geometry stable between server rendering and hydration.
const svgNum = (value: number): number => Number(value.toFixed(2));

/** One tick ring, alternating long and short, drawn from an arc budget. */
function ticks(r: number, count: number, long: number, short: number, stroke: string) {
  const out = [];
  for (let i = 0; i < count; i++) {
    const a = (i / count) * Math.PI * 2;
    const len = i % 4 === 0 ? long : short;
    const x1 = C + Math.cos(a) * r;
    const y1 = C + Math.sin(a) * r;
    const x2 = C + Math.cos(a) * (r + len);
    const y2 = C + Math.sin(a) * (r + len);
    out.push(
      <path key={i} d={`M${x1.toFixed(2)} ${y1.toFixed(2)}L${x2.toFixed(2)} ${y2.toFixed(2)}`} stroke={stroke} strokeWidth={i % 4 === 0 ? 1.15 : 0.6} strokeLinecap="round" />,
    );
  }
  return out;
}

const FRAMES: Record<Frame, (s: Ctx, d: string) => React.JSX.Element> = {
  // ISO metrology: meridian arcs inside the plate read as a calibrated instrument.
  ring: (s, d) => (
    <>
      {ticks(R_OUT - 3.4, 84, 2.4, 1.1, s.faint)}
      <circle cx={C} cy={C} r={R_OUT - 1.2} stroke={s.hair} strokeWidth="0.7" fill="none" />
      <circle cx={C} cy={C} r={R_PLATE + 5.4} stroke={d} strokeWidth="1.5" fill="none" />
      <circle cx={C} cy={C} r={R_PLATE + 2.1} stroke={s.faint} strokeWidth="0.7" fill="none" />
      <path d={`M${C} 14.6a33.4 33.4 0 0 1 0 66.8a33.4 33.4 0 0 1 0-66.8`} stroke={s.faint} strokeWidth="0.6" fill="none" />
      <ellipse cx={C} cy={C} rx={R_PLATE - 1} ry={15.4} stroke={s.faint} strokeWidth="0.6" fill="none" />
      <ellipse cx={C} cy={C} rx={15.4} ry={R_PLATE - 1} stroke={s.faint} strokeWidth="0.6" fill="none" />
      <path d={`M${C - 4.4} 12.4l4.4-2.2l4.4 2.2`} stroke={s.ink} strokeWidth="1.1" fill="none" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),

  // AICPA attestation: dual ring, micro-star border, ribbon tails.
  seal: (s, d) => (
    <>
      {ticks(R_OUT - 2.6, 72, 1.9, 0.9, s.faint)}
      <circle cx={C} cy={C} r={R_OUT - 0.8} stroke={d} strokeWidth="1.6" fill="none" />
      <circle cx={C} cy={C} r={R_PLATE + 5.8} stroke={s.hair} strokeWidth="0.7" fill="none" />
      {Array.from({ length: 12 }, (_, i) => {
        const a = (i / 12) * Math.PI * 2 - Math.PI / 2;
        return (
          <g key={i}>
            <circle cx={svgNum(C + Math.cos(a) * (R_OUT - 0.8))} cy={svgNum(C + Math.sin(a) * (R_OUT - 0.8))} r="1.5" fill={s.plate} stroke={d} strokeWidth="0.7" />
            <circle cx={svgNum(C + Math.cos(a) * (R_OUT - 0.8))} cy={svgNum(C + Math.sin(a) * (R_OUT - 0.8))} r="0.5" fill={s.ink} />
          </g>
        );
      })}
      <path d={`M30 78l-5.2 8.4l5.4-1.2l2.6 5l3-7.4Z`} fill={s.plate} stroke={d} strokeWidth="0.8" strokeLinejoin="round" />
      <path d={`M66 78l5.2 8.4l-5.4-1.2l-2.6 5l-3-7.4Z`} fill={s.plate} stroke={d} strokeWidth="0.8" strokeLinejoin="round" />
    </>
  ),

  // Zellij: an 8-point interlaced star, the Moroccan geometric canon.
  star8: (s, d) => (
    <>
      {ticks(R_OUT - 2.8, 64, 1.8, 0.8, s.faint)}
      <path
        d="M48 8.4 55.6 28.2 74.8 20.6 66.4 40 86.2 47.6 66.4 55.2 74.8 74.6 55.6 67 48 86.8 40.4 67 21.2 74.6 29.6 55.2 9.8 47.6 29.6 40 21.2 20.6 40.4 28.2Z"
        stroke={d} strokeWidth="1.5" fill="none" strokeLinejoin="round"
      />
      <path
        d="M48 8.4 55.6 28.2 74.8 20.6 66.4 40 86.2 47.6 66.4 55.2 74.8 74.6 55.6 67 48 86.8 40.4 67 21.2 74.6 29.6 55.2 9.8 47.6 29.6 40 21.2 20.6 40.4 28.2Z"
        stroke={s.faint} strokeWidth="0.7" fill="none" strokeLinejoin="round"
        transform={`rotate(22.5 ${C} ${C}) scale(0.86) translate(${svgNum(C * 0.14)} ${svgNum(C * 0.14)})`}
      />
      <circle cx={C} cy={C} r={R_PLATE + 1.6} stroke={s.hair} strokeWidth="0.7" fill="none" />
    </>
  ),

  // EU orbital: twelve stars on a ring around a shield field.
  star12: (s, d) => (
    <>
      <circle cx={C} cy={C} r={R_OUT - 0.8} stroke={d} strokeWidth="1.5" fill="none" />
      <circle cx={C} cy={C} r={R_PLATE + 5.2} stroke={s.hair} strokeWidth="0.7" fill="none" />
      {Array.from({ length: 12 }, (_, i) => {
        const a = (i / 12) * Math.PI * 2 - Math.PI / 2;
        const x = svgNum(C + Math.cos(a) * (R_OUT - 5.4));
        const y = svgNum(C + Math.sin(a) * (R_OUT - 5.4));
        return (
          <path
            key={i}
            d="M0 -2.9 0.85 -0.9 2.9 -0.9 1.3 0.5 1.85 2.6 0 1.4 -1.85 2.6 -1.3 0.5 -2.9 -0.9 -0.85 -0.9Z"
            fill={s.ink}
            transform={`translate(${x.toFixed(2)} ${y.toFixed(2)})`}
          />
        );
      })}
    </>
  ),

  // Healthcare / privacy shield with a hero border and inner rule.
  shield: (s, d) => (
    <>
      {ticks(R_OUT - 2.8, 60, 1.8, 0.9, s.faint)}
      <path d="M48 8.6 82 19.4v26.2C82 66.4 67.4 80.6 48 88 28.6 80.6 14 66.4 14 45.6V19.4Z"
        stroke={d} strokeWidth="1.7" fill="none" strokeLinejoin="round" />
      <path d="M48 14.4 76 23.4v22.2C76 62.2 63.6 74.6 48 81.2 32.4 74.6 20 62.2 20 45.6V23.4Z"
        stroke={s.faint} strokeWidth="0.8" fill="none" strokeLinejoin="round" />
      <path d="M48 14.4v66.8" stroke={s.faint} strokeWidth="0.6" strokeDasharray="1.6 2.2" />
    </>
  ),

  // Hexagon: cloud-infrastructure baselines.
  hex: (s, d) => (
    <>
      {ticks(R_OUT - 3, 72, 2, 0.9, s.faint)}
      <path d="M48 6.6 84.4 27.3v41.4L48 89.4 11.6 68.7V27.3Z"
        stroke={d} strokeWidth="1.7" fill="none" strokeLinejoin="round" />
      <path d="M48 13 78.6 30.4v35.2L48 83 17.4 65.6V30.4Z"
        stroke={s.faint} strokeWidth="0.8" fill="none" strokeLinejoin="round" />
      <path d="M48 6.6v12M84.4 27.3 73 34M84.4 68.7 73 62M48 89.4v-12M11.6 68.7 23 62M11.6 27.3 23 34"
        stroke={s.faint} strokeWidth="0.7" />
    </>
  ),

  // Diamond: application-security baselines.
  diamond: (s, d) => (
    <>
      {ticks(R_OUT - 2.6, 68, 1.9, 0.85, s.faint)}
      <path d="M48 4.6 91.4 48 48 91.4 4.6 48Z" stroke={d} strokeWidth="1.7" fill="none" strokeLinejoin="round" />
      <path d="M48 13.6 82.4 48 48 82.4 13.6 48Z" stroke={s.faint} strokeWidth="0.8" fill="none" strokeLinejoin="round" />
      <path d="M48 13.6v-9M82.4 48h9M48 82.4v9M13.6 48h-9" stroke={s.ink} strokeWidth="1.1" strokeLinecap="round" />
    </>
  ),

  // Rounded square: vendor-authored / bespoke baselines.
  rounded: (s, d) => (
    <>
      {ticks(R_OUT - 3, 64, 1.9, 0.85, s.faint)}
      <rect x="8.4" y="8.4" width="79.2" height="79.2" rx="19" stroke={d} strokeWidth="1.7" fill="none" />
      <rect x="16" y="16" width="64" height="64" rx="14" stroke={s.faint} strokeWidth="0.8" fill="none" />
      <path d="M22 34v-8a4 4 0 0 1 4-4h8M62 22h8a4 4 0 0 1 4 4v8M74 62v8a4 4 0 0 1-4 4h-8M34 74h-8a4 4 0 0 1-4-4v-8"
        stroke={s.ink} strokeWidth="1.1" fill="none" strokeLinecap="round" />
    </>
  ),

  // Chevron crest: defence / certification ladders.
  chevron: (s, d) => (
    <>
      {ticks(R_OUT - 2.9, 66, 1.9, 0.85, s.faint)}
      <path d="M48 6.8 86 27.4v34.4C86 74.6 69.4 84.6 48 90.2 26.6 84.6 10 74.6 10 61.8V27.4Z"
        stroke={d} strokeWidth="1.7" fill="none" strokeLinejoin="round" />
      <path d="M29.6 57.4 48 38.6l18.4 18.8" stroke={s.ink} strokeWidth="1.9" fill="none" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M34.4 66.6 48 52.6l13.6 14" stroke={s.soft} strokeWidth="1.5" fill="none" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),

  // Bracket: control catalogues (800-53 style structure).
  bracket: (s, d) => (
    <>
      {ticks(R_OUT - 3, 60, 1.9, 0.8, s.faint)}
      <path d="M31 9.6H13.4v76.8H31M65 9.6h17.6v76.8H65" stroke={d} strokeWidth="1.9" fill="none" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M40 27.4h16v14.2H40zM40 54.4h16v14.2H40z" stroke={s.soft} strokeWidth="1" fill="none" />
      <path d="M48 20.4v7M48 41.6v12.8M48 68.6v7" stroke={s.faint} strokeWidth="0.8" strokeDasharray="1.5 2" />
    </>
  ),

  // Orbit: AI governance and continuous-resilience marks.
  orbit: (s, d) => (
    <>
      <circle cx={C} cy={C} r={R_OUT - 1.4} stroke={s.faint} strokeWidth="0.7" fill="none" />
      <ellipse cx={C} cy={C} rx={41} ry={16.6} stroke={d} strokeWidth="1.5" fill="none" transform={`rotate(-30 ${C} ${C})`} />
      <ellipse cx={C} cy={C} rx={41} ry={16.6} stroke={s.faint} strokeWidth="0.8" fill="none" transform={`rotate(30 ${C} ${C})`} />
      <circle cx="78.4" cy="27" r="2.8" fill={s.plate} stroke={s.ink} strokeWidth="1" />
      <circle cx="17.6" cy="69" r="2.8" fill={s.plate} stroke={s.ink} strokeWidth="1" />
      <circle cx={C} cy={C} r={R_PLATE + 1.4} stroke={s.hair} strokeWidth="0.8" fill="none" />
    </>
  ),

  // Grid: matrix-style baselines (CSF, CIS).
  grid: (s, d) => (
    <>
      {ticks(R_OUT - 2.9, 64, 1.8, 0.85, s.faint)}
      <rect x="9.6" y="9.6" width="76.8" height="76.8" rx="7" stroke={d} strokeWidth="1.7" fill="none" />
      <path d="M35.2 9.6v76.8M60.8 9.6v76.8M9.6 35.2h76.8M9.6 60.8h76.8" stroke={s.faint} strokeWidth="0.75" />
      <rect x="35.2" y="35.2" width="25.6" height="25.6" stroke={s.ink} strokeWidth="1.4" fill="none" />
    </>
  ),

  // Torus: assurance badges with a heavy rim.
  torus: (s, d) => (
    <>
      <circle cx={C} cy={C} r={R_OUT - 1} stroke={d} strokeWidth="4.4" fill="none" />
      <circle cx={C} cy={C} r={R_OUT - 1} stroke={s.sheen} strokeWidth="1.2" fill="none" strokeDasharray="6 5" />
      <circle cx={C} cy={C} r={R_PLATE + 3.4} stroke={s.hair} strokeWidth="0.8" fill="none" />
    </>
  ),

  // Crest: national / procurement assurance.
  crest: (s, d) => (
    <>
      {ticks(R_OUT - 2.8, 62, 1.9, 0.85, s.faint)}
      <path d="M48 6.6 88 18.4v27.8C88 68 69.6 80.4 48 89.4 26.4 80.4 8 68 8 46.2V18.4Z"
        stroke={d} strokeWidth="1.7" fill="none" strokeLinejoin="round" />
      <path d="M48 6.6v82.8" stroke={s.faint} strokeWidth="0.9" />
      <path d="M19 30.4h18M59 30.4h18M19 62h18M59 62h18" stroke={s.faint} strokeWidth="0.7" />
    </>
  ),
};

const GLYPHS: Record<Glyph, (s: Ctx) => React.JSX.Element> = {
  // Cryptographic vault door with a spoked wheel.
  vault: (s) => (
    <>
      <circle cx={C} cy="43" r="12.4" stroke={s.ink} strokeWidth="1.9" fill="none" />
      <circle cx={C} cy="43" r="7.4" stroke={s.soft} strokeWidth="1" fill="none" />
      <circle cx={C} cy="43" r="2.3" fill={s.ink} />
      {Array.from({ length: 8 }, (_, i) => {
        const a = (i / 8) * Math.PI * 2;
        return <path key={i} d={`M${svgNum(C + Math.cos(a) * 7.4)} ${svgNum(43 + Math.sin(a) * 7.4)}L${svgNum(C + Math.cos(a) * 12.4)} ${svgNum(43 + Math.sin(a) * 12.4)}`} stroke={s.soft} strokeWidth="0.9" />;
      })}
    </>
  ),
  // Cloud perimeter with a lock beneath.
  cloudlock: (s) => (
    <>
      <path d="M31 38.6a7.4 7.4 0 0 1 1.1-14.7 10.4 10.4 0 0 1 19.6-2.5 8.2 8.2 0 0 1 4.2 15.7"
        stroke={s.ink} strokeWidth="1.9" fill="none" strokeLinecap="round" />
      <rect x="40.4" y="42.4" width="15.2" height="12.4" rx="2.6" stroke={s.ink} strokeWidth="1.7" fill="none" />
      <path d="M43.8 42.4v-3.4a4.2 4.2 0 0 1 8.4 0v3.4" stroke={s.soft} strokeWidth="1.4" fill="none" />
      <circle cx="48" cy="48.4" r="1.4" fill={s.ink} />
    </>
  ),
  // PII: keyhole in a ring.
  keyhole: (s) => (
    <>
      <circle cx={C} cy="36" r="9.6" stroke={s.ink} strokeWidth="1.8" fill="none" />
      <path d="M43.4 44.4 40.6 58.4h14.8l-2.8-14" stroke={s.ink} strokeWidth="1.6" fill="none" strokeLinejoin="round" />
      <circle cx={C} cy="36" r="3" fill={s.ink} />
      <path d="M36.6 30.2a9.6 9.6 0 0 1 9.4-6.6" stroke={s.sheen} strokeWidth="1.2" fill="none" strokeLinecap="round" />
    </>
  ),
  // Data-privacy globe with meridians.
  globe: (s) => (
    <>
      <circle cx={C} cy="42" r="14.6" stroke={s.ink} strokeWidth="1.8" fill="none" />
      <path d="M33.4 42h29.2M48 27.4c5.4 4.6 5.4 24.6 0 29.2M48 27.4c-5.4 4.6-5.4 24.6 0 29.2"
        stroke={s.soft} strokeWidth="1.1" fill="none" />
      <path d="M35.4 33.6c7.6 4.2 17.6 4.2 25.2 0M35.4 50.4c7.6-4.2 17.6-4.2 25.2 0"
        stroke={s.faint} strokeWidth="0.9" fill="none" />
    </>
  ),
  // Neural core: nodes wired to a central bus.
  neural: (s) => (
    <>
      <circle cx={C} cy="41.4" r="4.2" stroke={s.ink} strokeWidth="1.7" fill="none" />
      <circle cx="34.4" cy="57.4" r="4.2" stroke={s.ink} strokeWidth="1.7" fill="none" />
      <circle cx="61.6" cy="57.4" r="4.2" stroke={s.ink} strokeWidth="1.7" fill="none" />
      <circle cx={C} cy="24.6" r="3.2" stroke={s.soft} strokeWidth="1.3" fill="none" />
      <path d="M48 28v9.2M44.4 44.6 37.6 53.6M51.6 44.6 58.4 53.6M38.6 57.4h18.8"
        stroke={s.soft} strokeWidth="1.2" fill="none" strokeLinecap="round" />
      <circle cx={C} cy="41.4" r="1.3" fill={s.ink} />
    </>
  ),
  // Continuity pulse.
  pulse: (s) => (
    <>
      <path d="M27.4 44h9.8l5.4-13.6 8.8 27.2 6-13.6h10.2" stroke={s.ink} strokeWidth="2.1"
        fill="none" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="27.4" cy="44" r="1.6" fill={s.ink} />
      <circle cx="67.6" cy="44" r="1.6" fill={s.ink} />
    </>
  ),
  // Quality caliper.
  caliper: (s) => (
    <>
      <path d="M32.6 28.4v27.2M32.6 28.4h8.2M32.6 55.6h8.2" stroke={s.ink} strokeWidth="1.9" fill="none" strokeLinecap="round" />
      <path d="M55 35.4h10.4M55 48.6h10.4M60.2 28.4v27.2" stroke={s.ink} strokeWidth="1.7" strokeLinecap="round" />
      <path d="M41.4 34.4h5.8M41.4 41.4h5.8M41.4 48.4h5.8" stroke={s.faint} strokeWidth="1" strokeLinecap="round" />
    </>
  ),
  // Clinical cross inside a shield ring.
  cross: (s) => (
    <>
      <path d="M41.8 27.4h12.4v9.8h9.8v12.4h-9.8v9.8H41.8v-9.8h-9.8V37.2h9.8Z"
        stroke={s.ink} strokeWidth="1.9" fill="none" strokeLinejoin="round" />
      <path d="M33.4 33.4a20 20 0 0 1 29.2 0" stroke={s.sheen} strokeWidth="1.2" fill="none" strokeLinecap="round" />
    </>
  ),
  star: (s) => (
    <path d="M48 25.4 53.8 39 68.6 40 57 49.4 60.8 63.6 48 55.4l-12.8 8.2 3.8-14.2L29.4 40l14.8-1Z"
      stroke={s.ink} strokeWidth="1.8" fill="none" strokeLinejoin="round" />
  ),
  // Shield with a check: attestation.
  shieldcheck: (s) => (
    <>
      <path d="M48 25.6 66.4 31.6v13.8C66.4 56 58.4 64.4 48 68.6 37.6 64.4 29.6 56 29.6 45.4V31.6Z"
        stroke={s.ink} strokeWidth="1.9" fill="none" strokeLinejoin="round" />
      <path d="M40.4 45.4 45.8 51 56.4 39.8" stroke={s.ink} strokeWidth="2" fill="none" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  radar: (s) => (
    <>
      <circle cx={C} cy="43" r="14.6" stroke={s.soft} strokeWidth="1.1" fill="none" />
      <circle cx={C} cy="43" r="7.4" stroke={s.soft} strokeWidth="0.9" fill="none" />
      <circle cx={C} cy="43" r="2.4" fill={s.ink} />
      <path d={`M${C} 28.4v7.2M${C} 50.4v7.2M33.4 43h7.2M55.4 43h7.2`} stroke={s.ink} strokeWidth="1.3" strokeLinecap="round" />
      <path d="M48 28.4a14.6 14.6 0 0 1 14.6 14.6" stroke={s.ink} strokeWidth="1.6" fill="none" strokeLinecap="round" />
    </>
  ),
  lock: (s) => (
    <>
      <rect x="37.4" y="40.4" width="21.2" height="18.4" rx="3.4" stroke={s.ink} strokeWidth="1.9" fill="none" />
      <path d="M42 40.4v-5.6a6 6 0 0 1 12 0v5.6" stroke={s.ink} strokeWidth="1.7" fill="none" />
      <circle cx={C} cy="48" r="2" fill={s.ink} />
      <path d="M48 50v4.4" stroke={s.ink} strokeWidth="1.7" strokeLinecap="round" />
    </>
  ),
  // EMV contact plate.
  chip: (s) => (
    <>
      <rect x="36.4" y="30.4" width="23.2" height="27.2" rx="4" stroke={s.ink} strokeWidth="1.9" fill="none" />
      <path d="M40.4 38.4h15.2M40.4 43.4h15.2M40.4 48.4h15.2M40.4 53.4h15.2" stroke={s.soft} strokeWidth="1" />
      <path d="M47 30.4v27.2M51 30.4v27.2" stroke={s.soft} strokeWidth="0.8" />
      <path d="M36.4 36.4h-5M59.6 36.4h5M36.4 51.6h-5M59.6 51.6h5" stroke={s.ink} strokeWidth="1.2" strokeLinecap="round" />
    </>
  ),
  // Three-tier encrypted store.
  database: (s) => (
    <>
      <ellipse cx={C} cy="30.4" rx="15.2" ry="5.6" stroke={s.ink} strokeWidth="1.7" fill="none" />
      <path d="M32.8 30.4v22.8c0 3.1 6.8 5.6 15.2 5.6s15.2-2.5 15.2-5.6V30.4" stroke={s.ink} strokeWidth="1.7" fill="none" />
      <path d="M32.8 43c0 3.1 6.8 5.6 15.2 5.6s15.2-2.5 15.2-5.6" stroke={s.soft} strokeWidth="1.2" fill="none" />
      <circle cx="63.6" cy="56.4" r="6.4" fill={s.plate} stroke={s.ink} strokeWidth="1.4" />
      <path d="M61.4 55.4v-1.6a2.2 2.2 0 0 1 4.4 0v1.6" stroke={s.ink} strokeWidth="1.1" fill="none" />
    </>
  ),
  doc: (s) => (
    <>
      <path d="M36.4 27.4h14.8l8 8v23h-22.8Z" stroke={s.ink} strokeWidth="1.8" fill="none" strokeLinejoin="round" />
      <path d="M51.2 27.4v8h8" stroke={s.soft} strokeWidth="1.3" fill="none" strokeLinejoin="round" />
      <path d="M41.4 42.4h13M41.4 48h13M41.4 53.6h8.4" stroke={s.soft} strokeWidth="1.1" strokeLinecap="round" />
    </>
  ),
  layers: (s) => (
    <>
      <path d="M48 26.4 70.4 38 48 49.6 25.6 38Z" stroke={s.ink} strokeWidth="1.8" fill="none" strokeLinejoin="round" />
      <path d="M25.6 46.4 48 58l22.4-11.6" stroke={s.soft} strokeWidth="1.6" fill="none" strokeLinejoin="round" />
      <path d="M25.6 54.4 48 66l22.4-11.6" stroke={s.faint} strokeWidth="1.3" fill="none" strokeLinejoin="round" />
    </>
  ),
  bolt: (s) => (
    <path d="M52.4 24.4 34.6 48.4h10.8l-2.8 22.2 17.8-24h-10.8Z" stroke={s.ink} strokeWidth="1.8"
      fill="none" strokeLinejoin="round" />
  ),
  eye: (s) => (
    <>
      <path d="M28.4 43c7-10.4 14.4-15.6 19.6-15.6S62.6 32.6 69.6 43c-7 10.4-14.4 15.6-19.6 15.6S35.4 53.4 28.4 43Z"
        stroke={s.ink} strokeWidth="1.8" fill="none" />
      <circle cx={C} cy="43" r="5.8" stroke={s.ink} strokeWidth="1.6" fill="none" />
      <circle cx={C} cy="43" r="2" fill={s.ink} />
    </>
  ),
  scale: (s) => (
    <>
      <path d="M48 24.6v38M32.4 62.6h31.2" stroke={s.ink} strokeWidth="1.8" strokeLinecap="round" />
      <path d="M48 28.4 30.4 34.6M48 28.4l17.6 6.2" stroke={s.soft} strokeWidth="1.5" strokeLinecap="round" />
      <path d="M24.4 34.6 30.4 48l6-13.4M65.6 34.6 71.6 48l6-13.4" stroke={s.ink} strokeWidth="1.5" fill="none" strokeLinejoin="round" />
    </>
  ),
  network: (s) => (
    <>
      <rect x="41.4" y="36.4" width="13.2" height="13.2" rx="2" stroke={s.ink} strokeWidth="1.7" fill="none" />
      <rect x="26.4" y="21.4" width="10.4" height="10.4" rx="2" stroke={s.soft} strokeWidth="1.4" fill="none" />
      <rect x="59.2" y="21.4" width="10.4" height="10.4" rx="2" stroke={s.soft} strokeWidth="1.4" fill="none" />
      <rect x="26.4" y="54.2" width="10.4" height="10.4" rx="2" stroke={s.soft} strokeWidth="1.4" fill="none" />
      <rect x="59.2" y="54.2" width="10.4" height="10.4" rx="2" stroke={s.soft} strokeWidth="1.4" fill="none" />
      <path d="M36.8 31.8 41.4 39.4M59.2 31.8 54.6 39.4M36.8 54.2 41.4 46.6M59.2 54.2 54.6 46.6"
        stroke={s.faint} strokeWidth="0.9" />
    </>
  ),
  key: (s) => (
    <>
      <circle cx="35.4" cy="43" r="8.4" stroke={s.ink} strokeWidth="1.9" fill="none" />
      <circle cx="35.4" cy="43" r="2.6" fill={s.ink} />
      <path d="M43.8 43h23.6M57.4 43v7.4M64.6 43v5.6" stroke={s.ink} strokeWidth="1.9" strokeLinecap="round" />
    </>
  ),
  beacon: (s) => (
    <>
      <path d="M48 64.4V38.6" stroke={s.ink} strokeWidth="1.9" strokeLinecap="round" />
      <circle cx={C} cy="32.4" r="6" stroke={s.ink} strokeWidth="1.8" fill="none" />
      <path d="M36.4 22.4 31.6 17.6M59.6 22.4 64.4 17.6M48 18.4v-6.8M33.6 34.6 26.4 36M62.4 34.6 69.6 36"
        stroke={s.soft} strokeWidth="1.3" strokeLinecap="round" />
    </>
  ),
  compass: (s) => (
    <>
      <circle cx={C} cy="43" r="16" stroke={s.ink} strokeWidth="1.8" fill="none" />
      <path d="M55 32.6 49.6 49.6 32.4 55 37.8 38Z" stroke={s.ink} strokeWidth="1.7" fill="none" strokeLinejoin="round" />
      <circle cx={C} cy="43" r="1.8" fill={s.ink} />
    </>
  ),
  waves: (s) => (
    <>
      <path d="M29 35.4c4.6-5.2 8.6-5.2 13.2 0s8.6 5.2 13.2 0" stroke={s.ink} strokeWidth="1.9" fill="none" strokeLinecap="round" />
      <path d="M29 45.4c4.6-5.2 8.6-5.2 13.2 0s8.6 5.2 13.2 0" stroke={s.ink} strokeWidth="1.9" fill="none" strokeLinecap="round" />
      <path d="M29 55.4c4.6-5.2 8.6-5.2 13.2 0s8.6 5.2 13.2 0" stroke={s.soft} strokeWidth="1.5" fill="none" strokeLinecap="round" />
    </>
  ),
};

type Tint = "crimson" | "gold" | "emerald" | "cyan";

type Spec = {
  frame: Frame;
  glyph: Glyph;
  label: string;
  header: string;
  tint: Tint;
};

export const FRAMEWORK_SPECS: Record<string, Spec> = {
  // ISO: metrology ring, ISO/IEC header arc, catalogue number, domain centre.
  "iso-27001-2022": { frame: "ring", glyph: "vault", label: "27001", header: "ISO/IEC", tint: "crimson" },
  "iso-27017": { frame: "ring", glyph: "cloudlock", label: "27017", header: "ISO/IEC", tint: "crimson" },
  "iso-27018": { frame: "ring", glyph: "keyhole", label: "27018", header: "ISO/IEC", tint: "crimson" },
  "iso-27701": { frame: "ring", glyph: "globe", label: "27701", header: "ISO/IEC", tint: "crimson" },
  "iso-42001": { frame: "ring", glyph: "neural", label: "42001", header: "ISO/IEC", tint: "crimson" },
  "iso-22301": { frame: "ring", glyph: "pulse", label: "22301", header: "ISO/IEC", tint: "crimson" },
  "iso-9001": { frame: "ring", glyph: "caliper", label: "9001", header: "ISO/IEC", tint: "crimson" },

  // AICPA attestation seals.
  "soc-1": { frame: "seal", glyph: "doc", label: "SOC 1", header: "AICPA", tint: "gold" },
  "soc2-tsc": { frame: "seal", glyph: "shieldcheck", label: "SOC 2", header: "AICPA", tint: "gold" },
  "soc-3": { frame: "seal", glyph: "eye", label: "SOC 3", header: "AICPA", tint: "gold" },

  // Privacy and sovereign.
  gdpr: { frame: "star12", glyph: "globe", label: "GDPR", header: "EU", tint: "gold" },
  "eu-ai-act": { frame: "star12", glyph: "neural", label: "AI ACT", header: "EU", tint: "gold" },
  hipaa: { frame: "shield", glyph: "cross", label: "HIPAA", header: "HHS", tint: "emerald" },
  "loi-09-08": { frame: "star8", glyph: "shieldcheck", label: "09-08", header: "LOI", tint: "emerald" },
  "loi-05-20": { frame: "star8", glyph: "lock", label: "05-20", header: "LOI", tint: "emerald" },
  "us-data-privacy": { frame: "star12", glyph: "scale", label: "US DP", header: "STATE", tint: "gold" },

  // Financial.
  "pci-dss-4.0": { frame: "hex", glyph: "chip", label: "PCI 4.0", header: "PCI DSS", tint: "cyan" },
  dora: { frame: "orbit", glyph: "pulse", label: "DORA", header: "EU", tint: "crimson" },
  "sox-itgc": { frame: "bracket", glyph: "doc", label: "SOX", header: "SEC", tint: "cyan" },
  "cps-230": { frame: "crest", glyph: "waves", label: "CPS 230", header: "APRA", tint: "crimson" },
  "cps-234": { frame: "crest", glyph: "database", label: "CPS 234", header: "APRA", tint: "crimson" },
  "cri-profile": { frame: "torus", glyph: "radar", label: "CRI", header: "CISA", tint: "gold" },

  // Government and defence.
  "23-nycrr-500": { frame: "grid", glyph: "scale", label: "500", header: "NYDFS", tint: "cyan" },
  "nist-csf-2.0": { frame: "grid", glyph: "compass", label: "CSF 2", header: "NIST", tint: "cyan" },
  "nist-800-53": { frame: "bracket", glyph: "layers", label: "800-53", header: "NIST", tint: "cyan" },
  "nist-800-171": { frame: "bracket", glyph: "lock", label: "800-171", header: "NIST", tint: "cyan" },
  "nist-ai-rmf": { frame: "orbit", glyph: "neural", label: "AI RMF", header: "NIST", tint: "cyan" },
  fedramp: { frame: "crest", glyph: "cloudlock", label: "FEDRAMP", header: "GSA", tint: "cyan" },
  "fedramp-20x": { frame: "crest", glyph: "bolt", label: "20x", header: "GSA", tint: "cyan" },
  "cmmc-2.0": { frame: "chevron", glyph: "shieldcheck", label: "CMMC", header: "DoD", tint: "emerald" },
  cjis: { frame: "shield", glyph: "key", label: "CJIS", header: "FBI", tint: "cyan" },
  tisax: { frame: "hex", glyph: "network", label: "TISAX", header: "VDA", tint: "cyan" },

  // Technical baselines and cloud assurance.
  "cis-v8.1": { frame: "grid", glyph: "chip", label: "CIS 8", header: "CIS", tint: "cyan" },
  "owasp-asvs-5.0": { frame: "diamond", glyph: "shieldcheck", label: "ASVS", header: "OWASP", tint: "crimson" },
  "bsi-c5": { frame: "hex", glyph: "cloudlock", label: "C5", header: "BSI", tint: "crimson" },
  mvsp: { frame: "diamond", glyph: "lock", label: "MVSP", header: "MVSP", tint: "gold" },
  "microsoft-sspa": { frame: "rounded", glyph: "layers", label: "SSPA", header: "MSFT", tint: "cyan" },
  "aws-ftr": { frame: "rounded", glyph: "cloudlock", label: "AWS FTR", header: "AWS", tint: "gold" },
  "hitrust-csf": { frame: "seal", glyph: "cross", label: "HITRUST", header: "CSF", tint: "emerald" },
  "cyber-essentials": { frame: "torus", glyph: "shieldcheck", label: "CE", header: "NCSC", tint: "emerald" },
  "essential-eight": { frame: "bracket", glyph: "network", label: "E8", header: "ACSC", tint: "emerald" },
  ofdss: { frame: "orbit", glyph: "beacon", label: "OFDSS", header: "OFD", tint: "crimson" },
  nis2: { frame: "chevron", glyph: "network", label: "NIS2", header: "EU", tint: "crimson" },
  "custom-frameworks": { frame: "rounded", glyph: "doc", label: "CUSTOM", header: "OWN", tint: "crimson" },

  // 7.1.0 curated additions: cloud, software supply chain, OT, AI and national privacy law.
  "csa-ccm-4": { frame: "hex", glyph: "layers", label: "CCM 4", header: "CSA", tint: "cyan" },
  "nist-800-218-ssdf": { frame: "bracket", glyph: "chip", label: "SSDF", header: "NIST", tint: "cyan" },
  "owasp-samm": { frame: "diamond", glyph: "caliper", label: "SAMM", header: "OWASP", tint: "crimson" },
  "owasp-masvs": { frame: "diamond", glyph: "compass", label: "MASVS", header: "OWASP", tint: "crimson" },
  slsa: { frame: "torus", glyph: "layers", label: "SLSA", header: "OPENSSF", tint: "gold" },
  "swift-csp": { frame: "orbit", glyph: "waves", label: "CSCF", header: "SWIFT", tint: "crimson" },
  "uk-gdpr": { frame: "star12", glyph: "doc", label: "UK GDPR", header: "UK", tint: "gold" },
  "iec-62443-3-3": { frame: "chevron", glyph: "layers", label: "62443-3-3", header: "IEC", tint: "cyan" },
  "iso-23894": { frame: "ring", glyph: "radar", label: "23894", header: "ISO/IEC", tint: "crimson" },
  "iso-42005": { frame: "ring", glyph: "eye", label: "42005", header: "ISO/IEC", tint: "crimson" },
  "saudi-nca-ecc-1-2018": { frame: "bracket", glyph: "shieldcheck", label: "ECC-1", header: "NCA", tint: "emerald" },
  "sama-cyber-security-framework": { frame: "crest", glyph: "scale", label: "SAMA CSF", header: "SAMA", tint: "crimson" },
  "swiss-nfadp": { frame: "star12", glyph: "keyhole", label: "nFADP", header: "CH", tint: "gold" },
  "china-pipl": { frame: "star12", glyph: "eye", label: "PIPL", header: "CN", tint: "gold" },
  "japan-appi": { frame: "star12", glyph: "key", label: "APPI", header: "JP", tint: "gold" },
  "south-africa-popia": { frame: "star8", glyph: "scale", label: "POPIA", header: "ZA", tint: "emerald" },
  "india-dpdpa-2023": { frame: "star8", glyph: "doc", label: "DPDPA", header: "IN", tint: "emerald" },
  "singapore-pdpa": { frame: "star8", glyph: "eye", label: "PDPA", header: "SG", tint: "emerald" },
  "australia-privacy-act-apps": { frame: "star8", glyph: "waves", label: "APPs", header: "AU", tint: "emerald" },
  "quebec-law-25": { frame: "star8", glyph: "beacon", label: "LAW 25", header: "QC", tint: "emerald" },
};

/**
 * The landing page predates the YAML catalogue and uses short ids
 * (`iso27001`). Mapping them here keeps one emblem definition; the test asserts
 * every marketing id resolves, so the two lists cannot drift.
 */
export const MARKETING_ALIASES: Record<string, string> = {
  iso27001: "iso-27001-2022",
  soc2: "soc2-tsc",
  soc1: "soc-1",
  soc3: "soc-3",
  iso42001: "iso-42001",
  iso27701: "iso-27701",
  iso27017: "iso-27017",
  iso27018: "iso-27018",
  iso22301: "iso-22301",
  iso9001: "iso-9001",
  asvs: "owasp-asvs-5.0",
  cis: "cis-v8.1",
  mvsp: "mvsp",
  hitrust: "hitrust-csf",
  custom: "custom-frameworks",
  gdpr: "gdpr",
  dora: "dora",
  nis2: "nis2",
  aiact: "eu-ai-act",
  bsic5: "bsi-c5",
  tisax: "tisax",
  pci: "pci-dss-4.0",
  csf: "nist-csf-2.0",
  hipaa: "hipaa",
  cmmc: "cmmc-2.0",
  fedramp: "fedramp",
  fedramp20x: "fedramp-20x",
  nist80053: "nist-800-53",
  nist800171: "nist-800-171",
  nistairmf: "nist-ai-rmf",
  nycrr: "23-nycrr-500",
  cjis: "cjis",
  sox: "sox-itgc",
  usprivacy: "us-data-privacy",
  cri: "cri-profile",
  sspa: "microsoft-sspa",
  awsftr: "aws-ftr",
  loi0908: "loi-09-08",
  loi0520: "loi-05-20",
  cyberessentials: "cyber-essentials",
  essential8: "essential-eight",
  cps230: "cps-230",
  cps234: "cps-234",
  ofdss: "ofdss",
};

/** Which theme token carries each family's ink. */
const TINT_TOKEN: Record<Tint, string> = {
  crimson: "var(--accent)",
  gold: "var(--warn)",
  emerald: "var(--ok)",
  cyan: "var(--info)",
};

function ctxFor(tint: Tint, uid: string): Ctx {
  const t = TINT_TOKEN[tint];
  const mix = (pct: number) => `color-mix(in srgb, ${t} ${pct}%, transparent)`;
  return {
    ink: t,
    soft: mix(55),
    faint: mix(30),
    hair: `color-mix(in srgb, ${t} 22%, var(--line))`,
    sheen: `color-mix(in srgb, var(--text) 16%, transparent)`,
    plate: `url(#plate-${uid})`,
    label: "var(--text-secondary)",
    edge: mix(40),
    uid,
  };
}

export type FrameworkIconProps = {
  slug: string;
  size?: number;
  variant?: FrameworkVariant;
  className?: string;
};

export const FrameworkIcon = memo(function FrameworkIcon({
  slug,
  size = 60,
  variant = "seal",
  className = "",
}: FrameworkIconProps) {
  const reactId = useId();
  const uid = reactId.replace(/[^a-zA-Z0-9]/g, "");
  const matchedSpec = FRAMEWORK_SPECS[slug] ?? FRAMEWORK_SPECS[MARKETING_ALIASES[slug]];

  if (!matchedSpec) {
    return (
      <svg width={size} height={size} viewBox={`0 0 ${K} ${K}`} className={className}
        role="img" aria-label={`${slug} — REFERENCE CATALOGUE ENTRY`}>
        <circle cx={C} cy={C} r="39" fill="color-mix(in srgb, var(--info) 7%, var(--surface))" stroke="var(--info)" strokeWidth="1.5" />
        <circle cx={C} cy={C} r="33" fill="none" stroke="color-mix(in srgb, var(--info) 38%, var(--line))" strokeWidth="0.8" />
        <path d="M34 26h20l9 9v34H34z" fill="none" stroke="var(--info)" strokeWidth="2" strokeLinejoin="round" />
        <path d="M54 26v10h9M40 44h17M40 50h17" fill="none" stroke="var(--info)" strokeWidth="1.5" strokeLinecap="round" />
        <text x={C} y="80" textAnchor="middle" fontSize="8" fontWeight="800" letterSpacing="1.1" fill="var(--text-secondary)">CATALOGUE REF</text>
      </svg>
    );
  }

  const spec = matchedSpec;

  const s = ctxFor(spec.tint, uid);

  if (variant === "inline") {
    return (
      <svg width={size} height={size} viewBox={`0 0 ${K} ${K}`} className={className}
        role="img" aria-label={spec.label}>
        {GLYPHS[spec.glyph](s)}
      </svg>
    );
  }

  const detailed = variant === "seal";

  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${K} ${K}`}
      className={className}
      role="img"
      aria-label={`${spec.label} — ${spec.header} certification seal`}
    >
      <defs>
        {/* Badge plate: a soft radial lift so the seal reads as a struck disc. */}
        <radialGradient id={`plate-${uid}`} cx="38%" cy="28%" r="82%">
          <stop offset="0%" stopColor={`color-mix(in srgb, ${TINT_TOKEN[spec.tint]} 7%, var(--surface))`} />
          <stop offset="62%" stopColor="var(--surface-2)" />
          <stop offset="100%" stopColor={`color-mix(in srgb, ${TINT_TOKEN[spec.tint]} 5%, var(--surface-2))`} />
        </radialGradient>
        {/* Top sheen: the specular edge that makes metal look struck. */}
        <linearGradient id={`sheen-${uid}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="color-mix(in srgb, var(--text) 20%, transparent)" />
          <stop offset="55%" stopColor="color-mix(in srgb, var(--text) 4%, transparent)" />
          <stop offset="100%" stopColor="transparent" />
        </linearGradient>
        {/* Arc the header text follows. */}
        <path id={`arc-top-${uid}`} d={`M 21.4 ${C} A 26.6 26.6 0 0 1 74.6 ${C}`} fill="none" />
      </defs>

      {FRAMES[spec.frame](s, s.edge)}

      <circle cx={C} cy={C} r={R_PLATE} fill={s.plate} />
      <circle cx={C} cy={C} r={R_PLATE} fill={`url(#sheen-${uid})`} opacity="0.55" />
      <circle cx={C} cy={C} r={R_PLATE} stroke={s.edge} strokeWidth="1.4" fill="none" />
      <circle cx={C} cy={C} r={R_PLATE - 2.6} stroke={s.faint} strokeWidth="0.7" fill="none" />

      {GLYPHS[spec.glyph](s)}

      <text fontSize="7.1" letterSpacing="1.15" fontWeight="700" fill={s.ink} opacity="0.95">
        <textPath href={`#arc-top-${uid}`} startOffset="50%" textAnchor="middle">
          {spec.header}
        </textPath>
      </text>

      <path d={`M${C - 15} 64.2h30`} stroke={s.faint} strokeWidth="0.9" />
      <text
        x={C}
        y={detailed ? 75.6 : 74.8}
        textAnchor="middle"
        fontSize={spec.label.length > 6 ? (detailed ? 11 : 10.2) : detailed ? 13.4 : 12.6}
        fontWeight="800"
        letterSpacing="0.1"
        fill="var(--text)"
      >
        {spec.label}
      </text>
    </svg>
  );
});

export default FrameworkIcon;
