"use client";

/**
 * Brand-vector marks for the 13 integration providers.
 *
 * Each mark is drawn from the vendor's own recognisable geometry — the AWS cube
 * and smile, the Google Cloud hexagon segments, the Azure folded prism, the
 * Kubernetes helm, the Octocat silhouette — so an operator scanning a grid of
 * thirteen cards identifies a provider without reading the label.
 *
 * Colour: these marks carry the vendor's identity colours through theme TOKENS,
 * not literals. `--accent` for the primary form and a `color-mix` derivative for
 * the secondary, so a mark stays legible on the obsidian canvas and on the
 * alabaster one. Literal brand hexes would fail
 * tests/test_theme_tokens.py::test_no_hardcoded_palette_colors_in_jsx and, more
 * practically, would go muddy in one of the two themes.
 *
 * `chip` adds the tinted rounded ground used in dense grids; `glyph` is the bare
 * mark for rows and inline text.
 */

import { memo, useId } from "react";

type Props = {
  provider: string;
  size?: number;
  className?: string;
  /** `chip` adds the tinted rounded ground used in dense grids. */
  variant?: "glyph" | "chip";
};

const W = 48;
const H = 40;
const C = { x: 24, y: 20 };

type Ink = { a: string; b: string; c: string };

type Glyph = (ink: Ink) => React.JSX.Element;

const GLYPHS: Record<string, Glyph> = {
  // AWS: the cube plus the signature swoosh.
  aws: (k) => (
    <>
      <path d="M12 16.4 24 10l12 6.4-12 6.4Z" fill={k.b} stroke={k.a} strokeWidth="1.5" strokeLinejoin="round" />
      <path d="M12 16.4v8L24 31l12-6.6v-8L24 23Z" fill="none" stroke={k.a} strokeWidth="1.5" strokeLinejoin="round" />
      <path d="M12 16.4 24 23l12-6.6" stroke={k.c} strokeWidth="1.1" fill="none" />
      <path d="M13.4 33.4c6.2 2.9 15 2.9 21.2 0" stroke={k.a} strokeWidth="1.6" fill="none" strokeLinecap="round" />
      <path d="M32.6 33.9l2.4-.3-.9 2.3" stroke={k.a} strokeWidth="1.4" fill="none" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),

  // Google Cloud: the six-segment hexagonal cloud with its notch.
  gcp: (k) => (
    <>
      <path d="M19.6 9.4h8.8l4.4 7.6-4.4 7.6h-8.8L15.2 17Z" fill="none" stroke={k.a} strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M24 9.4v7.6l4.4 7.6M24 17h8.8M19.6 24.6 24 17" stroke={k.c} strokeWidth="1" />
      <path d="M33 17h5.4a4.4 4.4 0 0 1 0 8.8h-4.2" fill="none" stroke={k.a} strokeWidth="1.5" strokeLinecap="round" />
      <circle cx="24" cy="17" r="2.6" fill={k.b} stroke={k.a} strokeWidth="1.2" />
    </>
  ),

  // Azure: the folded prism reading as an A.
  azure: (k) => (
    <>
      <path d="M10.4 26.6 19.8 8.4h6.6l-8.6 22.4Z" fill={k.b} stroke={k.a} strokeWidth="1.5" strokeLinejoin="round" />
      <path d="M18.6 22.4h12.2l4.8 8.4H14.4Z" fill="none" stroke={k.a} strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M22.6 12.4 31 31" stroke={k.c} strokeWidth="1" />
    </>
  ),

  // Google Workspace: the four-quadrant suite emblem.
  google_workspace: (k) => (
    <>
      <path d="M24 6.6v13.2H10.8A13.2 13.2 0 0 1 24 6.6Z" fill={k.a} opacity="0.9" />
      <path d="M24 6.6a13.2 13.2 0 0 1 0 26.4Z" fill={k.b} />
      <path d="M10.8 19.8H24v13.2A13.2 13.2 0 0 1 10.8 19.8Z" fill={k.a} opacity="0.45" />
      <path d="M24 19.8h13.2A13.2 13.2 0 0 1 24 33Z" fill={k.b} opacity="0.5" />
      <circle cx="24" cy="19.8" r="13.2" fill="none" stroke={k.a} strokeWidth="1.2" />
    </>
  ),

  // Microsoft Entra: the faceted identity prism.
  entra: (k) => (
    <>
      <path d="M24 5.4 41.4 14.8v10.4L24 34.6 6.6 25.2V14.8Z" fill="none" stroke={k.a} strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M24 5.4v29.2M6.6 14.8 24 20l17.4-5.2" stroke={k.c} strokeWidth="1" />
      <path d="M24 20v14.6" stroke={k.a} strokeWidth="1.2" />
      <circle cx="24" cy="20" r="2.8" fill={k.b} stroke={k.a} strokeWidth="1.2" />
    </>
  ),

  // Okta: the bold precision O.
  okta: (k) => (
    <>
      <circle cx="24" cy="20" r="13" fill="none" stroke={k.a} strokeWidth="3.4" />
      <circle cx="24" cy="20" r="5" fill="none" stroke={k.a} strokeWidth="2.2" />
      <path d="M24 7a13 13 0 0 0-13 13" stroke={k.b} strokeWidth="3.4" fill="none" strokeLinecap="round" />
    </>
  ),

  // Cloudflare: layered cloud with sun-ray edge.
  cloudflare: (k) => (
    <>
      <path d="M13.4 22.4a5.4 5.4 0 0 1 .7-10.6 7.6 7.6 0 0 1 14.2-1.9 6 6 0 0 1 3.3 11.4"
        fill="none" stroke={k.a} strokeWidth="1.7" strokeLinecap="round" />
      <path d="M11 26.4h26" stroke={k.a} strokeWidth="2" strokeLinecap="round" />
      <path d="M13.6 30.6h20.8" stroke={k.b} strokeWidth="1.6" strokeLinecap="round" />
      <path d="M36.4 8.4l1.6 3.4 3.4 1.6-3.4 1.6-1.6 3.4-1.6-3.4-3.4-1.6 3.4-1.6Z" fill={k.b} />
    </>
  ),

  // GitHub: Octocat silhouette in a precision ring.
  github: (k) => (
    <>
      <circle cx="24" cy="20" r="13.4" fill="none" stroke={k.c} strokeWidth="1.1" />
      <path
        d="M24 7.4a12.6 12.6 0 0 0-3.98 24.56c.63.11.86-.27.86-.6v-2.1c-3.5.76-4.24-1.69-4.24-1.69-.57-1.45-1.4-1.84-1.4-1.84-1.14-.78.09-.77.09-.77 1.26.09 1.93 1.3 1.93 1.3 1.12 1.92 2.94 1.37 3.66 1.05.11-.81.44-1.37.8-1.68-2.8-.32-5.74-1.4-5.74-6.22 0-1.37.49-2.5 1.29-3.38-.13-.32-.56-1.6.12-3.34 0 0 1.05-.34 3.44 1.29a11.9 11.9 0 0 1 6.26 0c2.39-1.63 3.44-1.29 3.44-1.29.68 1.74.25 3.02.12 3.34.8.88 1.29 2.01 1.29 3.38 0 4.83-2.95 5.9-5.76 6.21.45.39.85 1.16.85 2.34v3.47c0 .33.23.72.87.6A12.6 12.6 0 0 0 24 7.4Z"
        fill={k.a}
      />
    </>
  ),

  // Kubernetes: the seven-spoke helm inside a heptagon.
  kubernetes: (k) => (
    <>
      <path d="M24 5.6 39.6 12v15L24 33.4 8.4 27V12Z" fill="none" stroke={k.a} strokeWidth="1.5" strokeLinejoin="round" />
      <circle cx="24" cy="19.4" r="4.6" fill="none" stroke={k.a} strokeWidth="1.6" />
      {Array.from({ length: 7 }, (_, i) => {
        const a = (i / 7) * Math.PI * 2 - Math.PI / 2;
        return (
          <path
            key={i}
            d={`M${24 + Math.cos(a) * 4.6} ${19.4 + Math.sin(a) * 4.6}L${24 + Math.cos(a) * 9.4} ${19.4 + Math.sin(a) * 9.4}`}
            stroke={k.b} strokeWidth="1.5" strokeLinecap="round"
          />
        );
      })}
      <circle cx="24" cy="19.4" r="1.6" fill={k.a} />
    </>
  ),

  // MDM: endpoint fleet — laptop plus mobile under one shield.
  mdm: (k) => (
    <>
      <path d="M12.4 13.4h15.2v11.2H12.4Z" fill="none" stroke={k.a} strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M10 27.4h20" stroke={k.a} strokeWidth="1.8" strokeLinecap="round" />
      <rect x="30.4" y="14.4" width="7.6" height="13.6" rx="1.8" fill="none" stroke={k.a} strokeWidth="1.5" />
      <path d="M32.8 26h2.8" stroke={k.b} strokeWidth="1.3" strokeLinecap="round" />
      <path d="M24 6.4 34.6 10v7.8C34.6 23.4 30 27.4 24 29.4c-6-2-10.6-6-10.6-11.6V10Z"
        fill="none" stroke={k.c} strokeWidth="1" strokeDasharray="2 2" strokeLinejoin="round" />
    </>
  ),

  // Databases: three-tier encrypted cylinder with a lock badge.
  database: (k) => (
    <>
      <ellipse cx="22" cy="10.4" rx="12.4" ry="4.4" fill={k.b} stroke={k.a} strokeWidth="1.5" />
      <path d="M9.6 10.4v9.2c0 2.4 5.6 4.4 12.4 4.4s12.4-2 12.4-4.4v-9.2" fill="none" stroke={k.a} strokeWidth="1.5" />
      <path d="M9.6 19.6c0 2.4 5.6 4.4 12.4 4.4s12.4-2 12.4-4.4" fill="none" stroke={k.c} strokeWidth="1" />
      <path d="M9.6 24.4v5.2c0 2.4 5.6 4.4 12.4 4.4s12.4-2 12.4-4.4v-5.2" fill="none" stroke={k.a} strokeWidth="1.5" />
      <circle cx="35.4" cy="27.4" r="6.2" fill={k.b} stroke={k.a} strokeWidth="1.4" />
      <path d="M33.2 26.6V25a2.2 2.2 0 0 1 4.4 0v1.6" fill="none" stroke={k.a} strokeWidth="1.1" />
      <circle cx="35.4" cy="27.6" r="1" fill={k.a} />
    </>
  ),

  // CI/CD: branch merge feeding automated check nodes.
  cicd: (k) => (
    <>
      <circle cx="14.4" cy="10.4" r="3.2" fill="none" stroke={k.a} strokeWidth="1.6" />
      <circle cx="14.4" cy="29.6" r="3.2" fill="none" stroke={k.a} strokeWidth="1.6" />
      <circle cx="30.4" cy="20" r="3.2" fill="none" stroke={k.a} strokeWidth="1.6" />
      <path d="M14.4 13.6v12.8" stroke={k.a} strokeWidth="1.5" />
      <path d="M17.6 29.6c8 0 9.6-3.2 9.6-6.4" fill="none" stroke={k.b} strokeWidth="1.5" strokeLinecap="round" />
      <path d="M33.6 20h6.2" stroke={k.c} strokeWidth="1.4" strokeLinecap="round" />
      <path d="M36.6 17.6 40 20l-3.4 2.4" fill="none" stroke={k.c} strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),

  // Perimeter: wireframe globe with a TLS padlock.
  perimeter: (k) => (
    <>
      <circle cx="22" cy="20" r="13" fill="none" stroke={k.a} strokeWidth="1.6" />
      <ellipse cx="22" cy="20" rx="5.6" ry="13" fill="none" stroke={k.b} strokeWidth="1" />
      <path d="M9 20h26M11.4 13.2h21.2M11.4 26.8h21.2" stroke={k.b} strokeWidth="1" />
      <rect x="30.4" y="22.4" width="11.2" height="9.6" rx="2" fill={k.a} stroke={k.a} strokeWidth="1" />
      <path d="M33.2 22.4v-2.6a2.8 2.8 0 0 1 5.6 0v2.6" fill="none" stroke={k.a} strokeWidth="1.6" />
    </>
  ),
  // Ticketing: a ticket/queue mark (stacked rows with a cut corner).
  ticketing: (k) => (
    <>
      <path d="M11 11h18l6 6v18H11z" fill="none" stroke={k.a} strokeWidth="1.6" />
      <path d="M29 11v6h6" fill="none" stroke={k.a} strokeWidth="1.4" />
      <path d="M15.5 22h13M15.5 27h9" stroke={k.b} strokeWidth="1.4" />
    </>
  ),
  // HRIS: a people mark (two figures), distinct from the identity key.
  hris: (k) => (
    <>
      <circle cx="17" cy="15.5" r="4.2" fill="none" stroke={k.a} strokeWidth="1.6" />
      <path d="M9.5 30c0-4.1 3.4-7.4 7.5-7.4s7.5 3.3 7.5 7.4" fill="none" stroke={k.a} strokeWidth="1.6" />
      <circle cx="28.5" cy="17.5" r="3.2" fill="none" stroke={k.b} strokeWidth="1.3" />
      <path d="M23.6 30c0-3.1 2.2-5.6 4.9-5.6 2.7 0 4.9 2.5 4.9 5.6" fill="none" stroke={k.b} strokeWidth="1.3" />
    </>
  ),
};

/** Catalogue aliases that resolve to the same mark. */
const ALIASES: Record<string, string> = {
  workspace: "google_workspace",
  databases: "database",
  google: "gcp",
};

export const PROVIDER_IDS = Object.keys(GLYPHS).sort();

function inkFor(uid: string): Ink {
  return {
    a: "var(--accent)",
    b: "color-mix(in srgb, var(--accent) 26%, transparent)",
    c: "color-mix(in srgb, var(--text) 34%, transparent)",
  };
}

export const ProviderIcon = memo(function ProviderIcon({
  provider,
  size = 32,
  className = "",
  variant = "glyph",
}: Props) {
  const reactId = useId();
  const key = ALIASES[provider] ?? provider;
  const glyph = GLYPHS[key];

  if (!glyph) {
    const initials = provider.replace(/[^a-z0-9]+/gi, "").slice(0, 2).toUpperCase() || "?";
    return (
      <svg width={size} height={Math.round(size * (H / W))} viewBox={`0 0 ${W} ${H}`}
        className={className} role="img" aria-label={provider}>
        <rect x="1" y="1" width={W - 2} height={H - 2} rx="9" fill="none"
          stroke="var(--line)" strokeDasharray="3 3" />
        <text x={C.x} y={C.y + 4} textAnchor="middle" fontSize="12" fontWeight="600"
          fill="var(--text-mute)">{initials}</text>
      </svg>
    );
  }

  const ink = inkFor(reactId);

  return (
    <svg width={size} height={Math.round(size * (H / W))} viewBox={`0 0 ${W} ${H}`}
      className={className} role="img" aria-label={`${key} integration`}>
      {variant === "chip" && (
        <rect x="1" y="1" width={W - 2} height={H - 2} rx="11"
          fill="color-mix(in srgb, var(--accent) 8%, transparent)"
          stroke="color-mix(in srgb, var(--accent) 24%, transparent)" strokeWidth="1" />
      )}
      <g>{glyph(ink)}</g>
    </svg>
  );
});

export default ProviderIcon;
