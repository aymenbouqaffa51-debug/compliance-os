"use client";

/**
 * Brand and framework marks, drawn once and reviewed once.
 *
 * WHY THIS FILE EXISTS INSTEAD OF INLINE SVG EVERYWHERE
 * Two failure modes this avoids:
 *
 * 1. **AI-generated blob shapes.** A hand-drawn swirl invented per page is the clearest
 *    tell of a generated interface. Every mark here is a deliberate, recognisable
 *    silhouette — the AWS smile, the Azure angular A, the Kubernetes heptagon, the
 *    Moroccan pentagram. They are geometric approximations, not traced trademarks.
 *
 * 2. **Drift.** Nineteen integration cards each inventing their own AWS colour means the
 *    product looks assembled from parts. One definition, one set of rules.
 *
 * RULES
 *   * Monochrome by default: everything inherits `currentColor`, so a mark is legible on
 *     both the light and the dark surface without a second palette.
 *   * Reads at 16px. If the silhouette disappears when small, it is decoration.
 *   * Stroke marks use 1.5px, matching the UI icon rule. Silhouette marks use fill.
 *   * `aria-hidden` by default; a card that shows a mark always has a text label beside it.
 *     A mark on its own needs `title` and a `role="img"`.
 *
 * WHAT A MARK HERE MEANS — AND DOES NOT MEAN
 * A framework mark means "this framework is in the catalogue". It does NOT mean the
 * workspace is certified to it, and nothing in the UI may place one next to a readiness
 * figure in a way that implies an issued certificate. Certification comes from an
 * accredited auditor, never from software.
 */

type MarkProps = { size?: number; className?: string; title?: string };

function wrap(size: number, className: string, title: string | undefined, children: React.ReactNode) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      className={className}
      role={title ? "img" : undefined}
      aria-hidden={title ? undefined : true}
      aria-label={title}
      fill="none"
    >
      {children}
    </svg>
  );
}

/* ─────────────────────────────────────────────── cloud & platform ───── */

/** AWS: the smile arrow. The only part of the logo that survives at 16px. */
export function AwsMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path d="M3.5 14.6c4.6 3.1 12.4 3.2 16.9.4" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" />
      <path d="M18.4 12.9l2.3 1.9-2.6.9" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" />
      <path d="M6.8 9.4l2.4 4.1 2.4-4.1" stroke="currentColor" strokeWidth={1.3} strokeLinecap="round" strokeLinejoin="round" opacity={0.75} />
      <path d="M13.2 9.4l2.3 4.1 2.3-4.1" stroke="currentColor" strokeWidth={1.3} strokeLinecap="round" strokeLinejoin="round" opacity={0.75} />
    </>
  ));
}

/** Google Cloud: segmented cloud with the notch that makes it GCP rather than generic. */
export function GcpMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path
        d="M8.2 18.5h8.1a4 4 0 0 0 .6-7.95 5.6 5.6 0 0 0-10.7-1.1 4.1 4.1 0 0 0 2 9.05z"
        stroke="currentColor" strokeWidth={1.5} strokeLinejoin="round"
      />
      <path d="M12 10.4v4.3" stroke="currentColor" strokeWidth={1.4} strokeLinecap="round" />
      <path d="M10.2 12.3L12 10.4l1.8 1.9" stroke="currentColor" strokeWidth={1.4} strokeLinecap="round" strokeLinejoin="round" />
    </>
  ));
}

/** Azure: the angular A built from two facets, plus the cut that identifies it. */
export function AzureMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path d="M9.1 3.5h4.5L20.5 20H4.2z" fill="currentColor" opacity={0.9} />
      <path d="M9.1 3.5L4.2 20h6.3l3.6-6.1H9.9z" fill="currentColor" opacity={0.45} />
    </>
  ));
}

/** Kubernetes: the seven-spoke helm. Spokes are what make it recognisable. */
export function KubernetesMark({ size = 18, className = "", title }: MarkProps) {
  const spokes = Array.from({ length: 7 }, (_, i) => {
    const a = (Math.PI * 2 * i) / 7 - Math.PI / 2;
    return (
      <line
        key={i}
        x1={12 + Math.cos(a) * 4.1}
        y1={12 + Math.sin(a) * 4.1}
        x2={12 + Math.cos(a) * 7.2}
        y2={12 + Math.sin(a) * 7.2}
        stroke="currentColor" strokeWidth={1.4} strokeLinecap="round"
      />
    );
  });
  return wrap(size, className, title, (
    <>
      <circle cx={12} cy={12} r={8.2} stroke="currentColor" strokeWidth={1.5} />
      <circle cx={12} cy={12} r={3.4} stroke="currentColor" strokeWidth={1.4} opacity={0.6} />
      {spokes}
    </>
  ));
}

/** Cloudflare: cloud over the ray fan. */
export function CloudflareMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path
        d="M5.6 13.6h11.1a2.6 2.6 0 0 0 .3-5.18 4.1 4.1 0 0 0-7.8-1.1 3 3 0 0 0-3.6 6.28z"
        stroke="currentColor" strokeWidth={1.5} strokeLinejoin="round"
      />
      <path d="M7.4 17.2h9.4M9.2 20.1h6" stroke="currentColor" strokeWidth={1.4} strokeLinecap="round" opacity={0.6} />
    </>
  ));
}

/* ────────────────────────────────────────────────────── version control ───── */

/** GitHub: octocat silhouette built from arcs, not a traced bitmap. */
export function GithubMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <path
      d="M12 2.6a9.4 9.4 0 0 0-3 18.3c.47.1.64-.2.64-.45v-1.6c-2.6.56-3.15-1.25-3.15-1.25-.43-1.08-1.04-1.37-1.04-1.37-.85-.58.06-.57.06-.57.94.07 1.44.97 1.44.97.83 1.43 2.19 1.02 2.72.78.08-.6.33-1.02.6-1.25-2.08-.24-4.26-1.04-4.26-4.63 0-1.02.36-1.86.96-2.51-.1-.24-.42-1.19.09-2.48 0 0 .79-.25 2.58.96a8.9 8.9 0 0 1 4.7 0c1.79-1.21 2.57-.96 2.57-.96.52 1.29.2 2.24.1 2.48.6.65.96 1.49.96 2.51 0 3.6-2.19 4.39-4.27 4.62.34.29.63.86.63 1.74v2.58c0 .26.17.55.65.45A9.4 9.4 0 0 0 12 2.6z"
      fill="currentColor"
    />
  ));
}

/** GitLab: the tanuki, as the five-facet geometric mark. */
export function GitlabMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path d="M12 21.2L2.9 14.4l1.6-4.9L12 21.2z" fill="currentColor" opacity={0.55} />
      <path d="M12 21.2l9.1-6.8-1.6-4.9L12 21.2z" fill="currentColor" opacity={0.55} />
      <path d="M2.9 14.4L1.2 9.2l1.7-5.2 1.6 5.5-1.6 4.9zM21.1 14.4l1.7-5.2-1.7-5.2-1.6 5.5 1.6 4.9z" fill="currentColor" opacity={0.85} />
      <path d="M12 21.2L7.4 6.1 12 2.8l4.6 3.3L12 21.2z" fill="currentColor" />
    </>
  ));
}

/* ──────────────────────────────────────────────────────── security tooling ───── */

/** DeepSource: the broken ring with the inner slash — a code-analysis mark. */
export function DeepSourceMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path d="M20 12a8 8 0 1 1-2.9-6.17" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" />
      <path d="M14.4 12l-4 3.1V8.9l4 3.1z" fill="currentColor" />
      <path d="M17.4 5.2l1.9-1.4" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" />
    </>
  ));
}

/** CrowdStrike: the angular falcon. Two swept wings, nothing else. */
export function CrowdStrikeMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path d="M2.8 5.4l8.4 6.1-8.4 6.1 3 .1 8.4-6.2-8.4-6.1-3 0z" fill="currentColor" opacity={0.7} />
      <path d="M21.2 5.4l-8.4 6.1 8.4 6.1-3 .1-8.4-6.2 8.4-6.1 3 0z" fill="currentColor" />
    </>
  ));
}

/** Okta: the ring-in-ring. Deliberately minimal because the real mark is. */
export function OktaMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <circle cx={12} cy={12} r={8.6} stroke="currentColor" strokeWidth={1.9} />
      <circle cx={12} cy={12} r={3.5} stroke="currentColor" strokeWidth={1.9} />
    </>
  ));
}

/* ────────────────────────────────────────────────────────── workspace apps ───── */

/** Google Workspace: the four-pane grid, monochrome with varying weight. */
export function GoogleWorkspaceMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <rect x={3.5} y={3.5} width={7.6} height={7.6} rx={1.6} fill="currentColor" />
      <rect x={12.9} y={3.5} width={7.6} height={7.6} rx={1.6} fill="currentColor" opacity={0.6} />
      <rect x={3.5} y={12.9} width={7.6} height={7.6} rx={1.6} fill="currentColor" opacity={0.6} />
      <rect x={12.9} y={12.9} width={7.6} height={7.6} rx={1.6} fill="currentColor" />
    </>
  ));
}

/** Jira: the stacked diamond arrow. */
export function JiraMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path d="M12 2.4l7 7-3.5 3.5-3.5-3.5 3.5-3.5z" fill="currentColor" opacity={0.55} />
      <path d="M12 8.4l7 7-3.5 3.5-3.5-3.5 3.5-3.5z" fill="currentColor" opacity={0.8} />
      <path d="M5 8.4l7 7-3.5 3.5L5 15.4l3.5-3.5L5 8.4z" fill="currentColor" />
    </>
  ));
}

/** Slack: the four-bar pinwheel. Bars, not a hash symbol. */
export function SlackMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <rect x={10.2} y={2.6} width={3.6} height={9.4} rx={1.8} fill="currentColor" />
      <rect x={10.2} y={12} width={3.6} height={9.4} rx={1.8} fill="currentColor" opacity={0.45} />
      <rect x={2.6} y={10.2} width={9.4} height={3.6} rx={1.8} fill="currentColor" opacity={0.75} />
      <rect x={12} y={10.2} width={9.4} height={3.6} rx={1.8} fill="currentColor" opacity={0.75} />
    </>
  ));
}

/** PostgreSQL: the elephant head, simplified to tusks and dome. */
export function PostgresMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path
        d="M12 3.1c4.1 0 6.6 2.5 6.6 6.2 0 3.6-1 6.6-2 8.6-.4.8-1 1.3-1.7 1.2-.6-.1-1.1-.7-1.3-1.6l-.5-2.3"
        stroke="currentColor" strokeWidth={1.5} strokeLinecap="round"
      />
      <path
        d="M12 3.1c-4.1 0-6.6 2.5-6.6 6.2 0 3.6 1 6.6 2 8.6.4.8 1 1.3 1.7 1.2.6-.1 1.1-.7 1.3-1.6l.5-2.3"
        stroke="currentColor" strokeWidth={1.5} strokeLinecap="round"
      />
      <circle cx={9.4} cy={9.2} r={0.95} fill="currentColor" />
      <circle cx={14.6} cy={9.2} r={0.95} fill="currentColor" />
      <path d="M12 10.6v3.2" stroke="currentColor" strokeWidth={1.3} strokeLinecap="round" opacity={0.7} />
    </>
  ));
}

/* ───────────────────────────────────────────────────────────── frameworks ───── */

/** ISO/IEC 27001: the shield with the standard number band. */
export function Iso27001Mark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path
        d="M12 2.6l7.4 2.7v6.3c0 4.4-3 7.6-7.4 9.8-4.4-2.2-7.4-5.4-7.4-9.8V5.3L12 2.6z"
        stroke="currentColor" strokeWidth={1.5} strokeLinejoin="round"
      />
      <path d="M8.7 12.2l2.3 2.4 4.3-4.6" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" />
    </>
  ));
}

/** SOC 2: the seal — outer ring, inner ring, check. */
export function Soc2Mark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <circle cx={12} cy={11} r={8.2} stroke="currentColor" strokeWidth={1.5} />
      <circle cx={12} cy={11} r={5.3} stroke="currentColor" strokeWidth={1.2} opacity={0.55} />
      <path d="M9.4 11.2l1.9 2 3.4-3.7" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" />
      <path d="M8.2 19.6l1.6 2.2 2-1.4 2 1.4 2-1.4 1.6 1.1" stroke="currentColor" strokeWidth={1.3} strokeLinecap="round" strokeLinejoin="round" opacity={0.7} />
    </>
  ));
}

/** GDPR: the EU ring of twelve stars around a keyhole. */
export function GdprMark({ size = 18, className = "", title }: MarkProps) {
  const stars = Array.from({ length: 12 }, (_, i) => {
    const a = (Math.PI * 2 * i) / 12 - Math.PI / 2;
    return (
      <circle
        key={i}
        cx={12 + Math.cos(a) * 8.4}
        cy={12 + Math.sin(a) * 8.4}
        r={0.72}
        fill="currentColor"
        opacity={0.6}
      />
    );
  });
  return wrap(size, className, title, (
    <>
      {stars}
      <circle cx={12} cy={10.4} r={3} stroke="currentColor" strokeWidth={1.5} />
      <path d="M12 13.4v4.6" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" />
    </>
  ));
}

/** HIPAA: the medical cross inside a shield. */
export function HipaaMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path
        d="M12 2.6l7.4 2.7v6.3c0 4.4-3 7.6-7.4 9.8-4.4-2.2-7.4-5.4-7.4-9.8V5.3L12 2.6z"
        stroke="currentColor" strokeWidth={1.5} strokeLinejoin="round"
      />
      <path d="M12 8.2v7.4M8.6 11.9h6.8" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" />
    </>
  ));
}

/** PCI DSS: a payment card with the chip and lock. */
export function PciDssMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <rect x={2.8} y={5.6} width={18.4} height={12.8} rx={2.2} stroke="currentColor" strokeWidth={1.5} />
      <path d="M2.8 9.6h18.4" stroke="currentColor" strokeWidth={1.5} />
      <rect x={5.2} y={12.4} width={4.2} height={3.2} rx={0.9} stroke="currentColor" strokeWidth={1.3} opacity={0.7} />
      <path d="M15.8 13.4a1.6 1.6 0 1 1 3.2 0v1h-3.2z" stroke="currentColor" strokeWidth={1.3} />
      <rect x={15.1} y={14.1} width={4.6} height={2.6} rx={0.7} stroke="currentColor" strokeWidth={1.3} />
    </>
  ));
}

/** NIST: the shield with the inner frame and the centre bar. */
export function NistMark({ size = 18, className = "", title }: MarkProps) {
  return wrap(size, className, title, (
    <>
      <path
        d="M12 2.5l7.8 2.5v6.6c0 4.6-3.2 8-7.8 10.2-4.6-2.2-7.8-5.6-7.8-10.2V5L12 2.5z"
        stroke="currentColor" strokeWidth={1.5} strokeLinejoin="round"
      />
      <path d="M8.6 8.4h6.8M8.6 12h6.8M8.6 15.6h4.2" stroke="currentColor" strokeWidth={1.4} strokeLinecap="round" opacity={0.7} />
    </>
  ));
}

/** Morocco Loi 09-08: shield carrying the Moroccan pentagram. */
export function MoroccoLoi0908Mark({ size = 18, className = "", title }: MarkProps) {
  const pts = Array.from({ length: 5 }, (_, i) => {
    const a = (Math.PI * 2 * i) / 5 - Math.PI / 2;
    return `${12 + Math.cos(a) * 4.3},${11.6 + Math.sin(a) * 4.3}`;
  }).join(" ");
  return wrap(size, className, title, (
    <>
      <path
        d="M12 2.6l7.4 2.7v6.3c0 4.4-3 7.6-7.4 9.8-4.4-2.2-7.4-5.4-7.4-9.8V5.3L12 2.6z"
        stroke="currentColor" strokeWidth={1.5} strokeLinejoin="round"
      />
      <polygon points={pts} stroke="currentColor" strokeWidth={1.4} strokeLinejoin="round" opacity={0.9} />
    </>
  ));
}

/* ────────────────────────────────────────────────────────── lookup table ───── */

/**
 * Name → component, so an integration card or framework badge can be data-driven.
 * Keys are the provider/framework slugs used across the product.
 */
export const BRAND_MARKS: Record<string, (p: MarkProps) => React.JSX.Element> = {
  aws: AwsMark,
  gcp: GcpMark,
  azure: AzureMark,
  github: GithubMark,
  gitlab: GitlabMark,
  deepsource: DeepSourceMark,
  okta: OktaMark,
  google_workspace: GoogleWorkspaceMark,
  jira: JiraMark,
  slack: SlackMark,
  cloudflare: CloudflareMark,
  kubernetes: KubernetesMark,
  postgresql: PostgresMark,
  crowdstrike: CrowdStrikeMark,
  iso27001: Iso27001Mark,
  soc2: Soc2Mark,
  gdpr: GdprMark,
  hipaa: HipaaMark,
  pcidss: PciDssMark,
  nist: NistMark,
  morocco_loi_09_08: MoroccoLoi0908Mark,
};

/** Render a mark by slug, or `null` when unknown — never a placeholder blob. */
export function BrandMark({
  name,
  size = 18,
  className = "",
}: {
  name: string;
  size?: number;
  className?: string;
}) {
  const Mark = BRAND_MARKS[name];
  if (!Mark) return null;
  return <Mark size={size} className={className} />;
}
