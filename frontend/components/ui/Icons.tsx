// Inline SVG icons. No icon package: it keeps the bundle small, the licence
// surface at zero, and the stroke weight consistent with the rest of the UI.
//
// Every icon is a single 24x24 path set on `currentColor`, so an icon inherits
// the colour of whatever contains it — which is what makes the same glyph work in
// both themes and inside a crimson button without a variant per context.

type P = { className?: string; size?: number };

const base = (size = 16) => ({
  width: size, height: size, viewBox: "0 0 24 24", fill: "none",
  stroke: "currentColor", strokeWidth: 1.75,
  strokeLinecap: "round" as const, strokeLinejoin: "round" as const,
  "aria-hidden": true as const,
});

/* ---------------------------------------------------------------- navigation */
export const IconGauge = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 14a2 2 0 1 0 0-4 2 2 0 0 0 0 4Z"/><path d="m13.4 10.6 3.6-3.6"/><path d="M3 20a9 9 0 1 1 18 0"/></svg>
);
export const IconPulse = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M3 12h4l2-7 4 14 2-7h6"/></svg>
);
export const IconPlug = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M9 3v6"/><path d="M15 3v6"/><path d="M6 9h12v3a6 6 0 0 1-12 0V9Z"/><path d="M12 18v3"/></svg>
);
export const IconDoc = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8Z"/><path d="M14 3v5h5"/><path d="M9 13h6M9 17h4"/></svg>
);
export const IconClipboard = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M9 4h6v3H9z"/><path d="M9 5.5H7a2 2 0 0 0-2 2V19a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7.5a2 2 0 0 0-2-2h-2"/><path d="M9 12h6M9 16h4"/></svg>
);
export const IconSparkles = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 3v4M12 17v4M3 12h4M17 12h4"/><path d="m6.3 6.3 2.4 2.4M15.3 15.3l2.4 2.4M17.7 6.3l-2.4 2.4M8.7 15.3l-2.4 2.4"/></svg>
);
export const IconShield = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 3 5 6v6c0 4.4 3 8 7 9 4-1 7-4.6 7-9V6Z"/><path d="m9 12 2 2 4-4"/></svg>
);
export const IconShieldCheck = IconShield;
export const IconLoading = ({ className, size = 16 }: P) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
       strokeWidth="2.2" strokeLinecap="round" className={className} aria-hidden="true"
       focusable="false">
    <path d="M12 3a9 9 0 1 0 9 9">
      <animateTransform attributeName="transform" type="rotate" from="0 12 12" to="360 12 12"
                        dur="0.8s" repeatCount="indefinite" />
    </path>
  </svg>
);

export const IconAlert = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg>
);
export const IconCheck = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="m4 12 5 5L20 6"/></svg>
);
export const IconArrowRight = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M5 12h14M13 6l6 6-6 6"/></svg>
);
export const IconArrowUpRight = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M7 17 17 7M8 7h9v9"/></svg>
);
export const IconDownload = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 3v12M7 11l5 5 5-5"/><path d="M5 21h14"/></svg>
);
export const IconSend = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="m4 12 16-8-6 16-2.5-6.5L4 12Z"/></svg>
);
export const IconRefresh = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M20 11a8 8 0 1 0-1.6 5.6"/><path d="M20 5v6h-6"/></svg>
);
export const IconLogout = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4"/><path d="M10 12H3M6 8l-4 4 4 4"/></svg>
);
export const IconChevron = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="m8 10 4 4 4-4"/></svg>
);
export const IconChevronRight = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="m10 8 4 4-4 4"/></svg>
);
export const IconExternal = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M14 4h6v6"/><path d="M20 4 10 14"/><path d="M18 13v6a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h6"/></svg>
);
export const IconRadar = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M19.07 4.93A10 10 0 1 0 21 12"/><path d="M15.54 8.46A5 5 0 1 0 17 12"/><path d="M12 12 21 3"/><circle cx="12" cy="12" r="1"/></svg>
);
export const IconBug = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M8 6h8"/><rect x="7" y="6" width="10" height="12" rx="5"/><path d="M12 6V3M4 9h3M17 9h3M4 15h3M17 15h3M6 19l2-2M18 19l-2-2"/></svg>
);
export const IconDatabase = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></svg>
);
export const IconLayers = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="m12 2 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5"/><path d="m3 17 9 5 9-5"/></svg>
);

/* -------------------------------------------------------------- ui / chrome */
export const IconSearch = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><circle cx="11" cy="11" r="7"/><path d="m16.5 16.5 4.5 4.5"/></svg>
);
export const IconBell = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M18 8a6 6 0 1 0-12 0c0 6-2 7-2 7h16s-2-1-2-7"/><path d="M10.3 20a2 2 0 0 0 3.4 0"/></svg>
);
export const IconMenu = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M3 6h18M3 12h18M3 18h18"/></svg>
);
export const IconClose = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M18 6 6 18M6 6l12 12"/></svg>
);
/**
 * `IconX` is the dismissal glyph used by removable chips, cleared filters and
 * modal close buttons. It is deliberately a distinct export from `IconClose`
 * even though the drawing is identical: call sites speak in intent ("X" for a
 * chip, "close" for a dialog), and a single shared name would force one of the
 * two to import a differently-named icon than the concept it renders.
 */
export const IconX = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M18 6 6 18M6 6l12 12"/></svg>
);
export const IconXCircle = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><circle cx="12" cy="12" r="9"/><path d="m15 9-6 6M9 9l6 6"/></svg>
);
export const IconPlus = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 5v14M5 12h14"/></svg>
);
export const IconMinus = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M5 12h14"/></svg>
);
export const IconCopy = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M15 5V4a1 1 0 0 0-1-1H4a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h1"/></svg>
);
export const IconTrash = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M3 6h18M8 6V4h8v2M5 6l1 14a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2l1-14"/><path d="M10 11v6M14 11v6"/></svg>
);
export const IconEdit = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
);
export const IconFilter = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M3 5h18l-7 8v6l-4 2v-8Z"/></svg>
);
export const IconCreditCard = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20"/></svg>
);
export const IconLock = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>
);
export const IconKey = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M17 3l3 3M15 5l3 3"/></svg>
);
export const IconGlobe = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 2.5 15.4 0 18M12 3c-2.5 2.6-2.5 15.4 0 18"/></svg>
);
export const IconCloud = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M17.5 19a4.5 4.5 0 0 0 .5-9 6 6 0 0 0-11.6-1.6A4 4 0 0 0 6.5 19Z"/></svg>
);
export const IconServer = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01"/></svg>
);
export const IconUser = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg>
);
export const IconUsers = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><circle cx="9" cy="8" r="3.5"/><path d="M2 21a7 7 0 0 1 14 0"/><path d="M17 5.5a3.5 3.5 0 0 1 0 6M18 21a7 7 0 0 0-3-5.7"/></svg>
);
export const IconCode = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="m9 18-6-6 6-6M15 6l6 6-6 6"/></svg>
);
export const IconBox = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="m12 2 9 5v10l-9 5-9-5V7l9-5Z"/><path d="m3 7 9 5 9-5M12 22V12"/></svg>
);
export const IconClock = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/></svg>
);
export const IconCalendar = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><rect x="3" y="5" width="18" height="16" rx="2"/><path d="M8 3v4M16 3v4M3 11h18"/></svg>
);
export const IconFile = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8Z"/><path d="M14 3v5h5"/></svg>
);
export const IconUpload = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 21V9M7 13l5-5 5 5"/><path d="M5 3h14"/></svg>
);
export const IconHash = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M4 9h16M4 15h16M10 3 8 21M16 3l-2 18"/></svg>
);
export const IconLink = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1"/><path d="M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1"/></svg>
);
export const IconTrendUp = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="m3 17 6-6 4 4 8-8"/><path d="M15 7h6v6"/></svg>
);
export const IconTrendDown = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="m3 7 6 6 4-4 8 8"/><path d="M15 17h6v-6"/></svg>
);
export const IconPlay = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M6 4l14 8-14 8V4Z"/></svg>
);
export const IconStop = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><rect x="5" y="5" width="14" height="14" rx="2"/></svg>
);
export const IconInfo = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></svg>
);
export const IconLock2 = IconLock;
export const IconGrid = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>
);
export const IconList = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>
);
export const IconEye = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>
);
export const IconBuilding = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M9 7h.01M15 7h.01M9 11h.01M15 11h.01M9 15h.01M15 15h.01M10 21v-3h4v3"/></svg>
);
export const IconSpark = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/><path d="M12 8.5 13.4 11l2.5 1-2.5 1L12 15.5 10.6 13l-2.5-1 2.5-1L12 8.5Z"/></svg>
);

export const IconFlame = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 3c3 4 5 5.5 5 9a5 5 0 0 1-10 0c0-2 1-3 2-4 0 1.6.8 2.5 1.8 2.5C11.9 10.5 12 7 12 3Z"/></svg>
);
export const IconShieldAlert = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 3 5 6v6c0 4.4 3 8 7 9 4-1 7-4.6 7-9V6Z"/><path d="M12 8.5v3.5M12 15h.01"/></svg>
);
export const IconTarget = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2"/></svg>
);

export const IconCheckCircle = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><circle cx="12" cy="12" r="9"/><path d="m8.4 12.3 2.6 2.6 4.6-5.2"/></svg>
);

export const IconReceipt = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M6 3h12v18l-3-2-3 2-3-2-3 2V3Z"/><path d="M9 8h6M9 12h6M9 16h3"/></svg>
);

/* ------------------------------------------------- security center (7.1.0) */

/**
 * A terminal prompt. Used for the session registry, where a row is a client
 * rather than a record: the glyph has to read as "a machine holds a token",
 * which a generic server or laptop icon does not.
 *
 * Additions to this file are append-only on purpose — other surfaces import
 * these names, and `tests/test_framework_icons.py` asserts the framework glyph
 * set stays intact, so nothing above this line is edited or reordered.
 */
export const IconTerminal = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 10 2.5 2L7 14"/><path d="M12.5 14H17"/></svg>
);
/** A person with a plus: the invite action, distinct from `IconUsers`. */
export const IconUserPlus = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><circle cx="10" cy="8" r="3.6"/><path d="M3 21a7 7 0 0 1 12.2-4.6"/><path d="M18 14v6M15 17h6"/></svg>
);
/** A fingerprint: the second-factor surface, where a key glyph reads as "secret". */
export const IconFingerprint = ({ className, size }: P) => (
  <svg {...base(size)} className={className}><path d="M12 4a8 8 0 0 0-8 8v3"/><path d="M20 15v-3a8 8 0 0 0-4.5-7.2"/><path d="M8 20a10 10 0 0 0 1.2-4.7V12a2.8 2.8 0 0 1 5.6 0v3.3"/><path d="M16 20a13 13 0 0 0 .6-4"/><path d="M12 20v-6"/></svg>
);
