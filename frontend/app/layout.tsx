import type { Metadata, Viewport } from "next";
import { headers } from "next/headers";
import localFont from "next/font/local";
import "./globals.css";
import { ThemeProvider } from "@/lib/theme";
import { LocaleProvider } from "@/lib/locale";
import { ToastProvider } from "@/components/ui/Toast";
import { AuthGate } from "@/components/auth/AuthGate";
// Bootstrap scripts come from a plain module, NOT the "use client" providers:
// a server component importing a function from a client module receives a client
// reference rather than the function, so inlining it into <script> would break
// the build.
import { themeBootstrapScript, localeBootstrapScript } from "@/lib/bootstrap";
import { LOCALE_META, LOCALES, RTL_LOCALES, type Locale } from "@/lib/i18n";

/**
 * Typography: three roles, one family, no overlap.
 *
 * Inter is the entire interface. It was designed for exactly this job — dense UI
 * text at 12-14px — and the product surface is almost nothing but dense UI text.
 * Earlier revisions set headings in a high-contrast Greek Didot as a nod to the
 * name's origin; at display sizes it was beautiful, and everywhere it leaked into
 * (12px table headers, badges, drawer titles) it was a legibility defect. An
 * enterprise security console should look engineered, not editorial: one neutral
 * grotesque, weight and tracking carrying the hierarchy.
 *
 * JetBrains Mono is for identifiers and figures — A.5.1 vs A.5.7, CVE-2021-44228,
 * SHA-256 digests — which must never be proportionally spaced. Noto Kufi Arabic
 * is retained for Arabic CONTENT (customer names, policy text) even though the
 * interface itself ships EN/FR: a Moroccan tenant will paste Arabic into a policy
 * and Inter has no Arabic glyphs at all, so without this it renders as tofu.
 *
 * All four are self-hosted by Next at build time: no third-party request at
 * runtime, so no visitor data reaches a font CDN.
 */
const sans = localFont({
  src: [
    { path: "./fonts/inter/400-normal.woff2", weight: "400", style: "normal" },
    { path: "./fonts/inter/500-normal.woff2", weight: "500", style: "normal" },
    { path: "./fonts/inter/600-normal.woff2", weight: "600", style: "normal" },
    { path: "./fonts/inter/700-normal.woff2", weight: "700", style: "normal" },
  ],
  display: "swap",
  variable: "--font-sans",
  fallback: ["ui-sans-serif", "system-ui", "sans-serif"],
});

const arabic = localFont({
  src: [
    { path: "./fonts/noto-kufi-arabic/400-normal.woff2", weight: "400", style: "normal" },
    { path: "./fonts/noto-kufi-arabic/500-normal.woff2", weight: "500", style: "normal" },
    { path: "./fonts/noto-kufi-arabic/600-normal.woff2", weight: "600", style: "normal" },
    { path: "./fonts/noto-kufi-arabic/700-normal.woff2", weight: "700", style: "normal" },
  ],
  display: "swap",
  variable: "--font-arabic",
  fallback: ["Noto Kufi Arabic", "ui-sans-serif", "sans-serif"],
});

const mono = localFont({
  src: [
    { path: "./fonts/jetbrains-mono/400-normal.woff2", weight: "400", style: "normal" },
    { path: "./fonts/jetbrains-mono/500-normal.woff2", weight: "500", style: "normal" },
    { path: "./fonts/jetbrains-mono/600-normal.woff2", weight: "600", style: "normal" },
  ],
  display: "swap",
  variable: "--font-mono",
  fallback: ["ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
});

export const metadata: Metadata = {
  title: {
    default: "KratoSsec — Continuous Compliance & External Exposure Intelligence",
    template: "%s · KratoSsec",
  },
  description:
    "Continuous compliance, security posture monitoring, evidence management and audit preparation for organizations operating across Morocco, Europe and MENA.",
  metadataBase: new URL("https://www.kratossec.ma"),
  applicationName: "KratoSsec",
  keywords: [
    "continuous compliance", "ISO 27001", "SOC 2", "GDPR", "PCI DSS 4.0",
    "NIST CSF 2.0", "DORA", "NIS2", "EU AI Act", "Loi 09-08", "Loi 05-20",
    "security posture", "external exposure", "evidence automation",
  ],
  authors: [{ name: "KratoSsec" }],
  openGraph: {
    title: "KratoSsec — Continuous Compliance & External Exposure Intelligence",
    description:
      "A security and compliance workspace for frameworks, technical checks, evidence, audit workflows and customer trust.",
    type: "website",
    siteName: "KratoSsec",
    images: [{ url: "/brand/og-mark.png", width: 512, height: 512, alt: "KratoSsec" }],
  },
  twitter: {
    card: "summary",
    title: "KratoSsec — Continuous Compliance & External Exposure Intelligence",
    description: "Audit-ready compliance and continuous security posture in one workspace.",
  },
  icons: {
    icon: [
      { url: "/icon.svg", type: "image/svg+xml" },
      { url: "/favicon.ico", sizes: "any" },
    ],
    apple: [{ url: "/apple-touch-icon.png", sizes: "180x180" }],
  },
  robots: { index: true, follow: true },
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  // The browser chrome follows the light-first enterprise default. The inline
  // pre-paint script switches it when a returning user has saved dark mode.
  themeColor: [
    { media: "(prefers-color-scheme: dark)", color: "#06070A" },
    { media: "(prefers-color-scheme: light)", color: "#F8FAFC" },
  ],
};

/**
 * Both bootstraps are inlined in <head> and run before first paint.
 *
 * Why inline rather than an effect: a React effect runs AFTER the browser has
 * painted the server HTML. A saved dark-mode user would therefore see a light page for
 * one frame. The only way to beat first paint is a synchronous script before the
 * body is parsed. It is tiny, dependency-free, wrapped in try/catch, and sets
 * only `class`, `lang` and `dir` on <html>.
 */
const bootstrap = `${themeBootstrapScript()}${localeBootstrapScript()}`;

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  /**
   * THE NONCE MUST BE READ FROM THE REQUEST, and every inline script must carry it.
   *
   * A nonce-based CSP blocks ALL inline scripts that do not present the nonce -- including
   * our own theme/locale bootstrap. Next stamps its framework scripts automatically once the
   * Proxy sets `x-nonce` on the request, but it cannot stamp a script that page code
   * writes itself, so the value is read here and set explicitly.
   *
   * MEASURED: without this, Chrome reported 4 CSP violations on /login while the page still
   * hydrated -- so a "does it work" check alone would have passed and shipped a policy that
   * silently blocked first-paint theming (the exact light-flash the bootstrap exists to
   * prevent). The nonce is therefore also asserted in the browser probe, not just here.
   */
  const requestHeaders = await headers();
  const nonce = requestHeaders.get("x-nonce") ?? undefined;
  const cookieHeader = requestHeaders.get("cookie") || "";
  const localeCookie = cookieHeader.split(";").map((part) => part.trim()).find((part) => part.startsWith("kratos-locale="));
  const cookieLocale = localeCookie ? localeCookie.slice("kratos-locale=".length).toLowerCase() : "";
  const acceptLanguage = requestHeaders.get("accept-language") || "";
  const requestedLocale = acceptLanguage.split(",").map((part) => part.split(";")[0].trim().toLowerCase().split("-")[0]).find((base) => (LOCALES as readonly string[]).includes(base)) as Locale | undefined;
  const initialLocale: Locale = (LOCALES as readonly string[]).includes(cookieLocale) ? (cookieLocale as Locale) : requestedLocale || "en";
  const initialLang = LOCALE_META[initialLocale].tag;
  const initialDir = RTL_LOCALES.has(initialLocale) ? "rtl" : "ltr";
  const authRequired = requestHeaders.get("x-kratos-auth-required") === "1";
  const returnTo = requestHeaders.get("x-kratos-return-to");

  return (
    // suppressHydrationWarning: the inline script sets class and lang before React
    // hydrates, so <html> legitimately differs from the server render. The server
    // default (light, English) is what a first-time visitor receives.
    <html
      lang={initialLang}
      dir={initialDir}
      className={`${sans.variable} ${arabic.variable} ${mono.variable}`}
      suppressHydrationWarning
    >
      <head>
        <script nonce={nonce} dangerouslySetInnerHTML={{ __html: bootstrap }} />
      </head>
      <body className="min-h-screen antialiased">
        <AuthGate required={authRequired} returnTo={returnTo}>
          <ThemeProvider>
            <LocaleProvider initialLocale={initialLocale}>
              {/* ToastProvider sits inside LocaleProvider because a toast's dismiss
                  control is copy: it needs `t()`. It sits outside every page so one
                  live region serves the whole product instead of one per register. */}
              <ToastProvider>{children}</ToastProvider>
            </LocaleProvider>
          </ThemeProvider>
        </AuthGate>
      </body>
    </html>
  );
}
