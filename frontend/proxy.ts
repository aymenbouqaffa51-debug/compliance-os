/**
 * Security headers, including Content-Security-Policy.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * WHAT WAS TRIED, WHAT WAS MEASURED, AND WHY THE POLICY IS WHAT IT IS
 * ─────────────────────────────────────────────────────────────────────────────
 * Two stricter policies were measured against an earlier Next.js build. The current Next.js 16
 * runtime propagates the per-request nonce to its bootstrap scripts, so the policy can now be
 * stricter without the earlier hydration failures:
 *
 *   1. `script-src 'self' 'nonce-…' 'strict-dynamic'`
 *      Per CSP Level 3, `'strict-dynamic'` causes browsers to ignore `'self'` for script
 *      trust. It remains omitted until every required script-loading path is verified.
 *
 *   2. `script-src 'self' 'nonce-…'`
 *      Next.js 16 propagates the request nonce to its framework bootstrap scripts. This
 *      allows the production policy to avoid `unsafe-inline` for scripts.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * WHAT STILL PROTECTS THE PRODUCT
 * ─────────────────────────────────────────────────────────────────────────────
 * CSP is one of several controls, and the others are enforced here:
 *
 *   * `frame-ancestors 'none'` + `X-Frame-Options: DENY` — clickjacking is closed. This is
 *     the directive that actually matters for an authenticated app and it works.
 *   * `object-src 'none'`, `base-uri 'self'`, `form-action 'self'` — plugin injection,
 *     base-tag hijacking and form exfiltration to a third party are all blocked.
 *   * `connect-src 'self'` — no beacon can post tenant data to an attacker's endpoint.
 *   * `default-src 'self'` — no external code, font or frame loads at all.
 *
 * The highest-impact XSS control is not CSP alone: the session is held in an HttpOnly cookie,
 * so browser scripts cannot read the credential. The API still enforces authorization and
 * CSRF protections independently of this navigation-layer check.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * OTHER HEADERS
 * ─────────────────────────────────────────────────────────────────────────────
 * `Referrer-Policy: strict-origin-when-cross-origin` — withholds path and query on
 * cross-origin navigation (so no token in a URL leaks) while keeping same-origin analytics
 * meaningful. It also matches the value Caddy sends; two different values for one header
 * was a latent bug.
 *
 * HSTS is set only outside development, because sending it from a plain-HTTP dev origin
 * would poison that host for a year.
 */

import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

const SESSION_COOKIE = "kratos_session";
const PUBLIC_EXACT = new Set([
  "/", "/legal", "/register", "/login", "/verify-email",
  "/reset-password", "/access-unavailable", "/service-unavailable",
]);

/**
 * Explicit protected-page inventory. Unknown URLs must reach Next's real 404 surface,
 * not be mistaken for protected content and redirected to sign-in. This is not an
 * authorization boundary: RootLayout/AuthGate and every API endpoint still validate
 * the session and tenant permissions independently.
 *
 * Keep this set in sync with the route page files; tests compare both inventories.
 */
const PROTECTED_EXACT = new Set([
  "/account", "/ai", "/ai-governance", "/auditor-room", "/billing",
  "/clients", "/commitments", "/controls", "/dashboard", "/engagements",
  "/evidence", "/frameworks", "/frameworks/custom", "/integrations", "/ka3kou3",
  "/monitors", "/morocco", "/personnel", "/policies", "/questionnaires", "/readiness", "/regional",
  "/registers", "/reports", "/risks", "/security-center",
  "/security-testing", "/settings", "/settings/sso", "/templates", "/trust", "/vendors",
]);

function normalizePathname(pathname: string): string {
  return pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
}

function isPublicRoute(pathname: string): boolean {
  const normalized = normalizePathname(pathname);
  return PUBLIC_EXACT.has(normalized) || normalized.startsWith("/trust/");
}

function isKnownProtectedRoute(pathname: string): boolean {
  return PROTECTED_EXACT.has(normalizePathname(pathname));
}

/**
 * Proxy performs only an optimistic cookie-presence check. The RootLayout's server-side
 * AuthGate validates the actual session with the backend before protected page content renders.
 */
function hasSessionCookie(request: NextRequest): boolean {
  return Boolean(request.cookies.get(SESSION_COOKIE)?.value);
}

function returnPath(request: NextRequest): string {
  const query = new URLSearchParams(request.nextUrl.searchParams);
  // Next's RSC prefetch token is transport metadata, not a user destination.
  query.delete("_rsc");
  const suffix = query.toString();
  return request.nextUrl.pathname + (suffix ? `?${suffix}` : "");
}

export async function proxy(request: NextRequest) {
  const isDev = process.env.NODE_ENV !== "production";

  /**
   * NONCE-BASED CSP (Next 16).
   *
   * Next 16 propagates the nonce to its bootstrap scripts. A fresh nonce is generated per
   * request and passed through the `x-nonce` request header so Next can stamp its inline scripts.
   *
   * `'strict-dynamic'` IS STILL OMITTED ON PURPOSE. It is what broke chunk loading before,
   * and a nonce alone is sufficient: every script must carry the nonce, which only this
   * Proxy can issue. Adding `'strict-dynamic'` would only change how descendant scripts
   * are trusted, and buys nothing here.
   *
   * `style-src` keeps `'unsafe-inline'` deliberately: the theme system sets CSS custom
   * properties inline and Tailwind ships a generated stylesheet. Style injection is a far
   * weaker primitive than script injection, and React escapes style values. A nonce on
   * styles would require threading it into every inline `style={}` attribute, which React
   * does not support.
   */
  // Web-standard APIs work in Next.js 16 Proxy's Node.js runtime. `btoa` over the random
  // bytes produces a valid base64 nonce for the CSP grammar.
  const nonceBytes = crypto.getRandomValues(new Uint8Array(16));
  const nonce = btoa(String.fromCharCode(...nonceBytes));

  const csp = [
    "default-src 'self'",
    // No `'unsafe-inline'` for scripts. `'unsafe-eval'` stays dev-only because React Fast
    // Refresh uses eval and it is never present in a production bundle.
    `script-src 'self' 'nonce-${nonce}'${isDev ? " 'unsafe-eval'" : ""}`,
    // Inline styles are unavoidable: the theme system sets CSS custom properties inline
    // and Tailwind ships a generated stylesheet. Style injection is a far weaker primitive
    // than script injection, and React escapes style values.
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    // The API is same-origin through the /api proxy. No third-party beacons.
    "connect-src 'self'",
    "form-action 'self'",
    // The directive that genuinely matters for an authenticated app.
    "frame-ancestors 'none'",
    "object-src 'none'",
    "base-uri 'self'",
    "upgrade-insecure-requests",
  ].join("; ");

  // Next extracts the nonce from the request-side CSP header during server rendering.
  // x-nonce is also forwarded for application Server Components that need the raw value.
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  // Proxy is a fast optimistic gate; the RootLayout AuthGate validates the session itself.
  const pathname = request.nextUrl.pathname;
  const isNonPageRequest = pathname === "/api" || pathname.startsWith("/api/") || pathname === "/robots.txt" ||
    pathname === "/sitemap.xml" || /\.[^/]+$/.test(pathname);
  const protectedPage = isKnownProtectedRoute(pathname) && !isPublicRoute(pathname) && !isNonPageRequest;
  if (protectedPage && !hasSessionCookie(request)) {
    const login = new URL("/login", request.url);
    login.searchParams.set("next", returnPath(request));
    login.searchParams.set("reason", "session_required");
    const redirect = NextResponse.redirect(login);
    redirect.headers.set("Cache-Control", "no-store");
    redirect.headers.set("X-Robots-Tag", "noindex, nofollow");
    return redirect;
  }

  // Never trust caller-supplied gate metadata. Only this Proxy can mark a request protected.
  requestHeaders.delete("x-kratos-auth-required");
  requestHeaders.delete("x-kratos-return-to");
  if (protectedPage) {
    requestHeaders.set("x-kratos-auth-required", "1");
    requestHeaders.set("x-kratos-return-to", returnPath(request));
  }

  const response = NextResponse.next({ request: { headers: requestHeaders } });

  response.headers.set("Content-Security-Policy", csp);
  response.headers.set("X-Frame-Options", "DENY");
  response.headers.set("X-Content-Type-Options", "nosniff");
  response.headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  response.headers.set(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=(), payment=()",
  );
  if (!isDev) {
    response.headers.set(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains",
    );
  }

  // ── NOINDEX ON THE APPLICATION ──────────────────────────────────────────────────
  //
  // WHY A HEADER AND NOT PER-PAGE METADATA
  // Every authenticated screen is a client-rendered shell to an anonymous crawler, and several
  // carry a tenant or client id in the path. Indexed, those become contentless "KratoSsec —
  // Dashboard" results AND publish a customer identifier. A header set here covers all of them
  // at once, including any route added later — a per-page `noindex` would be forgotten by the
  // next person who adds a page, which is exactly how these leak.
  //
  // The public marketing/legal pages remain indexable. Auth flows and customer trust pages
  // are public where intended, but noindex so account flows and customer identifiers do not
  // become search results. `/robots.txt` and `/sitemap.xml` remain crawlable.
  if (isAppRoute(request.nextUrl.pathname)) {
    response.headers.set("X-Robots-Tag", "noindex, nofollow");
    // Workspace HTML and customer trust pages must never be cached by a shared proxy/CDN.
    response.headers.set("Cache-Control", "private, no-store, max-age=0");
  }

  return response;
}

/** Routes that must never be indexed.
 *
 *  Public marketing pages are excluded by NOT being listed. Everything else — the whole
 *  authenticated application and the per-customer trust pages — is `noindex`. The default is
 *  therefore safe: a new page is non-indexable until someone deliberately adds it here. */
function isAppRoute(pathname: string): boolean {
  // Only the marketing landing and legal page are intentionally indexable. Trust pages are
  // public by explicit publication but remain noindex because their URLs identify customers.
  if (pathname === "/" || pathname === "/legal") return false;
  if (pathname === "/robots.txt" || pathname === "/sitemap.xml") return false;
  // Static and API surfaces are not HTML pages; the API sets its own cache headers.
  if (pathname === "/api" || pathname.startsWith("/api/") || /\.[^/]+$/.test(pathname)) return false;
  return true;
}

/**
 * Every page and API route except static assets.
 *
 * Static files under `/_next/static` and `/brand` need no CSP and adding one per asset is
 * pure overhead. Page prefetches remain matched so the server-render AuthGate receives the
 * same trusted route metadata as a direct navigation.
 */
export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico|brand/).*)"],
};
