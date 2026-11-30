/**
 * The one place that decides where the backend lives.
 *
 * WHY THIS EXISTS
 * Two call sites needed the backend origin and each resolved it independently:
 *
 *   app/api/[...path]/route.ts   used BACKEND_ORIGIN || NEXT_PUBLIC_API_URL || localhost
 *   app/trust/[tenant]/[client]  used NEXT_PUBLIC_API_URL || API_INTERNAL_URL || localhost
 *
 * Production sets **only** `BACKEND_ORIGIN` (`docker-compose.prod.yml`). So the API proxy
 * worked and every public Trust Center page 404'd — the buyer-facing page a prospect opens
 * before they trust you with anything. The failure was silent because the trust page
 * swallows a connection error and renders "not found".
 *
 * Two implementations of the same resolution is the defect; this module removes the
 * second one. Any future caller imports `backendOrigin()` and inherits the correct
 * precedence instead of inventing a third order.
 *
 * PRECEDENCE
 *   1. BACKEND_ORIGIN          — the documented server-side name (SETUP, compose, start-local)
 *   2. API_INTERNAL_URL        — accepted for older deployments that used this name
 *   3. NEXT_PUBLIC_API_URL     — last resort; dangerous because it is inlined into the
 *                                client bundle, so it must not be the primary source
 *   4. http://127.0.0.1:8000   — development only
 *
 * NORMALISATION
 * A trailing slash or a duplicated `/api` suffix would produce `/api/api/...`, so the
 * base is normalised rather than trusted. This is the same rule the proxy applied.
 */

const DEV_FALLBACK = "http://127.0.0.1:8000";

/**
 * Resolve the backend base URL, without a trailing slash or `/api` suffix.
 *
 * Server-only by construction: call it from route handlers, server components and
 * server-side data loaders. `NEXT_PUBLIC_*` is read here for compatibility with
 * deployments that already set it, not because exposing a backend origin to the browser
 * is desirable.
 */
export function backendOrigin(): string {
  const raw =
    process.env.BACKEND_ORIGIN ||
    process.env.API_INTERNAL_URL ||
    process.env.NEXT_PUBLIC_API_URL ||
    DEV_FALLBACK;

  const value = raw.trim();
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("BACKEND_ORIGIN must be an absolute HTTP(S) URL");
  }
  if (
    !["http:", "https:"].includes(parsed.protocol) ||
    !parsed.hostname ||
    parsed.username || parsed.password ||
    parsed.search || parsed.hash ||
    !["", "/", "/api"].includes(parsed.pathname)
  ) {
    throw new Error("BACKEND_ORIGIN must be an HTTP(S) origin, optionally followed by /api");
  }
  return parsed.origin;
}

/**
 * True when no explicit backend origin is configured and the development fallback is in
 * use. Callers that must not silently talk to localhost in production can assert on this.
 */
export function usingDevFallback(): boolean {
  return (
    !process.env.BACKEND_ORIGIN &&
    !process.env.API_INTERNAL_URL &&
    !process.env.NEXT_PUBLIC_API_URL
  );
}
