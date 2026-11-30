/**
 * Runtime /api proxy to the FastAPI backend.
 *
 * THE BUG THIS REPLACES, AND WHY IT WAS INVISIBLE
 * The proxy used to be a `rewrites()` entry in next.config.mjs:
 *
 *     destination: (process.env.BACKEND_ORIGIN || 'http://127.0.0.1:8000') + '/api/:path*'
 *
 * That expression looks dynamic and reads like it is evaluated per request. It is
 * not. `next build` resolves rewrites once and writes the RESULT into
 * `.next/routes-manifest.json`; `BACKEND_ORIGIN` is a build-time input, not a
 * runtime one. Two consequences, both observed:
 *
 *   * `BACKEND_ORIGIN=http://127.0.0.1:8071 npx next start` proxied to port 8000
 *     anyway and every /api call returned a 500 with `connect ECONNREFUSED` in
 *     the server log, which a browser reports as `socket hang up` — the exact
 *     symptom this release was asked to eliminate. Setting the variable looked
 *     correct and had no effect at all.
 *   * The shipped docker-compose stack only worked because it passes
 *     BACKEND_ORIGIN as a BUILD ARG to the frontend image. Any operator who
 *     changed the backend address at deploy time, moved the service, or ran
 *     `next start` from a prebuilt artifact got a dead proxy.
 *
 * A build-time rewrite also cannot express a retry or an honest error body, so a
 * backend blip surfaced as an opaque Next 500 page rather than as the API error
 * the UI knows how to render.
 *
 * WHY A ROUTE HANDLER AND NOT `afterFiles` REWRITES
 * `process.env` in a route handler is read at REQUEST time, so one build serves
 * any backend origin. This handler is the only /api implementation: the rewrite
 * was removed from next.config.mjs so there is exactly one proxy path and no
 * precedence puzzle between a rewrite and a dynamic route.
 *
 * WHAT IT MUST PRESERVE
 *   Authorization / Cookie headers  in  (the API is bearer-token authenticated)
 *   Set-Cookie                      out (session flows, if a caller uses them)
 *   Content-Type / Content-Disposition out, so an authenticated ZIP download
 *     still arrives as a file with its original filename
 *   Binary bodies                   both ways, streamed rather than parsed, so a
 *     multi-MB audit package is not buffered into a string
 *   Query strings                   verbatim
 *   Status codes                    verbatim, including 4xx/5xx bodies. The UI
 *     renders `detail` from a FastAPI error; rewriting a 422 into a 500 would
 *     destroy the only useful message on a failed form submit.
 */

import { NextRequest } from "next/server";

/** Never statically optimise this: the origin and the body are per-request. */
export const dynamic = "force-dynamic";
/** Node runtime, because we need full header and stream semantics. */
export const runtime = "nodejs";

/**
 * Faithful origin resolution.
 *
 * `BACKEND_ORIGIN` is the documented name (SETUP.md, docker-compose, start-local).
 * `NEXT_PUBLIC_API_URL` is accepted as a legacy fallback because an older
 * `start-local.sh` printed it; it is only a fallback and its value must be an
 * origin with no `/api` suffix, which is also normalised below.
 *
 * A trailing slash or a duplicated `/api` would produce `/api/api/...`, so the
 * base is normalised rather than trusted.
 */
// Delegates to the shared helper. Keeping a second copy here is what allowed the trust
// page to drift to a different precedence order and 404 in production.
import { backendOrigin as resolveBackendOrigin } from "@/lib/backend-origin";

function backendOrigin(): string {
  return resolveBackendOrigin();
}

/** Hop-by-hop and length headers must not be forwarded verbatim. */
const DROP_REQUEST_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "content-length",
  "accept-encoding",
]);

const DEFAULT_PROXY_TIMEOUT_MS = 90_000;
// The scan API permits a 600s wall-clock budget. Keep 60s for queueing,
// persistence and response serialization, and apply it to every synchronous
// scan entry point (not just the Ka3kou3 and client-scoped routes).
const SCAN_PROXY_TIMEOUT_MS = 660_000;

function proxyTimeoutMs(method: string, segments: string[]): number {
  if (method !== "POST") return DEFAULT_PROXY_TIMEOUT_MS;
  const clientScan = segments[0] === "clients" && segments[2] === "scan";
  const clientMonitor = segments[0] === "clients" && (segments[2] === "monitor" || segments[2] === "monitors");
  const longScan = (
    segments[0] === "ka3kou3" && segments[1] === "scan"
  ) || (
    segments[0] === "scanners" && segments[1] === "scan"
  ) || clientScan || clientMonitor;
  return longScan ? SCAN_PROXY_TIMEOUT_MS : DEFAULT_PROXY_TIMEOUT_MS;
}

const DROP_RESPONSE_HEADERS = new Set([
  "connection",
  "keep-alive",
  "transfer-encoding",
  "content-encoding",
  "content-length",
]);

async function proxy(req: NextRequest, ctx: { params: Promise<{ path?: string[] }> }) {
  const origin = backendOrigin();
  // Next 16: `params` is a Promise in route handlers. Awaiting is required; treating it as
  // a plain object yields `undefined` segments and every proxied call would 404.
  const segments = (await ctx.params).path ?? [];
  const search = req.nextUrl.search || "";
  // Encode each decoded segment independently. A slash inside an untrusted segment must
  // never become a new backend path component. The query string is forwarded verbatim.
  const target = `${origin}/api/${segments.map((part) => encodeURIComponent(part)).join("/")}${search}`;

  const headers = new Headers();
  req.headers.forEach((value, key) => {
    if (!DROP_REQUEST_HEADERS.has(key.toLowerCase())) headers.set(key, value);
  });

  /**
   * X-FORWARDED-FOR IS REBUILT, NOT FORWARDED.
   *
   * Next received the header from whoever called it. Passing it through verbatim let a client
   * choose the address the API rate-limits on, so 5 registrations/hour became unlimited by
   * sending a different `X-Forwarded-For` each time. The value we can trust is the peer Next
   * itself served, so that is what goes upstream -- client-supplied values are discarded.
   */
  headers.delete("x-forwarded-for");
  headers.delete("x-real-ip");
  const peer = req.headers.get("x-forwarded-for") || "";
  const hops = peer.split(",").map((part) => part.trim()).filter(Boolean);
  const observedPeer = hops.length ? hops[hops.length - 1] : "";
  if (observedPeer) headers.set("x-forwarded-for", observedPeer);

  // A body is only legal on a method that has one; passing a stream to a GET
  // throws in undici.
  const method = req.method.toUpperCase();
  const timeoutMs = proxyTimeoutMs(method, segments);
  const hasBody = !["GET", "HEAD"].includes(method);
  // Pass the request stream through instead of buffering arbitrary uploads in Next's
  // process. Undici requires `duplex: "half"` for a streaming request body.
  const body = hasBody ? req.body : undefined;

  let upstream: Response;
  try {
    upstream = await fetch(target, {
      method,
      headers,
      body,
      redirect: "manual",
      cache: "no-store",
      signal: AbortSignal.timeout(timeoutMs),
      // @ts-expect-error -- undici accepts duplex; the DOM types do not declare it
      duplex: "half",
    });
  } catch (cause) {
    // Timeouts are gateway timeouts; connection/DNS/refusal errors are bad gateways.
    // Keep internal origins, DNS names and socket messages in server logs, not in a
    // response that may be shown to a tenant or copied into a support ticket.
    const timedOut = cause instanceof Error &&
      (cause.name === "TimeoutError" || cause.name === "AbortError");
    return new Response(
      JSON.stringify({
        detail: timedOut
          ? `The workspace API did not respond within the ${Math.round(timeoutMs / 1000)}s proxy time budget.`
          : "The workspace API is temporarily unreachable. Check the service health and proxy configuration.",
      }),
      { status: timedOut ? 504 : 502, headers: { "content-type": "application/json", "cache-control": "no-store" } },
    );
  }

  const outHeaders = new Headers();
  upstream.headers.forEach((value, key) => {
    if (!DROP_RESPONSE_HEADERS.has(key.toLowerCase())) outHeaders.set(key, value);
  });

  // HEAD has no body by definition; a null body also keeps 204 correct.
  return new Response(method === "HEAD" ? null : upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: outHeaders,
  });
}

export const GET = proxy;
export const POST = proxy;
export const PUT = proxy;
export const PATCH = proxy;
export const DELETE = proxy;
export const HEAD = proxy;
export const OPTIONS = proxy;
