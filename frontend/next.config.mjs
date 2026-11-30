/** @type {import('next').NextConfig} */
const nextConfig = {
  // Standalone output: the production image ships only the traced files plus a minimal
  // server.js, instead of node_modules and the full .next tree. This is what makes the
  // runner stage small and lets it run as a non-root user with no build toolchain.
  output: "standalone",
  reactStrictMode: true,

  // NOTE ON PROXY TIMEOUTS -- AND A CORRECTION
  //
  // An earlier revision of this file set `proxyTimeout: 15000` to bound how long
  // the /api rewrite waits for the backend. That key does not exist in Next
  // 14.2.5: Next prints `Unrecognized key(s) in object: 'proxyTimeout'` at boot
  // and silently ignores it, so the 15-second budget a comment claimed was never
  // in effect. A decorative setting that looks load-bearing is worse than no
  // setting at all, because it stops anyone from looking for the real cause.
  //
  // The proxy budget is now enforced where it can actually be enforced:
  //   * the backend answers /api/scanners/status from a TTL cache and never
  //     blocks its own threadpool on a subprocess (compliance_os/nuclei_scan.py);
  //   * the DB pool has an explicit, short timeout so an overload is answered
  //     with an honest 500 rather than a hang (backend/app/db.py);
  //   * uvicorn's keep-alive is raised in start-local.sh so reused upstream
  //     sockets are not closed underneath a pending request;
  //   * scripts/smoke_e2e.py fails the release on a single reset through THIS
  //     proxy, so the failure mode cannot ship quietly.
  //
  // `httpAgentOptions` IS a valid Next 14 key, but it configures the built-in
  // fetch agent, not the rewrite proxy. keepAlive:false is deliberate: the only
  // server-side fetch here is a health probe, and a long-lived pooled socket to a
  // backend that has restarted is a hazard rather than an optimisation.
  httpAgentOptions: {
    keepAlive: false,
  },

  // NO `rewrites()` HERE. THE PROXY IS A RUNTIME ROUTE HANDLER.
  //
  // This block used to hold the /api proxy:
  //
  //     async rewrites() {
  //       return [{ source: '/api/:path*',
  //                 destination: (process.env.BACKEND_ORIGIN || 'http://127.0.0.1:8000') + '/api/:path*' }];
  //     }
  //
  // `process.env` in a rewrites() function is evaluated by `next build`, not per
  // request: the resolved string is written into `.next/routes-manifest.json`.
  // Starting the SAME build with a different BACKEND_ORIGIN therefore proxied to
  // the build-time address, and the browser got a 500 (`connect ECONNREFUSED` in
  // the server log, `socket hang up` in the console). Verified: the manifest
  // contained the literal `http://127.0.0.1:8000` after a build made with no
  // BACKEND_ORIGIN set, regardless of the variable's value at `next start`.
  //
  // The proxy now lives in app/api/[...path]/route.ts, where `process.env` is read
  // on every request. Removing the rewrite is deliberate: one /api implementation,
  // no precedence ambiguity between a rewrite and a dynamic route, and a real 502
  // error body when the backend is unreachable instead of an opaque Next 500.

  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
        ],
      },
    ];
  },
};

// A boot-time line is still useful, but it is NOT a configuration assertion: the
// value is read again per request by app/api/[...path]/route.ts, which is the
// only place the proxy actually resolves it. Printing it here would be a lie if
// the two ever disagreed, so the message says where the truth lives.
if (typeof window === 'undefined') {
  console.log(
    `[kratossec] /api proxy is resolved per request; BACKEND_ORIGIN now = ${
      process.env.BACKEND_ORIGIN || '(unset, defaults to http://127.0.0.1:8000)'
    }`,
  );
}

export default nextConfig;
