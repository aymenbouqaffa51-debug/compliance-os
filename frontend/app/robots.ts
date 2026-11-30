import type { MetadataRoute } from "next";

/**
 * `robots.txt` for a product whose interesting pages are behind a login.
 *
 * THE RISK THIS PREVENTS
 * Every app route (`/clients`, `/dashboard`, `/security-testing`, …) is a client-rendered screen
 * that returns an empty shell to an anonymous crawler. Indexed, those URLs become "KratoSsec —
 * Dashboard" with no description, which is both useless and misleading in search results. Worse,
 * some of them carry a tenant or client id in the path, so indexing one publishes a customer's
 * identifier.
 *
 * ONLY THE PUBLIC PAGES ARE ALLOWED, and only in EN and FR. `/trust/[tenant]/[client]` is public
 * by design (it is shared with a customer's own prospects) but must NOT be listed: those URLs are
 * per-customer, and a sitemap entry would enumerate tenants.
 */

const BASE = (process.env.PUBLIC_APP_URL || "https://app.kratossec.ma").replace(/\/$/, "");

/** Public, indexable pages. Everything else is disallowed by default. */
const PUBLIC_PATHS = ["/", "/legal", "/register", "/login"];

export default function robots(): MetadataRoute.Robots {
  return {
    rules: [
      {
        // Crawlers reach the public marketing surface only.
        userAgent: "*",
        allow: PUBLIC_PATHS,
        disallow: [
          // The whole authenticated application.
          "/dashboard",
          "/readiness",
          "/reports",
          "/security-testing",
          "/ka3kou3",
          "/engagements",
          "/monitors",
          "/frameworks",
          "/controls",
  "/registers",
          "/evidence",
          "/policies",
          "/risks",
          "/vendors",
          "/personnel",
          "/commitments",
          "/templates",
          "/questionnaires",
          "/ai-governance",
          "/clients",
          "/integrations",
          "/regional",
          "/morocco",
          "/trust",
          "/auditor-room",
          "/billing",
          "/security-center",
          "/ai",
          "/settings",
          "/account",
          "/reset-password",
          "/verify-email",
          // Per-customer trust pages: public, but enumerable if listed.
          "/trust/",
          // API surface.
          "/api/",
        ],
      },
    ],
    sitemap: `${BASE}/sitemap.xml`,
    host: BASE,
  };
}
