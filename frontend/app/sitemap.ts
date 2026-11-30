import type { MetadataRoute } from "next";

/**
 * `sitemap.xml` — public pages only, in EN and FR.
 *
 * WHY THERE ARE NO APP ROUTES HERE
 * A sitemap is a list of pages a crawler SHOULD index. Every authenticated screen returns an empty
 * shell to a crawler, and several carry a tenant id in the path — listing them would publish those
 * identifiers and fill search results with contentless duplicates. The public surface is small and
 * fully enumerated below; anything not listed here is disallowed in `robots.ts`.
 *
 * `alternates.languages` is what makes the EN/FR pair explicit instead of relying on a crawler to
 * guess that `?lang=fr` is a translation rather than a separate page.
 */

const BASE = (process.env.PUBLIC_APP_URL || "https://app.kratossec.ma").replace(/\/$/, "");

/** The public pages, each with its FR equivalent. */
const PAGES: { path: string; priority: number; freq: "weekly" | "monthly" | "yearly" }[] = [
  { path: "/", priority: 1.0, freq: "weekly" },
  { path: "/legal", priority: 0.5, freq: "yearly" },
  { path: "/register", priority: 0.8, freq: "monthly" },
  { path: "/login", priority: 0.4, freq: "monthly" },
];

export default function sitemap(): MetadataRoute.Sitemap {
  const now = new Date();
  return PAGES.flatMap(({ path, priority, freq }) => {
    const en = `${BASE}${path}`;
    // The FR variant uses the same path with a locale query. It is a distinct URL for search
    // purposes, so it gets its own entry AND a cross-reference to the EN original.
    const fr = `${BASE}${path}${path.includes("?") ? "&" : "?"}lang=fr`;
    return [
      {
        url: en,
        lastModified: now,
        changeFrequency: freq,
        priority,
        alternates: { languages: { en, fr } },
      },
      {
        url: fr,
        lastModified: now,
        changeFrequency: freq,
        priority: priority * 0.9,
        alternates: { languages: { en, fr } },
      },
    ];
  });
}
