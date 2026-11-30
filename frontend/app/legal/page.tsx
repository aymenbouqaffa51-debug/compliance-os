import type { Metadata } from "next";

import LegalClient from "./LegalClient";
import { readCompanyIdentity } from "@/lib/company-identity";

/**
 * `/legal` — a SERVER component so the company identity comes from private env vars.
 *
 * WHY THIS PAGE HAD TO BECOME A SERVER COMPONENT
 * It was a client component reading a hardcoded object of `null`s, so every identity field rendered
 * as `[number]` / `[name]`. Filling those in from the browser requires `NEXT_PUBLIC_*`, which
 * inlines the values into the JS bundle shipped to every visitor — publishing a company's ICE, RC
 * and tax identifiers as public constants. Reading them here keeps them server-side; only the
 * rendered text reaches the browser.
 *
 * MISSING VALUES STAY BRACKETED ON PURPOSE. A blank, or worse a plausible-looking generated
 * number, is indistinguishable from a real one to a reader; invented corporate identifiers
 * would be worse than a visible, explicit gap. The page states
 * which fields are
 * unfilled and refuses to invent them — `scripts/validate_deployment.py` is what fails a
 * production deploy where they are absent.
 */

// The identity is injected by the production frontend container at runtime.
// Force request-time rendering; otherwise Next can prerender this page during image
// build and permanently bake empty or staging company details into the static output.
export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Legal & Trust — KratoSsec",
  description:
    "Company details, privacy policy, terms and security posture. Readiness assessment " +
    "and evidence automation — not a certification and not an audit.",
  // A legal page is public and identical for every visitor, so it is indexable; the APP routes
  // behind login are the ones that carry `noindex`.
  robots: { index: true, follow: true },
};

export default function LegalPage() {
  return <LegalClient identity={readCompanyIdentity()} />;
}
