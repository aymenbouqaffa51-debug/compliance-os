import type { Metadata } from "next";
import { ServiceUnavailableScreen } from "@/components/auth/ServiceUnavailableScreen";

export const metadata: Metadata = { title: "Workspace service unavailable · KratoSsec", robots: { index: false, follow: false } };

export default async function ServiceUnavailablePage({
  searchParams,
}: {
  searchParams: Promise<{ returnTo?: string }>;
}) {
  const params = await searchParams;
  let returnTo = "/dashboard";
  try {
    const safe = new URL(params.returnTo || "/dashboard", "https://kratossec.invalid");
    if (
      safe.origin === "https://kratossec.invalid" &&
      !safe.pathname.startsWith("/login") &&
      !safe.pathname.startsWith("/api/") &&
      !safe.pathname.startsWith("/service-unavailable")
    ) {
      returnTo = `${safe.pathname}${safe.search}${safe.hash}`;
    }
  } catch { /* malformed retry path falls back to the dashboard */ }
  return <ServiceUnavailableScreen returnTo={returnTo} />;
}
