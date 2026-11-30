import type { Metadata } from "next";
import { AuthScreen } from "@/components/AuthScreen";

export const metadata: Metadata = {
  title: "Sign in | KratoSsec",
  description: "Sign in to your KratoSsec compliance workspace.",
};

/**
 * The sign-in route.
 *
 * A route file exports ONLY a default component and may take no custom props -- the
 * App Router owns this component and passes `params`/`searchParams`, nothing else.
 * The surface itself lives in components/AuthScreen.tsx, shared with /register.
 */
export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<{ next?: string; reason?: string }>;
}) {
  const params = await searchParams;
  const candidate = params.next || "/dashboard";
  // Resolve against a fixed inert origin. A same-origin check rejects protocol-relative,
  // absolute external and backslash-normalized URLs before they reach router.replace().
  let redirectTo = "/dashboard";
  try {
    const safe = new URL(candidate, "https://kratossec.invalid");
    if (
      safe.origin === "https://kratossec.invalid" &&
      safe.pathname !== "/login" && !safe.pathname.startsWith("/login/") &&
      !safe.pathname.startsWith("/api/") && !safe.pathname.startsWith("/_next/")
    ) {
      redirectTo = `${safe.pathname}${safe.search}${safe.hash}`;
    }
  } catch { /* malformed return path falls back to the workspace home */ }
  return <AuthScreen initialMode="login" redirectTo={redirectTo} reason={params.reason} />;
}
