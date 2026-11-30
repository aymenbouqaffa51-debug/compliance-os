import type { Metadata } from "next";
import { Suspense } from "react";
import { VerifyEmailScreen } from "@/components/auth/VerifyEmailScreen";

export const metadata: Metadata = {
  title: "Confirm your email | KratoSsec",
  description: "Confirm the email address for your KratoSsec workspace.",
  robots: { index: false, follow: false },
};

/**
 * The confirmation landing route.
 *
 * `useSearchParams` requires a Suspense boundary in the App Router, otherwise the whole
 * route is forced dynamic at build time and `next build` fails. The fallback matches the
 * screen's own loading state so there is no flash of empty content.
 */
export default function VerifyEmailPage() {
  return (
    <Suspense
      fallback={
        <main className="flex min-h-screen items-center justify-center bg-[var(--bg)]">
          <span className="text-[13px] text-dim">Loading…</span>
        </main>
      }
    >
      <VerifyEmailScreen />
    </Suspense>
  );
}
