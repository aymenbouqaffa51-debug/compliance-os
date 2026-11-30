import type { Metadata } from "next";
import { Suspense } from "react";
import { ResetPasswordScreen } from "@/components/auth/ResetPasswordScreen";

export const metadata: Metadata = {
  title: "Reset your password | KratoSsec",
  description: "Choose a new password for your KratoSsec account.",
  robots: { index: false, follow: false },
};

/** Request and confirm share one surface; `?token=` selects the phase. */
export default function ResetPasswordPage() {
  return (
    <Suspense
      fallback={
        <main className="flex min-h-screen items-center justify-center bg-[var(--bg)]">
          <span className="text-[13px] text-dim">Loading…</span>
        </main>
      }
    >
      <ResetPasswordScreen />
    </Suspense>
  );
}
