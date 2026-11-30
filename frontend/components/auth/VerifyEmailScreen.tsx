"use client";

/**
 * Email confirmation landing page.
 *
 * WHY A PAGE AND NOT A MODAL
 * The link in the email opens a new tab, possibly on a different device than the one that
 * registered. A modal would require the original session to exist, which is exactly what
 * the user may not have. A page works from any browser.
 *
 * THE TOKEN IS READ FROM THE QUERY STRING ONCE, THEN DISCARDED
 * `history.replaceState` removes it from the address bar immediately after it is read, so
 * it does not survive in the URL bar, in a screenshot, or in the "recently visited" list.
 * The token is single-use server-side regardless, but not leaving it visible costs nothing.
 *
 * EVERY OUTCOME IS NAMED
 * Success, already-used, expired, and network failure get different copy. "Something went
 * wrong" on the last step of signup is how a paying customer files a support ticket instead
 * of entering the product.
 */

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { BrandLogo } from "@/components/BrandLogo";
import { IconAlert, IconCheck, IconLoading } from "@/components/ui/Icons";
import { ApiError, apiClient } from "@/lib/api";

type Phase = "working" | "ok" | "error";

export function VerifyEmailScreen() {
  const params = useSearchParams();
  const router = useRouter();

  const [phase, setPhase] = useState<Phase>("working");
  const [message, setMessage] = useState("");

  // React strict mode runs effects twice in development. The token is single-use, so a
  // second call would report "already used" and show an error for a successful
  // verification. The ref makes the request happen exactly once.
  const ran = useRef(false);

  const run = useCallback(async (token: string) => {
    setPhase("working");
    setMessage("");
    try {
      // Verification issues the same httpOnly session cookie as login; nothing to store.
      await apiClient.verifyEmail(token);
      setPhase("ok");
      // Give the confirmation a beat to be read, then enter the product.
      window.setTimeout(() => router.push("/dashboard"), 1200);
    } catch (err) {
      setPhase("error");
      if (err instanceof ApiError) {
        setMessage(err.message);
      } else {
        setMessage(
          "We could not reach the server. Check your connection and open the link again.",
        );
      }
    }
  }, [router]);

  useEffect(() => {
    if (ran.current) return;
    ran.current = true;

    const token = params.get("token") || "";
    // Strip the token from the URL before doing anything else.
    if (typeof window !== "undefined" && token) {
      window.history.replaceState({}, "", window.location.pathname);
    }

    if (!token) {
      setPhase("error");
      setMessage(
        "This page needs the link from your confirmation email. Open that link, or request a new one below.",
      );
      return;
    }
    void run(token);
  }, [params, run]);

  return (
    <main className="flex min-h-screen items-center justify-center bg-[var(--bg)] px-5 py-12">
      <div className="w-full max-w-[420px]">
        <div className="mb-7 flex justify-center">
          <BrandLogo size={34} />
        </div>

        <div className="ks-card p-6 text-center">
          {phase === "working" && (
            <>
              <span className="mx-auto flex h-9 w-9 items-center justify-center rounded-full bg-[var(--accent-tint)] text-[var(--accent)]">
                <IconLoading size={16} />
              </span>
              <h1 className="mt-3 text-[16px] font-semibold">Confirming your address…</h1>
              <p className="mt-1.5 text-[12.5px] text-dim">This takes a second.</p>
            </>
          )}

          {phase === "ok" && (
            <>
              <span className="mx-auto flex h-9 w-9 items-center justify-center rounded-full bg-[var(--ok-soft)] text-ok">
                <IconCheck size={16} />
              </span>
              <h1 className="mt-3 text-[16px] font-semibold">Address confirmed</h1>
              <p className="mt-1.5 text-[12.5px] text-dim">
                You are signed in. Taking you to your workspace…
              </p>
              <Link href="/dashboard" className="btn-primary mt-4 inline-flex">
                Open workspace
              </Link>
            </>
          )}

          {phase === "error" && (
            <>
              <span className="mx-auto flex h-9 w-9 items-center justify-center rounded-full bg-[var(--bad-soft)] text-bad">
                <IconAlert size={16} />
              </span>
              <h1 className="mt-3 text-[16px] font-semibold">This link did not work</h1>
              <p className="mt-1.5 text-[12.5px] leading-relaxed text-dim" role="alert">
                {message}
              </p>
              <div className="mt-4 flex flex-col gap-2">
                <Link href="/login" className="btn-primary">
                  Go to sign in
                </Link>
                <Link href="/resend-verification" className="btn-ghost">
                  Resend the confirmation email
                </Link>
              </div>
            </>
          )}
        </div>

        <p className="mt-4 text-center text-[11px] leading-relaxed text-mute">
          Confirmation links expire after 24 hours and can be used once.
        </p>
      </div>
    </main>
  );
}
