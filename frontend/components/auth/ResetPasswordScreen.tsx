"use client";

/**
 * Password reset — request and confirm, one component.
 *
 * WHY ONE COMPONENT WITH TWO PHASES
 * The two steps share every design decision (field styling, error semantics, expiry copy)
 * and differ only in which request they make. Splitting them produced two forms that
 * drifted: one showed the throttle message, the other did not.
 *
 * ENUMERATION SAFETY IS A UI CONCERN TOO
 * The request step always claims the same thing, because the API does. Showing "no account
 * with that address" would rebuild the enumeration oracle the backend refuses to provide.
 *
 * AFTER A RESET THE USER IS SIGNED IN
 * The backend returns a session on confirm, so this screen stores it and enters the
 * product. Making them sign in again with the password they just typed is friction with no
 * security value.
 */

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { BrandLogo } from "@/components/BrandLogo";
import { IconAlert, IconCheck } from "@/components/ui/Icons";
import { ApiError, apiClient } from "@/lib/api";

function strength(pw: string): { score: number; label: string } {
  let score = 0;
  if (pw.length >= 10) score++;
  if (pw.length >= 14) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  const labels = ["Too short", "Weak", "Fair", "Good", "Strong", "Very strong"];
  return { score, label: labels[Math.min(score, 5)] };
}

export function ResetPasswordScreen() {
  const params = useSearchParams();
  const router = useRouter();

  const token = params.get("token") || "";
  const [phase, setPhase] = useState<"request" | "confirm" | "sent" | "done">(
    token ? "confirm" : "request",
  );

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  const ran = useRef(false);
  useEffect(() => {
    // Strip the token from the address bar as soon as it is read.
    if (ran.current) return;
    ran.current = true;
    if (typeof window !== "undefined" && token) {
      window.history.replaceState({}, "", window.location.pathname);
    }
  }, [token]);

  const requestReset = useCallback(
    async (e: React.FormEvent) => {
      e.preventDefault();
      if (busy) return;
      setBusy(true);
      setError("");
      try {
        const res = await apiClient.requestPasswordReset(email);
        setNote(res.message);
        setPhase("sent");
      } catch (err) {
        setError(
          err instanceof ApiError
            ? err.message
            : "We could not reach the server. Try again in a moment.",
        );
      } finally {
        setBusy(false);
      }
    },
    [busy, email],
  );

  const confirmReset = useCallback(
    async (e: React.FormEvent) => {
      e.preventDefault();
      if (busy) return;
      setError("");

      if (password !== confirmPw) {
        setError("The two passwords do not match.");
        return;
      }
      if (password.length < 10) {
        setError("Choose a password of at least 10 characters.");
        return;
      }

      setBusy(true);
      try {
        // A successful reset signs the user in via the httpOnly cookie, not via a stored token.
        await apiClient.confirmPasswordReset(token, password);
        setPhase("done");
        window.setTimeout(() => router.push("/dashboard"), 1200);
      } catch (err) {
        setError(
          err instanceof ApiError
            ? err.message
            : "We could not reach the server. Your password has not been changed.",
        );
      } finally {
        setBusy(false);
      }
    },
    [busy, confirmPw, password, router, token],
  );

  const s = strength(password);

  return (
    <main className="flex min-h-screen items-center justify-center bg-[var(--bg)] px-5 py-12">
      <div className="w-full max-w-[420px]">
        <div className="mb-7 flex justify-center">
          <BrandLogo size={34} />
        </div>

        <div className="ks-card p-6">
          {/* ------------------------------------------------------ request */}
          {phase === "request" && (
            <>
              <h1 className="text-[17px] font-semibold tracking-tight">Reset your password</h1>
              <p className="mt-1.5 text-[12.5px] leading-relaxed text-dim">
                Enter the address you signed up with and we will send a link to choose a
                new password.
              </p>

              <form onSubmit={requestReset} className="mt-5 space-y-3.5">
                <div>
                  <label className="label" htmlFor="reset-email">
                    Work email
                  </label>
                  <input
                    id="reset-email"
                    type="email"
                    className="input"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    required
                    autoComplete="username"
                    autoCapitalize="none"
                    spellCheck={false}
                    placeholder="you@company.com"
                  />
                </div>

                {error && (
                  <p role="alert" className="flex items-start gap-1.5 text-[11.5px] text-bad">
                    <IconAlert size={12} className="mt-0.5 shrink-0" />
                    {error}
                  </p>
                )}

                <button type="submit" className="btn-primary w-full" disabled={busy}>
                  {busy ? "Sending…" : "Send reset link"}
                </button>
              </form>

              <p className="mt-4 text-center text-[11.5px] text-mute">
                <Link href="/login" className="font-medium text-[var(--accent-soft-text)] hover:underline">
                  Back to sign in
                </Link>
              </p>
            </>
          )}

          {/* --------------------------------------------------------- sent */}
          {phase === "sent" && (
            <>
              <span className="flex h-9 w-9 items-center justify-center rounded-full bg-[var(--ok-soft)] text-ok">
                <IconCheck size={16} />
              </span>
              <h1 className="mt-3 text-[17px] font-semibold tracking-tight">Check your inbox</h1>
              <p className="mt-1.5 text-[12.5px] leading-relaxed text-dim">{note}</p>
              <p className="mt-3 text-[11.5px] leading-relaxed text-mute">
                The link expires in 60 minutes and can be used once. If it does not arrive,
                check your spam folder before requesting another.
              </p>
              <Link href="/login" className="btn-ghost mt-4 w-full justify-center">
                Back to sign in
              </Link>
            </>
          )}

          {/* ------------------------------------------------------ confirm */}
          {phase === "confirm" && (
            <>
              <h1 className="text-[17px] font-semibold tracking-tight">Choose a new password</h1>
              <p className="mt-1.5 text-[12.5px] leading-relaxed text-dim">
                Signing in anywhere else will be ended, so a stolen session stops working.
              </p>

              <form onSubmit={confirmReset} className="mt-5 space-y-3.5">
                <div>
                  <label className="label" htmlFor="new-password">
                    New password
                  </label>
                  <input
                    id="new-password"
                    type="password"
                    className="input"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                    minLength={10}
                    autoComplete="new-password"
                  />
                  {password && (
                    <div className="mt-1.5 flex items-center gap-2">
                      <div className="ks-bar h-1 flex-1">
                        <span
                          className={`ks-bar-fill ${
                            s.score <= 2 ? "ks-bar-bad" : s.score === 3 ? "ks-bar-warn" : "ks-bar-ok"
                          }`}
                          style={{ width: `${(s.score / 5) * 100}%` }}
                        />
                      </div>
                      <span className="shrink-0 text-[10px] text-mute">{s.label}</span>
                    </div>
                  )}
                </div>

                <div>
                  <label className="label" htmlFor="confirm-password">
                    Confirm new password
                  </label>
                  <input
                    id="confirm-password"
                    type="password"
                    className="input"
                    value={confirmPw}
                    onChange={(e) => setConfirmPw(e.target.value)}
                    required
                    minLength={10}
                    autoComplete="new-password"
                  />
                </div>

                {error && (
                  <p role="alert" className="flex items-start gap-1.5 text-[11.5px] text-bad">
                    <IconAlert size={12} className="mt-0.5 shrink-0" />
                    {error}
                  </p>
                )}

                <button type="submit" className="btn-primary w-full" disabled={busy}>
                  {busy ? "Saving…" : "Set new password"}
                </button>
              </form>
            </>
          )}

          {/* --------------------------------------------------------- done */}
          {phase === "done" && (
            <div className="text-center">
              <span className="mx-auto flex h-9 w-9 items-center justify-center rounded-full bg-[var(--ok-soft)] text-ok">
                <IconCheck size={16} />
              </span>
              <h1 className="mt-3 text-[17px] font-semibold tracking-tight">Password updated</h1>
              <p className="mt-1.5 text-[12.5px] text-dim">
                You are signed in with your new password. Taking you to your workspace…
              </p>
              <Link href="/dashboard" className="btn-primary mt-4 inline-flex">
                Open workspace
              </Link>
            </div>
          )}
        </div>
      </div>
    </main>
  );
}
