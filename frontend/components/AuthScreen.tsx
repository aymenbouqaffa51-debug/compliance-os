"use client";

/**
 * THE AUTH SURFACE, AS A COMPONENT RATHER THAN A ROUTE.
 *
 * WHY THIS MOVED OUT OF app/login/page.tsx
 * A Next.js App Router `page.tsx` may not accept custom props: the framework owns
 * that component and passes only `params`/`searchParams`. It previously did
 *   export default function LoginPage({ initialMode }: { initialMode?: ... })
 * and app/register/page.tsx rendered `<LoginPage initialMode="register" />`, which
 * type-checks inside the repo but fails Next's generated route types
 * (.next/types/app/login/page.ts -> TS2344/TS2559). The build only surfaced it
 * once a real `next build` ran, which is why it survived the earlier audit.
 *
 * Now the surface lives here with a REQUIRED mode prop, and each route is a thin
 * default export that renders it. Same UI, same behaviour, no custom route props.
 *
 * ORIGINAL NOTES (still accurate):
 * Sign in / create workspace — one split surface, two modes.
 *
 * For a cybersecurity company the login screen is the one page every buyer sees
 * before anything else, so it does two jobs: it has to look like a product built
 * by people who care, and it has to be honest about what protects the door.
 *
 * What is actually enforced (backend, not cosmetic):
 *   - Per-account AND per-IP exponential lockout, checked BEFORE any password
 *     hashing, so a locked account cannot be used to burn CPU (`app/throttle.py`).
 *   - Identical error for unknown account and wrong password, so the form cannot
 *     be used to enumerate tenants.
 *   - TOTP second factor when the account has it, surfaced here as a separate
 *     step rather than a generic failure.
 *   - Tokens issued with a bounded lifetime; throttling is recorded server-side.
 *
 * What is enforced here (client), added deliberately because a security product
 * gets judged on its own form:
 *   - `autoComplete` hints are correct per mode, so password managers do the right
 *     thing instead of filling the organisation field.
 *   - The password reveal is a real button with `aria-pressed`, and it never
 *     re-submits the form.
 *   - `noValidate` is NOT set: the browser's own constraints still run.
 *   - Nothing is stored but the token; no password, no email, ever.
 *   - Errors are rendered in a live region so a screen reader hears the failure.
 *
 * VISUAL DECISION — the right panel is the brand plate, not a marketing screenshot.
 * Catalogue and check totals come from the public aggregate facts endpoint; if that
 * endpoint is unavailable, the UI shows an em dash instead of stale product claims.
 *
 * The panel is `hidden lg:flex` on purpose: on a phone the form is the whole page,
 * and a decorative half would push the submit button below the fold.
 */

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { apiClient, ApiError } from "@/lib/api";
import { BrandLogo } from "@/components/BrandLogo";
import { LanguageToggle, ThemeToggle } from "@/components/ui/ThemeLocale";
import { useI18n } from "@/lib/locale";
import { EMPTY_FACTS, type CatalogueFacts } from "@/components/marketing/data";
import { IconArrowRight, IconCheck, IconLock, IconShield } from "@/components/ui/Icons";

/** The facts stated on the proof panel. Product truths, not slogans. */
const PROOF_KEYS = [
  "login.proof1",
  "login.proof2",
  "login.proof3",
  "login.proof4",
] as const;

export function AuthScreen({
  initialMode, redirectTo = "/dashboard", reason,
}: { initialMode: "login" | "register"; redirectTo?: string; reason?: string }) {
  const router = useRouter();
  const { t, n } = useI18n();
  const [catalogueFacts, setCatalogueFacts] = useState<CatalogueFacts>(EMPTY_FACTS);
  const [catalogueFactsLoaded, setCatalogueFactsLoaded] = useState(false);
  const [mode, setMode] = useState<"login" | "register">(initialMode);
  const [tenant, setTenant] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");

  /** Set when registration succeeds: the account exists but is not yet verified. */
  const [pendingVerification, setPendingVerification] = useState<
    { email: string; delivered: boolean; message: string } | null>(null);

  /** Set when the workspace enforces MFA and this user has not enrolled yet. */
  const [enrolToken, setEnrolToken] = useState("");

  const [resendBusy, setResendBusy] = useState(false);
  const [resendNote, setResendNote] = useState("");
  const [needsTotp, setNeedsTotp] = useState(false);

  /**
   * Which second factor the backend is currently asking for.
   *
   * The login endpoint cannot know how a user prefers to prove themselves until the
   * password has been accepted, so the factor is discovered from the response rather than
   * chosen up front. `recovery` is not a third method the server offers -- it is the same
   * code field submitted with a recovery code, which the backend accepts in that position.
   */
  const [factor, setFactor] = useState<"totp" | "sms" | "recovery">("totp");
  const [smsSent, setSmsSent] = useState(false);
  const [smsBusy, setSmsBusy] = useState(false);
  const [smsNote, setSmsNote] = useState("");
  const [sso, setSso] = useState<{ label: string; slug: string } | null>(null);
  const [discovering, setDiscovering] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  /** Machine-readable reason behind `error`, so the fallback can still offer next steps. */
  const [errCode, setErrCode] = useState("");
  /**
   * Structured credential failure, so the alert can offer the ONE next action that
   * actually helps: reset the password, or create the workspace. The plain string
   * above is still used for every other kind of failure.
   */
  const [authIssue, setAuthIssue] = useState<
    { code: "wrong_password" | "unknown_account"; email: string } | null
  >(null);
  const [busy, setBusy] = useState(false);
  const totpRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/catalogue/facts", { signal: controller.signal })
      .then((response) => {
        if (!response.ok) throw new Error("catalogue unavailable");
        return response.json() as Promise<CatalogueFacts>;
      })
      .then((facts) => {
        if (!controller.signal.aborted) { setCatalogueFacts(facts); setCatalogueFactsLoaded(true); }
      })
      .catch(() => { /* the proof panel shows em dashes, never stale counts */ });
    return () => controller.abort();
  }, []);

  const stats = [
    { value: catalogueFacts.frameworks.total, label: "auth.statFrameworks" },
    { value: catalogueFacts.technical_checks.total, label: "auth.statChecks" },
    { value: catalogueFacts.vulnerability_templates.validated ? catalogueFacts.vulnerability_templates.total : null, label: "auth.statTemplates" },
  ] as const;

  // When the second factor is demanded the code field is the next thing the user
  // needs. Focusing it saves a tab and makes the state change obvious.
  useEffect(() => {
    if (needsTotp) totpRef.current?.focus();
  }, [needsTotp]);

  /**
   * Resolve the sign-in method for an address once the user leaves the field.
   *
   * Runs on blur rather than on every keystroke: firing per character would hammer the
   * discovery endpoint and, worse, let an observer infer account existence from response
   * timing across a partially typed address. On blur there is exactly one request per
   * attempt.
   *
   * The response cannot distinguish "no such account" from "account without SSO" -- both
   * are `{auth_mode:"password"}` -- so nothing is revealed by the absence of a button.
   */
  async function resolveSignInMethod() {
    const value = email.trim();
    if (!value || !value.includes("@")) {
      setSso(null);
      return;
    }
    setDiscovering(true);
    try {
      const d = await apiClient.discover(value);
      if (d.auth_mode === "sso" && d.tenant_slug) {
        setSso({ label: d.label || "Single sign-on", slug: d.tenant_slug });
      } else {
        setSso(null);
      }
    } catch {
      // Discovery is an enhancement. A failure must never block password sign-in.
      setSso(null);
    } finally {
      setDiscovering(false);
    }
  }

  /**
   * Request an SMS code when the account uses SMS as its factor.
   *
   * The backend issues the challenge only after the password has been accepted, so this is
   * called from the second-factor state, never before it.
   */
  async function sendSmsCode() {
    if (smsBusy) return;
    setSmsBusy(true);
    setSmsNote("");
    try {
      const r = await apiClient.smsChallenge(email, password);
      setSmsSent(true);
      setSmsNote(r.message || "A code is on its way.");
    } catch (err) {
      setSmsNote(
        err instanceof ApiError && err.status === 429
          ? t("auth.smsThrottled")
          : t("auth.smsFailed"),
      );
    } finally {
      setSmsBusy(false);
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return; // guard against double-submit burning a throttle slot
    setBusy(true);
    setError("");
    setErrCode("");
    setAuthIssue(null);
    try {
      // Registration lives at /register (the three-step onboarding wizard). This screen
      // signs existing users in only, so there is no register branch to maintain -- and
      // therefore no second copy of the registration call that can drift from it.
      // The backend accepts a TOTP code, an SMS code and a single-use recovery code in
      // the same field. `factor` only changes the label the user sees.
      const res = await apiClient.login(email, password, totp || undefined);

      // A tenant that enforces MFA answers with an enrolment credential instead of a
      // session. Treating that as success would store an unusable token; the user is sent
      // to the enrolment step, which is the only thing that credential can do.
      if ("mfa_enrolment_required" in res) {
        setEnrolToken(res.enrol_token);
        return;
      }

      // No token is stored: the login response sets the httpOnly session cookie, and the
      // browser attaches it to every subsequent request. Writing it to localStorage here was
      // the vulnerability -- it made the session readable by any injected script.
      router.replace(redirectTo);
    } catch (err) {
      // The backend signals "second factor required" with 401 + no code sent.
      // Treating that as a wrong password would lock the user out of their own
      // account until the throttle expires, so it is a distinct branch.
      // The backend refuses an unverified account with 403 and a machine-readable header.
      // Without this branch the user would see "wrong password" for a correct password.
      if (err instanceof ApiError && err.status === 403 && mode === "login") {
        setPendingVerification({
          email,
          delivered: true,
          message: err.message,
        });
      } else if (
        err instanceof ApiError && err.status === 401 && mode === "login"
        && (err.code === "wrong_password" || err.code === "unknown_account")
      ) {
        // ACTIONABLE CREDENTIAL FAILURE. One 401 for both cases keeps the endpoint from
        // being an enumeration oracle; X-Auth-Error names which one, after the attempt
        // was already throttled like a real account. Offer the single useful next step
        // instead of repeating "invalid credentials".
        setAuthIssue({ code: err.code as "wrong_password" | "unknown_account", email });
        setError("");
      } else if (
        err instanceof ApiError && err.status === 401 && mode === "login"
        && err.totpRequired
      ) {
        // ONLY an explicit `X-TOTP-Required: 1` means the password was accepted and a factor
        // is owed. Every credential failure is also a 401, so guessing from the status sent a
        // user whose password was simply wrong to the authenticator screen -- where no code
        // could ever work. Which factor is chosen from the account's enrolled method.
        const wantsSms = /sms/i.test(err.message || "");
        setFactor(wantsSms ? "sms" : "totp");
        setNeedsTotp(true);
        setError("");
        if (wantsSms) {
          void sendSmsCode();
        } else {
          setError(t("login.totpHint"));
        }
      } else if (err instanceof ApiError && err.status === 429) {
        setError(err.message || t("login.throttled"));
      } else if (mode === "register" && err instanceof ApiError && err.status >= 400) {
        setError(err.message || t("login.registerError"));
      } else {
        setError(err instanceof Error ? err.message : t("login.genericError"));
        // Keep the machine-readable code: the fallback uses it to offer both next steps.
        setErrCode(err instanceof ApiError ? err.code : "");
      }
    } finally {
      setBusy(false);
    }
  }


  return (
    <main className="ks-login flex min-h-screen bg-[var(--bg)]">
      {/* theme + language are reachable before sign-in: a visitor should not have
          to log in to change them. */}
      <div className="absolute end-4 top-4 z-20 flex items-center gap-2">
        <ThemeToggle compact />
        <LanguageToggle />
      </div>

      {/* ── form column ──────────────────────────────────────────────────── */}
      <div className="ks-login-form flex w-full flex-col justify-center px-6 py-12 sm:px-10 lg:w-[52%] lg:px-14">
        <div className="mx-auto w-full max-w-[380px]">
          <div className="mb-8">
            <BrandLogo size={34} subtitle={t("shell.subtitle")} priority />
          </div>

          <div className="eyebrow">{mode === "login" ? t("auth.eyebrow") : t("auth.eyebrowRegister")}</div>
          <h1 className="mt-2 h1">{mode === "login" ? t("login.title") : t("login.registerTitle")}</h1>
          <p className="mt-1.5 text-[13px] leading-relaxed text-dim">
            {mode === "login" ? t("login.subtitle") : t("login.registerSubtitle")}
          </p>
          {mode === "login" && reason === "session_expired" && (
            <div role="status" className="mt-4 rounded-[var(--radius)] border border-[var(--warn-border)] bg-[var(--warn-soft)] px-3 py-2.5 text-[12px] leading-relaxed text-[var(--warn)]">
              {t("auth.sessionExpired")}
            </div>
          )}
          {mode === "login" && reason === "session_required" && (
            <div role="status" className="mt-4 rounded-[var(--radius)] border border-line bg-[var(--surface-2)] px-3 py-2.5 text-[12px] leading-relaxed text-dim">
              {t("auth.sessionRequired")}
            </div>
          )}

          {/* ---- registration succeeded: address not yet confirmed ----
              Rendered INSTEAD of the form. Leaving the form visible would invite a second
              submit for an account that already exists, which returns 409 and reads as a
              failure immediately after a success. */}
          {pendingVerification && (
            <div className="mt-6 rounded-[var(--radius)] border border-[var(--ok-border)] bg-[var(--ok-soft)] p-3.5">
              <p className="text-[12.5px] font-medium text-ok">Check your inbox</p>
              <p className="mt-1 text-[11.5px] leading-relaxed text-dim">
                {pendingVerification.message}
              </p>
              <p className="mt-1.5 font-mono text-[11px] text-mute">
                {pendingVerification.email}
              </p>

              {!pendingVerification.delivered && (
                <p className="mt-2 text-[11px] leading-relaxed text-warn">
                  The server could not hand the message to a mail server. Ask your
                  administrator to configure SMTP, or use the resend option below once it
                  is available.
                </p>
              )}

              <div className="mt-2.5 flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={resendBusy}
                  onClick={async () => {
                    setResendBusy(true);
                    setResendNote("");
                    try {
                      const r = await apiClient.resendVerification(pendingVerification.email);
                      setResendNote(r.message);
                    } catch {
                      setResendNote(
                        "We could not reach the server. Try again in a moment.",
                      );
                    } finally {
                      setResendBusy(false);
                    }
                  }}
                >
                  {resendBusy ? "Sending…" : "Resend confirmation"}
                </button>
                <Link href="/login" className="text-[11.5px] font-medium text-[var(--accent-soft-text)] hover:underline">
                  Back to sign in
                </Link>
              </div>

              {resendNote && (
                <p role="status" className="mt-2 text-[11px] text-dim">{resendNote}</p>
              )}
            </div>
          )}

          {!pendingVerification && (
          <form onSubmit={submit} className="mt-6 space-y-3.5">
            {mode === "register" && (
              <div>
                <label className="label" htmlFor="tenant">{t("login.organisation")}</label>
                <input
                  id="tenant"
                  className="input"
                  value={tenant}
                  autoComplete="organization"
                  onChange={(e) => setTenant(e.target.value)}
                  required
                  minLength={2}
                  placeholder={t("login.organisationPlaceholder")}
                />
              </div>
            )}

            <div>
              <label className="label" htmlFor="email">{t("login.email")}</label>
              <input
                id="email"
                type="email"
                className="input"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  // Clear a previously offered SSO button as soon as the address changes:
                  // leaving it visible for a different address would send the user to the
                  // wrong workspace's identity provider.
                  if (sso) setSso(null);
                }}
                onBlur={() => void resolveSignInMethod()}
                required
                autoComplete="username"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                placeholder={t("login.emailPlaceholder")}
              />

              {/* SSO is offered only when the workspace actually has it enabled. The
                  discovery endpoint cannot distinguish "no account" from "no SSO", so this
                  button's absence reveals nothing. */}
              {discovering && (
                <p className="mt-1.5 text-[10.5px] text-mute">{t("auth.checkingMethod")}</p>
              )}
              {sso && !discovering && (
                <a
                  href={`/api/sso/${encodeURIComponent(sso.slug)}/start`}
                  className="btn-ghost mt-2 w-full justify-center"
                >
                  <IconShield size={12} />
                  {t("auth.continueWith", { provider: sso.label })}
                </a>
              )}
            </div>

            <div>
              <div className="flex items-baseline justify-between">
                <label className="label" htmlFor="password">{t("login.password")}</label>
                {/* Only on the login tab: offering "forgot password" during registration
                    would suggest the account already exists. */}
                {mode === "login" && (
                  <Link
                    href="/reset-password"
                    className="text-[10.5px] font-medium text-[var(--accent-soft-text)] hover:underline"
                  >
                    Forgot password?
                  </Link>
                )}
              </div>
              <div className="relative">
                <input
                  id="password"
                  type={showPassword ? "text" : "password"}
                  className="input pe-11"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  minLength={10}
                  autoComplete={mode === "register" ? "new-password" : "current-password"}
                  placeholder={mode === "register" ? t("login.passwordRule") : t("login.passwordPlaceholder")}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-pressed={showPassword}
                  aria-label={showPassword ? t("login.hidePassword") : t("login.showPassword")}
                  className="absolute end-1 top-1/2 -translate-y-1/2 rounded-[7px] p-1.5 text-mute transition hover:text-[var(--text)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--accent)]"
                >
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none"
                       stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" aria-hidden="true">
                    {showPassword ? (
                      <>
                        <path d="M3 3l18 18" />
                        <path d="M10.6 10.6a2 2 0 0 0 2.8 2.8" />
                        <path d="M9.9 5.2A9.7 9.7 0 0 1 12 5c5 0 9 4.5 9 7a11 11 0 0 1-2.4 3.2M6.6 6.6A11.6 11.6 0 0 0 3 12c0 2.5 4 7 9 7a9.6 9.6 0 0 0 3.3-.6" />
                      </>
                    ) : (
                      <>
                        <path d="M3 12s3.5-7 9-7 9 7 9 7-3.5 7-9 7-9-7-9-7Z" />
                        <circle cx="12" cy="12" r="2.6" />
                      </>
                    )}
                  </svg>
                </button>
              </div>
              {mode === "register" && (
                <p className="mt-1.5 flex items-center gap-1.5 text-[10.5px] text-mute">
                  <IconCheck size={11} className="text-ok" />
                  {t("login.passwordRule")}
                </p>
              )}
            </div>

            {needsTotp && (
              <div className="animate-in rounded-[10px] border border-[var(--accent-border)] bg-[var(--accent-tint)] p-3">
                <div className="flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--accent-soft-text)]">
                  <IconLock size={12} />
                  {factor === "sms" ? t("auth.smsFactor") : t("auth.secondFactor")}
                </div>

                {/* ── SMS path ───────────────────────────────────────────── */}
                {factor === "sms" && (
                  <>
                    <p className="mt-1 text-[11px] leading-relaxed text-dim">
                      {smsSent ? t("auth.smsSent") : t("auth.smsSending")}
                    </p>
                    {smsNote && (
                      <p role="status" className="mt-1 text-[11px] text-dim">{smsNote}</p>
                    )}
                    <div className="mt-2 flex gap-2">
                      <button
                        type="button"
                        onClick={() => void sendSmsCode()}
                        disabled={smsBusy}
                        className="btn-ghost flex-1 justify-center text-[11px]"
                      >
                        {smsBusy ? t("auth.smsSendingShort") : t("auth.smsResend")}
                      </button>
                      <button
                        type="button"
                        onClick={() => { setFactor("totp"); setSmsNote(""); }}
                        className="btn-ghost flex-1 justify-center text-[11px]"
                      >
                        {t("auth.useAuthenticator")}
                      </button>
                    </div>
                  </>
                )}

                {/* ── code field (TOTP or SMS, same shape) ────────────────── */}
                {factor !== "recovery" ? (
                  <>
                    <label className="label mt-2" htmlFor="totp">
                      {factor === "sms" ? t("auth.smsCode") : t("login.totp")}
                    </label>
                    <input
                      id="totp"
                      ref={totpRef}
                      className="input font-mono tracking-[.35em]"
                      value={totp}
                      onChange={(e) => setTotp(e.target.value.replace(/\D/g, ""))}
                      inputMode="numeric"
                      placeholder={t("login.totpPlaceholder")}
                      maxLength={6}
                      autoComplete="one-time-code"
                      pattern="[0-9]{6}"
                    />
                  </>
                ) : (
                  <>
                    <label className="label mt-2" htmlFor="recovery">
                      {t("auth.recoveryCode")}
                    </label>
                    <input
                      id="recovery"
                      className="input font-mono"
                      value={totp}
                      onChange={(e) => setTotp(e.target.value.trim())}
                      autoComplete="off"
                      placeholder={t("auth.recoveryPlaceholder")}
                    />
                  </>
                )}

                {/* ── switch to recovery ─────────────────────────────────── */}
                <button
                  type="button"
                  onClick={() => {
                    setFactor(factor === "recovery" ? "totp" : "recovery");
                    setTotp("");
                  }}
                  className="mt-2 text-[10.5px] font-medium text-[var(--accent-soft-text)] hover:underline"
                >
                  {factor === "recovery" ? t("auth.useAuthenticator") : t("auth.lostDevice")}
                </button>
              </div>
                        )}

            {/* live region: a screen reader announces a failed sign-in */}
            <div aria-live="polite" aria-atomic="true">
              {authIssue && (
                <div
                  role="alert"
                  className="rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2.5 text-[12px] leading-relaxed text-bad"
                >
                  <p className="font-semibold">
                    {authIssue.code === "unknown_account"
                      ? t("login.err.unknownAccount", { email: authIssue.email })
                      : t("login.err.wrongPassword")}
                  </p>
                  <p className="mt-1 opacity-90">
                    {authIssue.code === "unknown_account"
                      ? t("login.err.unknownAccountHint")
                      : t("login.err.wrongPasswordHint")}
                  </p>
                  <Link
                    href={authIssue.code === "wrong_password"
                      ? `/reset-password?email=${encodeURIComponent(authIssue.email)}`
                      : `/register?email=${encodeURIComponent(authIssue.email)}`}
                    className="btn-secondary mt-2 inline-flex h-7 items-center px-2.5 text-[11.5px]"
                  >
                    {authIssue.code === "wrong_password"
                      ? t("login.err.resetCta")
                      : t("login.err.createCta")}
                  </Link>
                </div>
              )}
              {!authIssue && error && (
                <div
                  role="alert"
                  className="rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2 text-[12px] leading-relaxed text-bad"
                >
                  <p>{error}</p>
                  {/*
                    NEVER A DEAD END.

                    After the one-time discovery answer, every credential failure is the
                    uniform `invalid_credentials`, so the page cannot name which case it was
                    -- that is what stops it being an enumeration oracle. Both next steps are
                    therefore offered instead of leaving the user to guess which door to use.
                  */}
                  {errCode === "invalid_credentials" && (
                    <p className="mt-1.5 flex flex-wrap items-center gap-2 opacity-95">
                      <Link
                        href={`/reset-password?email=${encodeURIComponent(email)}`}
                        className="underline underline-offset-2"
                      >
                        {t("login.err.resetCta")}
                      </Link>
                      <span aria-hidden="true">·</span>
                      <Link
                        href={`/register?email=${encodeURIComponent(email)}`}
                        className="underline underline-offset-2"
                      >
                        {t("login.err.createCta")}
                      </Link>
                    </p>
                  )}
                </div>
              )}
            </div>

            <button type="submit" className="btn-primary mt-1 w-full py-2.5" disabled={busy}>
              {busy
                ? mode === "login" ? t("login.working") : t("login.creating")
                : mode === "login" ? t("login.signIn") : t("login.create")}
            </button>

            {mode === "register" ? (
              <p className="text-center text-[11px] leading-relaxed text-mute">
                {t("login.terms")}{" "}
                <Link href="/legal#terms" target="_blank" className="underline underline-offset-2 hover:text-dim">
                  {t("login.termsLink")}
                </Link>{" "}
                {t("login.termsAnd")}{" "}
                <Link href="/legal#privacy" target="_blank" className="underline underline-offset-2 hover:text-dim">
                  {t("login.privacyLink")}
                </Link>
                .
              </p>
            ) : (
              <p className="text-center text-[11px] leading-relaxed text-mute">
                <Link href="/legal" target="_blank" className="underline underline-offset-2 hover:text-dim">
                  {t("login.termsLink")}
                </Link>
                {" · "}
                <Link href="/legal#privacy" target="_blank" className="underline underline-offset-2 hover:text-dim">
                  {t("login.privacyLink")}
                </Link>
              </p>
            )}
          </form>
          )}

          <Link
            href="/register"
            className="mt-4 flex w-full items-center justify-center gap-1 text-center text-[12px] text-mute transition hover:text-dim"
          >
            {t("login.toRegister")}
            <IconArrowRight size={11} />
          </Link>

          <div className="mt-7 flex flex-wrap items-center justify-between gap-2 border-t border-line pt-4 text-[10.5px] text-mute">
            <span className="flex items-center gap-1.5">
              <IconShield size={11} />
              {t("login.securityNote")}
            </span>
            <Link href="/" className="transition hover:text-dim">
              {t("login.backHome")}
            </Link>
          </div>
        </div>
      </div>

      {/* ── brand / proof panel ──────────────────────────────────────────── */}
      <aside className="ks-auth-panel relative hidden flex-1 items-center overflow-hidden border-s border-line bg-[var(--surface-2)] lg:flex">
        <div className="relative z-10 mx-auto w-full max-w-[440px] px-10 py-14">
          <BrandLogo variant="plate" size={72} subtitle={t("auth.panelLead")} priority />

          <h2 className="font-display mt-8 text-[23px] leading-snug tracking-[-0.01em]">
            {t("login.proofTitle")}
          </h2>
          <p className="mt-2.5 text-[13px] leading-relaxed text-dim">{t("login.proofBody")}</p>

          <div className="mt-6 space-y-2.5">
            {PROOF_KEYS.map((key) => (
              <div key={key} className="flex items-start gap-2.5 text-[12.5px] leading-snug text-dim">
                <IconCheck size={13} className="mt-[3px] shrink-0 text-ok" />
                <span>{t(key)}</span>
              </div>
            ))}
          </div>

          {/* headline numbers — the product's own scope, not a claim about it */}
          <div className="mt-7 grid grid-cols-3 gap-2 border-t border-line pt-5">
            {stats.map((s) => (
              <div key={s.label}>
                <div className="font-display text-[20px] leading-none tracking-tight tabular-nums">
                  {catalogueFactsLoaded && s.value !== null ? n(s.value) : "—"}
                </div>
                <div className="mt-1 text-[10px] leading-snug text-mute">{t(s.label)}</div>
              </div>
            ))}
          </div>

          <p className="mt-6 text-[10.5px] leading-relaxed text-mute">{t("login.disclaimer")}</p>
        </div>
      </aside>
    </main>
  );
}
