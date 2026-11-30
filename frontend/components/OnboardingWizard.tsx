"use client";

/**
 * The B2B onboarding wizard — three steps, real validation, no invented defaults.
 *
 * WHY A WIZARD AND NOT ONE LONG FORM
 * The fields divide into three questions a buyer can answer in sequence: who you are,
 * what organisation you are securing, and how you want to prove it. A single 12-field
 * form asks a stranger for their company registration details before they have seen the
 * product work, which is the point where signup forms are abandoned. Three short steps
 * with a visible progress indicator is the pattern every mature product in this category
 * uses, because it converts.
 *
 * WHAT IS REQUIRED AND WHY
 * Step 1: first name, last name, work email, job title, password. The name is required
 * because every later screen greets the user, and a product that says "Welcome, " is
 * visibly unfinished. Password strength is shown LIVE with the rules listed, because a
 * rejection after submit is the most common cause of signup abandonment.
 *
 * Step 2: legal company name, size, country, phone, and at least one target framework.
 * This is the minimum that makes the product useful: without a jurisdiction the legal
 * mappings are guesswork, and without a framework the workspace is empty. The phone is
 * optional because a customer without a mobile number should not be blocked.
 *
 * Step 3: confirmation. Nothing is collected here — it reports what was submitted and
 * offers the resend cooldown. Inventing a "we will email you" screen that hides whether
 * delivery actually worked is the kind of dishonesty this product must avoid.
 *
 * FRAMEWORKS COME FROM THE SERVER, NEVER A HARDCODED LIST
 * `signupFrameworks()` returns only curated frameworks whose ids resolve. The earlier
 * version hardcoded display names, so a customer selecting "SOC 2" sent `soc2` while the
 * catalogue calls it `soc2-tsc` — the selection was silently discarded.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { apiClient, ApiError } from "@/lib/api";
import type { RegisterPayload, SignupFramework } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import { BrandLogo } from "@/components/BrandLogo";
import { IconArrowRight, IconCheck, IconX } from "@/components/ui/Icons";

/* ─────────────────────────────────────────────────────── constants */

const JOB_TITLES = [
  "ciso", "cto", "security_lead", "compliance_manager", "dpo", "founder", "other",
] as const;

const COMPANY_SIZES = ["1-10", "11-50", "51-200", "201-1000", "1000+"] as const;

/** Countries with a dial code, so the phone field can build E.164 without a library. */
const COUNTRIES = [
  { code: "MA", name: "Morocco", dial: "+212" },
  { code: "FR", name: "France", dial: "+33" },
  { code: "ES", name: "Spain", dial: "+34" },
  { code: "GB", name: "United Kingdom", dial: "+44" },
  { code: "DE", name: "Germany", dial: "+49" },
  { code: "NL", name: "Netherlands", dial: "+31" },
  { code: "BE", name: "Belgium", dial: "+32" },
  { code: "CH", name: "Switzerland", dial: "+41" },
  { code: "IT", name: "Italy", dial: "+39" },
  { code: "PT", name: "Portugal", dial: "+351" },
  { code: "AE", name: "United Arab Emirates", dial: "+971" },
  { code: "SA", name: "Saudi Arabia", dial: "+966" },
  { code: "QA", name: "Qatar", dial: "+974" },
  { code: "EG", name: "Egypt", dial: "+20" },
  { code: "TN", name: "Tunisia", dial: "+216" },
  { code: "DZ", name: "Algeria", dial: "+213" },
  { code: "US", name: "United States", dial: "+1" },
  { code: "CA", name: "Canada", dial: "+1" },
] as const;

/** Password policy, mirrored from the backend and shown BEFORE submit. */
const PASSWORD_RULES = [
  { key: "len", test: (p: string) => p.length >= 10 },
  { key: "letter", test: (p: string) => /[a-zA-Z]/.test(p) },
  { key: "digit", test: (p: string) => /\d/.test(p) },
] as const;

function passwordScore(p: string): number {
  let s = 0;
  if (p.length >= 10) s += 1;
  if (p.length >= 14) s += 1;
  if (/[a-z]/.test(p) && /[A-Z]/.test(p)) s += 1;
  if (/\d/.test(p)) s += 1;
  if (/[^\w\s]/.test(p)) s += 1;
  return Math.min(s, 5);
}

/* ───────────────────────────────────────────────────────── the wizard */

type Step = 1 | 2 | 3;

export function OnboardingWizard() {
  const router = useRouter();
  const { t } = useI18n();

  const [step, setStep] = useState<Step>(1);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  // ── step 1: identity
  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [email, setEmail] = useState("");
  const [jobTitle, setJobTitle] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  // ── step 2: organisation
  const [tenantName, setTenantName] = useState("");
  const [tenantNameManuallyEdited, setTenantNameManuallyEdited] = useState(false);
  const [tenantNameTouched, setTenantNameTouched] = useState(false);
  const [legalNameTouched, setLegalNameTouched] = useState(false);
  const [legalName, setLegalName] = useState("");
  const [companySize, setCompanySize] = useState("");
  const [countryCode, setCountryCode] = useState("MA");
  const [dialCode, setDialCode] = useState("+212");
  const [phoneLocal, setPhoneLocal] = useState("");
  const [frameworks, setFrameworks] = useState<SignupFramework[]>([]);
  const [frameworkSelectionLimit, setFrameworkSelectionLimit] = useState(0);
  const [frameworksLoading, setFrameworksLoading] = useState(true);
  const [frameworksError, setFrameworksError] = useState("");
  const [picked, setPicked] = useState<string[]>([]);

  // ── step 3: outcome
  const [outcome, setOutcome] = useState<
    { email: string; delivered: boolean; message: string; verificationUrl: string | null } | null
  >(null);

  useEffect(() => {
    const controller = new AbortController();
    apiClient
      .signupFrameworks()
      .then((res) => {
        if (controller.signal.aborted) return;
        setFrameworks(res.frameworks || []);
        setFrameworkSelectionLimit(Math.max(0, Math.floor(res.selection_limit || 0)));
        setFrameworksLoading(false);
      })
      .catch(() => {
        if (controller.signal.aborted) return;
        setFrameworksError(t("ob.frameworksUnavailable"));
        setFrameworksLoading(false);
      });
    return () => controller.abort();
  }, [t]);

  const score = useMemo(() => passwordScore(password), [password]);
  const rulesOk = PASSWORD_RULES.every((r) => r.test(password));

  const step1Valid =
    firstName.trim().length > 0 &&
    lastName.trim().length > 0 &&
    /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) &&
    jobTitle.length > 0 &&
    rulesOk;

  const step2Valid =
    tenantName.trim().length >= 2 &&
    legalName.trim().length >= 2 &&
    companySize.length > 0 &&
    countryCode.length === 2 &&
    picked.length > 0 &&
    frameworkSelectionLimit > 0 &&
    picked.length <= frameworkSelectionLimit;

  const e164Phone = useMemo(() => {
    const digits = phoneLocal.replace(/\D/g, "").replace(/^0+/, "");
    if (!digits) return "";
    return dialCode + digits;
  }, [phoneLocal, dialCode]);

  const submit = useCallback(async () => {
    if (busy || !step1Valid || !step2Valid) return;
    setBusy(true);
    setError("");

    const payload: RegisterPayload = {
      tenant_name: tenantName.trim(),
      email: email.trim().toLowerCase(),
      password,
      first_name: firstName.trim(),
      last_name: lastName.trim(),
      job_title: jobTitle,
      legal_name: legalName.trim(),
      company_size: companySize as RegisterPayload["company_size"],
      country_code: countryCode,
      target_frameworks: picked,
    };
    // Only send a phone when one was typed. Sending "" would be a value the backend has
    // to special-case; omitting the field means "not provided".
    if (e164Phone) payload.phone = e164Phone;

    try {
      const res = await apiClient.register(payload);
      setOutcome({
        email: res.email,
        delivered: res.email_delivered,
        message: res.message,
        verificationUrl: res.verification_url || null,
      });
      setStep(3);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setError(t("ob.emailTaken"));
        setStep(1);
      } else if (err instanceof ApiError && err.status === 422) {
        // Field-level detail from FastAPI is more useful than a generic message.
        setError(err.message || t("ob.invalidInput"));
        setStep(2);
      } else if (err instanceof ApiError && err.status === 429) {
        setError(t("ob.throttled"));
      } else {
        setError(err instanceof Error ? err.message : t("ob.genericError"));
      }
    } finally {
      setBusy(false);
    }
  }, [
    busy, step1Valid, step2Valid, tenantName, email, password, firstName, lastName,
    jobTitle, legalName, companySize, countryCode, picked, e164Phone, t,
  ]);

  function toggleFramework(id: string) {
    if (picked.includes(id)) {
      setPicked((current) => current.filter((value) => value !== id));
      setError("");
      return;
    }
    // Match the server's trial entitlement before submit so the buyer never selects a
    // scope that registration will reject. The backend remains authoritative.
    if (frameworkSelectionLimit <= 0 || picked.length >= frameworkSelectionLimit) {
      setError(t("ob.frameworkSelectionLimit", { max: frameworkSelectionLimit }));
      return;
    }
    setPicked((current) => [...current, id]);
    setError("");
  }

  /* ───────────────────────────────────────────────────── render */

  return (
    <main className="ks-login flex min-h-screen bg-[var(--bg)]">
      <div className="mx-auto flex w-full max-w-[560px] flex-col justify-center px-6 py-12">
        <div className="mb-7 flex items-center justify-between">
          <Link href="/" aria-label="KratoSsec">
            <BrandLogo size={28} />
          </Link>
          <Link href="/login" className="text-[12px] text-dim hover:text-[var(--text)]">
            {t("ob.haveAccount")} <span className="font-medium text-[var(--accent-soft-text)]">{t("login.signIn")}</span>
          </Link>
        </div>

        {/* step indicator — a wizard without visible progress feels endless */}
        <ol className="mb-6 flex items-center gap-1.5" aria-label={t("ob.progress")}>
          {([1, 2, 3] as const).map((n) => (
            <li key={n} className="flex flex-1 items-center gap-1.5">
              <span
                aria-current={step === n ? "step" : undefined}
                className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-full border text-[10px] font-semibold tabular-nums ${
                  step > n
                    ? "border-[var(--ok)] bg-[var(--ok-soft)] text-[var(--ok)]"
                    : step === n
                      ? "border-[var(--accent)] bg-[var(--accent-tint)] text-[var(--accent-soft-text)]"
                      : "border-line text-mute"
                }`}
              >
                {step > n ? <IconCheck size={10} /> : n}
              </span>
              <span className={`truncate text-[11px] ${step === n ? "font-medium" : "text-mute"}`}>
                {n === 1 ? t("ob.stepIdentity") : n === 2 ? t("ob.stepOrg") : t("ob.stepVerify")}
              </span>
              {n < 3 && <span aria-hidden="true" className="mx-0.5 h-px flex-1 bg-[var(--line)]" />}
            </li>
          ))}
        </ol>

        {error && (
          <p role="alert" className="mb-4 rounded-[var(--radius-sm)] border border-[var(--bad-border)] bg-[var(--bad-soft)] px-3 py-2 text-[12px] text-[var(--bad)]">
            {error}
          </p>
        )}

        {/* ══════════════════════════ STEP 1 ══════════════════════════ */}
        {step === 1 && (
          <form
            onSubmit={(e) => { e.preventDefault(); if (step1Valid) setStep(2); }}
            className="space-y-3.5"
          >
            <div>
              <h1 className="text-[22px] font-semibold tracking-[-0.02em]">{t("ob.title1")}</h1>
              <p className="mt-1 text-[12.5px] text-dim">{t("ob.sub1")}</p>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label={t("ob.firstName")} required>
                <input className="input" value={firstName} onChange={(e) => setFirstName(e.target.value)}
                  autoComplete="given-name" required maxLength={80} />
              </Field>
              <Field label={t("ob.lastName")} required>
                <input className="input" value={lastName} onChange={(e) => setLastName(e.target.value)}
                  autoComplete="family-name" required maxLength={80} />
              </Field>
            </div>

            <Field label={t("ob.workEmail")} required hint={t("ob.workEmailHint")}>
              <input type="email" className="input" value={email} onChange={(e) => setEmail(e.target.value)}
                autoComplete="email" required inputMode="email" placeholder="you@company.com" />
            </Field>

            <Field label={t("ob.jobTitle")} required>
              <select className="input" value={jobTitle} onChange={(e) => setJobTitle(e.target.value)} required>
                <option value="">{t("ob.choose")}</option>
                {JOB_TITLES.map((j) => (
                  <option key={j} value={j}>{t(`ob.job.${j}`)}</option>
                ))}
              </select>
            </Field>

            <Field label={t("ob.password")} required>
              <div className="relative">
                <input type={showPassword ? "text" : "password"} className="input pe-16" value={password}
                  onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required minLength={10} />
                <button type="button" onClick={() => setShowPassword((v) => !v)}
                  className="absolute end-2 top-1/2 -translate-y-1/2 text-[10.5px] font-medium text-mute hover:text-[var(--text)]">
                  {showPassword ? t("ob.hide") : t("ob.show")}
                </button>
              </div>
            </Field>

            {/* strength + rules shown live, not after a failed submit */}
            <div aria-live="polite">
              <div className="flex gap-0.5" aria-hidden="true">
                {[0, 1, 2, 3, 4].map((i) => (
                  <span key={i} className={`h-1 flex-1 rounded-full ${
                    password.length === 0 ? "bg-[var(--line)]"
                    : i < score ? (score <= 2 ? "bg-[var(--bad)]" : score === 3 ? "bg-[var(--warn)]" : "bg-[var(--ok)]")
                    : "bg-[var(--line)]"
                  }`} />
                ))}
              </div>
              <ul className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1">
                {PASSWORD_RULES.map((r) => {
                  const ok = r.test(password);
                  return (
                    <li key={r.key} className={`flex items-center gap-1 text-[10.5px] ${ok ? "text-[var(--ok)]" : "text-mute"}`}>
                      {ok ? <IconCheck size={9} /> : <IconX size={9} />}
                      {t(`ob.pw.${r.key}`)}
                    </li>
                  );
                })}
              </ul>
            </div>

            <button type="submit" disabled={!step1Valid} className="btn-primary w-full justify-center disabled:opacity-50">
              {t("ob.continue")} <IconArrowRight size={13} />
            </button>
          </form>
        )}

        {/* ══════════════════════════ STEP 2 ══════════════════════════ */}
        {step === 2 && (
          <form onSubmit={(e) => { e.preventDefault(); void submit(); }} className="space-y-3.5">
            <div>
              <h1 className="text-[22px] font-semibold tracking-[-0.02em]">{t("ob.title2")}</h1>
              <p className="mt-1 text-[12.5px] text-dim">{t("ob.sub2")}</p>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <Field label={t("ob.companyName")} required hint={t("ob.companyNameHint")}>
                <input
                  className="input"
                  value={legalName}
                  onChange={(e) => {
                    const value = e.target.value;
                    setLegalName(value);
                    if (!tenantNameManuallyEdited) setTenantName(value);
                  }}
                  onBlur={() => setLegalNameTouched(true)}
                  aria-invalid={legalNameTouched && legalName.trim().length < 2}
                  required
                  minLength={2}
                  maxLength={255}
                  autoComplete="organization"
                />
                {legalNameTouched && legalName.trim().length < 2 && (
                  <span role="alert" className="mt-1 block text-[10.5px] text-[var(--bad)]">
                    {t("ob.legalNameInvalid")}
                  </span>
                )}
              </Field>
              <Field label={t("ob.workspaceName")} required hint={t("ob.workspaceNameHint")}>
                <input
                  className="input"
                  value={tenantName}
                  onChange={(e) => {
                    setTenantName(e.target.value);
                    setTenantNameManuallyEdited(true);
                  }}
                  onBlur={() => setTenantNameTouched(true)}
                  aria-invalid={tenantNameTouched && tenantName.trim().length < 2}
                  required
                  minLength={2}
                  maxLength={200}
                />
                {tenantNameTouched && tenantName.trim().length < 2 && (
                  <span role="alert" className="mt-1 block text-[10.5px] text-[var(--bad)]">
                    {t("ob.workspaceNameInvalid")}
                  </span>
                )}
              </Field>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label={t("ob.companySize")} required>
                <select className="input" value={companySize} onChange={(e) => setCompanySize(e.target.value)} required>
                  <option value="">{t("ob.choose")}</option>
                  {COMPANY_SIZES.map((s) => <option key={s} value={s}>{s} {t("ob.employees")}</option>)}
                </select>
              </Field>
              <Field label={t("ob.country")} required>
                <select className="input" value={countryCode} onChange={(e) => {
                  const c = COUNTRIES.find((x) => x.code === e.target.value);
                  setCountryCode(e.target.value);
                  if (c) setDialCode(c.dial);
                }} required>
                  {COUNTRIES.map((c) => <option key={c.code} value={c.code}>{c.name}</option>)}
                </select>
              </Field>
            </div>

            <Field label={t("ob.phone")} hint={t("ob.phoneHint")}>
              <div className="flex gap-1.5">
                <select className="input w-[110px] shrink-0" value={dialCode}
                  onChange={(e) => setDialCode(e.target.value)} aria-label={t("ob.dialCode")}>
                  {Array.from(new Set(COUNTRIES.map((c) => c.dial))).map((d) => (
                    <option key={d} value={d}>{d}</option>
                  ))}
                </select>
                <input className="input" value={phoneLocal} onChange={(e) => setPhoneLocal(e.target.value)}
                  inputMode="tel" autoComplete="tel-national" placeholder="612345678" />
              </div>
              {e164Phone && (
                <span className="mt-1 block font-mono text-[10px] text-mute">{e164Phone}</span>
              )}
            </Field>

            <fieldset>
              <legend className="mb-1.5 block text-[11px] font-medium">
                {t("ob.frameworks")} <span className="text-[var(--bad)]">*</span>
              </legend>
              <p className="mb-2 text-[10.5px] text-mute">{t("ob.frameworksHint")}</p>

              {frameworksLoading && (
                <div className="space-y-1.5">{[0, 1, 2].map((i) => <div key={i} className="shimmer h-8 rounded-[var(--radius-xs)]" />)}</div>
              )}
              {frameworksError && (
                <p className="rounded-[var(--radius-sm)] border border-[var(--warn-border)] bg-[var(--warn-soft)] px-2.5 py-2 text-[11px] text-[var(--warn)]">
                  {frameworksError}
                </p>
              )}
              {!frameworksLoading && !frameworksError && (
                <div className="max-h-[210px] overflow-y-auto rounded-[var(--radius-sm)] border border-line">
                  {frameworks.map((f) => {
                    const on = picked.includes(f.id);
                    const limitReached = !on && frameworkSelectionLimit > 0 && picked.length >= frameworkSelectionLimit;
                    return (
                      <label key={f.id}
                        className={`flex cursor-pointer items-start gap-2 border-b border-line-soft px-2.5 py-2 last:border-0 transition ${on ? "bg-[var(--accent-tint)]" : limitReached ? "cursor-not-allowed opacity-55" : "hover:bg-[var(--tint-3)]"}`}>
                        <input type="checkbox" className="mt-0.5 shrink-0" checked={on} disabled={limitReached} onChange={() => toggleFramework(f.id)} />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-[12px] font-medium">{f.name}</span>
                          <span className="mt-0.5 block text-[10px] text-mute">
                            {f.id} · {f.control_count} {t("ob.controls")}
                            {f.jurisdiction ? ` · ${f.jurisdiction}` : ""}
                          </span>
                        </span>
                      </label>
                    );
                  })}
                </div>
              )}
              {frameworkSelectionLimit > 0 && (
                <p className="mt-1.5 text-[10.5px] text-mute" aria-live="polite">
                  {t("ob.frameworkSelectionCount", { max: frameworkSelectionLimit, count: picked.length })}
                  {picked.length >= frameworkSelectionLimit && (
                    <span className="ms-1 text-[var(--warn)]">· {t("ob.frameworkSelectionLimit", { max: frameworkSelectionLimit })}</span>
                  )}
                </p>
              )}
            </fieldset>

            <div className="flex gap-2">
              <button type="button" onClick={() => setStep(1)} className="btn-ghost flex-1 justify-center">
                {t("ob.back")}
              </button>
              <button type="submit" disabled={!step2Valid || busy} className="btn-primary flex-[2] justify-center disabled:opacity-50">
                {busy ? t("ob.creating") : t("ob.createAccount")}
              </button>
            </div>
          </form>
        )}

        {/* ══════════════════════════ STEP 3 ══════════════════════════ */}
        {step === 3 && outcome && (
          <div className="space-y-4">
            <div className={`rounded-[var(--radius)] border px-4 py-3.5 ${
              outcome.delivered
                ? "border-[var(--ok-border)] bg-[var(--ok-soft)]"
                : "border-[var(--warn-border)] bg-[var(--warn-soft)]"
            }`}>
              <h1 className="flex items-center gap-2 text-[16px] font-semibold">
                {outcome.delivered ? <IconCheck size={15} className="text-[var(--ok)]" /> : <IconX size={15} className="text-[var(--warn)]" />}
                {t("ob.createdTitle")}
              </h1>
              <p className="mt-1.5 text-[12.5px] leading-relaxed text-dim">
                {outcome.verificationUrl
                  ? outcome.message
                  : outcome.delivered ? t("ob.checkInbox", { email: outcome.email }) : outcome.message}
              </p>
            </div>

            {outcome.verificationUrl && (
              <a
                href={outcome.verificationUrl}
                className="btn-primary w-full justify-center"
                rel="noreferrer"
              >
                {t("ob.devVerifyLink")} <IconArrowRight size={12} />
              </a>
            )}

            <p className="text-[11.5px] leading-relaxed text-mute">{t("ob.whyVerify")}</p>

            <ResendBlock email={outcome.email} />

            <Link href="/login" className="btn-ghost w-full justify-center">
              {t("ob.goSignIn")} <IconArrowRight size={12} />
            </Link>
          </div>
        )}
      </div>
    </main>
  );
}

export default OnboardingWizard;

/* ───────────────────────────────────────────────── subcomponents */

function Field({
  label, children, required, hint,
}: { label: string; children: React.ReactNode; required?: boolean; hint?: string }) {
  return (
    <label className="block">
      <span className="mb-1 block text-[11px] font-medium">
        {label}
        {required && <span className="text-[var(--bad)]"> *</span>}
      </span>
      {children}
      {hint && <span className="mt-1 block text-[10px] text-mute">{hint}</span>}
    </label>
  );
}

/**
 * Resend with a real cooldown.
 *
 * The timer is enforced client-side because the backend already rate-limits the endpoint;
 * this exists so the button shows why it is disabled rather than returning a 429 that
 * reads like an error. It counts from the moment the component mounts, which is the moment
 * the first email was sent.
 */
function ResendBlock({ email }: { email: string }) {
  const { t } = useI18n();
  const [seconds, setSeconds] = useState(60);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (seconds <= 0) return;
    const id = window.setTimeout(() => setSeconds((s) => s - 1), 1000);
    return () => window.clearTimeout(id);
  }, [seconds]);

  async function resend() {
    if (busy || seconds > 0) return;
    setBusy(true);
    setNote("");
    try {
      await apiClient.resendVerification(email);
      setNote(t("ob.resent"));
      setSeconds(60);
    } catch {
      setNote(t("ob.resendFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <button type="button" onClick={() => void resend()} disabled={seconds > 0 || busy}
        className="btn-ghost w-full justify-center disabled:opacity-50">
        {seconds > 0 ? t("ob.resendIn", { seconds }) : busy ? t("ob.sending") : t("ob.resend")}
      </button>
      {note && <p className="mt-1.5 text-center text-[11px] text-dim">{note}</p>}
    </div>
  );
}
