"use client";

/**
 * Two-factor enrolment, in place.
 *
 * WHY THIS LIVES IN THE ACCOUNT PANEL
 * The panel already showed "Two-factor: Not enrolled" as a status with a link to
 * another screen. That is a dead end for the one action a security review asks about
 * first, and it is the wrong shape for a Moroccan buyer who has just been told by a
 * bank that MFA is mandatory. Enrolment is three steps and takes fifteen seconds, so
 * it belongs where the status is shown.
 *
 * THE THREE STEPS, AND WHY THEY CANNOT BE COLLAPSED
 *   1. /totp/setup   mints a secret and leaves the factor DISABLED.
 *   2. user scans it into their authenticator (otpauth:// URI, encoded client-side).
 *   3. /totp/verify  proves the secret, enables the factor, issues recovery codes.
 * Collapsing 1 and 3 would enable a factor nobody has proven, which locks the user
 * out of their own account on the next sign-in.
 *
 * THE QR CODE IS A DATA URI, SO NOTHING LEAVES THE BROWSER.
 * The otpauth:// URI contains the shared secret. Rendering it through a third-party
 * image service would hand a second-factor secret to a third party in a query string;
 * it is drawn locally instead. The secret is also shown as text for a phone that
 * cannot scan, and the URI is offered for manual entry.
 */

import { useCallback, useMemo, useRef, useState } from "react";
import { apiClient, ApiError } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import { totpQrDataUri } from "@/lib/qr";

const STEP_IDLE = 0, STEP_SCAN = 1, STEP_CODES = 2;

export function MfaPanel({
  enabled, onDone,
}: {
  enabled: boolean;
  onDone: (enabled: boolean) => void;
}) {
  const { t } = useI18n();
  const [step, setStep] = useState<number>(STEP_IDLE);
  const [secret, setSecret] = useState("");
  const [uri, setUri] = useState("");
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [codes, setCodes] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const codeRef = useRef<HTMLInputElement>(null);

  const qr = useMemo(() => (uri ? totpQrDataUri(uri) : ""), [uri]);

  const begin = useCallback(async () => {
    setBusy(true); setErr("");
    try {
      // A re-enrolment (factor already on) must prove the CURRENT factor first,
      // otherwise a stolen session could install an attacker's authenticator on an
      // account that still claims MFA is enabled.
      const proof = enabled ? { password, code } : undefined;
      const res = await apiClient.totpSetup(proof);
      setSecret(res.secret); setUri(res.uri); setStep(STEP_SCAN);
      setTimeout(() => codeRef.current?.focus(), 50);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : t("mfa.err.start"));
    } finally { setBusy(false); }
  }, [enabled, password, code, t]);

  const confirm = useCallback(async () => {
    setBusy(true); setErr("");
    try {
      const res = await apiClient.totpVerify(code.replace(/\D/g, ""));
      setCodes(res.recovery_codes || []);
      setStep(STEP_CODES);
      onDone(true);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : t("mfa.err.code"));
    } finally { setBusy(false); }
  }, [code, onDone, t]);

  if (step === STEP_CODES) {
    return (
      <div className="rounded-[var(--radius)] border border-line-soft p-3">
        <p className="text-[12px] font-semibold text-[var(--ok)]">{t("mfa.on")}</p>
        <p className="mt-1 text-[11.5px] leading-relaxed text-dim">{t("mfa.codesNote")}</p>
        <ul className="mt-2 grid grid-cols-2 gap-1.5 font-mono text-[12px] tabular-nums sm:grid-cols-3">
          {codes.map((c) => (
            <li key={c} className="rounded border border-line-soft bg-[var(--tint-3)] px-2 py-1 text-center">{c}</li>
          ))}
        </ul>
        <div className="mt-2 flex gap-2">
          <button
            type="button"
            onClick={() => { void navigator.clipboard?.writeText(codes.join("\n")); }}
            className="btn-secondary h-7 px-2.5 text-[11.5px]"
          >{t("mfa.copy")}</button>
          <button type="button" onClick={() => setStep(STEP_IDLE)} className="btn-ghost h-7 px-2.5 text-[11.5px]">
            {t("mfa.done")}
          </button>
        </div>
      </div>
    );
  }

  if (step === STEP_SCAN) {
    return (
      <div className="rounded-[var(--radius)] border border-line-soft p-3">
        <p className="text-[12px] font-semibold">{t("mfa.scan")}</p>
        <div className="mt-2 flex flex-wrap items-start gap-3">
          {qr && (
            /* eslint-disable-next-line @next/next/no-img-element */
            <img src={qr} alt={t("mfa.qrAlt")} width={132} height={132}
              className="rounded border border-line-soft bg-white p-1" />
          )}
          <div className="min-w-0 flex-1">
            <p className="text-[10px] uppercase tracking-wider text-mute">{t("mfa.manual")}</p>
            <code className="mt-1 block break-all rounded border border-line-soft bg-[var(--tint-3)] px-2 py-1 font-mono text-[11.5px]">
              {secret}
            </code>
            <label htmlFor="mfa-code" className="mt-2 block text-[10px] uppercase tracking-wider text-mute">
              {t("mfa.codeLabel")}
            </label>
            <input
              id="mfa-code" ref={codeRef} value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
              inputMode="numeric" maxLength={6} autoComplete="one-time-code"
              placeholder="123456"
              className="input mt-1 h-9 w-32 font-mono text-[15px] tracking-[.3em]"
            />
            <div className="mt-2 flex gap-2">
              <button type="button" onClick={() => void confirm()}
                disabled={busy || code.length !== 6}
                className="btn-primary h-7 px-3 text-[11.5px] disabled:opacity-50">
                {busy ? t("mfa.verifying") : t("mfa.verify")}
              </button>
              <button type="button" onClick={() => { setStep(STEP_IDLE); setCode(""); }}
                className="btn-ghost h-7 px-2.5 text-[11.5px]">{t("mfa.cancel")}</button>
            </div>
          </div>
        </div>
        {err && <p role="alert" className="mt-2 text-[11.5px] text-[var(--bad)]">{err}</p>}
      </div>
    );
  }

  return (
    <div className="rounded-[var(--radius)] border border-line-soft p-3">
      <p className="text-[11.5px] leading-relaxed text-dim">{t("mfa.pitch")}</p>
      {enabled && (
        <div className="mt-2 grid gap-2 sm:grid-cols-2">
          <div>
            <label htmlFor="mfa-pw" className="text-[10px] uppercase tracking-wider text-mute">
              {t("mfa.currentPassword")}
            </label>
            <input id="mfa-pw" type="password" value={password}
              onChange={(e) => setPassword(e.target.value)} autoComplete="current-password"
              className="input mt-1 h-8 w-full text-[12px]" />
          </div>
          <div>
            <label htmlFor="mfa-cur" className="text-[10px] uppercase tracking-wider text-mute">
              {t("mfa.currentCode")}
            </label>
            <input id="mfa-cur" value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
              inputMode="numeric" maxLength={6} autoComplete="one-time-code"
              className="input mt-1 h-8 w-full font-mono text-[12px] tracking-[.25em]" />
          </div>
        </div>
      )}
      <button type="button" onClick={() => void begin()} disabled={busy}
        className="btn-primary mt-2 h-7 px-3 text-[11.5px] disabled:opacity-50">
        {busy ? t("mfa.starting") : enabled ? t("mfa.reEnrol") : t("mfa.enrol")}
      </button>
      {err && <p role="alert" className="mt-2 text-[11.5px] text-[var(--bad)]">{err}</p>}
    </div>
  );
}
