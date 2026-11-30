"use client";

/**
 * "Request audit package / NDA" — the public page's one interactive control.
 *
 * WHY THIS IS A CLIENT COMPONENT
 * The public trust page is a server component: it renders for a crawler, for a
 * buyer with JavaScript disabled, and with no spinner over a public page. A form
 * that POSTs cannot be server-rendered, so it lives here and is imported by the
 * page. Everything else on the page stays on the server.
 *
 * NO AUTHENTICATION, DELIBERATELY
 * `trustRequestApi.submit` calls `api()`, which attaches a bearer token only when
 * one exists in localStorage. A stranger viewing this page has no token, so the
 * request goes out bare — exactly what `POST /api/public/trust/{slug}/requests`
 * expects. If a signed-in workspace member happens to open their own public page,
 * the extra header is harmless: the endpoint ignores it.
 *
 * FOUR STATES, EACH RENDERED HONESTLY
 *   idle     the CTA
 *   form     name, email, optional company, kind, optional message
 *   sending  button disabled, label changes, form still readable
 *   sent     the receipt (the request id) and a plain statement of what happens next
 *   failed   says nothing was submitted, because "we could not reach the server"
 *            and "your request was lost" are different facts and only one is true
 *
 * A refusal from the server keeps the form filled in, so a buyer does not retype
 * their message to find out the endpoint was down. That is the whole reason the
 * error state re-opens the form instead of replacing it.
 *
 * A11y: the modal is the shared `Modal`, which owns focus-in, focus-return,
 * Escape, the scroll lock, the trap and `aria-labelledby`. Field errors are
 * inline (they belong to a field); the outcome is in the dialog body so it is
 * announced in the same place the buyer is looking.
 */

import { useCallback, useId, useRef, useState } from "react";
import { Modal } from "@/components/ui/Drawer";
import { useI18n } from "@/lib/locale";
import {
  TRUST_REQUEST_KINDS,
  trustRequestApi,
  type TrustRequestKind,
  type TrustRequestReceipt,
} from "@/lib/api";
import { IconAlert, IconCheck, IconSend } from "@/components/ui/Icons";

type Phase = "idle" | "sending" | "sent" | "failed";

/** Kind -> message key, so an unknown enum from the server still renders. */
const KIND_KEY: Record<string, string> = {
  audit_package: "pub.req.kind.audit_package",
  nda: "pub.req.kind.nda",
  questionnaire: "pub.req.kind.questionnaire",
};

export function RequestAccess({
  slug,
  contactEmail,
  kinds,
  label,
}: {
  /** The public slug the request endpoints are addressed by. */
  slug: string;
  /** Fallback channel when no request kinds are open. */
  contactEmail: string;
  /** Kinds the server reported for this page. Empty = no channel open. */
  kinds: TrustRequestKind[];
  /** CTA label, already translated by the caller or left to `pub.req.cta`. */
  label?: string;
}) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const [phase, setPhase] = useState<Phase>("idle");
  const [receipt, setReceipt] = useState<TrustRequestReceipt | null>(null);
  const [formError, setFormError] = useState("");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [company, setCompany] = useState("");
  const [kind, setKind] = useState<TrustRequestKind>(
    kinds[0] ?? TRUST_REQUEST_KINDS[0],
  );
  const [message, setMessage] = useState("");
  const nameRef = useRef<HTMLInputElement | null>(null);
  /* Two instances of this control can live on one public page (the hero CTA and
     the NDA section). A hardcoded form id would then be duplicated in the DOM the
     moment both dialogs were open, and the footer's submit button would post the
     wrong form, so the id is per instance. */
  const formId = `pub-trust-request-${useId().replace(/[^a-zA-Z0-9]/g, "")}`;

  /**
   * Stable identity, and that is not cosmetic: `Modal`'s dialog effect depends on
   * `onClose`, so an inline arrow would re-run focus-in on every keystroke and
   * yank the caret back to the first field while the buyer was typing their
   * message. `useCallback` keeps the effect from re-firing mid-form.
   */
  const close = useCallback(() => setOpen(false), []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const trimmedName = name.trim();
    const trimmedEmail = email.trim();
    if (trimmedName.length < 2) { setFormError(t("pub.req.nameRequired")); return; }
    /* Deliberately loose: the server validates properly, and a stricter regex
       here would reject legitimate addresses and blame the buyer for it. */
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setFormError(t("pub.req.emailRequired"));
      return;
    }
    setFormError("");
    setPhase("sending");
    try {
      const result = await trustRequestApi.submit(slug, {
        requester_name: trimmedName,
        requester_email: trimmedEmail,
        requester_company: company.trim() || undefined,
        request_kind: kind,
        message: message.trim() || undefined,
      });
      setReceipt(result);
      setPhase("sent");
    } catch {
      /* No token, no retry loop: the buyer is told the truth and keeps their
         text, so pressing Send again is one click and nothing is lost. */
      setPhase("failed");
    }
  }

  if (kinds.length === 0) {
    return (
      <div className="min-w-0">
        <p className="text-[12px] leading-relaxed text-mute">{t("pub.req.noKinds")}</p>
        {contactEmail && (
          <a href={`mailto:${contactEmail}`} className="btn-ghost mt-2 font-mono text-[12px]">
            {contactEmail}
          </a>
        )}
      </div>
    );
  }

  return (
    <>
      <button type="button" className="btn-primary" onClick={() => setOpen(true)}>
        {label || t("pub.req.cta")}
      </button>

      <Modal
        open={open}
        onClose={close}
        title={t("pub.req.title")}
        width="520px"
        initialFocusRef={nameRef}
        footer={
          phase === "sent" ? (
            <button type="button" className="btn-primary" onClick={close}>
              {t("pub.req.close")}
            </button>
          ) : (
            <>
              <button
                type="submit"
                form={formId}
                className="btn-primary"
                disabled={phase === "sending"}
              >
                <IconSend size={13} />
                {phase === "sending" ? t("pub.req.submitting") : t("pub.req.submit")}
              </button>
              <button type="button" className="btn-ghost" onClick={close}>
                {t("pub.req.close")}
              </button>
            </>
          )
        }
      >
        {phase === "sent" ? (
          <div className="py-2">
            <div className="flex items-start gap-2.5">
              <span
                aria-hidden="true"
                className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[var(--ok-soft)] text-ok"
              >
                <IconCheck size={15} />
              </span>
              <div className="min-w-0">
                <p className="text-[14px] font-semibold text-[var(--text)]">
                  {t("pub.req.successTitle")}
                </p>
                <p className="mt-1 text-[12.5px] leading-relaxed text-dim">
                  {t("pub.req.successBody")}
                </p>
                {receipt?.id && (
                  <p className="mt-2.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[10.5px] text-mute">
                    <span>{t("pub.req.kind")}:</span>
                    <span className="pill border-line bg-tint-4 text-dim">
                      {t(KIND_KEY[kind] ?? kind)}
                    </span>
                    <span className="font-mono text-[10px] text-mute" title={receipt.id}>
                      {receipt.id.slice(0, 8)}
                    </span>
                  </p>
                )}
              </div>
            </div>
          </div>
        ) : (
          <form id={formId} onSubmit={submit} className="space-y-3">
            <p className="text-[12px] leading-relaxed text-dim">{t("pub.req.body")}</p>

            {phase === "failed" && (
              <div
                role="alert"
                className="rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2"
              >
                <p className="flex items-start gap-2 text-[12px] font-medium text-bad">
                  <IconAlert size={13} className="mt-0.5 shrink-0" />
                  <span>{t("pub.req.errorTitle")}</span>
                </p>
                <p className="mt-0.5 ps-5 text-[11.5px] leading-relaxed text-bad">
                  {t("pub.req.errorBody")}
                </p>
              </div>
            )}

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="label" htmlFor="pub-req-name">
                  {t("pub.req.name")}
                </label>
                <input
                  id="pub-req-name"
                  ref={nameRef}
                  className="input"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  autoComplete="name"
                  required
                />
              </div>
              <div>
                <label className="label" htmlFor="pub-req-email">
                  {t("pub.req.email")}
                </label>
                <input
                  id="pub-req-email"
                  type="email"
                  className="input"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  autoComplete="email"
                  required
                />
              </div>
            </div>

            <div>
              <label className="label" htmlFor="pub-req-company">
                {t("pub.req.company")}{" "}
                <span className="text-mute">({t("pub.req.optional")})</span>
              </label>
              <input
                id="pub-req-company"
                className="input"
                value={company}
                onChange={(e) => setCompany(e.target.value)}
                autoComplete="organization"
              />
            </div>

            <div>
              <label className="label" htmlFor="pub-req-kind">
                {t("pub.req.kind")}
              </label>
              <select
                id="pub-req-kind"
                className="input"
                value={kind}
                onChange={(e) => setKind(e.target.value as TrustRequestKind)}
              >
                {kinds.map((k) => (
                  <option key={k} value={k}>
                    {t(KIND_KEY[k] ?? k)}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="label" htmlFor="pub-req-message">
                {t("pub.req.message")}{" "}
                <span className="text-mute">({t("pub.req.optional")})</span>
              </label>
              <textarea
                id="pub-req-message"
                className="input min-h-[84px] resize-y text-[12.5px]"
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder={t("pub.req.messagePlaceholder")}
              />
            </div>

            {formError && (
              <p role="alert" className="text-[11.5px] text-bad">
                {formError}
              </p>
            )}
          </form>
        )}
      </Modal>
    </>
  );
}
