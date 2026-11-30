"use client";

/**
 * Legal & Trust — company details, privacy, terms, security posture.
 *
 * THE ACCURACY GUARDRAILS ARE THE POINT OF THIS PAGE, not decoration. Three
 * statements must survive every edit, in both languages, with their meaning
 * intact and neither strengthened nor weakened:
 *
 *   1. The product performs readiness assessment and evidence automation. It is
 *      NOT a certification, NOT an audit engagement, and NOT legal advice.
 *      (`legal.guardrail`, rendered in the Terms section and in the page footer.)
 *   2. It issues no certificates: those come from accredited certification bodies
 *      acting on their own audit. A readiness band is a self-assessment, and
 *      saying otherwise would be a misrepresentation a buyer could rely on.
 *   3. Under Law 05-20 art. 49 the product does not provide cybersecurity
 *      services as a regulated service qualified by DGSSI, and does not perform
 *      sensitive-system audits. (`legal.law0520Body`.)
 *
 * Those sentences are dictionary values rather than literals precisely so the
 * French reader receives the same commitment the English reader does — the
 * `defineMessages` type mirror makes a missing French side a compile error.
 *
 * The bracket placeholders stay bracketed. They are honest about what is not yet
 * filled in; replacing them with invented corporate identifiers would be worse
 * than an obviously incomplete field, because a buyer cannot tell an invented ICE
 * number from a real one.
 */

import Link from "next/link";
import { MarketingNav } from "@/components/MarketingNav";
import { MarketingFooter } from "@/components/MarketingFooter";
import { useI18n } from "@/lib/locale";
import type { MessageKey } from "@/lib/i18n";
import type { CompanyIdentity } from "@/lib/company-identity";
import {
  IconAlert, IconArrowRight, IconFile, IconLock, IconShield,
} from "@/components/ui/Icons";

type Field = { label: MessageKey; value: string };

/**
 * The company-identity block.
 *
 * WHY THIS IS ONE OBJECT AND NOT EIGHT LITERALS IN THE JSX
 * -------------------------------------------------------
 * Every one of these is a legally significant identifier that only the company can
 * supply. They are NOT filled in here, because an invented ICE number or commercial
 * register reference is worse than an obvious gap: a buyer cannot tell a fabricated
 * identifier from a real one, and publishing one is a misrepresentation.
 *
 * Filling this in is therefore a server-side deployment configuration task. Anything
 * left as `null` renders as a visible bracketed placeholder AND triggers the
 * "incomplete" notice at the top of the page, so a half-filled identity block cannot
 * ship while quietly looking finished. `tests/test_marketing_truth.py` asserts that
 * no plausible-looking fabricated identifier appears in this file.
 *
 * Required before a public launch: registered_name, legal_form, share_capital_mad,
 * rc_number, rc_city, ice, fiscal_if, registered_address, publisher_name,
 * publisher_contact, hosting_provider, hosting_address.
 */
/** Shape of the company identity, supplied by the SERVER component from env.
 *
 *  WHY IT IS PASSED IN RATHER THAN READ HERE
 *  Next only inlines `NEXT_PUBLIC_*` into the browser bundle. Reading the legal identity in a
 *  client component would force either a public env var (publishing the ICE and RC numbers into
 *  every visitor's JS) or hardcoded nulls (what this file had). The server component reads the
 *  private vars and passes the values down, so they never ship in the bundle at all. */
/** The keys of the identity, so a typo in a field name is a COMPILE error rather than a silently
 *  empty legal field. `CompanyIdentity` has no index signature, so a bare `string` key does not
 *  typecheck -- which is the correct outcome: these values go on a published legal page. */
type IdentityKey = keyof CompanyIdentity;

/** Render one identity field, or its explicit placeholder when not supplied. */
function id(identity: CompanyIdentity, key: IdentityKey, placeholder: string): string {
  const v = identity[key];
  return v && v.trim() ? v : placeholder;
}

function companyFields(identity: CompanyIdentity): Field[] {
  return [
  {
    label: "legal.fieldCompany",
    value: `${id(identity, "registered_name", "[Registered name]")} ${id(identity, "legal_form", "[SARL / SA]")}`,
  },
  { label: "legal.fieldCapital", value: `${id(identity, "share_capital_mad", "[amount]")} MAD` },
  {
    label: "legal.fieldRc",
    value: `${id(identity, "rc_number", "[number]")}, Commercial Court of ${id(identity, "rc_city", "[city]")}`,
  },
  { label: "legal.fieldIce", value: id(identity, "ice", "[number]") },
  { label: "legal.fieldIf", value: id(identity, "fiscal_if", "[number]") },
  { label: "legal.fieldSeat", value: `${id(identity, "registered_address", "[address]")}, Morocco` },
  { label: "legal.fieldPublisher", value: id(identity, "publisher_name", "[name]") },
  { label: "legal.fieldPublisherContact", value: id(identity, "publisher_contact", "[contact email]") },
    {
      label: "legal.fieldHosting",
      value: `${id(identity, "hosting_provider", "[hosting provider]")}, ${id(identity, "hosting_address", "[address]")}`,
    },
  ];
}

/** The fields that must be present before the page is published.
 *
 *  `hosting_provider`/`hosting_address` are excluded because a self-hosted install legitimately
 *  has neither, while a missing ICE or publisher is always a compliance gap. */
const REQUIRED_IDENTITY: IdentityKey[] = [
  "registered_name", "legal_form", "share_capital_mad", "rc_number", "rc_city", "ice",
  "fiscal_if", "registered_address", "publisher_name", "publisher_contact", "dpo_email",
];

/** True while a legally required identity field is still unfilled. */
function identityIncomplete(identity: CompanyIdentity): boolean {
  return REQUIRED_IDENTITY.some((k) => {
    const v = identity[k];
    return !v || !String(v).trim();
  });
}

const SECTIONS = [
  { id: "mentions", key: "legal.mentionsTitle", icon: <IconFile size={13} /> },
  { id: "privacy", key: "legal.privacyTitle", icon: <IconLock size={13} /> },
  { id: "terms", key: "legal.termsTitle", icon: <IconShield size={13} /> },
  { id: "security", key: "legal.securityTitle", icon: <IconShield size={13} /> },
] as const;

function Section({
  id, title, icon, children,
}: {
  id: string;
  title: string;
  icon: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <section id={id} className="scroll-mt-24 border-t border-line py-10 first:border-t-0 first:pt-0">
      <h2 className="flex items-center gap-2 text-[19px] font-semibold tracking-tight">
        <span className="text-mute">{icon}</span>
        {title}
      </h2>
      <div className="mt-4 space-y-3 text-[13.5px] leading-relaxed text-dim">{children}</div>
    </section>
  );
}

/** A labelled row inside the identity block. */
function FieldRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 border-b border-[var(--line-soft)] py-1.5 last:border-b-0">
      <dt className="w-[190px] shrink-0 text-[12px] text-mute">{label}</dt>
      <dd className="min-w-0 flex-1 font-mono text-[12.5px] text-dim">{value}</dd>
    </div>
  );
}

export default function LegalClient({ identity }: { identity: CompanyIdentity }) {
  const { t, d } = useI18n();

  return (
    <main>
      <MarketingNav />

      <div className="shell py-14">
        {/* ── draft banner — an honest disclaimer, not a warning about the product ── */}
        <div className="rounded-[12px] border border-warn-soft bg-warn-soft px-4 py-3.5">
          <p className="flex items-start gap-2 text-[12.5px] leading-relaxed text-warn">
            <IconAlert size={14} className="mt-0.5 shrink-0" />
            <span>
              <strong>{t("legal.draftTitle")}</strong> {t("legal.draftBody")}
            </span>
          </p>
          {/*
            IDENTITY COMPLETENESS IS A VISIBLE STATE, not a comment in the source.

            While any identifier in COMPANY_IDENTITY is unset this notice stands at the
            top of the page, so nobody can publish a legal page whose commercial-register
            number still reads "[number]" and believe it looks finished. It disappears
            the moment every field is supplied -- no build flag, no separate code path.
          */}
          {identityIncomplete(identity) ? (
            <p className="mt-2 flex items-start gap-2 border-t border-warn-soft pt-2 text-[12px] leading-relaxed text-warn">
              <IconFile size={13} className="mt-0.5 shrink-0" />
              <span>{t("legal.identityIncomplete")}</span>
            </p>
          ) : null}
        </div>

        {/* ── header ──────────────────────────────────────────────────────── */}
        <header className="mt-8">
          <div className="eyebrow">{t("legal.eyebrow")}</div>
          <h1 className="mt-1.5 h1">{t("legal.title")}</h1>
          <p className="mt-2 max-w-2xl text-[13.5px] leading-relaxed text-dim">
            {t("legal.subtitle")}
          </p>
          <p className="mt-1.5 text-[11px] text-mute">
            {t("legal.lastUpdated")} · {d("2026-01-15")}
          </p>
        </header>

        <div className="mt-8 grid gap-10 lg:grid-cols-[190px_minmax(0,1fr)]">
          {/* ── in-page nav ─────────────────────────────────────────────── */}
          <nav aria-label={t("legal.tocAria")} className="lg:sticky lg:top-20 lg:self-start">
            <div className="panel-title">{t("legal.tocTitle")}</div>
            <ul className="mt-2.5 space-y-1.5">
              {SECTIONS.map((s) => (
                <li key={s.id}>
                  <a
                    href={`#${s.id}`}
                    className="flex items-center gap-1.5 rounded-[6px] text-[12.5px] text-dim transition hover:text-[var(--text)]"
                  >
                    <span className="text-mute">{s.icon}</span>
                    {t(s.key)}
                  </a>
                </li>
              ))}
            </ul>
            <div className="divider my-3" />
            <Link
              href="/"
              className="flex items-center gap-1 text-[11.5px] text-mute transition hover:text-dim"
            >
              {t("legal.backHome")}
              <IconArrowRight size={10} />
            </Link>
          </nav>

          {/* ── sections ────────────────────────────────────────────────── */}
          <div className="min-w-0 max-w-3xl">
            {/* 1 — company details + Law 05-20 positioning */}
            <Section id="mentions" title={t("legal.mentionsTitle")} icon={<IconFile size={13} />}>
              <dl className="card p-0 px-4 py-2">
                {companyFields(identity).map((f) => (
                  <FieldRow key={f.label} label={t(f.label)} value={f.value} />
                ))}
              </dl>

              <div className="rounded-[10px] border border-line bg-tint-1 px-4 py-3">
                <div className="panel-title">{t("legal.law0520Title")}</div>
                <p className="mt-1.5 text-[12.5px] leading-relaxed text-dim">
                  {t("legal.law0520Body")}
                </p>
              </div>
            </Section>

            {/* 2 — privacy */}
            <Section id="privacy" title={t("legal.privacyTitle")} icon={<IconLock size={13} />}>
              <p>{t("legal.privacyBody1")}</p>

              <div>
                <div className="panel-title">{t("legal.dpoLabel")}</div>
                <p className="mt-1">
                  {identity.dpo_email?.trim() ? (
                    <a
                      href={`mailto:${identity.dpo_email.trim()}`}
                      className="font-mono underline underline-offset-2 hover:text-[var(--text)]"
                    >
                      {identity.dpo_email.trim()}
                    </a>
                  ) : (
                    <span className="font-mono">[DPO email]</span>
                  )}
                </p>
              </div>

              <div>
                <div className="panel-title">{t("legal.cndpLabel")}</div>
                <p className="mt-1">{t("legal.cndpBody")}</p>
              </div>

              <div>
                <div className="panel-title">{t("legal.hostingLabel")}</div>
                <p className="mt-1">{t("legal.hostingBody")}</p>
              </div>

              <div>
                <div className="panel-title">{t("legal.retentionLabel")}</div>
                <p className="mt-1">{t("legal.retentionBody")}</p>
              </div>

              <p>{t("legal.breachBody")}</p>
            </Section>

            {/* 3 — terms, with the accuracy guardrail */}
            <Section id="terms" title={t("legal.termsTitle")} icon={<IconShield size={13} />}>
              <p>{t("legal.termsBody")}</p>

              {/* THE GUARDRAIL. Do not soften: not a certification, not an audit
                  engagement, not legal advice. */}
              <div className="rounded-[10px] border border-[var(--accent-border)] bg-[var(--accent-tint)] px-4 py-3">
                <p className="text-[12.5px] leading-relaxed text-[var(--accent-soft-text)]">
                  {t("legal.guardrail")}
                </p>
              </div>
            </Section>

            {/* 4 — security */}
            <Section id="security" title={t("legal.securityTitle")} icon={<IconShield size={13} />}>
              <p>{t("legal.securityBody")}</p>
              <p>
                {t("legal.securityContact")}{" "}
                <a
                  href="mailto:security@kratossec.ma"
                  className="font-mono text-[12.5px] underline underline-offset-2 hover:text-[var(--text)]"
                >
                  security@kratossec.ma
                </a>
                .
              </p>
              <p className="text-[12px]">
                <Link
                  href="/trust"
                  className="inline-flex items-center gap-1 underline underline-offset-2 hover:text-[var(--text)]"
                >
                  {t("legal.trustLink")}
                  <IconArrowRight size={10} />
                </Link>
              </p>
            </Section>

            {/* ── footer restatement of the guardrail ──────────────────── */}
            <div className="mt-4 rounded-[10px] border border-line bg-[var(--bg-soft)] px-4 py-3">
              <p className="text-[11.5px] leading-relaxed text-mute">{t("legal.guardrail")}</p>
            </div>
          </div>
        </div>
      </div>

      <MarketingFooter legalIdentity={identity} />
    </main>
  );
}
