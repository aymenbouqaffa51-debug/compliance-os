"use client";

/**
 * Marketing footer — four link columns, brand block, legal tail.
 *
 * EVERY LINK RESOLVES. The brief is explicit that no footer entry may 404, so
 * each href below points at a route that exists in this app: `/login`,
 * `/dashboard`, `/monitors`, `/questionnaires`, `/integrations`, `/frameworks`,
 * `/trust`, `/security` and the four anchors on `/legal`. The framework names are
 * rendered as plain text, not links: there is no per-framework public page, and a
 * dead `#` link is exactly the kind of unfinished detail that makes an enterprise
 * buyer doubt the product.
 *
 * The copyright year is computed, not typed. A hardcoded 2024 in a footer is the
 * single most common stale detail on a SaaS marketing site.
 *
 * The legal tail is a real paragraph, not a decorative micro-label: it restates
 * that the product delivers readiness assessment and evidence automation and is
 * neither a certification body nor an audit firm. That sentence is a
 * deliverable, so it is translated and rendered at a readable size rather than
 * hidden at 9px in --text-mute.
 */

import Link from "next/link";
import { BrandLogo } from "@/components/BrandLogo";
import { useI18n } from "@/lib/locale";
import type { MessageKey } from "@/lib/i18n";
import type { FooterLegalIdentity } from "@/lib/company-identity";

type Item = { href: string; key: MessageKey };

const PRODUCT: Item[] = [
  { href: "/dashboard", key: "mk.footer.lnkReadiness" },
  { href: "/monitors", key: "mk.footer.lnkMonitors" },
  { href: "/questionnaires", key: "mk.footer.lnkQuestionnaires" },
  { href: "/integrations", key: "mk.footer.lnkIntegrations" },
  { href: "/frameworks", key: "mk.footer.lnkFrameworkLibrary" },
];

const TRUST: Item[] = [
  { href: "/trust", key: "mk.footer.lnkTrustCenter" },
  { href: "/legal#security", key: "mk.footer.lnkSecurityDoc" },
  { href: "/legal#privacy", key: "mk.footer.lnkPrivacy" },
];

const LEGAL: Item[] = [
  { href: "/legal#mentions", key: "mk.footer.lnkMentions" },
  { href: "/legal#privacy", key: "mk.footer.lnkPrivacy" },
  { href: "/legal#terms", key: "mk.footer.lnkTerms" },
  { href: "/legal#security", key: "mk.footer.lnkSecurityDoc" },
];

const CONTACT: Item[] = [
  { href: "/register", key: "mk.footer.lnkStart" },
  { href: "/login", key: "mk.footer.lnkSignIn" },
  { href: "/legal#security", key: "mk.footer.lnkSecurityContact" },
  { href: "/trust", key: "mk.footer.lnkTrustCenter" },
];

function Column({ title, items }: { title: string; items: Item[] }) {
  const { t } = useI18n();
  return (
    <div>
      <h2 className="panel-title">{title}</h2>
      <ul className="mt-3.5 space-y-2.5">
        {items.map((i) => (
          <li key={i.key + i.href}>
            <Link
              href={i.href}
              className="rounded-[4px] text-[13px] text-dim transition hover:text-[var(--text)]"
            >
              {t(i.key)}
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function MarketingFooter({ legalIdentity }: { legalIdentity?: FooterLegalIdentity }) {
  const { t, n } = useI18n();
  const year = new Date().getFullYear();

  return (
    <footer className="ks-marketing-footer border-t border-line" style={{ background: "var(--bg-soft)" }}>
      <div className="shell py-14">
        <div className="grid gap-10 sm:grid-cols-2 lg:grid-cols-12">
          {/* ---- brand ---- */}
          <div className="lg:col-span-4">
            <BrandLogo size={28} subtitle={t("shell.subtitle")} />
            <p className="mt-4 max-w-[34ch] text-[13px] leading-relaxed text-dim">
              {t("mk.footer.tagline")}
            </p>
            <p className="mt-4 text-[12px] text-mute">{t("mk.footer.region")}</p>
          </div>

          <div className="lg:col-span-2">
            <Column title={t("mk.footer.colProduct")} items={PRODUCT} />
          </div>
          <div className="lg:col-span-2">
            <Column title={t("mk.footer.colTrust")} items={TRUST} />
          </div>
          <div className="lg:col-span-2">
            <Column title={t("mk.footer.colLegal")} items={LEGAL} />
          </div>
          <div className="lg:col-span-2">
            <Column title={t("mk.footer.colContact")} items={CONTACT} />
          </div>
        </div>

        <div className="divider my-9" />

        <p className="max-w-4xl text-[11.5px] leading-relaxed text-mute">
          {t("mk.footer.disclaimer")}
        </p>

        {/* Public company identity is supplied by the /legal server component. It is never read
            from NEXT_PUBLIC_* or compiled into the frontend bundle. */}
        {legalIdentity ? (
          <div className="mt-3 space-y-1 text-[11px] leading-relaxed text-mute" aria-label="Company legal identity and privacy contacts">
            {(legalIdentity.registered_name || legalIdentity.legal_form) ? (
              <p>{t("legal.fieldCompany")}: {[legalIdentity.registered_name, legalIdentity.legal_form].filter(Boolean).join(" ")}</p>
            ) : null}
            {legalIdentity.rc_number ? (
              <p>{t("legal.fieldRc")}: {legalIdentity.rc_number}{legalIdentity.rc_city ? `, ${legalIdentity.rc_city}` : ""}</p>
            ) : null}
            {legalIdentity.ice ? <p>{t("legal.fieldIce")}: {legalIdentity.ice}</p> : null}
            {legalIdentity.publisher_contact ? (
              <p>{t("legal.fieldPublisherContact")}: <a href={`mailto:${legalIdentity.publisher_contact}`} className="underline underline-offset-2">{legalIdentity.publisher_contact}</a></p>
            ) : null}
            {legalIdentity.dpo_email ? (
              <p>{t("legal.dpoLabel")}: <a href={`mailto:${legalIdentity.dpo_email}`} className="underline underline-offset-2">{legalIdentity.dpo_email}</a></p>
            ) : null}
          </div>
        ) : null}

        <div className="mt-5 flex flex-col gap-2 text-[11.5px] text-mute sm:flex-row sm:items-center sm:justify-between">
          <p>{t("mk.footer.copyright", { year: n(year, { useGrouping: false }) })}</p>
          <p className="font-mono text-[10.5px] tracking-[.06em]">{t("mk.footer.locator")}</p>
        </div>
      </div>
    </footer>
  );
}

export default MarketingFooter;
