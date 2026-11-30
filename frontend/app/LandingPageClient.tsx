"use client";

/**
 * KratoSsec — the commercial landing page.
 *
 * THIS IS A CLIENT COMPONENT, AND THAT IS A COPY DECISION
 * Every word on this page comes from `lib/messages/marketing.ts` through `t()`,
 * because the requirement is that toggling EN/FR translates 100% of the surface
 * with no English leaking into a French page. `t` lives in the locale context, so
 * the page subscribes to it; the HTML is still fully server-rendered at build
 * time (the same text renders for the default locale), so the page remains a
 * route with a single shared fetch for public, non-tenant catalogue facts.
 *
 * The one piece of state that could cause a hydration mismatch — whether a token
 * exists in localStorage — is deliberately NOT read here. It lives inside
 * MarketingNav, in an effect.
 *
 * STRUCTURE
 *   header  MarketingNav                (sticky, solid, collapses to a menu)
 *   main
 *     #top        hero + product preview
 *     #platform   bento grid, four engines
 *     #security-engine  engine explainer + telemetry strip
 *     #workflow   three steps
 *     #frameworks a featured standards subset, grouped and selectable; full catalogue totals are API-derived
 *     #trust      Trust Center + the what-this-is-not disclaimer
 *     #pricing    four tiers, monthly/annual
 *   footer  MarketingFooter
 *
 * ACCESSIBILITY
 * One `h1`. Section headings are `h2`, card headings `h3`. The mobile menu,
 * framework selector and pricing toggle are all real buttons with state exposed
 * via aria. A skip link is the first focusable element. Colour is never the only
 * carrier of meaning: every status has text next to it.
 */

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { MarketingNav } from "@/components/MarketingNav";
import { MarketingFooter } from "@/components/MarketingFooter";
import { BrandLogo } from "@/components/BrandLogo";
import { ProductPreview } from "@/components/marketing/ProductPreview";
import { LivePosturePanel } from "@/components/marketing/LivePosturePanel";
import {
  EMPTY_FACTS, FRAMEWORKS, FRAMEWORK_GROUPS, PROVIDER_LABELS, PLANS,
  ANNUAL_DISCOUNT,
  type CatalogueFacts,
  type FrameworkGroup,
} from "@/components/marketing/data";
import { IconArrowRight, IconCheck, IconChevron, IconHash, IconLock, IconX } from "@/components/ui/Icons";
import { FrameworkIcon } from "@/components/FrameworkIcon";
import { useI18n } from "@/lib/locale";
import type { MessageKey } from "@/lib/i18n";
import type { FooterLegalIdentity } from "@/lib/company-identity";
import { apiClient, type BillingPlans } from "@/lib/api";

/* ------------------------------------------------------------------ pieces */

/** Section heading block. Keeps the eyebrow / h2 / lede rhythm identical. */
function SectionHead({
  eyebrow, title, lede, center = false,
}: { eyebrow: string; title: string; lede?: string; center?: boolean }) {
  return (
    <div className={center ? "mx-auto max-w-2xl text-center" : "max-w-2xl"}>
      <p className="eyebrow">{eyebrow}</p>
      <h2 className="font-display mt-2.5 text-[26px] leading-[1.16] tracking-[-0.026em] sm:text-[32px]">
        {title}
      </h2>
      {lede ? (
        <p className="mt-3 text-[14px] leading-relaxed text-dim sm:text-[14.5px]">{lede}</p>
      ) : null}
    </div>
  );
}

/** The group heading for the framework strip. */
/** The four things the product refuses to claim. Literal keys, same reason. */
const HONEST_CLAIMS: { title: MessageKey; body: MessageKey }[] = [
  { title: "mk.honest.c1.title", body: "mk.honest.c1.body" },
  { title: "mk.honest.c2.title", body: "mk.honest.c2.body" },
  { title: "mk.honest.c3.title", body: "mk.honest.c3.body" },
  { title: "mk.honest.c4.title", body: "mk.honest.c4.body" },
];

/** The four audiences, as literal message keys so a missing one is a compile error. */
const WHO_AUDIENCES: { title: MessageKey; body: MessageKey }[] = [
  { title: "mk.who.a1.title", body: "mk.who.a1.body" },
  { title: "mk.who.a2.title", body: "mk.who.a2.body" },
  { title: "mk.who.a3.title", body: "mk.who.a3.body" },
  { title: "mk.who.a4.title", body: "mk.who.a4.body" },
];

/** The six pre-signing questions. Literal keys, same reason as above. */
const FAQ_ITEMS: { q: MessageKey; a: MessageKey }[] = [
  { q: "mk.faq.q1", a: "mk.faq.a1" },
  { q: "mk.faq.q2", a: "mk.faq.a2" },
  { q: "mk.faq.q3", a: "mk.faq.a3" },
  { q: "mk.faq.q4", a: "mk.faq.a4" },
  { q: "mk.faq.q5", a: "mk.faq.a5" },
  { q: "mk.faq.q6", a: "mk.faq.a6" },
];

const GROUP_KEY: Record<FrameworkGroup, MessageKey> = {
  global: "mk.frameworks.catGlobal",
  eu: "mk.frameworks.catEu",
  us: "mk.frameworks.catUs",
  regional: "mk.frameworks.catRegional",
};

/* -------------------------------------------------------------------- page */

export default function LandingPageClient({ legalIdentity }: { legalIdentity: FooterLegalIdentity }) {
  const { t, n } = useI18n();
  const [annual, setAnnual] = useState(false);
  const [activeFw, setActiveFw] = useState<string>("iso27001");
  const [billingCatalog, setBillingCatalog] = useState<BillingPlans | null>(null);
  const [billingLoading, setBillingLoading] = useState(true);
  // Real catalogue counts. Zeroed until the request lands, and rendered as NOTHING while
  // zero -- a fabricated figure is the exact defect this replaced.
  const [facts, setFacts] = useState<CatalogueFacts>(EMPTY_FACTS);
  /** True once the facts request settles, either way. */
  const [factsSettled, setFactsSettled] = useState(false);
  const [factsAvailable, setFactsAvailable] = useState(false);

  useEffect(() => {
    let active = true;
    // The public facts endpoint needs no token: it returns aggregate counts over files
    // shipped in the product image and contains no tenant data.
    fetch("/api/catalogue/facts")
      .then((res) => (res.ok ? res.json() : null))
      .then((body: CatalogueFacts | null) => {
        if (active && body) { setFacts(body); setFactsAvailable(true); }
      })
      .catch(() => { /* stay at zero: the page must not invent a number */ })
      .finally(() => { if (active) setFactsSettled(true); });
    return () => { active = false; };
  }, []);

  const frameworkTotal = facts.frameworks.total;
  const curatedTotal = facts.frameworks.curated;
  const referenceTotal = facts.frameworks.reference;
  const controlTotal = facts.frameworks.controls;
  const checkTotal = facts.technical_checks.total;
  const providerTotal = facts.technical_checks.providers;
  const templateTotal = facts.vulnerability_templates.total;
  const templatesValidated = facts.vulnerability_templates.validated;
  /** Still waiting on the catalogue: all counts are zero and not yet settled. */
  const factsConnecting = !factsSettled;

  /**
   * Live catalogue counts for every claim on this page that states a number.
   *
   * Every one of these was previously a hardcoded literal in the message
   * dictionary (126 / 44 / 82 / 865 / 369), and every one of them was WRONG: the
   * shipped catalogue is 200 frameworks, 64 curated, 136 reference, 1,054 controls
   * and 369 checks. A marketing page that overstates the library is the sort of
   * claim a procurement team checks.
   *
   * Interpolated from the API, so the copy cannot drift from the data again. When
   * the request has not landed the values are 0 and the strings render zeros --
   * which is visibly wrong-on-purpose rather than invisibly invented.
   */
  const countVars = useMemo(() => ({
    frameworks: factsAvailable ? n(frameworkTotal) : "—",
    curated: factsAvailable ? n(curatedTotal) : "—",
    reference: factsAvailable ? n(referenceTotal) : "—",
    controls: factsAvailable ? n(controlTotal) : "—",
    checks: factsAvailable ? n(checkTotal) : "—",
  }), [factsAvailable, frameworkTotal, curatedTotal, referenceTotal, controlTotal, checkTotal, n]);

  /** Provider labels are taxonomy; provider totals always come from the API. */
  const providerLabels = useMemo(() => new Map(Object.entries(PROVIDER_LABELS)), []);

  /**
   * Per-provider check counts, descending.
   *
   * Read from `/api/catalogue/facts` (`technical_checks.by_provider`), so the bars
   * describe the check packs actually shipped in this build. Empty until the request
   * lands -- the panel renders an explicit "unavailable" line rather than bars of
   * invented length.
   */
  const providerRows = useMemo(() => {
    const entries = Object.entries(facts.technical_checks.by_provider ?? {});
    return entries
      .map(([id, count]) => ({ name: providerLabels.get(id) ?? id, count }))
      .sort((a, b) => b.count - a.count);
  }, [facts.technical_checks.by_provider, providerLabels]);

  /** Framework counts by region, descending, uppercased for the mono labels. */
  const regionRows = useMemo(() => {
    const entries = Object.entries(facts.frameworks.regions ?? {});
    return entries
      .map(([name, count]) => ({ name: name.toUpperCase(), count }))
      .sort((a, b) => b.count - a.count);
  }, [facts.frameworks.regions]);

  useEffect(() => {
    let active = true;
    apiClient.billingPlans()
      .then((catalog) => { if (active) setBillingCatalog(catalog); })
      .catch(() => { if (active) setBillingCatalog(null); })
      .finally(() => { if (active) setBillingLoading(false); });
    return () => { active = false; };
  }, []);

  const activeFramework = useMemo(
    () => FRAMEWORKS.find((f) => f.id === activeFw) ?? FRAMEWORKS[0],
    [activeFw],
  );

  const billingById = new Map((billingCatalog?.plans ?? []).map((plan) => [plan.id, plan]));
  const annualSaving = billingCatalog?.plans.find((plan) => !plan.price_on_application)?.annual_saving_pct ?? ANNUAL_DISCOUNT * 100;

  const maxChecks = providerRows[0]?.count ?? 1;

  return (
    <>
      <a href="#top" className="sr-only focus:not-sr-only focus:absolute focus:start-4 focus:top-4 focus:z-[60] focus:rounded-[8px] focus:bg-[var(--surface)] focus:px-3 focus:py-2 focus:text-[13px] focus:shadow-[var(--shadow-2)]">
        {t("mk.common.skipToContent")}
      </a>

      <MarketingNav />

      <main id="top" className="overflow-x-hidden">
        {/* ============================================================ HERO */}
        <section className="ks-marketing-hero relative border-b border-line">
          {/* The background stays quiet: a restrained brand tint and fine grid add
              depth without competing with the product facts or headline. */}

          <div className="shell ks-hero-shell relative pb-16 pt-14 sm:pt-20">
            <div className="grid items-center gap-12 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.02fr)] lg:gap-10">
              {/* ---- copy column ---- */}
              <div className="animate-in">
                {/* The eyebrow is a long uppercase label. At 360px the tracked
                    EN string is wider than the viewport, so it is allowed to wrap
                    onto two lines instead of forcing a horizontal scrollbar —
                    whitespace-normal overrides .pill's nowrap. */}
                <span className="pill !whitespace-normal border-[var(--accent-border)] bg-[var(--accent-tint)] text-start text-[var(--accent-soft-text)]">
                  <span className="animate-pulse-dot mt-[3px] h-1.5 w-1.5 flex-none rounded-full bg-[var(--accent-lit)]" />
                  <span className="uppercase leading-snug tracking-[.11em]">{t("mk.hero.eyebrow")}</span>
                </span>

                <h1 className="ks-hero-title mt-5 text-[34px] font-semibold leading-[1.06] tracking-[-0.035em] sm:text-[46px] lg:text-[54px]">
                  {t("mk.hero.titleLead")}{" "}
                  {/* Solid ink for the tail, not a gradient clip: gradient text is
                      unreadable at low contrast and invisible to forced-colors mode. */}
                  <span className="text-[var(--accent)]">{t("mk.hero.titleTail")}</span>
                </h1>

                <p className="mt-5 max-w-[54ch] text-[14px] leading-relaxed text-dim sm:text-[15px]">
                  {t("mk.hero.subheadline", countVars)}
                </p>

                <div className="mt-7 flex flex-col gap-2.5 sm:flex-row sm:items-center">
                  <Link href="/register" className="btn-primary justify-center px-5 py-2.5 text-[14px]">
                    {t("mk.hero.ctaPrimary")}
                    <IconArrowRight size={14} />
                  </Link>
                  <a href="#frameworks" className="btn-ghost justify-center px-5 py-2.5 text-[14px]">
                    {t("mk.hero.ctaSecondary")}
                  </a>
                </div>

                {/* trust line */}
                <ul className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-2">
                  {[
                    t("mk.hero.trustReadOnly"),
                    t("mk.hero.trustControls"),
                    t("mk.hero.trustResidency"),
                  ].map((item) => (
                    <li key={item} className="flex items-center gap-1.5 text-[12px] text-dim">
                      <IconCheck size={12} className="text-[var(--ok)]" />
                      {item}
                    </li>
                  ))}
                </ul>

                <p className="mt-4 max-w-[58ch] text-[11px] leading-relaxed text-mute">
                  {t("mk.hero.disclaimer")}
                </p>

                {/* the four numbers that define the product */}
                <dl className="mt-8 grid max-w-lg grid-cols-2 gap-x-6 gap-y-4 border-t border-line pt-5 sm:grid-cols-4">
                  {[
                    { v: factsAvailable ? frameworkTotal : "—", l: t("mk.hero.statStandards") },
                    { v: factsAvailable ? checkTotal : "—", l: t("mk.hero.statChecks") },
                    { v: factsAvailable && templatesValidated ? templateTotal : "—", l: t("mk.hero.statTemplates") },
                    { v: factsAvailable ? providerTotal : "—", l: t("mk.hero.statIntegrations") },
                  ].map((s) => (
                    <div key={s.l}>
                      <dt className="sr-only">{s.l}</dt>
                      <dd>
                        <span className="font-display block text-[24px] leading-none tabular-nums">
                          {typeof s.v === "number" ? n(s.v) : s.v}
                        </span>
                        <span className="mt-1 block text-[11px] leading-tight text-mute">{s.l}</span>
                      </dd>
                    </div>
                  ))}
                </dl>
              </div>

              {/* ---- product preview ---- */}
              <div className="ks-preview-scene animate-in lg:ps-2">
                <div className="relative z-10 space-y-3">
                  {/*
                    Both surfaces below are product-catalogue views, not customer
                    posture telemetry. All numeric facts are shared from the same API
                    response; no synthetic customer readiness or audit events appear.
                  */}
                  <LivePosturePanel
                    facts={facts}
                    settled={factsSettled}
                    available={factsAvailable}
                    connecting={factsConnecting}
                  />
                  <div className="ks-preview-card">
                    <ProductPreview facts={facts} settled={factsSettled} available={factsAvailable} />
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ========================================================= BENTO */}
        <section id="platform" className="scroll-mt-20 border-b border-line" style={{ background: "var(--bg-soft)" }}>
          <div className="shell py-16 sm:py-20">
            <SectionHead
              eyebrow={t("mk.bento.eyebrow")}
              title={t("mk.bento.title")}
              lede={t("mk.bento.subtitle")}
            />

            <div className="mt-10 grid gap-4 lg:grid-cols-2">
              {/* ---------- 369 checks ---------- */}
              <article className="bento p-5 sm:p-6">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h3 className="text-[16px] font-semibold leading-snug">{t("mk.bento.checks.title", countVars)}</h3>
                    <p className="mt-2 text-[13px] leading-relaxed text-dim">{t("mk.bento.checks.body")}</p>
                  </div>
                  <span className="pill flex-none border-[var(--accent-border)] bg-[var(--accent-tint)] font-mono text-[10.5px] text-[var(--accent-soft-text)]">
                    {factsAvailable ? n(checkTotal) : "—"}
                  </span>
                </div>

                {/* 13-bar count chart, drawn in markup */}
                {providerRows.length > 0 ? (
                  <ul className="mt-5 space-y-[7px]">
                  {providerRows.map((provider) => (
                    <li key={provider.name} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2.5">
                      <div className="min-w-0">
                        <div className="flex items-baseline justify-between gap-2">
                          <span className="truncate text-[11.5px] text-dim">{provider.name}</span>
                          <span className="font-mono text-[10.5px] tabular-nums text-mute">
                            {provider.count}
                          </span>
                        </div>
                        <div className="mt-[3px] h-[3px] w-full overflow-hidden rounded-full bg-[var(--tint-4)]">
                          <span
                            className="block h-full rounded-full bg-accent-70"
                            style={{ width: `${(provider.count / maxChecks) * 100}%` }}
                          />
                        </div>
                      </div>
                    </li>
                  ))}
                  </ul>
                ) : (
                  <p className="mt-5 text-[11px] text-mute">{t("mk.common.unavailable")}</p>
                )}

                <p className="mt-4 flex items-center gap-1.5 text-[11px] text-mute">
                  <IconLock size={11} />
                  {t("mk.bento.checks.footnote")}
                </p>
              </article>

              {/* ---------- validated detection templates ---------- */}
              <article className="bento p-5 sm:p-6">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h3 className="text-[16px] font-semibold leading-snug">{t("mk.bento.vuln.title")}</h3>
                    <p className="mt-2 text-[13px] leading-relaxed text-dim">{t("mk.bento.vuln.body")}</p>
                  </div>
                  <span className="pill flex-none border-[var(--bad-border)] bg-[var(--bad-soft)] font-mono text-[10.5px] text-[var(--bad)]">
                    {factsAvailable && templatesValidated ? n(templateTotal) : "—"}
                  </span>
                </div>

                <div className="mt-5 rounded-[9px] border border-line bg-[var(--surface-2)] px-3 py-3">
                  <p className="panel-title !text-[9.5px]">{t("mk.bento.vuln.validationLabel")}</p>
                  <p className="mt-1.5 text-[11.5px] leading-relaxed text-dim">
                    {factsAvailable && templatesValidated
                      ? t("mk.bento.vuln.validated")
                      : t("mk.bento.vuln.validationUnavailable")}
                  </p>
                </div>

                <p className="mt-3 text-[11px] text-mute">{t("mk.bento.vuln.footnote")}</p>
              </article>

              {/* ---------- AI copilot ---------- */}
              <article className="bento p-5 sm:p-6">
                <h3 className="text-[16px] font-semibold leading-snug">{t("mk.bento.ai.title")}</h3>
                <p className="mt-2 text-[13px] leading-relaxed text-dim">{t("mk.bento.ai.body")}</p>

                <ul className="mt-5 space-y-3">
                  {["mk.bento.ai.point1", "mk.bento.ai.point2", "mk.bento.ai.point3"].map((key) => (
                    <li key={key} className="flex items-start gap-2.5 text-[12px] leading-relaxed text-dim">
                      <IconCheck size={13} className="mt-[2px] shrink-0 text-[var(--ok)]" />
                      <span>{t(key as MessageKey)}</span>
                    </li>
                  ))}
                </ul>

                <p className="mt-3 text-[11px] text-mute">{t("mk.bento.ai.footnote")}</p>
              </article>

              {/* ---------- ledger ---------- */}
              <article className="bento p-5 sm:p-6">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h3 className="text-[16px] font-semibold leading-snug">
                      {t("mk.bento.ledger.title")}
                    </h3>
                    <p className="mt-2 text-[13px] leading-relaxed text-dim">
                      {t("mk.bento.ledger.body")}
                    </p>
                  </div>
                  <span className="flex h-8 w-8 flex-none items-center justify-center rounded-[9px] bg-[var(--accent-tint)] text-[var(--accent-soft-text)]">
                    <IconHash size={15} />
                  </span>
                </div>

                <div className="mt-5 grid grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] items-center gap-2 rounded-[9px] border border-line bg-[var(--surface-2)] p-3">
                  <div className="min-w-0">
                    <p className="panel-title">{t("mk.bento.ledger.currentRecord")}</p>
                    <p className="mt-1 font-mono text-[11px] text-dim">SHA-256</p>
                  </div>
                  <IconChevron size={14} className="rotate-0 text-mute" />
                  <div className="min-w-0">
                    <p className="panel-title">{t("mk.bento.ledger.previousDigest")}</p>
                    <p className="mt-1 text-[11px] text-dim">{t("mk.bento.ledger.linkedRecord")}</p>
                  </div>
                </div>

                <div className="mt-3 flex items-center gap-2">
                  <span className="pill border-line bg-[var(--surface-2)] text-dim">
                    <IconCheck size={10} />
                    {t("mk.bento.ledger.verified")}
                  </span>
                </div>

                <p className="mt-3 text-[11px] leading-relaxed text-mute">
                  {t("mk.bento.ledger.footnote")}
                </p>
              </article>
            </div>
          </div>
        </section>

        {/* ============================================== SECURITY ENGINE */}
        <section id="security-engine" className="scroll-mt-20 shell py-16 sm:py-20">
          <div className="grid gap-10 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] lg:items-center">
            <SectionHead
              eyebrow={t("mk.engine.eyebrow")}
              title={t("mk.engine.title")}
              lede={t("mk.engine.subtitle")}
            />

            <div className="card !p-0 overflow-hidden">
              <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
                <span className="panel-title">{t("mk.engine.runTitle")}</span>
                <span className="pill border-line bg-[var(--surface-2)] text-dim">
                  {t("mk.preview.ledgerLabel")}
                </span>
              </div>

              <div className="grid grid-cols-2 gap-px bg-[var(--line-soft)]">
                {[
                  { l: t("mk.engine.runChecks"), v: factsAvailable ? n(checkTotal) : "—", tone: "text-[var(--text)]" },
                  { l: t("mk.engine.runTemplates"), v: factsAvailable && templatesValidated ? n(templateTotal) : "—", tone: "text-[var(--text)]" },
                  { l: t("mk.engine.runProviders"), v: factsAvailable ? n(providerTotal) : "—", tone: "text-[var(--info)]" },
                  { l: t("mk.engine.runControls"), v: factsAvailable ? n(controlTotal) : "—", tone: "text-[var(--warn)]" },
                ].map((m) => (
                  <div key={m.l} className="bg-[var(--surface)] px-4 py-3.5">
                    <p className="panel-title !text-[9.5px]">{m.l}</p>
                    <p className={`font-display mt-1.5 text-[22px] leading-none tabular-nums ${m.tone}`}>
                      {m.v}
                    </p>
                  </div>
                ))}
              </div>

              <ul className="grid gap-px bg-[var(--line-soft)]">
                {[
                  { k: "mk.engine.c1.title", b: "mk.engine.c1.body" },
                  { k: "mk.engine.c2.title", b: "mk.engine.c2.body" },
                  { k: "mk.engine.c3.title", b: "mk.engine.c3.body" },
                ].map((c) => (
                  <li key={c.k} className="flex items-start gap-2.5 bg-[var(--surface)] px-4 py-3">
                    <span className="mt-0.5 flex h-4 w-4 flex-none items-center justify-center rounded-full bg-[var(--accent-tint)] text-[var(--accent-soft-text)]">
                      <IconCheck size={10} />
                    </span>
                    <div className="min-w-0">
                      <p className="text-[12.5px] font-medium">{t(c.k as MessageKey)}</p>
                      <p className="mt-0.5 text-[11.5px] leading-relaxed text-mute">
                        {t(c.b as MessageKey, countVars)}
                      </p>
                    </div>
                  </li>
                ))}
              </ul>

              <p className="border-t border-line px-4 py-2.5 text-[10.5px] text-mute">
                {t("mk.engine.runHint")}
              </p>
            </div>
          </div>
        </section>

        {/* ============================================== 3-STEP WORKFLOW */}
        <section id="workflow" className="scroll-mt-20 border-y border-line" style={{ background: "var(--bg-soft)" }}>
          <div className="shell py-16 sm:py-20">
            <SectionHead
              eyebrow={t("mk.steps.eyebrow")}
              title={t("mk.steps.title")}
              lede={t("mk.steps.subtitle")}
              center
            />

            <ol className="mt-10 grid gap-4 md:grid-cols-3">
              {[
                { n: "01", k: "mk.steps.s1", icon: <IconLock size={16} /> },
                { n: "02", k: "mk.steps.s2", icon: <IconHash size={16} /> },
                { n: "03", k: "mk.steps.s3", icon: <IconArrowRight size={16} /> },
              ].map((s) => (
                <li key={s.n} className="card card-hover flex h-full flex-col">
                  <div className="flex items-center justify-between">
                    <span className="flex h-8 w-8 items-center justify-center rounded-[9px] bg-[var(--accent-tint)] text-[var(--accent-soft-text)]">
                      {s.icon}
                    </span>
                    <span className="font-display text-[26px] leading-none tabular-nums text-[var(--line)]">
                      {s.n}
                    </span>
                  </div>
                  <h3 className="mt-4 text-[14.5px] font-semibold leading-snug">
                    {t(`${s.k}.title` as MessageKey)}
                  </h3>
                  <p className="mt-2 flex-1 text-[13px] leading-relaxed text-dim">
                    {t(`${s.k}.body` as MessageKey)}
                  </p>
                  <p className="mt-4 inline-flex w-fit items-center rounded-full border border-line bg-[var(--surface-2)] px-2.5 py-[3px] font-mono text-[10px] tracking-[.04em] text-mute">
                    {t(`${s.k}.tag` as MessageKey)}
                  </p>
                </li>
              ))}
            </ol>
          </div>
        </section>

        {/* ============================================== FRAMEWORKS */}
        <section id="frameworks" className="scroll-mt-20 shell py-16 sm:py-20">
          <SectionHead
            eyebrow={t("mk.frameworks.eyebrow")}
            title={t("mk.frameworks.title", countVars)}
            lede={t("mk.frameworks.subtitle", countVars)}
          />

          <div className="mt-9 grid gap-6 lg:grid-cols-[minmax(0,1.55fr)_minmax(0,1fr)] lg:items-start">
            {/* ---- the 44, grouped ---- */}
            <div className="space-y-5">
              {FRAMEWORK_GROUPS.map((g) => {
                const items = FRAMEWORKS.filter((f) => f.group === g);
                return (
                  <div key={g}>
                    <div className="flex items-baseline justify-between gap-3">
                      <h3 className="panel-title">{t(GROUP_KEY[g])}</h3>
                      <span className="font-mono text-[10px] tabular-nums text-mute">
                        {n(items.length)}
                      </span>
                    </div>
                    <ul className="mt-2.5 flex flex-wrap gap-1.5">
                      {items.map((f) => {
                        const active = f.id === activeFw;
                        return (
                          <li key={f.id}>
                            <button
                              type="button"
                              onClick={() => setActiveFw(f.id)}
                              aria-pressed={active}
                              className={`inline-flex items-center gap-1.5 rounded-full border py-[3px] pe-2.5 ps-1.5 text-[11.5px] transition ${
                                active
                                  ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--accent-soft-text)]"
                                  : "border-line bg-[var(--surface)] text-dim hover:border-[color-mix(in_srgb,var(--accent)_28%,var(--line))] hover:text-[var(--text)]"
                              }`}
                            >
                              <FrameworkIcon slug={f.id} size={17} />
                              {f.name}
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                );
              })}
            </div>

            {/* ---- detail panel ---- */}
            <div className="card lg:sticky lg:top-20">
              <p className="panel-title">{t("mk.frameworks.hint")}</p>
              <div className="mt-2 flex items-center gap-2.5">
                <FrameworkIcon slug={activeFramework.id} size={44} variant="seal" />
                <h3 className="text-[17px] font-semibold leading-snug">{activeFramework.name}</h3>
              </div>
              <p className="mt-2 text-[13px] leading-relaxed text-dim">
                {t(`mk.fw.${activeFramework.id}` as MessageKey)}
              </p>

              <div className="divider my-4" />

              <dl className="grid grid-cols-2 gap-3">
                <div>
                  <dt className="panel-title !text-[9.5px]">{t("mk.frameworks.eyebrow")}</dt>
                  <dd className="mt-1 text-[13px] font-medium">
                    {t(GROUP_KEY[activeFramework.group])}
                  </dd>
                </div>
                <div>
                  <dt className="panel-title !text-[9.5px]">{t("mk.preview.checks")}</dt>
                  <dd className="mt-1 font-mono text-[13px] font-medium tabular-nums">
                    {checkTotal ? n(checkTotal) : "—"}
                  </dd>
                </div>
              </dl>

              <p className="mt-4 text-[11px] text-mute">
                {t("mk.frameworks.countLabel", { curated: curatedTotal ? n(curatedTotal) : "—", references: referenceTotal ? n(referenceTotal) : "—" })}
              </p>

              <Link href="/register" className="btn-primary mt-4 w-full justify-center py-2.5">
                {t("mk.common.launchWorkspace")}
                <IconArrowRight size={13} />
              </Link>
            </div>
          </div>
        </section>

        {/* ================================================== TRUST */}
        <section id="trust" className="scroll-mt-20 border-y border-line" style={{ background: "var(--bg-soft)" }}>
          <div className="shell py-16 sm:py-20">
            <div className="grid gap-10 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)] lg:items-center">
              <div>
                <SectionHead
                  eyebrow={t("mk.trust.eyebrow")}
                  title={t("mk.trust.title")}
                  lede={t("mk.trust.body")}
                />

                <ul className="mt-6 space-y-2.5">
                  {(["mk.trust.b1", "mk.trust.b2", "mk.trust.b3"] as MessageKey[]).map((k) => (
                    <li key={k} className="flex items-start gap-2.5 text-[13px] text-dim">
                      <span className="mt-0.5 flex h-4 w-4 flex-none items-center justify-center rounded-full bg-[var(--ok-soft)] text-[var(--ok)]">
                        <IconCheck size={10} />
                      </span>
                      {t(k)}
                    </li>
                  ))}
                </ul>

                {/* the honesty block: a product page must say what it is not */}
                <div className="mt-7 rounded-[12px] border border-line bg-[var(--surface)] p-4">
                  <p className="panel-title">{t("mk.trust.disclaimerTitle")}</p>
                  <p className="mt-2 text-[12px] leading-relaxed text-dim">
                    {t("mk.trust.disclaimer")}
                  </p>
                </div>
              </div>

              {/* trust center preview card */}
              <div className="card !p-0 overflow-hidden shadow-[var(--shadow-2)]">
                <div className="flex items-center gap-2 border-b border-line px-4 py-2.5">
                  <span className="h-2 w-2 rounded-full bg-[var(--ok-fill)]" aria-hidden="true" />
                  <span className="truncate font-mono text-[10.5px] text-mute">
                    /trust/atlas-software
                  </span>
                  <span className="pill ms-auto border-line bg-[var(--surface-2)] text-mute">
                    {t("mk.trust.eyebrow")}
                  </span>
                </div>

                <div className="p-4">
                  <p className="panel-title">{t("mk.trust.cardTitle")}</p>
                  <p className="mt-1.5 text-[12px] text-dim">{t("mk.trust.cardMeta")}</p>

                  <div className="mt-4 space-y-2.5">
                    {regionRows.map((row) => (
                      <div key={row.name}>
                        <div className="flex items-baseline justify-between gap-2">
                          <span className="truncate text-[11.5px] text-dim">{row.name}</span>
                          <span className="font-mono text-[10.5px] tabular-nums text-mute">{row.count}</span>
                        </div>
                        <div className="mt-1 h-[4px] w-full overflow-hidden rounded-full bg-[var(--tint-4)]">
                          <span
                            className="block h-full rounded-full"
                            style={{
                              width: `${(row.count / regionRows[0].count) * 100}%`,
                              background: "var(--accent)",
                            }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>

                  <Link href="/trust" className="btn-ghost mt-4 w-full justify-center">
                    {t("mk.trust.cardLink")}
                    <IconArrowRight size={13} />
                  </Link>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ================================================== WHY TRUST US
            This replaces the competitor pattern of "20,000 customers" +
            testimonials. We have neither, so the section argues from the
            product's own stated limits instead. Every claim here is enforceable:
            each one is backed by a test or by a schema constraint in the repo. */}
        <section id="why" className="scroll-mt-20 border-y border-line" style={{ background: "var(--bg-soft)" }}>
          <div className="shell py-16 sm:py-20">
            <div className="grid gap-10 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)] lg:gap-14">
              <div className="lg:sticky lg:top-24 lg:self-start">
                <p className="eyebrow">{t("mk.honest.eyebrow")}</p>
                <h2 className="mt-2.5 text-[26px] font-semibold leading-[1.14] tracking-[-0.026em] sm:text-[32px]">
                  {t("mk.honest.title")}
                </h2>
                <p className="mt-3.5 max-w-[46ch] text-[13.5px] leading-relaxed text-dim">
                  {t("mk.honest.lede")}
                </p>
                <Link
                  href="/trust"
                  className="mt-5 inline-flex items-center gap-1.5 text-[12.5px] font-medium text-[var(--accent-soft-text)] hover:underline"
                >
                  {t("mk.trust.cta")}
                  <IconArrowRight size={12} />
                </Link>
              </div>

              <ul className="space-y-0">
                {HONEST_CLAIMS.map((claim) => (
                  <li key={claim.title} className="border-b border-line py-4 first:pt-0 last:border-0 last:pb-0">
                    <div className="flex items-start gap-2.5">
                      <span
                        aria-hidden="true"
                        className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-[var(--accent-tint)] text-[var(--accent-soft-text)]"
                      >
                        <IconX size={9} />
                      </span>
                      <div className="min-w-0">
                        <h3 className="text-[13px] font-semibold tracking-tight">{t(claim.title)}</h3>
                        <p className="mt-1 max-w-[62ch] text-[12.5px] leading-relaxed text-dim">
                          {t(claim.body)}
                        </p>
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </section>

        {/* ================================================ WHO IT SERVES */}
        <section id="who" className="scroll-mt-20 shell py-16 sm:py-20">
          <SectionHead
            eyebrow={t("mk.who.eyebrow")}
            title={t("mk.who.title")}
            lede={t("mk.who.lede")}
          />
          <div className="mt-9 grid gap-px overflow-hidden rounded-[var(--radius)] border border-line bg-[var(--line)] sm:grid-cols-2">
            {WHO_AUDIENCES.map((pair) => (
              <article key={pair.title} className="bg-[var(--surface)] p-5">
                <h3 className="text-[13.5px] font-semibold tracking-tight">{t(pair.title)}</h3>
                <p className="mt-1.5 text-[12.5px] leading-relaxed text-dim">{t(pair.body)}</p>
              </article>
            ))}
          </div>
        </section>

        {/* ====================================================== QUESTIONS */}
        <section id="faq" className="scroll-mt-20 border-y border-line" style={{ background: "var(--bg-soft)" }}>
          <div className="shell py-16 sm:py-20">
            <SectionHead eyebrow={t("mk.faq.eyebrow")} title={t("mk.faq.title")} />
            {/*
              A native <details> per question. Native disclosure gives keyboard
              operation, find-in-page for a collapsed answer, and correct semantics
              with no JavaScript and no state to hydrate -- which is what a
              server-rendered marketing page should use.
            */}
            <div className="mt-8 grid gap-x-10 gap-y-0 lg:grid-cols-2">
              {FAQ_ITEMS.map((item) => (
                <details key={item.q} className="group border-b border-line py-3.5">
                  <summary className="flex cursor-pointer list-none items-start gap-2 text-[13px] font-medium tracking-tight marker:hidden">
                    <IconChevron
                      size={13}
                      className="mt-0.5 shrink-0 text-mute transition-transform group-open:rotate-90"
                    />
                    <span>{t(item.q)}</span>
                  </summary>
                  <p className="mt-2 ps-[21px] text-[12.5px] leading-relaxed text-dim">{t(item.a)}</p>
                </details>
              ))}
            </div>
          </div>
        </section>

        {/* ================================================ PRICING */}
        <section id="pricing" className="scroll-mt-20 shell py-16 sm:py-20">
          <div className="mx-auto max-w-2xl text-center">
            <p className="eyebrow">{t("mk.pricing.eyebrow")}</p>
            <h2 className="font-display mt-2.5 text-[26px] leading-[1.16] tracking-[-0.026em] sm:text-[32px]">
              {t("mk.pricing.title")}
            </h2>
            <p className="mt-3 text-[14px] leading-relaxed text-dim">{t("mk.pricing.subtitle")}</p>
          </div>

          {/* billing toggle — the price below is computed from this state */}
          <div className="mt-7 flex justify-center">
            <div
              role="group"
              aria-label={t("mk.pricing.eyebrow")}
              className="inline-flex items-center gap-0.5 rounded-[10px] border border-line bg-[var(--surface-2)] p-1"
            >
              <button
                type="button"
                onClick={() => setAnnual(false)}
                aria-pressed={!annual}
                className={`inline-flex h-8 items-center gap-1.5 rounded-[7px] px-3.5 text-[12.5px] font-medium transition ${
                  !annual
                    ? "bg-[var(--surface)] text-[var(--text)] shadow-[var(--shadow-1)]"
                    : "text-mute hover:text-[var(--text)]"
                }`}
              >
                {t("mk.common.monthly")}
              </button>
              <button
                type="button"
                onClick={() => setAnnual(true)}
                aria-pressed={annual}
                className={`inline-flex h-8 items-center gap-1.5 rounded-[7px] px-3.5 text-[12.5px] font-medium transition ${
                  annual
                    ? "bg-[var(--surface)] text-[var(--text)] shadow-[var(--shadow-1)]"
                    : "text-mute hover:text-[var(--text)]"
                }`}
              >
                {t("mk.common.annual")}
                <span className="pill border-[var(--ok-border)] bg-[var(--ok-soft)] !px-1.5 !py-0 font-mono text-[9.5px] text-[var(--ok)]">
                  −{n(annualSaving, { maximumFractionDigits: 1 })}%
                </span>
              </button>
            </div>
          </div>

          <div className="mt-8 grid gap-4 md:grid-cols-2 md:items-start xl:grid-cols-4">
            {PLANS.map((p) => {
              const plan = billingById.get(p.id);
              const price = !plan || plan.price_on_application
                ? null
                : annual
                  ? Math.round(plan.price_mad_annual / 12)
                  : plan.price_mad;
              const annualTotal = plan?.price_mad_annual;
              const name = t(`mk.pricing.${p.id}.name` as MessageKey);
              const popular = p.popular;

              return (
                <article
                  key={p.id}
                  className={`card relative flex h-full flex-col ${
                    popular ? "shadow-[var(--shadow-glow)] md:-mt-2 md:pb-6" : ""
                  }`}
                  style={
                    popular
                      ? { borderColor: "color-mix(in srgb, var(--accent) 42%, transparent)" }
                      : undefined
                  }
                >
                  {popular && (
                    <span className="pill absolute -top-2.5 start-5 border-[var(--accent-border)] bg-[var(--accent)] !px-2.5 text-[10px] font-semibold uppercase tracking-[.09em] text-[var(--accent-ink)]">
                      {t("mk.pricing.popular")}
                    </span>
                  )}

                  <h3 className="mt-1 text-[15px] font-semibold">{name}</h3>
                  <p className="mt-1.5 min-h-[36px] text-[12.5px] leading-relaxed text-dim">
                    {t(`mk.pricing.${p.id}.desc` as MessageKey)}
                  </p>

                  <div className="mt-4 border-t border-line pt-4">
                    {price === null ? (
                      <p className="font-display text-[24px] leading-none">
                        {plan?.price_on_application
                          ? t("mk.pricing.sovereign.price")
                          : billingLoading
                            ? "…"
                            : t("mk.pricing.loadError")}
                      </p>
                    ) : (
                      <>
                          {/* One string, not `$` + {expression}: two adjacent
                              text nodes make React emit an HTML comment between
                              them, which splits the price on copy and makes some
                              screen readers pause mid-number. */}
                        <p className="flex items-baseline gap-1">
                          <span className="font-display text-[30px] leading-none tabular-nums">
                            {`${n(price)} MAD`}
                          </span>
                          <span className="text-[12px] text-mute">{t("mk.common.perMonth")}</span>
                        </p>
                        <p className="mt-1.5 text-[11px] text-mute">
                          {annual
                            ? t("mk.pricing.annualNote", {
                                total: `${n(annualTotal ?? 0)} MAD`,
                              })
                            : t("mk.pricing.currencyNote")}
                        </p>
                      </>
                    )}
                  </div>

                  <ul className="mt-5 flex-1 space-y-2">
                    {[1, 2, 3, 4, 5, 6, 7, 8].map((i) => {
                      const k = `mk.pricing.${p.id}.f${i}` as MessageKey;
                      const label = t(k, countVars);
                      // A missing feature key returns the key itself; `t` falls
                      // back to the key string, so filter on that rather than
                      // rendering a literal "mk.pricing.starter.f7".
                      if (label === k) return null;
                      return (
                        <li key={k} className="flex items-start gap-2 text-[12.5px] text-dim">
                          <span className="mt-0.5 flex-none text-[var(--ok)]">
                            <IconCheck size={12} />
                          </span>
                          {label}
                        </li>
                      );
                    })}
                  </ul>

                  <Link
                    href={p.href}
                    className={`mt-6 w-full justify-center py-2.5 ${
                      popular ? "btn-primary" : "btn-ghost"
                    }`}
                  >
                    {t(`mk.pricing.${p.id}.cta` as MessageKey)}
                  </Link>
                </article>
              );
            })}
          </div>

          <p className="mx-auto mt-6 max-w-2xl text-center text-[11px] leading-relaxed text-mute">
            {t("mk.pricing.footnote")}
          </p>
        </section>

        {/* ==================================================== CTA BAND */}
        <section className="border-t border-line" style={{ background: "var(--bg-soft)" }}>
          <div className="shell py-16 text-center sm:py-20">
            <h2 className="font-display mx-auto max-w-[46ch] text-[26px] leading-[1.16] tracking-[-0.026em] sm:text-[32px]">
              {t("mk.cta.title")}
            </h2>
            <p className="mx-auto mt-3 max-w-[52ch] text-[14px] leading-relaxed text-dim">
              {t("mk.cta.subtitle")}
            </p>
            <div className="mt-7 flex flex-col items-center justify-center gap-2.5 sm:flex-row">
              <Link href="/register" className="btn-primary justify-center px-5 py-2.5 text-[14px]">
                {t("mk.cta.primary")}
                <IconArrowRight size={14} />
              </Link>
              <a href="#pricing" className="btn-ghost justify-center px-5 py-2.5 text-[14px]">
                {t("mk.cta.secondary")}
              </a>
            </div>
          </div>
        </section>
      </main>

      <MarketingFooter legalIdentity={legalIdentity} />
    </>
  );
}
