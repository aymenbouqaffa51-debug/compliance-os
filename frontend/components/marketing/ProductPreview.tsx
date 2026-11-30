"use client";

/**
 * Hero product preview — REAL product facts, not a fabricated customer dashboard.
 *
 * THE HISTORY OF THIS COMPONENT, AND WHY IT WAS REBUILT
 * -----------------------------------------------------
 * The previous version rendered a plausible-looking customer dashboard: an 87% readiness
 * score, "348 passing / 21 open / 369 monitored", four frameworks at 92% / 88% / 95% /
 * 71%, a CVE priority queue naming CVE-2024-3400 and CVE-2023-44487 against hostnames
 * like `edge-gw-01`, an EPSS trend line, and three SHA-256 audit hashes.
 *
 * Every one of those numbers was invented. The card carried a small "illustrative" label,
 * which does not fix the problem: a buyer reads a product screenshot as a claim, and this
 * is a compliance product whose entire value proposition is that its claims are evidenced.
 * Shipping fabricated evidence to sell evidence software is self-refuting.
 *
 * WHAT IT RENDERS INSTEAD
 * ------------------------
 * Facts that are TRUE for every deployment, because they describe the product itself:
 *
 *   - the shipped framework catalogue (count, curated vs reference split)
 *   - the mapped control count
 *   - the executable technical checks by provider
 *   - the regional coverage of the library
 *
 * These come from `GET /api/catalogue/facts`, which counts the files in the product image.
 * They are not customer data and are not scoped by tenant, so the page can render them
 * before anyone logs in.
 *
 * WHAT IT NO LONGER CLAIMS
 * ------------------------
 * No readiness percentage. A readiness score is a property of a CUSTOMER's evidence, and
 * this page has no customer. Showing one here — even as an illustration — was the specific
 * falsehood this rebuild removes.
 *
 * Both tabs are keyboard-operable with real `role="tab"` / `aria-selected` state.
 */

import { useId, useState } from "react";
import { Bar } from "@/components/ui/Bar";
import type { CatalogueFacts } from "@/components/marketing/data";
import { IconCheck, IconHash, IconShield } from "@/components/ui/Icons";
import { useI18n } from "@/lib/locale";

type Tab = "catalogue" | "checks";

/** Human labels for the region bucket keys the API returns. */
const REGION_LABEL: Record<string, string> = {
  global: "Global",
  eu: "Europe / EU",
  us: "United States",
  mena: "MENA",
  morocco: "Morocco",
  apac: "Asia-Pacific",
  africa: "Africa",
  latam: "Americas",
};

export function ProductPreview({ facts, settled, available }: { facts: CatalogueFacts; settled: boolean; available: boolean }) {
  const { t, n } = useI18n();
  const [tab, setTab] = useState<Tab>("catalogue");
  const uid = useId().replace(/[:]/g, "");

  const frameworkTotal = facts.frameworks.total;
  const curated = facts.frameworks.curated;
  const reference = facts.frameworks.reference;
  const controls = facts.frameworks.controls;
  const checkTotal = facts.technical_checks.total;
  const providerTotal = facts.technical_checks.providers;

  // Top regions by count, at most four, which is what fits the card.
  const regionRows = Object.entries(facts.frameworks.regions)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4)
    .map(([key, count]) => ({ key, name: REGION_LABEL[key] ?? key, count }));

  const providerRows = Object.entries(facts.technical_checks.by_provider)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([name, count]) => ({ name, count }));

  const maxRegion = regionRows[0]?.count ?? 1;
  const maxProvider = providerRows[0]?.count ?? 1;

  function tabButton(id: Tab, label: string) {
    const active = tab === id;
    return (
      <button
        key={id}
        type="button"
        role="tab"
        id={`${uid}-tab-${id}`}
        aria-selected={active}
        aria-controls={`${uid}-panel-${id}`}
        tabIndex={active ? 0 : -1}
        onClick={() => setTab(id)}
        onKeyDown={(e) => {
          if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
          e.preventDefault();
          setTab(id === "catalogue" ? "checks" : "catalogue");
        }}
        className={
          active
            ? "rounded-[6px] bg-[var(--surface)] px-2.5 py-1 text-[10.5px] font-medium text-[var(--text)] shadow-[var(--shadow-1)]"
            : "rounded-[6px] px-2.5 py-1 text-[10.5px] text-mute hover:text-[var(--text)]"
        }
      >
        {label}
      </button>
    );
  }

  return (
    <div className="ks-product-preview overflow-hidden rounded-[10px] border border-line bg-[var(--surface)] shadow-[var(--shadow-1)]" aria-busy={!settled}>
      {/* header */}
      <div className="flex items-center gap-2 border-b border-line px-3.5 py-2.5">
        <span className="flex h-4 w-4 items-center justify-center rounded-[4px] text-[var(--accent-soft-text)]">
          <IconShield size={12} />
        </span>
        <span className="truncate text-[11px] font-medium text-[var(--text)]">
          {t("mk.preview.headerTitle")}
        </span>
        <div
          role="tablist"
          aria-label={t("mk.preview.tablistLabel")}
          className="ms-auto flex items-center gap-0.5 rounded-[7px] bg-[var(--surface-2)] p-0.5"
        >
          {tabButton("catalogue", t("mk.preview.tabCatalogue"))}
          {tabButton("checks", t("mk.preview.tabChecks"))}
        </div>
      </div>

      {/* ================= CATALOGUE ================= */}
      <div
        role="tabpanel"
        id={`${uid}-panel-catalogue`}
        aria-labelledby={`${uid}-tab-catalogue`}
        hidden={tab !== "catalogue"}
        className="animate-in"
      >
        <div className="grid gap-px bg-[var(--line-soft)] sm:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
          <div className="bg-[var(--surface)] p-4">
            <p className="panel-title">{t("mk.preview.totalFrameworks")}</p>
            <p className="font-display mt-1 text-[30px] leading-none tabular-nums text-[var(--text)]">
              {frameworkTotal ? n(frameworkTotal) : "\u2014"}
            </p>
            <p className="mt-1.5 text-[10.5px] leading-relaxed text-mute">
              {t("mk.preview.totalFrameworksHint")}
            </p>

            <div className="mt-4 grid grid-cols-2 gap-2">
              <div className="metric !p-2.5">
                <p className="panel-title !text-[9.5px]">{t("mk.preview.curated")}</p>
                <p className="mt-1 text-[18px] font-semibold leading-none tabular-nums text-[var(--text)]">
                  {curated ? n(curated) : "\u2014"}
                </p>
                <p className="mt-1 text-[9.5px] leading-snug text-mute">
                  {t("mk.preview.curatedHint")}
                </p>
              </div>
              <div className="metric !p-2.5">
                <p className="panel-title !text-[9.5px]">{t("mk.preview.reference")}</p>
                <p className="mt-1 text-[18px] font-semibold leading-none tabular-nums text-[var(--text)]">
                  {reference ? n(reference) : "\u2014"}
                </p>
                <p className="mt-1 text-[9.5px] leading-snug text-mute">
                  {t("mk.preview.referenceHint")}
                </p>
              </div>
              <div className="metric col-span-2 !p-2.5">
                <div className="flex items-baseline justify-between gap-2">
                  <p className="panel-title !text-[9.5px]">{t("mk.preview.controls")}</p>
                  <p className="text-[15px] font-semibold tabular-nums text-[var(--text)]">
                    {controls ? n(controls) : "\u2014"}
                  </p>
                </div>
                <p className="mt-1 text-[9.5px] leading-snug text-mute">
                  {t("mk.preview.controlsHint")}
                </p>
              </div>
            </div>
          </div>

          <div className="bg-[var(--surface)] p-4">
            <p className="panel-title">{t("mk.preview.regionalCoverage")}</p>
            <p className="mt-1 text-[10px] leading-relaxed text-mute">
              {t("mk.preview.regionalCoverageHint")}
            </p>
            {regionRows.length > 0 ? (
              <ul className="mt-3 space-y-2">
                {regionRows.map((row) => (
                  <li key={row.key}>
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="truncate text-[11px] text-dim">{row.name}</span>
                      <span className="font-mono text-[10.5px] tabular-nums text-mute">
                        {n(row.count)}
                      </span>
                    </div>
                    <div className="mt-1">
                      <Bar pct={Math.round((row.count / maxRegion) * 100)} tone="accent" />
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-3 text-[10.5px] text-mute">{t("mk.common.unavailable")}</p>
            )}
          </div>
        </div>
      </div>

      {/* ================= CHECKS ================= */}
      <div
        role="tabpanel"
        id={`${uid}-panel-checks`}
        aria-labelledby={`${uid}-tab-checks`}
        hidden={tab !== "checks"}
        className="animate-in"
      >
        <div className="bg-[var(--surface)] p-4">
          <div className="flex items-baseline justify-between gap-2">
            <div>
              <p className="panel-title">{t("mk.preview.technicalChecks")}</p>
              <p className="mt-1 text-[10px] text-mute">{t("mk.preview.technicalChecksHint")}</p>
            </div>
            <div className="text-end">
              <p className="font-display text-[24px] leading-none tabular-nums text-[var(--text)]">
                {checkTotal ? n(checkTotal) : "\u2014"}
              </p>
              <p className="mt-1 font-mono text-[9.5px] text-mute">
                {providerTotal ? t("mk.preview.providerCount", { count: n(providerTotal) }) : ""}
              </p>
            </div>
          </div>

          {providerRows.length > 0 ? (
            <ul className="mt-4 space-y-[7px]">
              {providerRows.map((row) => (
                <li key={row.name} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2.5">
                  <div className="min-w-0">
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="truncate text-[11px] capitalize text-dim">{row.name}</span>
                      <span className="font-mono text-[10px] tabular-nums text-mute">
                        {n(row.count)}
                      </span>
                    </div>
                    <div className="mt-[3px] h-[3px] w-full overflow-hidden rounded-full bg-[var(--tint-4)]">
                      <span
                        className="block h-full rounded-full bg-accent-70"
                        style={{ width: `${(row.count / maxProvider) * 100}%` }}
                      />
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-4 text-[10.5px] text-mute">{t("mk.common.unavailable")}</p>
          )}
        </div>
      </div>

      {/* footer: states exactly what the numbers are */}
      <div className="flex items-center gap-2 border-t border-line bg-[var(--surface-2)] px-3.5 py-2">
        <IconCheck size={11} className="flex-none text-[var(--ok)]" />
        <p className="text-[10px] leading-snug text-mute">{t("mk.preview.footerNote")}</p>
        <span className="ms-auto hidden flex-none items-center gap-1 font-mono text-[9px] text-mute sm:flex">
          <IconHash size={9} />
          {t("mk.preview.footerSource")}
        </span>
      </div>
    </div>
  );
}
