"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { AppShell } from "@/components/AppShell";
import { api, ApiError } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import { IconAlert, IconGlobe, IconRefresh, IconShieldCheck } from "@/components/ui/Icons";

type Market = {
  code: string;
  name: string;
  currency: string;
  locales: string[];
  timezone: string;
  coverage: "source_linked_foundation" | "catalogue_assets_only" | "market_profile_only";
  regulators: string[];
  frameworks: string[];
  framework_coverage_note?: string;
};

type MarketResponse = {
  catalog_version: string;
  markets: Market[];
  coverage_note: string;
};

type PaymentRail = {
  id: string;
  name: string;
  target_markets: string[];
  state: string;
  mode: string;
};

type IntegrationResponse = {
  catalog_version: string;
  security_connectors: {
    native_read_only: string[];
    planned_or_partner: string[];
    note: string;
  };
  payments: PaymentRail[];
  commercial_enablement_required: boolean;
  payment_coverage_note: string;
};

type TransferResult = {
  recipient_country: string;
  adequacy_list: { deliberation: string; known: boolean; listed: boolean; status: "listed" | "not_listed" | "unverified" };
  transfer_approved: false;
  legal_review_required: true;
  suggested_actions: string[];
  official_sources: string[];
  disclaimer: string;
};

const MECHANISMS = [
  ["unknown", "region.mechanismUnknown"],
  ["adequate_destination", "region.mechanismAdequate"],
  ["express_consent", "region.mechanismConsent"],
  ["contractual_clauses", "region.mechanismContract"],
  ["binding_corporate_rules", "region.mechanismBcr"],
  ["statutory_exception", "region.mechanismException"],
  ["cndp_authorisation", "region.mechanismAuthorisation"],
] as const;

function maturityKey(value: Market["coverage"]): string {
  if (value === "source_linked_foundation") return "region.sourceLinked";
  if (value === "catalogue_assets_only") return "region.catalogueOnly";
  return "region.profileOnly";
}

function paymentStateKey(value: string): string {
  if (value === "shipped_first_class") return "region.shipped";
  if (value === "scheme_and_acquirer_required") return "region.scheme";
  return "region.commercial";
}

export default function RegionalOperationsPage() {
  const { t } = useI18n();
  const [markets, setMarkets] = useState<MarketResponse | null>(null);
  const [catalogue, setCatalogue] = useState<IntegrationResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [countryFilter, setCountryFilter] = useState("all");
  const [recipientCountry, setRecipientCountry] = useState("");
  const [processingReference, setProcessingReference] = useState("");
  const [mechanism, setMechanism] = useState("unknown");
  const [evidenceReference, setEvidenceReference] = useState("");
  const [reviewerNotes, setReviewerNotes] = useState("");
  const [assessing, setAssessing] = useState(false);
  const [formError, setFormError] = useState("");
  const [transferResult, setTransferResult] = useState<TransferResult | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError("");
    try {
      const [marketData, integrationData] = await Promise.all([
        api<MarketResponse>("/api/regional/markets"),
        api<IntegrationResponse>("/api/regional/integrations"),
      ]);
      setMarkets(marketData);
      setCatalogue(integrationData);
    } catch (error) {
      setLoadError(error instanceof ApiError ? error.message : t("region.loadError"));
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => { void load(); }, [load]);

  const filteredMarkets = useMemo(() => {
    const rows = markets?.markets ?? [];
    return countryFilter === "all" ? rows : rows.filter((row) => row.code === countryFilter);
  }, [markets, countryFilter]);

  async function submitTransfer(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError("");
    setTransferResult(null);
    if (!recipientCountry.trim()) {
      setFormError(t("region.formError"));
      return;
    }
    setAssessing(true);
    try {
      const result = await api<TransferResult>("/api/regional/morocco/transfer-assessment", {
        method: "POST",
        body: JSON.stringify({
          recipient_country: recipientCountry,
          processing_notice_or_authorisation_reference: processingReference,
          transfer_mechanism: mechanism,
          evidence_reference: evidenceReference,
          reviewer_notes: reviewerNotes,
        }),
      });
      setTransferResult(result);
    } catch (error) {
      setFormError(error instanceof ApiError ? error.message : t("region.loadError"));
    } finally {
      setAssessing(false);
    }
  }

  const selectedMarket = filteredMarkets.length === 1 ? filteredMarkets[0] : null;

  return (
    <AppShell>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <div className="eyebrow">{t("region.eyebrow")}</div>
          <h1 className="h1 mt-1">{t("region.title")}</h1>
          <p className="mt-1.5 max-w-4xl text-[13px] leading-relaxed text-dim">{t("region.lead")}</p>
        </div>
        <button type="button" className="btn-ghost" onClick={() => void load()} disabled={loading}>
          <IconRefresh size={14} /> {t("region.refresh")}
        </button>
      </div>

      {loadError && (
        <div role="alert" className="mt-4 flex items-start gap-2 rounded-lg border border-[var(--bad-border)] bg-[var(--bad-soft)] px-3.5 py-3 text-[12px] text-bad">
          <IconAlert size={15} className="mt-0.5 shrink-0" /> <span>{loadError}</span>
        </div>
      )}

      {loading && !markets && (
        <div className="card mt-4 p-5 text-[13px] text-dim">{t("common.loading")}</div>
      )}

      {markets && catalogue && (
        <>
          <section className="mt-4 grid gap-3 sm:grid-cols-3" aria-label={t("region.markets")}>
            <div className="card p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-mute">{t("region.markets")}</div>
              <div className="mt-2 text-2xl font-semibold tabular-nums">{markets.markets.length}</div>
              <div className="mt-1 text-[11px] text-dim">{t("region.marketCount")}</div>
            </div>
            <div className="card p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-mute">{t("region.native")}</div>
              <div className="mt-2 text-2xl font-semibold tabular-nums">{catalogue.security_connectors.native_read_only.length}</div>
              <div className="mt-1 text-[11px] text-dim">{t("region.planned")}: {catalogue.security_connectors.planned_or_partner.length}</div>
            </div>
            <div className="card p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-mute">{t("region.payments")}</div>
              <div className="mt-2 text-2xl font-semibold tabular-nums">{catalogue.payments.length}</div>
              <div className="mt-1 text-[11px] text-dim">{t("region.shipped")}: {catalogue.payments.filter((row) => row.state === "shipped_first_class").length}</div>
            </div>
          </section>

          <section className="card mt-4 p-4" aria-labelledby="regional-markets-title">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div>
                <div className="flex items-center gap-2"><IconGlobe size={16} className="text-mute" /><h2 id="regional-markets-title" className="h2">{t("region.markets")}</h2></div>
                <p className="mt-1 text-[11px] text-dim">Catalogue revision {markets.catalog_version}</p>
              </div>
              <select className="field min-w-[190px]" value={countryFilter} onChange={(event) => setCountryFilter(event.target.value)} aria-label={t("region.markets")}>
                <option value="all">{t("region.allMarkets")}</option>
                {markets.markets.map((market) => <option key={market.code} value={market.code}>{market.name} ({market.code})</option>)}
              </select>
            </div>
            <div className="mt-3 grid gap-2 md:grid-cols-2 xl:grid-cols-3">
              {filteredMarkets.map((market) => (
                <article key={market.code} className={`rounded-lg border p-3 ${market.code === "MA" ? "border-[var(--accent-border)] bg-[var(--accent-soft)]" : "border-line"}`}>
                  <div className="flex items-start justify-between gap-2">
                    <div><div className="text-[13px] font-semibold">{market.name}</div><div className="mt-0.5 font-mono text-[10px] text-mute">{market.code} · {market.currency}</div></div>
                    <span className="rounded-full border border-line px-2 py-1 text-[9px] font-semibold text-dim">{t(maturityKey(market.coverage))}</span>
                  </div>
                  <div className="mt-2 grid grid-cols-2 gap-2 text-[10px] text-dim">
                    <div><div className="text-mute">{t("region.timezone")}</div><div className="mt-0.5 break-all">{market.timezone}</div></div>
                    <div><div className="text-mute">{t("region.locales")}</div><div className="mt-0.5">{market.locales.join(", ")}</div></div>
                  </div>
                  <div className="mt-2 border-t border-line/70 pt-2">
                    <div className="text-[10px] text-mute">{t("region.frameworkAssets")}</div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {market.frameworks.length ? market.frameworks.map((id) => <span key={id} className="rounded bg-[var(--surface-2)] px-1.5 py-1 font-mono text-[9px] text-dim">{id}</span>) : <span className="text-[10px] text-mute">{t("region.emptyFrameworks")}</span>}
                    </div>
                  </div>
                  {market.framework_coverage_note && <p className="mt-2 text-[10px] leading-relaxed text-dim">{market.framework_coverage_note}</p>}
                </article>
              ))}
            </div>
            {selectedMarket && <p className="mt-3 text-[10px] text-mute">{selectedMarket.regulators.join(" · ")}</p>}
            <p className="mt-3 text-[10px] leading-relaxed text-dim">{markets.coverage_note}</p>
          </section>

          <div className="mt-4 grid gap-4 xl:grid-cols-2">
            <section className="card p-4" aria-labelledby="regional-connectors-title">
              <h2 id="regional-connectors-title" className="h2">{t("region.connectors")}</h2>
              <div className="mt-3">
                <div className="flex items-center justify-between gap-2"><h3 className="text-[12px] font-semibold">{t("region.native")}</h3><span className="text-[11px] font-semibold text-ok">{catalogue.security_connectors.native_read_only.length}</span></div>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {catalogue.security_connectors.native_read_only.map((name) => <span key={name} className="rounded-md border border-[var(--ok-border)] bg-[var(--ok-soft)] px-2 py-1 text-[10px]">{name}</span>)}
                </div>
                <p className="mt-2 text-[10px] leading-relaxed text-dim">{t("region.nativeNote")}</p>
              </div>
              <div className="mt-4 border-t border-line pt-3">
                <div className="flex items-center justify-between gap-2"><h3 className="text-[12px] font-semibold">{t("region.planned")}</h3><span className="text-[11px] font-semibold text-warn">{catalogue.security_connectors.planned_or_partner.length}</span></div>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {catalogue.security_connectors.planned_or_partner.map((name) => <span key={name} className="rounded-md border border-line bg-[var(--surface-2)] px-2 py-1 text-[10px] text-dim">{name.replaceAll("_", " ")}</span>)}
                </div>
                <p className="mt-2 text-[10px] leading-relaxed text-dim">{t("region.plannedNote")}</p>
              </div>
            </section>

            <section className="card p-4" aria-labelledby="regional-payments-title">
              <h2 id="regional-payments-title" className="h2">{t("region.payments")}</h2>
              <div className="mt-3 space-y-2">
                {catalogue.payments.map((rail) => (
                  <article key={rail.id} className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-line p-3">
                    <div className="min-w-0"><div className="text-[12px] font-semibold">{rail.name}</div><div className="mt-1 text-[10px] text-mute">{rail.target_markets.join(", ")}</div><div className="mt-1 text-[10px] text-dim">{rail.mode.replaceAll("_", " ")}</div></div>
                    <span className={`shrink-0 rounded-full border px-2 py-1 text-[9px] font-semibold ${rail.state === "shipped_first_class" ? "border-[var(--ok-border)] bg-[var(--ok-soft)] text-ok" : "border-line bg-[var(--surface-2)] text-dim"}`}>{t(paymentStateKey(rail.state))}</span>
                  </article>
                ))}
              </div>
              <p className="mt-3 text-[10px] leading-relaxed text-dim">{catalogue.payment_coverage_note} {t("region.paymentNote")}</p>
            </section>
          </div>

          <section className="card mt-4 p-4" aria-labelledby="regional-cndp-title">
            <div className="flex items-start gap-2">
              <IconShieldCheck size={17} className="mt-0.5 text-mute" />
              <div><h2 id="regional-cndp-title" className="h2">{t("region.cndp")}</h2><p className="mt-1 max-w-3xl text-[11px] leading-relaxed text-dim">{t("region.cndpLead")}</p></div>
            </div>
            <form className="mt-4 grid gap-3 md:grid-cols-2" onSubmit={submitTransfer}>
              <label className="block text-[11px] font-medium text-dim">{t("region.recipient")} *
                <input className="field mt-1 w-full" value={recipientCountry} onChange={(event) => setRecipientCountry(event.target.value)} placeholder={t("region.recipientPlaceholder")} maxLength={80} required />
              </label>
              <label className="block text-[11px] font-medium text-dim">{t("region.mechanism")}
                <select className="field mt-1 w-full" value={mechanism} onChange={(event) => setMechanism(event.target.value)}>
                  {MECHANISMS.map(([value, key]) => <option key={value} value={value}>{t(key)}</option>)}
                </select>
              </label>
              <label className="block text-[11px] font-medium text-dim">{t("region.processingRef")}
                <input className="field mt-1 w-full" value={processingReference} onChange={(event) => setProcessingReference(event.target.value)} maxLength={160} />
              </label>
              <label className="block text-[11px] font-medium text-dim">{t("region.evidenceRef")}
                <input className="field mt-1 w-full" value={evidenceReference} onChange={(event) => setEvidenceReference(event.target.value)} maxLength={160} />
              </label>
              <label className="block text-[11px] font-medium text-dim md:col-span-2">{t("region.reviewerNotes")}
                <textarea className="field mt-1 min-h-20 w-full" value={reviewerNotes} onChange={(event) => setReviewerNotes(event.target.value)} maxLength={2000} />
              </label>
              {formError && <p role="alert" className="text-[11px] text-bad md:col-span-2">{formError}</p>}
              <div className="flex flex-wrap items-center gap-3 md:col-span-2">
                <button type="submit" className="btn-primary" disabled={assessing}>{assessing ? t("region.assessing") : t("region.assess")}</button>
                <span className="text-[10px] text-dim">{t("region.legalDisclaimer")}</span>
              </div>
            </form>
            {transferResult && (
              <div className="mt-4 rounded-lg border border-[var(--warn-border)] bg-[var(--warn-soft)] p-4" role="status">
                <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="text-[13px] font-semibold">{t("region.result")}: {transferResult.recipient_country}</h3><span className="rounded-full border border-[var(--bad-border)] px-2 py-1 text-[9px] font-bold text-bad">{t("region.notApproved")}</span></div>
                <p className="mt-2 text-[11px] text-dim">{t("region.adequacy")}: {transferResult.adequacy_list.status === "listed" ? t("region.listed") : transferResult.adequacy_list.status === "not_listed" ? t("region.notListed") : t("region.unverified")}</p>
                <h4 className="mt-3 text-[11px] font-semibold">{t("region.actions")}</h4>
                <ul className="mt-1 list-disc space-y-1 ps-5 text-[11px] leading-relaxed text-dim">{transferResult.suggested_actions.map((action, index) => <li key={`${index}-${action}`}>{action}</li>)}</ul>
                <div className="mt-3 flex flex-wrap gap-3">{transferResult.official_sources.map((source) => <a key={source} className="text-[10px] text-[var(--accent)] underline underline-offset-2" href={source} target="_blank" rel="noreferrer">CNDP source</a>)}</div>
                <p className="mt-3 text-[10px] leading-relaxed text-dim">{transferResult.disclaimer}</p>
              </div>
            )}
          </section>
        </>
      )}
    </AppShell>
  );
}
