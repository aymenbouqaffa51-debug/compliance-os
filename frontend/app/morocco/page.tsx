"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { Badge } from "@/components/ui/Badge";
import { Metric } from "@/components/ui/Metric";
import { api, ApiError, apiClient, getSelectedClient } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import { IconAlert, IconRefresh, IconShieldCheck } from "@/components/ui/Icons";

type Control = {
  id: string;
  title: string;
  reference: string;
  human_state: string;
  observed_state: string;
  score_state: string;
  human_assessed: boolean;
  signals_available: boolean;
  evidence_count: number;
  owner: string | null;
  due: string | null;
  objective: string;
};
type Article = {
  article: string;
  label: string;
  score_pct: number | null;
  score_available: boolean;
  assessment_coverage_pct: number | null;
  evidence_count: number;
  control_count: number;
  controls: Control[];
};
type Assessment = {
  client_id: string;
  framework_id: string;
  framework_name?: string;
  framework_selected: boolean;
  score_pct?: number | null;
  score_available: boolean;
  assessment_coverage_pct?: number | null;
  signals_available?: boolean;
  articles: Article[];
  control_count: number;
  evidence_count?: number;
  disclaimer: string;
};

/**
 * Pass the API enum straight to <Badge value>. The component resolves the colour ramp
 * and the visible word itself, so mapping to a second vocabulary here only created a
 * way for the two to disagree.
 *
 * The previous call was `<Badge variant={...}>{text}</Badge>`, which crashed at render
 * time: <Badge> takes `value` and `label`, never `children`, so `value` was undefined and
 * the component threw on `value.replace(...)`. `/morocco` could never have painted.
 */

export default function MoroccoCompliancePage() {
  const { t, n } = useI18n();
  const [clientId, setClientId] = useState("");
  const [assessment, setAssessment] = useState<Assessment | null>(null);
  const [loading, setLoading] = useState(true);
  const [activating, setActivating] = useState(false);
  const [error, setError] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);

  const load = useCallback(async (id: string) => {
    if (!id) {
      setAssessment(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const data = await api<Assessment>(`/api/morocco/assessment/${encodeURIComponent(id)}`);
      setAssessment(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("ma.error"));
      setAssessment(null);
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    const selected = getSelectedClient();
    setClientId(selected);
    void load(selected);
  }, [load]);

  async function activate() {
    if (!clientId || !assessment) return;
    setActivating(true);
    setError("");
    try {
      const current = await apiClient.frameworkSelection(clientId);
      const next = Array.from(new Set([...current.framework_ids, "loi-09-08"]));
      await apiClient.saveFrameworkSelection(clientId, next);
      await load(clientId);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t("ma.error"));
    } finally {
      setActivating(false);
    }
  }

  const scoredArticles = useMemo(
    () => (assessment?.articles ?? []).filter((article) => article.score_available),
    [assessment],
  );

  return (
    <AppShell>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <div className="eyebrow">CNDP · LOI 09-08 · MOROCCO</div>
          <h1 className="h1 mt-1">{t("ma.title")}</h1>
          <p className="mt-1.5 max-w-4xl text-[13px] leading-relaxed text-dim">{t("ma.lead")}</p>
        </div>
        <button type="button" className="btn-ghost" onClick={() => void load(clientId)} disabled={loading || !clientId}>
          <IconRefresh size={14} /> {t("common.refresh")}
        </button>
      </div>

      {error && <div role="alert" className="mt-4 rounded-lg border bg-[var(--bad-fill)] p-3 text-sm" style={{ borderColor: "color-mix(in srgb, var(--bad) 30%, transparent)" }}>{error}</div>}
      {!clientId && <div className="mt-6 rounded-xl border border-subtle p-6 text-sm text-dim">{t("ma.noClient")}</div>}
      {loading && clientId && <div className="mt-6 rounded-xl border border-subtle p-6 text-sm text-dim">{t("ma.loading")}</div>}

      {!loading && assessment && !assessment.framework_selected && (
        <section className="mt-6 rounded-xl border border-subtle p-5">
          <div className="flex items-start gap-3">
            <IconAlert size={20} />
            <div className="min-w-0 flex-1">
              <h2 className="font-semibold">{t("ma.notSelected")}</h2>
              <p className="mt-1 text-sm text-dim">{t("ma.lead")}</p>
              <button className="btn-primary mt-4" onClick={() => void activate()} disabled={activating}>
                {activating ? t("common.saving") : t("ma.activate")}
              </button>
            </div>
          </div>
        </section>
      )}

      {!loading && assessment?.framework_selected && (
        <>
          <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <Metric label={t("ma.score")} value={assessment.score_available && assessment.score_pct !== null && assessment.score_pct !== undefined ? `${n(assessment.score_pct, { maximumFractionDigits: 1 })}%` : t("ma.noScore")} />
            <Metric label={t("ma.coverage")} value={assessment.assessment_coverage_pct == null ? t("ma.noScore") : `${n(assessment.assessment_coverage_pct, { maximumFractionDigits: 1 })}%`} />
            <Metric label={t("ma.controls")} value={n(assessment.control_count)} />
            <Metric label={t("ma.evidence")} value={n(assessment.evidence_count ?? 0)} />
          </div>
          {!assessment.signals_available && (
            <div className="mt-4 flex items-start gap-2 rounded-lg border p-3 text-sm" style={{ borderColor: "color-mix(in srgb, var(--warn) 30%, transparent)" }}>
              <IconAlert size={16} /> <span>{t("ma.signalsUnavailable")}</span>
            </div>
          )}
          <section className="mt-6">
            <div className="mb-3 flex items-center justify-between gap-3">
              <h2 className="text-lg font-semibold">{t("ma.articles")}</h2>
              <span className="text-xs text-dim">{scoredArticles.length} / {assessment.articles.length} {t("ma.articles").toLowerCase()} with assessed data</span>
            </div>
            <div className="space-y-3">
              {assessment.articles.map((article) => {
                const open = expanded === article.article;
                return (
                  <article key={article.article} className="overflow-hidden rounded-xl border border-subtle">
                    <button type="button" className="flex w-full flex-wrap items-center gap-3 p-4 text-start" onClick={() => setExpanded(open ? null : article.article)} aria-expanded={open}>
                      <div className="min-w-0 flex-1">
                        <div className="font-semibold">{article.article === "unmapped" ? t("ma.unmapped") : `Article ${article.article}`}</div>
                        <div className="mt-1 text-xs text-dim">{article.control_count} {t("ma.controls").toLowerCase()} · {article.evidence_count} {t("ma.evidence").toLowerCase()}</div>
                      </div>
                      <div className="text-end">
                        <div className="font-semibold tabular-nums">{article.score_available && article.score_pct !== null ? `${n(article.score_pct, { maximumFractionDigits: 1 })}%` : t("ma.noScore")}</div>
                        <div className="text-xs text-dim">{article.assessment_coverage_pct == null ? "—" : `${n(article.assessment_coverage_pct, { maximumFractionDigits: 1 })}% ${t("ma.coverage").toLowerCase()}`}</div>
                      </div>
                      <span className="text-dim" aria-hidden>{open ? "−" : "+"}</span>
                    </button>
                    {open && <div className="border-t border-subtle divide-y divide-[var(--line)]">
                      {article.controls.map((control) => (
                        <div key={control.id} className="p-4">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="font-medium">{control.title}</div>
                            <Badge value={control.score_state} />
                          </div>
                          <div className="mt-1 text-xs text-dim">{control.reference} · {control.id}</div>
                          {control.objective && <p className="mt-2 text-sm text-dim">{control.objective}</p>}
                          <div className="mt-3 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
                            <div><div className="text-dim">{t("ma.human")}</div><div>{control.human_assessed ? control.human_state : t("ma.noScore")}</div></div>
                            <div><div className="text-dim">{t("ma.observed")}</div><div>{control.observed_state}</div></div>
                            <div><div className="text-dim">{t("ma.evidenceCount")}</div><div>{control.evidence_count}</div></div>
                            <div><div className="text-dim">{t("ma.owner")}</div><div>{control.owner || "—"}</div></div>
                          </div>
                          {control.due && <div className="mt-2 text-xs text-dim">{t("ma.due")}: {control.due}</div>}
                        </div>
                      ))}
                    </div>}
                  </article>
                );
              })}
            </div>
          </section>
        </>
      )}

      <div className="mt-6 rounded-lg border border-subtle p-4 text-xs leading-relaxed text-dim">
        <IconShieldCheck size={15} /> {assessment?.disclaimer || t("ma.disclaimer")}
      </div>
    </AppShell>
  );
}
