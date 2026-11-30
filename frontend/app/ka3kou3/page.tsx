"use client";

/**
 * /ka3kou3 — the scanner workbench.
 *
 * WHAT AN OPERATOR DOES HERE
 * Point it at one host, choose checks, run, read findings, and escalate a real one into the
 * Risk Register. That is the whole loop, so the page is one column of controls and one
 * column of results rather than a dashboard.
 *
 * THREE STATES THAT MUST NOT BE CONFUSED
 *   never run      -> an invitation to run, with NO findings list
 *   ran, no match   -> "no detections", which is a RESULT
 *   refused / failed -> the reason, which is not a result
 * A scanner that renders all three as an empty list is worse than useless: it makes a
 * refused target look clean.
 *
 * THE SELECTION IS EXPLICIT AND BOUNDED
 * Running all 102 checks against a host is not free, so nothing runs until the operator says
 * so, and the count of selected checks is always visible.
 */

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle, CheckCircle2, Loader2, Play, Search, ShieldCheck,
} from "lucide-react";

import { AppShell } from "@/components/AppShell";
import { PageHeader } from "@/components/ui/DesignSystem";
import { apiClient, ApiError, getSelectedClient } from "@/lib/api";
import type { K3Finding, K3Run, K3Template } from "@/lib/api";
import { useI18n } from "@/lib/locale";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

const SEV_CLASS: Record<string, string> = {
  critical: "text-bad",
  high: "text-bad",
  medium: "text-warn",
  low: "text-dim",
  info: "text-mute",
};

export default function Ka3kou3Page() {
  const { t } = useI18n();
  const [clientId, setClientId] = useState("");

  const [templates, setTemplates] = useState<K3Template[]>([]);
  const [corpusCount, setCorpusCount] = useState(0);
  const [engine, setEngine] = useState<{ version: string; kind: string } | null>(null);
  const [tplError, setTplError] = useState("");
  const [loadingTpl, setLoadingTpl] = useState(true);

  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const [target, setTarget] = useState("");
  const [running, setRunning] = useState(false);
  const [run, setRun] = useState<K3Run | null>(null);
  const [runError, setRunError] = useState("");
  const [promoting, setPromoting] = useState<string | null>(null);

  useEffect(() => {
    const sync = () => {
      setClientId(getSelectedClient() || "");
      setRun(null);
      setRunError("");
      setTarget("");
    };
    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener("compliance:client-changed", sync);
      window.removeEventListener("storage", sync);
    };
  }, []);

  const loadTemplates = useCallback(async () => {
    setLoadingTpl(true);
    setTplError("");
    try {
      const [list, status] = await Promise.all([
        apiClient.k3Templates({
          severity: severity || undefined,
          q: search || undefined,
        }),
        apiClient.k3Status().catch(() => null),
      ]);
      setTemplates(list.templates);
      setCorpusCount(list.builtin_count);
      if (status) setEngine({ version: status.version, kind: status.kind });
    } catch (e) {
      setTplError(e instanceof ApiError ? e.message : t("k3.templatesFailed"));
    } finally {
      setLoadingTpl(false);
    }
  }, [severity, search, t]);

  useEffect(() => {
    void loadTemplates();
  }, [loadTemplates]);

  const toggle = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const runScan = async () => {
    setRunError("");
    setRun(null);
    if (!clientId) {
      setRunError(t("k3.needsWorkspace"));
      return;
    }
    if (!target.trim()) {
      setRunError(t("k3.needsTarget"));
      return;
    }
    setRunning(true);
    try {
      const result = await apiClient.k3Scan({
        workspace_id: clientId,
        target: target.trim(),
        template_ids: selected.size ? Array.from(selected) : [],
      });
      setRun(result);
    } catch (e) {
      // A refusal (SSRF, unknown template) is a REASON, not an empty result.
      setRunError(e instanceof ApiError ? e.message : t("k3.scanFailed"));
    } finally {
      setRunning(false);
    }
  };

  const promote = async (f: K3Finding) => {
    setPromoting(f.id);
    try {
      const r = await apiClient.k3Promote(f.id, { title: f.name });
      setRun((prev) =>
        prev
          ? {
              ...prev,
              findings: prev.findings.map((x) =>
                x.id === f.id ? { ...x, promoted_risk_id: r.risk_id } : x,
              ),
            }
          : prev,
      );
    } catch (e) {
      setRunError(e instanceof ApiError ? e.message : t("k3.promoteFailed"));
    } finally {
      setPromoting(null);
    }
  };

  return (
    <AppShell>
      <div className="mx-auto max-w-[1280px] px-5 py-6">
        <PageHeader
          title={t("k3.title")}
          description={t("k3.subtitle")}
          meta={
            engine ? (
              <span className="inline-flex items-center gap-1.5">
                <ShieldCheck size={12} strokeWidth={1.5} className="text-[var(--ok)]" aria-hidden="true" />
                {t("k3.engineFirstParty")} v{engine.version} &middot; {corpusCount} {t("k3.templates")}
              </span>
            ) : null
          }
        />

        <div className="grid gap-4 lg:grid-cols-[380px_minmax(0,1fr)]">
          {/* ───────────────────────────────────── controls */}
          <div className="space-y-3">
            <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
              <label htmlFor="k3-target" className="text-[10px] font-medium uppercase tracking-wider text-mute">
                {t("k3.target")}
              </label>
              <input
                id="k3-target"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder={t("k3.targetPlaceholder")}
                className="input mt-1 h-9 w-full font-mono text-[12px]"
                spellCheck={false}
              />
              <p className="mt-1.5 text-[10.5px] leading-relaxed text-dim">{t("k3.targetHint")}</p>
              <div className="mt-2 rounded-[8px] border border-line-soft bg-[var(--bg-soft)] px-2.5 py-2">
                <p className="text-[10.5px] leading-relaxed text-mute">{t("k3.authorizationNote")}</p>
                <div className="mt-1.5 flex flex-wrap gap-3 text-[10.5px] font-medium">
                  <Link href="/integrations" className="text-[var(--accent)] underline underline-offset-2">{t("k3.assetsLink")}</Link>
                  <Link href="/security-testing" className="text-[var(--accent)] underline underline-offset-2">{t("k3.scopeLink")}</Link>
                </div>
              </div>

              <button
                type="button"
                onClick={() => void runScan()}
                disabled={running}
                className="btn-primary mt-3 flex h-9 w-full items-center justify-center gap-1.5 text-[12.5px] disabled:opacity-50"
              >
                {running ? (
                  <Loader2 size={14} strokeWidth={1.5} className="animate-spin" aria-hidden="true" />
                ) : (
                  <Play size={14} strokeWidth={1.5} aria-hidden="true" />
                )}
                {running ? t("k3.running") : t("k3.run")}
              </button>

              <p className="mt-2 text-center text-[10.5px] tabular-nums text-mute">
                {selected.size || corpusCount} {t("k3.selected")}
              </p>
            </section>

            {/* check picker */}
            <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)]">
              <div className="border-b border-line px-3 py-2">
                <div className="relative">
                  <Search
                    size={13}
                    strokeWidth={1.5}
                    className="pointer-events-none absolute start-2 top-1/2 -translate-y-1/2 text-mute"
                    aria-hidden="true"
                  />
                  <input
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder={t("k3.search")}
                    aria-label={t("k3.search")}
                    className="input h-8 w-full ps-7 text-[12px]"
                  />
                </div>
                <div className="mt-1.5 flex flex-wrap items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setSeverity("")}
                    className={
                      "rounded-full px-2 py-0.5 text-[10px] transition " +
                      (severity === ""
                        ? "bg-[var(--accent)] text-[var(--accent-ink)]"
                        : "bg-[var(--tint-3)] text-dim hover:text-[var(--text)]")
                    }
                  >
                    {t("k3.allSeverities")}
                  </button>
                  {SEVERITIES.map((s) => (
                    <button
                      key={s}
                      type="button"
                      onClick={() => setSeverity(s)}
                      className={
                        "rounded-full px-2 py-0.5 text-[10px] capitalize transition " +
                        (severity === s
                          ? "bg-[var(--accent)] text-[var(--accent-ink)]"
                          : "bg-[var(--tint-3)] text-dim hover:text-[var(--text)]")
                      }
                    >
                      {s}
                    </button>
                  ))}
                </div>
              </div>

              <div className="max-h-[420px] overflow-y-auto">
                {loadingTpl ? (
                  <div className="space-y-1.5 p-3">
                    {[0, 1, 2, 3, 4].map((i) => (
                      <div key={i} className="h-6 animate-pulse rounded bg-[var(--tint-3)]" />
                    ))}
                  </div>
                ) : tplError ? (
                  <p className="px-3 py-6 text-center text-[11.5px] text-bad">{tplError}</p>
                ) : templates.length === 0 ? (
                  <p className="px-3 py-6 text-center text-[11.5px] text-dim">
                    {t("k3.noFindings")}
                  </p>
                ) : (
                  templates.map((tpl) => (
                    <label
                      key={tpl.id}
                      className="flex cursor-pointer items-start gap-2 border-b border-line-soft px-3 py-1.5 last:border-0 hover:bg-[var(--surface-2)]"
                    >
                      <input
                        type="checkbox"
                        checked={selected.has(tpl.id)}
                        onChange={() => toggle(tpl.id)}
                        className="mt-0.5 accent-[var(--accent)]"
                      />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[11.5px] leading-snug">{tpl.name}</span>
                        <span className="block truncate font-mono text-[10px] text-mute">
                          {tpl.id}
                        </span>
                      </span>
                      <span className={"shrink-0 text-[9.5px] uppercase " + (SEV_CLASS[tpl.severity] || "text-mute")}>
                        {tpl.severity}
                      </span>
                    </label>
                  ))
                )}
              </div>
            </section>
          </div>

          {/* ───────────────────────────────────── results */}
          <div className="min-w-0 space-y-3">
            {runError ? (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-[var(--radius)] border border-[var(--bad-border)] bg-[var(--bad-soft)] px-3 py-2 text-[12px] text-bad"
              >
                <AlertTriangle size={14} strokeWidth={1.5} className="mt-0.5 shrink-0" aria-hidden="true" />
                <span>{runError}</span>
              </div>
            ) : null}

            {!run && !runError ? (
              <div className="rounded-[var(--radius)] border border-line bg-[var(--surface)] px-5 py-14 text-center">
                <p className="text-[13px] font-medium text-[var(--text)]">{t("k3.notRun")}</p>
                <p className="mx-auto mt-1 max-w-[54ch] text-[11.5px] leading-relaxed text-dim">
                  {t("k3.notRunHint")}
                </p>
              </div>
            ) : null}

            {run ? (
              <>
                <section className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                  {[
                    { label: t("k3.findings"), value: run.findings.length },
                    { label: t("k3.checksRun"), value: run.templates_executed },
                    { label: t("k3.requests"), value: run.requests_made },
                  ].map((s) => (
                    <div key={s.label} className="rounded-[var(--radius)] border border-line bg-[var(--surface)] px-3 py-2">
                      <p className="text-[9.5px] uppercase tracking-wider text-mute">{s.label}</p>
                      <p className="mt-0.5 text-[17px] font-semibold tabular-nums leading-none">
                        {s.value}
                      </p>
                    </div>
                  ))}
                </section>

                {run.findings.length === 0 ? (
                  <div className="rounded-[var(--radius)] border border-line bg-[var(--surface)] px-5 py-12 text-center">
                    <CheckCircle2 size={20} strokeWidth={1.5} className="mx-auto text-[var(--ok)]" aria-hidden="true" />
                    <p className="mt-2 text-[12.5px] font-medium text-[var(--text)]">{t("k3.noFindings")}</p>
                    <p className="mx-auto mt-1 max-w-[52ch] text-[11.5px] leading-relaxed text-dim">
                      {t("k3.noFindingsHint")}
                    </p>
                  </div>
                ) : (
                  <section className="space-y-2">
                    {run.findings.map((f) => (
                      <article
                        key={f.id}
                        className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-3"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0">
                            <p className="text-[12.5px] font-medium leading-snug">{f.name}</p>
                            <p className="mt-0.5 truncate font-mono text-[10.5px] text-mute">
                              {f.template_id} &middot; {f.matched_at || f.host}
                            </p>
                          </div>
                          <span
                            className={
                              "shrink-0 rounded-full px-1.5 py-0.5 text-[9.5px] uppercase " +
                              (SEV_CLASS[f.severity] || "text-mute") +
                              " bg-[var(--tint-3)]"
                            }
                          >
                            {f.severity}
                          </span>
                        </div>

                        {f.description ? (
                          <p className="mt-2 max-w-[80ch] text-[11.5px] leading-relaxed text-dim">
                            {f.description}
                          </p>
                        ) : null}

                        <div className="mt-2 flex flex-wrap items-center gap-2">
                          {f.promoted_risk_id ? (
                            <span className="inline-flex items-center gap-1 rounded-full bg-[var(--ok-soft)] px-2 py-0.5 text-[10px] text-[var(--ok)]">
                              <CheckCircle2 size={11} strokeWidth={1.5} aria-hidden="true" />
                              {t("k3.promoted")}
                            </span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => void promote(f)}
                              disabled={promoting === f.id}
                              className="btn-secondary h-7 px-2.5 text-[11px] disabled:opacity-50"
                            >
                              {promoting === f.id ? t("k3.running") : t("k3.promote")}
                            </button>
                          )}
                          {f.cve_ids.length ? (
                            <span className="font-mono text-[10.5px] text-mute">
                              {f.cve_ids.join(", ")}
                            </span>
                          ) : null}
                        </div>
                      </article>
                    ))}
                  </section>
                )}
              </>
            ) : null}
          </div>
        </div>
      </div>
    </AppShell>
  );
}
