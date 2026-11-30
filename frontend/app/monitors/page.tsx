"use client";

/**
 * Automated check monitors.
 *
 * WHAT THIS PAGE HAS TO GET RIGHT
 * The single most damaging lie a monitoring screen can tell is that coverage
 * exists when it does not. A check whose provider has no credentials resolves
 * NOT_APPLICABLE, and NOT_APPLICABLE is not PASS. So the page never renders an
 * unknown as green, never shows a percentage it cannot compute, and states in
 * words that a never-run provider is "Awaiting Source".
 *
 * THREE HONEST LAYERS
 *   coverage  which of the 13 providers can actually answer for this client, and
 *             why not when they cannot (no integration / no domain / no connector)
 *   run       the latest recorded cycle: pass, fail, error, not applicable, drift
 *   history   the `monitor.run` entries in the audit log, which is the only
 *             durable record of previous cycles the API exposes
 *
 * PER-PROVIDER ATTRIBUTION
 * A monitor result carries a `check_id` but not a `source`. The `/api/checks`
 * catalogue maps one to the other, so provider counts are derived from the real
 * catalogue rather than guessed from an id prefix — with the prefix as a stated
 * fallback if the catalogue call fails.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { AppShell } from "@/components/AppShell";
import { Badge } from "@/components/ui/Badge";
import { Metric } from "@/components/ui/Metric";
import { Empty } from "@/components/ui/Empty";
import { Bar } from "@/components/ui/Bar";
import { api, apiClient, getSelectedClient, ApiError } from "@/lib/api";
import { BrandMark } from "@/components/brand/BrandMark";
import type { MonitorResult, MonitorRun, ReconcileResult } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import {
  IconAlert, IconCheck, IconLayers, IconPlug, IconPulse, IconRefresh, IconShield,
} from "@/components/ui/Icons";

/* ──────────────────────────────────────────────────────────── provider table */

type ProviderDef = {
  /** Collector source, exactly as declared in compliance_os/data/checks/*.yaml */
  source: string;
  label: string;
  /** Check count shipped in the catalogue, from the product's own inventory. */
  checks: number;
  /**
   * The integration provider ids this source can be connected under.
   *
   * A LIST, because two sources are reachable through more than one accepted
   * provider name: `google_workspace` checks can be fed by either the legacy
   * `workspace` credential or the newer `google_workspace` one, and both are
   * still accepted by the API for upgrade safety. An empty list means the source
   * genuinely ships no connector, which is now true of none of the thirteen.
   */
  integration: string[];
  /** Perimeter checks run from the client's public domain, with no credentials. */
  domainOnly?: boolean;
};

/**
 * The 13 shipped providers and their check counts. These are the inventory
 * figures the product publishes; the live catalogue is fetched too, and its
 * count wins when it disagrees, so a newly added check file cannot leave this
 * strip understating coverage.
 */
const PROVIDERS: ProviderDef[] = [
  { source: "aws", label: "AWS", checks: 89, integration: ["aws"]},
  { source: "gcp", label: "Google Cloud Platform", checks: 52, integration: ["gcp"]},
  { source: "azure", label: "Azure", checks: 36, integration: ["azure"]},
  { source: "google_workspace", label: "Google Workspace", checks: 34, integration: ["google_workspace", "workspace"]},
  { source: "cloudflare", label: "Cloudflare", checks: 30, integration: ["cloudflare"]},
  { source: "entra", label: "Entra ID", checks: 25, integration: ["entra"]},
  { source: "kubernetes", label: "Kubernetes", checks: 24, integration: ["kubernetes"] },
  { source: "okta", label: "Okta", checks: 20, integration: ["okta"]},
  { source: "database", label: "Databases", checks: 18, integration: ["database"]},
  { source: "mdm", label: "MDM", checks: 16, integration: ["mdm"]},
  { source: "perimeter", label: "Perimeter", checks: 13, integration: [], domainOnly: true},
  { source: "github", label: "GitHub", checks: 8, integration: ["github"]},
  { source: "cicd", label: "CI/CD", checks: 4, integration: ["cicd"]},
];


type CatalogueCheck = {
  id: string;
  title: string;
  source: string;
  severity: string;
  remediation?: string;
};

type IntegrationRow = {
  provider: string;
  config: Record<string, unknown>;
  created_at: string;
  last_used_at: string | null;
  last_attempted_at: string | null;
  last_success_at: string | null;
  last_error_at: string | null;
  last_error: string;
};

type EvidenceAlert = {
  id: string;
  control_id: string;
  framework_id: string;
  summary: string;
  review_state: "expired" | "review_due" | "expiring_soon";
  review_cadence_days: number;
  next_review_at: string | null;
  expires_at: string | null;
};

type AuditRow = {
  action: string;
  object_type: string;
  object_id: string;
  actor_email: string;
  created_at: string;
};

type Filter = "all" | "FAIL" | "PASS" | "OTHER";

/* ──────────────────────────────────────────────────────────────────── page */

export default function MonitorsPage() {
  const router = useRouter();
  const { t, d, n } = useI18n();

  const [clientId, setClientId] = useState("");
  const [clientDomain, setClientDomain] = useState("");
  const [booting, setBooting] = useState(true);

  const [run, setRun] = useState<MonitorRun | null>(null);
  const [runMissing, setRunMissing] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [catalogue, setCatalogue] = useState<CatalogueCheck[]>([]);
  const [catalogueFailed, setCatalogueFailed] = useState(false);

  const [integrations, setIntegrations] = useState<IntegrationRow[]>([]);
  const [integrationsFailed, setIntegrationsFailed] = useState(false);

  const [history, setHistory] = useState<AuditRow[]>([]);
  const [evidenceAlerts, setEvidenceAlerts] = useState<EvidenceAlert[]>([]);
  const [remediationBusy, setRemediationBusy] = useState<string | null>(null);
  const [remediationMessage, setRemediationMessage] = useState("");
  const [historyFailed, setHistoryFailed] = useState(false);

  const [busy, setBusy] = useState(false);
  const [syncBusy, setSyncBusy] = useState(false);
  const [reconcileResult, setReconcileResult] = useState<ReconcileResult | null>(null);
  const [reconcileError, setReconcileError] = useState("");
  const [filter, setFilter] = useState<Filter>("all");

  /* ── the shell owns the client selector; mirror its choice ──────────── */
  useEffect(() => {
    let cancelled = false;
    function sync() {
      if (cancelled) return;
      const nextClientId = getSelectedClient();
      setClientId(nextClientId);
      /**
       * ONLY CLEAR WHEN THE WORKSPACE ACTUALLY CHANGED.
       *
       * This ran unconditionally, including from a 400 ms `setTimeout` that fired AFTER the
       * load had already fetched the latest run. It therefore wiped `run` back to null and the
       * page showed "No monitoring run yet" while the API had just returned 130 KB of real
       * results -- and the sidebar badge simultaneously reported six failures. Clearing only on
       * a real change keeps the fetched state intact for repeated syncs of the same workspace.
       */
      setClientId((previous) => {
        if (previous !== nextClientId) {
          setRun(null);
          setRunMissing(false);
          setIntegrations([]);
          setHistory([]);
          setEvidenceAlerts([]);
          setReconcileResult(null);
          setReconcileError("");
          setError("");
        }
        return nextClientId;
      });
      setBooting(false);
    }
    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    const timer = window.setTimeout(sync, 400);
    return () => {
      cancelled = true;
      window.removeEventListener("compliance:client-changed", sync);
      window.removeEventListener("storage", sync);
      window.clearTimeout(timer);
    };
  }, []);

  /* ── the check catalogue is tenant-independent: load once ───────────── */
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const rows = await apiClient.checks();
        if (!cancelled) {
          setCatalogue(rows);
          setCatalogueFailed(false);
        }
      } catch {
        if (!cancelled) {
          setCatalogue([]);
          setCatalogueFailed(true);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  /* ── per-client data ────────────────────────────────────────────────── */
  const loadClient = useCallback(async (id: string) => {
    if (!id) {
      setRun(null);
      setRunMissing(false);
      setIntegrations([]);
      setHistory([]);
      setEvidenceAlerts([]);
      setError("");
      return;
    }
    setLoading(true);
    setError("");

    // Client record: the domain decides whether perimeter checks can run at all.
    try {
      const client = await apiClient.client(id);
      setClientDomain((client as unknown as { domain?: string }).domain || "");
    } catch {
      setClientDomain("");
    }

    // Latest run. 404 is a real answer — nothing has ever run — and must not be
    // reported as a failure of the page.
    try {
      const latest = await apiClient.latestMonitor(id);
      setRun(latest);
      setRunMissing(false);
    } catch (e) {
      setRun(null);
      if (e instanceof ApiError && e.status === 401) {
        router.push("/login");
        return;
      }
      setRunMissing(e instanceof ApiError && e.status === 404);
      if (!(e instanceof ApiError && e.status === 404)) {
        setError(e instanceof Error ? e.message : "");
      }
    }

    // Which providers hold credentials.
    try {
      const rows = await api<IntegrationRow[]>(`/api/clients/${id}/integrations`);
      setIntegrations(rows);
      setIntegrationsFailed(false);
    } catch {
      setIntegrations([]);
      setIntegrationsFailed(true);
    }

    try {
      const payload = await api<{ count: number; alerts: EvidenceAlert[] }>(`/api/clients/${id}/evidence/alerts`);
      setEvidenceAlerts(payload.alerts || []);
    } catch {
      setEvidenceAlerts([]);
    }

    // Durable run history lives in the audit log: it is the only place the API
    // records previous cycles.
    try {
      const rows = await api<AuditRow[]>("/api/audit-log?limit=200");
      setHistory(rows.filter((r) => r.action === "monitor.run"));
      setHistoryFailed(false);
    } catch {
      setHistory([]);
      setHistoryFailed(true);
    }

    setLoading(false);
  }, [router]);

  useEffect(() => {
    if (booting) return;
    loadClient(clientId);
  }, [booting, clientId, loadClient]);

  /* ── run now ────────────────────────────────────────────────────────── */
  async function runNow() {
    if (!clientId) return;
    setBusy(true);
    setError("");
    try {
      const fresh = await apiClient.runMonitor(clientId);
      setReconcileResult(null);
      setReconcileError("");
      setRun(fresh);
      setRunMissing(false);
      const connectionRows = await api<IntegrationRow[]>(`/api/clients/${clientId}/integrations`);
      setIntegrations(connectionRows);
      // The audit log now has a new entry; re-read rather than synthesise one.
      try {
        const rows = await api<AuditRow[]>("/api/audit-log?limit=200");
        setHistory(rows.filter((r) => r.action === "monitor.run"));
      } catch {
        /* history is secondary: a stale list is better than a failed page */
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "");
    } finally {
      setBusy(false);
    }
  }

  async function syncToControls() {
    if (!clientId || !run) return;
    setSyncBusy(true);
    setReconcileError("");
    try {
      const result = await apiClient.reconcile(clientId);
      setReconcileResult(result);
    } catch (e) {
      setReconcileError(e instanceof Error ? e.message : t("mon.sync.failed"));
    } finally {
      setSyncBusy(false);
    }
  }

  async function createRemediation(kind: "commitment" | "risk", result: MonitorResult) {
    if (!clientId) return;
    setRemediationBusy(result.check_id);
    setRemediationMessage("");
    try {
      await api(`/api/clients/${clientId}/remediations`, {
        method: "POST",
        body: JSON.stringify({
          kind,
          title: `Remediate ${result.check_id}: ${result.title}`,
          detail: result.message || `Monitor outcome: ${result.outcome}. Review the observed configuration and document the corrective action.`,
          source_ref: `monitor:${result.check_id}`,
          severity: ["critical", "high", "medium", "low", "info"].includes(String(result.severity).toLowerCase()) ? String(result.severity).toLowerCase() : "high",
        }),
      });
      setRemediationMessage(t("mon.remediation.created", { kind: t(kind === "risk" ? "mon.remediation.risk" : "mon.remediation.commitment") }));
    } catch (e) {
      setRemediationMessage(e instanceof Error ? e.message : t("mon.remediation.failed"));
    } finally {
      setRemediationBusy(null);
    }
  }

  /* ── derived ────────────────────────────────────────────────────────── */

  /** check_id -> provider source, from the real catalogue. */
  const sourceByCheck = useMemo(() => {
    const map = new Map<string, string>();
    for (const c of catalogue) map.set(c.id, c.source);
    return map;
  }, [catalogue]);

  /** Live per-source counts, falling back to the published inventory. */
  const liveCounts = useMemo(() => {
    const out: Record<string, number> = {};
    for (const c of catalogue) out[c.source] = (out[c.source] || 0) + 1;
    return out;
  }, [catalogue]);

  const results = useMemo(() => run?.results ?? [], [run]);

  /**
   * Provider attribution for one result. The catalogue is authoritative; the id
   * prefix is a documented fallback so a failed catalogue call degrades the
   * grouping instead of collapsing every result into "unknown".
   */
  const sourceOf = useCallback((r: MonitorResult): string => {
    const known = sourceByCheck.get(r.check_id);
    if (known) return known;
    const prefix = r.check_id.split("-")[0].toLowerCase();
    const match = PROVIDERS.find((p) => p.source === prefix);
    return match ? match.source : "unknown";
  }, [sourceByCheck]);

  const counts = useMemo(() => {
    const out = { PASS: 0, FAIL: 0, ERROR: 0, NOT_APPLICABLE: 0, SKIPPED: 0 } as Record<string, number>;
    for (const r of results) out[r.outcome] = (out[r.outcome] || 0) + 1;
    return out;
  }, [results]);

  const drift = useMemo(() => results.filter((r) => Boolean(r.drift)), [results]);
  const decisive = counts.PASS + counts.FAIL + counts.ERROR;

  const connectedBySource = useMemo(() => {
    const set = new Set<string>();
    for (const i of integrations) set.add(i.provider);
    return set;
  }, [integrations]);

  /**
   * Coverage state per provider, computed once and reused by the grid and the
   * header counter so the two can never disagree.
   *
   *   connected   credentials are stored, or (perimeter) a domain is known
   *   available   a connector exists but is not connected → "Not Connected"
   *   missing     no connector ships for it yet → "Awaiting Source", said plainly
   */
  type Coverage = "connected" | "available" | "missing";
  const coverage = useMemo(() => {
    const out: Record<string, Coverage> = {};
    for (const p of PROVIDERS) {
      if (p.domainOnly) {
        out[p.source] = clientDomain ? "connected" : "available";
      } else if (p.integration.length === 0) {
        out[p.source] = "missing";
      } else {
        out[p.source] = p.integration.some((id) => connectedBySource.has(id))
          ? "connected"
          : "available";
      }
    }
    return out;
  }, [clientDomain, connectedBySource]);

  const connectedProviders = useMemo(
    () => PROVIDERS.filter((p) => coverage[p.source] === "connected").length,
    [coverage],
  );

  const totalChecks = useMemo(
    () => PROVIDERS.reduce((sum, p) => sum + (liveCounts[p.source] ?? p.checks), 0),
    [liveCounts],
  );

  /** Per-provider outcome tallies for the latest run. */
  const providerOutcomes = useMemo(() => {
    const out: Record<string, { PASS: number; FAIL: number; ERROR: number; NOT_APPLICABLE: number }> = {};
    for (const r of results) {
      const src = sourceOf(r);
      const bucket = (out[src] ||= { PASS: 0, FAIL: 0, ERROR: 0, NOT_APPLICABLE: 0 });
      if (r.outcome in bucket) bucket[r.outcome as keyof typeof bucket] += 1;
    }
    return out;
  }, [results, sourceOf]);

  const visible = useMemo(() => {
    if (filter === "all") return results;
    if (filter === "FAIL") return results.filter((r) => r.outcome === "FAIL");
    if (filter === "PASS") return results.filter((r) => r.outcome === "PASS");
    return results.filter((r) => r.outcome !== "PASS" && r.outcome !== "FAIL");
  }, [results, filter]);

  function observedText(value: unknown): string {
    if (value === null || value === undefined || value === "") return t("mon.table.noObserved");
    if (typeof value === "object") return JSON.stringify(value);
    return String(value);
  }

  const scoreTone = (pct: number) => (pct >= 80 ? "ok" : pct >= 50 ? "warn" : "bad");

  /* ── render ─────────────────────────────────────────────────────────── */

  return (
    <AppShell>
      {/* ── header ─────────────────────────────────────────────────────── */}
      <header className="mb-5 flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <p className="eyebrow">{t("mon.eyebrow")}</p>
          <h1 className="mt-1.5 h1">{t("mon.title")}</h1>
          <p className="mt-1.5 max-w-3xl text-[13px] leading-relaxed text-dim">{t("mon.subtitle")}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link href="/integrations" className="btn-ghost">
            <IconPlug size={14} />
            {t("mon.empty.connect")}
          </Link>
          <button
            className="btn-ghost"
            onClick={() => void syncToControls()}
            disabled={syncBusy || !clientId || !run}
            title={t("mon.sync.title")}
          >
            <IconCheck size={14} />
            {syncBusy ? t("mon.sync.running") : t("mon.sync.action")}
          </button>
          <button
            className="btn-primary"
            onClick={runNow}
            disabled={busy || !clientId}
            title={t("mon.runTitle")}
          >
            <IconRefresh size={14} />
            {busy ? t("mon.running") : t("mon.run")}
          </button>
        </div>
      </header>

      <section className="mb-4 grid gap-3 rounded-[12px] border border-line bg-[var(--surface)] p-3.5 sm:grid-cols-[auto_minmax(0,1fr)] sm:items-start" aria-labelledby="monitor-cadence-title">
        <span className="grid h-9 w-9 place-items-center rounded-[10px] border border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent-soft-text)]">
          <IconPulse size={17} />
        </span>
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 id="monitor-cadence-title" className="text-[12.5px] font-semibold">{t("mon.cadence.title")}</h2>
            <span className="rounded-full border border-line-soft bg-[var(--bg-soft)] px-2 py-0.5 text-[10px] text-mute">{t("mon.cadence.configured")}</span>
          </div>
          <div className="mt-2 grid gap-2 text-[11.5px] leading-relaxed text-dim md:grid-cols-2">
            <p>{t("mon.cadence.collectors")}</p>
            <p>{t("mon.cadence.review")}</p>
          </div>
          <p className="mt-2 text-[10.5px] leading-relaxed text-mute">{t("mon.cadence.note")}</p>
        </div>
      </section>

      {error && (
        <div className="mb-4 flex items-start gap-2 rounded-[10px] border border-[var(--bad-border)] bg-[var(--bad-soft)] px-3.5 py-2.5 text-[12.5px] text-bad">
          <IconAlert size={14} className="mt-0.5 shrink-0" />
          <span className="flex-1 break-words">{t("mon.errorRun", { detail: error })}</span>
        </div>
      )}

      {(reconcileError || reconcileResult) && (
        <section className="mb-4 rounded-[10px] border border-line bg-[var(--surface)] px-3.5 py-3" aria-live="polite">
          {reconcileError ? (
            <p role="alert" className="text-[12px] text-bad">{t("mon.sync.failedWithDetail", { detail: reconcileError })}</p>
          ) : reconcileResult ? (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-[12.5px] font-semibold">{t("mon.sync.complete")}</h2>
                <span className="text-[10.5px] text-mute">{t("mon.sync.duration", { ms: n(reconcileResult.duration_ms) })}</span>
              </div>
              <div className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-5">
                {([["created", reconcileResult.created], ["updated", reconcileResult.updated], ["unchanged", reconcileResult.unchanged], ["conflicts", reconcileResult.conflicts], ["gaps", reconcileResult.gaps]] as const).map(([key, value]) => (
                  <div key={key} className="rounded-[8px] bg-[var(--surface-2)] px-2.5 py-2">
                    <div className="font-mono text-[17px] font-semibold tabular-nums">{n(value)}</div>
                    <div className="text-[10px] text-mute">{t(`mon.sync.${key}` as never)}</div>
                  </div>
                ))}
              </div>
              {Object.keys(reconcileResult.by_source || {}).length > 0 && (
                <p className="mt-2 text-[10.5px] leading-relaxed text-mute">
                  {t("mon.sync.bySource", { sources: Object.entries(reconcileResult.by_source).map(([source, count]) => `${source}: ${count}`).join(" · ") })}
                </p>
              )}
              <p className="mt-2 text-[10.5px] leading-relaxed text-mute">{t("mon.sync.honesty")}</p>
            </>
          ) : null}
        </section>
      )}

      {booting || (loading && !run) ? (
        <>
          <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
            {[0, 1, 2, 3].map((i) => (
              <div key={i} className="metric h-[104px] shimmer opacity-[.5]" />
            ))}
          </div>
          <div className="mt-4 card h-[260px] shimmer opacity-[.4]" />
        </>
      ) : !clientId ? (
        <Empty
          icon={<IconLayers size={22} />}
          title={t("mon.noClient.title")}
          body={t("mon.noClient.body")}
        />
      ) : !run ? (
        <>
          <Empty
            icon={<IconPulse size={22} />}
            title={t("mon.empty.title")}
            body={t("mon.empty.body")}
            action={
              <div className="flex flex-wrap items-center justify-center gap-2">
                <Link href="/integrations" className="btn-ghost">
                  <IconPlug size={14} />
                  {t("mon.empty.connect")}
                </Link>
                <button className="btn-primary" onClick={runNow} disabled={busy}>
                  <IconRefresh size={14} />
                  {busy ? t("mon.running") : t("mon.empty.cta")}
                </button>
              </div>
            }
          />
          <p className="mx-auto mt-3 max-w-xl text-center text-[11px] leading-relaxed text-mute">
            {t("mon.empty.note")}
          </p>
        </>
      ) : (
        <>
          {/* ── KPI row ──────────────────────────────────────────────── */}
          <div className="grid gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
            <Metric
              label={t("mon.kpi.score")}
              value={`${n(run.score, { maximumFractionDigits: 1 })}%`}
              tone={scoreTone(run.score)}
              hint={t("mon.kpi.scoreHint")}
              icon={<IconPulse size={14} />}
            />
            <Metric
              label={t("mon.kpi.passing")}
              value={n(counts.PASS)}
              tone="ok"
              hint={t("mon.kpi.passingHint")}
              icon={<IconCheck size={14} />}
            />
            <Metric
              label={t("mon.kpi.failing")}
              value={n(counts.FAIL)}
              tone={counts.FAIL ? "bad" : "ok"}
              hint={counts.FAIL ? t("mon.kpi.failingHint") : t("mon.kpi.noneFailing")}
              icon={<IconAlert size={14} />}
            />
            <Metric
              label={t("mon.kpi.drift")}
              value={n(drift.length)}
              tone={drift.length ? "warn" : "ok"}
              hint={drift.length ? t("mon.kpi.driftHint") : t("mon.kpi.noDrift")}
              icon={<IconRefresh size={14} />}
            />
          </div>

          {/* ── run summary strip ────────────────────────────────────── */}
          <div className="card mt-3.5">
            <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[11.5px] text-mute">
                <span className="flex items-center gap-1.5">
                  <IconPulse size={12} />
                  <span className="tabular-nums">
                    {run.sources.length === 1
                      ? t("mon.meta.sourcesOne")
                      : run.sources.length
                        ? t("mon.meta.sources", { count: n(run.sources.length) })
                        : t("mon.meta.noSources")}
                  </span>
                  {run.sources.length > 0 && (
                    <span className="text-dim">{run.sources.join(" · ")}</span>
                  )}
                </span>
                <span className="hidden h-3 w-px bg-[var(--line)] sm:block" aria-hidden="true" />
                <span className="flex items-center gap-1.5">
                  <span>{t("mon.meta.finished")}</span>
                  <span className="tabular-nums text-dim">{d(run.finished_at || run.started_at)}</span>
                </span>
                <span className="hidden h-3 w-px bg-[var(--line)] sm:block" aria-hidden="true" />
                <span className="flex items-center gap-1.5">
                  <span>{t("mon.meta.fingerprint")}</span>
                  <span className="font-mono text-[10px] text-dim">{run.fingerprint.slice(0, 16)}…</span>
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {(["PASS", "FAIL", "ERROR", "NOT_APPLICABLE", "SKIPPED"] as const).map((k) => (
                  <Badge
                    key={k}
                    value={k}
                    label={`${n(counts[k] || 0)}`}
                  />
                ))}
              </div>
            </div>
            <div className="mt-2.5">
              <Bar
                pct={decisive ? (counts.PASS / decisive) * 100 : 0}
                tone={counts.FAIL ? "warn" : "ok"}
              />
            </div>
            {decisive === 0 && (
              <p className="mt-2 text-[10.5px] leading-relaxed text-warn">
                {t("mon.meta.notConnectedCount", { count: n(counts.NOT_APPLICABLE + counts.SKIPPED) })}
              </p>
            )}
          </div>

          {/* ── provider coverage ────────────────────────────────────── */}
          <div className="card mt-3.5">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h2 className="h2">{t("mon.providers.title")}</h2>
              <span className="text-[11.5px] tabular-nums text-mute">
                {t("mon.providers.subtitle", {
                  connected: n(connectedProviders),
                  total: n(PROVIDERS.length),
                  checks: n(totalChecks),
                })}
              </span>
            </div>

            {integrationsFailed && (
              <p className="mt-2 rounded-[8px] border border-[var(--warn-border)] bg-[var(--warn-soft)] px-2.5 py-1.5 text-[11px] leading-relaxed text-warn">
                {t("mon.providers.noIntegration")}
              </p>
            )}

            <div className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
              {PROVIDERS.map((p) => {
                const state = coverage[p.source];
                const outcome = providerOutcomes[p.source];
                const shipped = liveCounts[p.source] ?? p.checks;
                const integration = integrations.find((row) => p.integration.includes(row.provider));
                return (
                  <div
                    key={p.source}
                    className="rounded-[10px] border border-line bg-[var(--surface-2)] px-3 py-2.5"
                  >
                    <div className="flex items-start gap-2">
                      <span className="mt-0.5 shrink-0 opacity-85">
                        <BrandMark provider={p.source} size={19} />
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-[12.5px] font-medium text-[var(--text)]">
                            {p.label}
                          </span>
                          <span
                            className={`pill shrink-0 border text-[9.5px] ${
                              state === "connected"
                                ? "border-[var(--ok-border)] bg-[var(--ok-soft)] text-ok"
                                : "border-line bg-tint-4 text-mute"
                            }`}
                          >
                            {state === "connected"
                              ? t("mon.providers.connected")
                              : state === "available"
                                ? t("mon.providers.notConnected")
                                : t("mon.providers.awaiting")}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-x-2 text-[10.5px] tabular-nums text-mute">
                          <span>
                            {shipped === 1
                              ? t("mon.providers.checksOne")
                              : t("mon.providers.checks", { count: n(shipped) })}
                          </span>
                          {outcome && (
                            <>
                              <span className="text-[var(--line)]">·</span>
                              <span className="text-ok">{t("mon.providers.pass", { count: n(outcome.PASS) })}</span>
                              <span className="text-bad">{t("mon.providers.fail", { count: n(outcome.FAIL) })}</span>
                              {outcome.ERROR > 0 && (
                                <span className="text-warn">
                                  {t("mon.providers.error", { count: n(outcome.ERROR) })}
                                </span>
                              )}
                            </>
                          )}
                          {!outcome && <span className="text-mute">{t("mon.providers.neverRun")}</span>}
                        </div>
                        <p className="mt-1 text-[10px] leading-relaxed text-mute">
                          {state === "connected"
                            ? p.domainOnly
                              ? t("mon.providers.perimeterNote")
                              : t("mon.providers.lastRun", { when: d(run.finished_at || run.started_at) })
                            : state === "available"
                              ? p.domainOnly
                                ? t("mon.providers.perimeterNote")
                                : t("mon.providers.noIntegration")
                              : t("mon.providers.awaitingConnector")}
                        </p>
                        {p.source === "github" && (
                          <p className="mt-1 text-[10px] leading-relaxed text-dim">{t("mon.providers.githubAccountNote")}</p>
                        )}
                        {integration && (integration.last_attempted_at || integration.last_success_at || integration.last_error_at || integration.last_error) && (
                          <div className="mt-2 space-y-0.5 border-t border-line-soft pt-1.5 text-[10px] leading-relaxed text-mute">
                            {integration.last_attempted_at && <div>{t("mon.providers.lastAttempted", { when: d(integration.last_attempted_at) })}</div>}
                            {integration.last_success_at && <div className="text-ok">{t("mon.providers.lastSuccess", { when: d(integration.last_success_at) })}</div>}
                            {integration.last_error_at && <div className="text-warn">{t("mon.providers.lastError", { when: d(integration.last_error_at) })}</div>}
                            {integration.last_error && <p className="whitespace-normal text-bad">{t("mon.providers.diagnostic", { message: integration.last_error })}</p>}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {remediationMessage && <p role="status" className="mt-2 text-[11px] text-dim">{remediationMessage}</p>}

          <div className="card mt-3.5">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h2 className="h2">{t("mon.evidence.title")}</h2>
              <span className="text-[11px] tabular-nums text-mute">{n(evidenceAlerts.length)}</span>
            </div>
            <p className="mt-1 text-[11px] text-mute">{t("mon.evidence.subtitle")}</p>
            {evidenceAlerts.length === 0 ? (
              <p className="mt-3 text-[11.5px] text-dim">{t("mon.evidence.empty")}</p>
            ) : (
              <ul className="mt-3 divide-y divide-[var(--line-soft)]">
                {evidenceAlerts.slice(0, 12).map((item) => (
                  <li key={item.id} className="flex flex-wrap items-center gap-2 py-2">
                    <Badge value={item.review_state} />
                    <span className="min-w-0 flex-1 text-[11.5px]">{item.summary || item.control_id}</span>
                    <span className="font-mono text-[10px] text-mute">{item.framework_id} · {item.control_id}</span>
                    {item.expires_at && <span className="text-[10px] text-warn">{t("mon.evidence.expires", { when: d(item.expires_at) })}</span>}
                  </li>
                ))}
              </ul>
            )}
          </div>

          {/* ── drift ────────────────────────────────────────────────── */}
          {drift.length > 0 && (
            <div className="card mt-3.5 border-[var(--warn-border)]">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h2 className="h2">{t("mon.drift.title")}</h2>
                <span className="text-[11.5px] tabular-nums text-warn">
                  {drift.length === 1
                    ? t("mon.drift.countOne")
                    : t("mon.drift.count", { count: n(drift.length) })}
                </span>
              </div>
              <p className="mt-0.5 text-[11.5px] text-mute">{t("mon.drift.subtitle")}</p>
              <ul className="mt-2.5 space-y-1.5">
                {drift.slice(0, 8).map((r) => (
                  <li
                    key={r.check_id}
                    className="flex items-start gap-2 rounded-[8px] border border-line-soft bg-[var(--surface-2)] px-2.5 py-1.5"
                  >
                    <Badge value={r.severity} />
                    <span className="min-w-0 flex-1 text-[11.5px] leading-snug">
                      <span className="text-dim">{r.title}</span>
                      <span className="text-warn"> — {r.drift}</span>
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-mute">{r.check_id}</span>
                  </li>
                ))}
              </ul>
              {drift.length > 8 && (
                <p className="mt-1.5 text-[10.5px] text-mute tabular-nums">
                  {t("dash.priority.more", { count: n(drift.length - 8) })}
                </p>
              )}
            </div>
          )}

          {/* ── filters + table ──────────────────────────────────────── */}
          <div className="mb-3 mt-4 flex flex-wrap items-center gap-1.5">
            {([
              ["all", t("mon.filter.all", { count: n(results.length) })],
              ["FAIL", t("mon.filter.failing", { count: n(counts.FAIL) })],
              ["PASS", t("mon.filter.passing", { count: n(counts.PASS) })],
              ["OTHER", t("mon.filter.other", { count: n(counts.NOT_APPLICABLE + counts.SKIPPED + counts.ERROR) })],
            ] as const).map(([key, label]) => (
              <button
                key={key}
                onClick={() => setFilter(key)}
                aria-pressed={filter === key}
                className={filter === key ? "btn-primary h-8 px-3 text-[12px]" : "btn-ghost h-8 px-3 text-[12px]"}
              >
                {label}
              </button>
            ))}
            <Link
              href="/dashboard"
              className="ms-auto text-[11.5px] text-mute underline underline-offset-4 hover:text-[var(--text)]"
            >
              {t("mon.meta.portfolioView")}
            </Link>
          </div>

          <div className="card overflow-hidden p-0">
            <div className="overflow-x-auto">
              <table className="table">
                <thead>
                  <tr>
                    <th className="ps-4">{t("mon.table.check")}</th>
                    <th className="w-[104px]">{t("mon.table.status")}</th>
                    <th className="w-[92px]">{t("mon.table.severity")}</th>
                    <th className="w-[190px]">{t("mon.table.observed")}</th>
                    <th className="w-[136px] pe-4">{t("mon.table.controls")}</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((r) => (
                    <tr key={r.check_id}>
                      <td className="ps-4">
                        <div className="text-[12.5px] font-medium leading-snug text-[var(--text)]">
                          {r.title}
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[10px] text-mute">
                          <span className="font-mono">{r.check_id}</span>
                          <span className="text-[var(--line)]">·</span>
                          <span>{sourceOf(r)}</span>
                        </div>
                        {r.message && (
                          <div className="mt-0.5 text-[10.5px] leading-snug text-dim">{r.message}</div>
                        )}
                        {r.drift && (
                          <div className="mt-1 text-[10.5px] leading-snug text-warn">
                            {t("mon.table.drift", { value: r.drift })}
                          </div>
                        )}
                      </td>
                      <td>
                        <Badge value={r.outcome} />
                      </td>
                      <td>
                        <Badge value={r.severity} />
                      </td>
                      <td className="max-w-[190px] truncate font-mono text-[10.5px] text-dim">
                        {observedText(r.observed)}
                      </td>
                      <td className="pe-4 text-[10.5px] text-mute">
                        <span className="line-clamp-2">{r.controls.slice(0, 3).join(", ") || "—"}</span>
                        {(r.outcome === "FAIL" || r.outcome === "ERROR") && (
                          <div className="mt-1 flex flex-wrap gap-1">
                            <button className="btn btn-xs" disabled={remediationBusy === r.check_id} onClick={() => createRemediation("commitment", r)}>
                              {t("mon.remediation.commitment")}
                            </button>
                            <button className="btn btn-xs" disabled={remediationBusy === r.check_id} onClick={() => createRemediation("risk", r)}>
                              {t("mon.remediation.risk")}
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {visible.length === 0 && (
              <div className="px-4 py-10 text-center text-[12px] text-mute">
                {results.length === 0 ? t("mon.table.emptyAll") : t("mon.table.empty")}
              </div>
            )}
          </div>

          {/* ── run history ──────────────────────────────────────────── */}
          <div className="card mt-3.5">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h2 className="h2">{t("mon.history.title")}</h2>
              <span className="text-[11.5px] tabular-nums text-mute">
                {t("mon.history.subtitle", { count: n(history.length) })}
              </span>
            </div>
            {historyFailed ? (
              <p className="mt-2 rounded-[8px] border border-[var(--warn-border)] bg-[var(--warn-soft)] px-2.5 py-1.5 text-[11px] leading-relaxed text-warn">
                {t("mon.history.unavailable")}
              </p>
            ) : history.length === 0 ? (
              <p className="mt-2 text-[11.5px] leading-relaxed text-mute">{t("mon.history.empty")}</p>
            ) : (
              <ul className="mt-2 divide-y divide-[var(--line-soft)]">
                {history.slice(0, 8).map((h, i) => (
                  <li key={`${h.created_at}-${i}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-1.5">
                    <span className="shrink-0 text-[11.5px] tabular-nums text-dim">{d(h.created_at)}</span>
                    <span className="min-w-0 flex-1 truncate text-[11.5px] text-mute">
                      {t("mon.history.actor")}: <span className="text-dim">{h.actor_email || t("dash.activity.actorSystem")}</span>
                    </span>
                    <span className="shrink-0 rounded-full border border-line bg-tint-4 px-2 py-px font-mono text-[9.5px] text-mute">
                      {h.object_id.slice(0, 8)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <p className="mt-4 border-t border-line pt-3.5 text-[10.5px] leading-relaxed text-mute">
            {t("mon.footnote")}
          </p>

          {catalogueFailed && (
            <p className="mt-1.5 flex items-center gap-1.5 text-[10px] leading-relaxed text-mute">
              <IconShield size={11} />
              {t("mon.providers.catalogueFallback")}
            </p>
          )}
        </>
      )}
    </AppShell>
  );
}
