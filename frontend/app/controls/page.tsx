"use client";

/**
 * Enterprise control register.
 *
 * The page is deliberately driven by two server-owned sources:
 *   - /controls returns the actual controls in the client's declared scope,
 *     live evidence counts, applicability, ownership and deciding signals.
 *   - /readiness returns the canonical weighted score and state totals.
 *
 * No score is calculated from the currently filtered or paginated browser rows.
 * Automation is shown as evidence, never represented as human auditor sign-off.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { StatusBadge } from "@/components/ui/DataTable";
import { SlideOver } from "@/components/ui/SlideOver";
import { useToast } from "@/components/ui/Toast";
import { ApiError, api, getSelectedClient } from "@/lib/api";
import type { ControlState } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import type { MessageKey } from "@/lib/i18n";
import {
  IconAlert,
  IconArrowRight,
  IconCheck,
  IconChevronRight,
  IconClock,
  IconClose,
  IconDoc,
  IconExternal,
  IconFilter,
  IconLayers,
  IconRefresh,
  IconSearch,
  IconShield,
  IconUser,
} from "@/components/ui/Icons";

/* --------------------------------------------------------------------- types */

type Signal = {
  source?: string;
  ref?: string;
  direction?: string;
  severity?: string;
  detail?: string;
};

type RegisterRow = ControlState & {
  why?: string;
  source?: string;
  source_ref?: string;
  severity?: string;
  guidance?: string;
  signed_off_at?: string | null;
  updated_at?: string | null;
  observed_state?: string;
  score_state?: string;
  human_assessed?: boolean;
  signals_available?: boolean;
  signals?: Signal[];
  signals_count?: number;
  signals_truncated?: boolean;
};

type StateTotals = {
  implemented: number;
  partial: number;
  gap: number;
  not_assessed: number;
  not_applicable: number;
};

type FrameworkProgress = StateTotals & {
  framework_id: string;
  name: string;
  total: number;
  applicable: number;
  score_pct: number | null;
  score_available: boolean;
  verdict: string;
  assessed: number;
  assessment_coverage_pct: number;
  human_signed_off: number;
  awaiting_human_review: number;
  weight_applicable: number;
  weight_earned: number;
  score_numerator_weight: number;
  score_denominator_weight: number;
  scope_total_weight: number;
  assessed_weight: number;
  assessment_weight_coverage_pct: number;
  weight_by_state: Record<string, number>;
  weight_excluded: number;
  weight_excluded_by_source: Record<string, number>;
  not_applicable_by_source: Record<string, number>;
  evidence_count: number;
  controls_with_evidence: number;
  evidence_with_files: number;
  evidence_by_review_state: Record<string, number>;
  observed_by_state: Record<string, number>;
  automated_observations: number;
  automated_signal_count: number;
  signals_available: boolean;
  automated_overrides: number;
  assessment_conflicts: number;
  human_justified_exclusions: number;
};

type ReadinessSummary = {
  client_id: string;
  overall_pct: number;
  score_available: boolean;
  verdict: string;
  score_basis: string;
  weight_applicable: number;
  weight_earned: number;
  score_numerator_weight: number;
  score_denominator_weight: number;
  scope_total_weight: number;
  assessed_weight: number;
  assessment_weight_coverage_pct: number;
  weight_by_state: Record<string, number>;
  weight_excluded: number;
  weight_excluded_by_source: Record<string, number>;
  not_applicable_by_source: Record<string, number>;
  score_methodology: Record<string, unknown>;
  applicable_controls: number;
  scope_controls: number;
  assessment_coverage_pct: number;
  evidence_count: number;
  controls_with_evidence: number;
  evidence_with_files: number;
  evidence_by_review_state: Record<string, number>;
  observed_totals: StateTotals;
  automated_observations: number;
  automated_signal_count: number;
  signals_available: boolean;
  automated_overrides: number;
  assessment_conflicts: number;
  human_justified_exclusions: number;
  calculated_at: string;
  scope_source: string;
  scope_is_legacy: boolean;
  catalogue_framework_count: number;
  totals: StateTotals;
  open_gaps: number;
  assessed: number;
  denominator: number;
  human_signed_off: number;
  awaiting_human_review: number;
  frameworks: FrameworkProgress[];
};

type Membership = {
  role: string;
  assigned_controls: string[];
  is_active: boolean;
};

const STATES = [
  "implemented",
  "partial",
  "gap",
  "not_assessed",
  "not_applicable",
] as const;

const STATE_KEY: Record<(typeof STATES)[number], MessageKey> = {
  implemented: "status.implemented",
  partial: "status.partial",
  gap: "status.gap",
  not_assessed: "status.not_assessed",
  not_applicable: "status.not_applicable",
};

const STATE_TONE: Record<string, string> = {
  implemented: "ok",
  partial: "warn",
  gap: "bad",
  not_assessed: "muted",
  not_applicable: "muted",
};

const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const PAGE_SIZE = 40;

/* ------------------------------------------------------------------- helpers */

function countTotal(totals?: StateTotals): number {
  if (!totals) return 0;
  return totals.implemented + totals.partial + totals.gap +
    totals.not_assessed + totals.not_applicable;
}

function safePercent(value: number | undefined): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, value));
}

function severityTone(value?: string): string {
  if (value === "critical" || value === "high") return "bad";
  if (value === "medium") return "warn";
  if (value === "low") return "info";
  return "muted";
}

/* --------------------------------------------------------------------- page */

export default function ControlsPage() {
  const { t } = useI18n();
  const toast = useToast();

  const [rows, setRows] = useState<RegisterRow[]>([]);
  const [readiness, setReadiness] = useState<ReadinessSummary | null>(null);
  const [membership, setMembership] = useState<Membership | null>(null);
  const [loading, setLoading] = useState(true);
  const [reconciling, setReconciling] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [query, setQuery] = useState("");
  const [frameworkId, setFrameworkId] = useState("");
  const [state, setState] = useState("");
  const [observedState, setObservedState] = useState("");
  const [source, setSource] = useState("");
  const [onlyProblems, setOnlyProblems] = useState(false);
  const [sortBy, setSortBy] = useState("priority");
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<RegisterRow | null>(null);

  const load = useCallback(async () => {
    const clientId = getSelectedClient();
    if (!clientId) {
      setRows([]);
      setReadiness(null);
      setMembership(null);
      setError(null);
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const [list, summary, access] = await Promise.all([
        api<RegisterRow[]>(`/api/clients/${clientId}/controls?limit=2000`),
        api<ReadinessSummary>(`/api/clients/${clientId}/readiness`),
        api<Membership>(`/api/clients/${clientId}/membership`),
      ]);
      setRows(Array.isArray(list) ? list : []);
      setReadiness(summary && Array.isArray(summary.frameworks) ? summary : null);
      setMembership(access && typeof access.role === "string" ? access : null);
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        setMembership(null);
      }
      setError(err instanceof Error ? err.message : t("ctrl.loadFailed"));
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    const requestedState = new URLSearchParams(window.location.search).get("state") || "";
    if (STATES.includes(requestedState as (typeof STATES)[number])) {
      setState(requestedState);
    }
    const sync = () => {
      setSelected(null);
      setPage(0);
      void load();
    };
    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener("compliance:client-changed", sync);
      window.removeEventListener("storage", sync);
    };
  }, [load]);

  useEffect(() => {
    setPage(0);
  }, [query, frameworkId, state, observedState, source, onlyProblems, sortBy]);

  const frameworkName = useMemo(() => {
    const map = new Map<string, string>();
    for (const item of readiness?.frameworks ?? []) {
      map.set(item.framework_id, item.name || item.framework_id);
    }
    return map;
  }, [readiness]);

  const sources = useMemo(
    () => Array.from(new Set(rows.map((row) => row.source || "manual"))).sort(),
    [rows],
  );

  const filtered = useMemo(() => {
    const needle = query.trim().toLocaleLowerCase();
    return rows.filter((row) => {
      if (frameworkId && row.framework_id !== frameworkId) return false;
      if (state && row.state !== state) return false;
      if (observedState && (row.observed_state || "not_assessed") !== observedState) return false;
      if (source && (row.source || "manual") !== source) return false;
      if (onlyProblems && !["gap", "partial", "not_assessed"].includes(row.state) && !["gap", "partial"].includes(row.observed_state || "")) return false;
      if (!needle) return true;
      const haystack = [
        row.ref,
        row.title,
        row.objective,
        row.guidance,
        row.control_id,
        frameworkName.get(row.framework_id) ?? row.framework_id,
        row.owner,
        row.why,
      ].join(" ").toLocaleLowerCase();
      return haystack.includes(needle);
    });
  }, [rows, query, frameworkId, state, observedState, source, onlyProblems, frameworkName]);

  const sorted = useMemo(() => {
    const statusRank: Record<string, number> = {
      gap: 0, partial: 1, not_assessed: 2, implemented: 3, not_applicable: 4,
    };
    return [...filtered].sort((a, b) => {
      if (sortBy === "due") {
        const ad = a.due || "9999-12-31";
        const bd = b.due || "9999-12-31";
        return ad.localeCompare(bd) || a.title.localeCompare(b.title);
      }
      if (sortBy === "control") return a.title.localeCompare(b.title);
      if (sortBy === "owner") return (a.owner || "").localeCompare(b.owner || "");
      return (statusRank[a.score_state || a.state] ?? 9) - (statusRank[b.score_state || b.state] ?? 9) ||
        (SEVERITY_RANK[a.severity || ""] ?? 5) - (SEVERITY_RANK[b.severity || ""] ?? 5) ||
        a.framework_id.localeCompare(b.framework_id) ||
        a.control_id.localeCompare(b.control_id);
    });
  }, [filtered, sortBy]);

  const pageCount = Math.max(1, Math.ceil(sorted.length / PAGE_SIZE));
  const pageRows = sorted.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  const totalControls = countTotal(readiness?.totals);
  const pct = safePercent(readiness?.overall_pct);
  const coverage = safePercent(readiness?.assessment_coverage_pct);
  const evidenceItems = rows.reduce((sum, row) => sum + Math.max(0, row.evidence_count || 0), 0);
  const canManage = !!membership && membership.is_active &&
    ["admin", "compliance_manager"].includes(membership.role);
  const hasFilters = !!(query || frameworkId || state || observedState || source || onlyProblems);

  function canWriteControl(row: RegisterRow): boolean {
    if (!membership || !membership.is_active) return false;
    if (["admin", "compliance_manager"].includes(membership.role)) return true;
    return membership.role === "employee" && membership.assigned_controls.includes(row.control_id);
  }

  function clearFilters() {
    setQuery("");
    setFrameworkId("");
    setState("");
    setObservedState("");
    setSource("");
    setOnlyProblems(false);
  }

  async function reconcile() {
    const clientId = getSelectedClient();
    if (!clientId || !canManage || reconciling) return;
    setReconciling(true);
    try {
      await api(`/api/clients/${clientId}/reconcile`, { method: "POST" });
      toast.success(t("ctrl.reconciled"));
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("ctrl.reconcileFailed"));
    } finally {
      setReconciling(false);
    }
  }

  return (
    <AppShell>
      <div className="shell py-7 pb-12">
        {/* ------------------------------------------------------- page heading */}
        <header className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 max-w-[68ch]">
            <div className="eyebrow flex items-center gap-2">
              <span>{t("nav.group.compliance")}</span>
              <IconChevronRight size={11} />
              <span>{t("ctrl.title")}</span>
            </div>
            <h1 className="mt-2 text-[27px] font-semibold tracking-[-.035em] text-[var(--text)] sm:text-[32px]">
              {t("ctrl.title")}
            </h1>
            <p className="mt-2 max-w-[64ch] text-[13px] leading-relaxed text-dim">
              {t("ctrl.subtitle")}
            </p>
            {readiness && (
              <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-mute">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-1.5 w-1.5 rounded-full bg-ok-fill" />
                  {t("ctrl.liveRegister")}
                </span>
                <span>{t("ctrl.scopeSummary", {
                  frameworks: readiness.frameworks.length,
                  controls: totalControls,
                })}</span>
              </div>
            )}
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            {canManage && (
              <button
                type="button"
                className="btn-primary"
                onClick={() => void reconcile()}
                disabled={loading || reconciling}
              >
                <IconRefresh size={13} className={reconciling ? "animate-spin" : ""} />
                {reconciling ? t("ctrl.reconciling") : t("ctrl.reconcile")}
              </button>
            )}
            <button type="button" className="btn-ghost" onClick={() => void load()} disabled={loading}>
              <IconRefresh size={13} className={loading ? "animate-spin" : ""} />
              {t("ctrl.refresh")}
            </button>
            <Link href="/frameworks" className="btn-ghost">
              <IconLayers size={13} />
              {t("ctrl.manageFrameworks")}
              <IconExternal size={11} />
            </Link>
          </div>
        </header>

        {error && (
          <div role="alert" className="mt-5 flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius)] border border-bad-border bg-bad-soft px-4 py-3 text-[12.5px] text-bad">
            <span className="flex items-start gap-2">
              <IconAlert size={14} className="mt-0.5 shrink-0" />
              {error}
            </span>
            <button type="button" className="btn-ghost !border-bad-border !text-bad" onClick={() => void load()}>
              {t("ctrl.retry")}
            </button>
          </div>
        )}

        {(readiness?.signals_available === false || rows.some((row) => row.signals_available === false)) && (
          <div role="alert" className="mt-4 flex items-start gap-2.5 rounded-[var(--radius)] border border-warn-border bg-warn-soft px-3.5 py-3 text-[11.5px] leading-relaxed">
            <IconAlert size={14} className="mt-0.5 shrink-0 text-warn" />
            <div>
              <p className="font-semibold text-[var(--text)]">{t("ctrl.signalsUnavailableTitle")}</p>
              <p className="mt-1 text-dim">{t("ctrl.signalsUnavailableBody")}</p>
              <button type="button" className="btn-ghost mt-2 !px-2 !py-1" onClick={() => void load()} disabled={loading}>
                <IconRefresh size={11} className={loading ? "animate-spin" : ""} /> {t("ctrl.retry")}
              </button>
            </div>
          </div>
        )}

        {/* -------------------------------------------------------- score hero */}
        {loading && !readiness ? (
          <div className="mt-6 grid gap-3 lg:grid-cols-[1.25fr_2fr]">
            <div className="shimmer h-40 rounded-[var(--radius)]" />
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              {Array.from({ length: 4 }).map((_, index) => <div key={index} className="shimmer h-40 rounded-[var(--radius)]" />)}
            </div>
          </div>
        ) : readiness ? (
          <section className="mt-6 grid gap-3 lg:grid-cols-[1.22fr_2fr]" aria-label={t("ctrl.summary") }>
            <div className="relative overflow-hidden rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4 sm:p-5">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <p className="panel-title">{t("ctrl.implementationScore")}</p>
                  <p className="mt-1 text-[11px] text-mute">{t("ctrl.weightedScoreDescription")}</p>
                </div>
                <span className="rounded-full border border-line bg-[var(--bg-soft)] px-2 py-1 font-mono text-[9px] uppercase tracking-[.08em] text-dim">
                  {t("ctrl.live")}
                </span>
              </div>
              <div className="mt-4 flex items-center gap-4">
                <div
                  className="relative grid h-[92px] w-[92px] shrink-0 place-items-center rounded-full"
                  style={{ background: `conic-gradient(var(--ok-fill) ${pct}%, var(--line) ${pct}% 100%)` }}
                  role="img"
                  aria-label={t("ctrl.scoreAccessible", { value: pct.toFixed(1) })}
                >
                  <div className="grid h-[76px] w-[76px] place-items-center rounded-full border border-line bg-[var(--surface)]">
                    <span className="font-mono text-[21px] font-semibold tabular-nums text-[var(--text)]">{readiness.score_available ? `${pct.toFixed(1)}%` : "—"}</span>
                  </div>
                </div>
                <div className="min-w-0">
                  <p className="text-[13px] font-semibold text-[var(--text)]">{readiness.score_available ? t("ctrl.implementationScore") : t("ctrl.notYetAssessed")}</p>
                  <p className="mt-1 text-[11.5px] leading-relaxed text-dim">
                    {t("ctrl.scoreCounts", {
                      implemented: readiness.totals.implemented,
                      applicable: readiness.denominator,
                    })}
                  </p>
                  <p className="mt-2 inline-flex items-center gap-1.5 text-[10.5px] text-mute">
                    <IconShield size={11} />
                    {t("ctrl.humanAssessmentSeparate")}
                  </p>
                </div>
              </div>
              <div className="mt-4 border-t border-line-soft pt-3">
                <div className="flex items-center justify-between gap-3 text-[10.5px]">
                  <span className="text-dim">{t("ctrl.classifiedCoverage")}</span>
                  <span className="font-mono tabular-nums text-[var(--text)]">{coverage.toFixed(1)}%</span>
                </div>
                <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-[var(--bg-soft)]">
                  <div className="h-full rounded-full bg-info-fill transition-[width] duration-500" style={{ width: `${coverage}%` }} />
                </div>
                <p className="mt-1.5 text-[10px] leading-relaxed text-mute">
                  {t("ctrl.coverageCounts", { assessed: readiness.assessed, total: readiness.denominator })}
                </p>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
              <MetricCard
                label={t("ctrl.totalInScope")}
                value={totalControls}
                detail={t("ctrl.activeFrameworks", { count: readiness.frameworks.length })}
                icon={<IconLayers size={15} />}
                tone="neutral"
              />
              <MetricCard
                label={t("ctrl.applicable")}
                value={readiness.denominator}
                detail={t("ctrl.excludedDetail", { count: readiness.totals.not_applicable })}
                icon={<IconShield size={15} />}
                tone="neutral"
              />
              <MetricCard
                label={t("ctrl.implemented")}
                value={readiness.totals.implemented}
                detail={t("ctrl.humanSignedOffCount", { count: readiness.human_signed_off })}
                icon={<IconCheck size={15} />}
                tone="ok"
              />
              <MetricCard
                label={t("ctrl.needsAttention")}
                value={readiness.totals.gap + readiness.totals.partial}
                detail={t("ctrl.gapAndPartial", { gaps: readiness.totals.gap, partial: readiness.totals.partial })}
                icon={<IconAlert size={15} />}
                tone="bad"
              />
              <MetricCard
                label={t("ctrl.notAssessed")}
                value={readiness.totals.not_assessed}
                detail={t("ctrl.awaitingHuman", { count: readiness.awaiting_human_review })}
                icon={<IconClock size={15} />}
                tone="warn"
              />
              <MetricCard
                label={t("status.not_applicable")}
                value={readiness.totals.not_applicable}
                detail={t("ctrl.excludedFromScore")}
                icon={<IconFilter size={15} />}
                tone="neutral"
              />
            </div>
          </section>
        ) : null}

        {readiness && (
          <section className="mt-3 grid grid-cols-2 gap-3 rounded-[var(--radius)] border border-line bg-[var(--surface)] p-3.5 sm:grid-cols-3 xl:grid-cols-4" aria-label={t("ctrl.scoreDetails")}>
            <ScoreFact label={t("ctrl.weightEarnedOfApplicable")} value={`${readiness.score_numerator_weight.toFixed(2)} / ${readiness.score_denominator_weight.toFixed(2)}`} detail={t("ctrl.scoreBasis", { basis: readiness.score_basis })} />
            <ScoreFact label={t("ctrl.assessmentWeightCoverage")} value={`${readiness.assessment_weight_coverage_pct.toFixed(1)}%`} detail={t("ctrl.assessedWeightDetail", { weight: readiness.assessed_weight.toFixed(2) })} />
            <ScoreFact label={t("ctrl.evidenceRecords")} value={String(readiness.evidence_count)} detail={t("ctrl.evidenceRecordsDetail", { controls: readiness.controls_with_evidence, files: readiness.evidence_with_files })} />
            <ScoreFact label={t("ctrl.automatedObservations")} value={String(readiness.automated_observations)} detail={t("ctrl.automatedObservationDetail", { implemented: readiness.observed_totals.implemented, partial: readiness.observed_totals.partial, gaps: readiness.observed_totals.gap, signals: readiness.automated_signal_count })} />
            <ScoreFact label={t("ctrl.automatedOverrides")} value={String(readiness.assessment_conflicts)} detail={t("ctrl.automatedConflictDetail", { count: readiness.assessment_conflicts })} />
            <ScoreFact label={t("ctrl.humanReviewQueue")} value={String(readiness.awaiting_human_review)} detail={t("ctrl.humanSignedOffCount", { count: readiness.human_signed_off })} />
            <ScoreFact label={t("ctrl.excludedWeight")} value={readiness.weight_excluded.toFixed(2)} detail={t("ctrl.exclusionBreakdown", { facts: readiness.not_applicable_by_source.client_facts ?? 0, human: readiness.not_applicable_by_source.human_justified ?? 0 })} />
          </section>
        )}

        {readiness && (
          <details className="mt-3 rounded-[var(--radius)] border border-line bg-[var(--surface)] p-3.5">
            <summary className="cursor-pointer list-none text-[12px] font-semibold text-[var(--text)] marker:hidden">
              <span className="inline-flex items-center gap-2"><IconShield size={13} />{t("ctrl.scoreMethodology")}</span>
              <p className="mt-1 text-[10.5px] font-normal text-mute">{t("ctrl.scoreMethodologyHint")}</p>
            </summary>
            <div className="mt-3 grid gap-3 border-t border-line-soft pt-3 md:grid-cols-2">
              <div>
                <p className="panel-title">{t("ctrl.scoreMethodologyFormula")}</p>
                <code className="mt-2 block whitespace-normal rounded-[var(--radius-sm)] border border-line bg-[var(--bg-soft)] p-2.5 text-[10.5px] leading-relaxed text-dim">
                  {typeof readiness.score_methodology.formula === "string" ? readiness.score_methodology.formula : "100 × earned applicable control weight ÷ total applicable control weight"}
                </code>
                <p className="mt-2 text-[10.5px] leading-relaxed text-dim">{t("ctrl.scoreMethodologyExcluded")}</p>
              </div>
              <div>
                <p className="panel-title">{t("ctrl.scoreMethodologyCredits")}</p>
                <div className="mt-2 grid grid-cols-2 gap-2">
                  {STATES.filter((key) => key !== "not_applicable").map((key) => {
                    const credits = readiness.score_methodology.state_credit;
                    const credit = credits && typeof credits === "object" ? (credits as Record<string, unknown>)[key] : undefined;
                    return (
                      <div key={key} className="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-line-soft bg-[var(--bg-soft)] px-2.5 py-2">
                        <span className="text-[10.5px] text-dim">{t(STATE_KEY[key])}</span>
                        <span className="font-mono text-[11px] font-semibold tabular-nums text-[var(--text)]">{typeof credit === "number" ? `${(credit * 100).toFixed(0)}%` : "—"}</span>
                      </div>
                    );
                  })}
                </div>
                <p className="mt-2 text-[10.5px] leading-relaxed text-dim">{t("ctrl.scoreMethodologyOverride")}</p>
              </div>
            </div>
          </details>
        )}

        {readiness && (
          <section className="mt-3 rounded-[var(--radius)] border border-line bg-[var(--surface)] p-3.5" aria-label={t("ctrl.evidenceLifecycle")}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-[12px] font-semibold text-[var(--text)]">{t("ctrl.evidenceLifecycle")}</h2>
                <p className="mt-0.5 text-[10.5px] text-mute">{t("ctrl.evidenceLifecycleHint", { count: readiness.evidence_count })}</p>
              </div>
              <span className="font-mono text-[10px] text-dim">{t("ctrl.evidenceFilesAttached", { count: readiness.evidence_with_files })}</span>
            </div>
            <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-5">
              {(["current", "due_soon", "overdue", "expired", "flagged"] as const).map((key) => (
                <div key={key} className="rounded-[var(--radius-sm)] border border-line-soft bg-[var(--bg-soft)] px-3 py-2">
                  <p className="text-[10px] text-mute">{t(`ctrl.evidenceReview.${key}` as MessageKey)}</p>
                  <p className="mt-1 font-mono text-[17px] font-semibold tabular-nums text-[var(--text)]">{readiness.evidence_by_review_state[key] ?? 0}</p>
                </div>
              ))}
            </div>
          </section>
        )}

        {readiness?.scope_is_legacy && readiness.frameworks.length > 12 && (
          <div role="status" className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius)] border border-warn-border bg-warn-soft px-3.5 py-3 text-[11.5px]">
            <div className="min-w-0">
              <p className="font-semibold text-[var(--text)]">{t("ctrl.legacyScopeTitle")}</p>
              <p className="mt-1 leading-relaxed text-dim">{t("ctrl.legacyScopeBody", { count: readiness.frameworks.length })}</p>
            </div>
            <Link href="/frameworks" className="btn-ghost shrink-0">{t("ctrl.reviewScope")} <IconArrowRight size={12} /></Link>
          </div>
        )}

        {/* ----------------------------------------------- framework scope strip */}
        {readiness && readiness.frameworks.length > 0 && (
          <section className="mt-5 rounded-[var(--radius)] border border-line bg-[var(--surface)] p-3.5 sm:p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-[12px] font-semibold text-[var(--text)]">{t("ctrl.frameworkScope")}</h2>
                <p className="mt-0.5 text-[10.5px] text-mute">{t("ctrl.frameworkScopeHint")}</p>
              </div>
              <button type="button" className="btn-ghost !px-2 !py-1 !text-[10.5px]" onClick={() => setFrameworkId("") }>
                {t("ctrl.viewAllFrameworks")}
                <IconArrowRight size={11} />
              </button>
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              {readiness.frameworks.map((item) => (
                <button
                  key={item.framework_id}
                  type="button"
                  onClick={() => setFrameworkId((current) => current === item.framework_id ? "" : item.framework_id)}
                  aria-pressed={frameworkId === item.framework_id}
                  className={`min-w-[190px] flex-1 rounded-[var(--radius-sm)] border px-3 py-2 text-start transition ${frameworkId === item.framework_id ? "border-[var(--accent-border)] bg-[var(--accent-tint)]" : "border-line bg-[var(--bg-soft)] hover:border-[var(--chrome-plate-line)]"}`}
                >
                  <span className="flex items-center justify-between gap-2">
                    <span className="truncate text-[11.5px] font-medium text-[var(--text)]">{item.name}</span>
                    <span className="font-mono text-[10.5px] tabular-nums text-dim">{item.score_available && item.score_pct !== null ? `${item.score_pct.toFixed(1)}%` : "—"}</span>
                  </span>
                  <span className="mt-1.5 block h-1 overflow-hidden rounded-full bg-[var(--line)]">
                    <span className="block h-full rounded-full bg-ok-fill" style={{ width: `${item.score_available && item.score_pct !== null ? safePercent(item.score_pct) : 0}%` }} />
                  </span>
                  <span className="mt-1.5 flex flex-wrap gap-x-2 text-[9.5px] text-mute">
                    <span>{t("ctrl.countImplemented", { count: item.implemented })}</span>
                    <span>{t("ctrl.countGaps", { count: item.gap })}</span>
                    <span>{t("ctrl.countUnassessed", { count: item.not_assessed })}</span>
                    <span>{t("ctrl.evidenceShort", { count: item.evidence_count })}</span>
                    <span>{t("ctrl.automatedObservedShort", { count: item.automated_observations })}</span>
                    {item.assessment_conflicts > 0 && <span className="text-bad">{t("ctrl.automatedOverrideShort", { count: item.assessment_conflicts })}</span>}
                  </span>
                </button>
              ))}
            </div>
          </section>
        )}

        {/* --------------------------------------------- workflow disclaimer */}
        <div className="mt-5 flex items-start gap-2.5 rounded-[var(--radius)] border border-info-border bg-info-soft px-3.5 py-3 text-[11.5px] leading-relaxed text-dim">
          <IconShield size={14} className="mt-0.5 shrink-0 text-info" />
          <p>{t("ctrl.claimsGuidance")}</p>
        </div>

        {/* -------------------------------------------------------- work queue */}
        <section className="mt-5">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <h2 className="text-[15px] font-semibold tracking-tight text-[var(--text)]">{t("ctrl.controlRegister")}</h2>
              <p className="mt-1 text-[11.5px] text-mute">{t("ctrl.registerDescription")}</p>
            </div>
            <div className="font-mono text-[10.5px] tabular-nums text-mute">
              {t("ctrl.showing", { shown: sorted.length, total: rows.length })}
            </div>
          </div>

          {/* Search + filters */}
          <div className="mt-3 rounded-[var(--radius)] border border-line bg-[var(--surface)] p-3">
            <div className="grid gap-2 lg:grid-cols-[minmax(220px,1fr)_repeat(4,minmax(135px,180px))_auto]">
              <label className="relative block">
                <IconSearch size={14} className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-mute" />
                <input
                  className="input !ps-9"
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder={t("ctrl.search")}
                  aria-label={t("ctrl.searchAria")}
                  maxLength={160}
                />
              </label>
              <select className="input" value={frameworkId} onChange={(event) => setFrameworkId(event.target.value)} aria-label={t("ctrl.framework")}>
                <option value="">{t("ctrl.allFrameworks")}</option>
                {(readiness?.frameworks ?? []).map((item) => (
                  <option key={item.framework_id} value={item.framework_id}>{item.name}</option>
                ))}
              </select>
              <select className="input" value={state} onChange={(event) => setState(event.target.value)} aria-label={t("ctrl.humanState")}>
                <option value="">{t("ctrl.allStates")}</option>
                {STATES.map((item) => <option key={item} value={item}>{t(STATE_KEY[item])}</option>)}
              </select>
              <select className="input" value={observedState} onChange={(event) => setObservedState(event.target.value)} aria-label={t("ctrl.observedState")}>
                <option value="">{t("ctrl.allObservedStates")}</option>
                <option value="not_assessed">{t("ctrl.noObservedSignal")}</option>
                <option value="implemented">{t("ctrl.observedPass")}</option>
                <option value="partial">{t("status.partial")}</option>
                <option value="gap">{t("status.gap")}</option>
                <option value="not_applicable">{t("status.not_applicable")}</option>
              </select>
              <select className="input" value={source} onChange={(event) => setSource(event.target.value)} aria-label={t("ctrl.sourceFilter")}>
                <option value="">{t("ctrl.allSources")}</option>
                {sources.map((item) => <option key={item} value={item}>{item === "manual" ? t("ctrl.source.manual") : item}</option>)}
              </select>
              <label className="flex items-center justify-start gap-2 rounded-[var(--radius-sm)] border border-line bg-[var(--bg-soft)] px-3 text-[11px] text-dim">
                <input type="checkbox" checked={onlyProblems} onChange={(event) => setOnlyProblems(event.target.checked)} />
                {t("ctrl.onlyProblems")}
              </label>
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-line-soft pt-3">
              <div className="flex flex-wrap gap-1.5" aria-label={t("ctrl.quickFilters")}>
                <QuickFilter label={t("ctrl.filter.all")} count={totalControls} active={!state && !observedState && !onlyProblems} onClick={() => { setState(""); setObservedState(""); setOnlyProblems(false); }} />
                <QuickFilter label={t("ctrl.filter.gap")} count={readiness?.totals.gap ?? 0} active={state === "gap" && !observedState} onClick={() => { setState("gap"); setObservedState(""); setOnlyProblems(false); }} tone="bad" />
                <QuickFilter label={t("ctrl.filter.partial")} count={readiness?.totals.partial ?? 0} active={state === "partial" && !observedState} onClick={() => { setState("partial"); setObservedState(""); setOnlyProblems(false); }} tone="warn" />
                <QuickFilter label={t("ctrl.filter.unassessed")} count={readiness?.totals.not_assessed ?? 0} active={state === "not_assessed" && !observedState} onClick={() => { setState("not_assessed"); setObservedState(""); setOnlyProblems(false); }} />
                <QuickFilter label={t("ctrl.filter.implemented")} count={readiness?.totals.implemented ?? 0} active={state === "implemented" && !observedState} onClick={() => { setState("implemented"); setObservedState(""); setOnlyProblems(false); }} tone="ok" />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <label className="flex items-center gap-1.5 text-[10.5px] text-mute">
                  <IconFilter size={12} />
                  {t("ctrl.sortBy")}
                  <select className="input h-8 w-auto min-w-[124px]" value={sortBy} onChange={(event) => setSortBy(event.target.value)}>
                    <option value="priority">{t("ctrl.sort.priority")}</option>
                    <option value="due">{t("ctrl.sort.due")}</option>
                    <option value="control">{t("ctrl.sort.control")}</option>
                    <option value="owner">{t("ctrl.sort.owner")}</option>
                  </select>
                </label>
                {hasFilters && (
                  <button type="button" className="btn-ghost !px-2 !py-1 !text-[10.5px]" onClick={clearFilters}>
                    <IconClose size={11} />
                    {t("ctrl.clearFilters")}
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Controls table */}
          <div className="mt-3 overflow-hidden rounded-[var(--radius)] border border-line bg-[var(--surface)]">
            {loading ? (
              <div className="space-y-0 divide-y divide-[var(--line-soft)]">
                {Array.from({ length: 7 }).map((_, index) => (
                  <div key={index} className="flex items-center gap-4 px-4 py-4">
                    <div className="shimmer h-4 w-16 rounded" />
                    <div className="min-w-0 flex-1 space-y-2"><div className="shimmer h-3 w-1/3 rounded" /><div className="shimmer h-2.5 w-2/3 rounded" /></div>
                    <div className="shimmer h-5 w-20 rounded-full" />
                  </div>
                ))}
              </div>
            ) : !readiness || readiness.frameworks.length === 0 ? (
              <div className="p-6">
                <Empty
                  icon={<IconLayers size={21} />}
                  title={t("ctrl.noFrameworkScope")}
                  body={t("ctrl.noFrameworkScopeBody")}
                  action={<Link href="/frameworks" className="btn-primary">{t("ctrl.chooseFrameworks")} <IconArrowRight size={12} /></Link>}
                />
              </div>
            ) : rows.length === 0 ? (
              <div className="p-6"><Empty title={t("ctrl.empty")} body={t("ctrl.emptyBody")} /></div>
            ) : sorted.length === 0 ? (
              <div className="p-6">
                <Empty title={t("ctrl.none")} body={t("ctrl.noneBody")} action={<button type="button" className="btn-ghost" onClick={clearFilters}>{t("ctrl.clearFilters")}</button>} />
              </div>
            ) : (
              <>
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[920px] border-collapse text-[12px]">
                    <thead className="sticky top-0 z-10 bg-[var(--bg-soft)]">
                      <tr>
                        <Th>{t("ctrl.colRef")}</Th>
                        <Th>{t("ctrl.colControl")}</Th>
                        <Th>{t("ctrl.colFramework")}</Th>
                        <Th>{t("ctrl.colState")}</Th>
                        <Th>{t("ctrl.colEvidence")}</Th>
                        <Th>{t("ctrl.colOwner")}</Th>
                        <Th>{t("ctrl.colDue")}</Th>
                        <Th>{t("ctrl.colNextStep")}</Th>
                      </tr>
                    </thead>
                    <tbody>
                      {pageRows.map((row) => (
                        <tr key={`${row.framework_id}:${row.control_id}`} className="group border-b border-line-soft transition-colors hover:bg-[var(--tint-2)]">
                          <td className="whitespace-nowrap px-3 py-3 align-top font-mono text-[10.5px] text-mute">{row.ref || row.control_id}</td>
                          <td className="max-w-[420px] px-3 py-3 align-top">
                            <button type="button" className="block w-full text-start" onClick={() => setSelected(row)} aria-label={t("ctrl.openControl", { title: row.title })}>
                              <span className="block truncate text-[12px] font-semibold text-[var(--text)] group-hover:text-[var(--accent-soft-text)]">{row.title}</span>
                              <span className="mt-1 block truncate text-[10.5px] leading-relaxed text-mute">{row.why || row.objective || t("ctrl.noControlContext")}</span>
                            </button>
                            <span className="mt-1.5 flex flex-wrap items-center gap-1.5">
                              {row.severity && <StatusBadge value={severityTone(row.severity)} label={row.severity.toUpperCase()} />}
                              {row.human_assessed ? (
                                <span className="text-[9.5px] text-ok">{t("ctrl.humanReviewed")}</span>
                              ) : row.applies ? (
                                <span className="text-[9.5px] text-mute">{t("ctrl.automationNotSignoff")}</span>
                              ) : null}
                            </span>
                          </td>
                          <td className="max-w-[170px] px-3 py-3 align-top text-[10.5px] text-dim">{frameworkName.get(row.framework_id) ?? row.framework_id}</td>
                          <td className="whitespace-nowrap px-3 py-3 align-top">
                            <StatusBadge value={STATE_TONE[row.state] ?? "muted"} label={t(STATE_KEY[row.state as keyof typeof STATE_KEY] ?? "status.not_assessed")} dot />
                            {row.observed_state && (row.observed_state !== "not_assessed" || (row.signals?.length ?? 0) > 0) && (
                              <span className="mt-1 block max-w-[190px] whitespace-normal text-[9px] leading-relaxed text-mute">
                                {t("ctrl.automatedObservationLabel", { state: t(STATE_KEY[row.observed_state as keyof typeof STATE_KEY] ?? "status.not_assessed") })}
                              </span>
                            )}
                            {row.signals_available === false && (
                              <span className="mt-1 block text-[9px] text-warn">{t("ctrl.signalsUnavailableShort")}</span>
                            )}
                          </td>
                          <td className="whitespace-nowrap px-3 py-3 align-top">
                            <span className={`inline-flex items-center gap-1.5 font-mono text-[11px] tabular-nums ${row.evidence_count > 0 ? "text-[var(--text)]" : "text-mute"}`}>
                              <IconDoc size={12} />
                              {row.evidence_count > 0 ? t("ctrl.evidenceCount", { count: row.evidence_count }) : t("ctrl.noEvidence")}
                            </span>
                          </td>
                          <td className="max-w-[150px] truncate px-3 py-3 align-top text-[11px] text-dim">{row.owner || <span className="text-mute">{t("ctrl.unassigned")}</span>}</td>
                          <td className="whitespace-nowrap px-3 py-3 align-top font-mono text-[10.5px] tabular-nums text-dim">{row.due || <span className="font-sans text-mute">{t("ctrl.noDue")}</span>}</td>
                          <td className="whitespace-nowrap px-3 py-3 align-top">
                            <button type="button" className="btn-ghost !px-2 !py-1 !text-[10.5px]" onClick={() => setSelected(row)}>
                              {t(nextActionKey(row, canWriteControl(row)))}
                              <IconChevronRight size={11} />
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line bg-[var(--bg-soft)] px-3.5 py-2.5">
                  <p className="text-[10.5px] text-mute">{t("ctrl.pageOf", { page: page + 1, pages: pageCount })} · {t("ctrl.pageSize", { count: pageRows.length })}</p>
                  <div className="flex items-center gap-1.5">
                    <button type="button" className="btn-ghost !px-2 !py-1" disabled={page <= 0} onClick={() => setPage((value) => Math.max(0, value - 1))}>{t("common.previous")}</button>
                    <span className="min-w-[56px] text-center font-mono text-[10.5px] tabular-nums text-dim">{page + 1} / {pageCount}</span>
                    <button type="button" className="btn-ghost !px-2 !py-1" disabled={page + 1 >= pageCount} onClick={() => setPage((value) => Math.min(pageCount - 1, value + 1))}>{t("common.next")}</button>
                  </div>
                </div>
              </>
            )}
          </div>
        </section>

        {/* ------------------------------------------------------ trust footer */}
        {readiness && readiness.frameworks.length > 0 && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 text-[10px] text-mute">
            <span>{t("ctrl.dataProvenance")}</span>
            <span className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono tabular-nums">
              <span>{t("ctrl.evidenceInScope", { count: evidenceItems })}</span>
              {readiness.calculated_at && <span>{t("ctrl.calculatedAt", { value: new Date(readiness.calculated_at).toLocaleString() })}</span>}
            </span>
          </div>
        )}
      </div>

      {selected && (
        <ControlDetail
          key={`${selected.framework_id}:${selected.control_id}`}
          row={selected}
          frameworkName={frameworkName.get(selected.framework_id) ?? selected.framework_id}
          canWrite={canWriteControl(selected)}
          onClose={() => setSelected(null)}
          onSaved={async () => { setSelected(null); await load(); }}
        />
      )}
    </AppShell>
  );
}

function ScoreFact({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <div className="min-w-0">
      <p className="panel-title">{label}</p>
      <p className="mt-1.5 truncate font-mono text-[15px] font-semibold tabular-nums text-[var(--text)]">{value}</p>
      <p className="mt-1 text-[10px] leading-relaxed text-mute">{detail}</p>
    </div>
  );
}

function MetricCard({
  label, value, detail, icon, tone = "neutral",
}: {
  label: string;
  value: number | string;
  detail: string;
  icon: React.ReactNode;
  tone?: "neutral" | "ok" | "warn" | "bad";
}) {
  const border = tone === "ok" ? "border-ok-border" : tone === "warn" ? "border-warn-border" : tone === "bad" ? "border-bad-border" : "border-line";
  const color = tone === "ok" ? "text-ok" : tone === "warn" ? "text-warn" : tone === "bad" ? "text-bad" : "text-dim";
  return (
    <div className={`flex min-h-[160px] flex-col justify-between rounded-[var(--radius)] border ${border} bg-[var(--surface)] p-3.5 sm:p-4`}>
      <div className="flex items-center justify-between gap-2">
        <p className="text-[10.5px] leading-snug text-dim">{label}</p>
        <span className={color}>{icon}</span>
      </div>
      <div className="mt-4">
        <p className="font-mono text-[27px] font-semibold leading-none tracking-tight tabular-nums text-[var(--text)]">{typeof value === "number" ? value.toLocaleString() : value}</p>
        <p className="mt-2 text-[10px] leading-relaxed text-mute">{detail}</p>
      </div>
    </div>
  );
}

function QuickFilter({
  label, count, active, onClick, tone = "neutral",
}: {
  label: string;
  count: number;
  active: boolean;
  onClick: () => void;
  tone?: "neutral" | "ok" | "warn" | "bad";
}) {
  const toneClass = tone === "ok" ? "text-ok" : tone === "warn" ? "text-warn" : tone === "bad" ? "text-bad" : "text-dim";
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={`inline-flex items-center gap-1.5 rounded-[var(--radius-sm)] border px-2.5 py-1.5 text-[10.5px] transition ${active ? "border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent-soft-text)]" : "border-line bg-[var(--bg-soft)] text-dim hover:border-[var(--chrome-plate-line)]"}`}
    >
      <span>{label}</span>
      <span className={`font-mono tabular-nums ${active ? "text-[var(--accent-soft-text)]" : toneClass}`}>{count.toLocaleString()}</span>
    </button>
  );
}

function Th({ children }: { children: React.ReactNode }) {
  return <th className="panel-title whitespace-nowrap border-b border-line px-3 py-2.5 text-start !text-[9px]">{children}</th>;
}

function nextActionKey(row: RegisterRow, canWrite: boolean): MessageKey {
  if (!canWrite) return "ctrl.action.review";
  if (row.state === "gap" || row.state === "partial" || row.state === "not_assessed") {
    if (row.evidence_count === 0) return "ctrl.action.addEvidence";
    if (!row.owner) return "ctrl.action.assignOwner";
    if (!row.due) return "ctrl.action.setDue";
    if (!row.signed_off_by) return "ctrl.action.humanReview";
  }
  return "ctrl.action.review";
}

/* ------------------------------------------------------------- detail drawer */

function ControlDetail({
  row, frameworkName, canWrite, onClose, onSaved,
}: {
  row: RegisterRow;
  frameworkName: string;
  canWrite: boolean;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const [state, setState] = useState(row.state || "not_assessed");
  const [notes, setNotes] = useState(row.notes || "");
  const [owner, setOwner] = useState(row.owner || "");
  const [due, setDue] = useState(row.due?.slice(0, 10) || "");
  const [busy, setBusy] = useState(false);
  const [evidenceBusy, setEvidenceBusy] = useState(false);
  const [evidenceKind, setEvidenceKind] = useState("policy");
  const [evidenceSummary, setEvidenceSummary] = useState("");
  const [evidenceSource, setEvidenceSource] = useState("");
  const [evidenceCadence, setEvidenceCadence] = useState("90");

  const clientId = getSelectedClient();

  async function save() {
    if (!clientId || !canWrite || busy) return;
    const cleanNotes = notes.trim();
    const cleanOwner = owner.trim();
    if (!STATES.includes(state as (typeof STATES)[number])) {
      toast.error(t("ctrl.invalidState"));
      return;
    }
    if (cleanNotes.length > 2000 || cleanOwner.length > 120) {
      toast.error(t("ctrl.inputLimit"));
      return;
    }
    if (state === "not_applicable" && !cleanNotes) {
      toast.error(t("ctrl.naReasonRequired"));
      return;
    }

    setBusy(true);
    try {
      await api(
        `/api/clients/${clientId}/frameworks/${encodeURIComponent(row.framework_id)}/controls/${encodeURIComponent(row.control_id)}`,
        {
          method: "PUT",
          body: JSON.stringify({
            state,
            notes: cleanNotes,
            owner: cleanOwner,
            // The API schema defines this as a string. Send an empty string for
            // a cleared value instead of JSON null, which is not a valid update.
            due: due || "",
          }),
        },
      );
      toast.success(t("ctrl.saved"));
      await onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("ctrl.saveFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function attachEvidence() {
    if (!clientId || !canWrite || evidenceBusy) return;
    const summary = evidenceSummary.trim();
    const source = evidenceSource.trim();
    if (!summary) {
      toast.error(t("ctrl.evidenceSummaryRequired"));
      return;
    }
    if (summary.length > 1000 || source.length > 255) {
      toast.error(t("ctrl.inputLimit"));
      return;
    }

    setEvidenceBusy(true);
    try {
      await api(
        `/api/clients/${clientId}/frameworks/${encodeURIComponent(row.framework_id)}/controls/${encodeURIComponent(row.control_id)}/evidence`,
        {
          method: "POST",
          body: JSON.stringify({
            kind: evidenceKind,
            summary,
            source,
            review_cadence_days: Number(evidenceCadence),
          }),
        },
      );
      toast.success(t("ctrl.evidenceAdded"));
      await onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("ctrl.evidenceAttachFailed"));
    } finally {
      setEvidenceBusy(false);
    }
  }

  const badge = (
    <StatusBadge
      value={STATE_TONE[row.state] ?? "muted"}
      label={t(STATE_KEY[row.state as keyof typeof STATE_KEY] ?? "status.not_assessed")}
      dot
    />
  );

  return (
    <SlideOver
      open
      title={row.title}
      eyebrow={`${frameworkName} · ${row.ref || row.control_id}`}
      status={badge}
      description={t("ctrl.detailDescription")}
      onClose={onClose}
      width="620px"
    >
      <div className="space-y-5">
        {/* Current assessment / provenance */}
        <section className="grid grid-cols-3 gap-2">
          <div className="rounded-[var(--radius-sm)] border border-line bg-[var(--surface)] p-3">
            <p className="panel-title">{t("ctrl.detailWeight")}</p>
            <p className="mt-2 font-mono text-[21px] font-semibold tabular-nums text-[var(--text)]">{Number(row.weight || 1).toFixed(2)}×</p>
            <p className="mt-1 text-[10px] text-mute">{t("ctrl.detailWeightHint")}</p>
          </div>
          <div className="rounded-[var(--radius-sm)] border border-line bg-[var(--surface)] p-3">
            <p className="panel-title">{t("ctrl.detailEvidence")}</p>
            <p className="mt-2 font-mono text-[21px] font-semibold tabular-nums text-[var(--text)]">{row.evidence_count}</p>
            <p className="mt-1 text-[10px] text-mute">{t("ctrl.evidenceCount", { count: row.evidence_count })}</p>
          </div>
          <div className="rounded-[var(--radius-sm)] border border-line bg-[var(--surface)] p-3">
            <p className="panel-title">{t("ctrl.detailHumanReview")}</p>
            <p className="mt-2 text-[12px] font-semibold text-[var(--text)]">{row.signed_off_by || t("ctrl.pendingHumanReview")}</p>
            <p className="mt-1 text-[10px] text-mute">{row.signed_off_at ? new Date(row.signed_off_at).toLocaleString() : t("ctrl.noHumanSignoff")}</p>
          </div>
        </section>

        {row.observed_state && (row.observed_state !== "not_assessed" || (row.signals?.length ?? 0) > 0) && (
          <section className="rounded-[var(--radius)] border border-info-border bg-info-soft p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="panel-title">{t("ctrl.automatedObservations")}</h3>
              <StatusBadge value="info" label={t("ctrl.automationNotSignoff")} />
            </div>
            <p className="mt-2 text-[12px] font-medium text-[var(--text)]">
              {t("ctrl.automatedObservationLabel", { state: t(STATE_KEY[row.observed_state as keyof typeof STATE_KEY] ?? "status.not_assessed") })}
            </p>
            {row.score_state && <p className="mt-1 text-[11px] font-medium text-bad">{t("ctrl.scoreStateLabel", { state: t(STATE_KEY[row.score_state as keyof typeof STATE_KEY] ?? "status.not_assessed") })}</p>}
            <p className="mt-1 text-[11px] leading-relaxed text-dim">{t("ctrl.automationScoreBoundary")}</p>
          </section>
        )}

        {row.signals_available === false && (
          <section role="alert" className="rounded-[var(--radius)] border border-warn-border bg-warn-soft p-3.5">
            <h3 className="panel-title">{t("ctrl.signalsUnavailableTitle")}</h3>
            <p className="mt-1.5 text-[11.5px] leading-relaxed text-dim">{t("ctrl.signalsUnavailableBody")}</p>
          </section>
        )}

        {row.why ? (
          <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-3.5">
            <h3 className="panel-title">{t("ctrl.detailWhy")}</h3>
            <p className="mt-2 text-[12px] leading-relaxed text-[var(--text)]">{row.why}</p>
            {row.source && row.source !== "manual" && (
              <p className="mt-2 text-[10.5px] text-mute">{t("ctrl.sourceLabel")}: <span className="font-mono">{row.source}{row.source_ref ? ` · ${row.source_ref}` : ""}</span></p>
            )}
          </section>
        ) : (
          <section className="rounded-[var(--radius)] border border-line bg-[var(--bg-soft)] p-3.5">
            <h3 className="panel-title">{t("ctrl.detailWhy")}</h3>
            <p className="mt-1.5 text-[11.5px] leading-relaxed text-dim">{t("ctrl.detailNoWhy")}</p>
          </section>
        )}

        {!row.applies && (
          <section className="rounded-[var(--radius)] border border-line bg-[var(--bg-soft)] p-3.5">
            <h3 className="panel-title">{t("ctrl.applicability")}</h3>
            <StatusBadge value="muted" label={t("status.not_applicable")} />
            <p className="mt-2 text-[11.5px] leading-relaxed text-dim">{row.reason || t("ctrl.notApplicableReasonUnavailable")}</p>
          </section>
        )}

        {row.signals && row.signals.length > 0 && (
          <section>
            <div className="flex items-center justify-between gap-2">
              <h3 className="panel-title">{t("ctrl.detailSignals")}</h3>
              <span className="font-mono text-[10px] tabular-nums text-mute">{t("ctrl.signalCount", { count: row.signals_count ?? row.signals.length })}</span>
            </div>
            <ul className="mt-2 space-y-2">
              {row.signals.map((signal, index) => (
                <li key={`${signal.source}-${signal.ref}-${index}`} className="rounded-[var(--radius-sm)] border border-line bg-[var(--surface)] p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge value={signal.direction === "open" ? "bad" : "ok"} label={signal.direction === "open" ? t("ctrl.signalOpen") : t("ctrl.signalConfirming")} />
                    {signal.severity && <StatusBadge value={severityTone(signal.severity)} label={signal.severity.toUpperCase()} />}
                    <span className="ms-auto font-mono text-[10px] text-mute">{signal.source} {signal.ref ? `· ${signal.ref}` : ""}</span>
                  </div>
                  {signal.detail && <p className="mt-2 text-[11px] leading-relaxed text-dim">{signal.detail}</p>}
                </li>
              ))}
            </ul>
            {row.signals_truncated && <p className="mt-2 text-[10px] text-mute">{t("ctrl.signalsTruncated", { shown: row.signals.length, count: row.signals_count ?? row.signals.length })}</p>}
          </section>
        )}

        {row.objective && (
          <section>
            <h3 className="panel-title">{t("ctrl.detailObjective")}</h3>
            <p className="mt-1.5 text-[12px] leading-relaxed text-dim">{row.objective}</p>
          </section>
        )}

        {row.guidance && (
          <section>
            <h3 className="panel-title">{t("ctrl.detailGuidance")}</h3>
            <p className="mt-1.5 text-[12px] leading-relaxed text-dim">{row.guidance}</p>
          </section>
        )}

        {row.evidence_expected?.length > 0 && (
          <section>
            <h3 className="panel-title">{t("ctrl.detailExpected")}</h3>
            <ul className="mt-2 space-y-1.5">
              {row.evidence_expected.map((item, index) => (
                <li key={`${index}:${item}`} className="flex items-start gap-2 text-[11.5px] leading-relaxed text-dim">
                  <IconCheck size={12} className="mt-0.5 shrink-0 text-ok" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </section>
        )}

        {row.maps_to?.length > 0 && (
          <section>
            <h3 className="panel-title">{t("ctrl.detailMapsTo")}</h3>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {row.maps_to.map((mapping) => (
                <span key={mapping} className="rounded border border-line bg-[var(--bg-soft)] px-2 py-1 font-mono text-[10px] text-dim">{mapping}</span>
              ))}
            </div>
          </section>
        )}

        {row.reconciliation_notes && (
          <section className="rounded-[var(--radius-sm)] border border-warn-border bg-warn-soft p-3" aria-label={t("ctrl.reconciliationReview")}>
            <h3 className="text-[11.5px] font-semibold text-[var(--text)]">{t("ctrl.reconciliationReview")}</h3>
            <p className="mt-1 text-[11px] leading-relaxed text-dim">{row.reconciliation_notes}</p>
          </section>
        )}

        {/* Human judgement */}
        <section className="border-t border-line pt-4">
          <div className="mb-3 flex items-start gap-2">
            <IconShield size={14} className="mt-0.5 shrink-0 text-info" />
            <div>
              <h3 className="text-[12px] font-semibold text-[var(--text)]">{t("ctrl.humanAssessment")}</h3>
              <p className="mt-1 text-[10.5px] leading-relaxed text-mute">{t("ctrl.humanAssessmentHint")}</p>
            </div>
          </div>
          {!canWrite && (
            <p className="mb-3 rounded-[var(--radius-sm)] border border-line bg-[var(--bg-soft)] p-2.5 text-[11px] leading-relaxed text-mute">
              <IconShield size={11} className="me-1 inline" />{t("ctrl.noWrite")}
            </p>
          )}
          <label className="block">
            <span className="label">{t("ctrl.stateLabel")}</span>
            <select className="input" value={state} onChange={(event) => setState(event.target.value)} disabled={!canWrite}>
              {STATES.map((item) => <option key={item} value={item}>{t(STATE_KEY[item])}</option>)}
            </select>
          </label>
          <label className="mt-3 block">
            <span className="label">{t("ctrl.notesLabel")}</span>
            <textarea className="input min-h-[88px] resize-y" value={notes} onChange={(event) => setNotes(event.target.value)} maxLength={2000} disabled={!canWrite} />
            <span className="mt-1 flex justify-between gap-2 text-[10px] text-mute"><span>{state === "not_applicable" ? t("ctrl.naReasonHint") : t("ctrl.notesHint")}</span><span className="font-mono tabular-nums">{notes.length}/2000</span></span>
          </label>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="block">
              <span className="label">{t("ctrl.ownerLabel")}</span>
              <span className="relative block">
                <IconUser size={13} className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-mute" />
                <input className="input !ps-9" value={owner} onChange={(event) => setOwner(event.target.value)} maxLength={120} disabled={!canWrite} placeholder={t("ctrl.ownerPlaceholder")} />
              </span>
            </label>
            <label className="block">
              <span className="label">{t("ctrl.dueLabel")}</span>
              <span className="relative block">
                <IconClock size={13} className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-mute" />
                <input className="input !ps-9 font-mono" type="date" value={due} onChange={(event) => setDue(event.target.value)} disabled={!canWrite} />
              </span>
            </label>
          </div>
          {canWrite && (
            <div className="mt-4 flex flex-wrap justify-end gap-2">
              <button type="button" className="btn-ghost" onClick={onClose}>{t("common.cancel")}</button>
              <button type="button" className="btn-primary" onClick={() => void save()} disabled={busy}>
                {busy ? t("common.saving") : t("ctrl.recordChange")}
                {!busy && <IconArrowRight size={12} />}
              </button>
            </div>
          )}
        </section>

        {/* Evidence metadata */}
        <section className="border-t border-line pt-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[12px] font-semibold text-[var(--text)]">{t("ctrl.attachEvidence")}</h3>
            <span className="font-mono text-[10.5px] tabular-nums text-mute">{t("ctrl.evidenceCount", { count: row.evidence_count })}</span>
          </div>
          <p className="mt-1.5 text-[10.5px] leading-relaxed text-mute">{t("ctrl.evidenceRecordHint")} <Link href="/evidence" className="font-medium text-[var(--accent-soft-text)] underline underline-offset-2">{t("ctrl.openEvidence")}</Link></p>
          {canWrite && (
            <div className="mt-3 space-y-3 rounded-[var(--radius)] border border-line bg-[var(--surface)] p-3">
              <label className="block">
                <span className="label">{t("ctrl.evidenceKind")}</span>
                <select className="input" value={evidenceKind} onChange={(event) => setEvidenceKind(event.target.value)}>
                  {(["attestation", "policy", "procedure", "screenshot", "report", "certificate", "artifact"] as const).map((kind) => <option key={kind} value={kind}>{t(`ctrl.evidenceKind.${kind}` as never)}</option>)}
                </select>
              </label>
              <label className="block">
                <span className="label">{t("ctrl.evidenceSummary")}</span>
                <textarea className="input min-h-[72px] resize-y" value={evidenceSummary} onChange={(event) => setEvidenceSummary(event.target.value)} maxLength={1000} placeholder={t("ctrl.evidenceSummaryPlaceholder")} />
                <span className="mt-1 block text-end font-mono text-[10px] tabular-nums text-mute">{evidenceSummary.length}/1000</span>
              </label>
              <label className="block">
                <span className="label">{t("ctrl.evidenceSource")}</span>
                <input className="input" value={evidenceSource} onChange={(event) => setEvidenceSource(event.target.value)} maxLength={255} placeholder={t("ctrl.evidenceSourcePlaceholder")} />
              </label>
              <div className="flex flex-wrap items-end justify-between gap-2">
                <label className="block">
                  <span className="label">{t("ctrl.evidenceCadence")}</span>
                  <select className="input h-9 w-auto min-w-[110px]" value={evidenceCadence} onChange={(event) => setEvidenceCadence(event.target.value)}>
                    {[30, 90, 180, 365].map((days) => <option key={days} value={days}>{t("ctrl.days", { count: days })}</option>)}
                  </select>
                </label>
                <button type="button" className="btn-secondary" disabled={evidenceBusy || !evidenceSummary.trim()} onClick={() => void attachEvidence()}>
                  {evidenceBusy ? t("common.saving") : t("ctrl.attachEvidence")}
                  <IconArrowRight size={12} />
                </button>
              </div>
            </div>
          )}
        </section>

        <p className="flex items-start gap-2 border-t border-line pt-3 text-[10px] leading-relaxed text-mute">
          <IconShield size={12} className="mt-0.5 shrink-0" />
          {t("ctrl.auditTrailHint")}
        </p>
      </div>
    </SlideOver>
  );
}
