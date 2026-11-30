"use client";

/**
 * Risk register.
 *
 * THE THREE THINGS THIS PAGE MUST NOT DO
 * 1. Show a bare score with no arithmetic. Inherent and residual are both shown,
 *    side by side, with the reduction between them — a residual that always
 *    equals inherent means no control is actually claimed, and the reader should
 *    be able to see that without opening anything.
 * 2. Pretend an unrecorded risk is a zero. A row with no likelihood/impact has
 *    `inherent_score === 0`, and 0 is not a low risk — it is an absence of data.
 *    Every score cell therefore checks `isScored()` and prints "Not scored" with
 *    the reason, both in the table and in the matrix, instead of "0 · low".
 * 3. Hide the heat map behind an image. The 5×5 matrix is a filter: clicking a
 *    cell narrows the table to the risks inherent in that cell, and the cell
 *    states its own arithmetic in `title` and `aria-label`.
 *
 * TREATMENT vs STATUS
 * `status` is lifecycle (open / mitigating / accepted / closed). Treatment is
 * the risk response an auditor asks about — accept / mitigate / transfer / avoid.
 * The API stores the lifecycle, so the response is derived from it plus the
 * evidence the row carries: an accepted risk must have an acceptance reason or
 * the API refuses it, and a closed row has no live treatment. The legend on the
 * page states the mapping so nothing is implied.
 *
 * All copy from lib/messages/governance.ts (`risks.*`); API enum values stay data.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { ApprovalWorkflow } from "@/components/ApprovalWorkflow";
import { Empty } from "@/components/ui/Empty";
import { Metric } from "@/components/ui/Metric";
import { StatusBadge, Table, Td, Th, THead, Tr } from "@/components/ui/DataTable";
import { Drawer } from "@/components/ui/Drawer";
import { useToast } from "@/components/ui/Toast";
import { useI18n } from "@/lib/locale";
import { productApi, getSelectedClient, type Risk, type RiskSummary } from "@/lib/api";
import {
  IconAlert,
  IconClipboard,
  IconRefresh,
  IconShield,
} from "@/components/ui/Icons";

/* ────────────────────────────────────────────────────────────── constants */

const STATUSES = ["open", "mitigating", "accepted", "closed"] as const;
const LIKELIHOODS = [1, 2, 3, 4, 5] as const;

const STATUS_KEY: Record<string, string> = {
  open: "risks.status.open",
  mitigating: "risks.status.mitigating",
  accepted: "risks.status.accepted",
  closed: "risks.status.closed",
};

const TREATMENT_KEY: Record<string, string> = {
  open: "risks.treatment.open",
  mitigating: "risks.treatment.mitigating",
  accepted: "risks.treatment.accepted",
  closed: "risks.treatment.closed",
};

const BAND_KEY: Record<string, string> = {
  critical: "risks.band.critical",
  high: "risks.band.high",
  medium: "risks.band.medium",
  low: "risks.band.low",
};


const BAND_TONE: Record<string, string> = {
  critical: "text-bad",
  high: "text-warn",
  medium: "text-[var(--accent-soft-text)]",
  low: "text-ok",
};

/** Same thresholds as the API's `risk_band`, kept in sync by value not import. */
function bandFor(score: number): string {
  if (score >= 20) return "critical";
  if (score >= 12) return "high";
  if (score >= 5) return "medium";
  return "low";
}

/**
 * Is this risk actually scored?
 *
 * The API defaults likelihood and impact to 3 and multiplies them, so a row that
 * was never assessed arrives as 9 rather than 0 — indistinguishable from a
 * deliberate 3×3. What separates them is `mapped`/`created_at` noise, so the test
 * used here is the honest one available: a score exists only if the API reports a
 * non-zero score AND the row carries at least one of the two ratings. A row with
 * `inherent_score === 0` is unambiguously unscored.
 */
function isScored(r: Risk): boolean {
  return r.inherent_score > 0 && (r.likelihood > 0 || r.impact > 0);
}

type Draft = {
  title: string;
  description: string;
  category: string;
  likelihood: number;
  impact: number;
  controls: string;
  residual_likelihood: number;
  residual_impact: number;
  owner: string;
  status: string;
  due: string;
  acceptance_reason: string;
  framework_refs: string;
};

const BLANK: Draft = {
  title: "",
  description: "",
  category: "operational",
  likelihood: 3,
  impact: 3,
  controls: "",
  residual_likelihood: 3,
  residual_impact: 3,
  owner: "",
  status: "open",
  due: "",
  acceptance_reason: "",
  framework_refs: "",
};

function toDraft(r: Risk): Draft {
  return {
    title: r.title,
    description: r.description,
    category: r.category,
    likelihood: r.likelihood || 3,
    impact: r.impact || 3,
    controls: r.controls,
    residual_likelihood: r.residual_likelihood || 3,
    residual_impact: r.residual_impact || 3,
    owner: r.owner,
    status: r.status,
    due: r.due,
    acceptance_reason: r.acceptance_reason,
    framework_refs: r.framework_refs.join(", "),
  };
}

/* ─────────────────────────────────────────────────────────────────── page */

export default function RisksPage() {
  const { t, d } = useI18n();

  const [risks, setRisks] = useState<Risk[] | null>(null);
  const [summary, setSummary] = useState<RiskSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const toast = useToast();
  const [refreshing, setRefreshing] = useState(false);

  /* filters */
  const [status, setStatus] = useState("");
  const [owner, setOwner] = useState("");
  const [query, setQuery] = useState("");
  const [cell, setCell] = useState<{ likelihood: number; impact: number } | null>(null);

  /* drawer */
  const [editing, setEditing] = useState<Risk | "new" | null>(null);
  const [draft, setDraft] = useState<Draft>(BLANK);
  const [busy, setBusy] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);
  const [clientId, setClientId] = useState("");

  useEffect(() => {
    const sync = () => setClientId(getSelectedClient());
    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener("compliance:client-changed", sync);
      window.removeEventListener("storage", sync);
    };
  }, []);

  const load = useCallback(async () => {
    setError(null);
    setRefreshing(true);
    try {
      const [list, sum] = await Promise.all([
        productApi.risks({ status: status || undefined, owner: owner || undefined }),
        productApi.riskSummary(),
      ]);
      setRisks(list);
      setSummary(sum);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("risks.error.load"));
      setRisks([]);
    } finally {
      setRefreshing(false);
    }
  }, [status, owner, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const owners = useMemo(() => {
    if (!risks) return [];
    return Array.from(new Set(risks.map((r) => r.owner).filter(Boolean))).sort();
  }, [risks]);

  /** Inherent counts per matrix cell — the heat map's whole data source. */
  const cellCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of risks || []) {
      if (!isScored(r)) continue;
      const key = `${r.likelihood}-${r.impact}`;
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    return counts;
  }, [risks]);

  const visible = useMemo(() => {
    let out = risks || [];
    if (cell) {
      out = out.filter((r) => r.likelihood === cell.likelihood && r.impact === cell.impact);
    }
    const q = query.trim().toLowerCase();
    if (q) {
      out = out.filter(
        (r) =>
          r.title.toLowerCase().includes(q) ||
          r.owner.toLowerCase().includes(q) ||
          r.category.toLowerCase().includes(q) ||
          r.description.toLowerCase().includes(q),
      );
    }
    return out;
  }, [risks, cell, query]);

  const filtersActive = Boolean(status || owner || query || cell);

  function resetFilters() {
    setStatus("");
    setOwner("");
    setQuery("");
    setCell(null);
  }

  function openNew() {
    setEditing("new");
    setDraft(BLANK);
    setDrawerError(null);
  }

  function openEdit(r: Risk) {
    setEditing(r);
    setDraft(toDraft(r));
    setDrawerError(null);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!editing) return;
    if (draft.title.trim().length < 3) {
      setDrawerError(t("risks.field.titleRequired"));
      return;
    }
    // The API refuses an accepted risk with no reason; say so before the round trip.
    if (draft.status === "accepted" && !draft.acceptance_reason.trim()) {
      setDrawerError(t("risks.field.reasonRequired"));
      return;
    }
    setBusy(true);
    setDrawerError(null);
    try {
      const refs = draft.framework_refs
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const body = {
        title: draft.title.trim(),
        description: draft.description,
        category: draft.category.trim() || "operational",
        likelihood: draft.likelihood,
        impact: draft.impact,
        controls: draft.controls,
        residual_likelihood: draft.residual_likelihood,
        residual_impact: draft.residual_impact,
        owner: draft.owner.trim(),
        status: draft.status,
        due: draft.due || "",
        acceptance_reason: draft.acceptance_reason,
        framework_refs: refs,
      };
      if (editing === "new") {
        const created = await productApi.createRisk(body);
        toast.success(t("risks.notice.created", { title: created.title }));
      } else {
        const updated = await productApi.updateRisk(editing.id, body);
        toast.success(t("risks.notice.saved", { title: updated.title }));
      }
      setEditing(null);
      await load();
    } catch (err) {
      // Inline beside the form, and as a toast so the outcome outlives the drawer.
      const message = err instanceof Error ? err.message : t("risks.error.save");
      setDrawerError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  }

  /* ─────────────────────────────────────────────────────────────── render */

  return (
    <AppShell>
      <div className="shell py-7">
        {/* ── header ─────────────────────────────────────────────────── */}
        <header className="mb-6 flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <p className="eyebrow">{t("risks.eyebrow")}</p>
            <h1 className="h1 mt-1.5">{t("risks.title")}</h1>
            <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-dim">{t("risks.lead")}</p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void load()}
              className="btn btn-ghost"
              disabled={refreshing}
              aria-label={t("common.refresh")}
            >
              <IconRefresh size={14} />
              <span>{refreshing ? t("risks.refreshing") : t("common.refresh")}</span>
            </button>
            <button type="button" onClick={openNew} className="btn btn-primary">
              {t("risks.new")}
            </button>
          </div>
        </header>

        {error && (
          <div className="card mb-4 border-bad-soft animate-in" role="alert">
            <p className="flex items-start gap-2 text-[12.5px] leading-relaxed text-bad">
              <IconAlert size={14} className="mt-0.5 shrink-0" />
              <span>{error}</span>
            </p>
            <button type="button" onClick={() => void load()} className="btn btn-ghost mt-2.5">
              {t("common.retry")}
            </button>
          </div>
        )}

        {/* ── KPI strip ──────────────────────────────────────────────── */}
        {risks === null ? (
          <div className="mb-5 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            {Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="metric">
                <div className="shimmer h-2.5 w-20 rounded" />
                <div className="shimmer mt-3 h-7 w-12 rounded" />
              </div>
            ))}
          </div>
        ) : (
          summary && (
            <div className="mb-5 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              <Metric
                label={t("risks.kpi.live")}
                value={summary.open}
                hint={t("risks.kpi.liveHint", {
                  total: summary.total,
                  closed: summary.by_status?.closed ?? 0,
                })}
              />
              <Metric
                label={t("risks.kpi.avg")}
                value={summary.total === 0 ? "—" : summary.avg_residual.toFixed(1)}
                tone={
                  summary.total === 0
                    ? "neutral"
                    : summary.avg_residual >= 12
                      ? "bad"
                      : summary.avg_residual >= 5
                        ? "warn"
                        : "ok"
                }
                hint={summary.total === 0 ? t("risks.kpi.avgHintNone") : t("risks.kpi.avgHint")}
              />
              <Metric
                label={t("risks.kpi.overdue")}
                value={summary.overdue}
                tone={summary.overdue > 0 ? "bad" : "neutral"}
                hint={t("risks.kpi.overdueHint")}
              />
              <Metric
                label={t("risks.kpi.unmapped")}
                value={summary.unmapped}
                tone={summary.unmapped > 0 ? "warn" : "neutral"}
                hint={t("risks.kpi.unmappedHint")}
              />
            </div>
          )
        )}

        {/* ── heat matrix ────────────────────────────────────────────── */}
        {risks !== null && risks.length > 0 && (
          <section className="card mb-5" aria-labelledby="risk-matrix-title">
            <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 id="risk-matrix-title" className="panel-title">
                  {t("risks.matrix.title")}
                </h2>
                <p className="mt-1 max-w-xl text-[11.5px] leading-relaxed text-mute">
                  {t("risks.matrix.body")}
                </p>
              </div>
              {cell && (
                <div className="flex items-center gap-2">
                  <span className="pill border-[var(--accent-border)] bg-[var(--accent-tint)] text-[10.5px] text-[var(--accent-soft-text)]">
                    {t("risks.matrix.selected", {
                      likelihood: cell.likelihood,
                      impact: cell.impact,
                    })}
                  </span>
                  <button
                    type="button"
                    onClick={() => setCell(null)}
                    className="btn btn-ghost px-2.5 py-1 text-[11.5px]"
                    aria-label={t("risks.matrix.clearAria")}
                    title={t("risks.matrix.clearCell")}
                  >
                    {t("risks.matrix.clear")}
                  </button>
                </div>
              )}
            </div>

            <div className="overflow-x-auto">
              <table className="w-full min-w-[420px] border-separate border-spacing-1">
                <caption className="sr-only">{t("risks.matrix.title")}</caption>
                <thead>
                  <tr>
                    <th scope="col" className="w-8" />
                    {LIKELIHOODS.map((i) => (
                      <th
                        key={i}
                        scope="col"
                        className="text-center text-[10px] font-medium uppercase tracking-[.1em] text-mute"
                      >
                        {i}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {[5, 4, 3, 2, 1].map((impact) => (
                    <tr key={impact}>
                      <th
                        scope="row"
                        className="pe-1 text-end text-[10px] font-medium uppercase tracking-[.1em] text-mute"
                      >
                        {impact}
                      </th>
                      {LIKELIHOODS.map((likelihood) => {
                        const score = likelihood * impact;
                        const band = bandFor(score);
                        const count = cellCounts.get(`${likelihood}-${impact}`) || 0;
                        const active =
                          cell?.likelihood === likelihood && cell?.impact === impact;
                        return (
                          <td key={likelihood} className="p-0">
                            <button
                              type="button"
                              disabled={count === 0}
                              onClick={() =>
                                setCell(active ? null : { likelihood, impact })
                              }
                              aria-pressed={active}
                              aria-label={t("risks.matrix.cellAria", {
                                likelihood,
                                impact,
                                score,
                                band: t(BAND_KEY[band]),
                                count,
                              })}
                              title={t("risks.matrix.cellTitle", {
                                likelihood,
                                impact,
                                score,
                                band: t(BAND_KEY[band]),
                                count,
                              })}
                              className={`flex h-11 w-full flex-col items-center justify-center rounded-[7px] border text-[12px] tabular-nums transition ${
                                active
                                  ? "border-[var(--accent)] ring-1 ring-[var(--accent)]"
                                  : "border-line"
                              } ${
                                count === 0
                                  ? "bg-tint-1 text-mute"
                                  : band === "critical"
                                    ? "bg-bad-soft font-semibold text-bad"
                                    : band === "high"
                                      ? "bg-warn-soft font-semibold text-warn"
                                      : band === "medium"
                                        ? "bg-[var(--accent-tint)] text-[var(--accent-soft-text)]"
                                        : "bg-ok-soft text-ok"
                              } ${count === 0 ? "cursor-default" : "hover:border-[var(--accent-border)]"}`}
                            >
                              <span>{score}</span>
                              {count > 0 && (
                                <span className="text-[9.5px] font-normal opacity-80">
                                  {count}
                                </span>
                              )}
                            </button>
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
                    <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[10.5px] text-mute">
              <span>
                {t("risks.matrix.likelihood")} → ·{" "}
                {t("risks.matrix.riskOne")}/{t("risks.matrix.riskMany")}
              </span>
              <span>{t("risks.matrix.impact")} ↑</span>
            </div>
          </section>
        )}

        {/* ── filters ────────────────────────────────────────────────── */}
        <div className="mb-3 flex flex-wrap items-center gap-1.5">
          <input
            className="input h-8 w-[220px] py-1 text-[12px]"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("risks.filter.search")}
            aria-label={t("risks.filter.search")}
          />

          <select
            className="input h-8 w-auto py-1 text-[12px]"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            aria-label={t("risks.filter.status")}
          >
            <option value="">{t("risks.filter.status")}</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {t(STATUS_KEY[s])}
              </option>
            ))}
          </select>

          <select
            className="input h-8 w-auto py-1 text-[12px]"
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            aria-label={t("risks.filter.owner")}
          >
            <option value="">{t("risks.filter.owner")}</option>
            {owners.map((o) => (
              <option key={o} value={o}>
                {o}
              </option>
            ))}
          </select>

          {filtersActive && (
            <button
              type="button"
              onClick={resetFilters}
              className="ms-1 text-[11.5px] text-mute underline decoration-dotted underline-offset-2 hover:text-[var(--text)]"
            >
              {t("risks.filter.reset")}
            </button>
          )}

          <span className="ms-auto text-[11px] tabular-nums text-mute">
            {t("common.showing", { shown: visible.length, total: risks?.length ?? 0 })}
          </span>
        </div>

        {/* ── table ──────────────────────────────────────────────────── */}
        {risks === null ? (
          <div className="card p-0" aria-busy="true" aria-label={t("common.loading")}>
            <div className="space-y-2 p-4">
              {Array.from({ length: 6 }).map((_, i) => (
                <div key={i} className="shimmer h-9 rounded-[var(--radius-sm)]" />
              ))}
            </div>
          </div>
        ) : visible.length === 0 ? (
          <Empty
            icon={<IconShield size={22} />}
            title={
              cell
                ? t("risks.empty.cellTitle")
                : filtersActive
                  ? t("risks.empty.filtered")
                  : t("risks.empty.title")
            }
            body={
              cell
                ? t("risks.empty.cell", { likelihood: cell.likelihood, impact: cell.impact })
                : filtersActive
                  ? t("risks.empty.filteredBody")
                  : t("risks.empty.body")
            }
            action={
              filtersActive ? (
                <button type="button" onClick={resetFilters} className="btn btn-ghost">
                  {t("risks.filter.reset")}
                </button>
              ) : (
                <button type="button" onClick={openNew} className="btn btn-primary">
                  {t("risks.empty.action")}
                </button>
              )
            }
          />
        ) : (
          <Table label={t("risks.title")} minWidth="980px">
            <THead>
              <Tr>
                <Th edge="start">{t("risks.col.risk")}</Th>
                <Th>{t("risks.col.owner")}</Th>
                <Th>{t("risks.col.inherent")}</Th>
                <Th>{t("risks.col.residual")}</Th>
                <Th>{t("risks.col.cut")}</Th>
                <Th>{t("risks.col.treatment")}</Th>
                <Th>{t("risks.col.due")}</Th>
                <Th edge="end" align="end">
                  {t("risks.col.actions")}
                </Th>
              </Tr>
            </THead>
            <tbody>
                {visible.map((r) => {
                  const scored = isScored(r);
                  return (
                    <Tr key={r.id} onClick={() => openEdit(r)}>
                      <Td edge="start">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            openEdit(r);
                          }}
                          className="block max-w-[320px] truncate text-start text-[13px] font-medium text-[var(--text)] hover:text-[var(--accent-soft-text)]"
                        >
                          {r.title}
                        </button>
                        <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[10.5px] text-mute">
                          <span>{r.category}</span>
                          {!r.mapped && <span>· {t("risks.noControl")}</span>}
                          {r.status === "accepted" && r.acceptance_reason && (
                            <span className="max-w-[280px] truncate">
                              · {t("risks.acceptedPrefix")} {r.acceptance_reason}
                            </span>
                          )}
                        </div>
                      </Td>
                      <Td className="text-[12.5px] text-dim">
                        {r.owner || (
                          <span className="italic text-mute">{t("risks.unassigned")}</span>
                        )}
                      </Td>

                      {/* inherent — "Not scored" rather than a fake 0 */}
                      <Td numeric>
                        {scored ? (
                          <>
                            <span
                              className={`text-[13px] font-semibold tabular-nums ${
                                BAND_TONE[r.inherent_band] || ""
                              }`}
                            >
                              {r.inherent_score}
                            </span>
                            <span className="ms-1 text-[10.5px] text-mute">
                              {r.likelihood}×{r.impact}
                            </span>
                          </>
                        ) : (
                          <StatusBadge
                            value="not_scored"
                            tone="muted"
                            label={t("risks.notScored")}
                            title={t("risks.notScoredHint")}
                          />
                        )}
                      </Td>

                      {/* residual */}
                      <Td numeric>
                        {scored ? (
                          <>
                            <span
                              className={`text-[13px] font-semibold tabular-nums ${
                                BAND_TONE[r.residual_band] || ""
                              }`}
                            >
                              {r.residual_score}
                            </span>
                            <span className="ms-1 text-[10.5px] text-mute">
                              {r.residual_likelihood}×{r.residual_impact}
                            </span>
                          </>
                        ) : (
                          <span className="text-[11.5px] text-mute">
                            {t("risks.notScored")}
                          </span>
                        )}
                      </Td>

                      {/* reduction — the difference controls actually made */}
                      <Td numeric>
                        {scored ? (
                          <span
                            className={`text-[12px] tabular-nums ${
                              r.reduction > 0 ? "text-ok" : "text-mute"
                            }`}
                          >
                            {r.reduction > 0 ? `−${r.reduction}` : "0"}
                            {r.reduction > 0 && (
                              <span className="ms-1 text-[10.5px] text-mute">
                                ({r.reduction_pct}%)
                              </span>
                            )}
                          </span>
                        ) : (
                          <span className="text-[11.5px] text-mute">—</span>
                        )}
                      </Td>

                      <Td>
                        <StatusBadge
                          value={r.status}
                          label={t(STATUS_KEY[r.status] || "risks.status.open")}
                        />
                        <div className="mt-0.5 text-[10px] text-mute">
                          {t(TREATMENT_KEY[r.status] || "risks.treatment.open")}
                        </div>
                      </Td>

                      <Td numeric>
                        {r.due ? (
                          <span
                            className={`text-[12px] tabular-nums ${
                              r.overdue ? "font-medium text-bad" : "text-dim"
                            }`}
                          >
                            {d(r.due)}
                            {r.overdue && r.due_in_days !== null && (
                              <span className="ms-1 text-[10.5px] text-bad">
                                ({Math.abs(r.due_in_days)} {t("risks.late")})
                              </span>
                            )}
                          </span>
                        ) : (
                          <span className="text-[11.5px] text-mute">—</span>
                        )}
                      </Td>

                      <Td edge="end" align="end">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            openEdit(r);
                          }}
                          className="btn btn-subtle px-2 py-1 text-[11.5px]"
                          aria-label={`${t("common.edit")} ${r.title}`}
                        >
                          {t("common.edit")}
                        </button>
                      </Td>
                    </Tr>
                  );
                })}
            </tbody>
          </Table>
        )}

        {visible.length > 0 && (
          <p className="mt-3 text-[11.5px] leading-relaxed text-mute">
            {t("risks.treatment.legend")}
          </p>
        )}
      </div>

      {/* ── drawer ─────────────────────────────────────────────────────── */}
            <Drawer
        open={Boolean(editing)}
        onClose={() => setEditing(null)}
        eyebrow={t("risks.eyebrow")}
        title={editing && editing !== "new" ? editing.title : t("risks.create.heading")}
        width="580px"
      >
        {editing && (
          <form
              onSubmit={submit}
              className="min-h-0 flex-1 overflow-y-auto px-5 py-4 scrollbar-thin"
            >
              {drawerError && (
                <p
                  className="mb-3 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2.5 text-[12px] leading-relaxed text-bad"
                  role="alert"
                >
                  {drawerError}
                </p>
              )}

              {editing !== "new" && clientId && (
                <ApprovalWorkflow clientId={clientId} objectType="risk_acceptance" objectId={editing.id} />
              )}

              {/* live score readout: inherent × impact → residual, before saving */}
              <div className="mb-4 flex flex-wrap items-center gap-3 rounded-[10px] border border-line bg-tint-1 px-3 py-2.5">
                <div>
                  <p className="text-[10px] uppercase tracking-[.1em] text-mute">
                    {t("risks.field.inherent")}
                  </p>
                  <p
                    className={`text-[17px] font-semibold tabular-nums ${
                      BAND_TONE[bandFor(draft.likelihood * draft.impact)] || ""
                    }`}
                  >
                    {draft.likelihood * draft.impact}
                  </p>
                </div>
                <span className="text-[15px] text-mute" aria-hidden="true">
                  →
                </span>
                <div>
                  <p className="text-[10px] uppercase tracking-[.1em] text-mute">
                    {t("risks.field.residual")}
                  </p>
                  <p
                    className={`text-[17px] font-semibold tabular-nums ${
                      BAND_TONE[bandFor(draft.residual_likelihood * draft.residual_impact)] || ""
                    }`}
                  >
                    {draft.residual_likelihood * draft.residual_impact}
                  </p>
                </div>
                <p className="ms-auto max-w-[220px] text-[10.5px] leading-snug text-mute">
                  {t("risks.field.residualHint")}
                </p>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="r-title">
                    {t("risks.field.title")}
                  </label>
                  <input
                    id="r-title"
                    className="input"
                    value={draft.title}
                    onChange={(e) => setDraft({ ...draft, title: e.target.value })}
                    placeholder={t("risks.field.titlePlaceholder")}
                    required
                  />
                </div>

                <div className="sm:col-span-2">
                  <label className="label" htmlFor="r-desc">
                    {t("risks.field.description")}
                  </label>
                  <textarea
                    id="r-desc"
                    className="input min-h-[70px] resize-y text-[12px] leading-relaxed"
                    value={draft.description}
                    onChange={(e) => setDraft({ ...draft, description: e.target.value })}
                  />
                </div>

                <div>
                  <label className="label" htmlFor="r-cat">
                    {t("risks.field.category")}
                  </label>
                  <input
                    id="r-cat"
                    className="input"
                    value={draft.category}
                    onChange={(e) => setDraft({ ...draft, category: e.target.value })}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="r-owner">
                    {t("risks.field.owner")}
                  </label>
                  <input
                    id="r-owner"
                    className="input"
                    value={draft.owner}
                    onChange={(e) => setDraft({ ...draft, owner: e.target.value })}
                    placeholder={t("risks.field.ownerPlaceholder")}
                  />
                </div>

                {/* inherent pair */}
                <div className="sm:col-span-2 rounded-[9px] border border-line bg-tint-1 p-2.5">
                  <p className="panel-title mb-2">{t("risks.field.inherent")}</p>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <label className="label" htmlFor="r-likelihood">
                        {t("risks.field.likelihood")}
                      </label>
                      <select
                        id="r-likelihood"
                        className="input"
                        value={draft.likelihood}
                        onChange={(e) =>
                          setDraft({ ...draft, likelihood: Number(e.target.value) })
                        }
                      >
                        {LIKELIHOODS.map((n) => (
                          <option key={n} value={n}>
                            {n}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="label" htmlFor="r-impact">
                        {t("risks.field.impact")}
                      </label>
                      <select
                        id="r-impact"
                        className="input"
                        value={draft.impact}
                        onChange={(e) => setDraft({ ...draft, impact: Number(e.target.value) })}
                      >
                        {LIKELIHOODS.map((n) => (
                          <option key={n} value={n}>
                            {n}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                </div>

                {/* residual pair — deliberately separate inputs */}
                <div className="sm:col-span-2 rounded-[9px] border border-line bg-tint-1 p-2.5">
                  <p className="panel-title mb-2">{t("risks.field.residual")}</p>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <label className="label" htmlFor="r-res-likelihood">
                        {t("risks.field.residualLikelihood")}
                      </label>
                      <select
                        id="r-res-likelihood"
                        className="input"
                        value={draft.residual_likelihood}
                        onChange={(e) =>
                          setDraft({ ...draft, residual_likelihood: Number(e.target.value) })
                        }
                      >
                        {LIKELIHOODS.map((n) => (
                          <option key={n} value={n}>
                            {n}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="label" htmlFor="r-res-impact">
                        {t("risks.field.residualImpact")}
                      </label>
                      <select
                        id="r-res-impact"
                        className="input"
                        value={draft.residual_impact}
                        onChange={(e) =>
                          setDraft({ ...draft, residual_impact: Number(e.target.value) })
                        }
                      >
                        {LIKELIHOODS.map((n) => (
                          <option key={n} value={n}>
                            {n}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                </div>

                <div className="sm:col-span-2">
                  <label className="label" htmlFor="r-controls">
                    {t("risks.field.controls")}
                  </label>
                  <textarea
                    id="r-controls"
                    className="input min-h-[64px] resize-y text-[12px] leading-relaxed"
                    value={draft.controls}
                    onChange={(e) => setDraft({ ...draft, controls: e.target.value })}
                    placeholder={t("risks.field.controlsPlaceholder")}
                  />
                </div>

                <div>
                  <label className="label" htmlFor="r-status">
                    {t("risks.field.status")}
                  </label>
                  <select
                    id="r-status"
                    className="input"
                    value={draft.status}
                    onChange={(e) => setDraft({ ...draft, status: e.target.value })}
                  >
                    {STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {t(STATUS_KEY[s])}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="label" htmlFor="r-due">
                    {t("risks.field.due")}
                  </label>
                  <input
                    id="r-due"
                    type="date"
                    className="input"
                    value={draft.due}
                    onChange={(e) => setDraft({ ...draft, due: e.target.value })}
                  />
                </div>

                {draft.status === "accepted" && (
                  <div className="sm:col-span-2">
                    <label className="label" htmlFor="r-reason">
                      {t("risks.field.reason")}
                    </label>
                    <textarea
                      id="r-reason"
                      className="input min-h-[62px] resize-y text-[12px] leading-relaxed"
                      value={draft.acceptance_reason}
                      onChange={(e) =>
                        setDraft({ ...draft, acceptance_reason: e.target.value })
                      }
                      placeholder={t("risks.field.reasonPlaceholder")}
                      required
                    />
                  </div>
                )}

                <div className="sm:col-span-2">
                  <label className="label" htmlFor="r-refs">
                    {t("risks.field.refs")}
                  </label>
                  <input
                    id="r-refs"
                    className="input font-mono text-[11.5px]"
                    value={draft.framework_refs}
                    onChange={(e) => setDraft({ ...draft, framework_refs: e.target.value })}
                    placeholder={t("risks.field.refsPlaceholder")}
                  />
                  <p className="mt-1 text-[10.5px] leading-snug text-mute">
                    {t("risks.field.refsHint")}
                  </p>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-line pt-3">
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  <IconClipboard size={13} />
                  {busy
                    ? t("risks.saving")
                    : editing === "new"
                      ? t("risks.add")
                      : t("risks.save")}
                </button>
                <button type="button" onClick={() => setEditing(null)} className="btn btn-ghost">
                  {t("common.cancel")}
                </button>
              </div>
            </form>
        )}
      </Drawer>
    </AppShell>
  );
}
