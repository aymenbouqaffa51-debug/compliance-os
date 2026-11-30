"use client";

/**
 * AI system inventory — EU AI Act register.
 *
 * WHAT AN AI GOVERNANCE REVIEW ACTUALLY LOOKS AT
 * The classification (prohibited / high-risk / limited / minimal), whether the
 * system is in production, whether a human is actually in the loop for a
 * high-risk system, when the last assessment was, and what data it consumes.
 * So those are the columns, in that order.
 *
 * THREE DISTINCTIONS THE PAGE KEEPS SEPARATE
 * 1. **Class ≠ deployment.** A `prohibited` system that is not deployed is a
 *    footnote; a `prohibited` system in production is art. 5 exposure. The API
 *    refuses to mark one deployed without a recorded prohibition review, and the
 *    banner on this page fires only on the combination.
 * 2. **Oversight is required for high-risk only.** `oversight_required` comes
 *    from the API (`risk_class === "high"`), and `oversight_gap` is required-but-
 *    absent. Showing "No oversight" on every minimal system would be noise that
 *    hides the real gap.
 * 3. **No assessment is not a fresh assessment.** `assessment_at` empty renders
 *    as "Never assessed" with `assessment_stale` reserved for a dated assessment
 *    that has aged out — a null and an old date are different findings.
 *
 * All copy from lib/messages/business.ts (`aigov.*`); API enum values stay data.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { Metric } from "@/components/ui/Metric";
import { StatusBadge, Table, Td, Th, THead, Tr } from "@/components/ui/DataTable";
import { Drawer } from "@/components/ui/Drawer";
import { useToast } from "@/components/ui/Toast";
import { useI18n } from "@/lib/locale";
import { productApi, type AISummary, type AISystem } from "@/lib/api";
import {
  IconAlert,
  IconRefresh,
  IconSparkles,
  IconShield,
} from "@/components/ui/Icons";

/* ────────────────────────────────────────────────────────────── constants */

const CLASSES = ["prohibited", "high", "limited", "minimal"] as const;

const CLASS_KEY: Record<string, string> = {
  prohibited: "aigov.class.prohibited",
  high: "aigov.class.high",
  limited: "aigov.class.limited",
  minimal: "aigov.class.minimal",
};

const CLASS_SHORT_KEY: Record<string, string> = {
  prohibited: "aigov.class.prohibitedShort",
  high: "aigov.class.highShort",
  limited: "aigov.class.limitedShort",
  minimal: "aigov.class.minimalShort",
};


type Draft = {
  name: string;
  purpose: string;
  vendor: string;
  model_ref: string;
  risk_class: string;
  annex_iii: boolean;
  human_oversight: boolean;
  deployed: boolean;
  prohibition_review: string;
  data_used: string;
  assessment_at: string;
  notes: string;
};

const BLANK: Draft = {
  name: "",
  purpose: "",
  vendor: "",
  model_ref: "",
  risk_class: "minimal",
  annex_iii: false,
  human_oversight: false,
  deployed: false,
  prohibition_review: "",
  data_used: "",
  assessment_at: "",
  notes: "",
};

function toDraft(a: AISystem): Draft {
  return {
    name: a.name,
    purpose: a.purpose,
    vendor: a.vendor,
    model_ref: a.model_ref,
    risk_class: a.risk_class,
    annex_iii: a.annex_iii,
    human_oversight: a.human_oversight,
    deployed: a.deployed,
    prohibition_review: a.prohibition_review,
    data_used: a.data_used,
    assessment_at: a.assessment_at,
    notes: a.notes,
  };
}

/* ─────────────────────────────────────────────────────────────────── page */

export default function AIGovernancePage() {
  const { t, d } = useI18n();

  const [systems, setSystems] = useState<AISystem[] | null>(null);
  const [summary, setSummary] = useState<AISummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const toast = useToast();

  /* filters */
  const [riskClass, setRiskClass] = useState("");
  const [deployedOnly, setDeployedOnly] = useState(false);
  const [query, setQuery] = useState("");

  /* drawer */
  const [editing, setEditing] = useState<AISystem | "new" | null>(null);
  const [draft, setDraft] = useState<Draft>(BLANK);
  const [busy, setBusy] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    setRefreshing(true);
    try {
      const [list, sum] = await Promise.all([
        productApi.aiSystems({
          risk_class: riskClass || undefined,
          deployed: deployedOnly || undefined,
        }),
        productApi.aiSummary(),
      ]);
      setSystems(list);
      setSummary(sum);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("aigov.error.load"));
      setSystems([]);
    } finally {
      setRefreshing(false);
    }
  }, [riskClass, deployedOnly, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const visible = useMemo(() => {
    if (!systems) return [];
    const q = query.trim().toLowerCase();
    if (!q) return systems;
    return systems.filter(
      (a) =>
        a.name.toLowerCase().includes(q) ||
        a.vendor.toLowerCase().includes(q) ||
        a.purpose.toLowerCase().includes(q) ||
        a.data_used.toLowerCase().includes(q),
    );
  }, [systems, query]);

  const filtersActive = Boolean(riskClass || deployedOnly || query);

  function resetFilters() {
    setRiskClass("");
    setDeployedOnly(false);
    setQuery("");
  }

  function openNew() {
    setEditing("new");
    setDraft(BLANK);
    setDrawerError(null);
  }

  function openEdit(a: AISystem) {
    setEditing(a);
    setDraft(toDraft(a));
    setDrawerError(null);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!editing) return;
    if (draft.name.trim().length < 2) {
      setDrawerError(t("aigov.field.nameRequired"));
      return;
    }
    // The API refuses a deployed prohibited system with no art. 5 review; say so
    // here rather than after a round trip.
    if (draft.risk_class === "prohibited" && draft.deployed && !draft.prohibition_review.trim()) {
      setDrawerError(t("aigov.field.prohibitionRequired"));
      return;
    }
    setBusy(true);
    setDrawerError(null);
    try {
      const body = {
        name: draft.name.trim(),
        purpose: draft.purpose,
        vendor: draft.vendor.trim(),
        model_ref: draft.model_ref.trim(),
        risk_class: draft.risk_class,
        annex_iii: draft.annex_iii,
        human_oversight: draft.human_oversight,
        deployed: draft.deployed,
        prohibition_review: draft.prohibition_review,
        data_used: draft.data_used,
        assessment_at: draft.assessment_at || "",
        notes: draft.notes,
      };
      if (editing === "new") {
        const created = await productApi.createAISystem(body);
        toast.success(t("aigov.notice.created", { name: created.name }));
      } else {
        const updated = await productApi.updateAISystem(editing.id, body);
        toast.success(t("aigov.notice.saved", { name: updated.name }));
      }
      setEditing(null);
      await load();
    } catch (err) {
      // Inline: which form failed, while it is still open. Toast: the outcome,
      // which survives the drawer being dismissed. One toast per action.
      const message = err instanceof Error ? err.message : t("aigov.error.save");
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
            <p className="eyebrow">{t("aigov.eyebrow")}</p>
            <h1 className="h1 mt-1.5">{t("aigov.title")}</h1>
            <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-dim">{t("aigov.lead")}</p>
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
              <span>{refreshing ? t("aigov.refreshing") : t("common.refresh")}</span>
            </button>
            <button type="button" onClick={openNew} className="btn btn-primary">
              {t("aigov.new")}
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
        {systems === null ? (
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
                label={t("aigov.kpi.total")}
                value={summary.total}
                hint={t("aigov.kpi.totalHint", { deployed: summary.deployed })}
              />
              <Metric
                label={t("aigov.kpi.highRisk")}
                value={(summary.by_risk_class?.high ?? 0) + (summary.by_risk_class?.prohibited ?? 0)}
                tone={
                  (summary.by_risk_class?.prohibited ?? 0) > 0
                    ? "bad"
                    : (summary.by_risk_class?.high ?? 0) > 0
                      ? "warn"
                      : "neutral"
                }
                hint={t("aigov.kpi.highRiskHint", {
                  count: summary.by_risk_class?.prohibited ?? 0,
                })}
              />
              <Metric
                label={t("aigov.kpi.oversight")}
                value={summary.oversight_gaps}
                tone={summary.oversight_gaps > 0 ? "bad" : "ok"}
                hint={t("aigov.kpi.oversightHint")}
              />
              <Metric
                label={t("aigov.kpi.stale")}
                value={summary.stale_assessments}
                tone={summary.stale_assessments > 0 ? "warn" : "neutral"}
                hint={t("aigov.kpi.staleHint", { count: summary.unassessed })}
              />
            </div>
          )
        )}

        {/* ── art. 5 banner: only the deployed-prohibited combination ── */}
        {summary && summary.prohibited_deployed > 0 && (
          <div className="card mb-5 border-bad-soft animate-in">
            <h2 className="panel-title flex items-center gap-2 text-bad">
              <IconAlert size={14} />
              {summary.prohibited_deployed === 1
                ? t("aigov.prohibited.titleOne")
                : t("aigov.prohibited.title", { count: summary.prohibited_deployed })}
            </h2>
            <p className="mt-1 text-[12.5px] leading-relaxed text-dim">{t("aigov.prohibited.body")}</p>
            <p className="mt-2 rounded-[9px] border border-line bg-tint-1 px-3 py-2 text-[11.5px] leading-relaxed text-mute">
              <strong className="font-medium text-[var(--text)]">{t("aigov.block.title")}</strong>{" "}
              {t("aigov.block.body")} {t("aigov.block.body2")}
            </p>
          </div>
        )}

        {/* ── filters ────────────────────────────────────────────────── */}
        <div className="mb-3 flex flex-wrap items-center gap-1.5">
          <input
            className="input h-8 w-[230px] py-1 text-[12px]"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("aigov.filter.search")}
            aria-label={t("aigov.filter.search")}
          />

          <span className="mx-1 h-4 w-px bg-[var(--line)]" aria-hidden="true" />

          <button
            type="button"
            onClick={() => setRiskClass("")}
            aria-pressed={riskClass === ""}
            className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
              riskClass === ""
                ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                : "border-line text-dim hover:text-[var(--text)]"
            }`}
          >
            {t("aigov.filter.class")}
          </button>
          {CLASSES.map((c) => (
            <button
              key={c}
              type="button"
              onClick={() => setRiskClass(c)}
              aria-pressed={riskClass === c}
              className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
                riskClass === c
                  ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                  : "border-line text-dim hover:text-[var(--text)]"
              }`}
            >
              {t(CLASS_SHORT_KEY[c])}
              <span className="ms-1.5 text-[11px] tabular-nums text-mute">
                {summary?.by_risk_class?.[c] ?? 0}
              </span>
            </button>
          ))}

          <span className="mx-1 h-4 w-px bg-[var(--line)]" aria-hidden="true" />

          <button
            type="button"
            onClick={() => setDeployedOnly((v) => !v)}
            aria-pressed={deployedOnly}
            className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
              deployedOnly
                ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                : "border-line text-dim hover:text-[var(--text)]"
            }`}
          >
            {t("aigov.filter.deployed")}
          </button>

          {filtersActive && (
            <button
              type="button"
              onClick={resetFilters}
              className="ms-1 text-[11.5px] text-mute underline decoration-dotted underline-offset-2 hover:text-[var(--text)]"
            >
              {t("aigov.filter.reset")}
            </button>
          )}
        </div>

        {/* ── table ──────────────────────────────────────────────────── */}
        {systems === null ? (
          <div className="card p-0" aria-busy="true" aria-label={t("common.loading")}>
            <div className="space-y-2 p-4">
              {Array.from({ length: 6 }).map((_, i) => (
                <div key={i} className="shimmer h-9 rounded-[var(--radius-sm)]" />
              ))}
            </div>
          </div>
        ) : visible.length === 0 ? (
          <Empty
            icon={<IconSparkles size={22} />}
            title={filtersActive ? t("aigov.empty.filtered") : t("aigov.empty.title")}
            body={filtersActive ? t("aigov.empty.filteredBody") : t("aigov.empty.body")}
            action={
              filtersActive ? (
                <button type="button" onClick={resetFilters} className="btn btn-ghost">
                  {t("aigov.filter.reset")}
                </button>
              ) : (
                <button type="button" onClick={openNew} className="btn btn-primary">
                  {t("aigov.empty.action")}
                </button>
              )
            }
          />
        ) : (
          <Table label={t("aigov.title")} minWidth="1000px">
            <THead>
              <Tr>
                <Th edge="start">{t("aigov.col.system")}</Th>
                <Th>{t("aigov.col.provider")}</Th>
                <Th>{t("aigov.col.purpose")}</Th>
                <Th>{t("aigov.col.class")}</Th>
                <Th>{t("aigov.col.data")}</Th>
                <Th>{t("aigov.col.oversight")}</Th>
                <Th>{t("aigov.col.review")}</Th>
                <Th edge="end" align="end">
                  {t("aigov.col.actions")}
                </Th>
              </Tr>
            </THead>
            <tbody>
                {visible.map((a) => (
                  <Tr key={a.id} onClick={() => openEdit(a)}>
                    <Td edge="start">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          openEdit(a);
                        }}
                        className="block max-w-[220px] truncate text-start text-[13px] font-medium text-[var(--text)] hover:text-[var(--accent-soft-text)]"
                      >
                        {a.name}
                      </button>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10.5px]">
                        <StatusBadge
                          value={a.deployed ? "deployed" : "not_deployed"}
                          tone={a.deployed ? "ok" : "muted"}
                          label={a.deployed ? t("aigov.deployed") : t("aigov.notDeployed")}
                          className="text-[9.5px]"
                        />
                        {a.annex_iii && (
                          <StatusBadge
                            value="annex_iii"
                            tone="neutral"
                            label={t("aigov.annex")}
                            className="text-[9.5px]"
                          />
                        )}
                        {a.model_ref && (
                          <span className="truncate font-mono text-[9.5px] text-mute">
                            {a.model_ref}
                          </span>
                        )}
                      </div>
                    </Td>
                    <Td className="text-[12px] text-dim">
                      {a.vendor || <span className="faint">—</span>}
                    </Td>
                    <Td>
                      <span className="block max-w-[220px] truncate text-[12px] text-dim">
                        {a.purpose || <span className="faint">—</span>}
                      </span>
                    </Td>
                    <Td>
                      <StatusBadge
                        value={a.risk_class}
                        label={t(CLASS_SHORT_KEY[a.risk_class] || a.risk_class)}
                      />
                    </Td>
                    <Td>
                      <span className="block max-w-[160px] truncate text-[11.5px] text-dim">
                        {a.data_used || (
                          <span className="italic text-mute">{t("aigov.dataNotRecorded")}</span>
                        )}
                      </span>
                    </Td>
                    <Td>
                      {!a.oversight_required ? (
                        <span className="text-[11px] text-mute">{t("aigov.oversightNa")}</span>
                      ) : a.oversight_gap ? (
                        <StatusBadge value="gap" label={t("aigov.oversightGap")} />
                      ) : (
                        <StatusBadge value="ok" tone="ok" label={t("aigov.oversightOk")} />
                      )}
                    </Td>
                    <Td numeric>
                      {a.assessment_at ? (
                        <span
                          className={`text-[12px] tabular-nums ${
                            a.assessment_stale ? "font-medium text-warn" : "text-dim"
                          }`}
                        >
                          {d(a.assessment_at)}
                          {a.assessment_age_days !== null && (
                            <span className="ms-1 text-[10.5px] text-mute">
                              ({t("aigov.assessmentAge", { count: a.assessment_age_days })})
                            </span>
                          )}
                        </span>
                      ) : (
                        <StatusBadge
                          value="not_assessed"
                          tone="warn"
                          label={t("aigov.assessmentNever")}
                        />
                      )}
                    </Td>
                    <Td edge="end" align="end">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          openEdit(a);
                        }}
                        className="btn btn-subtle px-2 py-1 text-[11.5px]"
                        aria-label={`${t("aigov.edit")} ${a.name}`}
                      >
                        {t("aigov.edit")}
                      </button>
                    </Td>
                  </Tr>
                ))}
            </tbody>
          </Table>
        )}

        {visible.length > 0 && (
          <p className="mt-3 text-[11.5px] leading-relaxed text-mute">
            {summary?.note || t("aigov.footnote")}
          </p>
        )}
      </div>

      {/* ── drawer ─────────────────────────────────────────────────────── */}
            <Drawer
        open={Boolean(editing)}
        onClose={() => setEditing(null)}
        eyebrow={t("aigov.eyebrow")}
        title={editing && editing !== "new" ? editing.name : t("aigov.create.heading")}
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

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="ai-name">
                    {t("aigov.field.name")}
                  </label>
                  <input
                    id="ai-name"
                    className="input"
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                    required
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="ai-purpose">
                    {t("aigov.field.purpose")}
                  </label>
                  <textarea
                    id="ai-purpose"
                    className="input min-h-[64px] resize-y text-[12px] leading-relaxed"
                    value={draft.purpose}
                    onChange={(e) => setDraft({ ...draft, purpose: e.target.value })}
                    placeholder={t("aigov.field.purposePlaceholder")}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="ai-vendor">
                    {t("aigov.field.vendor")}
                  </label>
                  <input
                    id="ai-vendor"
                    className="input"
                    value={draft.vendor}
                    onChange={(e) => setDraft({ ...draft, vendor: e.target.value })}
                    placeholder={t("aigov.field.vendorPlaceholder")}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="ai-model">
                    {t("aigov.field.model")}
                  </label>
                  <input
                    id="ai-model"
                    className="input font-mono text-[11.5px]"
                    value={draft.model_ref}
                    onChange={(e) => setDraft({ ...draft, model_ref: e.target.value })}
                    placeholder={t("aigov.field.modelPlaceholder")}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="ai-class">
                    {t("aigov.field.class")}
                  </label>
                  <select
                    id="ai-class"
                    className="input"
                    value={draft.risk_class}
                    onChange={(e) => setDraft({ ...draft, risk_class: e.target.value })}
                  >
                    {CLASSES.map((c) => (
                      <option key={c} value={c}>
                        {t(CLASS_KEY[c])}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="label" htmlFor="ai-assessment">
                    {t("aigov.field.assessment")}
                  </label>
                  <input
                    id="ai-assessment"
                    type="date"
                    className="input"
                    value={draft.assessment_at}
                    onChange={(e) => setDraft({ ...draft, assessment_at: e.target.value })}
                  />
                  <p className="mt-1 text-[10.5px] leading-snug text-mute">
                    {t("aigov.field.assessmentHint")}
                  </p>
                </div>

                <div className="sm:col-span-2 grid gap-2 rounded-[9px] border border-line bg-tint-1 p-2.5">
                  <label className="flex items-center gap-2 text-[12.5px] text-dim">
                    <input
                      type="checkbox"
                      checked={draft.annex_iii}
                      onChange={(e) => setDraft({ ...draft, annex_iii: e.target.checked })}
                      className="h-3.5 w-3.5 accent-[var(--accent)]"
                    />
                    {t("aigov.field.annex")}
                  </label>
                  <p className="text-[10.5px] leading-snug text-mute">
                    {t("aigov.field.annexHint")}
                  </p>
                  <label className="flex items-center gap-2 text-[12.5px] text-dim">
                    <input
                      type="checkbox"
                      checked={draft.human_oversight}
                      onChange={(e) => setDraft({ ...draft, human_oversight: e.target.checked })}
                      className="h-3.5 w-3.5 accent-[var(--accent)]"
                    />
                    {t("aigov.field.oversight")}
                  </label>
                  <p className="text-[10.5px] leading-snug text-mute">
                    {t("aigov.field.oversightHint")}
                  </p>
                  <label className="flex items-center gap-2 text-[12.5px] text-dim">
                    <input
                      type="checkbox"
                      checked={draft.deployed}
                      onChange={(e) => setDraft({ ...draft, deployed: e.target.checked })}
                      className="h-3.5 w-3.5 accent-[var(--accent)]"
                    />
                    {t("aigov.field.deployed")}
                  </label>
                </div>

                {draft.risk_class === "prohibited" && draft.deployed && (
                  <div className="sm:col-span-2 rounded-[9px] border border-bad-soft bg-bad-soft p-2.5">
                    <label className="label" htmlFor="ai-prohibition">
                      {t("aigov.field.prohibition")}
                    </label>
                    <textarea
                      id="ai-prohibition"
                      className="input min-h-[58px] resize-y text-[12px] leading-relaxed"
                      value={draft.prohibition_review}
                      onChange={(e) =>
                        setDraft({ ...draft, prohibition_review: e.target.value })
                      }
                      placeholder={t("aigov.field.prohibitionPlaceholder")}
                      required
                    />
                  </div>
                )}

                <div className="sm:col-span-2">
                  <label className="label" htmlFor="ai-data">
                    {t("aigov.field.data")}
                  </label>
                  <input
                    id="ai-data"
                    className="input"
                    value={draft.data_used}
                    onChange={(e) => setDraft({ ...draft, data_used: e.target.value })}
                    placeholder={t("aigov.field.dataPlaceholder")}
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="ai-notes">
                    {t("aigov.field.notes")}
                  </label>
                  <textarea
                    id="ai-notes"
                    className="input min-h-[62px] resize-y text-[12px] leading-relaxed"
                    value={draft.notes}
                    onChange={(e) => setDraft({ ...draft, notes: e.target.value })}
                  />
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-line pt-3">
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  <IconShield size={13} />
                  {busy ? t("aigov.saving") : editing === "new" ? t("aigov.add") : t("aigov.save")}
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
