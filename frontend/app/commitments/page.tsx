"use client";

/**
 * Commitments register — contractual and regulatory promises.
 *
 * THE CLAIM THIS PAGE MAKES
 * Every promise made to a customer, in a contract, a DPA, an SLA or a
 * questionnaire, is a commitment with a date attached and a control that proves
 * it. A commitment with no mapped control is a promise nobody is working on, so
 * "unmapped" is a first-class filter and a visible column rather than a warning
 * hidden in a drawer.
 *
 * GROUPED BY CUSTOMER
 * The register is read one customer at a time — that is how a renewal
 * conversation, an audit sample and a breach notification all start. Rows are
 * grouped by customer with a per-group count and an attention flag, and the
 * whole strip collapses to a plain table when the register is small.
 *
 * STATUS IS NOT DERIVED SILENTLY
 * `met` / `at_risk` / `breached` / `not_tracked` are recorded, not inferred from
 * the due date; the due date drives a separate "late" marker. A commitment can be
 * recorded as `met` and still be past its date (met, then re-opened), and the two
 * facts are shown separately so one never silently overwrites the other.
 *
 * All copy from lib/messages/business.ts (`commitments.*`); API enum values stay
 * as data and are mapped to words at the render site.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { Metric } from "@/components/ui/Metric";
import { StatusBadge, Table, Td, Th, THead, Tr } from "@/components/ui/DataTable";
import { Drawer } from "@/components/ui/Drawer";
import { useToast } from "@/components/ui/Toast";
import { useI18n } from "@/lib/locale";
import {
  productApi,
  type Commitment,
  type CommitmentSummary,
} from "@/lib/api";
import {
  IconAlert,
  IconClipboard,
  IconRefresh,
  IconShield,
} from "@/components/ui/Icons";

/* ────────────────────────────────────────────────────────────── constants */

const SOURCES = ["contract", "dpa", "questionnaire", "sla"] as const;
const STATUSES = ["met", "at_risk", "breached", "not_tracked"] as const;

const SOURCE_KEY: Record<string, string> = {
  contract: "commitments.source.contract",
  dpa: "commitments.source.dpa",
  questionnaire: "commitments.source.questionnaire",
  sla: "commitments.source.sla",
};

const STATUS_KEY: Record<string, string> = {
  met: "commitments.status.met",
  at_risk: "commitments.status.atRisk",
  breached: "commitments.status.breached",
  not_tracked: "commitments.status.notTracked",
};


type Draft = {
  customer_name: string;
  commitment: string;
  source: string;
  status: string;
  due_date: string;
  framework_refs: string;
  evidence_note: string;
};

const BLANK: Draft = {
  customer_name: "",
  commitment: "",
  source: "contract",
  status: "not_tracked",
  due_date: "",
  framework_refs: "",
  evidence_note: "",
};

function toDraft(c: Commitment): Draft {
  return {
    customer_name: c.customer_name,
    commitment: c.commitment,
    source: c.source,
    status: c.status,
    due_date: c.due_date,
    framework_refs: c.framework_refs.join(", "),
    evidence_note: c.evidence_note,
  };
}

/* ─────────────────────────────────────────────────────────────────── page */

export default function CommitmentsPage() {
  const { t, d } = useI18n();

  const [rows, setRows] = useState<Commitment[] | null>(null);
  const [summary, setSummary] = useState<CommitmentSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const toast = useToast();

  /* filters */
  const [status, setStatus] = useState("");
  const [source, setSource] = useState("");
  const [unmappedOnly, setUnmappedOnly] = useState(false);
  const [query, setQuery] = useState("");

  /* drawer */
  const [editing, setEditing] = useState<Commitment | "new" | null>(null);
  const [draft, setDraft] = useState<Draft>(BLANK);
  const [busy, setBusy] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    setRefreshing(true);
    try {
      const [list, sum] = await Promise.all([
        productApi.commitments({
          status: status || undefined,
          source: source || undefined,
          unmapped: unmappedOnly || undefined,
        }),
        productApi.commitmentSummary(),
      ]);
      setRows(list);
      setSummary(sum);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("commitments.error.load"));
      setRows([]);
    } finally {
      setRefreshing(false);
    }
  }, [status, source, unmappedOnly, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const visible = useMemo(() => {
    if (!rows) return [];
    const q = query.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter(
      (c) =>
        c.commitment.toLowerCase().includes(q) ||
        c.customer_name.toLowerCase().includes(q) ||
        c.evidence_note.toLowerCase().includes(q),
    );
  }, [rows, query]);

  /** Group by customer: the way the register is actually read. */
  const groups = useMemo(() => {
    const map = new Map<string, Commitment[]>();
    for (const c of visible) {
      const key = c.customer_name || "—";
      const list = map.get(key);
      if (list) list.push(c);
      else map.set(key, [c]);
    }
    return Array.from(map.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  }, [visible]);

  const filtersActive = Boolean(status || source || unmappedOnly || query);

  function resetFilters() {
    setStatus("");
    setSource("");
    setUnmappedOnly(false);
    setQuery("");
  }

  function openNew() {
    setEditing("new");
    setDraft(BLANK);
    setDrawerError(null);
  }

  function openEdit(c: Commitment) {
    setEditing(c);
    setDraft(toDraft(c));
    setDrawerError(null);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!editing) return;
    if (draft.customer_name.trim().length < 2) {
      setDrawerError(t("commitments.field.customerRequired"));
      return;
    }
    if (draft.commitment.trim().length < 5) {
      setDrawerError(t("commitments.field.commitmentRequired"));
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
        customer_name: draft.customer_name.trim(),
        commitment: draft.commitment.trim(),
        source: draft.source,
        status: draft.status,
        due_date: draft.due_date || "",
        framework_refs: refs,
        evidence_note: draft.evidence_note,
      };
      if (editing === "new") {
        const created = await productApi.createCommitment(body);
        toast.success(t("commitments.notice.created", { customer: created.customer_name }));
      } else {
        const updated = await productApi.updateCommitment(editing.id, body);
        toast.success(t("commitments.notice.saved", { customer: updated.customer_name }));
      }
      setEditing(null);
      await load();
    } catch (err) {
      // Inline while the form is open; a toast so the outcome survives dismissal.
      const message = err instanceof Error ? err.message : t("commitments.error.save");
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
            <p className="eyebrow">{t("commitments.eyebrow")}</p>
            <h1 className="h1 mt-1.5">{t("commitments.title")}</h1>
            <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-dim">
              {t("commitments.lead")}
            </p>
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
              <span>{refreshing ? t("commitments.refreshing") : t("common.refresh")}</span>
            </button>
            <button type="button" onClick={openNew} className="btn btn-primary">
              {t("commitments.new")}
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
        {rows === null ? (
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
                label={t("commitments.kpi.total")}
                value={summary.total}
                hint={
                  summary.total === 1
                    ? t("commitments.kpi.totalHintOne", { customers: summary.customers })
                    : t("commitments.kpi.totalHint", { customers: summary.customers })
                }
              />
              <Metric
                label={t("commitments.kpi.tracked")}
                value={summary.total === 0 ? "—" : `${Math.round(summary.mapping_pct)}%`}
                tone={
                  summary.total === 0
                    ? "neutral"
                    : summary.unmapped > 0
                      ? "warn"
                      : "ok"
                }
                hint={t("commitments.kpi.trackedHint", { count: summary.unmapped })}
              />
              <Metric
                label={t("commitments.kpi.atRisk")}
                value={summary.at_risk}
                tone={summary.at_risk > 0 ? "warn" : "neutral"}
                hint={t("commitments.kpi.atRiskHint", { count: summary.not_tracked })}
              />
              <Metric
                label={t("commitments.kpi.overdue")}
                value={summary.overdue}
                tone={summary.overdue > 0 ? "bad" : "neutral"}
                hint={t("commitments.kpi.overdueHint", { count: summary.breached })}
              />
            </div>
          )
        )}

        {/* ── near-due strip: the actionable list ────────────────────── */}
        {summary && summary.near_due.length > 0 && (
          <section className="card mb-5 border-warn-soft">
            <div className="mb-2 flex items-center justify-between gap-3">
              <h2 className="panel-title">{t("commitments.nearDue.title")}</h2>
              <span className="pill border-warn-soft bg-warn-soft text-[10.5px] text-warn">
                {t("commitments.nearDue.window")}
              </span>
            </div>
            <ul className="space-y-0.5">
              {summary.near_due.slice(0, 5).map((c) => {
                const full = rows?.find((r) => r.id === c.id);
                return (
                  <li key={c.id}>
                    <button
                      type="button"
                      onClick={() => full && openEdit(full)}
                      className="flex w-full items-center justify-between gap-3 rounded-[7px] px-1.5 py-1.5 text-start transition hover:bg-tint-3"
                    >
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[12.5px] text-[var(--text)]">
                          {c.commitment}
                        </span>
                        <span className="block truncate text-[10.5px] text-mute">
                          {c.customer_name} · {t(SOURCE_KEY[c.source] || "commitments.source.contract")}
                        </span>
                      </span>
                      <span className="shrink-0 text-[11.5px] tabular-nums text-warn">
                        {c.due_in_days === 0
                          ? t("commitments.due.today")
                          : t("commitments.due.inDays", { count: c.due_in_days ?? 0 })}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </section>
        )}

        {/* ── filters ────────────────────────────────────────────────── */}
        <div className="mb-3 flex flex-wrap items-center gap-1.5">
          <input
            className="input h-8 w-[230px] py-1 text-[12px]"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("commitments.filter.search")}
            aria-label={t("commitments.filter.searchAria")}
          />

          <span className="mx-1 h-4 w-px bg-[var(--line)]" aria-hidden="true" />

          <button
            type="button"
            onClick={() => setStatus("")}
            aria-pressed={status === ""}
            className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
              status === ""
                ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                : "border-line text-dim hover:text-[var(--text)]"
            }`}
          >
            {t("commitments.filter.status")}
          </button>
          {STATUSES.map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => setStatus(s)}
              aria-pressed={status === s}
              className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
                status === s
                  ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                  : "border-line text-dim hover:text-[var(--text)]"
              }`}
            >
              {t(STATUS_KEY[s])}
              <span className="ms-1.5 text-[11px] tabular-nums text-mute">
                {summary?.by_status?.[s] ?? 0}
              </span>
            </button>
          ))}

          <span className="mx-1 h-4 w-px bg-[var(--line)]" aria-hidden="true" />

          <select
            className="input h-8 w-auto py-1 text-[12px]"
            value={source}
            onChange={(e) => setSource(e.target.value)}
            aria-label={t("commitments.filter.sourceAria")}
          >
            <option value="">{t("commitments.filter.source")}</option>
            {SOURCES.map((s) => (
              <option key={s} value={s}>
                {t(SOURCE_KEY[s])}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => setUnmappedOnly((v) => !v)}
            aria-pressed={unmappedOnly}
            className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
              unmappedOnly
                ? "border-warn-soft bg-warn-soft font-medium text-warn"
                : "border-line text-dim hover:text-[var(--text)]"
            }`}
          >
            {t("commitments.filter.unmapped")}
          </button>

          {filtersActive && (
            <button
              type="button"
              onClick={resetFilters}
              className="ms-1 text-[11.5px] text-mute underline decoration-dotted underline-offset-2 hover:text-[var(--text)]"
            >
              {t("commitments.filter.reset")}
            </button>
          )}
        </div>

        {/* ── register, grouped by customer ──────────────────────────── */}
        {rows === null ? (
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
            title={filtersActive ? t("commitments.empty.filtered") : t("commitments.empty.title")}
            body={
              filtersActive ? t("commitments.empty.filteredBody") : t("commitments.empty.body")
            }
            action={
              filtersActive ? (
                <button type="button" onClick={resetFilters} className="btn btn-ghost">
                  {t("commitments.filter.reset")}
                </button>
              ) : (
                <button type="button" onClick={openNew} className="btn btn-primary">
                  {t("commitments.addFirst")}
                </button>
              )
            }
          />
        ) : (
          <div className="space-y-3.5">
            {groups.map(([customer, list]) => {
              const attention = list.filter(
                (c) => c.status === "breached" || c.status === "at_risk" || c.overdue,
              ).length;
              return (
                <section key={customer} className="card p-0" aria-labelledby={`grp-${customer}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-2.5">
                    <div className="flex min-w-0 items-center gap-2">
                      <h2
                        id={`grp-${customer}`}
                        className="truncate text-[13px] font-semibold text-[var(--text)]"
                      >
                        {customer}
                      </h2>
                      <StatusBadge
                        value="group_count"
                        tone="muted"
                        className="text-[10px]"
                        label={
                          list.length === 1
                            ? t("commitments.group.countOne")
                            : t("commitments.group.count", { count: list.length })
                        }
                      />
                      {attention > 0 && (
                        <StatusBadge
                          value="attention"
                          tone="bad"
                          className="text-[10px]"
                          label={t("commitments.group.attention", { count: attention })}
                        />
                      )}
                    </div>
                  </div>

                  <Table label={customer} frame="flush" minWidth="860px">
                    <THead>
                      <Tr>
                        <Th edge="start">{t("commitments.field.commitment")}</Th>
                        <Th>{t("commitments.field.source")}</Th>
                        <Th>{t("commitments.field.refs")}</Th>
                        <Th>{t("commitments.field.status")}</Th>
                        <Th>{t("commitments.field.due")}</Th>
                        <Th edge="end" align="end">
                          {t("common.actions")}
                        </Th>
                      </Tr>
                    </THead>
                    <tbody>
                      {list.map((c) => (
                        <Tr key={c.id} onClick={() => openEdit(c)}>
                          <Td edge="start">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                openEdit(c);
                              }}
                              className="block max-w-[360px] text-start text-[12.5px] leading-relaxed text-[var(--text)] hover:text-[var(--accent-soft-text)]"
                            >
                              <span className="line-clamp-2">{c.commitment}</span>
                            </button>
                            {c.evidence_note && (
                              <p className="mt-1 max-w-[360px] truncate text-[10.5px] text-mute">
                                {c.evidence_note}
                              </p>
                            )}
                          </Td>
                          <Td>
                            <StatusBadge
                              value={c.source}
                              tone="neutral"
                              label={t(SOURCE_KEY[c.source] || c.source)}
                            />
                          </Td>
                          <Td>
                            {c.framework_refs.length === 0 ? (
                              <span className="text-[11px] text-warn">
                                {t("commitments.row.noControl")}
                              </span>
                            ) : (
                              <div className="flex flex-wrap gap-1">
                                {c.framework_refs.slice(0, 2).map((r) => (
                                  <span
                                    key={r}
                                    className="rounded border border-line bg-tint-3 px-1 py-px font-mono text-[10px] text-dim"
                                  >
                                    {r}
                                  </span>
                                ))}
                                {c.framework_refs.length > 2 && (
                                  <span className="text-[10px] text-mute">
                                    +{c.framework_refs.length - 2}
                                  </span>
                                )}
                              </div>
                            )}
                          </Td>
                          <Td>
                            <StatusBadge
                              value={c.status}
                              label={t(STATUS_KEY[c.status] || c.status)}
                            />
                          </Td>
                          <Td numeric>
                            {c.due_date ? (
                              <span
                                className={`text-[12px] tabular-nums ${
                                  c.overdue ? "font-medium text-bad" : "text-dim"
                                }`}
                              >
                                {d(c.due_date)}
                                {c.overdue && c.due_in_days !== null && (
                                  <span className="ms-1 text-[10.5px] text-bad">
                                    ({t("commitments.due.late")})
                                  </span>
                                )}
                              </span>
                            ) : (
                              <span className="text-[11.5px] text-mute">
                                {t("commitments.due.none")}
                              </span>
                            )}
                          </Td>
                          <Td edge="end" align="end">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                openEdit(c);
                              }}
                              className="btn btn-subtle px-2 py-1 text-[11.5px]"
                              aria-label={`${t("commitments.row.edit")} ${c.customer_name}`}
                            >
                              {t("common.edit")}
                            </button>
                          </Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                </section>
              );
            })}
          </div>
        )}

        {visible.length > 0 && (
          <p className="mt-3 text-[11.5px] leading-relaxed text-mute">
            {summary?.note || t("commitments.footnote")}
          </p>
        )}
      </div>

      {/* ── drawer ─────────────────────────────────────────────────────── */}
            <Drawer
        open={Boolean(editing)}
        onClose={() => setEditing(null)}
        eyebrow={t("commitments.eyebrow")}
        title={editing && editing !== "new" ? editing.customer_name : t("commitments.create.heading")}
        width="560px"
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
                  <label className="label" htmlFor="c-customer">
                    {t("commitments.field.customer")}
                  </label>
                  <input
                    id="c-customer"
                    className="input"
                    value={draft.customer_name}
                    onChange={(e) => setDraft({ ...draft, customer_name: e.target.value })}
                    placeholder={t("commitments.field.customerPlaceholder")}
                    required
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="c-text">
                    {t("commitments.field.commitment")}
                  </label>
                  <textarea
                    id="c-text"
                    className="input min-h-[78px] resize-y text-[12px] leading-relaxed"
                    value={draft.commitment}
                    onChange={(e) => setDraft({ ...draft, commitment: e.target.value })}
                    placeholder={t("commitments.field.commitmentPlaceholder")}
                    required
                  />
                </div>
                <div>
                  <label className="label" htmlFor="c-source">
                    {t("commitments.field.source")}
                  </label>
                  <select
                    id="c-source"
                    className="input"
                    value={draft.source}
                    onChange={(e) => setDraft({ ...draft, source: e.target.value })}
                  >
                    {SOURCES.map((s) => (
                      <option key={s} value={s}>
                        {t(SOURCE_KEY[s])}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="label" htmlFor="c-status">
                    {t("commitments.field.status")}
                  </label>
                  <select
                    id="c-status"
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
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="c-due">
                    {t("commitments.field.due")}
                  </label>
                  <input
                    id="c-due"
                    type="date"
                    className="input"
                    value={draft.due_date}
                    onChange={(e) => setDraft({ ...draft, due_date: e.target.value })}
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="c-refs">
                    {t("commitments.field.refs")}
                  </label>
                  <input
                    id="c-refs"
                    className="input font-mono text-[11.5px]"
                    value={draft.framework_refs}
                    onChange={(e) => setDraft({ ...draft, framework_refs: e.target.value })}
                    placeholder={t("commitments.field.refsPlaceholder")}
                  />
                  <p className="mt-1 text-[10.5px] leading-snug text-mute">
                    {t("commitments.field.refsUnmapped")}
                  </p>
                </div>
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="c-evidence">
                    {t("commitments.field.evidence")}
                  </label>
                  <textarea
                    id="c-evidence"
                    className="input min-h-[66px] resize-y text-[12px] leading-relaxed"
                    value={draft.evidence_note}
                    onChange={(e) => setDraft({ ...draft, evidence_note: e.target.value })}
                    placeholder={t("commitments.field.evidencePlaceholder")}
                  />
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-line pt-3">
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  <IconClipboard size={13} />
                  {busy
                    ? t("commitments.saving")
                    : editing === "new"
                      ? t("commitments.add")
                      : t("commitments.save")}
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
