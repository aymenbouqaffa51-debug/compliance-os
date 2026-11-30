"use client";

/**
 * Third-party register (TPRM).
 *
 * WHAT AN AUDITOR SAMPLES HERE
 *   which vendor touches personal data, whether a written processor agreement
 *   exists, when the security review last happened, and what tier the business
 *   says the vendor is.
 *
 * So the register is built around four facts per row and nothing decorative:
 *
 *   risk tier     the business's own criticality, not a decorative badge
 *   data access   what categories of data the vendor can see
 *   DPA           signed / missing / not required — "not required" is a distinct
 *                 state, because a vendor with no data access does not need one
 *                 and showing it as a defect would make the report unwritable
 *   last review   with the overdue case called out, since a review that never
 *                 happened is an assumption rather than a control
 *
 * THE SCORE IS ALWAYS EXPLAINABLE
 * The risk score is additive and capped at 100 (see `vendor_risk` in the API).
 * A number nobody can reconstruct is a number nobody can defend in a review, so
 * the cell exposes the components on hover or focus — keyboard users get the same
 * arithmetic, via `aria-expanded`/`aria-describedby` rather than hover only.
 *
 * SUBPROCESSOR FLAG
 * The vendor row itself has no subprocessor column. The authoritative source is
 * the client workspace's own subprocessor list — the same list published on the
 * trust page — so the flag is a name match against it and is labelled as such.
 * When no workspace is selected the column says so instead of guessing "No".
 *
 * All copy comes from lib/messages/governance.ts (`vendors.*`); API enum values
 * stay as data and are mapped to words at the render site.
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
  ApiError,
  getSelectedClient,
  productApi,
  trustCenterApi,
  type SubprocessorRow,
  type Vendor,
  type VendorSummary,
} from "@/lib/api";
import {
  IconAlert,
  IconClipboard,
  IconPlug,
  IconRefresh,
  IconShield,
} from "@/components/ui/Icons";

/* ────────────────────────────────────────────────────────────── constants */

const CRITICALITIES = ["critical", "high", "medium", "low"] as const;
const CATEGORIES = ["cloud", "saas", "logistics", "legal", "payments", "other"] as const;
const DATA_ACCESS = ["none", "personal", "sensitive", "financial"] as const;
const STATUSES = ["active", "under_review", "terminated"] as const;

const CRITICALITY_KEY: Record<string, string> = {
  critical: "vendors.criticality.critical",
  high: "vendors.criticality.high",
  medium: "vendors.criticality.medium",
  low: "vendors.criticality.low",
};

const CATEGORY_KEY: Record<string, string> = {
  cloud: "vendors.category.cloud",
  saas: "vendors.category.saas",
  logistics: "vendors.category.logistics",
  legal: "vendors.category.legal",
  payments: "vendors.category.payments",
  other: "vendors.category.other",
};

const DATA_KEY: Record<string, string> = {
  none: "vendors.data.none",
  personal: "vendors.data.personal",
  sensitive: "vendors.data.sensitive",
  financial: "vendors.data.financial",
};

const STATUS_KEY: Record<string, string> = {
  active: "vendors.status.active",
  under_review: "vendors.status.underReview",
  terminated: "vendors.status.terminated",
};

/** Band tone for the numeric score. */
const BAND_TONE: Record<string, string> = {
  critical: "text-bad",
  high: "text-warn",
  medium: "text-[var(--accent-soft-text)]",
  low: "text-ok",
};

/** Band label. Reuses the shared `risk.*` vocabulary from core.ts rather than
 *  defining a second set of words for the same four bands. */
const BAND_KEY: Record<string, string> = {
  critical: "risk.critical",
  high: "risk.high",
  medium: "risk.medium",
  low: "risk.low",
};

type DpaState = "" | "signed" | "missing";

type Draft = {
  name: string;
  category: string;
  criticality: string;
  data_access: string;
  country: string;
  status: string;
  dpa_signed: boolean;
  dpa_ref: string;
  review_due: string;
  notes: string;
};

const BLANK: Draft = {
  name: "",
  category: "saas",
  criticality: "medium",
  data_access: "personal",
  country: "",
  status: "active",
  dpa_signed: false,
  dpa_ref: "",
  review_due: "",
  notes: "",
};

function toDraft(v: Vendor): Draft {
  return {
    name: v.name,
    category: v.category,
    criticality: v.criticality,
    data_access: v.data_access,
    country: v.country,
    status: v.status,
    dpa_signed: v.dpa_signed,
    dpa_ref: v.dpa_ref,
    review_due: v.review_due,
    notes: v.notes,
  };
}

/** Base name comparison for the subprocessor join: case- and space-insensitive. */
function nameKey(s: string): string {
  return s.trim().toLowerCase().replace(/\s+/g, " ");
}

/* ────────────────────────────────────────────────────────────── components */

/** The score, with its arithmetic one interaction away (hover or focus). */
function RiskScoreCell({ v }: { v: Vendor }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  return (
    <div
      className="relative inline-block"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
        aria-describedby={`risk-${v.id}`}
        aria-label={t("vendors.risk.aria", { name: v.name, score: v.risk_score })}
        className={`text-[15px] font-semibold tabular-nums underline decoration-dotted underline-offset-4 ${
          BAND_TONE[v.risk_band] || "text-dim"
        }`}
      >
        {v.risk_score}
      </button>
      {open && (
        <div
          id={`risk-${v.id}`}
          role="tooltip"
          className="animate-in absolute start-0 top-full z-30 mt-1.5 w-[330px] rounded-[var(--radius-sm)] border border-line bg-[var(--surface-2)] p-3 text-start shadow-[var(--shadow-2)]"
        >
          <p className="label mb-2">{t("vendors.risk.tooltip")}</p>
          <ul className="space-y-1.5">
            {v.risk.components.map((comp) => (
              <li key={comp.key} className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-[11.5px] leading-snug text-[var(--text)]">{comp.label}</p>
                  {comp.detail && (
                    <p className="mt-0.5 text-[10.5px] leading-snug text-mute">{comp.detail}</p>
                  )}
                </div>
                <span className="shrink-0 text-[11.5px] font-medium tabular-nums text-dim">
                  {comp.points > 0 ? `+${comp.points}` : comp.points}
                </span>
              </li>
            ))}
          </ul>
          <p className="mt-2 border-t border-line pt-1.5 text-[10.5px] tabular-nums text-mute">
            {t("vendors.risk.total", { score: v.risk_score })}
          </p>
        </div>
      )}
    </div>
  );
}


/* ─────────────────────────────────────────────────────────────────── page */

export default function VendorsPage() {
  const { t, d } = useI18n();

  const [vendors, setVendors] = useState<Vendor[] | null>(null);
  const [summary, setSummary] = useState<VendorSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const toast = useToast();

  /* filters */
  const [crit, setCrit] = useState("");
  const [status, setStatus] = useState("");
  const [dpaState, setDpaState] = useState<DpaState>("");
  const [overdueOnly, setOverdueOnly] = useState(false);
  const [query, setQuery] = useState("");

  /* drawer */
  const [editing, setEditing] = useState<Vendor | "new" | null>(null);
  const [draft, setDraft] = useState<Draft>(BLANK);
  const [busy, setBusy] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);

  /* subprocessor join (client-scoped list, same source as the trust page) */
  const [subprocessors, setSubprocessors] = useState<SubprocessorRow[] | null>(null);
  const [workspace, setWorkspace] = useState("");

  useEffect(() => {
    function sync() {
      setWorkspace(getSelectedClient());
    }
    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    const timer = setTimeout(sync, 400);
    return () => {
      window.removeEventListener("compliance:client-changed", sync);
      window.removeEventListener("storage", sync);
      clearTimeout(timer);
    };
  }, []);

  const load = useCallback(async () => {
    setError(null);
    setRefreshing(true);
    try {
      const [list, sum] = await Promise.all([
        productApi.vendors({
          criticality: crit || undefined,
          status: status || undefined,
          dpa: dpaState === "signed" ? true : dpaState === "missing" ? false : undefined,
          overdue: overdueOnly || undefined,
        }),
        productApi.vendorSummary(),
      ]);
      setVendors(list);
      setSummary(sum);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("vendors.error.load"));
      setVendors([]);
    } finally {
      setRefreshing(false);
    }
  }, [crit, status, dpaState, overdueOnly, t]);

  useEffect(() => {
    void load();
  }, [load]);

  // The subprocessor list is scoped to a client workspace, so it is fetched
  // separately and may legitimately be unavailable (no workspace selected).
  useEffect(() => {
    if (!workspace) {
      setSubprocessors(null);
      return;
    }
    let cancelled = false;
    trustCenterApi
      .subprocessors(workspace)
      .then((rows) => {
        if (!cancelled) setSubprocessors(rows.filter((r) => r.active));
      })
      .catch(() => {
        if (!cancelled) setSubprocessors(null);
      });
    return () => {
      cancelled = true;
    };
  }, [workspace]);

  const subprocessorNames = useMemo(() => {
    if (!subprocessors) return null;
    return new Set(subprocessors.map((s) => nameKey(s.name)));
  }, [subprocessors]);

  function openNew() {
    setEditing("new");
    setDraft(BLANK);
    setDrawerError(null);
  }

  function openEdit(v: Vendor) {
    setEditing(v);
    setDraft(toDraft(v));
    setDrawerError(null);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!editing) return;
    if (draft.name.trim().length < 2) {
      setDrawerError(t("vendors.field.nameRequired"));
      return;
    }
    setBusy(true);
    setDrawerError(null);
    try {
      const body = {
        ...draft,
        name: draft.name.trim(),
        country: draft.country.trim(),
        dpa_ref: draft.dpa_ref.trim(),
        review_due: draft.review_due || "",
        notes: draft.notes,
      };
      if (editing === "new") {
        const created = await productApi.createVendor(body);
        toast.success(t("vendors.notice.created", { name: created.name }));
      } else {
        const updated = await productApi.updateVendor(editing.id, body);
        toast.success(t("vendors.notice.saved", { name: updated.name }));
      }
      setEditing(null);
      await load();
    } catch (err) {
      // The API's message names the conflict (e.g. duplicate vendor name).
      // It is shown inline AND as a toast: the inline line says which form failed
      // while it stays open, the toast reports the outcome if the drawer is
      // dismissed before it is read. One toast, not two.
      const message = err instanceof Error ? err.message : t("vendors.error.save");
      setDrawerError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  }

  async function remove(v: Vendor) {
    setBusy(true);
    setDrawerError(null);
    try {
      await productApi.deleteVendor(v.id);
      toast.success(t("vendors.notice.deleted", { name: v.name }));
      setEditing(null);
      await load();
    } catch (err) {
      const message = err instanceof Error ? err.message : t("vendors.error.delete");
      setDrawerError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  }

  const visible = useMemo(() => {
    if (!vendors) return [];
    const q = query.trim().toLowerCase();
    if (!q) return vendors;
    return vendors.filter(
      (v) =>
        v.name.toLowerCase().includes(q) ||
        v.country.toLowerCase().includes(q) ||
        v.category.toLowerCase().includes(q) ||
        v.dpa_ref.toLowerCase().includes(q),
    );
  }, [vendors, query]);

  const filtersActive = Boolean(crit || status || dpaState || overdueOnly || query);

  function resetFilters() {
    setCrit("");
    setStatus("");
    setDpaState("");
    setOverdueOnly(false);
    setQuery("");
  }

  /* ─────────────────────────────────────────────────────────────── render */

  return (
    <AppShell>
      <div className="shell py-7">
        {/* ── header ─────────────────────────────────────────────────── */}
        <header className="mb-6 flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <p className="eyebrow">{t("vendors.eyebrow")}</p>
            <h1 className="h1 mt-1.5">{t("vendors.title")}</h1>
            <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-dim">{t("vendors.lead")}</p>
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
              <span>{refreshing ? t("vendors.refreshing") : t("common.refresh")}</span>
            </button>
            <button type="button" onClick={openNew} className="btn btn-primary">
              {t("vendors.new")}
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
        {vendors === null ? (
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
                label={t("vendors.kpi.total")}
                value={summary.total}
                hint={t("vendors.kpi.totalHint")}
              />
              <Metric
                label={t("vendors.kpi.dpa")}
                value={
                  summary.dpa_required === 0
                    ? t("status.notApplicable")
                    : `${summary.dpa_signed}/${summary.dpa_required}`
                }
                tone={
                  summary.dpa_required === 0
                    ? "neutral"
                    : summary.dpa_missing > 0
                      ? "bad"
                      : "ok"
                }
                hint={
                  summary.dpa_required === 0
                    ? t("vendors.kpi.dpaHintNone")
                    : t("vendors.kpi.dpaHint", { count: summary.dpa_missing })
                }
              />
              <Metric
                label={t("vendors.kpi.overdue")}
                value={summary.reviews_overdue}
                tone={summary.reviews_overdue > 0 ? "bad" : "neutral"}
                hint={t("vendors.kpi.overdueHint", {
                  count: summary.reviews_never_scheduled,
                })}
              />
              <Metric
                label={t("vendors.kpi.highRisk")}
                value={summary.high_risk}
                tone={summary.high_risk > 0 ? "warn" : "neutral"}
                hint={t("vendors.kpi.highRiskHint")}
              />
            </div>
          )
        )}

        {/* ── filters ────────────────────────────────────────────────── */}
        <div className="mb-3 flex flex-wrap items-center gap-1.5">
          <input
            className="input h-8 w-[200px] py-1 text-[12px]"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("vendors.filter.search")}
            aria-label={t("vendors.filter.search")}
          />

          <span className="mx-1 h-4 w-px bg-[var(--line)]" aria-hidden="true" />

          <FilterPill active={crit === ""} onClick={() => setCrit("")} label={t("common.all")} />
          {CRITICALITIES.map((c) => (
            <FilterPill
              key={c}
              active={crit === c}
              onClick={() => setCrit(c)}
              label={t(CRITICALITY_KEY[c])}
            />
          ))}

          <span className="mx-1 h-4 w-px bg-[var(--line)]" aria-hidden="true" />

          <FilterPill
            active={dpaState === ""}
            onClick={() => setDpaState("")}
            label={t("vendors.filter.dpa")}
          />
          <FilterPill
            active={dpaState === "signed"}
            onClick={() => setDpaState("signed")}
            label={t("vendors.filter.dpaSigned")}
          />
          <FilterPill
            active={dpaState === "missing"}
            onClick={() => setDpaState("missing")}
            label={t("vendors.filter.dpaMissing")}
          />

          <span className="mx-1 h-4 w-px bg-[var(--line)]" aria-hidden="true" />

          <FilterPill
            active={status === ""}
            onClick={() => setStatus("")}
            label={t("vendors.filter.status")}
          />
          {STATUSES.map((s) => (
            <FilterPill
              key={s}
              active={status === s}
              onClick={() => setStatus(s)}
              label={t(STATUS_KEY[s])}
            />
          ))}

          <FilterPill
            active={overdueOnly}
            onClick={() => setOverdueOnly((v) => !v)}
            label={t("vendors.filter.overdue")}
          />

          {filtersActive && (
            <button
              type="button"
              onClick={resetFilters}
              className="ms-1 text-[11.5px] text-mute underline decoration-dotted underline-offset-2 hover:text-[var(--text)]"
            >
              {t("vendors.filter.reset")}
            </button>
          )}
        </div>

        {/* ── table ──────────────────────────────────────────────────── */}
        {vendors === null ? (
          <div className="card p-0" aria-busy="true" aria-label={t("common.loading")}>
            <div className="space-y-2 p-4">
              {Array.from({ length: 6 }).map((_, i) => (
                <div key={i} className="shimmer h-9 rounded-[var(--radius-sm)]" />
              ))}
            </div>
          </div>
        ) : visible.length === 0 ? (
          <Empty
            icon={<IconPlug size={22} />}
            title={filtersActive ? t("vendors.empty.filtered") : t("vendors.empty.title")}
            body={filtersActive ? t("vendors.empty.filteredBody") : t("vendors.empty.body")}
            action={
              filtersActive ? (
                <button type="button" onClick={resetFilters} className="btn btn-ghost">
                  {t("vendors.filter.reset")}
                </button>
              ) : (
                <button type="button" onClick={openNew} className="btn btn-primary">
                  {t("vendors.new")}
                </button>
              )
            }
          />
        ) : (
          <Table label={t("vendors.title")} minWidth="940px">
            <THead>
              <Tr>
                <Th edge="start">{t("vendors.col.vendor")}</Th>
                <Th>{t("vendors.col.criticality")}</Th>
                <Th>{t("vendors.col.data")}</Th>
                <Th>{t("vendors.col.subprocessor")}</Th>
                <Th>{t("vendors.col.dpa")}</Th>
                <Th>{t("vendors.col.review")}</Th>
                <Th>{t("vendors.col.risk")}</Th>
                <Th edge="end" align="end">
                  {t("vendors.col.actions")}
                </Th>
              </Tr>
            </THead>
            <tbody>
                {visible.map((v) => {
                  const isSub = subprocessorNames ? subprocessorNames.has(nameKey(v.name)) : null;
                  const dpaRequired = v.risk.dpa_required;
                  return (
                    <Tr key={v.id} onClick={() => openEdit(v)}>
                      <Td edge="start">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            openEdit(v);
                          }}
                          className="block max-w-[240px] truncate text-start text-[13px] font-medium text-[var(--text)] hover:text-[var(--accent-soft-text)]"
                        >
                          {v.name}
                        </button>
                        <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[10.5px] text-mute">
                          <span>{t(CATEGORY_KEY[v.category] || v.category)}</span>
                          {v.country && <span>· {v.country}</span>}
                          <StatusBadge
                            value={v.criticality}
                            label={t(CRITICALITY_KEY[v.criticality] || v.criticality)}
                          />
                        </div>
                      </Td>
                      <Td>
                        <StatusBadge
                          value={v.criticality}
                          label={t(CRITICALITY_KEY[v.criticality] || v.criticality)}
                          dot
                        />
                      </Td>
                      <Td className="text-[12px] text-dim">
                        {t(DATA_KEY[v.data_access] || v.data_access)}
                      </Td>
                      <Td>
                        {isSub === null ? (
                          <span className="text-[11px] text-mute" title={t("vendors.subprocessor.none")}>
                            —
                          </span>
                        ) : isSub ? (
                          <StatusBadge
                            value="subprocessor"
                            tone="info"
                            label={t("vendors.subprocessor.yes")}
                          />
                        ) : (
                          <span className="text-[11px] text-mute">
                            {t("vendors.subprocessor.no")}
                          </span>
                        )}
                      </Td>
                      <Td>
                        {!dpaRequired ? (
                          <StatusBadge value="not_required" label={t("vendors.dpa.notRequired")} />
                        ) : v.dpa_signed ? (
                          <StatusBadge value="signed" tone="ok" label={t("vendors.dpa.signed")} />
                        ) : (
                          <StatusBadge value="missing" tone="bad" label={t("vendors.dpa.missing")} />
                        )}
                      </Td>
                      <Td numeric>
                        {v.review_due ? (
                          <span
                            className={`text-[12px] tabular-nums ${
                              v.risk.review_overdue ? "font-medium text-bad" : "text-dim"
                            }`}
                          >
                            {d(v.review_due)}
                            {v.risk.review_overdue && v.risk.review_days_overdue !== null && (
                              <span className="ms-1 text-[10.5px] text-bad">
                                (
                                {t("vendors.review.late", {
                                  count: v.risk.review_days_overdue,
                                })}
                                )
                              </span>
                            )}
                          </span>
                        ) : (
                          <span className="text-[11.5px] text-mute">
                            {t("vendors.review.unscheduled")}
                          </span>
                        )}
                      </Td>
                      <Td numeric>
                        <RiskScoreCell v={v} />
                        <div className="mt-0.5 text-[10px] text-mute">
                          {t(BAND_KEY[v.risk_band] || "status.unknown")}
                        </div>
                      </Td>
                      <Td edge="end" align="end">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            openEdit(v);
                          }}
                          className="btn btn-subtle px-2 py-1 text-[11.5px]"
                          aria-label={`${t("common.edit")} ${v.name}`}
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
            {summary?.note || t("vendors.footnote")}{" "}
            <span className="text-dim">{t("vendors.subprocessor.hint")}</span>
          </p>
        )}
      </div>

      {/* ── drawer: create / edit ──────────────────────────────────────── */}
      <Drawer
        open={Boolean(editing)}
        onClose={() => setEditing(null)}
        eyebrow={t("vendors.eyebrow")}
        title={editing && editing !== "new" ? editing.name : t("vendors.create.heading")}
        width="560px"
      >
        {editing && (
          <form onSubmit={submit} className="min-h-0">
              {drawerError && (
                <p
                  className="mb-3 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2.5 text-[12px] leading-relaxed text-bad"
                  role="alert"
                >
                  {drawerError}
                </p>
              )}

              {editing !== "new" && (
                <div className="mb-4 rounded-[10px] border border-line bg-tint-1 p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`text-[19px] font-semibold tabular-nums ${BAND_TONE[editing.risk_band] || ""}`}>
                      {editing.risk_score}
                    </span>
                    <span className="text-[11.5px] text-mute">
                      / 100 · {t("vendors.risk.aria", { name: editing.name, score: editing.risk_score })}
                    </span>
                  </div>
                  <ul className="mt-2 space-y-1">
                    {editing.risk.components.map((c) => (
                      <li key={c.key} className="flex items-start justify-between gap-3 text-[11px]">
                        <span className="min-w-0 text-dim">{c.label}</span>
                        <span className="shrink-0 tabular-nums text-mute">
                          {c.points > 0 ? `+${c.points}` : c.points}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-2">
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="v-name">
                    {t("vendors.field.name")}
                  </label>
                  <input
                    id="v-name"
                    className="input"
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                    placeholder={t("vendors.field.namePlaceholder")}
                    required
                  />
                </div>
                <div>
                  <label className="label" htmlFor="v-cat">
                    {t("vendors.field.category")}
                  </label>
                  <select
                    id="v-cat"
                    className="input"
                    value={draft.category}
                    onChange={(e) => setDraft({ ...draft, category: e.target.value })}
                  >
                    {CATEGORIES.map((c) => (
                      <option key={c} value={c}>
                        {t(CATEGORY_KEY[c])}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="label" htmlFor="v-crit">
                    {t("vendors.field.criticality")}
                  </label>
                  <select
                    id="v-crit"
                    className="input"
                    value={draft.criticality}
                    onChange={(e) => setDraft({ ...draft, criticality: e.target.value })}
                  >
                    {CRITICALITIES.map((c) => (
                      <option key={c} value={c}>
                        {t(CRITICALITY_KEY[c])}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="label" htmlFor="v-data">
                    {t("vendors.field.data")}
                  </label>
                  <select
                    id="v-data"
                    className="input"
                    value={draft.data_access}
                    onChange={(e) => setDraft({ ...draft, data_access: e.target.value })}
                  >
                    {DATA_ACCESS.map((c) => (
                      <option key={c} value={c}>
                        {t(DATA_KEY[c])}
                      </option>
                    ))}
                  </select>
                  <p className="mt-1 text-[10.5px] leading-snug text-mute">
                    {draft.data_access === "none"
                      ? t("vendors.field.dataHintNone")
                      : t("vendors.field.dataHintRequired")}
                  </p>
                </div>
                <div>
                  <label className="label" htmlFor="v-country">
                    {t("vendors.field.country")}
                  </label>
                  <input
                    id="v-country"
                    className="input"
                    value={draft.country}
                    onChange={(e) => setDraft({ ...draft, country: e.target.value })}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="v-status">
                    {t("vendors.field.status")}
                  </label>
                  <select
                    id="v-status"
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
                  <label className="label" htmlFor="v-due">
                    {t("vendors.field.reviewDue")}
                  </label>
                  <input
                    id="v-due"
                    type="date"
                    className="input"
                    value={draft.review_due}
                    onChange={(e) => setDraft({ ...draft, review_due: e.target.value })}
                  />
                  <p className="mt-1 text-[10.5px] leading-snug text-mute">
                    {t("vendors.field.reviewDueHint")}
                  </p>
                </div>
                <div className="sm:col-span-2">
                  <label className="flex items-center gap-2 text-[12.5px] text-dim">
                    <input
                      type="checkbox"
                      checked={draft.dpa_signed}
                      onChange={(e) => setDraft({ ...draft, dpa_signed: e.target.checked })}
                      className="h-3.5 w-3.5 accent-[var(--accent)]"
                    />
                    {t("vendors.field.dpaSigned")}
                  </label>
                </div>
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="v-dpa-ref">
                    {t("vendors.field.dpaRef")}
                  </label>
                  <input
                    id="v-dpa-ref"
                    className="input font-mono text-[11.5px]"
                    value={draft.dpa_ref}
                    onChange={(e) => setDraft({ ...draft, dpa_ref: e.target.value })}
                    placeholder={t("vendors.field.dpaRefPlaceholder")}
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="v-notes">
                    {t("vendors.field.notes")}
                  </label>
                  <textarea
                    id="v-notes"
                    className="input min-h-[76px] resize-y text-[12px] leading-relaxed"
                    value={draft.notes}
                    onChange={(e) => setDraft({ ...draft, notes: e.target.value })}
                  />
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-line pt-3">
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  <IconShield size={13} />
                  {busy
                    ? t("vendors.saving")
                    : editing === "new"
                      ? t("vendors.add")
                      : t("vendors.save")}
                </button>
                <button
                  type="button"
                  onClick={() => setEditing(null)}
                  className="btn btn-ghost"
                >
                  {t("common.cancel")}
                </button>
                {editing !== "new" && (
                  <button
                    type="button"
                    onClick={() => void remove(editing)}
                    className="btn btn-danger ms-auto"
                    disabled={busy}
                  >
                    {t("common.delete")}
                  </button>
                )}
              </div>

              {editing !== "new" && (
                <p className="mt-2 flex items-center gap-1.5 text-[10.5px] text-mute">
                  <IconClipboard size={11} />
                  {t("vendors.risk.noDpa")}
                </p>
              )}
            </form>
        )}
      </Drawer>
    </AppShell>
  );
}

/* Tiny presentational helper kept local: the register pages share the pill look
 * but the filter strip is the only place that needs an aria-pressed toggle. */
function FilterPill({
  active,
  onClick,
  label,
}: {
  active: boolean;
  onClick: () => void;
  label: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
        active
          ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
          : "border-line text-dim hover:text-[var(--text)]"
      }`}
    >
      {label}
    </button>
  );
}
