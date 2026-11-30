"use client";

/**
 * Personnel & access register.
 *
 * WHY TRAINING, MFA AND REVIEWS ARE DATES AND NOT BOOLEANS
 * A `training_completed = true` column is true forever. The API therefore stores
 * the *date* of the last training, MFA enrolment and access review, and derives
 * `training_lapsed` (>12 months), `access_review_stale` (>365 days) and
 * `needs_attention` from today's date. This page renders those derived flags
 * rather than re-deriving them, so the badge and the KPI cannot disagree.
 *
 * OFFBOARDING IS A CHECKLIST, NOT A STATUS CHANGE
 * Pressing Offboard stamps an end date and returns the revocation items that
 * apply to *that person's* actual access — a contractor with no privileged rights
 * does not get told to remove privileged group membership. The drawer shows the
 * returned checklist item by item, with required items distinguished from
 * advisory ones, because "we offboarded them" is not evidence until each
 * credential is named.
 *
 * All copy from lib/messages/governance.ts (`personnel.*`); API enum values stay
 * as data and are mapped to words at the render site.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { Metric } from "@/components/ui/Metric";
import { useI18n } from "@/lib/locale";
import {
  productApi,
  type OffboardResult,
  type Person,
  type PersonnelSummary,
} from "@/lib/api";
import {
  IconAlert,
  IconCheck,
  IconClipboard,
  IconRefresh,
  IconShield,
} from "@/components/ui/Icons";

/* ────────────────────────────────────────────────────────────── constants */

const STATUSES = ["active", "onboarding", "offboarding", "ended"] as const;
const EMPLOYMENTS = ["employee", "contractor", "intern"] as const;

const STATUS_KEY: Record<string, string> = {
  active: "personnel.status.active",
  onboarding: "personnel.status.onboarding",
  offboarding: "personnel.status.offboarding",
  ended: "personnel.status.ended",
};

const EMPLOYMENT_KEY: Record<string, string> = {
  employee: "personnel.employment.employee",
  contractor: "personnel.employment.contractor",
  intern: "personnel.employment.intern",
};

const STATUS_CHIP: Record<string, string> = {
  active: "border-ok-soft bg-ok-soft text-ok",
  onboarding: "border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent-soft-text)]",
  offboarding: "border-warn-soft bg-warn-soft text-warn",
  ended: "border-line bg-tint-3 text-mute",
};

type Draft = {
  full_name: string;
  email: string;
  role: string;
  department: string;
  employment: string;
  status: string;
  start_date: string;
  end_date: string;
  security_training_at: string;
  access_review_at: string;
  mfa_enabled: boolean;
  privileged: boolean;
  background_check: boolean;
  notes: string;
};

const BLANK: Draft = {
  full_name: "",
  email: "",
  role: "",
  department: "",
  employment: "employee",
  status: "active",
  start_date: "",
  end_date: "",
  security_training_at: "",
  access_review_at: "",
  mfa_enabled: false,
  privileged: false,
  background_check: false,
  notes: "",
};

function toDraft(p: Person): Draft {
  return {
    full_name: p.full_name,
    email: p.email,
    role: p.role,
    department: p.department,
    employment: p.employment,
    status: p.status,
    start_date: p.start_date,
    end_date: p.end_date,
    security_training_at: p.security_training_at,
    access_review_at: p.access_review_at,
    mfa_enabled: p.mfa_enabled,
    privileged: p.privileged,
    background_check: p.background_check,
    notes: p.notes,
  };
}

/* ─────────────────────────────────────────────────────────────────── page */

export default function PersonnelPage() {
  const { t, d } = useI18n();

  const [people, setPeople] = useState<Person[] | null>(null);
  const [summary, setSummary] = useState<PersonnelSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [refreshing, setRefreshing] = useState(false);

  /* filters */
  const [status, setStatus] = useState("");
  const [attentionOnly, setAttentionOnly] = useState(false);
  const [query, setQuery] = useState("");

  /* edit drawer */
  const [editing, setEditing] = useState<Person | "new" | null>(null);
  const [draft, setDraft] = useState<Draft>(BLANK);
  const [busy, setBusy] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);

  /* offboarding drawer */
  const [offboarding, setOffboarding] = useState<OffboardResult | null>(null);
  const [offboardTarget, setOffboardTarget] = useState<Person | null>(null);
  const [offboardBusy, setOffboardBusy] = useState(false);
  const [offboardError, setOffboardError] = useState<string | null>(null);
  const [checked, setChecked] = useState<Record<string, boolean>>({});

  const load = useCallback(async () => {
    setError(null);
    setRefreshing(true);
    try {
      const [list, sum] = await Promise.all([
        productApi.personnel({
          status: status || undefined,
          attention: attentionOnly || undefined,
        }),
        productApi.personnelSummary(),
      ]);
      setPeople(list);
      setSummary(sum);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("personnel.error.load"));
      setPeople([]);
    } finally {
      setRefreshing(false);
    }
  }, [status, attentionOnly, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const visible = useMemo(() => {
    if (!people) return [];
    const q = query.trim().toLowerCase();
    if (!q) return people;
    return people.filter(
      (p) =>
        p.full_name.toLowerCase().includes(q) ||
        p.email.toLowerCase().includes(q) ||
        p.role.toLowerCase().includes(q) ||
        p.department.toLowerCase().includes(q),
    );
  }, [people, query]);

  const filtersActive = Boolean(status || attentionOnly || query);

  function resetFilters() {
    setStatus("");
    setAttentionOnly(false);
    setQuery("");
  }

  function openNew() {
    setEditing("new");
    setDraft(BLANK);
    setDrawerError(null);
  }

  function openEdit(p: Person) {
    setEditing(p);
    setDraft(toDraft(p));
    setDrawerError(null);
  }

  /** Ask the API which credentials this specific person must lose. */
  async function startOffboard(p: Person) {
    setOffboardTarget(p);
    setOffboarding(null);
    setOffboardError(null);
    setChecked({});
    setOffboardBusy(true);
    try {
      const out = await productApi.offboard(p.id);
      setOffboarding(out);
      await load();
    } catch (e) {
      setOffboardError(e instanceof Error ? e.message : t("personnel.error.offboard"));
    } finally {
      setOffboardBusy(false);
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!editing) return;
    if (draft.full_name.trim().length < 2) {
      setDrawerError(t("personnel.field.nameRequired"));
      return;
    }
    if (draft.email.trim().length < 3) {
      setDrawerError(t("personnel.field.emailRequired"));
      return;
    }
    setBusy(true);
    setDrawerError(null);
    try {
      const body = {
        full_name: draft.full_name.trim(),
        email: draft.email.trim(),
        role: draft.role.trim(),
        department: draft.department.trim(),
        employment: draft.employment,
        status: draft.status,
        start_date: draft.start_date || "",
        end_date: draft.end_date || "",
        security_training_at: draft.security_training_at || "",
        access_review_at: draft.access_review_at || "",
        mfa_enabled: draft.mfa_enabled,
        privileged: draft.privileged,
        background_check: draft.background_check,
        notes: draft.notes,
      };
      if (editing === "new") {
        const created = await productApi.createPerson(body);
        setNotice(t("personnel.notice.created", { name: created.full_name }));
      } else {
        const updated = await productApi.updatePerson(editing.id, body);
        setNotice(t("personnel.notice.saved", { name: updated.full_name }));
      }
      setEditing(null);
      await load();
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : t("personnel.error.save"));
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
            <p className="eyebrow">{t("personnel.eyebrow")}</p>
            <h1 className="h1 mt-1.5">{t("personnel.title")}</h1>
            <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-dim">
              {t("personnel.lead")}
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
              <span>{refreshing ? t("personnel.refreshing") : t("common.refresh")}</span>
            </button>
            <button type="button" onClick={openNew} className="btn btn-primary">
              {t("personnel.new")}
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
        {notice && (
          <div className="card mb-4 border-ok-soft animate-in" role="status">
            <p className="flex items-start gap-2 text-[12.5px] leading-relaxed text-ok">
              <IconCheck size={14} className="mt-0.5 shrink-0" />
              <span>{notice}</span>
            </p>
          </div>
        )}

        {/* ── KPI strip ──────────────────────────────────────────────── */}
        {people === null ? (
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
                label={t("personnel.kpi.headcount")}
                value={summary.active_headcount}
                hint={t("personnel.kpi.headcountHint", {
                  contractors: summary.contractors,
                  interns: summary.by_employment?.intern ?? 0,
                })}
              />
              <Metric
                label={t("personnel.kpi.mfa")}
                value={summary.total === 0 ? "—" : `${Math.round(summary.mfa_coverage_pct)}%`}
                tone={
                  summary.total === 0
                    ? "neutral"
                    : summary.mfa_gaps > 0
                      ? "bad"
                      : "ok"
                }
                hint={
                  summary.total === 0
                    ? t("personnel.kpi.mfaHintNone")
                    : t("personnel.kpi.mfaHint", { count: summary.mfa_gaps })
                }
              />
              <Metric
                label={t("personnel.kpi.training")}
                value={summary.training_lapses}
                tone={summary.training_lapses > 0 ? "warn" : "neutral"}
                hint={t("personnel.kpi.trainingHint")}
              />
              <Metric
                label={t("personnel.kpi.privileged")}
                value={summary.privileged_stale_review}
                tone={summary.privileged_stale_review > 0 ? "bad" : "neutral"}
                hint={t("personnel.kpi.privilegedHint", { count: summary.privileged_count })}
              />
            </div>
          )
        )}

        {/* ── filters ────────────────────────────────────────────────── */}
        <div className="mb-3 flex flex-wrap items-center gap-1.5">
          <input
            className="input h-8 w-[230px] py-1 text-[12px]"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("personnel.filter.search")}
            aria-label={t("personnel.filter.search")}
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
            {t("personnel.filter.status")}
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

          <button
            type="button"
            onClick={() => setAttentionOnly((v) => !v)}
            aria-pressed={attentionOnly}
            className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
              attentionOnly
                ? "border-bad-soft bg-bad-soft font-medium text-bad"
                : "border-line text-dim hover:text-[var(--text)]"
            }`}
          >
            {t("personnel.filter.attention")}
            {summary && summary.attention_list.length > 0 && (
              <span className="ms-1.5 text-[11px] tabular-nums">
                {summary.attention_list.length}
              </span>
            )}
          </button>

          {filtersActive && (
            <button
              type="button"
              onClick={resetFilters}
              className="ms-1 text-[11.5px] text-mute underline decoration-dotted underline-offset-2 hover:text-[var(--text)]"
            >
              {t("personnel.filter.reset")}
            </button>
          )}
        </div>

        {/* ── table ──────────────────────────────────────────────────── */}
        {people === null ? (
          <div className="card p-0" aria-busy="true" aria-label={t("common.loading")}>
            <div className="space-y-2 p-4">
              {Array.from({ length: 6 }).map((_, i) => (
                <div key={i} className="shimmer h-9 rounded-[var(--radius-sm)]" />
              ))}
            </div>
          </div>
        ) : visible.length === 0 ? (
          <Empty
            icon={<IconClipboard size={22} />}
            title={filtersActive ? t("personnel.empty.filtered") : t("personnel.empty.title")}
            body={filtersActive ? t("personnel.empty.filteredBody") : t("personnel.empty.body")}
            action={
              filtersActive ? (
                <button type="button" onClick={resetFilters} className="btn btn-ghost">
                  {t("personnel.filter.reset")}
                </button>
              ) : (
                <button type="button" onClick={openNew} className="btn btn-primary">
                  {t("personnel.empty.action")}
                </button>
              )
            }
          />
        ) : (
          <div className="card overflow-x-auto p-0">
            <table className="table">
              <thead>
                <tr>
                  <th className="ps-4 pe-3">{t("personnel.col.person")}</th>
                  <th className="px-3">{t("personnel.col.status")}</th>
                  <th className="px-3">{t("personnel.col.facts")}</th>
                  <th className="px-3">{t("personnel.col.review")}</th>
                  <th className="pe-4 text-end">{t("personnel.col.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((p) => (
                  <tr key={p.id} onClick={() => openEdit(p)}>
                    <td className="ps-4 pe-3">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          openEdit(p);
                        }}
                        className="block max-w-[240px] truncate text-start text-[13px] font-medium text-[var(--text)] hover:text-[var(--accent-soft-text)]"
                      >
                        {p.full_name}
                      </button>
                      <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[10.5px] text-mute">
                        <span className="truncate">{p.email}</span>
                        <span>· {t(EMPLOYMENT_KEY[p.employment] || p.employment)}</span>
                      </div>
                      <div className="mt-0.5 text-[10.5px] text-dim">
                        {p.role || (
                          <span className="italic text-mute">{t("personnel.roleNotRecorded")}</span>
                        )}
                        {p.department && <span className="text-mute"> · {p.department}</span>}
                      </div>
                    </td>

                    <td className="px-3">
                      <span className={`pill ${STATUS_CHIP[p.status] || ""}`}>
                        {t(STATUS_KEY[p.status] || p.status)}
                      </span>
                      {p.privileged && (
                        <div className="mt-1">
                          <span className="pill border-warn-soft bg-warn-soft text-[10px] text-warn">
                            {t("personnel.privileged")}
                          </span>
                        </div>
                      )}
                    </td>

                    {/* MFA / training / background — the three facts a reviewer asks for */}
                    <td className="px-3">
                      <div className="flex flex-wrap items-center gap-1">
                        {p.mfa_enabled ? (
                          <span className="pill border-ok-soft bg-ok-soft text-[10px] text-ok">
                            {t("personnel.fact.mfa")}
                          </span>
                        ) : (
                          <span className="pill border-bad-soft bg-bad-soft text-[10px] text-bad">
                            {t("personnel.fact.noMfa")}
                          </span>
                        )}

                        {p.security_training_at ? (
                          <span
                            className={`pill text-[10px] ${
                              p.training_lapsed
                                ? "border-warn-soft bg-warn-soft text-warn"
                                : "border-line bg-tint-3 text-dim"
                            }`}
                          >
                            {p.training_age_months !== null
                              ? t("personnel.fact.trainingAge", { count: p.training_age_months })
                              : t("personnel.fact.trainingCurrent")}
                          </span>
                        ) : (
                          <span className="pill border-warn-soft bg-warn-soft text-[10px] text-warn">
                            {t("personnel.fact.trainingNever")}
                          </span>
                        )}

                        {p.background_check ? (
                          <span className="pill border-line bg-tint-3 text-[10px] text-dim">
                            {t("personnel.fact.backgroundCheck")}
                          </span>
                        ) : (
                          <span className="pill border-line bg-tint-4 text-[10px] text-mute">
                            {t("personnel.fact.noBackgroundCheck")}
                          </span>
                        )}
                      </div>
                    </td>

                    {/* last access review — stale is the finding */}
                    <td className="px-3">
                      {p.access_review_at ? (
                        <span
                          className={`text-[12px] tabular-nums ${
                            p.access_review_stale ? "font-medium text-warn" : "text-dim"
                          }`}
                        >
                          {d(p.access_review_at)}
                          {p.access_review_age_days !== null && (
                            <span className="ms-1 text-[10.5px] text-mute">
                              (
                              {t("personnel.reviewDaysAgo", {
                                count: p.access_review_age_days,
                              })}
                              )
                            </span>
                          )}
                        </span>
                      ) : (
                        <span className="text-[11.5px] text-warn">{t("personnel.reviewNever")}</span>
                      )}
                      <div className="mt-1">
                        <span
                          className={`pill text-[9.5px] ${
                            p.access_review_stale
                              ? "border-warn-soft bg-warn-soft text-warn"
                              : "border-ok-soft bg-ok-soft text-ok"
                          }`}
                        >
                          {p.access_review_stale
                            ? t("personnel.fact.reviewStale")
                            : t("personnel.fact.reviewCurrent")}
                        </span>
                      </div>
                    </td>

                    <td className="pe-4 text-end">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            openEdit(p);
                          }}
                          className="btn btn-subtle px-2 py-1 text-[11.5px]"
                          aria-label={`${t("personnel.edit")} ${p.full_name}`}
                        >
                          {t("personnel.edit")}
                        </button>
                        {p.status !== "ended" && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              void startOffboard(p);
                            }}
                            className="btn btn-ghost px-2 py-1 text-[11.5px]"
                            aria-label={`${t("personnel.offboard")} ${p.full_name}`}
                          >
                            {t("personnel.offboard")}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {visible.length > 0 && (
          <p className="mt-3 text-[11.5px] leading-relaxed text-mute">
            {summary?.note || t("personnel.footnote")}
          </p>
        )}
      </div>

      {/* ── edit / create drawer ───────────────────────────────────────── */}
      {editing && (
        <div className="fixed inset-0 z-40 flex justify-end" role="presentation">
          <button
            type="button"
            className="absolute inset-0 bg-scrim backdrop-blur-[2px]"
            onClick={() => setEditing(null)}
            aria-label={t("common.close")}
          />
          <aside
            className="relative flex h-full w-full max-w-[580px] flex-col border-s border-line bg-[var(--bg-soft)] shadow-[var(--shadow-3)] animate-in"
            role="dialog"
            aria-modal="true"
            aria-label={
              editing === "new" ? t("personnel.create.title") : t("personnel.edit.title")
            }
          >
            <div className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0">
                <p className="eyebrow">{t("personnel.eyebrow")}</p>
                <h2 className="mt-1 truncate text-[15px] font-semibold text-[var(--text)]">
                  {editing === "new" ? t("personnel.create.heading") : editing.full_name}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="btn btn-ghost shrink-0 px-2.5 py-1"
                aria-label={t("common.close")}
              >
                {t("personnel.drawer.close")}
              </button>
            </div>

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
                <div>
                  <label className="label" htmlFor="p-name">
                    {t("personnel.field.fullName")}
                  </label>
                  <input
                    id="p-name"
                    className="input"
                    value={draft.full_name}
                    onChange={(e) => setDraft({ ...draft, full_name: e.target.value })}
                    required
                  />
                </div>
                <div>
                  <label className="label" htmlFor="p-email">
                    {t("personnel.field.email")}
                  </label>
                  <input
                    id="p-email"
                    type="email"
                    className="input"
                    value={draft.email}
                    onChange={(e) => setDraft({ ...draft, email: e.target.value })}
                    required
                  />
                </div>
                <div>
                  <label className="label" htmlFor="p-role">
                    {t("personnel.field.role")}
                  </label>
                  <input
                    id="p-role"
                    className="input"
                    value={draft.role}
                    onChange={(e) => setDraft({ ...draft, role: e.target.value })}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="p-dept">
                    {t("personnel.field.department")}
                  </label>
                  <input
                    id="p-dept"
                    className="input"
                    value={draft.department}
                    onChange={(e) => setDraft({ ...draft, department: e.target.value })}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="p-emp">
                    {t("personnel.field.employment")}
                  </label>
                  <select
                    id="p-emp"
                    className="input"
                    value={draft.employment}
                    onChange={(e) => setDraft({ ...draft, employment: e.target.value })}
                  >
                    {EMPLOYMENTS.map((v) => (
                      <option key={v} value={v}>
                        {t(EMPLOYMENT_KEY[v])}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="label" htmlFor="p-status">
                    {t("personnel.field.status")}
                  </label>
                  <select
                    id="p-status"
                    className="input"
                    value={draft.status}
                    onChange={(e) => setDraft({ ...draft, status: e.target.value })}
                  >
                    {STATUSES.map((v) => (
                      <option key={v} value={v}>
                        {t(STATUS_KEY[v])}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="label" htmlFor="p-start">
                    {t("personnel.field.startDate")}
                  </label>
                  <input
                    id="p-start"
                    type="date"
                    className="input"
                    value={draft.start_date}
                    onChange={(e) => setDraft({ ...draft, start_date: e.target.value })}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="p-end">
                    {t("personnel.field.endDate")}
                  </label>
                  <input
                    id="p-end"
                    type="date"
                    className="input"
                    value={draft.end_date}
                    onChange={(e) => setDraft({ ...draft, end_date: e.target.value })}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="p-training">
                    {t("personnel.field.training")}
                  </label>
                  <input
                    id="p-training"
                    type="date"
                    className="input"
                    value={draft.security_training_at}
                    onChange={(e) =>
                      setDraft({ ...draft, security_training_at: e.target.value })
                    }
                  />
                  <p className="mt-1 text-[10.5px] leading-snug text-mute">
                    {t("personnel.field.trainingHint")}
                  </p>
                </div>
                <div>
                  <label className="label" htmlFor="p-review">
                    {t("personnel.field.review")}
                  </label>
                  <input
                    id="p-review"
                    type="date"
                    className="input"
                    value={draft.access_review_at}
                    onChange={(e) => setDraft({ ...draft, access_review_at: e.target.value })}
                  />
                  <p className="mt-1 text-[10.5px] leading-snug text-mute">
                    {t("personnel.field.reviewHint")}
                  </p>
                </div>

                <div className="sm:col-span-2 grid gap-2 rounded-[9px] border border-line bg-tint-1 p-2.5">
                  <label className="flex items-center gap-2 text-[12.5px] text-dim">
                    <input
                      type="checkbox"
                      checked={draft.mfa_enabled}
                      onChange={(e) => setDraft({ ...draft, mfa_enabled: e.target.checked })}
                      className="h-3.5 w-3.5 accent-[var(--accent)]"
                    />
                    {t("personnel.field.mfa")}
                  </label>
                  <label className="flex items-center gap-2 text-[12.5px] text-dim">
                    <input
                      type="checkbox"
                      checked={draft.privileged}
                      onChange={(e) => setDraft({ ...draft, privileged: e.target.checked })}
                      className="h-3.5 w-3.5 accent-[var(--accent)]"
                    />
                    {t("personnel.field.privileged")}
                  </label>
                  <label className="flex items-center gap-2 text-[12.5px] text-dim">
                    <input
                      type="checkbox"
                      checked={draft.background_check}
                      onChange={(e) => setDraft({ ...draft, background_check: e.target.checked })}
                      className="h-3.5 w-3.5 accent-[var(--accent)]"
                    />
                    {t("personnel.field.background")}
                  </label>
                </div>

                <div className="sm:col-span-2">
                  <label className="label" htmlFor="p-notes">
                    {t("personnel.field.notes")}
                  </label>
                  <textarea
                    id="p-notes"
                    className="input min-h-[66px] resize-y text-[12px] leading-relaxed"
                    value={draft.notes}
                    onChange={(e) => setDraft({ ...draft, notes: e.target.value })}
                  />
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-line pt-3">
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  <IconShield size={13} />
                  {busy
                    ? t("personnel.saving")
                    : editing === "new"
                      ? t("personnel.add")
                      : t("personnel.save")}
                </button>
                <button type="button" onClick={() => setEditing(null)} className="btn btn-ghost">
                  {t("common.cancel")}
                </button>
                {editing !== "new" && editing.status !== "ended" && (
                  <button
                    type="button"
                    onClick={() => {
                      const person = editing;
                      setEditing(null);
                      void startOffboard(person);
                    }}
                    className="btn btn-danger ms-auto"
                  >
                    {t("personnel.offboard")}
                  </button>
                )}
              </div>
            </form>
          </aside>
        </div>
      )}

      {/* ── offboarding checklist drawer ───────────────────────────────── */}
      {(offboarding || offboardTarget) && (
        <div className="fixed inset-0 z-50 flex justify-end" role="presentation">
          <button
            type="button"
            className="absolute inset-0 bg-scrim backdrop-blur-[2px]"
            onClick={() => {
              setOffboarding(null);
              setOffboardTarget(null);
            }}
            aria-label={t("common.close")}
          />
          <aside
            className="relative flex h-full w-full max-w-[520px] flex-col border-s border-line bg-[var(--bg-soft)] shadow-[var(--shadow-3)] animate-in"
            role="dialog"
            aria-modal="true"
            aria-label={t("personnel.offboard.title")}
          >
            <div className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0">
                <p className="eyebrow">{t("personnel.offboard.subtitle")}</p>
                <h2 className="mt-1 truncate text-[15px] font-semibold text-[var(--text)]">
                  {offboarding?.person.full_name || offboardTarget?.full_name}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => {
                  setOffboarding(null);
                  setOffboardTarget(null);
                }}
                className="btn btn-ghost shrink-0 px-2.5 py-1"
                aria-label={t("common.close")}
              >
                {t("personnel.offboard.close")}
              </button>
            </div>

            <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4 scrollbar-thin">
              {offboardError && (
                <p
                  className="mb-3 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2.5 text-[12px] leading-relaxed text-bad"
                  role="alert"
                >
                  {offboardError}
                </p>
              )}

              {offboardBusy && !offboarding ? (
                <div className="space-y-2" aria-busy="true">
                  <div className="shimmer h-4 w-2/3 rounded" />
                  <div className="shimmer h-24 rounded" />
                  <div className="shimmer h-24 rounded" />
                </div>
              ) : offboarding ? (
                <>
                  <div className="mb-3 flex flex-wrap items-center gap-2 text-[11.5px] text-mute">
                    <span className="pill border-warn-soft bg-warn-soft text-[10px] text-warn">
                      {t("personnel.offboard.required", {
                        count: offboarding.required_count,
                      })}
                    </span>
                    <span className="pill border-line bg-tint-3 text-[10px] text-dim">
                      {t("personnel.offboard.lastDay")}:{" "}
                      {offboarding.person.end_date ? d(offboarding.person.end_date) : "—"}
                    </span>
                  </div>

                  {!offboarding.person.role && (
                    <p className="mb-3 text-[11.5px] leading-relaxed text-warn">
                      {t("personnel.offboard.roleNotRecorded")}
                    </p>
                  )}

                  <p className="mb-2 text-[11.5px] leading-relaxed text-mute">
                    {t("personnel.offboard.hint")}
                  </p>

                  <ul className="space-y-1.5">
                    {offboarding.checklist.map((item) => {
                      const isChecked = Boolean(checked[item.key]);
                      return (
                        <li
                          key={item.key}
                          className={`rounded-[10px] border px-3 py-2.5 ${
                            isChecked ? "border-ok-soft bg-ok-soft" : "border-line bg-tint-1"
                          }`}
                        >
                          <label className="flex items-start gap-2.5">
                            <input
                              type="checkbox"
                              checked={isChecked}
                              onChange={(e) =>
                                setChecked((prev) => ({ ...prev, [item.key]: e.target.checked }))
                              }
                              className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-[var(--accent)]"
                            />
                            <span className="min-w-0 flex-1">
                              <span className="flex flex-wrap items-center gap-1.5">
                                <span className="text-[12.5px] font-medium text-[var(--text)]">
                                  {item.label}
                                </span>
                                <span
                                  className={`pill text-[9.5px] ${
                                    item.required
                                      ? "border-bad-soft bg-bad-soft text-bad"
                                      : "border-line bg-tint-3 text-mute"
                                  }`}
                                >
                                  {item.required
                                    ? t("personnel.offboard.itemRequired")
                                    : t("personnel.offboard.itemOptional")}
                                </span>
                              </span>
                              <span className="mt-1 block text-[11px] leading-relaxed text-mute">
                                {item.reason}
                              </span>
                            </span>
                          </label>
                        </li>
                      );
                    })}
                  </ul>

                  <div className="mt-3 flex items-center justify-between text-[11.5px] text-mute">
                    <span>
                      {t("personnel.offboard.ticked", {
                        done: Object.values(checked).filter(Boolean).length,
                        total: offboarding.checklist.length,
                      })}
                    </span>
                    <span className="tabular-nums">
                      {t("personnel.offboard.outstanding", {
                        count:
                          offboarding.required_count -
                          offboarding.checklist.filter(
                            (i) => i.required && checked[i.key],
                          ).length,
                      })}
                    </span>
                  </div>

                  {offboarding.note && (
                    <p className="mt-3 rounded-[9px] border border-line bg-tint-1 px-3 py-2 text-[11px] leading-relaxed text-mute">
                      {offboarding.note}
                    </p>
                  )}

                  <button
                    type="button"
                    onClick={() => void load()}
                    className="btn btn-ghost mt-3"
                  >
                    <IconRefresh size={13} />
                    {t("personnel.offboard.refresh")}
                  </button>
                </>
              ) : null}
            </div>
          </aside>
        </div>
      )}
    </AppShell>
  );
}
