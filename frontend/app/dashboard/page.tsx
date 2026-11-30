"use client";

/**
 * Security overview — the dashboard.
 *
 * LAYOUT PROVENANCE
 * Built to the structure recorded in docs/design/DESIGN-CONTRACT-7.3.1.md: page
 * header with two actions, an attention banner that only exists when something needs
 * attention, four KPI tiles (the first is a gauge, the other three are value + badge),
 * a two-thirds trend / one-third coverage row, then three parallel "what now" lists.
 *
 * WHAT EACH REGION SHOWS WHEN THERE IS NO DATA
 * The reference fills every slot with a plausible number. This screen cannot, because
 * none of those numbers exist in this product's database. So each region has three
 * explicit states — loading, failed, empty — and the *empty* state names the action
 * that would fill it. A brand-new workspace therefore reads as a to-do list rather
 * than as a failing organisation.
 *
 * ONE DELIBERATE DEPARTURE FROM THE REFERENCE
 * The reference's "Compliance posture" card is a time-series line chart. This backend
 * stores current control state, not a readiness history, so there is no series to
 * plot. Rather than draw a decorative curve, that card renders the **per-framework
 * posture breakdown** — the same question ("how is posture trending") answered with
 * the data that actually exists: implemented / partial / gap / unassessed per
 * framework, as stacked bars. The moment a history table exists, this card becomes a
 * line chart again; until then it tells the truth.
 */

import Link from "next/link";
import { useMemo } from "react";
import { AppShell } from "@/components/AppShell";
import { SetupChecklist } from "@/components/SetupChecklist";
import {
  Card, CardEmpty, CardError, CardHead, MicroLabel, ProgressBar, Sparkline,
  Stat, StatusPill,
} from "@/components/ui/DesignSystem";
import {
  IconAlert, IconArrowRight, IconCheck, IconClock, IconDoc, IconLayers,
  IconPlug, IconPulse, IconShield, IconTarget,
} from "@/components/ui/Icons";
import { useI18n } from "@/lib/locale";
import { useOverview } from "@/lib/use-overview";

/* ─────────────────────────────────────────────────────────── helpers */

/** Format a count, or an em dash when the value is genuinely unknown. */
function num(v: number | null | undefined, fmt: (n: number) => string): string {
  if (v === null || v === undefined || Number.isNaN(v)) return "—";
  return fmt(v);
}

/** A relative time from an ISO string. Returns "" for absent/invalid input. */
function ago(iso: string | null | undefined, t: (k: never) => string): string {
  if (!iso) return "";
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return "";
  const secs = Math.max(0, Math.round((Date.now() - then) / 1000));
  if (secs < 60) return "just now";
  const mins = Math.round(secs / 60);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.round(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  return `${days}d ago`;
}

/** Two-letter initials from an email or name, for the avatar chip. */
function initials(who: string | null | undefined): string {
  if (!who) return "?";
  return who
    .split(/[\s@._-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((s) => s[0]?.toUpperCase() ?? "")
    .join("");
}

/** A short, human date. */
function date(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

/* ──────────────────────────────────────────────────────────── page */

export default function DashboardPage() {
  const { t, n } = useI18n();
  const o = useOverview();

  const readinessPct = o.readiness.data && o.readiness.data.assessed > 0
    ? o.readiness.data.overall_pct
    : null;

  // Active frameworks = those WITH controls to assess. A reference-only standard has a total
  // of 0 and no readiness, and showing it as a 0% card would be exactly the fake progress
  // bar the brief forbids.
  const activeFrameworks = useMemo(() => {
    const rows = o.readiness.data?.frameworks ?? [];
    return rows.filter((f) => f.total > 0).sort((a, b) => b.total - a.total).slice(0, 4);
  }, [o.readiness.data]);

  const confl = o.monitorRun.data;
  const failingTests = confl ? confl.results.filter((r) => r.outcome === "FAIL").length : null;
  const passingTests = confl ? confl.results.filter((r) => r.outcome === "PASS").length : null;

  const pol = o.policySummary.data;
  const per = o.personnelSummary.data;
  const ven = o.vendorSummary.data;
  const fresh = o.freshness.data;

  // Six operational pillars. Each value is null when the underlying data is unavailable, so
  // the card renders an em dash and "no data" instead of a confident zero.
  const pillars = [
    {
      key: "tests",
      label: t("dash.pillar.tests"),
      href: "/monitors",
      main: failingTests === null ? null : failingTests,
      unit: t("dash.pillar.failing"),
      sub:
        passingTests === null
          ? t("dash.pillar.noData")
          : `${passingTests} ${t("dash.pillar.passing")}`,
      tone: failingTests && failingTests > 0 ? ("bad" as const) : ("ok" as const),
    },
    {
      key: "controls",
      label: t("dash.pillar.controls"),
      href: "/controls",
      main: o.readiness.data ? o.readiness.data.totals.gap + o.readiness.data.totals.partial : null,
      unit: t("dash.pillar.needsEvidence"),
      sub: o.readiness.data
        ? `${o.readiness.data.totals.implemented} ${t("dash.pillar.ready")}`
        : t("dash.pillar.noData"),
      tone: (o.readiness.data?.totals.gap ?? 0) > 0 ? ("warn" as const) : ("ok" as const),
    },
    {
      key: "policies",
      label: t("dash.pillar.policies"),
      href: "/policies",
      main: pol ? pol.overdue_count : null,
      unit: t("dash.pillar.overdue"),
      sub: pol ? `${pol.published} ${t("dash.pillar.approved")}` : t("dash.pillar.noData"),
      tone: (pol?.overdue_count ?? 0) > 0 ? ("bad" as const) : ("ok" as const),
    },
    {
      key: "people",
      label: t("dash.pillar.people"),
      href: "/personnel",
      main: per ? per.mfa_gaps : null,
      unit: t("dash.pillar.mfaGaps"),
      sub: per ? `${per.active_headcount} ${t("dash.pillar.active")}` : t("dash.pillar.noData"),
      tone: (per?.mfa_gaps ?? 0) > 0 ? ("warn" as const) : ("ok" as const),
    },
    {
      key: "vendors",
      label: t("dash.pillar.vendors"),
      href: "/vendors",
      main: ven ? ven.reviews_overdue : null,
      unit: t("dash.pillar.reviewOverdue"),
      sub: ven ? `${ven.total} ${t("dash.pillar.tracked")}` : t("dash.pillar.noData"),
      tone: (ven?.reviews_overdue ?? 0) > 0 ? ("warn" as const) : ("ok" as const),
    },
    {
      key: "evidence",
      label: t("dash.pillar.evidence"),
      href: "/evidence",
      main: o.alerts.data ? o.alerts.data.length : null,
      unit: t("dash.pillar.needReview"),
      sub: fresh ? `${fresh.counts?.current ?? fresh.total ?? 0} ${t("dash.pillar.fresh")}` : t("dash.pillar.noData"),
      tone: (o.alerts.data?.length ?? 0) > 0 ? ("warn" as const) : ("ok" as const),
    },
  ];
  const passing = o.controlsPassing;

  /**
   * Evidence coverage ratio as "collected / expected".
   * Both halves come from real sources; when either is unknown the whole ratio is
   * unknown rather than showing a misleading partial.
   */
  const ev = o.evidenceCoverage;

  const openRisks = o.riskSummary.data?.open ?? o.risks.data?.length ?? null;
  const highRisks = o.riskSummary.data?.high ?? null;

  const connected = useMemo(
    () => (o.integrations.data ?? []).filter((i) => i.connected !== false),
    [o.integrations.data],
  );

  /* --------------------------------------------------------------- view */
  return (
    <AppShell>
      <div className="mx-auto w-full max-w-[1400px] px-4 py-5 sm:px-6 lg:px-8">
        {/* ================================================= page header */}
        <header className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h1 className="text-[23px] font-semibold leading-tight tracking-[-0.02em]">
              {t("ov.title")}
            </h1>
            <p className="mt-1 text-[13px] leading-relaxed text-dim">{t("ov.subtitle")}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Link href="/integrations" className="btn-ghost">
              <IconPlug size={13} />
              {t("ov.addIntegration")}
            </Link>
            <Link href="/reports" className="btn-primary">
              <IconDoc size={13} />
              {t("ov.generateReport")}
            </Link>
          </div>
        </header>

        {o.clientId ? <div className="mt-4"><SetupChecklist clientId={o.clientId} /></div> : null}

        {/* ============================================ attention banner */}
        {o.attention.length > 0 && (
          <div
            role="status"
            className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-[var(--radius)] border border-warn-border bg-warn-soft px-3.5 py-2.5"
          >
            <span className="flex items-center gap-2 text-[12.5px] font-medium text-warn">
              <IconAlert size={14} className="shrink-0" />
              {t("ov.attention", { count: o.attention.length })}
            </span>
            <Link
              href="/evidence"
              className="ms-auto inline-flex items-center gap-1 text-[12px] font-medium text-warn underline underline-offset-2 hover:no-underline"
            >
              {t("ov.reviewNow")}
              <IconArrowRight size={12} />
            </Link>
          </div>
        )}

        {/* ============================== ROW 1 - framework readiness */}
        <section aria-label={t("dash.activeFrameworks")} className="mt-5">
          <div className="mb-2 flex items-baseline justify-between">
            <h2 className="text-[11px] font-semibold uppercase tracking-wider text-mute">
              {t("dash.activeFrameworks")}
            </h2>
            <Link href="/frameworks" className="text-[11px] text-dim transition hover:text-[var(--text)]">
              {t("dash.viewAll")}
            </Link>
          </div>

          {o.readiness.loading && activeFrameworks.length === 0 ? (
            <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
              {[0, 1, 2, 3].map((i) => (
                <div key={i} className="h-[104px] animate-pulse rounded-[var(--radius)] border border-line bg-[var(--surface)]" />
              ))}
            </div>
          ) : activeFrameworks.length === 0 ? (
            /* An empty workspace gets a real next action, never a sample card. */
            <div className="rounded-[var(--radius)] border border-line bg-[var(--surface)] px-4 py-6 text-center">
              <p className="text-[12.5px] font-medium text-[var(--text)]">{t("dash.noFrameworks")}</p>
              <p className="mx-auto mt-1 max-w-[52ch] text-[11.5px] leading-relaxed text-dim">
                {t("dash.noFrameworksHint")}
              </p>
              <Link href="/frameworks" className="btn-primary mt-3 inline-flex h-8 items-center px-3 text-[12px]">
                {t("dash.browseFrameworks")}
              </Link>
            </div>
          ) : (
            <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
              {activeFrameworks.map((f) => {
                const pct = f.score_available && f.score_pct !== null ? Math.round(f.score_pct) : null;
                const pctOk = f.applicable > 0 ? (f.implemented / f.applicable) * 100 : 0;
                const pctWarn = f.applicable > 0 ? (f.partial / f.applicable) * 100 : 0;
                const pctBad = f.applicable > 0 ? (f.gap / f.applicable) * 100 : 0;
                return (
                  <Link
                    key={f.framework_id}
                    href={`/controls?framework=${encodeURIComponent(f.framework_id)}`}
                    className="group rounded-[var(--radius)] border border-line bg-[var(--surface)] px-3.5 py-3 transition hover:border-[var(--accent-border)] hover:bg-[var(--surface-2)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--accent)]"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <p className="line-clamp-2 text-[12px] font-medium leading-snug text-[var(--text)]">
                        {f.name || f.framework_id}
                      </p>
                      <span className="shrink-0 text-[15px] font-semibold tabular-nums text-[var(--text)]">
                        {pct === null ? "—" : `${pct}%`}
                      </span>
                    </div>

                    {/*
                      SEGMENTED bar, not a single fill. A lone percentage cannot tell
                      "60% passing / 40% failing" from "60% passing / 40% never assessed";
                      those are opposite situations and the operator acts differently.
                    */}
                    <div
                      className="mt-2 flex h-1.5 w-full overflow-hidden rounded-full bg-[var(--tint-3)]"
                      role="img"
                      aria-label={`${pct === null ? "Not assessed" : `${pct}% ready`}, ${f.gap} gaps, ${f.partial} partial, ${f.not_assessed} unassessed`}
                    >
                      <span className="bg-[var(--ok)]" style={{ width: `${pct === null ? 0 : pctOk}%` }} />
                      <span className="bg-[var(--warn)]" style={{ width: `${pctWarn}%` }} />
                      <span className="bg-[var(--bad)]" style={{ width: `${pctBad}%` }} />
                    </div>

                    <p className="mt-1.5 text-[10.5px] tabular-nums text-dim">
                      {f.implemented} / {f.applicable} {t("dash.controlsReady")}
                    </p>
                  </Link>
                );
              })}
            </div>
          )}
        </section>

        {/* ============================== ROW 2 - six pillars */}
        <section aria-label={t("dash.pillars")} className="mt-5">
          <h2 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-mute">
            {t("dash.pillars")}
          </h2>
          <div className="grid grid-cols-2 gap-2 md:grid-cols-3 xl:grid-cols-6">
            {pillars.map((p) => (
              <Link
                key={p.key}
                href={p.href}
                className="rounded-[var(--radius)] border border-line bg-[var(--surface)] px-3 py-2.5 transition hover:border-[var(--accent-border)] hover:bg-[var(--surface-2)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--accent)]"
              >
                <p className="text-[9.5px] font-medium uppercase tracking-wider text-mute">
                  {p.label}
                </p>
                <p
                  className={
                    "mt-1 text-[18px] font-semibold leading-none tabular-nums " +
                    (p.main === null
                      ? "text-mute"
                      : p.tone === "bad"
                        ? "text-bad"
                        : p.tone === "warn"
                          ? "text-warn"
                          : "text-[var(--text)]")
                  }
                >
                  {p.main === null ? "—" : p.main}
                </p>
                <p className="mt-0.5 truncate text-[10px] text-dim">{p.unit}</p>
                <p className="mt-0.5 truncate text-[9.5px] text-mute">{p.sub}</p>
              </Link>
            ))}
          </div>
        </section>

        {/* ================================================= KPI row */}
        <section aria-label={t("ov.kpis")} className="mt-4">
          <div className="grid gap-px overflow-hidden rounded-[var(--radius)] border border-line bg-[var(--line)] sm:grid-cols-2 xl:grid-cols-4">
            {/* ---- overall readiness (the one gauge) ---- */}
            <Stat
              label={t("ov.readiness")}
              gauge={readinessPct ?? undefined}
              value={
                o.readiness.error ? "—" : o.readiness.data && o.readiness.data.assessed === 0
                  ? <span className="text-[14px] font-medium text-mute">{t("ov.notScored")}</span>
                  : readinessPct === null ? <span className="text-[14px] font-medium text-mute">{t("ov.loading")}</span> : ""
              }
              icon={<IconTarget size={13} />}
              tone={readinessPct === null ? "mute" : readinessPct >= 80 ? "ok" : readinessPct >= 50 ? "warn" : "bad"}
              sub={
                o.readiness.data
                  ? <StatusPill tone={readinessPct === null ? "mute" : readinessPct >= 80 ? "ok" : readinessPct >= 50 ? "warn" : "bad"}>
                      {readinessPct === null ? t("ov.notScored") : o.readiness.data.verdict || t("ov.unknown")}
                    </StatusPill>
                  : undefined
              }
              footnote={
                o.readiness.data
                  ? t("ov.assessedOf", {
                      assessed: n(o.readiness.data.assessed),
                      total: n(o.readiness.data.denominator),
                    })
                  : undefined
              }
            />

            {/* ---- controls passing ---- */}
            <Stat
              label={t("ov.controlsPassing")}
              icon={<IconShield size={13} />}
              tone="ok"
              value={
                passing
                  ? `${n(passing.implemented)} / ${n(passing.applicable)}`
                  : o.readiness.error
                    ? "—"
                    : <span className="text-[14px] font-medium text-mute">{t("ov.loading")}</span>
              }
              sub={
                passing && passing.pct !== null
                  ? <StatusPill tone={passing.pct >= 80 ? "ok" : passing.pct >= 50 ? "warn" : "bad"}>
                      {Math.round(passing.pct)}%
                    </StatusPill>
                  : o.readiness.error
                    ? <span className="text-bad">{t("ov.failed")}</span>
                    : undefined
              }
              footnote={
                passing
                  ? t("ov.gapsFoot", { gaps: n(passing.gaps), partial: n(passing.partial), unassessed: n(passing.unassessed) })
                  : undefined
              }
              spark={o.trendSeries.length > 1 ? o.trendSeries : undefined}
            />

            {/* ---- evidence collected ---- */}
            <Stat
              label={t("ov.evidenceCollected")}
              icon={<IconDoc size={13} />}
              tone="info"
              value={
                ev.collected !== null && ev.expected !== null
                  ? `${n(ev.collected)} / ${n(ev.expected)}`
                  : o.evidence.error || o.readiness.error
                    ? "—"
                    : <span className="text-[14px] font-medium text-mute">{t("ov.loading")}</span>
              }
              sub={
                ev.pct !== null
                  ? <StatusPill tone={ev.pct >= 80 ? "ok" : ev.pct >= 50 ? "warn" : "bad"}>
                      {Math.round(ev.pct)}%
                    </StatusPill>
                  : undefined
              }
              footnote={
                o.freshness.data?.counts
                  ? t("ov.freshnessFoot", {
                      overdue: n((o.freshness.data.counts.overdue ?? 0) + (o.freshness.data.counts.expired ?? 0)),
                    })
                  : undefined
              }
            />

            {/* ---- open risks ---- */}
            <Stat
              label={t("ov.openRisks")}
              icon={<IconAlert size={13} />}
              tone={openRisks && openRisks > 0 ? "bad" : "ok"}
              value={openRisks === null
                ? (o.risks.error ? "—" : <span className="text-[14px] font-medium text-mute">{t("ov.loading")}</span>)
                : n(openRisks)}
              sub={
                highRisks !== null && highRisks > 0
                  ? <span className="inline-flex items-center gap-1 text-[11px] text-warn">
                      <span aria-hidden="true" className="h-1 w-1 rounded-full bg-[var(--warn)]" />
                      {t("ov.highPriority", { count: n(highRisks) })}
                    </span>
                  : openRisks === 0
                    ? <span className="text-[11px] text-mute">{t("ov.noneOpen")}</span>
                    : undefined
              }
            />
          </div>

          {/* A failed KPI must say so rather than show a dash with no explanation. */}
          {o.readiness.error && (
            <div className="mt-2">
              <CardError title={t("ov.readinessFailed")} onRetry={o.refresh} retryLabel={t("ov.retry")} />
            </div>
          )}
        </section>

        {/* ============================================ posture + coverage */}
        <div className="mt-4 grid gap-4 xl:grid-cols-3">
          {/* ---- per-framework posture ---- */}
          <Card className="xl:col-span-2">
            <CardHead
              title={t("ov.postureByFramework")}
              icon={<IconPulse size={13} />}
              action={
                <Link href="/frameworks" className="text-[11.5px] font-medium text-[var(--accent-soft-text)] hover:underline">
                  {t("ov.viewAll")}
                </Link>
              }
            />
            <div className="p-3">
              {o.readiness.loading ? (
                <div className="space-y-2.5">
                  {[0, 1, 2].map((i) => <div key={i} className="shimmer h-8 rounded-[var(--radius-xs)]" />)}
                </div>
              ) : o.readiness.error ? (
                <CardError title={t("ov.postureFailed")} onRetry={o.refresh} retryLabel={t("ov.retry")} />
              ) : !o.readiness.data?.frameworks.length ? (
                <CardEmpty
                  title={t("ov.noFrameworks")}
                  body={t("ov.noFrameworksBody")}
                  action={<Link href="/frameworks" className="btn-ghost">{t("ov.addFramework")}</Link>}
                />
              ) : (
                <ul className="space-y-2.5">
                  {o.readiness.data.frameworks.slice(0, 6).map((f) => {
                    const pct = f.score_available && f.score_pct !== null ? Math.round(f.score_pct) : null;
                    const scored = f.score_available && pct !== null;
                    // Typed explicitly: the pill accepts "mute" for an unscored row,
                    // but ProgressBar deliberately has no mute tone, so the bar is only
                    // ever drawn for a row that has a real percentage.
                    const tone: "ok" | "warn" | "bad" | "mute" =
                      pct === null ? "mute" : pct >= 80 ? "ok" : pct >= 50 ? "warn" : "bad";
                    return (
                      <li key={f.framework_id}>
                        <div className="flex items-baseline justify-between gap-2">
                          <span className="flex min-w-0 items-center gap-1.5">
                            <span className="truncate text-[12px] font-medium">{f.name}</span>
                            {f.gap > 0 && (
                              <span className="shrink-0 font-mono text-[10px] tabular-nums text-bad">
                                {n(f.gap)} gap
                              </span>
                            )}
                          </span>
                          <span className="flex shrink-0 items-baseline gap-1.5">
                            <span className="font-mono text-[11.5px] font-semibold tabular-nums">{scored ? `${pct}%` : t("ov.notScored")}</span>
                            <StatusPill tone={tone}>
                              {scored ? tone === "ok" ? t("ov.onTrack") : tone === "warn" ? t("ov.inProgress") : t("ov.needsWork") : t("ov.notScored")}
                            </StatusPill>
                          </span>
                        </div>
                        {scored && pct !== null ? (
                          <div className="mt-1.5"><ProgressBar value={pct} tone={tone === "mute" ? "accent" : tone} label={`${f.name} ${pct}%`} /></div>
                        ) : (
                          <div className="mt-1.5 rounded-[7px] bg-[var(--bg-soft)] px-2.5 py-2 text-[10.5px] leading-relaxed text-mute">
                            {t("ov.frameworkNotScored")}
                            <span className="mt-1.5 flex flex-wrap gap-3">
                              <Link href="/monitors" className="font-medium text-[var(--accent)] underline underline-offset-2">{t("ov.runChecks")}</Link>
                              <Link href="/controls?state=not_assessed" className="font-medium text-[var(--accent)] underline underline-offset-2">{t("ov.assessControls")}</Link>
                            </span>
                          </div>
                        )}
                        <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[9.5px] tabular-nums text-mute">
                          <span>{n(f.implemented)} impl</span>
                          <span>{n(f.partial)} partial</span>
                          <span>{n(f.gap)} gap</span>
                          <span>{n(f.not_assessed)} unassessed</span>
                          <span>{n(f.total)} total</span>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </Card>

          {/* ---- integration health ---- */}
          <Card>
            <CardHead
              title={t("ov.integrationHealth")}
              icon={<IconPlug size={13} />}
              action={
                <Link href="/integrations" className="text-[11.5px] font-medium text-[var(--accent-soft-text)] hover:underline">
                  {t("ov.viewAll")}
                </Link>
              }
            />
            <div className="px-3 py-1">
              {o.integrations.loading ? (
                <div className="space-y-2 py-2">
                  {[0, 1, 2].map((i) => <div key={i} className="shimmer h-6 rounded-[var(--radius-xs)]" />)}
                </div>
              ) : o.integrations.error ? (
                <div className="py-2">
                  <CardError title={t("ov.integrationsFailed")} onRetry={o.refresh} retryLabel={t("ov.retry")} />
                </div>
              ) : connected.length === 0 ? (
                <CardEmpty
                  title={t("ov.noIntegrations")}
                  body={t("ov.noIntegrationsBody")}
                  action={<Link href="/integrations" className="btn-ghost">{t("ov.addIntegration")}</Link>}
                />
              ) : (
                <ul>
                  {connected.slice(0, 6).map((i) => {
                    const healthy = !i.last_error_at || (i.last_success_at && Date.parse(i.last_success_at) > Date.parse(i.last_error_at));
                    const last = i.last_success_at ?? i.last_attempted_at;
                    return (
                      <li key={i.provider} className="ks-list-row items-center">
                        <span
                          aria-hidden="true"
                          className={`h-1.5 w-1.5 shrink-0 rounded-full ${healthy ? "bg-[var(--ok-fill)]" : "bg-[var(--warn-fill)]"}`}
                        />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-[12px] font-medium">
                            {i.provider.replace(/_/g, " ")}
                          </span>
                          <span className="mt-0.5 block text-[10px] text-mute">
                            {healthy ? t("ov.connected") : (i.last_error || t("ov.syncError"))}
                            {last ? ` · ${ago(last, t as never)}` : ""}
                          </span>
                        </span>
                        <StatusPill tone={healthy ? "ok" : "warn"}>
                          {healthy ? t("ov.connected") : t("ov.degraded")}
                        </StatusPill>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </Card>
        </div>

        {/* ================================================ what-now row */}
        <div className="mt-4 grid gap-4 lg:grid-cols-3">
          {/* ---- recent activity ---- */}
          <Card>
            <CardHead
              title={t("ov.recentActivity")}
              icon={<IconClock size={13} />}
              action={
                <Link href="/security-center" className="text-[11.5px] font-medium text-[var(--accent-soft-text)] hover:underline">
                  {t("ov.viewAll")}
                </Link>
              }
            />
            <div className="px-3 py-1">
              {o.audit.loading ? (
                <div className="space-y-2 py-2">
                  {[0, 1, 2, 3].map((i) => <div key={i} className="shimmer h-6 rounded-[var(--radius-xs)]" />)}
                </div>
              ) : o.audit.error ? (
                <div className="py-2">
                  <CardError title={t("ov.activityFailed")} onRetry={o.refresh} retryLabel={t("ov.retry")} />
                </div>
              ) : !o.audit.data?.length ? (
                <CardEmpty title={t("ov.noActivity")} body={t("ov.noActivityBody")} />
              ) : (
                <ul>
                  {o.audit.data.slice(0, 6).map((row, i) => (
                    <li key={`${row.created_at}-${i}`} className="ks-list-row">
                      <span aria-hidden="true" className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--ok-fill)]" />
                      <span className="min-w-0 flex-1">
                        <span className="block text-[11.5px] leading-snug">
                          <span className="font-medium">{row.action}</span>
                          {row.object_type ? ` — ${row.object_type}` : ""}
                        </span>
                        <span className="mt-0.5 block truncate text-[10px] text-mute">
                          {row.actor_email || t("ov.system")}
                          {" · "}
                          <span className="font-mono tabular-nums">{ago(row.created_at, t as never)}</span>
                        </span>
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </Card>

          {/* ---- critical items ---- */}
          <Card>
            <CardHead
              title={t("ov.criticalItems")}
              icon={<IconAlert size={13} />}
              action={
                <Link href="/evidence" className="text-[11.5px] font-medium text-[var(--accent-soft-text)] hover:underline">
                  {t("ov.viewAll")}
                </Link>
              }
            />
            <div className="px-3 py-1">
              {o.alerts.loading || o.risks.loading ? (
                <div className="space-y-2 py-2">
                  {[0, 1, 2].map((i) => <div key={i} className="shimmer h-8 rounded-[var(--radius-xs)]" />)}
                </div>
              ) : o.alerts.error && o.risks.error ? (
                <div className="py-2">
                  <CardError title={t("ov.criticalFailed")} onRetry={o.refresh} retryLabel={t("ov.retry")} />
                </div>
              ) : o.attention.length === 0 ? (
                <CardEmpty title={t("ov.nothingCritical")} body={t("ov.nothingCriticalBody")} />
              ) : (
                <ul>
                  {o.attention.slice(0, 5).map((item) => (
                    <li key={item.id} className="ks-list-row">
                      <span
                        aria-hidden="true"
                        className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full ${
                          item.tone === "bad" ? "bg-[var(--bad-soft)] text-bad" : "bg-[var(--warn-soft)] text-warn"
                        }`}
                      >
                        <IconAlert size={9} />
                      </span>
                      <span className="min-w-0 flex-1">
                        <Link href={item.href} className="block truncate text-[11.5px] font-medium hover:underline">
                          {item.title}
                        </Link>
                        <span className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-mute">
                          <span>{item.subtitle}</span>
                          {item.due && (
                            <span className="font-mono tabular-nums">{t("ov.due")}: {date(item.due)}</span>
                          )}
                        </span>
                      </span>
                      {item.initials && (
                        <span className="ks-avatar" title={item.owner}>{item.initials}</span>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </Card>

          {/* ---- evidence needing review ---- */}
          <Card>
            <CardHead
              title={t("ov.evidenceReview")}
              icon={<IconLayers size={13} />}
              action={
                <Link href="/evidence" className="text-[11.5px] font-medium text-[var(--accent-soft-text)] hover:underline">
                  {t("ov.viewAll")}
                </Link>
              }
            />
            <div className="px-3 py-1">
              {o.freshness.loading ? (
                <div className="space-y-2 py-2">
                  {[0, 1, 2, 3].map((i) => <div key={i} className="shimmer h-6 rounded-[var(--radius-xs)]" />)}
                </div>
              ) : o.freshness.error ? (
                <div className="py-2">
                  <CardError title={t("ov.freshnessFailed")} onRetry={o.refresh} retryLabel={t("ov.retry")} />
                </div>
              ) : !o.freshness.data?.counts || Object.keys(o.freshness.data.counts).every((k) => !o.freshness.data?.counts?.[k]) ? (
                <CardEmpty
                  title={t("ov.noEvidence")}
                  body={t("ov.noEvidenceBody")}
                  action={<Link href="/evidence" className="btn-ghost">{t("ov.addEvidence")}</Link>}
                />
              ) : (
                <ul className="py-1">
                  {(["expired", "overdue", "due_soon", "current"] as const).map((state) => {
                    const count = o.freshness.data?.counts?.[state] ?? 0;
                    if (!count) return null;
                    const tone = state === "current" ? "ok" : state === "due_soon" ? "warn" : "bad";
                    return (
                      <li key={state} className="flex items-center justify-between gap-2 border-b border-line-soft py-1.5 last:border-0">
                        <StatusPill tone={tone}>
                          {state === "current" ? t("ov.current") : state === "due_soon" ? t("ov.dueSoon") : state === "overdue" ? t("ov.overdue") : t("ov.expired")}
                        </StatusPill>
                        <span className="font-mono text-[12px] font-semibold tabular-nums">{n(count)}</span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </Card>
        </div>

        {/* ---- a single footnote about what this page is ---- */}
        <p className="mt-4 flex items-start gap-1.5 text-[10.5px] leading-relaxed text-mute">
          <IconCheck size={10} className="mt-0.5 shrink-0" />
          <span>{t("ov.footnote")}</span>
        </p>
      </div>
    </AppShell>
  );
}
