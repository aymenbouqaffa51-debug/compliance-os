"use client";

/**
 * /security-testing — the authorized security-assessment workspace.
 *
 * WHAT THIS PAGE IS FOR, AND WHAT IT REFUSES TO DO
The product already runs an automated scanner. This page exists for the work a scanner cannot
do, and it says so at the top rather than implying the scan covered it: the six classes in
`AUTOMATION_LIMITS` (business logic, IDOR, auth bypass, chained exploits, manual proxy work,
cloud identity paths) are shown as an explicit boundary.

Three things the page makes visible that the old API-only surface hid:
  1. WHICH mandate authorized the testing — `authorized_by` + rules-of-engagement reference,
     and a loud notice when either is missing.
  2. WHAT was in scope — every finding must name an asset from `scope_assets`, and the server
     refuses anything else. The page shows the refusal reason verbatim.
  3. HOW a fix was proven — a finding cannot reach "verified fixed" without a passed retest.
     "Inconclusive" is offered as its own choice precisely because "I could not reproduce it"
     is NOT "it is fixed".
 *
 * Layout follows the repo's audit direction: compact status metadata in the header, a table
 * for scanning, and right-side detail inspection rather than a new page per record.
 */

import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle, CheckCircle2, ChevronRight, Clock, FileText, Loader2, Plus, ShieldAlert, X,
} from "lucide-react";

import { AppShell } from "@/components/AppShell";
import { PageHeader } from "@/components/ui/DesignSystem";
import { WorkbenchPanel } from "@/components/workbench/WorkbenchPanel";
import { apiClient, ApiError, getSelectedClient } from "@/lib/api";
import type { SecurityReviewCapability, SecurityReviewEngagement, SecurityReviewFinding } from "@/lib/api";
import { useI18n } from "@/lib/locale";

const SEV_CLASS: Record<string, string> = {
  critical: "text-bad",
  high: "text-bad",
  medium: "text-warn",
  low: "text-dim",
  info: "text-mute",
};

const SLA_CLASS: Record<string, string> = {
  overdue: "bg-[var(--bad-soft)] text-bad",
  due_soon: "bg-[var(--warn-soft)] text-warn",
  ok: "bg-[var(--ok-soft)] text-[var(--ok)]",
  closed: "bg-[var(--tint-3)] text-mute",
  unknown: "bg-[var(--tint-3)] text-mute",
};

const STATUS_LABEL: Record<string, string> = {
  open: "pt.open",
  fixed: "pt.closed",
  verified_fixed: "pt.verifiedFixed",
};

export default function SecurityTestingPage() {
  const { t } = useI18n();
  const [workspaceId, setWorkspaceId] = useState("");

  const [capability, setCapability] = useState<SecurityReviewCapability | null>(null);
  const [engagements, setEngagements] = useState<SecurityReviewEngagement[]>([]);
  const [active, setActive] = useState<(SecurityReviewEngagement & { finding_rows: SecurityReviewFinding[] }) | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState<{ kind: "ok" | "bad"; text: string } | null>(null);

  const [showNew, setShowNew] = useState(false);
  const [form, setForm] = useState({
    name: "", methodology: "web", scopeText: "", exclusionText: "",
    authorizedBy: "", roeRef: "", startsOn: "", endsOn: "", leadTester: "",
  });
  const [saving, setSaving] = useState(false);

  const [findingId, setFindingId] = useState<string | null>(null);
  const [retest, setRetest] = useState({ outcome: "passed", observed: "" });

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [list, cap] = await Promise.all([
        apiClient.reviewEngagements(),
        apiClient.reviewCapability().catch(() => null),
      ]);
      setEngagements(list.engagements);
      if (cap) setCapability(cap);
      if (list.engagements.length && (!active || !list.engagements.some((row) => row.id === active.id))) {
        const first = await apiClient.reviewEngagement(list.engagements[0].id);
        setActive(first);
      }
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("pt.loadFailed"));
    } finally {
      setLoading(false);
    }
    // `active` is intentionally not a dependency: re-selecting on every click would fight
    // the user's choice. The first engagement is auto-opened only when nothing is selected.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [t]);

  useEffect(() => {
    const sync = () => {
      const next = getSelectedClient() || "";
      setWorkspaceId(next);
      setActive(null);
      setEngagements([]);
      setFindingId(null);
      setNotice(null);
      void load();
    };
    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    const timer = window.setTimeout(sync, 400);
    return () => {
      window.removeEventListener("compliance:client-changed", sync);
      window.removeEventListener("storage", sync);
      window.clearTimeout(timer);
    };
  }, [load]);

  const open = async (id: string) => {
    setError("");
    try {
      setActive(await apiClient.reviewEngagement(id));
      setFindingId(null);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t("pt.findingsFailed"));
    }
  };

  const create = async () => {
    setNotice(null);
    if (!form.name.trim()) return setNotice({ kind: "bad", text: t("pt.nameRequired") });
    const assets = form.scopeText.split("\n").map((x) => x.trim()).filter(Boolean);
    const exclusions = form.exclusionText.split("\n").map((x) => x.trim()).filter(Boolean);
    if (!assets.length) return setNotice({ kind: "bad", text: t("pt.scopeRequired") });
    if (!workspaceId) return setNotice({ kind: "bad", text: t("k3.needsWorkspace") });

    setSaving(true);
    try {
      const created = await apiClient.reviewCreateEngagement(workspaceId, {
        name: form.name.trim(),
        methodology: form.methodology,
        scope_assets: assets,
        scope_exclusions: exclusions,
        authorized_by: form.authorizedBy,
        rules_of_engagement_ref: form.roeRef,
        starts_on: form.startsOn,
        ends_on: form.endsOn,
        lead_tester: form.leadTester,
      });
      setShowNew(false);
      setForm({ name: "", methodology: "web", scopeText: "", exclusionText: "",
                authorizedBy: "", roeRef: "", startsOn: "", endsOn: "", leadTester: "" });
      setNotice({ kind: "ok", text: t("pt.created") });
      setEngagements((prev) => [created, ...prev]);
      await open(created.id);
    } catch (e) {
      setNotice({ kind: "bad", text: e instanceof ApiError ? e.message : t("pt.saveFailed") });
    } finally {
      setSaving(false);
    }
  };

  const saveRetest = async () => {
    if (!findingId) return;
    setNotice(null);
    setSaving(true);
    try {
      const r = await apiClient.reviewRetest(findingId, {
        outcome: retest.outcome,
        observed: retest.observed,
      });
      setNotice({ kind: "ok", text: t("pt.retestSaved") });
      if (active) {
        setActive({
          ...active,
          finding_rows: active.finding_rows.map((f) => (f.id === findingId ? r.finding : f)),
        });
      }
      setFindingId(null);
      setRetest({ outcome: "passed", observed: "" });
    } catch (e) {
      setNotice({ kind: "bad", text: e instanceof ApiError ? e.message : t("pt.saveFailed") });
    } finally {
      setSaving(false);
    }
  };

  const detail = active?.finding_rows.find((f) => f.id === findingId) || null;

  return (
    <AppShell>
      <div className="mx-auto max-w-[1400px] px-5 py-6">
        <PageHeader
          title={t("pt.title")}
          description={t("pt.subtitle")}
          actions={
            <button type="button" onClick={() => setShowNew(true)}
              className="btn-primary h-8 px-3 text-[12px]">
              <Plus size={14} strokeWidth={1.5} aria-hidden="true" />
              {t("pt.newEngagement")}
            </button>
          }
        />

        <WorkbenchPanel clientId={workspaceId} />

        {notice ? (
          <div role="status" className={
            "mb-4 rounded-[var(--radius)] border px-3 py-2 text-[12px] " +
            (notice.kind === "ok"
              ? "border-[var(--ok-border)] bg-[var(--ok-soft)] text-[var(--ok)]"
              : "border-[var(--bad-border)] bg-[var(--bad-soft)] text-bad")
          }>
            {notice.text}
          </div>
        ) : null}

        {error ? (
          <div role="alert" className="mb-4 flex items-start gap-2 rounded-[var(--radius)] border border-[var(--bad-border)] bg-[var(--bad-soft)] px-3 py-2 text-[12px] text-bad">
            <AlertTriangle size={14} strokeWidth={1.5} className="mt-0.5 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        ) : null}

        {/* ─────────────────────────────── automation boundary (always visible) */}
        {capability ? (
          <section className="mb-4 rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
            <div className="flex items-start gap-2">
              <ShieldAlert size={15} strokeWidth={1.5} className="mt-0.5 shrink-0 text-warn" aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <h2 className="text-[12.5px] font-semibold">{t("pt.automationBoundary")}</h2>
                <p className="mt-0.5 max-w-[80ch] text-[11px] leading-relaxed text-dim">
                  {t("pt.automationBoundaryHint")}
                </p>
                <ul className="mt-2 grid gap-1.5 sm:grid-cols-2">
                  {capability.specialist.limits.map((lim) => (
                    <li key={lim.id} className="rounded-[var(--radius-xs)] bg-[var(--surface-2)] px-2 py-1.5">
                      <p className="text-[11.5px] font-medium leading-snug">{lim.name}</p>
                      <p className="mt-0.5 text-[10.5px] leading-relaxed text-mute">{lim.why}</p>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </section>
        ) : null}

        {loading ? (
          <div className="grid gap-3 lg:grid-cols-[300px_minmax(0,1fr)]">
            <div className="h-64 animate-pulse rounded-[var(--radius)] border border-line bg-[var(--surface)]" />
            <div className="h-64 animate-pulse rounded-[var(--radius)] border border-line bg-[var(--surface)]" />
          </div>
        ) : (
          <div className="grid gap-3 lg:grid-cols-[300px_minmax(0,1fr)]">
            {/* ── engagement list ── */}
            <aside className="rounded-[var(--radius)] border border-line bg-[var(--surface)]">
              <div className="border-b border-line px-3 py-2">
                <h2 className="text-[10px] font-semibold uppercase tracking-wider text-mute">
                  {t("pt.engagements")}
                </h2>
              </div>
              {engagements.length === 0 ? (
                <div className="px-3 py-8 text-center">
                  <p className="text-[12px] font-medium">{t("pt.noEngagements")}</p>
                  <p className="mt-1 text-[11px] leading-relaxed text-dim">{t("pt.noEngagementsHint")}</p>
                </div>
              ) : (
                <ul className="divide-y divide-[var(--line-soft)]">
                  {engagements.map((e) => (
                    <li key={e.id}>
                      <button type="button" onClick={() => void open(e.id)}
                        className={
                          "flex w-full items-center gap-2 px-3 py-2 text-start transition hover:bg-[var(--surface-2)] " +
                          (active?.id === e.id ? "bg-[var(--accent-tint)]" : "")
                        }
                        aria-current={active?.id === e.id ? "true" : undefined}
                      >
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-[11.5px] font-medium leading-snug">{e.name}</span>
                          <span className="block truncate text-[10px] text-mute">
                            {t("pt.methodology-" + e.methodology)} &middot; {e.findings} {t("pt.findings")}
                          </span>
                        </span>
                        {!e.is_authorized ? (
                          <span className="shrink-0 rounded bg-[var(--warn-soft)] px-1 py-0.5 text-[9px] font-medium uppercase text-warn">
                            {t("pt.notAuthorized")}
                          </span>
                        ) : null}
                        <ChevronRight size={12} className="shrink-0 text-mute" aria-hidden="true" />
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </aside>

            {/* ── detail ── */}
            <div className="min-w-0">
              {!active ? (
                <div className="rounded-[var(--radius)] border border-line bg-[var(--surface)] px-5 py-14 text-center">
                  <p className="text-[12.5px] text-dim">{t("pt.selectEngagement")}</p>
                </div>
              ) : (
                <div className="space-y-3">
                  {/* header metadata */}
                  <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0">
                        <h2 className="text-[14px] font-semibold leading-snug">{active.name}</h2>
                        <p className="mt-0.5 text-[11px] text-mute">
                          {t("pt.methodology-" + active.methodology)}
                          {active.starts_on || active.ends_on ? (
                            <> &middot; {active.starts_on || "?"} &rarr; {active.ends_on || "?"}</>
                          ) : null}
                          {active.lead_tester ? <> &middot; {active.lead_tester}</> : null}
                        </p>
                      </div>
                      <span className="rounded-full bg-[var(--tint-3)] px-2 py-0.5 text-[10px] uppercase text-dim">
                        {t("pt." + active.status)}
                      </span>
                    </div>

                    {/* authorization — loud when missing */}
                    <div className={
                      "mt-3 rounded-[var(--radius-xs)] border px-3 py-2 " +
                      (active.is_authorized
                        ? "border-[var(--ok-border)] bg-[var(--ok-soft)]"
                        : "border-[var(--warn-border)] bg-[var(--warn-soft)]")
                    }>
                      <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-mute">
                        {active.is_authorized
                          ? <CheckCircle2 size={11} strokeWidth={1.5} aria-hidden="true" />
                          : <AlertTriangle size={11} strokeWidth={1.5} aria-hidden="true" />}
                        {t("pt.authorization")}
                      </p>
                      {active.is_authorized ? (
                        <p className="mt-1 text-[11.5px]">
                          {t("pt.authorizedBy")}: <strong>{active.authorized_by}</strong>
                          <span className="text-mute"> &middot; </span>
                          <span className="font-mono text-[10.5px]">{active.rules_of_engagement_ref}</span>
                        </p>
                      ) : (
                        <p className="mt-1 text-[11px] leading-relaxed text-warn">
                          {t("pt.notAuthorizedHint")}
                        </p>
                      )}
                    </div>

                    {/* scope */}
                    <div className="mt-2 grid gap-2 sm:grid-cols-2">
                      <div>
                        <p className="text-[10px] uppercase tracking-wider text-mute">{t("pt.scope")}</p>
                        <p className="mt-0.5 font-mono text-[10.5px] leading-relaxed">
                          {active.scope_assets.join(", ") || "—"}
                        </p>
                      </div>
                      <div>
                        <p className="text-[10px] uppercase tracking-wider text-mute">{t("pt.exclusions")}</p>
                        <p className="mt-0.5 font-mono text-[10.5px] leading-relaxed text-dim">
                          {active.scope_exclusions.join(", ") || "—"}
                        </p>
                      </div>
                    </div>
                  </section>

                  {/* findings table */}
                  <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)]">
                    <div className="flex items-center justify-between border-b border-line px-3 py-2">
                      <h3 className="text-[10px] font-semibold uppercase tracking-wider text-mute">
                        {t("pt.findings")} ({active.finding_rows.length})
                      </h3>
                      <span className="text-[10px] text-mute">
                        {t("pt.slaBySeverity")}: {capability
                          ? Object.entries(capability.specialist.sla_days)
                              .map(([k, v]) => `${k[0].toUpperCase()} ${v}d`).join(" · ")
                          : ""}
                      </span>
                    </div>

                    {active.finding_rows.length === 0 ? (
                      <p className="px-3 py-8 text-center text-[11.5px] text-dim">
                        {t("pt.selectEngagement")}
                      </p>
                    ) : (
                      <div className="overflow-x-auto">
                        <table className="w-full text-[11.5px]">
                          <thead>
                            <tr className="border-b border-line text-[10px] uppercase tracking-wider text-mute">
                              <th scope="col" className="px-3 py-1.5 text-start font-medium">{t("pt.titleLabel")}</th>
                              <th scope="col" className="px-2 py-1.5 text-start font-medium">{t("pt.asset")}</th>
                              <th scope="col" className="px-2 py-1.5 text-start font-medium">{t("pt.severity")}</th>
                              <th scope="col" className="px-2 py-1.5 text-start font-medium">{t("pt.status")}</th>
                              <th scope="col" className="px-3 py-1.5 text-start font-medium">{t("pt.sla")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {active.finding_rows.map((f) => (
                              <tr key={f.id}
                                className="cursor-pointer border-b border-line-soft last:border-0 hover:bg-[var(--surface-2)]"
                                onClick={() => { setFindingId(f.id); setRetest({ outcome: "passed", observed: "" }); }}
                              >
                                <td className="px-3 py-1.5">
                                  <span className="block max-w-[46ch] truncate">{f.title}</span>
                                </td>
                                <td className="px-2 py-1.5 font-mono text-[10.5px] text-dim">{f.asset}</td>
                                <td className={"px-2 py-1.5 text-[10px] uppercase " + (SEV_CLASS[f.severity] || "text-mute")}>
                                  {f.severity}
                                </td>
                                <td className="px-2 py-1.5 text-[10.5px] text-dim">
                                  {f.status === "verified_fixed" ? (
                                    <span className="inline-flex items-center gap-1 text-[var(--ok)]">
                                      <CheckCircle2 size={10} strokeWidth={1.5} aria-hidden="true" />
                                      {t("pt.verifiedFixed")}
                                    </span>
                                  ) : STATUS_LABEL[f.status] ? t(STATUS_LABEL[f.status]) : f.status}
                                </td>
                                <td className="px-3 py-1.5">
                                  <span className={"inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 text-[9.5px] " + (SLA_CLASS[f.sla_state] || SLA_CLASS.unknown)}>
                                    <Clock size={9} strokeWidth={1.5} aria-hidden="true" />
                                    {f.sla_state === "overdue" ? t("pt.overdue")
                                      : f.sla_state === "due_soon" ? t("pt.dueSoon")
                                      : f.sla_state === "closed" ? t("pt.closed")
                                      : f.days_to_due !== null ? `${f.days_to_due}d`
                                      : "—"}
                                  </span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </section>

                  {/* report */}
                  <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
                    <h3 className="flex items-center gap-1.5 text-[12.5px] font-semibold">
                      <FileText size={14} strokeWidth={1.5} aria-hidden="true" />
                      {t("pt.report")}
                    </h3>
                    <p className="mt-1 max-w-[80ch] text-[11px] leading-relaxed text-dim">
                      {t("pt.reportHint")}
                    </p>
                    <a href={`/api/security-review/engagements/${active.id}/report`}
                      target="_blank" rel="noreferrer"
                      className="btn-secondary mt-2 inline-flex h-8 items-center gap-1.5 px-3 text-[12px]">
                      <FileText size={13} strokeWidth={1.5} aria-hidden="true" />
                      {t("pt.generate")}
                    </a>
                  </section>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* ───────────────────────────── finding detail drawer */}
      {detail ? (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/40" role="dialog" aria-modal="true"
             aria-label={detail.title} onClick={(e) => { if (e.target === e.currentTarget) setFindingId(null); }}>
          <div className="flex h-full w-full max-w-[520px] flex-col overflow-y-auto border-s border-line bg-[var(--surface)]">
            <div className="flex items-start justify-between gap-2 border-b border-line px-4 py-3">
              <div className="min-w-0">
                <p className="text-[9.5px] uppercase tracking-wider text-mute">{t("pt.detail")}</p>
                <h2 className="mt-0.5 text-[13px] font-semibold leading-snug">{detail.title}</h2>
              </div>
              <button type="button" onClick={() => setFindingId(null)} aria-label={t("pt.close")}
                className="rounded p-1 text-mute hover:bg-[var(--surface-2)] hover:text-[var(--text)]">
                <X size={15} strokeWidth={1.5} aria-hidden="true" />
              </button>
            </div>

            <div className="space-y-3 px-4 py-3 text-[11.5px]">
              <dl className="grid grid-cols-2 gap-2">
                {[["pt.asset", detail.asset], ["pt.severity", detail.severity],
                  ["pt.status", detail.status]].map(([k, v]) => (
                  <div key={k}>
                    <dt className="text-[9.5px] uppercase tracking-wider text-mute">{t(k)}</dt>
                    <dd className="mt-0.5 font-mono text-[11px]">{v}</dd>
                  </div>
                ))}
              </dl>

              <div>
                <p className="text-[9.5px] uppercase tracking-wider text-mute">{t("pt.reproduction")}</p>
                <pre className="mt-1 whitespace-pre-wrap break-words rounded-[var(--radius-xs)] bg-[var(--surface-2)] px-2 py-1.5 font-mono text-[10.5px] leading-relaxed">
                  {detail.reproduction || "—"}
                </pre>
              </div>

              {detail.impact ? (
                <div>
                  <p className="text-[9.5px] uppercase tracking-wider text-mute">{t("pt.impact")}</p>
                  <p className="mt-0.5 leading-relaxed text-dim">{detail.impact}</p>
                </div>
              ) : null}

              {detail.remediation ? (
                <div>
                  <p className="text-[9.5px] uppercase tracking-wider text-mute">{t("pt.remediation")}</p>
                  <p className="mt-0.5 leading-relaxed text-dim">{detail.remediation}</p>
                </div>
              ) : null}

              {/* retest form — the only route to verified fixed */}
              {detail.status !== "verified_fixed" ? (
                <div className="rounded-[var(--radius)] border border-line p-3">
                  <p className="text-[11px] font-semibold">{t("pt.retest")}</p>
                  <p className="mt-0.5 text-[10.5px] leading-relaxed text-mute">{t("pt.retestHint")}</p>

                  <label htmlFor="pt-outcome" className="mt-2 block text-[9.5px] uppercase tracking-wider text-mute">
                    {t("pt.retestOutcome")}
                  </label>
                  <select id="pt-outcome" value={retest.outcome}
                    onChange={(e) => setRetest((s) => ({ ...s, outcome: e.target.value }))}
                    className="input mt-1 h-8 w-full text-[11.5px]">
                    <option value="passed">{t("pt.retestPassed")}</option>
                    <option value="failed">{t("pt.retestFailed")}</option>
                    <option value="inconclusive">{t("pt.retestInconclusive")}</option>
                  </select>

                  <label htmlFor="pt-observed" className="mt-2 block text-[9.5px] uppercase tracking-wider text-mute">
                    {t("pt.retestObserved")}
                  </label>
                  <textarea id="pt-observed" rows={3} value={retest.observed}
                    onChange={(e) => setRetest((s) => ({ ...s, observed: e.target.value }))}
                    className="input mt-1 w-full py-1.5 text-[11.5px]" />

                  <button type="button" onClick={() => void saveRetest()}
                    disabled={saving || !retest.observed.trim()}
                    className="btn-primary mt-2 flex h-8 w-full items-center justify-center gap-1.5 text-[12px] disabled:opacity-50">
                    {saving ? <Loader2 size={13} strokeWidth={1.5} className="animate-spin" aria-hidden="true" /> : null}
                    {t("pt.retest")}
                  </button>
                </div>
              ) : (
                <div className="rounded-[var(--radius)] border border-[var(--ok-border)] bg-[var(--ok-soft)] px-3 py-2 text-[11px] text-[var(--ok)]">
                  <p className="flex items-center gap-1.5 font-medium">
                    <CheckCircle2 size={12} strokeWidth={1.5} aria-hidden="true" />
                    {t("pt.verifiedFixed")}
                  </p>
                  <p className="mt-0.5 font-mono text-[10px]">{detail.closing_retest_id}</p>
                </div>
              )}
            </div>
          </div>
        </div>
      ) : null}

      {/* ───────────────────────────── new engagement modal */}
      {showNew ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
             role="dialog" aria-modal="true" aria-label={t("pt.newEngagement")}
             onClick={(e) => { if (e.target === e.currentTarget) setShowNew(false); }}>
          <div className="max-h-[90vh] w-full max-w-[560px] overflow-y-auto rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
            <div className="flex items-center justify-between">
              <h2 className="text-[13px] font-semibold">{t("pt.newEngagement")}</h2>
              <button type="button" onClick={() => setShowNew(false)} aria-label={t("pt.cancel")}
                className="rounded p-1 text-mute hover:bg-[var(--surface-2)]">
                <X size={15} strokeWidth={1.5} aria-hidden="true" />
              </button>
            </div>

            <div className="mt-3 space-y-2">
              <div>
                <label htmlFor="pt-name" className="text-[9.5px] uppercase tracking-wider text-mute">
                  {t("pt.titleLabel")}
                </label>
                <input id="pt-name" value={form.name} onChange={(e) => setForm((s) => ({ ...s, name: e.target.value }))}
                  className="input mt-1 h-8 w-full text-[12px]" placeholder="Q4 external web assessment" />
              </div>

              <div>
                <label htmlFor="pt-method" className="text-[9.5px] uppercase tracking-wider text-mute">
                  {t("pt.methodology")}
                </label>
                <select id="pt-method" value={form.methodology}
                  onChange={(e) => setForm((s) => ({ ...s, methodology: e.target.value }))}
                  className="input mt-1 h-8 w-full text-[12px]">
                  {["web", "api", "cloud", "internal", "mobile"].map((m) => (
                    <option key={m} value={m}>{t("pt.methodology-" + m)}</option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="pt-scope" className="text-[9.5px] uppercase tracking-wider text-mute">
                  {t("pt.scope")} — {t("pt.scopeLabel")}
                </label>
                <textarea id="pt-scope" rows={3} value={form.scopeText}
                  onChange={(e) => setForm((s) => ({ ...s, scopeText: e.target.value }))}
                  className="input mt-1 w-full py-1.5 font-mono text-[11px]" placeholder="app.example.com" />
              </div>

              <div>
                <label htmlFor="pt-excl" className="text-[9.5px] uppercase tracking-wider text-mute">
                  {t("pt.exclusions")} — {t("pt.exclusionsLabel")}
                </label>
                <textarea id="pt-excl" rows={2} value={form.exclusionText}
                  onChange={(e) => setForm((s) => ({ ...s, exclusionText: e.target.value }))}
                  className="input mt-1 w-full py-1.5 font-mono text-[11px]" placeholder="billing.example.com" />
              </div>

              <div>
                <label htmlFor="pt-auth" className="text-[9.5px] uppercase tracking-wider text-mute">
                  {t("pt.authorizedBy")} — {t("pt.authorizedByLabel")}
                </label>
                <input id="pt-auth" value={form.authorizedBy}
                  onChange={(e) => setForm((s) => ({ ...s, authorizedBy: e.target.value }))}
                  className="input mt-1 h-8 w-full text-[12px]" />
              </div>

              <div>
                <label htmlFor="pt-roe" className="text-[9.5px] uppercase tracking-wider text-mute">
                  {t("pt.roeRef")} — {t("pt.roeLabel")}
                </label>
                <input id="pt-roe" value={form.roeRef}
                  onChange={(e) => setForm((s) => ({ ...s, roeRef: e.target.value }))}
                  className="input mt-1 h-8 w-full font-mono text-[11.5px]" placeholder="RoE-2026-Q4-v2" />
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label htmlFor="pt-start" className="text-[9.5px] uppercase tracking-wider text-mute">{t("pt.window")}</label>
                  <input id="pt-start" type="date" value={form.startsOn}
                    onChange={(e) => setForm((s) => ({ ...s, startsOn: e.target.value }))}
                    className="input mt-1 h-8 w-full text-[11.5px]" />
                </div>
                <div>
                  <label htmlFor="pt-end" className="text-[9.5px] uppercase tracking-wider text-mute">&nbsp;</label>
                  <input id="pt-end" type="date" value={form.endsOn}
                    onChange={(e) => setForm((s) => ({ ...s, endsOn: e.target.value }))}
                    className="input mt-1 h-8 w-full text-[11.5px]" />
                </div>
              </div>

              <div>
                <label htmlFor="pt-lead" className="text-[9.5px] uppercase tracking-wider text-mute">{t("pt.leadTester")}</label>
                <input id="pt-lead" value={form.leadTester}
                  onChange={(e) => setForm((s) => ({ ...s, leadTester: e.target.value }))}
                  className="input mt-1 h-8 w-full text-[12px]" />
              </div>
            </div>

            <div className="mt-3 flex justify-end gap-2">
              <button type="button" onClick={() => setShowNew(false)}
                className="btn-secondary h-8 px-3 text-[12px]">{t("pt.cancel")}</button>
              <button type="button" onClick={() => void create()} disabled={saving}
                className="btn-primary h-8 px-4 text-[12px] disabled:opacity-50">
                {saving ? t("pt.saveFailed").slice(0, 0) || "…" : t("pt.create")}
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </AppShell>
  );
}
