"use client";

/**
 * Security testing engagements — a customer-facing service surface.
 *
 * The product promise on this page is a single legal fact: **nothing is tested
 * until a signed, scoped authorisation is on file.** So the gate is not buried in
 * a disabled button; every engagement card states whether it may start and, when
 * it may not, lists the exact artefacts missing — verbatim from the backend's own
 * `can_start.blocking`, whose codes are self-describing. Those reason strings are
 * DATA (the API's own diagnosis, per-item, per-host), not copy: they are shown
 * unedited so an operator can match them against the signed document. Everything
 * framing them is translated.
 *
 * Two consequences are enforced in the UI rather than merely displayed:
 *
 *  1. `Authorise` and `Start` are only offered when `can_start.allowed` is true,
 *     because the API rejects those transitions anyway — the UI should not invite
 *     a request it knows will be refused.
 *  2. The scope-check tool lets an operator prove the containment rule before
 *     work, not after: `*.corp.com` does not authorise
 *     `evil.corp.com.attacker.net`, and the reason is shown as returned.
 *
 * COMMERCIAL POSTURE
 * This reads as a service catalogue a buyer can transact on — fixed scope, fixed
 * price, fixed duration, named assessors with verifiable credentials — not as an
 * internal workbench. The paperwork gate is presented as what it is commercially:
 * the legal cover that lets the work happen at all.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { StatusBadge, Table, Td, Th, THead, Tr } from "@/components/ui/DataTable";
import { useToast } from "@/components/ui/Toast";
import { Badge } from "@/components/ui/Badge";
import { Metric } from "@/components/ui/Metric";
import { Bar } from "@/components/ui/Bar";
import { apiClient, getSelectedClient, ApiError } from "@/lib/api";
import type { ClientRow, EngagementRow, TesterRow } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import {
  IconAlert, IconBug, IconCheck, IconChevron, IconClipboard, IconLayers,
  IconRefresh, IconShield,
} from "@/components/ui/Icons";

/* ──────────────────────────────────────────────────────────────── catalogue */

type OfferType = {
  id: string;
  name: string;
  days: number;
  price_mad: number;
  price_eur: number;
  scope_summary: string;
  deliverables: string[];
  ideal_for: string;
};

type Catalogue = {
  types: OfferType[];
  pricing_ladder: Record<string, { mad: number; eur: number }>;
};

type SummaryTester = { name: string; reason: string };

type Summary = {
  total: number;
  by_status: Record<string, number>;
  revenue_pipeline_mad: number;
  revenue_delivered_mad: number;
  blocked_on_authorisation: number;
  blocked_detail?: { engagement_id?: string; title?: string; blocking?: string[] }[];
  testers: {
    total: number;
    deployable: number;
    average_day_rate_mad: number;
    not_deployable: SummaryTester[];
  };
  margin: {
    delivered_revenue_mad: number;
    estimated_cost_mad: number;
    estimated_margin_mad: number;
  };
};

/** The engagement payload as the API actually returns it. */
type Engagement = EngagementRow & {
  findings_count?: number;
  report_ref?: string;
  notes?: string;
  fingerprint?: string;
  checklist?: { item: string; done: boolean; why: string }[];
  can_start?: { allowed: boolean; blocking: string[] };
  created_at?: string;
  retest_at?: string;
};

/** Assessor as returned by GET /api/testers (richer than the shared TesterRow). */
type Tester = TesterRow & {
  contact_email?: string;
  phone?: string;
  location?: string;
  specialisms?: string[];
  years_experience?: number;
  day_rate_mad?: number;
  day_rate_eur?: number;
  nda_signed?: boolean;
  nda_ref?: string;
  terms_ref?: string;
  notes?: string;
  deployable?: boolean;
};

/* ─────────────────────────────────────────────────────────────── utilities */

/** Split a textarea/host list into normalised entries, one per line or comma. */
function parseLines(value: string): string[] {
  return value
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * Unwrap the backend's error envelope.
 *
 * FastAPI wraps `{message, problems|blocking}` inside `detail`. Both shapes are
 * read so a validation refusal keeps its per-item reasons, which are displayed
 * next to the field that has to change. The strings themselves are the API's
 * diagnosis and are deliberately not rewritten.
 */
function failure(e: unknown): { message: string; details: string[] } {
  const raw = e instanceof Error ? e.message : String(e);
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object") {
      const obj = parsed as Record<string, unknown>;
      const detail = obj.detail;
      let message = typeof obj.message === "string" ? obj.message : raw;
      const details: string[] = [];

      if (detail && typeof detail === "object") {
        const d = detail as Record<string, unknown>;
        if (typeof d.message === "string") message = d.message;
        for (const key of ["problems", "blocking"]) {
          const v = d[key];
          if (Array.isArray(v)) details.push(...v.map((s) => String(s)));
        }
      } else if (typeof detail === "string") {
        message = detail;
      }
      for (const key of ["problems", "blocking"]) {
        const v = obj[key];
        if (Array.isArray(v)) details.push(...v.map((s) => String(s)));
      }
      return { message, details };
    }
  } catch {
    /* keep the backend's own wording */
  }
  return { message: raw, details: [] };
}

/** Payload status → badge colour token. Labels come from the dictionary. */
function statusTone(status: string): string {
  switch (status) {
    case "draft": return "not_assessed";
    case "authorised": return "partial";
    case "in_progress": return "medium";
    case "delivered": return "implemented";
    case "retest": return "medium";
    case "closed": return "implemented";
    case "cancelled": return "gap";
    default: return "neutral";
  }
}

const STATUS_KEY: Record<string, string> = {
  draft: "eng.statusDraft",
  authorised: "eng.statusAuthorised",
  in_progress: "eng.statusInProgress",
  delivered: "eng.statusDelivered",
  retest: "eng.statusRetest",
  closed: "eng.statusClosed",
  cancelled: "eng.statusCancelled",
};

/** Transitions available from a status; `gated` marks the authorisation gate. */
function transitions(status: string): { to: string; labelKey: string; primary?: boolean; gated?: boolean }[] {
  const gatedTo = (to: string, labelKey: string) => ({ to, labelKey, primary: true, gated: true });
  switch (status) {
    case "draft":
      return [gatedTo("authorised", "eng.actAuthorise"), { to: "cancelled", labelKey: "eng.actCancel" }];
    case "authorised":
      return [gatedTo("in_progress", "eng.actStart"), { to: "cancelled", labelKey: "eng.actCancel" }];
    case "in_progress":
      return [
        { to: "delivered", labelKey: "eng.actDeliver", primary: true },
        { to: "cancelled", labelKey: "eng.actCancel" },
      ];
    case "delivered":
      return [
        { to: "retest", labelKey: "eng.actSendRetest", primary: true },
        { to: "closed", labelKey: "eng.actClose" },
      ];
    case "retest":
      return [{ to: "closed", labelKey: "eng.actClose", primary: true }];
    case "closed":
      return [{ to: "retest", labelKey: "eng.actReopenRetest" }];
    case "cancelled":
      return [{ to: "draft", labelKey: "eng.actReopenDraft" }];
    default:
      return [];
  }
}

const EMPTY_FORM = {
  type_id: "",
  title: "",
  scope: "",
  scope_notes: "",
  out_of_scope: "",
  authorisation_ref: "",
  authorisation_contact: "",
  emergency_contact: "",
  window_start: "",
  window_end: "",
  scope_signed: false,
  tester: "",
};

type FormState = typeof EMPTY_FORM;

/* ══════════════════════════════════════════════════════════════════ page ══ */

export default function EngagementsPage() {
  const router = useRouter();
  const { t, n, d } = useI18n();

  const [clientId, setClientId] = useState("");
  const [client, setClient] = useState<ClientRow | null>(null);
  const [booting, setBooting] = useState(true);

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const toast = useToast();

  const [catalogue, setCatalogue] = useState<Catalogue | null>(null);
  const [catalogueError, setCatalogueError] = useState("");
  const [summary, setSummary] = useState<Summary | null>(null);
  const [summaryError, setSummaryError] = useState("");
  const [testers, setTesters] = useState<Tester[]>([]);
  const [testersError, setTestersError] = useState("");

  const [tab, setTab] = useState<"engagements" | "offers" | "team">("engagements");
  const [formOpen, setFormOpen] = useState(false);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [formError, setFormError] = useState("");
  const [formProblems, setFormProblems] = useState<string[]>([]);
  const [creating, setCreating] = useState(false);

  const [busyEngagement, setBusyEngagement] = useState("");

  /* The shell owns the client selector; mirror its choice. */
  useEffect(() => {
    function sync() {
      setClientId(getSelectedClient());
      setBooting(false);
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

  /* Three tenant-level panels fail independently: one dead endpoint must not
     blank the page. */
  const loadTenant = useCallback(async () => {
    try {
      setCatalogue(await apiClient.engagementCatalogue() as unknown as Catalogue);
      setCatalogueError("");
    } catch (e) {
      setCatalogueError(failure(e).message);
    }
    try {
      setSummary(await apiClient.engagementSummary() as unknown as Summary);
      setSummaryError("");
    } catch (e) {
      setSummaryError(failure(e).message);
    }
    try {
      setTesters(await apiClient.testers() as unknown as Tester[]);
      setTestersError("");
    } catch (e) {
      setTestersError(failure(e).message);
    }
  }, []);

  const loadEngagements = useCallback(async (id: string) => {
    setLoading(true);
    setError("");
    try {
      setEngagements(await apiClient.engagements(id) as unknown as Engagement[]);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        router.push("/login");
        return;
      }
      const f = failure(e);
      setError([f.message, ...f.details].join(" — "));
    } finally {
      setLoading(false);
    }
  }, [router]);

  const reload = useCallback(async () => {
    await loadTenant();
    if (clientId) await loadEngagements(clientId);
  }, [clientId, loadTenant, loadEngagements]);

  useEffect(() => { loadTenant(); }, [loadTenant]);

  useEffect(() => {
    if (!clientId) {
      setEngagements([]);
      setClient(null);
      return;
    }
    loadEngagements(clientId);
    (async () => {
      try {
        setClient(await apiClient.client(clientId));
      } catch {
        setClient(null);
      }
    })();
  }, [clientId, loadEngagements]);

  /* ── actions ─────────────────────────────────────────────────────────── */

  function prefillForm(type: OfferType | null) {
    const today = new Date();
    const start = new Date(today.getTime() + 14 * 86400000);
    const end = new Date(start.getTime() + Math.max(1, Math.ceil(type?.days || 5)) * 86400000);
    const iso = (x: Date) => x.toISOString().slice(0, 10);
    setForm({
      ...EMPTY_FORM,
      type_id: type?.id || "",
      title: type ? type.name : "",
      window_start: iso(start),
      window_end: iso(end),
    });
    setFormError("");
    setFormProblems([]);
    setFormOpen(true);
    setTab("engagements");
  }

  function set<K extends keyof FormState>(key: K, value: FormState[K]) {
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  async function submitForm() {
    if (!clientId) {
      setFormError(t("eng.selectClientFirst"));
      return;
    }
    const hosts = parseLines(form.scope);
    if (hosts.length === 0) {
      setFormError(t("eng.scopeRequired"));
      setFormProblems([]);
      return;
    }
    setCreating(true);
    setFormError("");
    setFormProblems([]);
    try {
      const created = await apiClient.createEngagement(clientId, {
        type_id: form.type_id,
        title: form.title.trim(),
        scope_hosts: hosts,
        scope_notes: form.scope_notes.trim(),
        out_of_scope: parseLines(form.out_of_scope),
        scope_signed: form.scope_signed,
        authorisation_ref: form.authorisation_ref.trim(),
        authorisation_contact: form.authorisation_contact.trim(),
        emergency_contact: form.emergency_contact.trim(),
        window_start: form.window_start,
        window_end: form.window_end,
        tester: form.tester,
      }) as unknown as Engagement;

      setEngagements((prev) => [created, ...prev.filter((e) => e.id !== created.id)]);
      setFormOpen(false);
      setForm(EMPTY_FORM);
      const gate = created.can_start;
      const notice = gate && !gate.allowed
        ? t("eng.noticeDraftBlocked", { blocking: gate.blocking.join("; ") })
        : t("eng.noticeReadyToAuthorise");
      // A blocked draft is a warning, not a success: the assessment exists but
      // cannot start, and the toast tone has to say so.
      if (gate && !gate.allowed) toast.warn(notice);
      else toast.success(notice);
      reload();
    } catch (e) {
      const f = failure(e);
      setFormError(f.message);
      setFormProblems(f.details);
    } finally {
      setCreating(false);
    }
  }

  async function advance(engagement: Engagement, to: string) {
    if (!clientId) return;
    setBusyEngagement(engagement.id);
    setActionError("");
    try {
      const updated = await apiClient.updateEngagement(clientId, engagement.id, {
        status: to,
      }) as unknown as Engagement;
      setEngagements((prev) => prev.map((e) => (e.id === engagement.id ? updated : e)));
      toast.success(t("eng.noticeAdvanced", {
        title: updated.title || t("eng.titleLabel"),
        status: t(STATUS_KEY[to] ?? "common.status"),
      }));
      loadTenant();
    } catch (e) {
      const f = failure(e);
      const refused =
        [f.message, ...f.details].filter(Boolean).join(" — ")
        || t("eng.noticeTransitionRefused", { status: t(STATUS_KEY[to] ?? "common.status") });
      setActionError(refused);
      toast.error(f.message || refused);
    } finally {
      setBusyEngagement("");
    }
  }

  /**
   * PATCH one engagement and report the outcome to the caller.
   *
   * It returns the failure rather than only showing the page-level banner,
   * because scope validation errors belong next to the hostname field that has
   * to change.
   */
  async function patchField(
    engagement: Engagement, body: Record<string, unknown>,
  ): Promise<{ ok: boolean; message: string; details: string[] }> {
    if (!clientId) return { ok: false, message: t("eng.errNoClientSelected"), details: [] };
    setBusyEngagement(engagement.id);
    setActionError("");
    try {
      const updated = await apiClient.updateEngagement(clientId, engagement.id, body) as unknown as Engagement;
      setEngagements((prev) => prev.map((e) => (e.id === engagement.id ? updated : e)));
      toast.success(t("eng.noticeUpdated"));
      loadTenant();
      return { ok: true, message: "", details: [] };
    } catch (e) {
      const f = failure(e);
      setActionError([f.message, ...f.details].join(" — "));
      return { ok: false, message: f.message, details: f.details };
    } finally {
      setBusyEngagement("");
    }
  }

  /* ── derived ─────────────────────────────────────────────────────────── */

  const offerById = useMemo(() => {
    const map = new Map<string, OfferType>();
    for (const o of catalogue?.types || []) map.set(o.id, o);
    return map;
  }, [catalogue]);

  const deployableTesters = useMemo(
    () => testers.filter((x) => x.deployable !== false && x.active),
    [testers],
  );

  const blocked = useMemo(
    () => engagements.filter((e) => e.status === "draft" && !(e.can_start?.allowed ?? true)),
    [engagements],
  );

  const totals = useMemo(() => {
    let pipeline = 0, delivered = 0, scopeHosts = 0;
    for (const e of engagements) {
      scopeHosts += e.scope_hosts?.length || 0;
      if (["authorised", "in_progress"].includes(e.status)) pipeline += e.price_mad || 0;
      if (["delivered", "retest", "closed"].includes(e.status)) delivered += e.price_mad || 0;
    }
    return { pipeline, delivered, scopeHosts };
  }, [engagements]);

  const noClient = !booting && !clientId;

  const tabs = [
    { key: "engagements" as const, label: t("eng.tabEngagements"), count: engagements.length },
    { key: "offers" as const, label: t("eng.tabOffers"), count: catalogue?.types.length ?? 0 },
    { key: "team" as const, label: t("eng.tabTeam"), count: testers.length },
  ];

  return (
    <AppShell>
      {/* ── header ───────────────────────────────────────────────────────── */}
      <header className="mb-5 flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <div className="eyebrow">{t("eng.eyebrow")}</div>
          <h1 className="mt-1.5 h1">{t("eng.title")}</h1>
          <p className="mt-1.5 max-w-[760px] text-[13px] leading-relaxed text-dim">
            {t("eng.subtitle")}
            {client && <> {t("eng.forClient", { client: client.legal_name })}</>}{" "}
            {t("eng.gateNote")}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button className="btn-ghost" onClick={reload} disabled={loading}>
            <IconRefresh size={14} />
            {loading ? t("eng.refreshing") : t("eng.refresh")}
          </button>
          <button
            className="btn-primary"
            onClick={() => prefillForm(
              offerById.get(engagements[0]?.type_id || "") || (catalogue?.types[0] ?? null),
            )}
            disabled={!clientId}
          >
            <IconBug size={14} /> {t("eng.newAssessment")}
          </button>
        </div>
      </header>

      {actionError && (
        <div
          role="alert"
          className="mb-3 flex items-start gap-2 rounded-[10px] border border-bad-soft bg-bad-soft px-3.5 py-2.5 text-[12.5px] text-bad animate-in"
        >
          <IconAlert size={14} className="mt-0.5 shrink-0" />
          <span className="flex-1">{actionError}</span>
          <button
            type="button"
            className="shrink-0 text-[11px] text-mute transition hover:text-bad"
            onClick={() => setActionError("")}
          >
            {t("eng.dismiss")}
          </button>
        </div>
      )}

      {noClient ? (
        <Empty
          icon={<IconLayers size={22} />}
          title={t("eng.noClientTitle")}
          body={t("eng.noClientBody")}
          action={<span className="text-[11.5px] text-mute">{t("eng.noClientHint")}</span>}
        />
      ) : (
        <>
          {/* ── summary ─────────────────────────────────────────────────── */}
          {summaryError ? (
            <div className="mb-3 flex items-start gap-2 rounded-[10px] border border-warn-soft bg-warn-soft px-3 py-2 text-[11.5px] text-warn">
              <IconAlert size={12} className="mt-0.5 shrink-0" />
              <span className="flex-1">
                {t("eng.summaryUnavailable", { message: summaryError })}
              </span>
              <button className="underline underline-offset-2" onClick={loadTenant}>
                {t("eng.retry")}
              </button>
            </div>
          ) : null}

          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <Metric
              label={t("eng.metricEngagements")}
              value={n(engagements.length)}
              hint={t("eng.metricEngagementsHint", { hosts: n(totals.scopeHosts) })}
              icon={<IconBug size={14} />}
            />
            <Metric
              label={t("eng.metricPipeline")}
              value={summary ? n(summary.revenue_pipeline_mad) : t("sec.dash")}
              tone="accent"
              hint={summary
                ? t("eng.metricPipelineHint", {
                    inProgress: n(summary.by_status?.in_progress || 0),
                    authorised: n(summary.by_status?.authorised || 0),
                  })
                : t("eng.tenantWide")}
              icon={<IconLayers size={14} />}
            />
            <Metric
              label={t("eng.metricDelivered")}
              value={summary ? n(summary.revenue_delivered_mad) : t("sec.dash")}
              tone="ok"
              hint={summary
                ? t("eng.metricDeliveredHint", {
                    margin: n(summary.margin?.estimated_margin_mad || 0),
                  })
                : t("eng.tenantWide")}
              icon={<IconCheck size={14} />}
            />
            <Metric
              label={t("eng.metricBlocked")}
              value={summary ? n(summary.blocked_on_authorisation) : t("sec.dash")}
              tone={(summary?.blocked_on_authorisation || 0) > 0 ? "warn" : "ok"}
              hint={t("eng.metricBlockedHint")}
              icon={<IconAlert size={14} />}
            />
          </div>

          {/* blocked banner — the commercial cost of a missing signature */}
          {blocked.length > 0 && (
            <div className="mt-3 flex items-start gap-2.5 rounded-[10px] border border-warn-soft bg-warn-soft px-3.5 py-2.5">
              <IconAlert size={14} className="mt-0.5 shrink-0 text-warn" />
              <div className="min-w-0 flex-1 text-[12px] leading-relaxed text-dim">
                <span className="font-medium text-warn">
                  {blocked.length === 1
                    ? t("eng.blockedOne")
                    : t("eng.blockedMany", { count: n(blocked.length) })}
                </span>{" "}
                {t("eng.blockedBody")}
              </div>
            </div>
          )}

          {/* ── tabs ────────────────────────────────────────────────────── */}
          <div className="mt-4 mb-3 flex flex-wrap gap-1.5" role="tablist">
            {tabs.map((item) => (
              <button
                key={item.key}
                role="tab"
                aria-selected={tab === item.key}
                className={tab === item.key
                  ? "btn-primary h-8 px-3 text-[12px]"
                  : "btn-ghost h-8 px-3 text-[12px]"}
                onClick={() => setTab(item.key)}
              >
                {item.label}
                <span className="ms-1 tabular-nums opacity-70">{n(item.count)}</span>
              </button>
            ))}
          </div>

          {/* ── new engagement form ─────────────────────────────────────── */}
          {formOpen && (
            <div className="card animate-in mb-4 overflow-hidden p-0">
              <div className="flex items-start justify-between gap-3 border-b border-line px-4 py-3">
                <div>
                  <h2 className="h2">{t("eng.formTitle")}</h2>
                  <p className="mt-0.5 text-[11.5px] leading-relaxed text-mute">
                    {t("eng.formBody")}
                  </p>
                </div>
                <button
                  className="btn-ghost h-7 px-2 text-[11.5px]"
                  onClick={() => setFormOpen(false)}
                >
                  {t("eng.close")}
                </button>
              </div>

              <div className="grid gap-3.5 px-4 py-4 lg:grid-cols-2">
                <div className="lg:col-span-2">
                  <label className="label" htmlFor="eng-type">{t("eng.type")}</label>
                  {catalogueError ? (
                    <div className="text-[12px] text-bad">{catalogueError}</div>
                  ) : (
                    <select
                      id="eng-type"
                      className="input"
                      value={form.type_id}
                      onChange={(e) => {
                        const chosen = offerById.get(e.target.value) || null;
                        set("type_id", e.target.value);
                        if (chosen && !form.title.trim()) set("title", chosen.name);
                      }}
                    >
                      <option value="">{t("eng.customScope")}</option>
                      {(catalogue?.types || []).map((o) => (
                        <option key={o.id} value={o.id}>
                          {t("eng.offerOption", {
                            name: o.name,
                            price: n(o.price_mad),
                            days: n(o.days),
                          })}
                        </option>
                      ))}
                    </select>
                  )}
                  {form.type_id && offerById.get(form.type_id) && (
                    <p className="mt-1.5 text-[11px] leading-relaxed text-mute">
                      {offerById.get(form.type_id)?.scope_summary}
                    </p>
                  )}
                </div>

                <div className="lg:col-span-2">
                  <label className="label" htmlFor="eng-title">{t("eng.titleLabel")}</label>
                  <input
                    id="eng-title"
                    className="input"
                    value={form.title}
                    onChange={(e) => set("title", e.target.value)}
                    placeholder={t("eng.titlePlaceholder")}
                  />
                  <p className="mt-1 text-[10.5px] leading-relaxed text-mute">
                    {t("eng.titleHint")}
                  </p>
                </div>

                <div>
                  <label className="label" htmlFor="eng-scope">{t("eng.scope")}</label>
                  <textarea
                    id="eng-scope"
                    className="input min-h-[92px] font-mono text-[12px]"
                    value={form.scope}
                    onChange={(e) => set("scope", e.target.value)}
                    placeholder={"app.exemple.ma\n*.exemple.ma"}
                  />
                  <p className="mt-1 text-[10.5px] leading-relaxed text-mute">
                    {t("eng.scopeHint")}
                    {form.scope.trim() && (
                      <>
                        {" "}
                        <span className="text-dim">
                          {parseLines(form.scope).length === 1
                            ? t("eng.hostCountOne")
                            : t("eng.hostCountMany", { count: n(parseLines(form.scope).length) })}
                        </span>
                      </>
                    )}
                  </p>
                </div>

                <div>
                  <label className="label" htmlFor="eng-oos">{t("eng.outOfScope")}</label>
                  <textarea
                    id="eng-oos"
                    className="input min-h-[92px] font-mono text-[12px]"
                    value={form.out_of_scope}
                    onChange={(e) => set("out_of_scope", e.target.value)}
                    placeholder={"billing.exemple.ma\nlegacy.exemple.ma"}
                  />
                  <p className="mt-1 text-[10.5px] leading-relaxed text-mute">
                    {t("eng.outOfScopeHint")}
                  </p>
                </div>

                <div>
                  <label className="label" htmlFor="eng-notes">{t("eng.scopeNotes")}</label>
                  <textarea
                    id="eng-notes"
                    className="input min-h-[70px]"
                    value={form.scope_notes}
                    onChange={(e) => set("scope_notes", e.target.value)}
                    placeholder={t("eng.scopeNotesPlaceholder")}
                  />
                </div>

                <div>
                  <label className="label" htmlFor="eng-authref">{t("eng.authRef")}</label>
                  <input
                    id="eng-authref"
                    className="input"
                    value={form.authorisation_ref}
                    onChange={(e) => set("authorisation_ref", e.target.value)}
                    placeholder={t("eng.authRefPlaceholder")}
                  />
                  <p className="mt-1 text-[10.5px] leading-relaxed text-mute">
                    {t("eng.authRefHint")}
                  </p>
                </div>

                <div>
                  <label className="label" htmlFor="eng-authcontact">{t("eng.authContact")}</label>
                  <input
                    id="eng-authcontact"
                    type="email"
                    className="input"
                    value={form.authorisation_contact}
                    onChange={(e) => set("authorisation_contact", e.target.value)}
                    placeholder="ciso@client.ma"
                  />
                </div>

                <div>
                  <label className="label" htmlFor="eng-emergency">{t("eng.emergency")}</label>
                  <input
                    id="eng-emergency"
                    className="input"
                    value={form.emergency_contact}
                    onChange={(e) => set("emergency_contact", e.target.value)}
                    placeholder="+212 6 00 00 00 00"
                  />
                </div>

                <div>
                  <label className="label" htmlFor="eng-start">{t("eng.windowStart")}</label>
                  <input
                    id="eng-start"
                    type="date"
                    className="input"
                    value={form.window_start}
                    onChange={(e) => set("window_start", e.target.value)}
                  />
                </div>

                <div>
                  <label className="label" htmlFor="eng-end">{t("eng.windowEnd")}</label>
                  <input
                    id="eng-end"
                    type="date"
                    className="input"
                    value={form.window_end}
                    onChange={(e) => set("window_end", e.target.value)}
                  />
                  <p className="mt-1 text-[10.5px] leading-relaxed text-mute">
                    {t("eng.windowHint")}
                  </p>
                </div>

                <div>
                  <label className="label" htmlFor="eng-tester">{t("eng.assessor")}</label>
                  <select
                    id="eng-tester"
                    className="input"
                    value={form.tester}
                    onChange={(e) => set("tester", e.target.value)}
                  >
                    <option value="">{t("eng.unassigned")}</option>
                    {testers.map((x) => (
                      <option key={x.id} value={x.name}>
                        {x.name}{x.deployable === false ? ` (${t("eng.notDeployable")})` : ""}
                      </option>
                    ))}
                  </select>
                  {testersError && <p className="mt-1 text-[10.5px] text-bad">{testersError}</p>}
                </div>

                <div className="lg:col-span-2">
                  <label className="flex cursor-pointer items-start gap-2.5 rounded-[9px] border border-line bg-tint-1 px-3 py-2.5">
                    <input
                      type="checkbox"
                      className="mt-0.5 h-3.5 w-3.5 accent-[var(--accent)]"
                      checked={form.scope_signed}
                      onChange={(e) => set("scope_signed", e.target.checked)}
                    />
                    <span className="text-[12px] leading-relaxed text-dim">
                      {t("eng.scopeSignedLabel")}
                      <span className="mt-0.5 block text-[10.5px] text-mute">
                        {t("eng.scopeSignedHint")}
                      </span>
                    </span>
                  </label>
                </div>
              </div>

              {formError && (
                <div
                  role="alert"
                  className="mx-4 mb-3 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2"
                >
                  <div className="text-[12px] leading-relaxed text-bad">{formError}</div>
                  {formProblems.length > 0 && (
                    <ul className="mt-1 space-y-0.5">
                      {formProblems.map((p) => (
                        <li key={p} className="text-[11px] leading-relaxed text-dim">· {p}</li>
                      ))}
                    </ul>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-4 py-3">
                <span className="text-[10.5px] leading-snug text-mute">{t("eng.formFooter")}</span>
                <div className="flex gap-2">
                  <button
                    className="btn-ghost h-8 px-3 text-[12px]"
                    onClick={() => setFormOpen(false)}
                  >
                    {t("eng.cancel")}
                  </button>
                  <button
                    className="btn-primary h-8 px-3 text-[12px]"
                    onClick={submitForm}
                    disabled={creating}
                  >
                    {creating ? t("eng.creating") : t("eng.createDraft")}
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* ── engagements tab ─────────────────────────────────────────── */}
          {tab === "engagements" && (
            error ? (
              <div className="card" role="alert">
                <div className="flex items-start gap-2.5">
                  <IconAlert size={16} className="mt-0.5 shrink-0 text-bad" />
                  <div className="min-w-0 flex-1">
                    <div className="text-[13px] font-medium">{t("eng.errLoadTitle")}</div>
                    <p className="mt-1 break-words text-[12px] leading-relaxed text-mute">{error}</p>
                  </div>
                  <button
                    className="btn-ghost h-8 shrink-0 px-3 text-[12px]"
                    onClick={() => clientId && loadEngagements(clientId)}
                  >
                    {t("eng.retry")}
                  </button>
                </div>
              </div>
            ) : loading && engagements.length === 0 ? (
              <div className="space-y-3">
                {[0, 1].map((i) => (
                  <div key={i} className="card h-[164px] shimmer opacity-[.45]" aria-hidden="true" />
                ))}
              </div>
            ) : engagements.length === 0 ? (
              <Empty
                icon={<IconBug size={22} />}
                title={t("eng.emptyTitle")}
                body={t("eng.emptyBody")}
                action={
                  <button className="btn-primary" onClick={() => setTab("offers")}>
                    {t("eng.browseOffers")}
                  </button>
                }
              />
            ) : (
              <div className="space-y-3">
                {engagements.map((e) => (
                  <EngagementCard
                    key={e.id}
                    engagement={e}
                    offer={offerById.get(e.type_id)}
                    busy={busyEngagement === e.id}
                    clientId={clientId}
                    onAdvance={advance}
                    onPatch={patchField}
                  />
                ))}
              </div>
            )
          )}

          {/* ── offers tab ──────────────────────────────────────────────── */}
          {tab === "offers" && (
            catalogueError ? (
              <div className="card" role="alert">
                <div className="flex items-start gap-2.5">
                  <IconAlert size={16} className="mt-0.5 shrink-0 text-bad" />
                  <div className="min-w-0 flex-1">
                    <div className="text-[13px] font-medium">{t("eng.catalogueError")}</div>
                    <p className="mt-1 text-[12px] text-mute">{catalogueError}</p>
                  </div>
                  <button className="btn-ghost h-8 shrink-0 px-3 text-[12px]" onClick={loadTenant}>
                    {t("eng.retry")}
                  </button>
                </div>
              </div>
            ) : !catalogue ? (
              <div className="grid gap-3.5 md:grid-cols-2">
                {[0, 1, 2, 3].map((i) => (
                  <div key={i} className="card h-[224px] shimmer opacity-[.45]" aria-hidden="true" />
                ))}
              </div>
            ) : catalogue.types.length === 0 ? (
              <Empty
                icon={<IconClipboard size={22} />}
                title={t("eng.noOffersTitle")}
                body={t("eng.noOffersBody")}
              />
            ) : (
              <>
                <div className="grid gap-3.5 md:grid-cols-2">
                  {catalogue.types.map((o) => {
                    const existing = engagements.filter((e) => e.type_id === o.id);
                    const openOne = existing.find(
                      (e) => !["closed", "cancelled"].includes(e.status),
                    );
                    return (
                      <div key={o.id} className="card card-hover flex flex-col">
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <div className="text-[13px] font-medium leading-snug">{o.name}</div>
                            <div className="mt-1 text-[11px] leading-relaxed text-mute">
                              {o.ideal_for}
                            </div>
                          </div>
                          <div className="shrink-0 text-end">
                            <div className="font-display text-[16px] tabular-nums text-[var(--text)]">
                              {n(o.price_mad)}
                            </div>
                            <div className="text-[10px] text-mute">
                              {t("eng.madEur", { eur: n(o.price_eur) })}
                            </div>
                            <div className="mt-0.5 text-[10px] text-mute">
                              {t("eng.days", { count: n(o.days) })}
                            </div>
                          </div>
                        </div>

                        <p className="mt-2.5 text-[11.5px] leading-relaxed text-dim">
                          {o.scope_summary}
                        </p>

                        <div className="mt-2.5 space-y-1">
                          {o.deliverables.slice(0, 5).map((item) => (
                            <div
                              key={item}
                              className="flex items-start gap-1.5 text-[11px] leading-snug text-mute"
                            >
                              <IconCheck size={10} className="mt-0.5 shrink-0 text-ok" />
                              <span>{item}</span>
                            </div>
                          ))}
                          {o.deliverables.length > 5 && (
                            <div className="text-[10px] text-mute">
                              {t("eng.deliverablesMore", { count: n(o.deliverables.length - 5) })}
                            </div>
                          )}
                        </div>

                        <div className="mt-auto pt-3">
                          {openOne ? (
                            <div className="flex items-center justify-between gap-2 rounded-[9px] border border-line-soft bg-tint-1 px-2.5 py-1.5">
                              <span className="text-[11px] text-mute">
                                {t("eng.alreadyOpen", {
                                  status: t(STATUS_KEY[openOne.status] ?? "common.status").toLowerCase(),
                                })}
                              </span>
                              <button
                                className="btn-ghost h-6 px-2 text-[10.5px]"
                                onClick={() => setTab("engagements")}
                              >
                                {t("eng.view")}
                              </button>
                            </div>
                          ) : (
                            <button
                              className="btn-ghost w-full"
                              onClick={() => prefillForm(o)}
                              disabled={!clientId}
                              title={clientId
                                ? t("eng.scopeIt", { days: n(o.days) })
                                : t("eng.chooseClientFirst")}
                            >
                              {clientId
                                ? t("eng.scopeIt", { days: n(o.days) })
                                : t("eng.chooseClientFirst")}
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>

                {catalogue.pricing_ladder && (
                  <div className="card mt-3.5">
                    <div className="panel-title">{t("eng.pricingLadder")}</div>
                    <div className="mt-2 grid gap-2 sm:grid-cols-3">
                      {Object.entries(catalogue.pricing_ladder).map(([key, v]) => (
                        <div
                          key={key}
                          className="rounded-[9px] border border-line-soft bg-tint-1 px-3 py-2"
                        >
                          <div className="text-[11px] capitalize text-mute">{key}</div>
                          <div className="font-display mt-0.5 text-[15px] tabular-nums">
                            {n(v.mad)}{" "}
                            <span className="text-[10px] font-normal text-mute">MAD</span>
                          </div>
                          <div className="text-[10px] text-mute">€{n(v.eur)}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )
          )}

          {/* ── team tab ────────────────────────────────────────────────── */}
          {tab === "team" && (
            testersError ? (
              <div className="card" role="alert">
                <div className="flex items-start gap-2.5">
                  <IconAlert size={16} className="mt-0.5 shrink-0 text-bad" />
                  <div className="min-w-0 flex-1">
                    <div className="text-[13px] font-medium">{t("eng.teamError")}</div>
                    <p className="mt-1 text-[12px] text-mute">{testersError}</p>
                  </div>
                  <button className="btn-ghost h-8 shrink-0 px-3 text-[12px]" onClick={loadTenant}>
                    {t("eng.retry")}
                  </button>
                </div>
              </div>
            ) : testers.length === 0 ? (
              <Empty
                icon={<IconShield size={22} />}
                title={t("eng.noAssessorsTitle")}
                body={t("eng.noAssessorsBody")}
              />
            ) : (
              <div className="card overflow-hidden p-0">
                <div className="flex items-center justify-between border-b border-line px-4 py-3">
                  <h2 className="h2">{t("eng.tabTeam")}</h2>
                  <span className="text-[11.5px] text-mute">
                    {t("eng.deployableCount", {
                      deployable: n(deployableTesters.length),
                      total: n(testers.length),
                    })}
                  </span>
                </div>
                <Table frame="flush" label={t("eng.tabTeam")} minWidth="760px">
                    <THead>
                      <Tr>
                        <Th edge="start">{t("eng.colAssessor")}</Th>
                        <Th>{t("eng.colSpecialisms")}</Th>
                        <Th width="130px">{t("eng.colDayRate")}</Th>
                        <Th width="100px">{t("eng.colNda")}</Th>
                        <Th width="130px" edge="end">{t("eng.colDeployable")}</Th>
                      </Tr>
                    </THead>
                    <tbody>
                      {testers.map((x) => {
                        const deployable = x.deployable !== undefined
                          ? x.deployable
                          : Boolean(x.active && x.nda_signed && (x.terms_ref || "").trim());
                        const why = !x.nda_signed
                          ? t("eng.whyNda")
                          : !(x.terms_ref || "").trim()
                            ? t("eng.whyTerms")
                            : !x.active
                              ? t("eng.whyInactive")
                              : "";
                        return (
                          <Tr key={x.id}>
                            <Td edge="start">
                              <div className="text-[12.5px] font-medium">{x.name}</div>
                              <div className="text-[10.5px] text-mute">
                                {x.contact_email || x.kind || t("sec.dash")}
                              </div>
                            </Td>
                            <Td className="text-[11px] text-dim">
                              {(x.specialisms || x.certifications || []).join(", ") || t("sec.dash")}
                              {x.years_experience ? (
                                <span className="text-mute"> · {n(x.years_experience)}y</span>
                              ) : null}
                            </Td>
                            <Td numeric>
                              {x.day_rate_mad ? `${n(x.day_rate_mad)} MAD` : t("sec.dash")}
                            </Td>
                            <Td>
                              {x.nda_signed
                                ? <StatusBadge value="nda_signed" tone="ok" label={t("eng.ndaSigned")} />
                                : <StatusBadge value="nda_missing" tone="bad" label={t("eng.ndaMissing")} />}
                            </Td>
                            <Td edge="end">
                              {deployable
                                ? <StatusBadge value="deployable" tone="ok" label={t("eng.ready")} />
                                : (
                                  <StatusBadge
                                    value="blocked"
                                    tone="warn"
                                    label={why || t("eng.notReady")}
                                    title={why}
                                  />
                                )}
                            </Td>
                          </Tr>
                        );
                      })}
                    </tbody>
                </Table>
                {summary?.testers?.not_deployable?.length ? (
                  <div className="border-t border-line-soft px-4 py-2.5 text-[11px] leading-relaxed text-mute">
                    {t("eng.blockedFromDeployment", {
                      list: summary.testers.not_deployable
                        .map((x) => `${x.name} (${x.reason})`)
                        .join(", "),
                    })}
                  </div>
                ) : null}
              </div>
            )
          )}

          <p className="mt-5 border-t border-line pt-3.5 text-[10.5px] leading-relaxed text-mute">
            {t("eng.footnote")}
          </p>
        </>
      )}
    </AppShell>
  );
}

/* ═══════════════════════════════════════════════════ engagement card ══════ */

function EngagementCard({
  engagement, offer, busy, clientId, onAdvance, onPatch,
}: {
  engagement: Engagement;
  offer?: OfferType;
  busy: boolean;
  clientId: string;
  onAdvance: (e: Engagement, to: string) => void;
  onPatch: (e: Engagement, body: Record<string, unknown>) => Promise<{ ok: boolean; message: string; details: string[] }>;
}) {
  const { t, n, d } = useI18n();

  const [checkHost, setCheckHost] = useState("");
  const [checking, setChecking] = useState(false);
  const [checkResult, setCheckResult] = useState<{ in_scope: boolean; reason: string } | null>(null);
  const [checkError, setCheckError] = useState("");
  const [showChecklist, setShowChecklist] = useState(false);
  const [showScopeEditor, setShowScopeEditor] = useState(false);
  const [scopeDraft, setScopeDraft] = useState((engagement.scope_hosts || []).join("\n"));
  const [authDraft, setAuthDraft] = useState(engagement.authorisation_ref || "");
  const [editError, setEditError] = useState("");
  const [editProblems, setEditProblems] = useState<string[]>([]);

  const gate = engagement.can_start;
  const allowed = gate?.allowed ?? false;
  const blocking = gate?.blocking ?? [];
  const checklist = engagement.checklist || [];
  const doneItems = checklist.filter((c) => c.done).length;

  // An engagement that has moved past draft is already authorised; the gate
  // banner only matters while work has not legally begun.
  const gateRelevant = engagement.status === "draft";
  const canMove = transitions(engagement.status);

  async function runScopeCheck() {
    const host = checkHost.trim();
    if (!host) return;
    setChecking(true);
    setCheckError("");
    try {
      setCheckResult(await apiClient.scopeCheck(clientId, engagement.id, host));
    } catch (e) {
      setCheckResult(null);
      setCheckError(failure(e).message);
    } finally {
      setChecking(false);
    }
  }

  /**
   * Save a scope edit.
   *
   * Validation errors are shown inline here rather than in the page-level
   * banner, so the hostname the backend objected to stays next to the field the
   * operator has to fix. The API refuses CIDR ranges and returns one problem
   * string per bad entry — those are rendered untouched.
   */
  async function saveScope() {
    const hosts = parseLines(scopeDraft);
    if (hosts.length === 0) {
      setEditError(t("eng.scopeEmpty"));
      setEditProblems([]);
      return;
    }
    setEditError("");
    setEditProblems([]);
    const result = await onPatch(engagement, { scope_hosts: hosts });
    if (result.ok) {
      setShowScopeEditor(false);
    } else {
      setEditError(result.message);
      setEditProblems(result.details);
    }
  }

  const hostCount = (engagement.scope_hosts || []).length;

  return (
    <article className="card animate-in">
      {/* head row */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-[14px] font-medium leading-snug">
              {engagement.title || offer?.name || engagement.type_id}
            </h3>
            <Badge
              value={statusTone(engagement.status)}
              label={t(STATUS_KEY[engagement.status] ?? "common.status")}
            />
            {gateRelevant && !allowed && (
              <span className="pill border-warn-soft bg-warn-soft text-[10px] text-warn">
                {t("eng.gateUnsatisfied")}
              </span>
            )}
            {gateRelevant && allowed && (
              <span className="pill border-ok-soft bg-ok-soft text-[10px] text-ok">
                {t("eng.clearToAuthorise")}
              </span>
            )}
          </div>

          <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] text-mute">
            <span>{offer?.name || engagement.type_id || t("eng.customScopeLower")}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{t("eng.daysCount", { count: n(engagement.days) })}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-dim">
              {n(engagement.price_mad)} MAD
              {typeof engagement.price_eur === "number"
                ? ` · €${n(engagement.price_eur)}`
                : null}
            </span>
            {engagement.tester && (
              <>
                <span aria-hidden="true">·</span>
                <span>{engagement.tester}</span>
              </>
            )}
            {engagement.created_at && (
              <>
                <span aria-hidden="true">·</span>
                <span>{t("eng.createdAt", { when: d(engagement.created_at) })}</span>
              </>
            )}
          </div>

          <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] text-mute">
            <span className="tabular-nums">
              {t("eng.windowLabel")}{" "}
              <span className="text-dim">
                {d(engagement.window_start)} → {d(engagement.window_end)}
              </span>
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              {hostCount === 1
                ? t("eng.hostsCountOne")
                : t("eng.hostsCountMany", { count: n(hostCount) })}
            </span>
            <span aria-hidden="true">·</span>
            <span>
              {t("eng.authorisationLabel")}{" "}
              <span className={engagement.authorisation_ref ? "text-dim" : "text-warn"}>
                {engagement.authorisation_ref || t("eng.notRecorded")}
              </span>
            </span>
            <span aria-hidden="true">·</span>
            <span>
              {t("eng.scopeLabel")}{" "}
              {engagement.scope_signed
                ? <span className="text-ok">{t("eng.signed")}</span>
                : <span className="text-warn">{t("eng.unsigned")}</span>}
            </span>
          </div>
        </div>

        {/* transitions */}
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
          {canMove.map((tr) => {
            const gated = Boolean(tr.gated) && !allowed;
            return (
              <button
                key={tr.to}
                className={`${tr.primary ? "btn-primary" : "btn-ghost"} h-7 px-2.5 text-[11.5px]`}
                disabled={busy || gated}
                title={gated
                  ? t("eng.blockedByGate", { blocking: blocking.join("; ") })
                  : t("eng.moveHint", {
                      label: t(tr.labelKey),
                      status: t(STATUS_KEY[tr.to] ?? "common.status"),
                    })}
                onClick={() => onAdvance(engagement, tr.to)}
              >
                {busy ? "…" : t(tr.labelKey)}
              </button>
            );
          })}
          <button
            className="btn-ghost h-7 px-2 text-[11.5px]"
            onClick={() => setShowScopeEditor((v) => !v)}
            title={t("eng.editScopeHint")}
            aria-expanded={showScopeEditor}
          >
            {t("eng.editScope")}
          </button>
        </div>
      </div>

      {/* the authorisation gate */}
      {gateRelevant && (
        <div
          className={`mt-3 rounded-[9px] border px-3 py-2.5 ${
            allowed ? "border-ok-soft bg-ok-soft" : "border-warn-soft bg-warn-soft"
          }`}
        >
          <div className="flex items-start gap-2">
            {allowed
              ? <IconCheck size={12} className="mt-0.5 shrink-0 text-ok" />
              : <IconAlert size={12} className="mt-0.5 shrink-0 text-warn" />}
            <div className="min-w-0 flex-1">
              <div
                className={`text-[10.5px] font-semibold uppercase tracking-[.08em] ${
                  allowed ? "text-ok" : "text-warn"
                }`}
              >
                {allowed ? t("eng.gateDone") : t("eng.gateMissing")}
              </div>
              {allowed ? (
                <p className="mt-0.5 text-[11px] leading-relaxed text-dim">
                  {t("eng.gateDoneBody")}
                </p>
              ) : (
                <ul className="mt-1 space-y-0.5">
                  {blocking.map((b) => (
                    <li key={b} className="text-[11px] leading-relaxed text-dim">· {b}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      )}

      {/* scope editor */}
      {showScopeEditor && (
        <div className="mt-2.5 rounded-[9px] border border-line bg-[var(--surface)] p-3">
          <div className="grid gap-2.5 sm:grid-cols-2">
            <div>
              <label className="label" htmlFor={`scope-${engagement.id}`}>{t("eng.scope")}</label>
              <textarea
                id={`scope-${engagement.id}`}
                className="input min-h-[80px] font-mono text-[11.5px]"
                value={scopeDraft}
                onChange={(ev) => setScopeDraft(ev.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor={`auth-${engagement.id}`}>{t("eng.authRef")}</label>
              <input
                id={`auth-${engagement.id}`}
                className="input text-[11.5px]"
                value={authDraft}
                onChange={(ev) => setAuthDraft(ev.target.value)}
                placeholder={t("eng.authRefPlaceholder")}
              />
              <label className="mt-2 flex cursor-pointer items-start gap-2 text-[11.5px] text-dim">
                <input
                  type="checkbox"
                  className="mt-0.5 h-3.5 w-3.5 accent-[var(--accent)]"
                  checked={engagement.scope_signed}
                  onChange={(ev) => onPatch(engagement, { scope_signed: ev.target.checked })}
                />
                {t("eng.scopeSignedInline")}
              </label>
            </div>
          </div>
          {editError && (
            <div role="alert" className="mt-2 rounded-[8px] border border-bad-soft bg-bad-soft px-2.5 py-1.5">
              <div className="text-[11.5px] text-bad">{editError}</div>
              {editProblems.length > 0 && (
                <ul className="mt-1 space-y-0.5">
                  {editProblems.map((p) => (
                    <li key={p} className="text-[10.5px] text-dim">· {p}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
          <div className="mt-2 flex flex-wrap justify-end gap-2">
            <button
              className="btn-ghost h-7 px-2.5 text-[11.5px]"
              onClick={() => {
                setScopeDraft((engagement.scope_hosts || []).join("\n"));
                setAuthDraft(engagement.authorisation_ref || "");
                setShowScopeEditor(false);
                setEditError("");
              }}
            >
              {t("eng.cancel")}
            </button>
            <button
              className="btn-ghost h-7 px-2.5 text-[11.5px]"
              disabled={busy}
              onClick={() => onPatch(engagement, { authorisation_ref: authDraft.trim() })}
            >
              {t("eng.saveRefOnly")}
            </button>
            <button
              className="btn-primary h-7 px-2.5 text-[11.5px]"
              disabled={busy}
              onClick={saveScope}
            >
              {t("eng.saveScope")}
            </button>
          </div>
        </div>
      )}

      {/* scope chips + containment proof */}
      <div className="mt-3 grid gap-3 border-t border-line-soft pt-3 lg:grid-cols-[1fr_320px]">
        <div className="min-w-0">
          <div className="panel-title">
            {t("eng.signedScopeTitle", {
              count: hostCount === 1
                ? t("eng.hostCountOne")
                : t("eng.hostCountMany", { count: n(hostCount) }),
            })}
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1">
            {hostCount === 0 ? (
              <span className="text-[11.5px] text-warn">{t("eng.noHosts")}</span>
            ) : (
              (engagement.scope_hosts || []).map((h) => (
                <span key={h} className="citation">{h}</span>
              ))
            )}
          </div>

          {(engagement.out_of_scope || []).length > 0 && (
            <>
              <div className="panel-title mt-2.5">{t("eng.excluded")}</div>
              <div className="mt-1.5 flex flex-wrap gap-1">
                {(engagement.out_of_scope || []).map((h) => (
                  <span key={h} className="pill border-line bg-tint-3 text-[10.5px] text-mute">
                    {h}
                  </span>
                ))}
              </div>
            </>
          )}

          {engagement.scope_notes && (
            <p className="mt-2 text-[11px] leading-relaxed text-mute">{engagement.scope_notes}</p>
          )}

          {(engagement.authorisation_contact || engagement.emergency_contact) && (
            <div className="mt-2 flex flex-wrap gap-x-3 gap-y-0.5 text-[10.5px] text-mute">
              {engagement.authorisation_contact && (
                <span>{t("eng.authoriser", { contact: engagement.authorisation_contact })}</span>
              )}
              {engagement.emergency_contact && (
                <span>{t("eng.emergencyShort", { contact: engagement.emergency_contact })}</span>
              )}
            </div>
          )}

          {engagement.findings_count !== undefined && engagement.findings_count > 0 && (
            <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px] text-dim">
              <span className="tabular-nums">
                {engagement.findings_count === 1
                  ? t("eng.findingsCountOne")
                  : t("eng.findingsCountMany", { count: n(engagement.findings_count) })}
              </span>
              {engagement.report_ref && (
                <span className="font-mono text-[10.5px] text-mute">{engagement.report_ref}</span>
              )}
            </div>
          )}
        </div>

        {/* containment proof */}
        <div className="rounded-[9px] border border-line bg-tint-1 p-2.5">
          <div className="panel-title">{t("eng.scopeCheck")}</div>
          <p className="mt-1 text-[10.5px] leading-relaxed text-mute">{t("eng.scopeCheckHint")}</p>
          <div className="mt-1.5 flex gap-1.5">
            <input
              className="input h-[28px] py-0 font-mono text-[11.5px]"
              value={checkHost}
              onChange={(ev) => setCheckHost(ev.target.value)}
              onKeyDown={(ev) => { if (ev.key === "Enter") runScopeCheck(); }}
              placeholder={t("eng.hostPlaceholder")}
              aria-label={t("eng.scopeCheckAria")}
            />
            <button
              className="btn-ghost h-[28px] shrink-0 px-2 text-[11px]"
              onClick={runScopeCheck}
              disabled={checking || !checkHost.trim()}
            >
              {checking ? "…" : t("eng.check")}
            </button>
          </div>
          {checkError && <div className="mt-1.5 text-[10.5px] text-bad">{checkError}</div>}
          {checkResult && (
            <div
              className={`mt-1.5 rounded-[8px] border px-2 py-1.5 ${
                checkResult.in_scope ? "border-ok-soft bg-ok-soft" : "border-bad-soft bg-bad-soft"
              }`}
            >
              <div className={`text-[11px] font-medium ${checkResult.in_scope ? "text-ok" : "text-bad"}`}>
                {checkResult.in_scope ? t("eng.inScope") : t("eng.outOfScopeLower")}
              </div>
              <p className="mt-0.5 break-words text-[10.5px] leading-relaxed text-dim">
                {checkResult.in_scope
                  ? t("eng.inScopeBody", { host: checkHost.trim() })
                  : checkResult.reason}
              </p>
            </div>
          )}
        </div>
      </div>

      {/* deliverables */}
      {checklist.length > 0 && (
        <div className="mt-3 border-t border-line-soft pt-2.5">
          <button
            className="flex w-full items-center justify-between text-start"
            onClick={() => setShowChecklist((v) => !v)}
            aria-expanded={showChecklist}
          >
            <span className="flex items-center gap-2 text-[10.5px] uppercase tracking-[.08em] text-mute">
              {t("eng.deliverables")}
              <span className="tabular-nums text-dim">
                {n(doneItems)}/{n(checklist.length)}
              </span>
            </span>
            <span className="flex items-center gap-1.5 text-[10.5px] text-mute">
              {showChecklist ? t("eng.hide") : t("eng.show")}
              <IconChevron
                size={12}
                className={showChecklist ? "rotate-180 transition" : "transition"}
              />
            </span>
          </button>
          <div className="mt-1.5">
            <Bar
              pct={checklist.length ? (doneItems / checklist.length) * 100 : 0}
              tone={doneItems === checklist.length ? "ok" : "warn"}
            />
          </div>
          {showChecklist ? (
            <ul className="mt-2 space-y-1">
              {checklist.map((c) => (
                <li key={c.item} className="flex items-start gap-2 text-[11px] leading-snug">
                  {c.done
                    ? <IconCheck size={11} className="mt-0.5 shrink-0 text-ok" />
                    : <span className="mt-[5px] h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--line)]" />}
                  <span className={c.done ? "text-dim" : "text-mute"}>
                    {c.item}
                    {!c.done && c.why && <span className="text-mute"> — {c.why}</span>}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <div className="mt-1.5 flex flex-wrap gap-1">
              {checklist.slice(0, 4).map((c) => (
                <span
                  key={c.item}
                  title={c.why}
                  className={`pill text-[10px] ${
                    c.done ? "border-ok-soft bg-ok-soft text-ok" : "border-line bg-tint-3 text-mute"
                  }`}
                >
                  {c.item.length > 30 ? `${c.item.slice(0, 30)}…` : c.item}
                </span>
              ))}
            </div>
          )}
        </div>
      )}
    </article>
  );
}
