"use client";

/**
 * Trust Center — the owner's publishing surface.
 *
 * The page is built around one idea: **publishing is a deliberate act with a
 * visible consequence.** So the layout is the reverse of a settings page:
 *
 *   left   what the page will say, rendered as a buyer receives it
 *   right  the switches that decide what goes on it, with the live effect
 *
 * The preview calls the same public endpoint the buyer's browser calls
 * (`GET /api/public/trust/{tenant}/{client}`) once the page is published. Before
 * that it is a local approximation AND SAYS SO — a preview that silently differs
 * from the real page is how a vendor publishes a number they did not intend to.
 *
 * Three behaviours are deliberate and worth not "fixing":
 *
 * 1. Publishing is refused by the backend when no section is enabled or no
 *    contact email is set. This page surfaces that refusal verbatim rather than
 *    disabling the button: an operator who cannot see *why* goes looking for a
 *    hidden setting.
 * 2. The copy button copies the path (`/trust/acme/atlas`), not an absolute URL.
 *    The deployment host is not known to the browser in a way we can trust, and a
 *    wrong absolute URL pasted into a buyer's email is worse than a path they can
 *    see is relative.
 * 3. The NDA panel shows the acceptance LOG, not just a toggle. Gating without a
 *    record of who accepted is a feeling; the log is what lets a vendor answer
 *    "who has read our report". Each row carries the agreement digest so a reader
 *    who accepted an older version is visibly distinct from one who accepted the
 *    current text.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { Metric } from "@/components/ui/Metric";
import { Badge } from "@/components/ui/Badge";
import {
  api,
  apiClient,
  ApiError,
  TRUST_REQUEST_STATUSES,
  getSelectedClient,
  trustCenterApi,
  trustRequestApi,
  type ClientRow,
  type SubprocessorRow,
  type TrustCenterConfig,
  type TrustFrameworkRow,
  type TrustPublic,
  type TrustRequest,
  type TrustRequestStatus,
} from "@/lib/api";
import { StatusBadge, Table, Td, Th, THead, Tr } from "@/components/ui/DataTable";
import { useToast } from "@/components/ui/Toast";
import { useI18n } from "@/lib/locale";
import {
  IconAlert,
  IconCheck,
  IconClipboard,
  IconExternal,
  IconLayers,
  IconLock,
  IconRefresh,
  IconTrash,
} from "@/components/ui/Icons";

type ToggleKey =
  | "show_frameworks"
  | "show_controls_count"
  | "show_evidence_categories"
  | "show_policies"
  | "show_subprocessors"
  | "show_uptime";

/** Toggle catalogue: keys, not sentences. `review` marks a commercial-risk call. */
const TOGGLES: { key: ToggleKey; label: string; hint: string; review: boolean }[] = [
  { key: "show_frameworks", label: "trust.tgFrameworks", hint: "trust.tgFrameworksHint", review: false },
  { key: "show_controls_count", label: "trust.tgControls", hint: "trust.tgControlsHint", review: false },
  { key: "show_policies", label: "trust.tgPolicies", hint: "trust.tgPoliciesHint", review: false },
  { key: "show_evidence_categories", label: "trust.tgEvidence", hint: "trust.tgEvidenceHint", review: true },
  { key: "show_subprocessors", label: "trust.tgSubprocessors", hint: "trust.tgSubprocessorsHint", review: true },
  { key: "show_uptime", label: "trust.tgUptime", hint: "trust.tgUptimeHint", review: true },
];

/** NDA state and acceptance log, as `GET /clients/{id}/trust-center/nda` returns it. */
type NdaAcceptance = {
  id: string;
  email: string;
  full_name: string;
  organisation: string;
  agreement_title: string;
  agreement_sha256: string;
  accepted_at: string;
  expires_at: string;
  live: boolean;
  ip_address: string;
};

type NdaState = { acceptance_count: number; acceptances: NdaAcceptance[] };

/**
 * Trust request vocabulary.
 *
 * `request_kind` and `status` are API enums (they are sent on the wire and
 * compared in filters) so their LABELS are mapped here and translated at the
 * render site. An unknown value falls through to the pill's humanised raw form
 * rather than to an empty cell.
 */
const REQUEST_KIND_KEY: Record<string, string> = {
  audit_package: "trust.req.kind.audit_package",
  nda: "trust.req.kind.nda",
  questionnaire: "trust.req.kind.questionnaire",
};

const REQUEST_STATUS_KEY: Record<TrustRequestStatus, string> = {
  pending: "trust.req.status.pending",
  approved: "trust.req.status.approved",
  declined: "trust.req.status.declined",
  fulfilled: "trust.req.status.fulfilled",
};

const REQUEST_STATUS_TONE: Record<TrustRequestStatus, "ok" | "warn" | "bad" | "info"> = {
  pending: "warn",
  approved: "info",
  declined: "bad",
  fulfilled: "ok",
};

/** The NDA fields the config endpoint accepts but the shared type does not carry. */
type NdaConfigFields = {
  require_nda?: boolean;
  nda_title?: string;
  nda_text?: string;
};

function BandDot({ band }: { band: string }) {
  const map: Record<string, string> = {
    strong: "var(--ok)",
    established: "var(--ok)",
    developing: "var(--warn)",
    early: "var(--bad)",
  };
  return (
    <span
      className="inline-block h-1.5 w-1.5 shrink-0 rounded-full"
      style={{ background: map[band] || "var(--text-mute)" }}
      aria-hidden="true"
    />
  );
}

function Toggle({
  checked, onChange, label, hint, review,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: string;
  hint: string;
  review: boolean;
}) {
  const { t } = useI18n();
  return (
    <div className="flex items-start gap-3 rounded-[10px] border border-line bg-tint-1 px-3 py-2.5 transition hover:border-[var(--accent-border)]">
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={[
          "mt-0.5 flex h-[18px] w-[32px] shrink-0 items-center rounded-full border px-[2px] transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]",
          checked
            ? "justify-end border-[var(--accent-border)] bg-[var(--accent-tint)]"
            : "justify-start border-line bg-[var(--bg-soft)]",
        ].join(" ")}
      >
        <span
          className={[
            "block h-[12px] w-[12px] rounded-full transition",
            checked ? "bg-[var(--accent)]" : "bg-[var(--text-mute)]",
          ].join(" ")}
        />
      </button>
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[12.5px] font-medium">{label}</span>
          {review && (
            <span className="pill border-warn-soft bg-warn-soft text-[9.5px] uppercase tracking-wider text-warn">
              {t("trust.review")}
            </span>
          )}
        </div>
        <p className="mt-1 text-[11.5px] leading-relaxed text-mute">{hint}</p>
      </div>
    </div>
  );
}

/** Preview row, from either the live public payload or the local draft. */
function PreviewFramework({ f }: { f: TrustFrameworkRow }) {
  return (
    <div className="flex items-center justify-between gap-3 border-b border-[var(--line-soft)] py-2 last:border-b-0">
      <span className="truncate text-[12px]">{f.name}</span>
      <span className="flex shrink-0 items-center gap-1.5">
        <BandDot band={f.band} />
        <span className="text-[11.5px] text-dim">{f.band_label}</span>
      </span>
    </div>
  );
}

export default function TrustCenterPage() {
  const { t, n, d } = useI18n();

  const [clients, setClients] = useState<ClientRow[]>([]);
  const [clientId, setClientId] = useState("");
  const [cfg, setCfg] = useState<TrustCenterConfig | null>(null);
  const [subs, setSubs] = useState<SubprocessorRow[]>([]);
  const [live, setLive] = useState<TrustPublic | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [publishing, setPublishing] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [copied, setCopied] = useState(false);

  /* NDA gate state, loaded independently: a dead NDA endpoint must not blank the
     publishing controls. */
  const [nda, setNda] = useState<NdaState | null>(null);
  const [ndaError, setNdaError] = useState("");
  const [ndaTitle, setNdaTitle] = useState("");
  const [ndaText, setNdaText] = useState("");
  const [ndaRequired, setNdaRequired] = useState(false);

  /* Editable text is held locally so typing is not a request per keystroke. */
  const [headline, setHeadline] = useState("");
  const [summary, setSummary] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [dirty, setDirty] = useState(false);
  const [newSub, setNewSub] = useState({ name: "", country: "", category: "" });

  /* Trust request queue. Loaded separately from the config: a queue endpoint that
     is not deployed yet (or that a non-admin is refused on) must not blank the
     publishing controls, so it owns its own status and its own failure line. */
  const [requests, setRequests] = useState<TrustRequest[] | null>(null);
  const [requestsError, setRequestsError] = useState("");
  const [requestsLoading, setRequestsLoading] = useState(false);
  const [requestFilter, setRequestFilter] = useState<"" | TrustRequestStatus>("");
  const [requestBusy, setRequestBusy] = useState("");
  const toast = useToast();

  /* The shell owns the client selector; mirror its choice. */
  useEffect(() => {
    function sync() {
      setClientId(getSelectedClient());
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

  useEffect(() => {
    apiClient
      .clients()
      .then(setClients)
      .catch((e) => {
        if (e instanceof ApiError && e.status === 401) setError(t("trust.errSession"));
      });
  }, [t]);

  const loadNda = useCallback(async (id: string) => {
    if (!id) return;
    try {
      setNda(await api<NdaState>(`/api/clients/${id}/trust-center/nda`));
      setNdaError("");
    } catch (e) {
      setNda(null);
      setNdaError(e instanceof Error ? e.message : t("trust.errNda"));
    }
  }, [t]);

  /**
   * The queue is workspace-wide, not client-scoped: a buyer's request arrives
   * against the published tenant, and an admin should see all of them without
   * switching workspaces. Newest first, because a queue is read from the top.
   */
  const loadRequests = useCallback(async () => {
    setRequestsLoading(true);
    setRequestsError("");
    try {
      const rows = await trustRequestApi.queue();
      const sorted = [...(Array.isArray(rows) ? rows : [])].sort((a, b) =>
        (b.created_at || "").localeCompare(a.created_at || ""),
      );
      setRequests(sorted);
    } catch (e) {
      setRequests(null);
      setRequestsError(e instanceof Error ? e.message : t("trust.req.loadFailed"));
    } finally {
      setRequestsLoading(false);
    }
  }, [t]);

  useEffect(() => { void loadRequests(); }, [loadRequests]);

  /** Move one request through the queue. The row is replaced from the response. */
  async function setRequestStatus(row: TrustRequest, status: TrustRequestStatus) {
    setRequestBusy(row.id);
    try {
      const updated = await trustRequestApi.setStatus(row.id, status);
      setRequests((prev) =>
        prev ? prev.map((r) => (r.id === updated.id ? updated : r)) : prev,
      );
      toast.success(t("trust.req.updated", { status: t(REQUEST_STATUS_KEY[status]) }));
    } catch (e) {
      toast.error(t("trust.req.failed"), e instanceof Error ? e.message : undefined);
    } finally {
      setRequestBusy("");
    }
  }

  const load = useCallback(async (id: string) => {
    if (!id) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const [config, subList] = await Promise.all([
        trustCenterApi.config(id),
        trustCenterApi.subprocessors(id).catch(() => [] as SubprocessorRow[]),
      ]);
      setCfg(config);
      setSubs(subList);
      setHeadline(config.headline);
      setSummary(config.summary);
      setContactEmail(config.contact_email);
      /* The gating fields live on the config row but are not in the shared
         client type; read them defensively so this page keeps working if the
         backend omits them. */
      const withNda = config as TrustCenterConfig & NdaConfigFields;
      setNdaRequired(Boolean(withNda.require_nda));
      setNdaTitle(withNda.nda_title || "");
      setNdaText(withNda.nda_text || "");
      setDirty(false);

      // Pull the real public payload when the page is live, so the preview IS the
      // page rather than our idea of it.
      if (config.published) {
        try {
          setLive(await trustCenterApi.publicView(config.slug));
        } catch {
          setLive(null);
        }
      } else {
        setLive(null);
      }
      loadNda(id);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("trust.errLoad"));
    } finally {
      setLoading(false);
    }
  }, [loadNda, t]);

  useEffect(() => { load(clientId); }, [clientId, load]);

  async function save(next?: Partial<TrustCenterConfig & NdaConfigFields>) {
    if (!cfg || !clientId) return null;
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const body: Partial<TrustCenterConfig & NdaConfigFields> = {
        headline,
        summary,
        contact_email: contactEmail,
        show_frameworks: cfg.show_frameworks,
        show_controls_count: cfg.show_controls_count,
        show_evidence_categories: cfg.show_evidence_categories,
        show_policies: cfg.show_policies,
        show_subprocessors: cfg.show_subprocessors,
        show_uptime: cfg.show_uptime,
        published: cfg.published,
        require_nda: ndaRequired,
        nda_title: ndaTitle,
        nda_text: ndaText,
        ...next,
      };
      const saved = await trustCenterApi.save(clientId, body as Partial<TrustCenterConfig>);
      setCfg(saved);
      setHeadline(saved.headline);
      setSummary(saved.summary);
      setContactEmail(saved.contact_email);
      const withNda = saved as TrustCenterConfig & NdaConfigFields;
      if (typeof withNda.require_nda === "boolean") setNdaRequired(withNda.require_nda);
      if (typeof withNda.nda_title === "string") setNdaTitle(withNda.nda_title);
      if (typeof withNda.nda_text === "string") setNdaText(withNda.nda_text);
      setDirty(false);
      setNotice(t("trust.noticeSaved"));
      if (saved.published) {
        try {
          setLive(await trustCenterApi.publicView(saved.slug));
        } catch {
          /* preview refresh is best-effort */
        }
      }
      return saved;
    } catch (e) {
      setError(e instanceof Error ? e.message : t("trust.errSave"));
      return null;
    } finally {
      setSaving(false);
    }
  }

  async function toggle(key: ToggleKey, value: boolean) {
    if (!cfg) return;
    setCfg({ ...cfg, [key]: value } as TrustCenterConfig);
    // Toggling a switch IS a publishing decision, so it saves immediately. Making
    // the operator press Save afterwards is how a page ends up live with a change
    // that was never persisted.
    await save({ [key]: value } as Partial<TrustCenterConfig>);
  }

  async function toggleNda(value: boolean) {
    setNdaRequired(value);
    await save({ require_nda: value });
  }

  async function publish() {
    if (!clientId) return;
    setPublishing(true);
    setError("");
    setNotice("");
    try {
      // Persist pending text first: publishing the page as it was saved earlier
      // would ship a headline the operator has already replaced.
      if (dirty) {
        const saved = await save();
        if (!saved) return;
      }
      const r = await trustCenterApi.publish(clientId);
      setNotice(t("trust.noticePublished", { path: r.public_path }));
      await load(clientId);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("trust.errPublish"));
    } finally {
      setPublishing(false);
    }
  }

  async function addSub() {
    if (!clientId || !newSub.name.trim()) return;
    setError("");
    try {
      const created = await trustCenterApi.addSubprocessor(clientId, {
        name: newSub.name.trim(),
        country: newSub.country.trim(),
        category: newSub.category.trim(),
      });
      setSubs((prev) => [...prev, created].sort((a, b) => a.name.localeCompare(b.name)));
      setNewSub({ name: "", country: "", category: "" });
      if (cfg?.published) setLive(await trustCenterApi.publicView(cfg.slug).catch(() => null));
    } catch (e) {
      setError(e instanceof Error ? e.message : t("trust.errAddSub"));
    }
  }

  async function removeSub(id: string) {
    if (!clientId) return;
    setError("");
    try {
      await trustCenterApi.removeSubprocessor(clientId, id);
      setSubs((prev) => prev.filter((s) => s.id !== id));
      if (cfg?.published) setLive(await trustCenterApi.publicView(cfg.slug).catch(() => null));
    } catch (e) {
      setError(e instanceof Error ? e.message : t("trust.errRemoveSub"));
    }
  }

  async function copyPath() {
    if (!cfg) return;
    try {
      await navigator.clipboard.writeText(cfg.public_path);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      /* clipboard is unavailable over http; the path is on screen anyway */
    }
  }

  const exposureCount = useMemo(() => {
    if (!cfg) return 0;
    return TOGGLES.filter((x) => cfg[x.key]).length;
  }, [cfg]);

  if (!loading && clients.length === 0) {
    return (
      <AppShell>
        <Empty
          icon={<IconLayers size={22} />}
          title={t("trust.emptyClientsTitle")}
          body={t("trust.emptyClientsBody")}
        />
      </AppShell>
    );
  }

  const previewFrameworks = live?.frameworks ?? [];
  const previewPolicies = live?.policies ?? [];
  const previewSubs = live?.subprocessors ?? [];

  return (
    <AppShell>
      {/* ── header ─────────────────────────────────────────────────────── */}
      <header className="mb-5 flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <div className="eyebrow">{t("trust.eyebrow")}</div>
          <h1 className="mt-1.5 h1">{t("trust.title")}</h1>
          <p className="mt-1.5 max-w-[720px] text-[13px] leading-relaxed text-dim">
            {t("trust.subtitle")}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {cfg && (
            <button className="btn-ghost" onClick={() => load(clientId)} disabled={loading}>
              <IconRefresh size={14} />
              {t("trust.refresh")}
            </button>
          )}
          {cfg && (
            <button className="btn-primary" onClick={publish} disabled={publishing || loading}>
              {publishing
                ? t("trust.publishing")
                : cfg.published ? t("trust.republish") : t("trust.publish")}
            </button>
          )}
        </div>
      </header>

      {/* ── messages ───────────────────────────────────────────────────── */}
      {error && (
        <div
          role="alert"
          className="mb-3 flex items-start gap-2 rounded-[10px] border border-bad-soft bg-bad-soft px-3.5 py-2.5 text-[12.5px] text-bad animate-in"
        >
          <IconAlert size={14} className="mt-0.5 shrink-0" />
          <span className="flex-1 break-words">{error}</span>
          <button
            className="shrink-0 text-[11px] text-mute hover:text-bad"
            onClick={() => setError("")}
          >
            {t("common.dismiss")}
          </button>
        </div>
      )}
      {notice && (
        <div className="mb-3 flex items-start gap-2 rounded-[10px] border border-ok-soft bg-ok-soft px-3.5 py-2.5 text-[12.5px] text-ok animate-in">
          <IconCheck size={14} className="mt-0.5 shrink-0" />
          <span className="flex-1 break-all">{notice}</span>
        </div>
      )}

      {/* ── live status strip ──────────────────────────────────────────── */}
      {cfg && (
        <div className="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <Metric
            label={t("trust.metricStatus")}
            value={cfg.published ? t("trust.live") : t("trust.private")}
            tone={cfg.published ? "ok" : "warn"}
            hint={cfg.published ? t("trust.liveHint") : t("trust.privateHint")}
          />
          <Metric
            label={t("trust.metricSections")}
            value={t("trust.metricSectionsValue", { count: n(exposureCount) })}
            tone={exposureCount === 0 ? "warn" : undefined}
            hint={exposureCount === 0 ? t("trust.nothingPublished") : t("trust.sectionsHint")}
          />
          <Metric
            label={t("trust.metricSubprocessors")}
            value={n(subs.length)}
            hint={cfg.show_subprocessors ? t("trust.subsDisclosed") : t("trust.subsRecorded")}
          />
          <Metric
            label={t("trust.metricPath")}
            value={
              <span className="block truncate font-mono text-[12.5px]">{cfg.public_path}</span>
            }
            hint={cfg.published ? t("trust.sharePath") : t("trust.pathReserved")}
          />
        </div>
      )}

      {cfg && (
        <div className="mb-5 flex flex-wrap items-center gap-2">
          <code className="min-w-0 flex-1 truncate rounded-[10px] border border-line bg-[var(--bg-soft)] px-3 py-2 font-mono text-[12px] text-dim">
            {cfg.public_path}
          </code>
          <button onClick={copyPath} className="btn-ghost">
            {copied ? t("trust.copied") : t("trust.copyPath")}
          </button>
          {cfg.published && (
            <Link href={cfg.public_path} target="_blank" className="btn-ghost">
              <IconExternal size={13} />
              {t("trust.openPage")}
            </Link>
          )}
        </div>
      )}

      {loading && !cfg ? (
        <div className="grid gap-4 lg:grid-cols-[1.05fr_1fr]">
          <div className="card h-[320px] shimmer opacity-[.45]" aria-hidden="true" />
          <div className="card h-[320px] shimmer opacity-[.45]" aria-hidden="true" />
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-[1.05fr_1fr]">
          {/* ── LEFT: what the page says ──────────────────────────────── */}
          <div className="space-y-4">
            <section className="card">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h2 className="h2">{t("trust.pageTitle")}</h2>
                <span className="pill border-line bg-tint-4 text-[10px] text-mute">
                  {live ? t("trust.livePreview") : t("trust.draftPreview")}
                </span>
              </div>

              <div className="space-y-3">
                <div>
                  <label className="label" htmlFor="tc-headline">{t("trust.headline")}</label>
                  <input
                    id="tc-headline"
                    className="input"
                    value={headline}
                    maxLength={200}
                    onChange={(e) => { setHeadline(e.target.value); setDirty(true); }}
                    placeholder={t("trust.headlinePlaceholder")}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="tc-summary">{t("trust.summary")}</label>
                  <textarea
                    id="tc-summary"
                    className="input min-h-[74px] resize-y"
                    value={summary}
                    onChange={(e) => { setSummary(e.target.value); setDirty(true); }}
                    placeholder={t("trust.summaryPlaceholder")}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="tc-email">{t("trust.contact")}</label>
                  <input
                    id="tc-email"
                    type="email"
                    className="input"
                    value={contactEmail}
                    onChange={(e) => { setContactEmail(e.target.value); setDirty(true); }}
                    placeholder="security@yourcompany.ma"
                  />
                  <p className="mt-1.5 text-[11px] leading-relaxed text-mute">
                    {t("trust.contactHint")}
                  </p>
                </div>

                {dirty && (
                  <div className="flex items-center gap-2">
                    <button onClick={() => save()} className="btn-ghost" disabled={saving}>
                      {saving ? t("trust.saving") : t("trust.saveText")}
                    </button>
                    <span className="text-[11.5px] text-warn">{t("trust.unsaved")}</span>
                  </div>
                )}
              </div>
            </section>

            {/* Preview card — rendered from the live payload when live */}
            <section className="card">
              <div className="mb-3 flex items-center justify-between gap-2">
                <h3 className="panel-title">{t("trust.previewTitle")}</h3>
                {live?.posture && (
                  <span className="flex items-center gap-1.5 text-[11.5px] text-dim">
                    <BandDot band={live.posture.band} />
                    {live.posture.band_label}
                  </span>
                )}
              </div>

              {!cfg?.published && (
                <p className="mb-3 rounded-[9px] border border-warn-soft bg-warn-soft px-3 py-2 text-[11.5px] leading-relaxed text-warn">
                  {t("trust.notPublishedNote")}
                </p>
              )}
              {cfg?.published && !live && (
                <p className="mb-3 rounded-[9px] border border-warn-soft bg-warn-soft px-3 py-2 text-[11.5px] leading-relaxed text-warn">
                  {t("trust.previewUnavailable")}
                </p>
              )}

              {previewFrameworks.length > 0 ? (
                <div>
                  <div className="mb-1 text-[10.5px] uppercase tracking-wider text-mute">
                    {t("trust.frameworksLabel")}
                  </div>
                  {previewFrameworks.map((f) => (
                    <PreviewFramework key={f.framework_id} f={f} />
                  ))}
                </div>
              ) : (
                <p className="text-[12px] leading-relaxed text-mute">
                  {cfg?.published ? t("trust.noFrameworksLive") : t("trust.noFrameworksDraft")}
                </p>
              )}

              {previewPolicies.length > 0 && (
                <div className="mt-4">
                  <div className="mb-1 text-[10.5px] uppercase tracking-wider text-mute">
                    {t("trust.policiesLabel")}
                  </div>
                  {previewPolicies.map((p) => (
                    <div
                      key={`${p.title}-${p.version}`}
                      className="flex items-center justify-between gap-2 border-b border-[var(--line-soft)] py-1.5 last:border-b-0"
                    >
                      <span className="truncate text-[12px]">{p.title}</span>
                      <span className="shrink-0 font-mono text-[10.5px] text-mute">v{p.version}</span>
                    </div>
                  ))}
                </div>
              )}

              {previewSubs.length > 0 && (
                <div className="mt-4">
                  <div className="mb-1 text-[10.5px] uppercase tracking-wider text-mute">
                    {t("trust.subsLabel")}
                  </div>
                  {previewSubs.map((s) => (
                    <div
                      key={s.name}
                      className="flex items-center justify-between gap-2 border-b border-[var(--line-soft)] py-1.5 last:border-b-0"
                    >
                      <span className="truncate text-[12px]">{s.name}</span>
                      <span className="shrink-0 text-[11px] text-mute">
                        {s.category}
                        {s.country ? ` · ${s.country}` : ""}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              <div className="mt-4 border-t border-line pt-3">
                <p className="text-[10.5px] leading-relaxed text-mute">{t("trust.footerNote")}</p>
              </div>
            </section>
          </div>

          {/* ── RIGHT: switches ───────────────────────────────────────── */}
          <div className="space-y-4">
            <section className="card">
              <div className="mb-3 flex items-center justify-between gap-2">
                <h2 className="h2">{t("trust.exposureTitle")}</h2>
                {saving && <span className="text-[11px] text-mute">{t("trust.saving")}</span>}
              </div>
              <div className="space-y-2">
                {cfg && TOGGLES.map((x) => (
                  <Toggle
                    key={x.key}
                    checked={cfg[x.key]}
                    onChange={(v) => toggle(x.key, v)}
                    label={t(x.label)}
                    hint={t(x.hint)}
                    review={x.review}
                  />
                ))}
              </div>
              <div className="divider my-4" />
              <p className="text-[11px] leading-relaxed text-mute">{t("trust.neverPublished")}</p>
            </section>

            {/* ── NDA gate + acceptance log ─────────────────────────────── */}
            <section className="card">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <h3 className="h2 flex items-center gap-1.5">
                  <IconLock size={13} className="text-mute" />
                  {t("trust.ndaTitle")}
                </h3>
                {nda && (
                  <span className="text-[11px] text-mute">
                    {nda.acceptance_count === 1
                      ? t("trust.ndaCountOne")
                      : t("trust.ndaCountMany", { count: n(nda.acceptance_count) })}
                  </span>
                )}
              </div>
              <p className="mb-3 text-[11.5px] leading-relaxed text-mute">{t("trust.ndaBody")}</p>

              <label className="mb-3 flex cursor-pointer items-start gap-3 rounded-[10px] border border-line bg-tint-1 px-3 py-2.5">
                <input
                  type="checkbox"
                  className="mt-0.5 h-3.5 w-3.5 accent-[var(--accent)]"
                  checked={ndaRequired}
                  onChange={(e) => toggleNda(e.target.checked)}
                />
                <span className="min-w-0 text-[12px] leading-relaxed text-dim">
                  {t("trust.ndaRequire")}
                  <span className="mt-0.5 block text-[10.5px] text-mute">
                    {t("trust.ndaRequireHint")}
                  </span>
                </span>
              </label>

              <div className="space-y-2">
                <div>
                  <label className="label" htmlFor="nda-title">{t("trust.ndaTitleLabel")}</label>
                  <input
                    id="nda-title"
                    className="input"
                    value={ndaTitle}
                    maxLength={200}
                    onChange={(e) => setNdaTitle(e.target.value)}
                    placeholder={t("trust.ndaTitlePlaceholder")}
                  />
                </div>
                <div>
                  <label className="label" htmlFor="nda-text">{t("trust.ndaTextLabel")}</label>
                  <textarea
                    id="nda-text"
                    className="input min-h-[92px] resize-y text-[11.5px]"
                    value={ndaText}
                    onChange={(e) => setNdaText(e.target.value)}
                    placeholder={t("trust.ndaTextPlaceholder")}
                  />
                  <p className="mt-1 text-[10.5px] leading-relaxed text-mute">
                    {t("trust.ndaTextHint")}
                  </p>
                </div>
                <button
                  className="btn-ghost w-full"
                  onClick={() => save({ require_nda: ndaRequired, nda_title: ndaTitle, nda_text: ndaText })}
                  disabled={saving}
                >
                  {saving ? t("trust.saving") : t("trust.ndaSave")}
                </button>
              </div>

              {/* the log: gating is only real if you can name who accepted */}
              <div className="mt-3 border-t border-line pt-3">
                <div className="panel-title mb-1.5">{t("trust.ndaLogTitle")}</div>
                {ndaError ? (
                  <p className="text-[11px] leading-relaxed text-warn">{ndaError}</p>
                ) : !nda || nda.acceptances.length === 0 ? (
                  <p className="text-[11px] leading-relaxed text-mute">{t("trust.ndaEmpty")}</p>
                ) : (
                  <div className="space-y-1.5">
                    {nda.acceptances.slice(0, 8).map((a) => (
                      <div
                        key={a.id}
                        className="rounded-[9px] border border-line-soft bg-tint-1 px-2.5 py-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-1.5">
                          <span className="min-w-0 truncate text-[11.5px] font-medium">
                            {a.full_name || a.email}
                          </span>
                          {a.live
                            ? <Badge value="implemented" label={t("trust.ndaLive")} />
                            : <Badge value="gap" label={t("trust.ndaExpired")} />}
                        </div>
                        <div className="mt-0.5 flex flex-wrap gap-x-2 gap-y-0.5 text-[10px] text-mute">
                          {a.organisation && (
                            <span>{t("trust.ndaOrganisation", { name: a.organisation })}</span>
                          )}
                          <span>{t("trust.ndaAcceptedOn", { when: d(a.accepted_at) })}</span>
                          {a.expires_at && (
                            <span>
                              {a.live
                                ? t("trust.ndaExpires", { when: d(a.expires_at) })
                                : t("trust.ndaExpired")}
                            </span>
                          )}
                          {a.agreement_sha256 && (
                            <span className="font-mono" title={t("trust.ndaDigestHint")}>
                              {a.agreement_sha256.slice(0, 10)}…
                            </span>
                          )}
                        </div>
                      </div>
                    ))}
                    {nda.acceptances.length > 8 && (
                      <p className="text-[10.5px] text-mute">
                        {t("trust.ndaMore", { count: n(nda.acceptances.length - 8) })}
                      </p>
                    )}
                  </div>
                )}
              </div>
            </section>

            {/* ── subprocessors ────────────────────────────────────────── */}
            <section className="card">
              <div className="mb-1 flex items-center justify-between gap-2">
                <h3 className="h2">{t("trust.subsTitle")}</h3>
                <span className="text-[11px] text-mute">
                  {subs.length === 1
                    ? t("trust.subsListedOne")
                    : t("trust.subsListedMany", { count: n(subs.length) })}
                </span>
              </div>
              <p className="mb-3 text-[11.5px] leading-relaxed text-mute">{t("trust.subsBody")}</p>

              {subs.length === 0 ? (
                <p className="mb-3 rounded-[9px] border border-line bg-[var(--bg-soft)] px-3 py-2.5 text-[11.5px] leading-relaxed text-mute">
                  {t("trust.subsEmpty")}
                </p>
              ) : (
                <div className="mb-3">
                  {subs.map((s) => (
                    <div
                      key={s.id}
                      className="flex items-center justify-between gap-2 border-b border-[var(--line-soft)] py-2 last:border-b-0"
                    >
                      <div className="min-w-0">
                        <div className="truncate text-[12.5px] font-medium">{s.name}</div>
                        <div className="text-[11px] text-mute">
                          {[s.category, s.country].filter(Boolean).join(" · ") || "—"}
                        </div>
                      </div>
                      <button
                        onClick={() => removeSub(s.id)}
                        className="shrink-0 rounded-md p-1 text-mute transition hover:bg-bad-soft hover:text-bad"
                        aria-label={t("trust.removeAria", { name: s.name })}
                        title={t("trust.remove")}
                      >
                        <IconTrash size={12} />
                      </button>
                    </div>
                  ))}
                </div>
              )}

              <div className="space-y-2">
                <input
                  className="input"
                  placeholder={t("trust.subNamePlaceholder")}
                  aria-label={t("trust.subNamePlaceholder")}
                  value={newSub.name}
                  onChange={(e) => setNewSub({ ...newSub, name: e.target.value })}
                />
                <div className="grid grid-cols-2 gap-2">
                  <input
                    className="input"
                    placeholder={t("trust.subCategoryPlaceholder")}
                    aria-label={t("trust.subCategoryPlaceholder")}
                    value={newSub.category}
                    onChange={(e) => setNewSub({ ...newSub, category: e.target.value })}
                  />
                  <input
                    className="input"
                    placeholder={t("trust.subCountryPlaceholder")}
                    aria-label={t("trust.subCountryPlaceholder")}
                    value={newSub.country}
                    onChange={(e) => setNewSub({ ...newSub, country: e.target.value })}
                  />
                </div>
                <button onClick={addSub} className="btn-ghost w-full" disabled={!newSub.name.trim()}>
                  {t("trust.addSub")}
                </button>
              </div>
            </section>

            {/* ── verification ─────────────────────────────────────────── */}
            {/* ── access requests ────────────────────────────────────────────── */}
            <section className="card" aria-labelledby="trust-requests-heading">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <h3 id="trust-requests-heading" className="h2 flex items-center gap-1.5">
                  <IconClipboard size={13} className="text-mute" />
                  {t("trust.req.title")}
                </h3>
                <div className="flex items-center gap-2">
                  {requests !== null && (
                    <span className="font-mono text-[11px] tabular-nums text-mute">
                      {(() => {
                        const open = requests.filter((r) => r.status === "pending").length;
                        return open === 0
                          ? t("trust.req.countNone")
                          : t("trust.req.count", { count: n(open) });
                      })()}
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={() => void loadRequests()}
                    disabled={requestsLoading}
                    className="rounded p-1 text-mute transition hover:bg-[var(--tint-4)] hover:text-[var(--text)]"
                    aria-label={t("common.refresh")}
                    title={t("common.refresh")}
                  >
                    <IconRefresh size={12} />
                  </button>
                </div>
              </div>
              <p className="mb-3 text-[11.5px] leading-relaxed text-mute">
                {t("trust.req.hint")}
              </p>

              {/* filter: one chip per status, aria-pressed because it is a toggle */}
              <div className="mb-3 flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setRequestFilter("")}
                  aria-pressed={requestFilter === ""}
                  className={`rounded-full border px-2.5 py-1 text-[11.5px] transition ${
                    requestFilter === ""
                      ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                      : "border-line text-dim hover:text-[var(--text)]"
                  }`}
                >
                  {t("trust.req.filter.status")}
                </button>
                {TRUST_REQUEST_STATUSES.map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setRequestFilter(st)}
                    aria-pressed={requestFilter === st}
                    className={`rounded-full border px-2.5 py-1 text-[11.5px] transition ${
                      requestFilter === st
                        ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                        : "border-line text-dim hover:text-[var(--text)]"
                    }`}
                  >
                    {t(REQUEST_STATUS_KEY[st])}
                  </button>
                ))}
              </div>

              {requestsError ? (
                <div role="alert">
                  <p className="text-[11.5px] leading-relaxed text-warn">{requestsError}</p>
                  <button
                    type="button"
                    onClick={() => void loadRequests()}
                    className="btn btn-ghost mt-2 h-7 px-2 text-[11.5px]"
                  >
                    {t("common.retry")}
                  </button>
                </div>
              ) : requests === null || requestsLoading ? (
                <div className="space-y-2" aria-hidden="true">
                  {Array.from({ length: 2 }).map((_, i) => (
                    <div key={i} className="shimmer h-14 w-full rounded" />
                  ))}
                </div>
              ) : (() => {
                const rows = requestFilter
                  ? requests.filter((r) => r.status === requestFilter)
                  : requests;
                if (rows.length === 0) {
                  return (
                    <Empty
                      compact
                      icon={<IconClipboard size={18} />}
                      title={t("trust.req.empty.title")}
                      body={t("trust.req.empty.body")}
                    />
                  );
                }
                return (
                  <Table frame="flush" label={t("trust.req.title")} minWidth="620px">
                    <THead>
                      <tr>
                        <Th edge="start">{t("trust.req.col.requester")}</Th>
                        <Th>{t("trust.req.col.kind")}</Th>
                        <Th>{t("trust.req.col.status")}</Th>
                        <Th align="end">{t("trust.req.col.received")}</Th>
                        <Th align="end" edge="end">
                          {t("common.actions")}
                        </Th>
                      </tr>
                    </THead>
                    <tbody>
                      {rows.map((row) => (
                        <Tr key={row.id}>
                          <Td edge="start">
                            <div className="min-w-0">
                              <div className="truncate text-[12.5px] font-medium text-[var(--text)]">
                                {row.requester_name || row.requester_email}
                              </div>
                              <div className="truncate text-[10.5px] text-mute">
                                {row.requester_email}
                                {row.requester_company ? ` · ${row.requester_company}` : ""}
                              </div>
                              {row.message && (
                                <div
                                  className="mt-0.5 line-clamp-2 max-w-[20rem] text-[10.5px] leading-snug text-dim"
                                  title={row.message}
                                >
                                  {row.message}
                                </div>
                              )}
                            </div>
                          </Td>
                          <Td>
                            <span className="text-[11.5px] text-dim">
                              {REQUEST_KIND_KEY[row.request_kind]
                                ? t(REQUEST_KIND_KEY[row.request_kind])
                                : row.request_kind}
                            </span>
                          </Td>
                          <Td>
                            <StatusBadge
                              value={row.status}
                              label={t(REQUEST_STATUS_KEY[row.status] ?? "status.unknown")}
                              tone={REQUEST_STATUS_TONE[row.status]}
                              dot
                            />
                          </Td>
                          <Td align="end" numeric>
                            {row.created_at ? d(row.created_at) : "—"}
                          </Td>
                          <Td align="end" edge="end">
                            <div className="flex flex-wrap items-center justify-end gap-1">
                              {row.status !== "approved" && row.status !== "fulfilled" && (
                                <button
                                  type="button"
                                  onClick={() => void setRequestStatus(row, "approved")}
                                  disabled={requestBusy === row.id}
                                  aria-label={`${t("trust.req.approve")} — ${row.requester_email}`}
                                  className="btn btn-ghost h-7 px-2 text-[11px]"
                                >
                                  {t("trust.req.approve")}
                                </button>
                              )}
                              {row.status !== "fulfilled" && (
                                <button
                                  type="button"
                                  onClick={() => void setRequestStatus(row, "fulfilled")}
                                  disabled={requestBusy === row.id}
                                  aria-label={`${t("trust.req.fulfil")} — ${row.requester_email}`}
                                  className="btn btn-ghost h-7 px-2 text-[11px]"
                                >
                                  {t("trust.req.fulfil")}
                                </button>
                              )}
                              {row.status !== "declined" && row.status !== "fulfilled" && (
                                <button
                                  type="button"
                                  onClick={() => void setRequestStatus(row, "declined")}
                                  disabled={requestBusy === row.id}
                                  aria-label={`${t("trust.req.decline")} — ${row.requester_email}`}
                                  className="btn btn-ghost h-7 px-2 text-[11px] text-bad"
                                >
                                  {t("trust.req.decline")}
                                </button>
                              )}
                            </div>
                          </Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                );
              })()}

              <p className="mt-2.5 text-[10.5px] leading-relaxed text-mute">
                {t("trust.req.adminOnly")}
              </p>
            </section>

            {cfg?.verify_token && (
              <section className="card">
                <h3 className="panel-title mb-2">{t("trust.verifyTitle")}</h3>
                <p className="mb-2 text-[11.5px] leading-relaxed text-mute">
                  {t("trust.verifyBody")}
                </p>
                <code className="block break-all rounded-[9px] border border-line bg-[var(--bg-soft)] px-2.5 py-2 font-mono text-[10.5px] text-dim">
                  /api/public/trust/{cfg.slug}/verify/{cfg.verify_token}
                </code>
              </section>
            )}
          </div>
        </div>
      )}
    </AppShell>
  );
}
