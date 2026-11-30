"use client";

/**
 * Auditor Room — where an external or internal auditor actually works.
 *
 * WHAT THIS PAGE IS FOR, AND WHAT IT IS NOT
 * An audit is a sequence of asks. The auditor names a control, the client produces
 * evidence, the auditor reviews it and either accepts it or sends it back. Three
 * things break that loop in practice, and each one gets a panel here:
 *
 *   1. The ask is made in an email and forgotten.        -> PBC register
 *   2. The evidence exists but is months old.            -> Freshness panel
 *   3. A failing check is noted in a meeting, not fixed. -> Remediation panel
 *
 * Everything on screen is fetched from the auditor endpoints for the ACTIVE
 * CLIENT. There is no sample data and no placeholder row: a new workspace sees the
 * empty states, which say what would appear and offer the action that creates it.
 *
 * THE THREE PANELS ARE INDEPENDENT ON PURPOSE
 * They fail independently. A dead freshness endpoint must not blank the PBC
 * register an auditor was reading, so each panel owns its own status and renders
 * its own failure. The alternative — one `loading` flag for the page — turns a
 * single 500 into a page that looks empty rather than broken, and "empty" is a
 * much more dangerous claim in an audit than "could not load".
 *
 * THE EVIDENCE LIST IN THE DRAWER IS THE POINT
 * A PBC request that shows its status but not the evidence behind it is a
 * spreadsheet with colours. Opening a row fetches
 * `GET /api/auditor/pbc-requests/{id}/evidence` and lists the real rows, so the
 * auditor decides in place instead of opening a second product.
 *
 * FRESHNESS BASIS IS DATA, NOT DECORATION
 * The backend reports how it decided a row's state in `basis`. A stored expiry and
 * a cadence inference are not the same claim, so the column prints the basis and
 * a cadence row shows no expiry date at all — because there is no stored date, and
 * inventing one would be the exact defect this panel exists to catch.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { Metric } from "@/components/ui/Metric";
import { StatusBadge, Table, Td, Th, THead, Tr, TableEmpty } from "@/components/ui/DataTable";
import { Drawer, Modal } from "@/components/ui/Drawer";
import { useToast } from "@/components/ui/Toast";
import { useI18n } from "@/lib/locale";
import {
  PBC_STATUSES,
  apiClient,
  auditorApi,
  getSelectedClient,
  type ControlRow,
  type EvidenceFreshness,
  type ObservationWindow,
  type EvidenceRow,
  type FrameworkRow,
  type FreshnessRow,
  type FreshnessState,
  type PbcRequest,
  type PbcStatus,
  type RemediationCandidates,
  type RemediationCandidate,
  type ClientRow,
} from "@/lib/api";
import {
  IconAlert,
  IconCheck,
  IconClipboard,
  IconClock,
  IconDownload,
  IconHash,
  IconPlus,
  IconRefresh,
  IconShieldAlert,
} from "@/components/ui/Icons";

/* ─────────────────────────────────────────────────────────────── vocabulary */

/** PBC status -> message key. Values are data; only the words are copy. */
const PBC_KEY: Record<PbcStatus, string> = {
  open: "auditor.status.open",
  evidence_submitted: "auditor.status.evidence_submitted",
  in_review: "auditor.status.in_review",
  accepted: "auditor.status.accepted",
  needs_revision: "auditor.status.needs_revision",
};

/** Tone per PBC status, resolved through the shared table then overridden where
 *  the generic meaning would mislead (an `accepted` ask is not "info"). */
const PBC_TONE: Record<PbcStatus, "ok" | "warn" | "bad" | "info" | "neutral" | "muted"> = {
  open: "warn",
  evidence_submitted: "info",
  in_review: "info",
  accepted: "ok",
  needs_revision: "bad",
};

const FRESH_KEY: Record<FreshnessState, string> = {
  fresh: "auditor.fresh.fresh",
  expiring_soon: "auditor.fresh.expiring",
  expired: "auditor.fresh.expired",
};

const FRESH_TONE: Record<FreshnessState, "ok" | "warn" | "bad"> = {
  fresh: "ok",
  expiring_soon: "warn",
  expired: "bad",
};

/**
 * Cadence words the backend can put in `basis` when it inferred a state from
 * `collected_at` plus a review cadence. Anything not listed is printed verbatim
 * through `auditor.fresh.basis.reported`, so a new backend rule degrades to a
 * readable, honest label instead of a blank cell.
 */
const BASIS_KEY: Record<string, string> = {
  expires_at: "auditor.fresh.basis.expires_at",
  daily: "auditor.fresh.basis.daily",
  weekly: "auditor.fresh.basis.weekly",
  monthly: "auditor.fresh.basis.monthly",
  quarterly: "auditor.fresh.basis.quarterly",
  semi_annual: "auditor.fresh.basis.semi_annual",
  annual: "auditor.fresh.basis.annual",
};

/** A cadence-inferred row has no stored expiry; only `expires_at` has one. */
function hasStoredExpiry(basis: string): boolean {
  return basis === "expires_at";
}

type LoadState = "loading" | "ready" | "failed";

/** Rows the PBC table renders per page. The register is a work queue, not a report. */
const PAGE_SIZE = 25;

/**
 * Freshness rows rendered before the panel says how many it is holding back.
 *
 * The freshness endpoint returns one row per piece of evidence, which on a mature
 * workspace is thousands. Rendering all of them would put a wall of rows under
 * three counters nobody could then scroll past, so the panel shows the worst
 * states first and states the remainder. This is a display cap, not a query: the
 * counts above always describe the whole register.
 */
const FRESHNESS_ROWS = 50;

/** Worst first: expired, then expiring, then fresh — the order an auditor triages. */
const FRESH_ORDER: Record<FreshnessState, number> = {
  expired: 0,
  expiring_soon: 1,
  fresh: 2,
};

/* ─────────────────────────────────────────────────────────────────── page */

export default function AuditorRoomPage() {
  const { t, d, n } = useI18n();
  const toast = useToast();

  /* Active client, mirrored from the shell's switcher. */
  const [clientId, setClientId] = useState("");
  const [clients, setClients] = useState<ClientRow[]>([]);

  /* PBC register */
  const [requests, setRequests] = useState<PbcRequest[]>([]);
  const [pbcState, setPbcState] = useState<LoadState>("loading");
  const [pbcError, setPbcError] = useState("");
  const [statusFilter, setStatusFilter] = useState<"" | PbcStatus>("");
  const [frameworkFilter, setFrameworkFilter] = useState("");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [page, setPage] = useState(0);

  /* Catalogue, for the framework/control vocabulary and the filter options. */
  const [frameworks, setFrameworks] = useState<FrameworkRow[]>([]);
  const [frameworksFailed, setFrameworksFailed] = useState(false);

  /* Freshness */
  const [freshness, setFreshness] = useState<EvidenceFreshness | null>(null);
  const [freshState, setFreshState] = useState<LoadState>("loading");
  const [freshError, setFreshError] = useState("");

  /* WS4: SOC 2 Type II observation window. */
  const [windowDays, setWindowDays] = useState<30 | 90 | 180 | 365>(90);
  const [observation, setObservation] = useState<ObservationWindow | null>(null);
  const [obsState, setObsState] = useState<LoadState>("loading");
  const [obsError, setObsError] = useState("");

  /* Remediation */
  // View model for the two remediation panels. The wire type
  // (`RemediationCandidates`) carries one `candidates` array discriminated by
  // `kind`; the load path splits it into these two lists so each panel has a
  // single, obvious source and cannot render the other panel's rows.
  const [remediation, setRemediation] = useState<{
    failing_checks: RemediationCandidate[];
    kev_exposures: RemediationCandidate[];
  } | null>(null);
  const [remState, setRemState] = useState<LoadState>("loading");
  const [remError, setRemError] = useState("");
  const [creatingKey, setCreatingKey] = useState("");

  /* Binder download */
  const [binderBusy, setBinderBusy] = useState(false);

  /* Detail drawer */
  const [selected, setSelected] = useState<PbcRequest | null>(null);
  const [detailEvidence, setDetailEvidence] = useState<EvidenceRow[] | null>(null);
  const [detailEvidenceState, setDetailEvidenceState] = useState<LoadState>("loading");
  const [detailEvidenceError, setDetailEvidenceError] = useState("");
  const [notesDraft, setNotesDraft] = useState("");
  const [detailBusy, setDetailBusy] = useState(false);
  const [detailError, setDetailError] = useState("");

  /* New-request dialog */
  const [newOpen, setNewOpen] = useState(false);
  const [newFramework, setNewFramework] = useState("");
  const [newControl, setNewControl] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [newAssignee, setNewAssignee] = useState("");
  const [newDue, setNewDue] = useState("");
  const [controls, setControls] = useState<ControlRow[]>([]);
  const [controlsState, setControlsState] = useState<LoadState>("loading");
  const [newBusy, setNewBusy] = useState(false);
  const [newError, setNewError] = useState("");
  const newNameRef = useRef<HTMLInputElement | null>(null);

  /* ─────────────────────────────────────────────── active client handshake */

  useEffect(() => {
    function sync() {
      setClientId(getSelectedClient());
    }
    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    /* The shell writes the choice during its own mount effect, which can land
       after this one; a single delayed read closes that race without polling. */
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
      .catch(() => { /* the header just keeps the switcher's own value */ });
  }, []);

  /* ──────────────────────────────────────────────────────── data loading */

  const loadPbc = useCallback(async () => {
    if (!clientId) {
      setRequests([]);
      setPbcState("ready");
      return;
    }
    setPbcState("loading");
    setPbcError("");
    try {
      const rows = await auditorApi.pbcRequests({
        client_id: clientId,
        status: statusFilter || undefined,
        framework_id: frameworkFilter || undefined,
      });
      setRequests(Array.isArray(rows) ? rows : []);
      setPbcState("ready");
    } catch (e) {
      setRequests([]);
      setPbcError(e instanceof Error ? e.message : t("auditor.pbc.loadFailed"));
      setPbcState("failed");
    }
  }, [clientId, statusFilter, frameworkFilter, t]);

  const loadFreshness = useCallback(async () => {
    if (!clientId) {
      setFreshness(null);
      setFreshState("ready");
      return;
    }
    setFreshState("loading");
    setFreshError("");
    try {
      setFreshness(await auditorApi.evidenceFreshness(clientId));
      setFreshState("ready");
    } catch (e) {
      setFreshness(null);
      setFreshError(e instanceof Error ? e.message : t("auditor.fresh.loadFailed"));
      setFreshState("failed");
    }
  }, [clientId, t]);

  const loadObservation = useCallback(async () => {
    if (!clientId) {
      setObservation(null);
      setObsState("ready");
      return;
    }
    setObsState("loading");
    setObsError("");
    try {
      setObservation(await auditorApi.observationWindow(clientId, windowDays));
      setObsState("ready");
    } catch (e) {
      setObservation(null);
      setObsError(e instanceof Error ? e.message : "Could not load the observation window.");
      setObsState("failed");
    }
  }, [clientId, windowDays]);

  const loadRemediation = useCallback(async () => {
    if (!clientId) {
      setRemediation(null);
      setRemState("ready");
      return;
    }
    setRemState("loading");
    setRemError("");
    try {
      const data = await auditorApi.remediationCandidates(clientId);
      // The endpoint returns one `candidates` array discriminated by `kind`.
      // The two panels below are views over it, not separate server collections.
      const all = Array.isArray(data?.candidates) ? data.candidates : [];
      setRemediation({
        failing_checks: all.filter((c) => c.kind === "monitor_check"),
        kev_exposures: all.filter((c) => c.kind === "cve_exposure"),
      });
      setRemState("ready");
    } catch (e) {
      setRemediation(null);
      setRemError(e instanceof Error ? e.message : t("auditor.rem.loadFailed"));
      setRemState("failed");
    }
  }, [clientId, t]);

  useEffect(() => { void loadPbc(); }, [loadPbc]);
  useEffect(() => { void loadFreshness(); }, [loadFreshness]);
  useEffect(() => { void loadObservation(); }, [loadObservation]);
  useEffect(() => { void loadRemediation(); }, [loadRemediation]);
  useEffect(() => { setPage(0); }, [statusFilter, frameworkFilter]);

  /* The catalogue is a shared, client-independent read: fetched once. */
  useEffect(() => {
    apiClient
      .frameworks()
      .then((rows) => { setFrameworks(rows); setFrameworksFailed(false); })
      .catch(() => { setFrameworks([]); setFrameworksFailed(true); });
  }, []);

  /* Controls for the chosen framework, in the new-request dialog. */
  useEffect(() => {
    if (!newFramework) {
      setControls([]);
      setControlsState("ready");
      return;
    }
    let live = true;
    setControlsState("loading");
    setControls([]);
    apiClient
      .framework(newFramework)
      .then((fw) => {
        if (!live) return;
        setControls(Array.isArray(fw?.controls) ? fw.controls : []);
        setControlsState("ready");
      })
      .catch(() => {
        if (!live) return;
        setControls([]);
        setControlsState("failed");
      });
    return () => { live = false; };
  }, [newFramework]);

  /* ────────────────────────────────────────────────────────── derived view */

  const frameworkName = useCallback(
    (id: string) => frameworks.find((f) => f.id === id)?.name || id,
    [frameworks],
  );

  /** Only frameworks this client actually has asks against, plus the full
   *  catalogue: an auditor filtering to a framework with no requests yet is a
   *  legitimate look, and hiding it would make the filter feel broken. */
  const frameworkOptions = useMemo(() => {
    const seen = new Set(requests.map((r) => r.framework_id));
    const fromRequests = [...seen].map((id) => ({ id, name: frameworkName(id) }));
    const rest = frameworks
      .filter((f) => !seen.has(f.id))
      .map((f) => ({ id: f.id, name: f.name }));
    return [...fromRequests, ...rest].sort((a, b) => a.name.localeCompare(b.name));
  }, [requests, frameworks, frameworkName]);

  const sorted = useMemo(() => {
    const rows = [...requests];
    rows.sort((a, b) => {
      const av = a.updated_at || "";
      const bv = b.updated_at || "";
      return sortDir === "asc" ? av.localeCompare(bv) : bv.localeCompare(av);
    });
    return rows;
  }, [requests, sortDir]);

  const pageCount = Math.max(1, Math.ceil(sorted.length / PAGE_SIZE));
  const pageRows = useMemo(
    () => sorted.slice(page * PAGE_SIZE, page * PAGE_SIZE + PAGE_SIZE),
    [sorted, page],
  );
  const filtersActive = Boolean(statusFilter || frameworkFilter);

  /* ───────────────────────────────────────────────────────────── actions */

  async function downloadBinder() {
    if (!clientId) return;
    setBinderBusy(true);
    try {
      await auditorApi.auditBinder(clientId, `audit-binder-${clientId}.zip`);
      toast.success(t("auditor.binder"), t("auditor.binderHint"));
    } catch (e) {
      toast.error(
        t("auditor.binderFailed"),
        e instanceof Error ? e.message : undefined,
      );
    } finally {
      setBinderBusy(false);
    }
  }

  async function openDetail(row: PbcRequest) {
    setSelected(row);
    setNotesDraft(row.review_notes || "");
    setDetailError("");
    setDetailEvidence(null);
    setDetailEvidenceState("loading");
    setDetailEvidenceError("");
    try {
      const rows = await auditorApi.pbcEvidence(row.id);
      setDetailEvidence(Array.isArray(rows) ? rows : []);
      setDetailEvidenceState("ready");
    } catch (e) {
      setDetailEvidence([]);
      setDetailEvidenceError(
        e instanceof Error ? e.message : t("auditor.detail.evidenceFailed"),
      );
      setDetailEvidenceState("failed");
    }
  }

  /** Patch one request, then reflect the server's answer in both the table and the
   *  open drawer. The drawer is patched from the response, not from the draft, so
   *  a server-side normalisation cannot be silently overwritten. */
  async function patchRequest(
    row: PbcRequest,
    body: { status?: PbcStatus; review_notes?: string },
    successMessage: string,
  ) {
    setDetailBusy(true);
    setDetailError("");
    try {
      const updated = await auditorApi.updatePbcRequest(row.id, body);
      setRequests((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      setSelected((prev) => (prev && prev.id === updated.id ? updated : prev));
      setNotesDraft(updated.review_notes || "");
      toast.success(successMessage);
    } catch (e) {
      const message = e instanceof Error ? e.message : t("auditor.detail.updateFailed");
      setDetailError(message);
      toast.error(message);
    } finally {
      setDetailBusy(false);
    }
  }

  /**
   * Stable closers. `Drawer` and `Modal` take `onClose` as an effect dependency,
   * so an inline arrow re-runs focus-in on every render — which, with a textarea
   * in the panel, means the caret is pulled to the first field on every keystroke.
   */
  const closeDetail = useCallback(() => setSelected(null), []);
  const closeNew = useCallback(() => { setNewOpen(false); resetNewForm(); }, []);

  function resetNewForm() {
    setNewFramework("");
    setNewControl("");
    setNewTitle("");
    setNewDescription("");
    setNewAssignee("");
    setNewDue("");
    setNewError("");
    setControls([]);
  }

  async function submitNew(e: React.FormEvent) {
    e.preventDefault();
    if (!clientId) return;
    if (!newFramework) { setNewError(t("auditor.new.frameworkRequired")); return; }
    if (!newControl) { setNewError(t("auditor.new.controlRequired")); return; }
    if (newTitle.trim().length < 3) { setNewError(t("auditor.new.titleRequired")); return; }
    setNewBusy(true);
    setNewError("");
    try {
      const created = await auditorApi.createPbcRequest({
        client_id: clientId,
        framework_id: newFramework,
        control_id: newControl,
        title: newTitle.trim(),
        description: newDescription.trim() || undefined,
        assignee_user_id: newAssignee.trim() || undefined,
        due_at: newDue || undefined,
      });
      setNewOpen(false);
      resetNewForm();
      toast.success(t("auditor.new.created", { control: created.control_id }));
      await loadPbc();
    } catch (err) {
      const message = err instanceof Error ? err.message : t("auditor.new.failed");
      setNewError(message);
      toast.error(message);
    } finally {
      setNewBusy(false);
    }
  }

  async function createTask(
    sourceKind: "check" | "kev",
    sourceId: string,
    title: string,
    key: string,
  ) {
    if (!clientId) return;
    setCreatingKey(key);
    try {
      const task = await auditorApi.createRemediationTask({
        client_id: clientId,
        // `source_ref` is the candidate's composite id (monitor:<check> /
        // cve:<CVE>@<asset>). The server re-computes the candidate list and
        // rejects a stale reference with 422 rather than creating a task.
        source_ref: sourceId,
        title,
      });
      toast.success(t("auditor.rem.created", { title: task?.title || title }));
    } catch (e) {
      toast.error(t("auditor.rem.failed"), e instanceof Error ? e.message : undefined);
    } finally {
      setCreatingKey("");
    }
  }

  /* ───────────────────────────────────────────────────────────── rendering */

  const activeClient = clients.find((c) => c.id === clientId);
  const freshCounts = freshness?.counts;
  // The `?? []` fallback produced a NEW array identity on every render, so the memo
  // below could never hit. Hoisting the fallback into the dependency list (and
  // sorting a copy inside the memo) keeps the identity stable between renders.
  const freshRowsRaw = freshness?.rows;
  const freshRows = useMemo(
    () =>
      [...(freshRowsRaw ?? [])]
        .sort((a, b) => FRESH_ORDER[a.state] - FRESH_ORDER[b.state])
        .slice(0, FRESHNESS_ROWS),
    [freshRowsRaw],
  );

  if (!clientId) {
    return (
      <AppShell>
        <div className="shell py-8">
          <header className="mb-6">
            <p className="eyebrow">{t("auditor.eyebrow")}</p>
            <h1 className="h1 mt-1.5">{t("auditor.title")}</h1>
            <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-dim">
              {t("auditor.lead")}
            </p>
          </header>
          <div className="card">
            <Empty
              icon={<IconClipboard size={22} />}
              title={t("auditor.noClient.title")}
              body={t("auditor.noClient.body")}
            />
          </div>
        </div>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <div className="shell py-7">
        {/* ── header ─────────────────────────────────────────────────────── */}
        <header className="mb-6 flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <p className="eyebrow">{t("auditor.eyebrow")}</p>
            <h1 className="h1 mt-1.5">{t("auditor.title")}</h1>
            <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-dim">
              {t("auditor.lead")}
            </p>
            {activeClient && (
              <p className="mt-2 flex flex-wrap items-center gap-2 text-[11.5px] text-mute">
                <span className="pill border-line bg-tint-4 text-dim">
                  {activeClient.legal_name}
                </span>
              </p>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => {
                void loadPbc();
                void loadFreshness();
                void loadRemediation();
              }}
              className="btn btn-ghost"
              aria-label={t("auditor.refresh")}
            >
              <IconRefresh size={14} />
              <span>{t("auditor.refresh")}</span>
            </button>
            <button
              type="button"
              onClick={() => void downloadBinder()}
              className="btn btn-primary"
              disabled={binderBusy}
              title={t("auditor.binderHint")}
            >
              <IconDownload size={14} />
              <span>{binderBusy ? t("auditor.binderBusy") : t("auditor.binder")}</span>
            </button>
          </div>
        </header>

        {frameworksFailed && (
          <div
            role="alert"
            className="mb-4 flex items-start gap-2 rounded-[10px] border border-warn-soft bg-warn-soft px-3.5 py-2.5 text-[12.5px] text-warn"
          >
            <IconAlert size={14} className="mt-0.5 shrink-0" />
            <span>{t("auditor.frameworksFailed")}</span>
          </div>
        )}

        {/* ── panel 1: evidence freshness ─────────────────────────────────── */}
        {/* ── panel 0: SOC 2 Type II observation window ──────────────────── */}
        <section className="mb-5" aria-labelledby="observation-window-heading">
          <div className="card">
            <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
              <div className="min-w-0">
                <h2 id="observation-window-heading" className="h2">
                  Observation window (Type II)
                </h2>
                <p className="mt-1 max-w-2xl text-[11.5px] leading-relaxed text-mute">
                  A Type II report claims controls operated across a period. Days with no
                  completed monitor cycle are shown as unmonitored and excluded from the pass
                  rate — never counted as passing.
                </p>
              </div>
              <div
                className="flex items-center gap-1"
                role="group"
                aria-label="Observation window length"
              >
                {([30, 90, 180, 365] as const).map((days) => (
                  <button
                    key={days}
                    type="button"
                    onClick={() => setWindowDays(days)}
                    aria-pressed={windowDays === days}
                    className={
                      "rounded-md border px-2.5 py-1 text-[11.5px] font-medium transition " +
                      (windowDays === days
                        ? "border-accent bg-accent text-white"
                        : "border-line bg-panel text-mute hover:text-ink")
                    }
                  >
                    {days}d
                  </button>
                ))}
              </div>
            </div>

            {obsState === "loading" && (
              <p className="text-[12px] text-mute">Computing window…</p>
            )}
            {obsState === "failed" && <p className="text-[12px] text-danger">{obsError}</p>}

            {obsState === "ready" && observation && (
              <>
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
                  <Metric
                    label="Days observed"
                    value={`${observation.observation_days_covered} / ${observation.window_days}`}
                  />
                  <Metric
                    label="Coverage"
                    value={
                      observation.coverage_pct === null ? "—" : `${observation.coverage_pct}%`
                    }
                  />
                  <Metric
                    label="Pass rate (observed)"
                    value={
                      observation.pass_rate_pct === null
                        ? "—"
                        : `${observation.pass_rate_pct}%`
                    }
                  />
                  <Metric label="Drift events" value={observation.drift_events_count} />
                  <Metric
                    label="Mean time to fix"
                    value={
                      observation.mean_time_to_remediate_hours === null
                        ? "—"
                        : `${observation.mean_time_to_remediate_hours}h`
                    }
                  />
                </div>

                <p className="mt-3 text-[11.5px] leading-relaxed text-mute">
                  {observation.type2_statement}
                </p>

                {/* Longitudinal timeline. An unmonitored day renders as a short grey bar:
                    the gap is the point, so it must be visible, not interpolated away. */}
                <div className="mt-4" aria-label="Daily posture timeline" role="img">
                  <div className="flex h-24 items-end gap-[1px] overflow-hidden rounded-md border border-line bg-panel p-1">
                    {observation.daily_posture_series.map((day) => (
                      <div
                        key={day.date}
                        title={
                          day.unmonitored
                            ? `${day.date} — unmonitored`
                            : `${day.date} — ${day.score_pct ?? 0}% (${day.passing} pass / ${day.failing} fail)`
                        }
                        className={
                          "min-w-[2px] flex-1 rounded-[1px] " +
                          (day.unmonitored
                            ? "bg-line/60"
                            : day.failing > 0
                              ? "bg-warn"
                              : "bg-ok")
                        }
                        style={{
                          height: day.unmonitored ? "8%" : `${Math.max(4, day.score_pct ?? 0)}%`,
                        }}
                      />
                    ))}
                  </div>
                  <div className="mt-1.5 flex justify-between text-[10.5px] text-faint">
                    <span>{observation.window_start.slice(0, 10)}</span>
                    <span>grey = unmonitored · coloured = observed</span>
                    <span>{observation.window_end.slice(0, 10)}</span>
                  </div>
                </div>

                {observation.audit_chain && (
                  <p className="mt-3 text-[11.5px]">
                    Audit hash-chain:{" "}
                    <span
                      className={observation.audit_chain.ok ? "text-ok" : "text-danger"}
                    >
                      {observation.audit_chain.continuity}
                    </span>{" "}
                    ({observation.audit_chain.records} events)
                  </p>
                )}
              </>
            )}
          </div>
        </section>

        <section className="mb-5" aria-labelledby="freshness-heading">
          <div className="card">
            <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
              <div className="min-w-0">
                <h2 id="freshness-heading" className="h2">
                  {t("auditor.fresh.title")}
                </h2>
                <p className="mt-1 max-w-2xl text-[11.5px] leading-relaxed text-mute">
                  {t("auditor.fresh.hint")}
                </p>
              </div>
            </div>

            {freshState === "failed" ? (
              <div role="alert" className="rounded-[10px] border border-bad-soft bg-bad-soft px-3.5 py-2.5">
                <p className="flex items-start gap-2 text-[12.5px] leading-relaxed text-bad">
                  <IconAlert size={14} className="mt-0.5 shrink-0" />
                  <span>{freshError || t("auditor.fresh.loadFailed")}</span>
                </p>
                <button type="button" onClick={() => void loadFreshness()} className="btn btn-ghost mt-2.5">
                  {t("common.retry")}
                </button>
              </div>
            ) : (
              <>
                <div className="mb-4 grid gap-2.5 sm:grid-cols-3">
                  {freshState === "loading" || !freshCounts ? (
                    Array.from({ length: 3 }).map((_, i) => (
                      <div key={i} className="metric">
                        <div className="shimmer h-2.5 w-20 rounded" />
                        <div className="shimmer mt-3 h-7 w-12 rounded" />
                      </div>
                    ))
                  ) : (
                    <>
                      <Metric
                        label={t("auditor.fresh.fresh")}
                        value={n(freshCounts.fresh)}
                        tone="ok"
                      />
                      <Metric
                        label={t("auditor.fresh.expiring")}
                        value={n(freshCounts.expiring_soon)}
                        tone="warn"
                      />
                      <Metric
                        label={t("auditor.fresh.expired")}
                        value={n(freshCounts.expired)}
                        tone="bad"
                      />
                    </>
                  )}
                </div>

                {freshState === "loading" ? (
                  <div className="space-y-2" aria-hidden="true">
                    {Array.from({ length: 3 }).map((_, i) => (
                      <div key={i} className="shimmer h-8 w-full rounded" />
                    ))}
                  </div>
                ) : freshRows.length === 0 ? (
                  <Empty
                    compact
                    icon={<IconClock size={18} />}
                    title={t("auditor.fresh.empty.title")}
                    body={t("auditor.fresh.empty.body")}
                  />
                ) : (
                  <>
                    <Table frame="flush" label={t("auditor.fresh.title")} minWidth="560px">
                      <THead>
                        <tr>
                          <Th edge="start">{t("auditor.fresh.col.control")}</Th>
                          <Th>{t("auditor.fresh.col.state")}</Th>
                          <Th>{t("auditor.fresh.col.basis")}</Th>
                          <Th align="end" edge="end">
                            {t("auditor.fresh.col.expires")}
                          </Th>
                        </tr>
                      </THead>
                      <tbody>
                        {freshRows.map((row: FreshnessRow) => (
                          <Tr key={row.evidence_id}>
                            <Td edge="start">
                              <span className="font-mono text-[11.5px] tabular-nums text-[var(--text)]">
                                {row.control_id}
                              </span>
                            </Td>
                            <Td>
                              <StatusBadge
                                value={row.state}
                                label={t(FRESH_KEY[row.state] ?? "status.unknown")}
                                tone={FRESH_TONE[row.state]}
                                dot
                              />
                            </Td>
                            <Td>
                              {/* The basis is the backend's own explanation. A
                                  cadence row is labelled as a cadence, never as a
                                  stored expiry. */}
                              <span
                                className="text-[12px] text-dim"
                                title={t("auditor.fresh.basisNote")}
                              >
                                {BASIS_KEY[row.basis]
                                  ? t(BASIS_KEY[row.basis])
                                  : t("auditor.fresh.basis.reported", { basis: row.basis })}
                              </span>
                            </Td>
                            <Td align="end" edge="end" numeric>
                              {hasStoredExpiry(row.basis) && row.expires_at ? (
                                d(row.expires_at)
                              ) : (
                                <span
                                  className="text-mute"
                                  title={t("auditor.fresh.basisNote")}
                                >
                                  {t("auditor.fresh.none")}
                                </span>
                              )}
                            </Td>
                          </Tr>
                        ))}
                      </tbody>
                    </Table>
                    {(freshRowsRaw?.length ?? 0) > FRESHNESS_ROWS && (
                      <p className="mt-2 text-[10.5px] tabular-nums text-mute">
                        {t("auditor.fresh.showing", {
                          shown: n(FRESHNESS_ROWS),
                          total: n((freshRowsRaw?.length ?? 0)),
                        })}
                      </p>
                    )}
                    <p className="mt-2 text-[10.5px] leading-relaxed text-mute">
                      {t("auditor.fresh.basisNote")}
                    </p>
                  </>
                )}
              </>
            )}
          </div>
        </section>

        {/* ── panel 2: PBC register ───────────────────────────────────────── */}
        <section className="mb-5" aria-labelledby="pbc-heading">
          <div className="card">
            <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0">
                <h2 id="pbc-heading" className="h2">
                  {t("auditor.pbc.title")}
                </h2>
                <p className="mt-1 max-w-2xl text-[11.5px] leading-relaxed text-mute">
                  {t("auditor.pbc.hint")}
                </p>
              </div>
              <button
                type="button"
                onClick={() => { resetNewForm(); setNewOpen(true); }}
                className="btn btn-primary"
              >
                <IconPlus size={14} />
                <span>{t("auditor.pbc.new")}</span>
              </button>
            </div>

            {/* filters */}
            <div className="mb-3 flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setStatusFilter("")}
                aria-pressed={statusFilter === ""}
                className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
                  statusFilter === ""
                    ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                    : "border-line text-dim hover:text-[var(--text)]"
                }`}
              >
                {t("auditor.pbc.filter.status")}
              </button>
              {PBC_STATUSES.map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setStatusFilter(s)}
                  aria-pressed={statusFilter === s}
                  className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
                    statusFilter === s
                      ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                      : "border-line text-dim hover:text-[var(--text)]"
                  }`}
                >
                  {t(PBC_KEY[s])}
                </button>
              ))}

              <div className="ms-auto flex flex-wrap items-center gap-2">
                <label className="sr-only" htmlFor="pbc-framework-filter">
                  {t("auditor.pbc.col.framework")}
                </label>
                <select
                  id="pbc-framework-filter"
                  className="input h-8 max-w-[16rem] py-0 text-[12px]"
                  value={frameworkFilter}
                  onChange={(e) => setFrameworkFilter(e.target.value)}
                >
                  <option value="">{t("auditor.pbc.filter.framework")}</option>
                  {frameworkOptions.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.name}
                    </option>
                  ))}
                </select>
                {filtersActive && (
                  <button
                    type="button"
                    onClick={() => { setStatusFilter(""); setFrameworkFilter(""); }}
                    className="btn btn-ghost h-8 px-2 text-[12px]"
                  >
                    {t("auditor.pbc.filter.reset")}
                  </button>
                )}
              </div>
            </div>

            {pbcState === "failed" ? (
              <div role="alert" className="rounded-[10px] border border-bad-soft bg-bad-soft px-3.5 py-2.5">
                <p className="flex items-start gap-2 text-[12.5px] leading-relaxed text-bad">
                  <IconAlert size={14} className="mt-0.5 shrink-0" />
                  <span>{pbcError || t("auditor.pbc.loadFailed")}</span>
                </p>
                <button type="button" onClick={() => void loadPbc()} className="btn btn-ghost mt-2.5">
                  {t("common.retry")}
                </button>
              </div>
            ) : pbcState === "loading" ? (
              <div className="space-y-2" aria-hidden="true">
                {Array.from({ length: 5 }).map((_, i) => (
                  <div key={i} className="shimmer h-9 w-full rounded" />
                ))}
              </div>
            ) : (
              <>
                <Table frame="flush" label={t("auditor.pbc.title")} minWidth="900px">
                  <THead>
                    <tr>
                      <Th edge="start">{t("auditor.pbc.col.control")}</Th>
                      <Th>{t("auditor.pbc.col.framework")}</Th>
                      <Th>{t("auditor.pbc.col.request")}</Th>
                      <Th>{t("auditor.pbc.col.assignee")}</Th>
                      <Th>{t("auditor.pbc.col.status")}</Th>
                      <Th align="end">{t("auditor.pbc.col.due")}</Th>
                      <Th
                        align="end"
                        edge="end"
                        sort={sortDir}
                        onSort={() => setSortDir(sortDir === "desc" ? "asc" : "desc")}
                        srLabel={t("auditor.pbc.col.updated")}
                      >
                        {t("auditor.pbc.col.updated")}
                      </Th>
                    </tr>
                  </THead>
                  <tbody>
                    {pageRows.length === 0 ? (
                      <TableEmpty colSpan={7}>
                        <Empty
                          compact
                          icon={<IconClipboard size={18} />}
                          title={
                            filtersActive
                              ? t("auditor.pbc.emptyFiltered.title")
                              : t("auditor.pbc.empty.title")
                          }
                          body={
                            filtersActive
                              ? t("auditor.pbc.emptyFiltered.body")
                              : t("auditor.pbc.empty.body")
                          }
                          action={
                            filtersActive ? (
                              <button
                                type="button"
                                onClick={() => { setStatusFilter(""); setFrameworkFilter(""); }}
                                className="btn btn-ghost"
                              >
                                {t("auditor.pbc.filter.reset")}
                              </button>
                            ) : (
                              <button
                                type="button"
                                onClick={() => { resetNewForm(); setNewOpen(true); }}
                                className="btn btn-primary"
                              >
                                <IconPlus size={14} />
                                <span>{t("auditor.pbc.new")}</span>
                              </button>
                            )
                          }
                        />
                      </TableEmpty>
                    ) : (
                      pageRows.map((row) => (
                        <Tr
                          key={row.id}
                          interactive
                          onClick={() => void openDetail(row)}
                          className={selected?.id === row.id ? "bg-[var(--tint-4)]" : ""}
                        >
                          <Td edge="start">
                            <span className="font-mono text-[11.5px] tabular-nums text-[var(--text)]">
                              {row.control_id}
                            </span>
                          </Td>
                          <Td>
                            <span className="text-[12px] text-dim" title={row.framework_id}>
                              {frameworkName(row.framework_id)}
                            </span>
                          </Td>
                          <Td>
                            <span className="line-clamp-2 max-w-[22rem] text-[12.5px] text-[var(--text)]">
                              {row.title}
                            </span>
                          </Td>
                          <Td>
                            {row.assignee_user_id ? (
                              <span className="font-mono text-[11px] text-dim">
                                {row.assignee_user_id.slice(0, 8)}
                              </span>
                            ) : (
                              <span className="text-[11.5px] text-mute">
                                {t("auditor.pbc.unassigned")}
                              </span>
                            )}
                          </Td>
                          <Td>
                            <StatusBadge
                              value={row.status}
                              label={t(PBC_KEY[row.status] ?? "status.unknown")}
                              tone={PBC_TONE[row.status]}
                              dot
                            />
                          </Td>
                          <Td align="end" numeric>
                            {row.due_at ? (
                              d(row.due_at)
                            ) : (
                              <span className="text-mute">{t("auditor.detail.noDue")}</span>
                            )}
                          </Td>
                          <Td align="end" edge="end" numeric>
                            {row.updated_at ? d(row.updated_at) : t("auditor.fresh.none")}
                          </Td>
                        </Tr>
                      ))
                    )}
                  </tbody>
                </Table>

                <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-mute">
                  <span className="tabular-nums">
                    {sorted.length === 1
                      ? t("auditor.pbc.countOne")
                      : t("auditor.pbc.count", { count: n(sorted.length) })}
                  </span>
                  {pageCount > 1 && (
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setPage(Math.max(0, page - 1))}
                        disabled={page === 0}
                        className="btn btn-ghost h-7 px-2 text-[11.5px]"
                      >
                        {t("common.previous")}
                      </button>
                      <span className="tabular-nums">
                        {t("common.showing", {
                          shown: n(Math.min(sorted.length, (page + 1) * PAGE_SIZE)),
                          total: n(sorted.length),
                        })}
                      </span>
                      <button
                        type="button"
                        onClick={() => setPage(Math.min(pageCount - 1, page + 1))}
                        disabled={page >= pageCount - 1}
                        className="btn btn-ghost h-7 px-2 text-[11.5px]"
                      >
                        {t("common.next")}
                      </button>
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </section>

        {/* ── panel 3: remediation candidates ─────────────────────────────── */}
        <section aria-labelledby="rem-heading">
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="card">
              <div className="mb-1 flex items-center justify-between gap-2">
                <h2 id="rem-heading" className="h2 flex items-center gap-1.5">
                  <IconShieldAlert size={14} className="text-mute" />
                  {t("auditor.rem.checks")}
                </h2>
                {remediation && (
                  <span className="font-mono text-[11px] tabular-nums text-mute">
                    {n(remediation.failing_checks.length)}
                  </span>
                )}
              </div>
              <p className="mb-3 text-[11.5px] leading-relaxed text-mute">
                {t("auditor.rem.hint")}
              </p>

              {remState === "failed" ? (
                <div role="alert">
                  <p className="text-[12px] leading-relaxed text-bad">
                    {remError || t("auditor.rem.loadFailed")}
                  </p>
                  <button type="button" onClick={() => void loadRemediation()} className="btn btn-ghost mt-2">
                    {t("common.retry")}
                  </button>
                </div>
              ) : remState === "loading" ? (
                <div className="space-y-2" aria-hidden="true">
                  {Array.from({ length: 3 }).map((_, i) => (
                    <div key={i} className="shimmer h-11 w-full rounded" />
                  ))}
                </div>
              ) : remediation && remediation.failing_checks.length === 0 ? (
                <Empty compact icon={<IconCheck size={18} />} title={t("auditor.rem.empty")} />
              ) : (
                <ul className="space-y-2">
                  {(remediation?.failing_checks ?? []).map((item: RemediationCandidate, i) => {
                    const sourceId = String(item.source_ref || item.candidate_id || `check-${i}`);
                    const title = String(item.title || item.source_ref || t("auditor.rem.unnamed"));
                    const key = `check:${sourceId}`;
                    return (
                      <li
                        key={key}
                        className="flex flex-wrap items-start justify-between gap-2 rounded-[9px] border border-line-soft bg-tint-1 px-3 py-2"
                      >
                        <div className="min-w-0 flex-1">
                          <p className="truncate text-[12.5px] font-medium text-[var(--text)]">
                            {title}
                          </p>
                          <p className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10.5px] text-mute">
                            <span className="font-mono">{sourceId}</span>
                            {item.severity && (
                              <StatusBadge value={String(item.severity)} />
                            )}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            void createTask("check", sourceId, title, key)
                          }
                          disabled={creatingKey === key}
                          className="btn btn-ghost h-7 shrink-0 px-2 text-[11.5px]"
                        >
                          {creatingKey === key
                            ? t("auditor.rem.creating")
                            : t("auditor.rem.create")}
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <div className="card">
              <div className="mb-1 flex items-center justify-between gap-2">
                <h3 className="h2 flex items-center gap-1.5">
                  <IconHash size={14} className="text-mute" />
                  {t("auditor.rem.kev")}
                </h3>
                {remediation && (
                  <span className="font-mono text-[11px] tabular-nums text-mute">
                    {n(remediation.kev_exposures.length)}
                  </span>
                )}
              </div>
              <p className="mb-3 text-[11.5px] leading-relaxed text-mute">
                {t("auditor.rem.hint")}
              </p>

              {remState === "failed" ? (
                <p className="text-[12px] leading-relaxed text-bad">
                  {remError || t("auditor.rem.loadFailed")}
                </p>
              ) : remState === "loading" ? (
                <div className="space-y-2" aria-hidden="true">
                  {Array.from({ length: 3 }).map((_, i) => (
                    <div key={i} className="shimmer h-11 w-full rounded" />
                  ))}
                </div>
              ) : remediation && remediation.kev_exposures.length === 0 ? (
                <Empty compact icon={<IconCheck size={18} />} title={t("auditor.rem.empty")} />
              ) : (
                <ul className="space-y-2">
                  {(remediation?.kev_exposures ?? []).map((row: RemediationCandidate, i) => {
                    const sourceId = String(row.source_ref || row.candidate_id || `exposure-${i}`);
                    const title = String(row.title || sourceId);
                    const key = `kev:${sourceId}`;
                    return (
                      <li
                        key={key}
                        className="flex flex-wrap items-start justify-between gap-2 rounded-[9px] border border-line-soft bg-tint-1 px-3 py-2"
                      >
                        <div className="min-w-0 flex-1">
                          <p className="truncate font-mono text-[12px] text-[var(--text)]">
                            {sourceId}
                          </p>
                          <p className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10.5px] text-mute">
                            {row.asset && (
                              <span className="truncate font-mono">{String(row.asset)}</span>
                            )}
                            {row.severity && <StatusBadge value={String(row.severity)} />}
                            {typeof row.cvss_score === "number" && (
                              <span className="font-mono tabular-nums">
                                {row.cvss_score.toFixed(1)}
                              </span>
                            )}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => void createTask("kev", sourceId, title, key)}
                          disabled={creatingKey === key}
                          className="btn btn-ghost h-7 shrink-0 px-2 text-[11.5px]"
                        >
                          {creatingKey === key
                            ? t("auditor.rem.creating")
                            : t("auditor.rem.create")}
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* ── detail drawer ─────────────────────────────────────────────────── */}
      <Drawer
        open={Boolean(selected)}
        onClose={closeDetail}
        title={selected?.title || t("auditor.detail.eyebrow")}
        eyebrow={t("auditor.detail.eyebrow")}
        width="600px"
        status={
          selected ? (
            <>
              <StatusBadge
                value={selected.status}
                label={t(PBC_KEY[selected.status] ?? "status.unknown")}
                tone={PBC_TONE[selected.status]}
                dot
              />
              <span className="font-mono text-[11px] tabular-nums text-mute">
                {selected.control_id}
              </span>
            </>
          ) : undefined
        }
        footer={
          selected ? (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() =>
                  void patchRequest(
                    selected,
                    { review_notes: notesDraft },
                    t("auditor.detail.notesSaved"),
                  )
                }
                disabled={detailBusy || notesDraft === (selected.review_notes || "")}
              >
                {detailBusy ? t("common.saving") : t("auditor.detail.saveNotes")}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={closeDetail}
              >
                {t("auditor.detail.close")}
              </button>
            </div>
          ) : undefined
        }
      >
        {selected && (
          <div className="space-y-4">
            {detailError && (
              <p role="alert" className="rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2 text-[12px] text-bad">
                {detailError}
              </p>
            )}

            <section>
              <h3 className="panel-title mb-1">{t("auditor.detail.description")}</h3>
              <p className="whitespace-pre-line text-[12.5px] leading-relaxed text-dim">
                {selected.description || t("auditor.detail.noDescription")}
              </p>
            </section>

            <section className="grid grid-cols-2 gap-3">
              <div>
                <div className="panel-title">{t("auditor.pbc.col.framework")}</div>
                <p className="mt-1 text-[12px] text-dim">
                  {frameworkName(selected.framework_id)}
                </p>
              </div>
              <div>
                <div className="panel-title">{t("auditor.pbc.col.assignee")}</div>
                <p className="mt-1 font-mono text-[11.5px] text-dim">
                  {selected.assignee_user_id || t("auditor.pbc.unassigned")}
                </p>
              </div>
              <div>
                <div className="panel-title">{t("auditor.pbc.col.due")}</div>
                <p className="mt-1 text-[12px] text-dim">
                  {selected.due_at ? d(selected.due_at) : t("auditor.detail.noDue")}
                </p>
              </div>
              <div>
                <div className="panel-title">{t("auditor.pbc.col.updated")}</div>
                <p className="mt-1 text-[12px] tabular-nums text-dim">
                  {selected.updated_at ? d(selected.updated_at) : t("auditor.fresh.none")}
                </p>
              </div>
            </section>

            <section>
              <h3 className="panel-title mb-1.5">{t("auditor.detail.setStatus")}</h3>
              <div className="flex flex-wrap gap-1.5">
                {PBC_STATUSES.map((s) => (
                  <button
                    key={s}
                    type="button"
                    aria-pressed={selected.status === s}
                    disabled={detailBusy || selected.status === s}
                    onClick={() =>
                      void patchRequest(
                        selected,
                        { status: s },
                        t("auditor.detail.statusUpdated", { status: t(PBC_KEY[s]) }),
                      )
                    }
                    className={`rounded-full border px-3 py-1.5 text-[12px] transition disabled:opacity-100 ${
                      selected.status === s
                        ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                        : "border-line text-dim hover:text-[var(--text)]"
                    }`}
                  >
                    {t(PBC_KEY[s])}
                  </button>
                ))}
              </div>
            </section>

            <section>
              <label className="label" htmlFor="pbc-notes">
                {t("auditor.detail.notes")}
              </label>
              <textarea
                id="pbc-notes"
                className="input min-h-[96px] resize-y text-[12.5px]"
                value={notesDraft}
                onChange={(e) => setNotesDraft(e.target.value)}
                placeholder={t("auditor.detail.notesPlaceholder")}
              />
            </section>

            <section>
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <h3 className="panel-title">{t("auditor.detail.evidence")}</h3>
                {detailEvidenceState === "ready" && (
                  <span className="font-mono text-[11px] tabular-nums text-mute">
                    {detailEvidence && detailEvidence.length === 1
                      ? t("auditor.detail.evidenceOne")
                      : t("auditor.detail.evidenceCount", {
                          count: n(detailEvidence?.length ?? 0),
                        })}
                  </span>
                )}
              </div>

              {detailEvidenceState === "loading" ? (
                <div className="space-y-2" aria-hidden="true">
                  {Array.from({ length: 2 }).map((_, i) => (
                    <div key={i} className="shimmer h-12 w-full rounded" />
                  ))}
                </div>
              ) : detailEvidenceState === "failed" ? (
                <p className="rounded-[9px] border border-warn-soft bg-warn-soft px-3 py-2 text-[11.5px] leading-relaxed text-warn">
                  {detailEvidenceError || t("auditor.detail.evidenceFailed")}
                </p>
              ) : !detailEvidence || detailEvidence.length === 0 ? (
                <p className="rounded-[9px] border border-line bg-[var(--bg-soft)] px-3 py-2.5 text-[11.5px] leading-relaxed text-mute">
                  {t("auditor.detail.evidenceEmpty")}
                </p>
              ) : (
                <ul className="space-y-1.5">
                  {detailEvidence.map((ev) => (
                    <li
                      key={ev.id}
                      className="rounded-[9px] border border-line-soft bg-tint-1 px-3 py-2"
                    >
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <span className="text-[12.5px] font-medium text-[var(--text)]">
                          {ev.summary}
                        </span>
                        <span className="pill border-line bg-tint-4 text-[10px] text-dim">
                          {ev.kind}
                        </span>
                      </div>
                      <div className="mt-0.5 flex flex-wrap gap-x-3 gap-y-0.5 text-[10.5px] text-mute">
                        {ev.source && <span className="truncate">{ev.source}</span>}
                        <span className="font-mono">{ev.control_id}</span>
                        {ev.collected_at && <span className="tabular-nums">{d(ev.collected_at)}</span>}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        )}
      </Drawer>

      {/* ── new-request dialog ────────────────────────────────────────────── */}
      <Modal
        open={newOpen}
        onClose={closeNew}
        title={t("auditor.new.title")}
        width="560px"
        initialFocusRef={newNameRef}
        footer={
          <>
            <button
              type="submit"
              form="pbc-new-form"
              className="btn btn-primary"
              disabled={newBusy}
            >
              {newBusy ? t("auditor.new.submitting") : t("auditor.new.submit")}
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={closeNew}
            >
              {t("common.cancel")}
            </button>
            {newError && (
              <span role="alert" className="text-[11.5px] text-bad">
                {newError}
              </span>
            )}
          </>
        }
      >
        <form id="pbc-new-form" onSubmit={submitNew} className="space-y-3">
          <p className="text-[11.5px] leading-relaxed text-mute">{t("auditor.new.hint")}</p>

          <div>
            <label className="label" htmlFor="pbc-framework">
              {t("auditor.new.framework")}
            </label>
            <select
              id="pbc-framework"
              className="input"
              value={newFramework}
              onChange={(e) => { setNewFramework(e.target.value); setNewControl(""); }}
            >
              <option value="">{t("auditor.new.frameworkPlaceholder")}</option>
              {frameworks.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="label" htmlFor="pbc-control">
              {t("auditor.new.control")}
            </label>
            <select
              id="pbc-control"
              className="input"
              value={newControl}
              onChange={(e) => setNewControl(e.target.value)}
              disabled={!newFramework || controlsState === "loading"}
            >
              <option value="">
                {controlsState === "loading"
                  ? t("auditor.new.controlLoading")
                  : t("auditor.new.controlPlaceholder")}
              </option>
              {controls.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.ref ? `${c.ref} — ${c.title}` : c.title}
                </option>
              ))}
            </select>
            {newFramework && controlsState === "ready" && controls.length === 0 && (
              <p className="mt-1 text-[10.5px] text-mute">{t("auditor.new.controlEmpty")}</p>
            )}
          </div>

          <div>
            <label className="label" htmlFor="pbc-new-title">
              {t("auditor.new.titleLabel")}
            </label>
            <input
              id="pbc-new-title"
              ref={newNameRef}
              className="input"
              value={newTitle}
              maxLength={200}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder={t("auditor.new.titlePlaceholder")}
              required
              minLength={3}
            />
          </div>

          <div>
            <label className="label" htmlFor="pbc-new-description">
              {t("auditor.new.description")}{" "}
              <span className="text-mute">({t("common.optional")})</span>
            </label>
            <textarea
              id="pbc-new-description"
              className="input min-h-[78px] resize-y text-[12.5px]"
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              placeholder={t("auditor.new.descriptionPlaceholder")}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="label" htmlFor="pbc-new-assignee">
                {t("auditor.new.assignee")}{" "}
                <span className="text-mute">({t("common.optional")})</span>
              </label>
              <input
                id="pbc-new-assignee"
                className="input font-mono text-[12px]"
                value={newAssignee}
                onChange={(e) => setNewAssignee(e.target.value)}
              />
              <p className="mt-1 text-[10.5px] leading-relaxed text-mute">
                {t("auditor.new.assigneeHint")}
              </p>
            </div>
            <div>
              <label className="label" htmlFor="pbc-new-due">
                {t("auditor.new.due")}{" "}
                <span className="text-mute">({t("common.optional")})</span>
              </label>
              <input
                id="pbc-new-due"
                type="date"
                className="input tabular-nums"
                value={newDue}
                onChange={(e) => setNewDue(e.target.value)}
              />
            </div>
          </div>
        </form>
      </Modal>
    </AppShell>
  );
}
