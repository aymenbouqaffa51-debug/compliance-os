"use client";

/**
 * Inbound customer questionnaire campaigns.
 *
 * WHAT THIS PAGE HAS TO PROVE
 * A buyer sends a spreadsheet of questions. The claim this product makes is not
 * "we wrote you a paragraph" but "every answer rests on a control this workspace
 * can evidence". Those are different claims, so the page shows two numbers side
 * by side and never lets one stand in for the other:
 *
 *     answered %  — the question is closed (answered or marked N/A)
 *     backed %    — the answer cites a control that has evidence recorded
 *
 * A campaign at 100 % answered and 20 % backed is finished in the wrong sense.
 * The two-layer coverage bar is what makes the gap visible at a glance, and the
 * "answered in prose only" list is what makes it actionable.
 *
 * THREE WAYS IN, ALL KEPT
 * 1. **Suggested Draft (Evidence-Matched)** — upload the buyer's .csv/.xlsx/.txt;
 *    the backend drafts an answer per question from live control state and returns
 *    it for review. It is DETERMINISTIC (keyword match to framework controls, then
 *    the control's recorded state) -- no language model is invoked on this path, so
 *    neither the UI nor these comments may call it "AI". The file is parsed and discarded, which the copy states, because
 *    warehousing a customer's document is a processing decision.
 * 2. **Create a campaign and paste** — one question per line; a leading control
 *    reference such as `A.5.15` is detected and linked.
 * 3. **Export** — Markdown or CSV of the finished questionnaire, via the
 *    authenticated download so the token is never in a URL.
 *
 * All copy is from lib/messages/governance.ts (`questionnaires.*`) and the shared
 * `common.*` / `status.*` keys; API enum values (`in_progress`, `answered`) stay
 * as data and are mapped to words at the render site.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { StatusBadge, type Tone } from "@/components/ui/DataTable";
import { useToast } from "@/components/ui/Toast";
import { Metric } from "@/components/ui/Metric";
import { useI18n } from "@/lib/locale";
import { api, apiClient, ApiError, download, getSelectedClient, questionnaireApi, type AnswerStatus, type ClientRow, type QuestionAnswer, type QuestionnaireCoverage, type QuestionnaireDetail, type QuestionnaireRow, type SynthesisResult } from "@/lib/api";
import {
  IconArrowUpRight,
  IconCheck,
  IconChevron,
  IconClipboard,
  IconDownload,
  IconExternal,
  IconRefresh,
  IconSparkles,
} from "@/components/ui/Icons";

/* ────────────────────────────────────────────────────────────── local types */

type UploadResult = {
  id: string;
  name: string;
  source_file: string;
  total_questions: number;
  counts: Record<string, number>;
  file_sha256: string;
  status: string;
  created_at: string;
};

const ANSWER_STATUSES: AnswerStatus[] = ["unanswered", "draft", "answered", "na"];

const ANSWER_STATUS_KEY: Record<string, string> = {
  unanswered: "questionnaires.status.unanswered",
  draft: "questionnaires.status.draft",
  answered: "questionnaires.status.answered",
  na: "questionnaires.status.na",
};

const CAMPAIGN_STATUS_KEY: Record<string, string> = {
  draft: "questionnaires.campaign.draft",
  in_progress: "questionnaires.campaign.inProgress",
  submitted: "questionnaires.campaign.submitted",
};

/**
 * Campaign and answer status -> shared badge tone.
 *
 * The colour decisions are unchanged (submitted/answered ok, in_progress/draft
 * warn, na neutral, unanswered muted); only the pill geometry is now the one used
 * by every other register.
 */
const CAMPAIGN_TONE: Record<string, Tone> = {
  submitted: "ok",
  in_progress: "warn",
  draft: "neutral",
};

const ANSWER_TONE: Record<string, Tone> = {
  answered: "ok",
  draft: "warn",
  na: "neutral",
  unanswered: "muted",
};

/**
 * Two-layer coverage bar.
 *
 * Outer track = questions closed. Inner solid = answers resting on evidenced
 * controls. One bar, two facts, and the visible gap between them is the whole
 * point: it is the difference between "answered" and "defensible".
 */
function CoverageBar({
  answeredPct,
  backedPct,
  labels,
  compact = false,
}: {
  answeredPct: number;
  backedPct: number;
  labels: { answered: string; backed: string };
  compact?: boolean;
}) {
  return (
    <div>
      <div className="track relative" aria-hidden="true">
        <span
          style={{
            width: `${Math.max(Math.min(answeredPct, 100), answeredPct > 0 ? 1.5 : 0)}%`,
            background: "var(--warn)",
            opacity: 0.55,
          }}
        />
        <span
          className="absolute inset-y-0 start-0"
          style={{
            width: `${Math.max(Math.min(backedPct, 100), backedPct > 0 ? 1.5 : 0)}%`,
            background: "var(--ok)",
          }}
        />
      </div>
      {!compact && (
        <div className="mt-1.5 flex justify-between text-[10.5px] tabular-nums">
          <span className="text-warn">
            {answeredPct.toFixed(0)}% {labels.answered}
          </span>
          <span className="text-dim">
            {backedPct.toFixed(0)}% {labels.backed}
          </span>
        </div>
      )}
    </div>
  );
}

export default function QuestionnairesPage() {
  const { t, d } = useI18n();

  const [clients, setClients] = useState<ClientRow[]>([]);
  const [clientId, setClientId] = useState("");
  const [rows, setRows] = useState<QuestionnaireRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const toast = useToast();

  const [selected, setSelected] = useState<string>("");
  const [detail, setDetail] = useState<QuestionnaireDetail | null>(null);
  const [coverage, setCoverage] = useState<QuestionnaireCoverage | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");



  const [busy, setBusy] = useState("");

  /* WS5: AI knowledge-base toggle. Off by default — the deterministic path stays the
   * zero-network default, and a workspace with no provider configured simply sees it
   * disabled rather than getting an error on click. */
  const [aiToggled, setAiToggled] = useState(false);
  const [aiAvailable, setAiAvailable] = useState(false);
  const [aiProbe, setAiProbe] = useState("");
  const [synthResult, setSynthResult] = useState<SynthesisResult["result"]>(null);
  const [aiResult, setAiResult] = useState<UploadResult | null>(null);
  const [aiBusy, setAiBusy] = useState(false);
  const [synthBusy, setSynthBusy] = useState(false);

  /* Probe availability by asking for a deterministic synthesis (no model call): the
   * response reports `ai_available`, which is the honest way to enable the toggle. */
  useEffect(() => {
    if (!clientId || !selected) return;
    let cancelled = false;
    void (async () => {
      try {
        const r = await questionnaireApi.synthesize(clientId, selected, "availability probe", false);
        if (!cancelled) {
          setAiAvailable(Boolean(r.ai_available));
          setAiProbe("done");
        }
      } catch {
        if (!cancelled) {
          setAiAvailable(false);
          setAiProbe("done");
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [clientId, selected]);


  /* list filter */
  const [statusFilter, setStatusFilter] = useState<"" | "draft" | "in_progress" | "submitted">("");

  /* create form */
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState("");
  const [newCustomer, setNewCustomer] = useState("");
  const [newDue, setNewDue] = useState("");
  const [newHint, setNewHint] = useState("");

  /* import form */
  const [importing, setImporting] = useState(false);
  const [pasteText, setPasteText] = useState("");

  /* Suggested Draft (evidence-matched, deterministic) */
  const [aiOpen, setAiOpen] = useState(false);
  const [aiFile, setAiFile] = useState<File | null>(null);
  const [aiError, setAiError] = useState("");
  const fileInput = useRef<HTMLInputElement | null>(null);

  /* per-answer editing */
  const [editing, setEditing] = useState<string>("");
  const [editText, setEditText] = useState("");
  const [editControls, setEditControls] = useState("");
  const [editStatus, setEditStatus] = useState<AnswerStatus>("answered");
  const [editError, setEditError] = useState("");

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
        if (e instanceof ApiError && e.status === 401) setError(t("questionnaires.error.session"));
      });
  }, [t]);

  const loadList = useCallback(async () => {
    if (!clientId) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const list = await questionnaireApi.list(clientId);
      setRows(list);
      // Keep the current selection if it still exists; otherwise open the most
      // urgent campaign, which is what somebody actually came here to finish.
      setSelected((prev) => {
        if (prev && list.some((r) => r.id === prev)) return prev;
        const open = list.filter((r) => r.status !== "submitted");
        const pool = open.length ? open : list;
        return pool[0]?.id || "";
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : t("questionnaires.error.load"));
    } finally {
      setLoading(false);
    }
  }, [clientId, t]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  const loadDetail = useCallback(
    async (id: string) => {
      if (!clientId || !id) return;
      setDetailLoading(true);
      setDetailError("");
      try {
        const [det, cov] = await Promise.all([
          questionnaireApi.get(clientId, id),
          questionnaireApi.coverage(clientId, id),
        ]);
        setDetail(det);
        setCoverage(cov);
      } catch (e) {
        setDetail(null);
        setCoverage(null);
        setDetailError(e instanceof Error ? e.message : t("questionnaires.error.detail"));
      } finally {
        setDetailLoading(false);
      }
    },
    [clientId, t],
  );

  useEffect(() => {
    if (selected) void loadDetail(selected);
    else {
      setDetail(null);
      setCoverage(null);
    }
  }, [selected, loadDetail]);

  /* ───────────────────────────────────────────────────────────── mutations */

  async function create() {
    if (!clientId || newName.trim().length < 2) return;
    setBusy("create");
    setError("");
    try {
      const created = await questionnaireApi.create(clientId, {
        name: newName.trim(),
        customer: newCustomer.trim(),
        due_date: newDue,
        framework_hint: newHint,
        status: "draft",
      });
      setCreating(false);
      setNewName("");
      setNewCustomer("");
      setNewDue("");
      setNewHint("");
      toast.success(t("questionnaires.notice.created", { name: created.name }));
      await loadList();
      setSelected(created.id);
      setImporting(true); // the next thing anyone does is add the questions
    } catch (e) {
      setError(e instanceof Error ? e.message : t("questionnaires.error.create"));
    } finally {
      setBusy("");
    }
  }

  async function importQuestions() {
    if (!clientId || !selected || !pasteText.trim()) return;
    setBusy("import");
    setDetailError("");
    try {
      // One question per line. A leading control reference — "A.5.15 Do you…" —
      // is pulled out and attached, so pasting a spreadsheet column that already
      // carries references produces linked answers immediately.
      const lines = pasteText
        .split("\n")
        .map((l) => l.trim())
        .filter((l) => l.length > 2);
      const questions = lines.map((line) => {
        const m = line.match(/^\[?([A-Z]{0,4}[.\-]?\d[\w.\-]*)\]?[\s:|\t]+(.+)$/);
        if (m) return { question: m[2].trim(), control_refs: [m[1]] };
        return { question: line, control_refs: [] as string[] };
      });
      const out = await questionnaireApi.importAnswers(clientId, selected, questions);
      setPasteText("");
      setImporting(false);
      toast.success(t("questionnaires.notice.imported", { count: out.imported }));
      await loadList();
      await loadDetail(selected);
    } catch (e) {
      setDetailError(e instanceof Error ? e.message : t("questionnaires.error.import"));
    } finally {
      setBusy("");
    }
  }

  /**
   * Suggested Draft: upload the buyer's file; the backend drafts from control state.
   *
   * Multipart, because the endpoint is `UploadFile`. The auth header comes from
   * the same token store the rest of the app uses, so this is not a second
   * authentication path. The returned draft is shown *before* anything is
   * trusted: the operator reviews confidence per question and opens the campaign.
   */
  async function aiUpload() {
    if (!clientId || !aiFile) {
      setAiError(t("questionnaires.ai.needFile"));
      return;
    }
    setAiBusy(true);
    setAiError("");
    setAiResult(null);
    try {
      const form = new FormData();
      form.append("file", aiFile);
      form.append("name", aiFile.name.replace(/\.[^.]+$/, ""));
      // Plain fetch rather than the JSON `api()` helper: this is multipart, so the body must
      // stay FormData and Content-Type must be left to the browser (setting it by hand drops
      // the boundary).
      //
      // Auth is the httpOnly cookie, exactly like `api()`. POST therefore needs the CSRF
      // header too -- omitting it would make every upload fail with 403, because the server
      // requires the signal on any cookie-authenticated state-changing request.
      const res = await fetch(`/api/clients/${clientId}/questionnaires/upload`, {
        method: "POST",
        credentials: "include",
        headers: { "X-Requested-With": "XMLHttpRequest" },
        body: form,
      });
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
          const body = (await res.json()) as { detail?: string };
          if (body?.detail) detail = body.detail;
        } catch {
          /* non-JSON error body: keep the status line */
        }
        throw new ApiError(res.status, detail);
      }
      const out = (await res.json()) as UploadResult;
      setAiResult(out);
      await loadList();
      setSelected(out.id);
    } catch (e) {
      setAiError(e instanceof Error ? e.message : t("questionnaires.error.upload"));
    } finally {
      setAiBusy(false);
    }
  }

  function startEdit(a: QuestionAnswer) {
    setEditing(a.id);
    setEditText(a.answer_md);
    setEditControls(a.control_refs.join(", "));
    setEditStatus(a.status === "unanswered" ? "answered" : a.status);
    setEditError("");
  }

  async function saveAnswer(a: QuestionAnswer) {
    if (!clientId || !selected) return;
    setBusy(a.id);
    setEditError("");
    try {
      const refs = editControls
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      await questionnaireApi.patchAnswer(clientId, selected, a.id, {
        answer_md: editText,
        status: editStatus,
        control_refs: refs,
      });
      setEditing("");
      await loadDetail(selected);
      await loadList();
    } catch (e) {
      // The API's message names the rule that was hit; show it inline.
      setEditError(e instanceof Error ? e.message : t("questionnaires.error.answer"));
    } finally {
      setBusy("");
    }
  }

  async function quickStatus(a: QuestionAnswer, status: AnswerStatus) {
    if (!clientId || !selected) return;
    setBusy(a.id);
    setEditError("");
    try {
      await questionnaireApi.patchAnswer(clientId, selected, a.id, { status });
      await loadDetail(selected);
      await loadList();
    } catch (e) {
      setEditing(a.id);
      setEditError(e instanceof Error ? e.message : t("questionnaires.error.status"));
      setEditText(a.answer_md);
      setEditControls(a.control_refs.join(", "));
      setEditStatus(status);
    } finally {
      setBusy("");
    }
  }

  async function submit() {
    if (!clientId || !selected) return;
    setBusy("submit");
    setDetailError("");
    try {
      await questionnaireApi.patch(clientId, selected, { status: "submitted" });
      toast.success(t("questionnaires.notice.submitted"));
      await loadList();
      await loadDetail(selected);
    } catch (e) {
      // Submitting is a statement to a customer; when the API refuses, say why.
      setDetailError(e instanceof Error ? e.message : t("questionnaires.error.submit"));
    } finally {
      setBusy("");
    }
  }

  async function reopen() {
    if (!clientId || !selected) return;
    setBusy("submit");
    setDetailError("");
    try {
      await questionnaireApi.patch(clientId, selected, { status: "in_progress" });
      toast.success(t("questionnaires.notice.reopened"));
      await loadList();
      await loadDetail(selected);
    } catch (e) {
      setDetailError(e instanceof Error ? e.message : t("questionnaires.error.reopen"));
    } finally {
      setBusy("");
    }
  }

  /** Export through the authenticated download so the token stays in a header. */
  async function exportAs(fmt: "md" | "csv") {
    if (!clientId || !detail) return;
    setBusy(fmt);
    setDetailError("");
    try {
      await download(
        `/api/clients/${clientId}/questionnaires/${detail.id}/export?fmt=${fmt}`,
        `questionnaire-${detail.id.slice(0, 8)}.${fmt}`,
      );
      toast.success(t("questionnaires.export.done"));
    } catch (e) {
      setDetailError(e instanceof Error ? e.message : t("questionnaires.error.export"));
    } finally {
      setBusy("");
    }
  }

  /* ───────────────────────────────────────────────────────── derived views */

  const totals = useMemo(() => {
    const open = rows.filter((r) => r.status !== "submitted").length;
    const questions = rows.reduce((s, r) => s + r.total_questions, 0);
    const backed = rows.reduce((s, r) => s + r.backed_by_evidence, 0);
    return { open, questions, backed };
  }, [rows]);

  const visible = useMemo(
    () => (statusFilter ? rows.filter((r) => r.status === statusFilter) : rows),
    [rows, statusFilter],
  );

  const frameworksForLinks =
    detail?.answers
      .flatMap((a) => a.controls.flatMap((c) => c.frameworks))
      .filter((v, i, arr) => arr.indexOf(v) === i) || [];

  const coverageLabels = {
    answered: t("questionnaires.answeredPct"),
    backed: t("questionnaires.backedPct"),
  };

  /* ────────────────────────────────────────────────────────────── render */

  if (!loading && clients.length === 0) {
    return (
      <AppShell>
        <div className="shell py-10">
          <Empty
            icon={<IconClipboard size={22} />}
            title={t("questionnaires.noClient.title")}
            body={t("questionnaires.noClient.body")}
          />
        </div>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <div className="shell py-7">
        {/* ── header ─────────────────────────────────────────────────── */}
        <header className="mb-6 flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <p className="eyebrow">{t("questionnaires.eyebrow")}</p>
            <h1 className="h1 mt-1.5">{t("questionnaires.title")}</h1>
            <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-dim">
              {t("questionnaires.lead")}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void loadList()}
              className="btn btn-ghost"
              disabled={loading}
              aria-label={t("common.refresh")}
            >
              <IconRefresh size={14} />
              <span>{t("common.refresh")}</span>
            </button>
            <button
              type="button"
              onClick={() => setAiOpen((v) => !v)}
              className="btn btn-ghost"
              aria-expanded={aiOpen}
            >
              <IconSparkles size={14} />
              <span>{t("questionnaires.ai.title")}</span>
            </button>
            <button
              type="button"
              onClick={() => setCreating((v) => !v)}
              className="btn btn-primary"
              aria-expanded={creating}
            >
              {t("questionnaires.new")}
            </button>
          </div>
        </header>

        {error && (
          <div className="card mb-4 border-bad-soft animate-in" role="alert">
            <p className="text-[12.5px] leading-relaxed text-bad">{error}</p>
            <button type="button" onClick={() => void loadList()} className="btn btn-ghost mt-2.5">
              {t("common.retry")}
            </button>
          </div>
        )}

        {/* ── KPI strip ──────────────────────────────────────────────── */}
        {loading ? (
          <div className="mb-5 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            {Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="metric">
                <div className="shimmer h-2.5 w-20 rounded" />
                <div className="shimmer mt-3 h-7 w-12 rounded" />
              </div>
            ))}
          </div>
        ) : (
          <div className="mb-5 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            <Metric
              label={t("questionnaires.kpi.total")}
              value={rows.length}
              hint={t("questionnaires.kpi.totalHint")}
            />
            <Metric
              label={t("questionnaires.kpi.open")}
              value={totals.open}
              tone={totals.open > 0 ? "warn" : "ok"}
              hint={t("questionnaires.kpi.openHint")}
            />
            <Metric
              label={t("questionnaires.kpi.questions")}
              value={totals.questions}
              hint={t("questionnaires.kpi.questionsHint")}
            />
            <Metric
              label={t("questionnaires.kpi.backed")}
              value={totals.backed}
              tone={totals.backed > 0 ? "ok" : "neutral"}
              hint={t("questionnaires.kpi.backedHint")}
            />
          </div>
        )}

        {/* ── Suggested Draft ────────────────────────────────────────────── */}
        {aiOpen && (
          <section className="card mb-5 animate-in" aria-labelledby="q-ai-title">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 id="q-ai-title" className="h2 flex items-center gap-2">
                  <IconSparkles size={15} className="text-[var(--accent-soft-text)]" />
                  {t("questionnaires.ai.title")}
                </h2>
                <p className="mt-1 max-w-2xl text-[12.5px] leading-relaxed text-mute">
                  {t("questionnaires.ai.body")}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setAiOpen(false)}
                className="btn btn-ghost shrink-0 px-2.5 py-1 text-[11.5px]"
              >
                {t("questionnaires.closeForm")}
              </button>
            </div>

            <div className="mt-3.5 flex flex-wrap items-center gap-2">
              <input
                ref={fileInput}
                type="file"
                accept=".csv,.xlsx,.xlsm,.txt"
                className="sr-only"
                id="q-ai-file"
                onChange={(e) => {
                  setAiFile(e.target.files?.[0] ?? null);
                  setAiError("");
                  setAiResult(null);
                }}
              />
              <label htmlFor="q-ai-file" className="btn btn-ghost cursor-pointer">
                {t("questionnaires.ai.choose")}
              </label>
              <span className="max-w-[240px] truncate text-[12px] text-dim">
                {aiFile ? aiFile.name : t("questionnaires.ai.file")}
              </span>
              <button
                type="button"
                onClick={() => void aiUpload()}
                className="btn btn-primary"
                disabled={aiBusy || !aiFile}
              >
                {aiBusy ? t("questionnaires.ai.uploading") : t("questionnaires.ai.upload")}
              </button>
            </div>

            {aiError && (
              <p className="mt-2.5 rounded-md border border-bad-soft bg-bad-soft px-2.5 py-2 text-[12px] leading-relaxed text-bad">
                {aiError}
              </p>
            )}

            {aiResult && (
              <div className="mt-3 rounded-[9px] border border-ok-soft bg-ok-soft px-3 py-2.5">
                <p className="text-[12.5px] leading-relaxed text-ok">
                  {t("questionnaires.ai.result", {
                    total: aiResult.total_questions,
                    high: aiResult.counts?.high ?? 0,
                    medium: aiResult.counts?.medium ?? 0,
                    low: aiResult.counts?.low ?? 0,
                    review: aiResult.counts?.needs_review ?? 0,
                  })}
                </p>
                <p className="mt-1 font-mono text-[10.5px] text-mute">
                  SHA-256 {aiResult.file_sha256?.slice(0, 24) || "—"}…
                </p>
              </div>
            )}

            <p className="mt-2.5 text-[11.5px] leading-relaxed text-mute">
              {t("questionnaires.ai.pasteInstead")}
            </p>
          </section>
        )}

        {/* ── create form ────────────────────────────────────────────── */}
        {creating && (
          <section className="card mb-5 animate-in" aria-labelledby="q-create-title">
            <h2 id="q-create-title" className="h2">
              {t("questionnaires.create.title")}
            </h2>
            <p className="mt-1 text-[12.5px] leading-relaxed text-mute">
              {t("questionnaires.create.subtitle")}
            </p>
            <div className="mt-4 grid gap-3 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <label className="label" htmlFor="nq-name">
                  {t("questionnaires.field.name")}
                </label>
                <input
                  id="nq-name"
                  className="input"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder={t("questionnaires.field.namePlaceholder")}
                />
              </div>
              <div>
                <label className="label" htmlFor="nq-customer">
                  {t("questionnaires.field.customer")}
                </label>
                <input
                  id="nq-customer"
                  className="input"
                  value={newCustomer}
                  onChange={(e) => setNewCustomer(e.target.value)}
                  placeholder={t("questionnaires.field.customerPlaceholder")}
                />
              </div>
              <div>
                <label className="label" htmlFor="nq-due">
                  {t("questionnaires.field.due")}
                </label>
                <input
                  id="nq-due"
                  type="date"
                  className="input"
                  value={newDue}
                  onChange={(e) => setNewDue(e.target.value)}
                />
              </div>
              <div className="sm:col-span-2">
                <label className="label" htmlFor="nq-hint">
                  {t("questionnaires.field.hint")}
                </label>
                <input
                  id="nq-hint"
                  className="input"
                  value={newHint}
                  onChange={(e) => setNewHint(e.target.value)}
                  placeholder={t("questionnaires.field.hintPlaceholder")}
                />
              </div>
            </div>
            <div className="mt-4 flex items-center gap-2">
              <button
                type="button"
                onClick={() => void create()}
                className="btn btn-primary"
                disabled={busy === "create" || newName.trim().length < 2}
              >
                {busy === "create"
                  ? t("questionnaires.create.creating")
                  : t("questionnaires.create.submit")}
              </button>
              <button type="button" onClick={() => setCreating(false)} className="btn btn-ghost">
                {t("common.cancel")}
              </button>
            </div>
          </section>
        )}

        {/* ── status filter ──────────────────────────────────────────── */}
        {rows.length > 0 && (
          <div
            className="mb-3 flex flex-wrap items-center gap-1.5"
            role="group"
            aria-label={t("common.filter")}
          >
            {(
              [
                { key: "" as const, label: t("common.all"), count: rows.length },
                {
                  key: "draft" as const,
                  label: t("questionnaires.campaign.draft"),
                  count: rows.filter((r) => r.status === "draft").length,
                },
                {
                  key: "in_progress" as const,
                  label: t("questionnaires.campaign.inProgress"),
                  count: rows.filter((r) => r.status === "in_progress").length,
                },
                {
                  key: "submitted" as const,
                  label: t("questionnaires.campaign.submitted"),
                  count: rows.filter((r) => r.status === "submitted").length,
                },
              ] as const
            ).map((opt) => {
              const active = statusFilter === opt.key;
              return (
                <button
                  key={opt.key || "all"}
                  type="button"
                  onClick={() => setStatusFilter(opt.key)}
                  aria-pressed={active}
                  className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
                    active
                      ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                      : "border-line text-dim hover:text-[var(--text)]"
                  }`}
                >
                  {opt.label}
                  <span className="ms-1.5 text-[11px] tabular-nums text-mute">{opt.count}</span>
                </button>
              );
            })}
          </div>
        )}

        {/* ── body: list + detail ────────────────────────────────────── */}
        {loading ? (
          <div className="grid gap-5 lg:grid-cols-[340px_1fr]" aria-busy="true">
            <div className="space-y-2">
              {Array.from({ length: 4 }).map((_, i) => (
                <div key={i} className="shimmer h-[92px] rounded-[var(--radius)]" />
              ))}
            </div>
            <div className="shimmer h-[320px] rounded-[var(--radius)]" />
          </div>
        ) : rows.length === 0 ? (
          <Empty
            icon={<IconClipboard size={22} />}
            title={t("questionnaires.empty.title")}
            body={t("questionnaires.empty.body")}
            action={
              <div className="flex flex-wrap items-center justify-center gap-2">
                <button type="button" onClick={() => setCreating(true)} className="btn btn-primary">
                  {t("questionnaires.new")}
                </button>
                <button type="button" onClick={() => setAiOpen(true)} className="btn btn-ghost">
                  <IconSparkles size={13} />
                  {t("questionnaires.ai.title")}
                </button>
              </div>
            }
          />
        ) : visible.length === 0 ? (
          <Empty
            icon={<IconClipboard size={22} />}
            title={t("questionnaires.empty.filtered")}
            body={t("questionnaires.empty.filteredBody")}
            action={
              <button type="button" onClick={() => setStatusFilter("")} className="btn btn-ghost">
                {t("common.all")}
              </button>
            }
          />
        ) : (
          <div className="grid gap-5 lg:grid-cols-[340px_1fr]">
            {/* ── campaign list ─────────────────────────────────────── */}
            <nav className="space-y-2" aria-label={t("questionnaires.title")}>
              {visible.map((q) => {
                const active = q.id === selected;
                return (
                  <button
                    key={q.id}
                    type="button"
                    onClick={() => setSelected(q.id)}
                    aria-current={active ? "true" : undefined}
                    className={[
                      "card card-hover w-full p-3 text-start",
                      active ? "border-[var(--accent-border)]" : "",
                    ].join(" ")}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[13px] font-medium text-[var(--text)]">
                          {q.name}
                        </span>
                        <span className="mt-0.5 block truncate text-[11px] text-mute">
                          {q.customer || t("questionnaires.noCustomer")}
                        </span>
                      </span>
                      <StatusBadge
                        value={q.status}
                        tone={CAMPAIGN_TONE[q.status]}
                        className="shrink-0 text-[10px]"
                        label={t(CAMPAIGN_STATUS_KEY[q.status] || "questionnaires.campaign.draft")}
                      />
                    </div>

                    <div className="mt-2.5">
                      <CoverageBar
                        answeredPct={q.pct_answered}
                        backedPct={q.pct_backed}
                        labels={coverageLabels}
                        compact
                      />
                    </div>

                    <div className="mt-1.5 flex items-center justify-between gap-2 text-[10.5px] text-mute">
                      <span className="tabular-nums">
                        {t("questionnaires.closedBackedCount", {
                          answered: q.answered,
                          total: q.total_questions,
                          backed: q.backed_by_evidence,
                        })}
                      </span>
                      {q.due_date && (
                        <span className={q.overdue ? "shrink-0 font-medium text-bad" : "shrink-0"}>
                          {d(q.due_date)}
                        </span>
                      )}
                    </div>
                  </button>
                );
              })}
            </nav>

            {/* ── campaign detail ──────────────────────────────────── */}
            <div className="min-w-0">
              {detailLoading ? (
                <div className="space-y-3" aria-busy="true">
                  <div className="shimmer h-[120px] rounded-[var(--radius)]" />
                  <div className="shimmer h-[260px] rounded-[var(--radius)]" />
                </div>
              ) : !detail ? (
                <Empty
                  title={t("questionnaires.select.title")}
                  body={t("questionnaires.select.body")}
                />
              ) : (
                <div className="space-y-3.5">
                  {detailError && (
                    <div className="card border-bad-soft animate-in" role="alert">
                      <p className="text-[12.5px] leading-relaxed text-bad">{detailError}</p>
                    </div>
                  )}

                  {/* WS5 panel: AI knowledge base (opt-in, citation-verified) */}
                  <section className="card" aria-labelledby="ai-knowledge-heading">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <h3 id="ai-knowledge-heading" className="h3">
                          AI knowledge base
                        </h3>
                        <p className="mt-1 max-w-2xl text-[11.5px] leading-relaxed text-mute">
                          Off by default. When on, a draft is grounded only in this
                          workspace&apos;s approved policies, control assessments and
                          human-approved answers. Every claim must cite{" "}
                          <code>[Control|Policy|Evidence|Framework: ref]</code> and an
                          unresolvable citation is stripped and flagged for review.
                        </p>
                      </div>
                      <label className="flex items-center gap-2 text-[12px]">
                        <input
                          type="checkbox"
                          checked={aiToggled}
                          disabled={!aiAvailable}
                          onChange={(e) => setAiToggled(e.target.checked)}
                          aria-describedby="ai-toggle-note"
                        />
                        <span className={aiAvailable ? "" : "text-faint"}>
                          Use AI synthesis
                        </span>
                      </label>
                    </div>

                    <p id="ai-toggle-note" className="mt-2 text-[11px] text-faint">
                      {aiProbe !== "done"
                        ? "Checking provider availability…"
                        : aiAvailable
                          ? "An AI provider is configured. Deterministic matching remains the default."
                          : "No AI provider configured — deterministic matching only. Set AI_PROVIDER and AI_API_KEY to enable."}
                    </p>

                    {synthBusy && <p className="mt-2 text-[12px] text-mute">Synthesising…</p>}

                    {synthResult && (
                      <div className="mt-3 rounded-[var(--radius-sm)] border border-line bg-surface-2 p-3">
                        {synthResult.draft_is_llm_generated && (
                          <span className="mb-2 inline-block rounded border border-accent-border bg-accent-tint px-2 py-0.5 text-[10.5px] font-medium text-accent-soft-text">
                            {synthResult.label_en}
                          </span>
                        )}
                        <p className="whitespace-pre-wrap text-[12.5px] leading-relaxed text-text">
                          {synthResult.text || "—"}
                        </p>
                        {synthResult.stripped_citations.length > 0 && (
                          <p className="mt-2 text-[11.5px] text-warn" role="alert">
                            Stripped {synthResult.stripped_citations.length} unverifiable
                            citation(s): {synthResult.stripped_citations.join(", ")}
                          </p>
                        )}
                        {synthResult.review_flag && (
                          <p className="mt-1.5 text-[11.5px] font-medium text-warn">
                            Needs human review
                          </p>
                        )}
                        {synthResult.fallback_reason && (
                          <p className="mt-1 text-[11px] text-faint">
                            Fallback: {synthResult.fallback_reason}
                          </p>
                        )}
                      </div>
                    )}

                    <div className="mt-3">
                      <button
                        type="button"
                        className="btn btn-ghost"
                        disabled={synthBusy}
                        onClick={async () => {
                          if (!clientId || !selected) return;
                          setAiBusy(true);
                          try {
                            const r = await questionnaireApi.synthesize(
                              clientId,
                              selected,
                              "Describe how access control is enforced.",
                              aiToggled,
                            );
                            setAiAvailable(Boolean(r.ai_available));
                            setSynthResult(r.result);
                          } catch (e) {
                            toast.error(e instanceof Error ? e.message : "Synthesis failed");
                          } finally {
                            setAiBusy(false);
                          }
                        }}
                      >
                        {aiToggled ? "Draft with AI" : "Draft (deterministic)"}
                      </button>
                    </div>
                  </section>

                  {/* header + coverage */}
                  <section className="card">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="mb-1.5 flex flex-wrap items-center gap-2">
                          <StatusBadge
                            value={detail.status}
                            tone={CAMPAIGN_TONE[detail.status]}
                            label={t(CAMPAIGN_STATUS_KEY[detail.status] || "questionnaires.campaign.draft")}
                          />
                          {detail.framework_hint && (
                            <span className="rounded border border-line bg-tint-3 px-1 py-px font-mono text-[10px] text-mute">
                              {detail.framework_hint}
                            </span>
                          )}
                          {detail.overdue && (
                            <span className="pill border-bad-soft bg-bad-soft text-[10px] text-bad">
                              {t("questionnaires.overdue")}
                            </span>
                          )}
                        </div>
                        <h2 className="truncate text-[15px] font-semibold text-[var(--text)]">
                          {detail.name}
                        </h2>
                        <p className="mt-1 text-[11.5px] text-mute">
                          {detail.customer || t("questionnaires.noCustomer")}
                          {detail.due_date
                            ? ` · ${t("questionnaires.due", { date: d(detail.due_date) })}`
                            : ""}
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void exportAs("csv")}
                          className="btn btn-ghost px-2.5 py-1.5 text-[11.5px]"
                          disabled={busy === "csv" || detail.answers.length === 0}
                          aria-label={t("questionnaires.export.csv")}
                          title={
                            detail.answers.length === 0
                              ? t("questionnaires.export.empty")
                              : t("questionnaires.export.csv")
                          }
                        >
                          <IconDownload size={12} />
                          {t("questionnaires.export.csv")}
                        </button>
                        <button
                          type="button"
                          onClick={() => void exportAs("md")}
                          className="btn btn-ghost px-2.5 py-1.5 text-[11.5px]"
                          disabled={busy === "md" || detail.answers.length === 0}
                          aria-label={t("questionnaires.export.markdown")}
                          title={
                            detail.answers.length === 0
                              ? t("questionnaires.export.empty")
                              : t("questionnaires.export.markdown")
                          }
                        >
                          <IconDownload size={12} />
                          {t("questionnaires.export.markdown")}
                        </button>
                        {detail.status === "submitted" ? (
                          <button
                            type="button"
                            onClick={() => void reopen()}
                            className="btn btn-ghost"
                            disabled={!!busy}
                          >
                            {t("questionnaires.reopen")}
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => void submit()}
                            className="btn btn-primary"
                            disabled={!!busy}
                          >
                            <IconCheck size={13} />
                            {busy === "submit"
                              ? t("questionnaires.submitting")
                              : t("questionnaires.submit")}
                          </button>
                        )}
                      </div>
                    </div>

                    {coverage && (
                      <div className="mt-4 border-t border-line pt-3.5">
                        <div className="mb-1.5 flex items-center justify-between gap-3">
                          <span className="panel-title">{t("questionnaires.coverage")}</span>
                          <span className="text-[11px] tabular-nums text-mute">
                            {t("questionnaires.closedBacked", {
                              answered: coverage.answered,
                              total: coverage.total_questions,
                              backed: coverage.backed_by_evidence,
                            })}
                          </span>
                        </div>
                        <CoverageBar
                          answeredPct={coverage.pct_answered}
                          backedPct={coverage.pct_backed}
                          labels={coverageLabels}
                        />
                        <div className="mt-2.5 flex flex-wrap gap-1.5">
                          {ANSWER_STATUSES.map((s) => (
                            <StatusBadge
                              key={s}
                              value={s}
                              tone={ANSWER_TONE[s]}
                              className="text-[10px]"
                              label={`${t(ANSWER_STATUS_KEY[s])} ${coverage.by_status?.[s] ?? 0}`}
                            />
                          ))}
                        </div>
                        {coverage.note && (
                          <p className="mt-2 text-[11px] leading-relaxed text-mute">
                            {coverage.note}
                          </p>
                        )}
                      </div>
                    )}

                    {coverage && coverage.answered_from_prose_only.length > 0 && (
                      <div className="mt-3 rounded-[9px] border border-warn-soft bg-warn-soft px-3 py-2.5">
                        <p className="text-[11.5px] leading-relaxed text-warn">
                          {coverage.answered_from_prose_only.length === 1
                            ? t("questionnaires.proseWarningOne")
                            : t("questionnaires.proseWarning", {
                                count: coverage.answered_from_prose_only.length,
                              })}
                        </p>
                      </div>
                    )}
                  </section>

                  {/* questions + import */}
                  <section className="card">
                    <div className="flex items-center justify-between gap-3">
                      <h3 className="panel-title">{t("questionnaires.questions")}</h3>
                      <button
                        type="button"
                        onClick={() => setImporting((v) => !v)}
                        className="btn btn-ghost px-2.5 py-1 text-[11.5px]"
                        aria-expanded={importing}
                      >
                        {importing
                          ? t("questionnaires.closeForm")
                          : t("questionnaires.addQuestions")}
                      </button>
                    </div>

                    {importing && (
                      <div className="mt-3 animate-in">
                        <label className="label" htmlFor="paste">
                          {t("questionnaires.paste.label")}
                        </label>
                        <textarea
                          id="paste"
                          className="input min-h-[120px] resize-y font-mono text-[12px] leading-relaxed"
                          value={pasteText}
                          onChange={(e) => setPasteText(e.target.value)}
                          placeholder={t("questionnaires.paste.placeholder")}
                        />
                        <p className="mt-1.5 text-[11px] leading-relaxed text-mute">
                          {t("questionnaires.paste.hint")}
                        </p>
                        <button
                          type="button"
                          onClick={() => void importQuestions()}
                          className="btn btn-ghost mt-2"
                          disabled={busy === "import" || !pasteText.trim()}
                        >
                          {busy === "import"
                            ? t("questionnaires.paste.importing")
                            : t("questionnaires.paste.submit")}
                        </button>
                      </div>
                    )}

                    {detail.answers.length === 0 ? (
                      <p className="mt-3 text-[12.5px] leading-relaxed text-mute">
                        {t("questionnaires.noQuestions")}
                      </p>
                    ) : (
                      <ol className="mt-3 space-y-1.5">
                        {detail.answers.map((a, idx) => {
                          const isEditing = editing === a.id;
                          const backed = a.backed_by_evidence;
                          const evidenceTotal = a.controls.reduce(
                            (s, c) => s + c.evidence_count,
                            0,
                          );
                          return (
                            <li
                              key={a.id}
                              className={[
                                "rounded-[10px] border px-3 py-2.5 transition",
                                backed ? "border-ok-soft bg-ok-soft" : "border-line bg-tint-1",
                              ].join(" ")}
                            >
                              <div className="flex items-start gap-2.5">
                                <span className="mt-0.5 w-5 shrink-0 text-end font-mono text-[10.5px] text-mute">
                                  {idx + 1}
                                </span>
                                <div className="min-w-0 flex-1">
                                  <div className="flex flex-wrap items-start justify-between gap-2">
                                    <p className="min-w-0 flex-1 text-[12.5px] leading-relaxed text-[var(--text)]">
                                      {a.question}
                                    </p>
                                    <StatusBadge
                                      value={a.status}
                                      tone={ANSWER_TONE[a.status]}
                                      className="shrink-0 text-[10px]"
                                      label={t(ANSWER_STATUS_KEY[a.status] || "questionnaires.status.unanswered")}
                                    />
                                  </div>

                                  {/* the distinction, made visible */}
                                  <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[10.5px]">
                                    {backed ? (
                                      <>
                                        <span className="inline-flex items-center gap-1 text-ok">
                                          <IconCheck size={11} />
                                          {t("questionnaires.answer.fromControl")}
                                        </span>
                                        {a.controls
                                          .filter((c) => c.evidence_count > 0)
                                          .map((c) => (
                                            <span
                                              key={c.control_ref}
                                              className="rounded border border-ok-soft px-1 font-mono text-ok"
                                            >
                                              {c.control_ref}
                                            </span>
                                          ))}
                                        <span className="text-mute">
                                          {evidenceTotal === 1
                                            ? t("questionnaires.answer.evidenceOne", {
                                                count: evidenceTotal,
                                              })
                                            : t("questionnaires.answer.evidenceMany", {
                                                count: evidenceTotal,
                                              })}
                                        </span>
                                      </>
                                    ) : a.control_refs.length > 0 ? (
                                      <span className="inline-flex flex-wrap items-center gap-1 text-warn">
                                        {t("questionnaires.answer.cites")}
                                        {a.control_refs.map((r) => (
                                          <span
                                            key={r}
                                            className="rounded border border-warn-soft px-1 font-mono"
                                          >
                                            {r}
                                          </span>
                                        ))}
                                        <span className="text-mute">
                                          {t("questionnaires.answer.noEvidence")}
                                        </span>
                                      </span>
                                    ) : (
                                      <span className="text-mute">
                                        {t("questionnaires.answer.proseOnly")}
                                      </span>
                                    )}
                                  </div>

                                  {!isEditing && a.answer_md && (
                                    <p className="mt-1.5 whitespace-pre-wrap text-[12px] leading-relaxed text-dim">
                                      {a.answer_md}
                                    </p>
                                  )}
                                  {!isEditing && a.evidence_note && (
                                    <p className="mt-1 text-[11px] italic text-mute">
                                      {a.evidence_note}
                                    </p>
                                  )}

                                  {/* editor */}
                                  {isEditing && (
                                    <div className="mt-2.5 space-y-2">
                                      {editError && (
                                        <p className="rounded-md border border-bad-soft bg-bad-soft px-2 py-1.5 text-[11.5px] leading-relaxed text-bad">
                                          {editError}
                                        </p>
                                      )}
                                      <textarea
                                        className="input min-h-[78px] resize-y text-[12px] leading-relaxed"
                                        value={editText}
                                        onChange={(e) => setEditText(e.target.value)}
                                        placeholder={t("questionnaires.answer.placeholder")}
                                        aria-label={t("questionnaires.answer.placeholder")}
                                      />
                                      <div className="grid gap-2 sm:grid-cols-2">
                                        <div>
                                          <label className="label" htmlFor={`qc-${a.id}`}>
                                            {t("questionnaires.answer.controls")}
                                          </label>
                                          <input
                                            id={`qc-${a.id}`}
                                            className="input font-mono text-[11.5px]"
                                            value={editControls}
                                            onChange={(e) => setEditControls(e.target.value)}
                                            placeholder={t("questionnaires.answer.controlsPlaceholder")}
                                          />
                                        </div>
                                        <div>
                                          <label className="label" htmlFor={`qs-${a.id}`}>
                                            {t("questionnaires.answer.status")}
                                          </label>
                                          <select
                                            id={`qs-${a.id}`}
                                            className="input"
                                            value={editStatus}
                                            onChange={(e) =>
                                              setEditStatus(e.target.value as AnswerStatus)
                                            }
                                          >
                                            {ANSWER_STATUSES.map((s) => (
                                              <option key={s} value={s}>
                                                {t(ANSWER_STATUS_KEY[s])}
                                              </option>
                                            ))}
                                          </select>
                                        </div>
                                      </div>
                                      <div className="flex flex-wrap items-center gap-2">
                                        <button
                                          type="button"
                                          onClick={() => void saveAnswer(a)}
                                          className="btn btn-primary px-2.5 py-1.5 text-[12px]"
                                          disabled={busy === a.id}
                                        >
                                          {busy === a.id
                                            ? t("questionnaires.answer.saving")
                                            : t("questionnaires.answer.save")}
                                        </button>
                                        <button
                                          type="button"
                                          onClick={() => setEditing("")}
                                          className="btn btn-ghost px-2.5 py-1.5 text-[12px]"
                                        >
                                          {t("common.cancel")}
                                        </button>
                                        {frameworksForLinks.length > 0 &&
                                          a.control_refs.length > 0 && (
                                            <Link
                                              href={`/dashboard?framework=${encodeURIComponent(
                                                frameworksForLinks[0],
                                              )}`}
                                              className="ms-auto inline-flex items-center gap-1 text-[11px] text-[var(--accent-soft-text)] hover:underline"
                                            >
                                              {t("questionnaires.answer.inspect")}
                                              <IconExternal size={10} />
                                            </Link>
                                          )}
                                      </div>
                                    </div>
                                  )}
                                </div>

                                {!isEditing && (
                                  <div className="flex shrink-0 items-center gap-1">
                                    <button
                                      type="button"
                                      onClick={() => startEdit(a)}
                                      className="rounded-md px-1.5 py-1 text-[11px] text-mute transition hover:bg-tint-5 hover:text-[var(--text)]"
                                      aria-label={`${t("questionnaires.answer.edit")} ${idx + 1}`}
                                    >
                                      {t("questionnaires.answer.edit")}
                                    </button>
                                    {a.status !== "na" && (
                                      <button
                                        type="button"
                                        onClick={() => void quickStatus(a, "na")}
                                        disabled={busy === a.id}
                                        title={t("questionnaires.answer.markNa")}
                                        aria-label={t("questionnaires.answer.markNa")}
                                        className="rounded-md px-1.5 py-1 text-[11px] text-mute transition hover:bg-tint-5 hover:text-dim"
                                      >
                                        {t("questionnaires.answer.naShort")}
                                      </button>
                                    )}
                                  </div>
                                )}
                              </div>
                            </li>
                          );
                        })}
                      </ol>
                    )}
                  </section>

                  {/* still-open work list */}
                  {coverage && coverage.unanswered.length > 0 && (
                    <section className="card">
                      <div className="mb-2 flex items-center justify-between gap-3">
                        <h3 className="panel-title">{t("questionnaires.open.title")}</h3>
                        <span className="pill border-warn-soft bg-warn-soft text-[10.5px] text-warn">
                          {coverage.unanswered.length}
                        </span>
                      </div>
                      <ul className="space-y-1">
                        {coverage.unanswered.map((u) => (
                          <li
                            key={u.id}
                            className="flex items-start gap-2 text-[12px] leading-relaxed text-dim"
                          >
                            <IconChevron size={11} className="mt-1 shrink-0 text-mute" />
                            <span>{u.question}</span>
                          </li>
                        ))}
                      </ul>
                      {detail.status !== "submitted" && (
                        <p className="mt-2 text-[11px] leading-relaxed text-mute">
                          {t("questionnaires.open.blocked")}
                        </p>
                      )}
                    </section>
                  )}

                  <p className="text-[11.5px] leading-relaxed text-mute">
                    <IconArrowUpRight size={11} className="me-1 inline" />
                    {t("questionnaires.export.title")}
                  </p>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </AppShell>
  );
}
