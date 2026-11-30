"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { StatusBadge } from "@/components/ui/DataTable";
import { api, apiClient, ApiError, download, getSelectedClient, setSelectedClient } from "@/lib/api";
import type { ClientRow, ControlRow, EvidenceRow } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import { IconAlert, IconDownload, IconRefresh, IconSearch, IconTrash, IconUpload } from "@/components/ui/Icons";

const REVIEW_STATES = ["current", "due_soon", "overdue", "expired", "flagged"] as const;
const MAX_UPLOAD_BYTES = 25 * 1024 * 1024;

type ReviewDraft = { cadence: string; expires: string };
type EvidenceFrameworkOption = { id: string; name: string; controls: Pick<ControlRow, "id" | "title" | "ref">[] };

function dateLabel(value: string | null | undefined, locale: string): string {
  if (!value) return "—";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "—" : new Intl.DateTimeFormat(locale === "fr" ? "fr-MA" : "en-GB", { dateStyle: "medium" }).format(parsed);
}

function bytesLabel(value: number | null | undefined): string {
  if (!value || value <= 0) return "—";
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

export default function EvidencePage() {
  const { t, locale } = useI18n();
  const fr = locale === "fr";
  const [clients, setClients] = useState<ClientRow[]>([]);
  const [clientId, setClientId] = useState("");
  const [rows, setRows] = useState<EvidenceRow[]>([]);
  const [frameworkOptions, setFrameworkOptions] = useState<EvidenceFrameworkOption[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [query, setQuery] = useState("");
  const [reviewFilter, setReviewFilter] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [controlId, setControlId] = useState("");
  const [frameworkId, setFrameworkId] = useState("");
  const [kind, setKind] = useState("policy");
  const [summary, setSummary] = useState("");
  const [reviewTarget, setReviewTarget] = useState<EvidenceRow | null>(null);
  const [reviewDraft, setReviewDraft] = useState<ReviewDraft>({ cadence: "90", expires: "" });
  const [canWrite, setCanWrite] = useState(true);

  const load = useCallback(async (requestedClientId?: string) => {
    setLoading(true);
    setError("");
    try {
      const list = await apiClient.clients();
      const safeClients = Array.isArray(list) ? list : [];
      setClients(safeClients);
      const saved = requestedClientId || getSelectedClient();
      const selected = safeClients.find((row) => row.id === saved)?.id || safeClients[0]?.id || "";
      setClientId(selected);
      if (selected) setSelectedClient(selected);
      if (!selected) { setRows([]); setFrameworkOptions([]); setFrameworkId(""); setControlId(""); return; }
      const [evidence, scope] = await Promise.all([
        apiClient.evidence(selected),
        apiClient.frameworkSelection(selected),
      ]);
      const frameworkDetails = await Promise.all(
        (scope.framework_ids || []).map((id) => apiClient.framework(id)),
      );
      const options: EvidenceFrameworkOption[] = frameworkDetails.map((framework) => ({
        id: framework.id,
        name: framework.name,
        controls: (framework.controls || []).map((control) => ({
          id: control.id, title: control.title, ref: control.ref,
        })),
      }));
      setFrameworkOptions(options);
      setFrameworkId((current) => options.some((option) => option.id === current) ? current : "");
      setControlId("");
      setRows(Array.isArray(evidence) ? evidence : []);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : t("ev.loadFailed"));
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => { void load(); }, [load]);

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return rows.filter((row) => {
      if (reviewFilter && row.review_state !== reviewFilter) return false;
      return !needle || `${row.summary} ${row.source} ${row.framework_id} ${row.control_id} ${row.kind} ${row.artifact_filename || ""}`.toLowerCase().includes(needle);
    });
  }, [rows, query, reviewFilter]);

  const selectedFramework = frameworkOptions.find((option) => option.id === frameworkId);
  const controlOptions = selectedFramework?.controls ?? [];
  const frameworkName = (id: string) => frameworkOptions.find((option) => option.id === id)?.name || id;

  const counts = useMemo(() => ({
    total: rows.length,
    current: rows.filter((row) => row.review_state === "current").length,
    attention: rows.filter((row) => ["due_soon", "overdue", "expired", "flagged"].includes(row.review_state)).length,
    files: rows.filter((row) => Boolean(row.artifact_filename)).length,
  }), [rows]);

  async function uploadEvidence(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!clientId || !file) return;
    if (Boolean(frameworkId) !== Boolean(controlId)) {
      setError(fr ? "Sélectionnez un référentiel et un contrôle, ou laissez les deux vides pour une preuve non rattachée." : "Select both a framework and a control, or leave both empty for an unlinked library document.");
      return;
    }
    if (frameworkId && !frameworkOptions.some((option) => option.id === frameworkId && option.controls.some((control) => control.id === controlId))) {
      setError(fr ? "Le contrôle sélectionné n’appartient plus au périmètre actif. Actualisez la page." : "The selected control is no longer in the active scope. Refresh the page.");
      return;
    }
    if (file.size <= 0 || file.size > MAX_UPLOAD_BYTES) {
      setError(fr ? "Le fichier doit peser entre 1 octet et 25 Mo." : "The file must be between 1 byte and 25 MB.");
      return;
    }
    setBusy(true); setError(""); setNotice("");
    try {
      const body = new FormData();
      body.set("file", file); body.set("control_id", controlId.trim());
      body.set("framework_id", frameworkId.trim()); body.set("kind", kind);
      body.set("summary", summary.trim() || file.name);
      await api(`/api/clients/${clientId}/evidence/upload`, { method: "POST", body });
      setFile(null); setControlId(""); setFrameworkId(""); setSummary("");
      setNotice(fr ? "Preuve téléversée et empreinte SHA-256 enregistrée." : "Evidence uploaded and SHA-256 digest recorded.");
      const picker = document.getElementById("evidence-file") as HTMLInputElement | null;
      if (picker) picker.value = "";
      await load(clientId);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 403) setCanWrite(false);
      setError(cause instanceof Error ? cause.message : (fr ? "Échec du téléversement." : "Upload failed."));
    } finally { setBusy(false); }
  }

  async function deleteEvidence(row: EvidenceRow) {
    const accepted = window.confirm(fr ? "Supprimer définitivement cet élément de preuve et son fichier ?" : "Permanently delete this evidence record and its stored file?");
    if (!accepted || !clientId) return;
    setBusy(true); setError("");
    try {
      await api(`/api/clients/${clientId}/evidence/${row.id}`, { method: "DELETE" });
      setNotice(fr ? "Élément de preuve supprimé." : "Evidence record deleted.");
      await load(clientId);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 403) setCanWrite(false);
      setError(cause instanceof Error ? cause.message : (fr ? "Suppression impossible." : "Delete failed."));
    } finally { setBusy(false); }
  }

  async function scheduleReview(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!clientId || !reviewTarget) return;
    const cadence = Number(reviewDraft.cadence);
    if (!Number.isInteger(cadence) || cadence < 1 || cadence > 3650) {
      setError(fr ? "La périodicité doit être comprise entre 1 et 3650 jours." : "Review cadence must be between 1 and 3650 days.");
      return;
    }
    setBusy(true); setError("");
    try {
      await api(`/api/clients/${clientId}/evidence/${reviewTarget.id}/review`, {
        method: "PATCH", body: JSON.stringify({ review_cadence_days: cadence, expires_at: reviewDraft.expires || null }),
      });
      setReviewTarget(null); setNotice(fr ? "Révision planifiée." : "Review scheduled.");
      await load(clientId);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 403) setCanWrite(false);
      setError(cause instanceof Error ? cause.message : (fr ? "Planification impossible." : "Could not schedule review."));
    } finally { setBusy(false); }
  }

  function reviewLabel(state: string): string {
    const labels: Record<string, [string, string]> = {
      current: ["Current", "À jour"], due_soon: ["Due soon", "Bientôt due"],
      overdue: ["Overdue", "En retard"], expired: ["Expired", "Expirée"], flagged: ["Flagged", "Signalée"],
    };
    return labels[state]?.[fr ? 1 : 0] || state.replaceAll("_", " ");
  }

  return (
    <AppShell>
      <div className="shell py-8">
        <header className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-[68ch]"><p className="eyebrow">{t("nav.group.compliance")}</p><h1 className="mt-1.5 h1">{t("ev.title")}</h1><p className="mt-2 text-[13px] leading-relaxed text-dim">{t("ev.subtitle")}</p></div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="sr-only" htmlFor="evidence-client">{fr ? "Espace de travail" : "Workspace"}</label>
            <select id="evidence-client" className="input min-w-48" value={clientId} onChange={(event) => { setSelectedClient(event.target.value); void load(event.target.value); }}>
              {clients.map((client) => <option key={client.id} value={client.id}>{client.legal_name}</option>)}
            </select>
            <button type="button" className="btn-ghost" onClick={() => void load(clientId)} disabled={loading || busy}><IconRefresh size={13} className={loading ? "animate-spin" : ""} /> {t("ev.retry")}</button>
          </div>
        </header>

        {error && <div role="alert" className="mt-4 flex items-start gap-2 rounded-[var(--radius)] border border-bad-border bg-bad-soft px-3.5 py-2.5 text-[12.5px] text-bad"><IconAlert size={14} className="mt-0.5 shrink-0"/><span>{error}</span></div>}
        {notice && <p role="status" className="mt-4 rounded-[var(--radius)] border border-[var(--ok-border)] bg-[var(--ok-soft)] px-3.5 py-2.5 text-[12.5px] text-[var(--ok)]">{notice}</p>}
        {!canWrite && <p className="mt-3 text-xs text-dim">{t("ev.noWrite")}</p>}

        <section className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label={fr ? "Résumé des preuves" : "Evidence summary"}>
          {[[fr ? "Éléments enregistrés" : "Evidence records", counts.total], [fr ? "À jour" : "Current", counts.current], [fr ? "Attention requise" : "Need attention", counts.attention], [fr ? "Fichiers joints" : "Attached files", counts.files]].map(([label, value]) => <div key={String(label)} className="card p-4"><p className="text-xs text-dim">{label}</p><p className="mt-1 text-2xl font-semibold tabular-nums">{value}</p></div>)}
        </section>

        <section className="card mt-5 p-5" aria-labelledby="evidence-upload-title">
          <div className="flex items-start gap-3"><span className="rounded-lg bg-[var(--accent-soft)] p-2 text-[var(--accent)]"><IconUpload size={18}/></span><div><h2 id="evidence-upload-title" className="text-base font-semibold">{fr ? "Ajouter une preuve documentaire" : "Upload evidence document"}</h2><p className="mt-1 text-xs text-dim">{fr ? "Formats autorisés · 25 Mo maximum. Le serveur calcule et vérifie l’empreinte SHA-256." : "Supported file types · 25 MB maximum. The server calculates and verifies the SHA-256 digest."}</p></div></div>
          <form onSubmit={uploadEvidence} className="mt-4 grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            <label className="text-xs font-medium">{fr ? "Fichier" : "File"}<input id="evidence-file" required type="file" className="field mt-1 block w-full text-xs" onChange={(event) => setFile(event.target.files?.[0] || null)} /></label>
            <label className="text-xs font-medium">{fr ? "Type de preuve" : "Evidence type"}<select className="field mt-1 w-full" value={kind} onChange={(event) => setKind(event.target.value)}><option value="policy">Policy</option><option value="procedure">Procedure</option><option value="screenshot">Screenshot</option><option value="report">Report</option><option value="certificate">Certificate</option><option value="artifact">Artifact</option></select></label>
            <label className="text-xs font-medium">{fr ? "Référentiel" : "Framework"}<select className="field mt-1 w-full" value={frameworkId} onChange={(event) => { setFrameworkId(event.target.value); setControlId(""); }}><option value="">{fr ? "Preuve générale — non rattachée" : "General library — not linked"}</option>{frameworkOptions.map((option) => <option key={option.id} value={option.id}>{option.name}</option>)}</select><span className="mt-1 block text-[10px] text-dim">{fr ? "Seuls les référentiels du périmètre actif sont proposés." : "Only frameworks in this workspace’s active scope are available."}</span></label>
            <label className="text-xs font-medium">{fr ? "Contrôle" : "Control"}<select className="field mt-1 w-full" value={controlId} onChange={(event) => setControlId(event.target.value)} disabled={!frameworkId} required={Boolean(frameworkId)}><option value="">{frameworkId ? (fr ? "Sélectionner un contrôle…" : "Select a control…") : (fr ? "Aucun contrôle requis" : "No control required")}</option>{controlOptions.map((control) => <option key={control.id} value={control.id}>{control.ref || control.id} · {control.title}</option>)}</select><span className="mt-1 block text-[10px] text-dim">{fr ? "Une preuve générale ne contribue pas au compteur des preuves de contrôle." : "Unlinked library evidence is not counted as control evidence."}</span></label>
            <label className="text-xs font-medium md:col-span-2 xl:col-span-3">{fr ? "Résumé" : "Summary"}<input className="field mt-1 w-full" value={summary} onChange={(event) => setSummary(event.target.value)} placeholder={fr ? "Décrivez le document et son contexte" : "Describe the document and its context"} maxLength={2000}/></label>
            <div className="flex items-end"><button className="btn btn-primary w-full justify-center" type="submit" disabled={!clientId || !file || busy || !canWrite}><IconUpload size={14}/>{busy ? (fr ? "Traitement…" : "Uploading…") : (fr ? "Téléverser la preuve" : "Upload evidence")}</button></div>
          </form>
        </section>

        <section className="mt-6" aria-labelledby="evidence-list-title">
          <div className="flex flex-wrap items-center justify-between gap-3"><div><h2 id="evidence-list-title" className="text-base font-semibold">{fr ? "Registre documentaire" : "Evidence register"}</h2><p className="mt-1 text-xs text-dim">{fr ? `${visible.length} sur ${rows.length} éléments` : `Showing ${visible.length} of ${rows.length} records`}</p></div><div className="flex flex-wrap gap-2">
            <label className="relative"><IconSearch size={14} className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-dim"/><input className="input ps-9" value={query} onChange={(event) => setQuery(event.target.value)} placeholder={t("ev.search")} aria-label={t("ev.searchAria")}/></label>
            <label><span className="sr-only">{t("ev.reviewState")}</span><select className="input" value={reviewFilter} onChange={(event) => setReviewFilter(event.target.value)}><option value="">{t("ev.allReviews")}</option>{REVIEW_STATES.map((state) => <option key={state} value={state}>{reviewLabel(state)}</option>)}</select></label>
          </div></div>
          {loading ? <div className="card mt-3 p-8 text-center text-sm text-dim">{fr ? "Chargement des preuves…" : "Loading evidence…"}</div> : !clientId ? <Empty title={fr ? "Aucun espace de travail" : "No workspace selected"} body={fr ? "Créez ou sélectionnez un espace de travail pour gérer ses preuves." : "Create or select a workspace to manage its evidence."}/> : rows.length === 0 ? <Empty title={t("ev.empty")} body={t("ev.emptyBody")}/> : visible.length === 0 ? <Empty title={t("ev.none")} body={t("ev.noneBody")}/> : (
            <div className="card mt-3 overflow-hidden"><div className="overflow-x-auto"><table className="w-full min-w-[930px] text-start text-xs">
              <thead className="bg-[var(--surface-2)] text-dim"><tr><th className="px-4 py-3 font-medium">{t("ev.colItem")}</th><th className="px-3 py-3 font-medium">{fr ? "Framework" : "Framework"}</th><th className="px-3 py-3 font-medium">{t("ev.colControl")}</th><th className="px-3 py-3 font-medium">{t("ev.colKind")}</th><th className="px-3 py-3 font-medium">{t("ev.colCollected")}</th><th className="px-3 py-3 font-medium">{t("ev.colReview")}</th><th className="px-3 py-3 font-medium">{t("ev.colHash")}</th><th className="px-3 py-3 font-medium">{fr ? "Fichier" : "File"}</th><th className="px-4 py-3 font-medium">{fr ? "Actions" : "Actions"}</th></tr></thead>
              <tbody>{visible.map((row) => <tr key={row.id} className="border-t border-[var(--line)] align-top hover:bg-[var(--surface-2)]">
                <td className="max-w-[260px] px-4 py-3"><p className="font-semibold">{row.summary || row.artifact_filename || row.id}</p><p className="mt-1 text-[11px] text-dim">{row.source || "—"}</p><p className="mt-1 text-[10px] text-dim">{t("ev.nextReview")}: {dateLabel(row.next_review_at, locale)} · {t("ev.expires")}: {row.expires_at ? dateLabel(row.expires_at, locale) : t("ev.noExpiry")}</p>{row.source?.startsWith("monitor:") && <div className="mt-2"><span className={`text-[10px] font-medium ${row.snapshot_verified ? "text-[var(--ok)]" : "text-bad"}`}>{row.snapshot_verified ? t("ev.snapshotVerified") : t("ev.snapshotUnverified")}</span>{row.snapshot_verified && row.monitor_snapshot && <details className="mt-1"><summary className="cursor-pointer text-[11px] font-medium text-[var(--accent)]">{t("ev.viewCollectedData")}</summary><div className="mt-2 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-2"><div className="mb-1 flex flex-wrap justify-between gap-2"><span className="text-[10px] text-dim">{String(row.monitor_snapshot.check_id || "")}</span><span className="font-mono text-[10px] text-dim">SHA-256 · {(row.snapshot_sha256 || "").slice(0, 16)}…</span></div><pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words text-[10px] leading-relaxed">{JSON.stringify(row.monitor_snapshot, null, 2)}</pre></div></details>}</div>}</td>
                <td className="px-3 py-3">{row.framework_id ? frameworkName(row.framework_id) : <span className="text-dim">{fr ? "Bibliothèque générale" : "General library"}</span>}</td><td className="px-3 py-3 font-mono">{row.control_id || "—"}</td><td className="px-3 py-3">{row.kind || "—"}</td><td className="px-3 py-3 whitespace-nowrap">{dateLabel(row.collected_at, locale)}</td>
                <td className="px-3 py-3"><StatusBadge value={row.review_state} label={reviewLabel(row.review_state)} tone={row.review_state === "current" ? "ok" : row.review_state === "overdue" || row.review_state === "expired" ? "bad" : "warn"} /></td>
                <td className="px-3 py-3"><span className="font-mono" title={row.artifact_sha256 || row.sha256}>{(row.artifact_sha256 || row.sha256 || "—").slice(0, 12)}{(row.artifact_sha256 || row.sha256) ? "…" : ""}</span></td>
                <td className="px-3 py-3">{row.artifact_filename ? <><p className="max-w-[160px] truncate" title={row.artifact_filename}>{row.artifact_filename}</p><p className="mt-1 text-dim">{bytesLabel(row.artifact_bytes)} · v{row.artifact_version || 1}</p></> : <span className="text-dim">{fr ? "Sans fichier" : "No attachment"}</span>}</td>
                <td className="px-4 py-3"><div className="flex flex-wrap gap-1">{row.artifact_filename && <button type="button" className="btn btn-ghost px-2 py-1" onClick={() => void download(`/api/clients/${clientId}/evidence/${row.id}/download`, row.artifact_filename || "evidence")} aria-label={`${fr ? "Télécharger" : "Download"} ${row.artifact_filename}`}><IconDownload size={13}/></button>}<button type="button" className="btn btn-ghost px-2 py-1" onClick={() => { setReviewTarget(row); setReviewDraft({ cadence: String(row.review_cadence_days || 90), expires: row.expires_at ? row.expires_at.slice(0, 10) : "" }); }} disabled={!canWrite || busy}>{t("ev.scheduleReview")}</button><button type="button" className="btn btn-ghost px-2 py-1 text-bad" onClick={() => void deleteEvidence(row)} disabled={!canWrite || busy} aria-label={`${fr ? "Supprimer" : "Delete"} ${row.summary || row.id}`}><IconTrash size={13}/></button></div></td>
              </tr>)}</tbody>
            </table></div><div className="border-t border-[var(--line)] px-4 py-3 text-[11px] text-dim">{t("ev.digestHint")}</div></div>
          )}
        </section>

        {reviewTarget && <div className="fixed inset-0 z-[80] grid place-items-center bg-black/55 p-4" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setReviewTarget(null); }}><form onSubmit={scheduleReview} className="card w-full max-w-md p-5 shadow-2xl" role="dialog" aria-modal="true" aria-labelledby="evidence-review-title"><h2 id="evidence-review-title" className="text-lg font-semibold">{t("ev.scheduleReview")}</h2><p className="mt-1 text-xs text-dim">{reviewTarget.summary}</p><label className="mt-4 block text-sm">{t("ev.cadence")}<input required type="number" min="1" max="3650" className="field mt-1 w-full" value={reviewDraft.cadence} onChange={(event) => setReviewDraft((draft) => ({ ...draft, cadence: event.target.value }))}/></label><label className="mt-3 block text-sm">{t("ev.expiryLabel")}<input type="date" className="field mt-1 w-full" value={reviewDraft.expires} onChange={(event) => setReviewDraft((draft) => ({ ...draft, expires: event.target.value }))}/></label><p className="mt-1 text-xs text-dim">{t("ev.expiryHint")}</p><div className="mt-5 flex justify-end gap-2"><button type="button" className="btn btn-ghost" onClick={() => setReviewTarget(null)}>{fr ? "Annuler" : "Cancel"}</button><button type="submit" className="btn btn-primary" disabled={busy}>{busy ? (fr ? "Enregistrement…" : "Saving…") : (fr ? "Planifier" : "Schedule review")}</button></div></form></div>}
      </div>
    </AppShell>
  );
}
