"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { useI18n } from "@/lib/locale";
import { customFrameworkApi, getSelectedClient, type CustomFramework, type CustomFrameworkControl } from "@/lib/api";
import { IconAlert, IconCheck, IconChevronRight, IconClose, IconLayers, IconPlus, IconRefresh, IconSearch, IconShield, IconTrash } from "@/components/ui/Icons";

type ControlDraft = { id: string; title: string; objective: string; guidance: string; evidence: string; mapsTo: string; weight: string };
type FrameworkDraft = { name: string; version: string; category: string; authority: string; description: string; controls: ControlDraft[] };
type AssessmentDraft = { state: string; owner: string; due: string; notes: string };

const EMPTY_CONTROL: ControlDraft = { id: "CTRL-01", title: "Control objective", objective: "Describe the required security outcome.", guidance: "", evidence: "Owner attestation, Configuration or operational evidence", mapsTo: "", weight: "1" };
const CONTROL_STATES = ["not_assessed", "implemented", "partial", "gap", "not_applicable"];

function splitItems(value: string) {
  return value.split(/[,\n]/).map((item) => item.trim()).filter(Boolean);
}

function readinessTone(value: number | null) {
  if (value === null) return "bg-tint-3";
  if (value >= 80) return "bg-ok";
  if (value >= 50) return "bg-warn";
  return "bg-accent";
}

export default function CustomFrameworksPage() {
  const { locale } = useI18n();
  const fr = locale === "fr";
  const copy = fr ? {
    eyebrow: "GOUVERNANCE · RÉFÉRENTIELS", title: "Référentiels personnalisés", lead: "Construisez des référentiels internes adaptés à vos engagements, attribuez chaque contrôle et suivez la mise en œuvre avec une piste d'audit.", create: "Créer un référentiel", library: "Bibliothèque de modèles", search: "Rechercher un référentiel…", all: "Tous", active: "Actifs", draft: "Brouillons", archived: "Archivés", controls: "contrôles", readiness: "Préparation", implemented: "Mis en œuvre", gaps: "Écarts", partial: "Partiels", unassessed: "Non évalués", notApplicable: "Non applicables", empty: "Aucun référentiel personnalisé", emptyText: "Créez votre premier référentiel ou démarrez avec un modèle interne.", loading: "Chargement des référentiels…", error: "Les référentiels n'ont pas pu être chargés.", retry: "Réessayer", noClient: "Sélectionnez un espace client pour gérer les référentiels.", draftLabel: "Brouillon", activeLabel: "Actif", archivedLabel: "Archivé", view: "Ouvrir", close: "Fermer", details: "Détails du référentiel", version: "Version", nextVersion: "Créer la version suivante", editDefinition: "Modifier la définition", saveDefinition: "Enregistrer la définition", definitionSaved: "Définition mise à jour", authority: "Autorité / source", category: "Catégorie", description: "Description", control: "Contrôle", objective: "Objectif", evidence: "Éléments de preuve", evidenceHint: "Séparez les éléments par des virgules", mappings: "Contrôles de référence", mappingHint: "Références de contrôle intégrées, séparées par des virgules (ex. A.5.15, MA09-08-06)", weight: "Pondération (0,1–10)", owner: "Responsable", due: "Échéance", notes: "Notes d'évaluation", state: "État", save: "Enregistrer l'évaluation", saving: "Enregistrement…", saved: "Évaluation enregistrée", activate: "Activer le référentiel", archive: "Archiver", addControl: "Ajouter un contrôle", controlId: "Identifiant", controlTitle: "Intitulé du contrôle", guidance: "Conseils de mise en œuvre", add: "Ajouter", creating: "Création…", createTitle: "Nouveau référentiel", createLead: "Définissez le périmètre et ajoutez au moins un contrôle.", name: "Nom du référentiel", createButton: "Créer le brouillon", cancel: "Annuler", oneControl: "Au moins un contrôle est requis.", needClient: "Aucun espace client sélectionné.", saveError: "L'action n'a pas pu être terminée.", status: "Statut", locked: "Les définitions sont verrouillées après activation. Créez une nouvelle version pour modifier le périmètre.", baseline: "Les référentiels créés ici sont des référentiels internes. Ils ne valent ni certification ni reproduction complète d'une norme publiée.", delete: "Supprimer", controlAdded: "Contrôle ajouté", notAssessed: "Non évalué", done: "Mis en œuvre", gap: "Écart", partialState: "Partiel", na: "Non applicable", createFirst: "Ajouter un premier contrôle", categoryOptions: { security: "Sécurité", privacy: "Confidentialité", ai: "IA", governance: "Gouvernance", financial: "Financier", operational: "Opérationnel", other: "Autre" }
  } : {
    eyebrow: "GOVERNANCE · FRAMEWORKS", title: "Custom frameworks", lead: "Build internal control sets around your commitments, assign every control and track implementation with an audit trail.", create: "Create framework", library: "Template library", search: "Search frameworks…", all: "All", active: "Active", draft: "Drafts", archived: "Archived", controls: "controls", readiness: "Readiness", implemented: "Implemented", gaps: "Gaps", partial: "Partial", unassessed: "Not assessed", notApplicable: "Not applicable", empty: "No custom frameworks yet", emptyText: "Create your first framework or start from an internal template.", loading: "Loading frameworks…", error: "Frameworks could not be loaded.", retry: "Retry", noClient: "Select a client workspace to manage frameworks.", draftLabel: "Draft", activeLabel: "Active", archivedLabel: "Archived", view: "Open", close: "Close", details: "Framework details", version: "Version", nextVersion: "Create next version", editDefinition: "Edit control definition", saveDefinition: "Save definition", definitionSaved: "Control definition updated", authority: "Authority / source", category: "Category", description: "Description", control: "Control", objective: "Objective", evidence: "Evidence expectations", evidenceHint: "Separate evidence items with commas", mappings: "Mapped control references", mappingHint: "Comma-separated built-in control references (e.g. A.5.15, MA09-08-06)", weight: "Control weight (0.1–10)", owner: "Control owner", due: "Due date", notes: "Assessment notes", state: "Status", save: "Save assessment", saving: "Saving…", saved: "Assessment saved", activate: "Activate framework", archive: "Archive", addControl: "Add control", controlId: "Control ID", controlTitle: "Control title", guidance: "Implementation guidance", add: "Add control", creating: "Creating…", createTitle: "New framework", createLead: "Define the scope and add at least one control.", name: "Framework name", createButton: "Create draft", cancel: "Cancel", oneControl: "At least one control is required.", needClient: "No client workspace is selected.", saveError: "The action could not be completed.", status: "Status", locked: "Control definitions lock after activation. Create a new version to change the scope.", baseline: "Frameworks created here are internal control baselines. They are not certifications or complete reproductions of published standards.", delete: "Delete", controlAdded: "Control added", notAssessed: "Not assessed", done: "Implemented", gap: "Gap", partialState: "Partial", na: "Not applicable", createFirst: "Add first control", categoryOptions: { security: "Security", privacy: "Privacy", ai: "AI", governance: "Governance", financial: "Financial", operational: "Operational", other: "Other" }
  };

  const [clientId, setClientId] = useState("");
  const [items, setItems] = useState<CustomFramework[]>([]);
  const [filter, setFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<CustomFramework | null>(null);
  const [selectedControlId, setSelectedControlId] = useState("");
  const [assessment, setAssessment] = useState<AssessmentDraft>({ state: "not_assessed", owner: "", due: "", notes: "" });
  const [definitionDraft, setDefinitionDraft] = useState({ title: "", objective: "", guidance: "", evidence: "", mapsTo: "", weight: "1" });
  const [showCreate, setShowCreate] = useState(false);
  const [draft, setDraft] = useState<FrameworkDraft>({ name: "", version: "1.0", category: "security", authority: "Internal", description: "", controls: [{ ...EMPTY_CONTROL }] });
  const [newControl, setNewControl] = useState<ControlDraft>({ ...EMPTY_CONTROL, id: "CTRL-02", title: "", objective: "" });
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const [notice, setNotice] = useState("");

  const load = useCallback(async (id: string) => {
    if (!id) { setItems([]); setLoading(false); return; }
    setLoading(true); setError("");
    try { setItems(await customFrameworkApi.list(id, true)); }
    catch (e) { setError(e instanceof Error ? e.message : copy.error); }
    finally { setLoading(false); }
  }, [copy.error]);

  useEffect(() => {
    const sync = () => setClientId(getSelectedClient());
    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    return () => { window.removeEventListener("compliance:client-changed", sync); window.removeEventListener("storage", sync); };
  }, []);

  useEffect(() => { setSelected(null); void load(clientId); }, [clientId, load]);

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return items.filter((item) => (filter === "all" || item.status === filter) && (!needle || `${item.name} ${item.slug} ${item.description} ${item.authority} ${item.category}`.toLowerCase().includes(needle)));
  }, [items, filter, query]);

  const counts = useMemo(() => ({ all: items.length, active: items.filter((x) => x.status === "active").length, draft: items.filter((x) => x.status === "draft").length, archived: items.filter((x) => x.status === "archived").length }), [items]);

  const refreshSelected = async (id: string) => {
    const updated = await customFrameworkApi.get(clientId, id);
    setSelected(updated);
    setItems((current) => current.map((item) => item.id === id ? updated : item));
    return updated;
  };

  async function openFramework(id: string) {
    setActionError(""); setSelected(null); setBusy(true);
    try {
      const result = await customFrameworkApi.get(clientId, id);
      setSelected(result);
      const first = result.controls[0];
      if (first) selectControl(first);
    } catch (e) { setActionError(e instanceof Error ? e.message : copy.error); }
    finally { setBusy(false); }
  }

  function selectControl(control: CustomFrameworkControl) {
    setSelectedControlId(control.id);
    setAssessment({ state: control.state, owner: control.owner || "", due: control.due || "", notes: control.notes || "" });
    setDefinitionDraft({ title: control.title, objective: control.objective, guidance: control.guidance || "", evidence: control.evidence.join(", "), mapsTo: control.maps_to.join(", "), weight: String(control.weight || 1) });
  }

  async function createFramework() {
    if (!clientId) { setActionError(copy.needClient); return; }
    if (!draft.controls.length) { setActionError(copy.oneControl); return; }
    setBusy(true); setActionError("");
    try {
      const created = await customFrameworkApi.create(clientId, { ...draft, controls: draft.controls.map((control) => ({ id: control.id, title: control.title, objective: control.objective, guidance: control.guidance, evidence: splitItems(control.evidence), maps_to: splitItems(control.mapsTo), weight: Number(control.weight) || 1 })) });
      setItems((current) => [created, ...current]);
      setShowCreate(false); setDraft({ name: "", version: "1.0", category: "security", authority: "Internal", description: "", controls: [{ ...EMPTY_CONTROL }] });
      setNotice(fr ? "Référentiel créé en brouillon." : "Framework created as a draft.");
      setSelected(created); selectControl(created.controls[0]);
    } catch (e) { setActionError(e instanceof Error ? e.message : copy.saveError); }
    finally { setBusy(false); }
  }

  async function cloneFramework() {
    if (!selected) return;
    setBusy(true); setActionError("");
    try {
      const cloned = await customFrameworkApi.clone(clientId, selected.id);
      setItems((current) => [cloned, ...current]);
      setSelected(cloned);
      if (cloned.controls[0]) selectControl(cloned.controls[0]);
      setNotice(fr ? `Version ${cloned.version} créée en brouillon.` : `Version ${cloned.version} created as a draft.`);
    } catch (e) { setActionError(e instanceof Error ? e.message : copy.saveError); }
    finally { setBusy(false); }
  }

  async function saveDefinition() {
    if (!selected || !selectedControlId) return;
    setBusy(true); setActionError("");
    try {
      const updated = await customFrameworkApi.patchControl(clientId, selected.id, selectedControlId, { title: definitionDraft.title, objective: definitionDraft.objective, guidance: definitionDraft.guidance, evidence: splitItems(definitionDraft.evidence), maps_to: splitItems(definitionDraft.mapsTo), weight: Number(definitionDraft.weight) || 1 });
      setSelected(updated);
      setItems((current) => current.map((item) => item.id === updated.id ? updated : item));
      const control = updated.controls.find((item) => item.id === selectedControlId);
      if (control) selectControl(control);
      setNotice(copy.definitionSaved);
    } catch (e) { setActionError(e instanceof Error ? e.message : copy.saveError); }
    finally { setBusy(false); }
  }

  async function saveAssessment() {
    if (!selected || !selectedControlId) return;
    setBusy(true); setActionError("");
    try {
      const updated = await customFrameworkApi.setState(clientId, selected.id, selectedControlId, assessment);
      setSelected(updated); setItems((current) => current.map((item) => item.id === updated.id ? updated : item));
      setNotice(copy.saved);
    } catch (e) { setActionError(e instanceof Error ? e.message : copy.saveError); }
    finally { setBusy(false); }
  }

  async function addControl() {
    if (!selected || !newControl.id.trim() || newControl.title.trim().length < 3) return;
    setBusy(true); setActionError("");
    try {
      const updated = await customFrameworkApi.addControl(clientId, selected.id, { id: newControl.id, title: newControl.title, objective: newControl.objective, guidance: newControl.guidance, evidence: splitItems(newControl.evidence), maps_to: splitItems(newControl.mapsTo), weight: Number(newControl.weight) || 1 });
      setSelected(updated); setItems((current) => current.map((item) => item.id === updated.id ? updated : item));
      setNewControl({ ...EMPTY_CONTROL, id: `CTRL-${String(updated.controls.length + 1).padStart(2, "0")}`, title: "", objective: "" });
      const last = updated.controls[updated.controls.length - 1];
      if (last) selectControl(last);
      setNotice(copy.controlAdded);
    } catch (e) { setActionError(e instanceof Error ? e.message : copy.saveError); }
    finally { setBusy(false); }
  }

  async function changeStatus(status: "active" | "archived") {
    if (!selected) return;
    setBusy(true); setActionError("");
    try {
      const updated = await customFrameworkApi.patch(clientId, selected.id, { status });
      setSelected(updated); setItems((current) => current.map((item) => item.id === updated.id ? updated : item));
      setNotice(status === "active" ? (fr ? "Référentiel activé." : "Framework activated.") : (fr ? "Référentiel archivé." : "Framework archived."));
    } catch (e) { setActionError(e instanceof Error ? e.message : copy.saveError); }
    finally { setBusy(false); }
  }

  const stateLabel = (state: string) => ({ not_assessed: copy.notAssessed, implemented: copy.done, partial: copy.partialState, gap: copy.gap, not_applicable: copy.na }[state] || state);
  const stateTone = (state: string) => state === "implemented" ? "text-ok border-ok-soft bg-ok-soft" : state === "gap" ? "text-bad border-bad-soft bg-bad-soft" : state === "partial" ? "text-warn border-warn-soft bg-warn-soft" : "text-dim border-line bg-tint-4";
  const selectedControl = selected?.controls.find((control) => control.id === selectedControlId) || null;

  return (
    <AppShell>
      <header className="mb-6 flex flex-wrap items-end justify-between gap-3">
        <div className="max-w-3xl"><p className="eyebrow">{copy.eyebrow}</p><h1 className="mt-1.5 h1">{copy.title}</h1><p className="mt-2 text-[13px] leading-relaxed text-dim">{copy.lead}</p></div>
        <div className="flex flex-wrap gap-2"><Link href="/templates" className="btn-secondary h-9 px-3 text-[12px]"><IconLayers size={15} />{copy.library}</Link><button className="btn-primary h-9 px-3 text-[12px]" onClick={() => { setShowCreate(true); setActionError(""); }}><IconPlus size={15} />{copy.create}</button></div>
      </header>

      {!clientId && <div className="mb-4 rounded-xl border border-warn-soft bg-warn-soft px-3 py-2.5 text-[12px] text-warn">{copy.noClient}</div>}
      {notice && <div className="mb-4 flex items-center justify-between gap-3 rounded-xl border border-ok-soft bg-ok-soft/40 px-3 py-2.5 text-[12px] text-ok"><span className="flex items-center gap-2"><IconCheck size={15} />{notice}</span><button onClick={() => setNotice("")} aria-label={copy.close}><IconClose size={14} /></button></div>}
      {actionError && <div className="mb-4 rounded-xl border border-bad-soft bg-bad-soft px-3 py-2.5 text-[12px] text-bad">{actionError}</div>}

      <div className="mb-4 grid grid-cols-2 gap-2 lg:grid-cols-4">
        {[{ label: copy.all, value: counts.all }, { label: copy.active, value: counts.active }, { label: copy.draft, value: counts.draft }, { label: copy.archived, value: counts.archived }].map((metric) => <div key={metric.label} className="metric"><p className="text-[10px] font-medium uppercase tracking-[.12em] text-mute">{metric.label}</p><p className="mt-1 text-[22px] font-semibold tabular-nums text-[var(--text)]">{metric.value}</p></div>)}
      </div>

      <div className="card mb-4 space-y-3">
        <div className="relative"><IconSearch size={15} className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-mute" /><input className="input h-10 w-full ps-9" value={query} onChange={(event) => setQuery(event.target.value)} placeholder={copy.search} /></div>
        <div className="flex flex-wrap gap-1.5">{[{ id: "all", label: copy.all, count: counts.all }, { id: "active", label: copy.active, count: counts.active }, { id: "draft", label: copy.draft, count: counts.draft }, { id: "archived", label: copy.archived, count: counts.archived }].map((tab) => <button key={tab.id} onClick={() => setFilter(tab.id)} aria-pressed={filter === tab.id} className={filter === tab.id ? "btn-primary h-8 px-3 text-[11px]" : "btn-secondary h-8 px-3 text-[11px]"}>{tab.label}<span className="ms-1 opacity-70">{tab.count}</span></button>)}</div>
      </div>

      {loading ? <div className="card flex items-center gap-2 py-8 text-[12px] text-dim"><IconRefresh size={15} className="animate-spin" />{copy.loading}</div> : error ? <div className="card flex flex-col items-center gap-3 py-10 text-center"><IconAlert size={22} className="text-bad" /><p className="text-[13px] text-dim">{copy.error}</p><button className="btn-secondary h-8 px-3 text-[11px]" onClick={() => void load(clientId)}>{copy.retry}</button></div> : visible.length === 0 ? <div className="card flex flex-col items-center gap-3 py-12 text-center"><span className="flex h-12 w-12 items-center justify-center rounded-2xl border border-line bg-tint-4 text-accent"><IconLayers size={22} /></span><h2 className="text-[14px] font-semibold text-[var(--text)]">{copy.empty}</h2><p className="max-w-sm text-[12px] leading-relaxed text-dim">{copy.emptyText}</p><div className="flex flex-wrap justify-center gap-2"><button className="btn-primary h-8 px-3 text-[11px]" onClick={() => setShowCreate(true)}>{copy.create}</button><Link href="/templates" className="btn-secondary h-8 px-3 text-[11px]">{copy.library}</Link></div></div> : (
        <div className="grid gap-3 xl:grid-cols-2">{visible.map((item) => {
          const pct = item.summary.readiness_pct;
          return <button key={item.id} onClick={() => void openFramework(item.id)} className="card card-hover group text-start">
            <div className="flex items-start justify-between gap-3"><div className="flex min-w-0 items-start gap-3"><span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--accent-border)] bg-[var(--accent-tint)] text-accent"><IconShield size={18} /></span><div className="min-w-0"><h2 className="truncate text-[14px] font-semibold text-[var(--text)]">{item.name}</h2><p className="mt-1 text-[10.5px] text-mute">{item.authority} · v{item.version} · {item.category}</p></div></div><span className={`pill shrink-0 border text-[10px] ${item.status === "active" ? "border-ok-soft bg-ok-soft text-ok" : item.status === "archived" ? "border-line bg-tint-4 text-mute" : "border-warn-soft bg-warn-soft text-warn"}`}>{item.status === "active" ? copy.activeLabel : item.status === "archived" ? copy.archivedLabel : copy.draftLabel}</span></div>
            {item.description && <p className="mt-3 line-clamp-2 text-[11.5px] leading-relaxed text-dim">{item.description}</p>}
            <div className="mt-4 flex items-end justify-between gap-3"><div className="min-w-0 flex-1"><div className="mb-1.5 flex items-center justify-between text-[10px]"><span className="text-mute">{copy.readiness}</span><span className="font-semibold tabular-nums text-[var(--text)]">{pct === null ? "—" : `${pct}%`}</span></div><div className="h-1.5 overflow-hidden rounded-full bg-tint-3"><div className={`h-full rounded-full ${readinessTone(pct)}`} style={{ width: `${pct ?? 0}%` }} /></div></div><span className="shrink-0 text-[10.5px] text-mute">{item.control_count} {copy.controls}<IconChevronRight size={13} className="ms-1 inline-block transition-transform group-hover:translate-x-0.5" /></span></div>
            <div className="mt-3 flex flex-wrap gap-3 border-t border-line pt-3 text-[10px] text-mute"><span>{item.summary.implemented} {copy.implemented}</span><span>{item.summary.partial} {copy.partial}</span><span>{item.summary.gap} {copy.gaps}</span><span>{item.summary.not_assessed} {copy.unassessed}</span></div>
          </button>;
        })}</div>
      )}

      <div className="mt-5 rounded-xl border border-line bg-tint-4 px-3.5 py-3 text-[10.5px] leading-relaxed text-mute">{copy.baseline}</div>

      {showCreate && <div className="fixed inset-0 z-50 flex items-center justify-center bg-[var(--scrim-60)] p-3" role="dialog" aria-modal="true" aria-label={copy.createTitle}>
        <button className="absolute inset-0" onClick={() => setShowCreate(false)} aria-label={copy.close} />
        <section className="animate-in relative max-h-[92vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-line bg-[var(--bg-soft)] shadow-[var(--shadow-3)]">
          <header className="flex items-start justify-between border-b border-line px-5 py-4"><div><p className="eyebrow">{copy.eyebrow}</p><h2 className="mt-1 text-[18px] font-semibold text-[var(--text)]">{copy.createTitle}</h2><p className="mt-1 text-[11px] text-dim">{copy.createLead}</p></div><button onClick={() => setShowCreate(false)} className="btn-ghost h-8 w-8 p-0" aria-label={copy.close}><IconClose size={16} /></button></header>
          <div className="grid gap-4 p-5 md:grid-cols-2">
            <label className="block md:col-span-2"><span className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[.1em] text-mute">{copy.name}</span><input className="input h-10 w-full" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} placeholder={fr ? "Ex. Référentiel de sécurité cloud" : "e.g. Cloud Security Baseline"} /></label>
            <label className="block"><span className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[.1em] text-mute">{copy.version}</span><input className="input h-10 w-full" value={draft.version} onChange={(e) => setDraft({ ...draft, version: e.target.value })} /></label>
            <label className="block"><span className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[.1em] text-mute">{copy.category}</span><select className="input h-10 w-full" value={draft.category} onChange={(e) => setDraft({ ...draft, category: e.target.value })}>{Object.entries(copy.categoryOptions).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
            <label className="block md:col-span-2"><span className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[.1em] text-mute">{copy.authority}</span><input className="input h-10 w-full" value={draft.authority} onChange={(e) => setDraft({ ...draft, authority: e.target.value })} /></label>
            <label className="block md:col-span-2"><span className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[.1em] text-mute">{copy.description}</span><textarea className="input min-h-20 w-full py-2" value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} /></label>
            <div className="md:col-span-2"><div className="mb-2 flex items-center justify-between"><p className="panel-title">{copy.control} · {draft.controls.length}</p><button className="btn-secondary h-7 px-2.5 text-[10px]" onClick={() => setDraft({ ...draft, controls: [...draft.controls, { ...EMPTY_CONTROL, id: `CTRL-${String(draft.controls.length + 1).padStart(2, "0")}`, title: "", objective: "" }] })}><IconPlus size={12} />{copy.addControl}</button></div><div className="space-y-3">{draft.controls.map((control, index) => <div key={index} className="rounded-xl border border-line bg-[var(--panel)] p-3"><div className="grid gap-2 md:grid-cols-[130px_1fr_34px]"><input className="input h-9" aria-label={copy.controlId} value={control.id} onChange={(e) => setDraft({ ...draft, controls: draft.controls.map((c, i) => i === index ? { ...c, id: e.target.value } : c) })} /><input className="input h-9" aria-label={copy.controlTitle} value={control.title} onChange={(e) => setDraft({ ...draft, controls: draft.controls.map((c, i) => i === index ? { ...c, title: e.target.value } : c) })} placeholder={copy.controlTitle} /><button disabled={draft.controls.length === 1} className="btn-ghost h-9 w-8 p-0 text-bad" onClick={() => setDraft({ ...draft, controls: draft.controls.filter((_, i) => i !== index) })} aria-label={copy.delete}><IconTrash size={14} /></button></div><textarea className="input mt-2 min-h-16 w-full py-2" value={control.objective} onChange={(e) => setDraft({ ...draft, controls: draft.controls.map((c, i) => i === index ? { ...c, objective: e.target.value } : c) })} placeholder={copy.objective} /><textarea className="input mt-2 min-h-14 w-full py-2" value={control.guidance} onChange={(e) => setDraft({ ...draft, controls: draft.controls.map((c, i) => i === index ? { ...c, guidance: e.target.value } : c) })} placeholder={copy.guidance} /><div className="mt-2 grid gap-2 md:grid-cols-2"><input className="input h-9" value={control.evidence} onChange={(e) => setDraft({ ...draft, controls: draft.controls.map((c, i) => i === index ? { ...c, evidence: e.target.value } : c) })} placeholder={copy.evidenceHint} aria-label={copy.evidence} /><input className="input h-9" value={control.mapsTo} onChange={(e) => setDraft({ ...draft, controls: draft.controls.map((c, i) => i === index ? { ...c, mapsTo: e.target.value } : c) })} placeholder={copy.mappingHint} aria-label={copy.mappings} /><input type="number" min="0.1" max="10" step="0.1" className="input h-9 md:col-span-2" value={control.weight} onChange={(e) => setDraft({ ...draft, controls: draft.controls.map((c, i) => i === index ? { ...c, weight: e.target.value } : c) })} aria-label={copy.weight} /></div></div>)}</div></div>
          </div>
          <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-5 py-4"><p className="text-[10.5px] text-mute">{copy.baseline}</p><div className="flex gap-2"><button className="btn-secondary h-9 px-3 text-[11px]" onClick={() => setShowCreate(false)}>{copy.cancel}</button><button className="btn-primary h-9 px-4 text-[11px]" disabled={busy || draft.name.trim().length < 3 || draft.controls.some((c) => c.id.trim().length < 1 || c.title.trim().length < 3)} onClick={() => void createFramework()}>{busy ? copy.creating : copy.createButton}</button></div></footer>
        </section>
      </div>}

      {selected && <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-label={selected.name}><button className="absolute inset-0 bg-[var(--scrim-60)] backdrop-blur-sm" onClick={() => setSelected(null)} aria-label={copy.close} /><section className="animate-in relative flex h-full w-full max-w-5xl flex-col border-s border-line bg-[var(--bg-soft)] shadow-[var(--shadow-3)]">
        <header className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-5 py-4"><div><p className="eyebrow">{copy.details} · {selected.authority}</p><h2 className="mt-1 text-[18px] font-semibold text-[var(--text)]">{selected.name}</h2><p className="mt-1 text-[11px] text-dim">{selected.slug} · v{selected.version} · {selected.category}</p></div><div className="flex flex-wrap items-center gap-2">{selected.status !== "draft" && <button disabled={busy} className="btn-secondary h-8 px-3 text-[11px]" onClick={() => void cloneFramework()}><IconLayers size={13} />{copy.nextVersion}</button>}{selected.status === "draft" && <button disabled={busy} className="btn-primary h-8 px-3 text-[11px]" onClick={() => void changeStatus("active")}>{copy.activate}</button>}{selected.status !== "archived" && <button disabled={busy} className="btn-secondary h-8 px-3 text-[11px]" onClick={() => void changeStatus("archived")}>{copy.archive}</button>}<button onClick={() => setSelected(null)} className="btn-ghost h-8 w-8 p-0" aria-label={copy.close}><IconClose size={16} /></button></div></header>
        <div className="grid min-h-0 flex-1 md:grid-cols-[minmax(0,1fr)_340px]">
          <div className="min-h-0 overflow-y-auto border-e border-line p-4 md:p-5"><div className="mb-4 grid grid-cols-2 gap-2 sm:grid-cols-4"><div className="metric"><p className="text-[10px] text-mute">{copy.readiness}</p><p className="mt-1 text-[20px] font-semibold tabular-nums">{selected.summary.readiness_pct === null ? "—" : `${selected.summary.readiness_pct}%`}</p></div><div className="metric"><p className="text-[10px] text-mute">{copy.implemented}</p><p className="mt-1 text-[20px] font-semibold tabular-nums text-ok">{selected.summary.implemented}</p></div><div className="metric"><p className="text-[10px] text-mute">{copy.gaps}</p><p className="mt-1 text-[20px] font-semibold tabular-nums text-bad">{selected.summary.gap}</p></div><div className="metric"><p className="text-[10px] text-mute">{copy.unassessed}</p><p className="mt-1 text-[20px] font-semibold tabular-nums">{selected.summary.not_assessed}</p></div></div>
            <div className="mb-3 flex items-center justify-between"><p className="panel-title">{selected.control_count} {copy.controls}</p>{selected.status === "draft" && <span className="pill border border-warn-soft bg-warn-soft text-warn">{copy.draftLabel}</span>}</div>
            <div className="space-y-2">{selected.controls.map((control) => <button key={control.id} onClick={() => selectControl(control)} className={`w-full rounded-xl border p-3 text-start transition-colors ${selectedControlId === control.id ? "border-[var(--accent-border)] bg-[var(--accent-tint)]" : "border-line bg-[var(--panel)] hover:bg-tint-4"}`}><div className="flex items-start justify-between gap-2"><div className="min-w-0"><p className="text-[10px] font-semibold text-accent">{control.id}</p><p className="mt-0.5 text-[12px] font-semibold text-[var(--text)]">{control.title}</p><p className="mt-1 line-clamp-2 text-[10.5px] leading-relaxed text-dim">{control.objective}</p></div><span className={`pill shrink-0 border text-[9px] ${stateTone(control.state)}`}>{stateLabel(control.state)}</span></div></button>)}</div>
            {selected.status === "draft" && <div className="mt-4 rounded-xl border border-dashed border-line p-3"><p className="mb-2 text-[11px] font-semibold text-[var(--text)]">{copy.addControl}</p><div className="grid gap-2 sm:grid-cols-[120px_1fr]"><input className="input h-9" value={newControl.id} onChange={(e) => setNewControl({ ...newControl, id: e.target.value })} placeholder={copy.controlId} /><input className="input h-9" value={newControl.title} onChange={(e) => setNewControl({ ...newControl, title: e.target.value })} placeholder={copy.controlTitle} /></div><textarea className="input mt-2 min-h-16 w-full py-2" value={newControl.objective} onChange={(e) => setNewControl({ ...newControl, objective: e.target.value })} placeholder={copy.objective} /><textarea className="input mt-2 min-h-14 w-full py-2" value={newControl.guidance} onChange={(e) => setNewControl({ ...newControl, guidance: e.target.value })} placeholder={copy.guidance} /><div className="mt-2 grid gap-2 sm:grid-cols-2"><input className="input h-9" value={newControl.evidence} onChange={(e) => setNewControl({ ...newControl, evidence: e.target.value })} placeholder={copy.evidenceHint} aria-label={copy.evidence} /><input className="input h-9" value={newControl.mapsTo} onChange={(e) => setNewControl({ ...newControl, mapsTo: e.target.value })} placeholder={copy.mappingHint} aria-label={copy.mappings} /><input type="number" min="0.1" max="10" step="0.1" className="input h-9 sm:col-span-2" value={newControl.weight} onChange={(e) => setNewControl({ ...newControl, weight: e.target.value })} aria-label={copy.weight} /></div><button disabled={busy || newControl.id.trim().length < 1 || newControl.title.trim().length < 3} className="btn-secondary mt-2 h-8 px-3 text-[11px]" onClick={() => void addControl()}><IconPlus size={13} />{copy.add}</button></div>}
          </div>
          <aside className="min-h-0 overflow-y-auto p-4 md:p-5"><p className="panel-title mb-3">{selectedControl ? `${selectedControl.id} · ${copy.state}` : copy.state}</p>{selectedControl ? <>{selected.status === "draft" && <div className="mb-4 rounded-xl border border-[var(--accent-border)] bg-[var(--accent-tint)] p-3"><p className="mb-2 text-[10px] font-semibold uppercase tracking-[.1em] text-accent">{copy.editDefinition}</p><div className="space-y-2"><input className="input h-9 w-full" value={definitionDraft.title} onChange={(e) => setDefinitionDraft({ ...definitionDraft, title: e.target.value })} /><textarea className="input min-h-20 w-full py-2" value={definitionDraft.objective} onChange={(e) => setDefinitionDraft({ ...definitionDraft, objective: e.target.value })} placeholder={copy.objective} /><textarea className="input min-h-16 w-full py-2" value={definitionDraft.guidance} onChange={(e) => setDefinitionDraft({ ...definitionDraft, guidance: e.target.value })} placeholder={copy.guidance} /><input className="input h-9 w-full" value={definitionDraft.evidence} onChange={(e) => setDefinitionDraft({ ...definitionDraft, evidence: e.target.value })} placeholder={copy.evidenceHint} aria-label={copy.evidence} /><input className="input h-9 w-full" value={definitionDraft.mapsTo} onChange={(e) => setDefinitionDraft({ ...definitionDraft, mapsTo: e.target.value })} placeholder={copy.mappingHint} aria-label={copy.mappings} /><label className="block"><span className="mb-1 block text-[9px] text-mute">{copy.weight}</span><input type="number" min="0.1" max="10" step="0.1" className="input h-9 w-full" value={definitionDraft.weight} onChange={(e) => setDefinitionDraft({ ...definitionDraft, weight: e.target.value })} /></label><button disabled={busy || definitionDraft.title.trim().length < 3 || Number(definitionDraft.weight) < 0.1 || Number(definitionDraft.weight) > 10} className="btn-secondary h-8 w-full justify-center text-[10.5px]" onClick={() => void saveDefinition()}>{copy.saveDefinition}</button></div></div>}<div className="space-y-3"><div><label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[.1em] text-mute">{copy.state}</label><select className="input h-10 w-full" value={assessment.state} onChange={(e) => setAssessment({ ...assessment, state: e.target.value })}>{CONTROL_STATES.map((state) => <option key={state} value={state}>{stateLabel(state)}</option>)}</select></div><div><label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[.1em] text-mute">{copy.owner}</label><input className="input h-9 w-full" value={assessment.owner} onChange={(e) => setAssessment({ ...assessment, owner: e.target.value })} placeholder="name@company.com" /></div><div><label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[.1em] text-mute">{copy.due}</label><input type="date" className="input h-9 w-full" value={assessment.due} onChange={(e) => setAssessment({ ...assessment, due: e.target.value })} /></div><div><label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[.1em] text-mute">{copy.notes}</label><textarea className="input min-h-32 w-full py-2" value={assessment.notes} onChange={(e) => setAssessment({ ...assessment, notes: e.target.value })} placeholder={selectedControl.objective} /></div><button disabled={busy} className="btn-primary h-9 w-full justify-center text-[11px]" onClick={() => void saveAssessment()}>{busy ? copy.saving : copy.save}</button></div><div className="mt-5 rounded-xl border border-line bg-tint-4 p-3"><div className="flex items-center justify-between"><p className="text-[10px] font-semibold text-[var(--text)]">{copy.evidence}</p><span className="text-[9px] text-mute">×{selectedControl.weight}</span></div><ul className="mt-2 space-y-1.5">{selectedControl.evidence.map((item) => <li key={item} className="flex gap-2 text-[10.5px] text-dim"><IconCheck size={12} className="mt-0.5 shrink-0 text-mute" />{item}</li>)}</ul>{selectedControl.maps_to.length > 0 && <div className="mt-3 border-t border-line pt-2.5"><p className="text-[9px] font-semibold uppercase tracking-[.1em] text-mute">{copy.mappings}</p><div className="mt-1.5 flex flex-wrap gap-1">{selectedControl.maps_to.map((id) => <span key={id} className="rounded-md border border-line bg-[var(--panel)] px-1.5 py-1 text-[9px] text-dim">{id}</span>)}</div></div>}</div></> : <p className="text-[11px] text-dim">{copy.emptyText}</p>}
            <div className="mt-5 rounded-xl border border-line bg-tint-4 p-3"><p className="text-[10px] font-semibold text-[var(--text)]">{copy.locked}</p><p className="mt-1 text-[10px] leading-relaxed text-mute">{copy.baseline}</p></div>
          </aside>
        </div>
      </section></div>}
    </AppShell>
  );
}
