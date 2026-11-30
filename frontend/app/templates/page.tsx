"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { AppShell } from "@/components/AppShell";
import { useI18n } from "@/lib/locale";
import { getSelectedClient, templateApi, type TemplateDetail, type TemplateSummary } from "@/lib/api";
import { IconCheck, IconClipboard, IconDoc, IconLayers, IconRefresh, IconSearch, IconShield, IconSparkles, IconX } from "@/components/ui/Icons";

type TemplateType = "all" | "policy" | "risk" | "questionnaire" | "framework";

const TYPE_META: Record<Exclude<TemplateType, "all">, { label: string; icon: React.ReactNode; tint: string }> = {
  policy: { label: "Policies", icon: <IconDoc size={17} />, tint: "border-info-soft bg-info-soft text-info" },
  risk: { label: "Risk scenarios", icon: <IconShield size={17} />, tint: "border-warn-soft bg-warn-soft text-warn" },
  questionnaire: { label: "Questionnaires", icon: <IconClipboard size={17} />, tint: "border-ok-soft bg-ok-soft text-ok" },
  framework: { label: "Framework starters", icon: <IconLayers size={17} />, tint: "border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent-soft-text)]" },
};

const DESTINATION: Record<string, string> = {
  policy: "/policies",
  risk: "/risks",
  questionnaire: "/questionnaires",
  framework: "/frameworks/custom",
};

export default function TemplatesPage() {
  const router = useRouter();
  const { locale } = useI18n();
  const fr = locale === "fr";
  const copy = fr ? {
    eyebrow: "PROGRAMME · ACCÉLÉRATEURS", title: "Bibliothèque de modèles", lead: "Démarrez avec des procédures, des scénarios de risque, des questionnaires et des référentiels réutilisables. Chaque modèle crée un véritable élément dans votre espace de travail.", search: "Rechercher un modèle, un contrôle ou un thème…", all: "Tout", policy: "Politiques", risk: "Risques", questionnaire: "Questionnaires", framework: "Référentiels", noClient: "Sélectionnez un espace client avant d'appliquer un modèle.", use: "Utiliser le modèle", preview: "Aperçu", items: "éléments", tags: "Thèmes", refs: "Référentiels associés", note: "Les modèles de référentiel sont des bases internes KratoSsec. Ils ne constituent pas une certification ni une reproduction intégrale d'une norme publiée.", empty: "Aucun modèle trouvé", emptyText: "Essayez un autre terme ou retirez les filtres.", loading: "Chargement de la bibliothèque…", error: "La bibliothèque n'a pas pu être chargée.", retry: "Réessayer", working: "Création…", success: "Élément créé", open: "Ouvrir l'élément", close: "Fermer", created: "a été créé dans cet espace client.", version: "Version", source: "Bibliothèque KratoSsec", frameworkNote: "Contrôles de base", questionNote: "Questions prêtes à compléter", policyNote: "Brouillon modifiable", riskNote: "Risque ouvert, sans réduction présumée"
  } : {
    eyebrow: "PROGRAM · ACCELERATORS", title: "Template library", lead: "Start with reusable policies, risk scenarios, questionnaires and framework blueprints. Every template creates a real record in your workspace.", search: "Search templates, controls or topics…", all: "All templates", policy: "Policies", risk: "Risk scenarios", questionnaire: "Questionnaires", framework: "Framework starters", noClient: "Select a client workspace before applying a template.", use: "Use template", preview: "Preview", items: "items", tags: "Topics", refs: "Related frameworks", note: "Framework starter kits are KratoSsec internal baselines. They are not certifications or complete reproductions of published standards.", empty: "No templates found", emptyText: "Try another search term or clear the filters.", loading: "Loading template library…", error: "The template library could not be loaded.", retry: "Try again", working: "Creating…", success: "Record created", open: "Open record", close: "Close", created: "was created in this client workspace.", version: "Version", source: "KratoSsec library", frameworkNote: "Starter controls", questionNote: "Questions ready to complete", policyNote: "Editable draft", riskNote: "Open risk, no mitigation assumed"
  };
  const [clientId, setClientId] = useState("");
  const [templates, setTemplates] = useState<TemplateSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [type, setType] = useState<TemplateType>("all");
  const [selected, setSelected] = useState<TemplateDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [applying, setApplying] = useState("");
  const [created, setCreated] = useState<{ id: string; type: string; name: string } | null>(null);
  const [actionError, setActionError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const result = await templateApi.list();
      setTemplates(result.templates);
    } catch (e) {
      setError(e instanceof Error ? e.message : "");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const sync = () => setClientId(getSelectedClient());
    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener("compliance:client-changed", sync);
      window.removeEventListener("storage", sync);
    };
  }, []);

  useEffect(() => { void load(); }, [load]);

  const counts = useMemo(() => ({
    all: templates.length,
    policy: templates.filter((item) => item.type === "policy").length,
    risk: templates.filter((item) => item.type === "risk").length,
    questionnaire: templates.filter((item) => item.type === "questionnaire").length,
    framework: templates.filter((item) => item.type === "framework").length,
  }), [templates]);

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return templates.filter((item) => {
      if (type !== "all" && item.type !== type) return false;
      if (!needle) return true;
      return `${item.name} ${item.description} ${item.tags.join(" ")} ${item.framework_refs.join(" ")}`.toLowerCase().includes(needle);
    });
  }, [templates, query, type]);

  async function preview(item: TemplateSummary) {
    setSelected(null);
    setDetailLoading(true);
    setActionError("");
    try {
      setSelected(await templateApi.get(item.id));
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "");
    } finally {
      setDetailLoading(false);
    }
  }

  async function apply(item: TemplateSummary | TemplateDetail) {
    if (!clientId) {
      setActionError(copy.noClient);
      return;
    }
    setApplying(item.id);
    setActionError("");
    try {
      const result = await templateApi.apply(clientId, item.id);
      setCreated({ id: result.id, type: result.type, name: result.name });
      setSelected(null);
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "");
    } finally {
      setApplying("");
    }
  }

  const tabs: { id: TemplateType; label: string; count: number }[] = [
    { id: "all", label: copy.all, count: counts.all },
    { id: "policy", label: copy.policy, count: counts.policy },
    { id: "risk", label: copy.risk, count: counts.risk },
    { id: "questionnaire", label: copy.questionnaire, count: counts.questionnaire },
    { id: "framework", label: copy.framework, count: counts.framework },
  ];

  return (
    <AppShell>
      <header className="mb-6 flex flex-wrap items-end justify-between gap-3">
        <div className="max-w-3xl">
          <p className="eyebrow">{copy.eyebrow}</p>
          <h1 className="mt-1.5 h1">{copy.title}</h1>
          <p className="mt-2 text-[13px] leading-relaxed text-dim">{copy.lead}</p>
        </div>
        <Link href="/frameworks/custom" className="btn-secondary h-9 px-3 text-[12px]">
          <IconLayers size={15} />
          {fr ? "Créer un référentiel" : "Build a framework"}
        </Link>
      </header>

      {created && (
        <div className="card mb-4 flex flex-wrap items-center justify-between gap-3 border-ok-soft bg-ok-soft/30">
          <div className="flex items-center gap-2.5">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-ok-soft bg-ok-soft text-ok"><IconCheck size={16} /></span>
            <div>
              <p className="text-[12.5px] font-semibold text-[var(--text)]">{copy.success}: {created.name}</p>
              <p className="text-[11px] text-dim">{created.name} {copy.created}</p>
            </div>
          </div>
          <button className="btn-primary h-8 px-3 text-[11.5px]" onClick={() => router.push(`${DESTINATION[created.type]}`)}>{copy.open}</button>
        </div>
      )}

      {actionError && <div className="mb-4 rounded-xl border border-bad-soft bg-bad-soft px-3 py-2.5 text-[12px] text-bad">{actionError}</div>}
      {!clientId && <div className="mb-4 rounded-xl border border-warn-soft bg-warn-soft px-3 py-2.5 text-[12px] text-warn">{copy.noClient}</div>}

      <div className="card mb-4 space-y-3">
        <div className="relative">
          <IconSearch size={15} className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-mute" />
          <input className="input h-10 w-full ps-9" value={query} onChange={(event) => setQuery(event.target.value)} placeholder={copy.search} />
        </div>
        <div className="flex flex-wrap gap-1.5">
          {tabs.map((tab) => (
            <button key={tab.id} onClick={() => setType(tab.id)} aria-pressed={type === tab.id} className={type === tab.id ? "btn-primary h-8 px-3 text-[11.5px]" : "btn-ghost h-8 px-3 text-[11.5px]"}>
              {tab.label}<span className="ms-1.5 tabular-nums opacity-70">{tab.count}</span>
            </button>
          ))}
        </div>
      </div>

      {loading ? (
        <div className="card flex min-h-[220px] items-center justify-center gap-2 text-[12px] text-mute"><IconRefresh size={15} className="animate-spin" />{copy.loading}</div>
      ) : error ? (
        <div className="card flex min-h-[220px] flex-col items-center justify-center gap-3 text-center"><p className="text-[13px] text-bad">{copy.error}</p><button className="btn-ghost h-8 px-3" onClick={() => void load()}>{copy.retry}</button></div>
      ) : visible.length === 0 ? (
        <div className="card flex min-h-[220px] flex-col items-center justify-center gap-1.5 text-center"><IconSearch size={22} className="text-mute" /><p className="text-[13px] font-semibold text-[var(--text)]">{copy.empty}</p><p className="text-[11.5px] text-dim">{copy.emptyText}</p></div>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {visible.map((item) => {
            const meta = TYPE_META[item.type];
            return (
              <article key={item.id} className="card card-hover flex min-h-[248px] flex-col">
                <div className="mb-3 flex items-center justify-between gap-2">
                  <span className={`pill border text-[10px] ${meta.tint}`}>{meta.icon}{item.type === "risk" ? copy.risk : item.type === "policy" ? copy.policy : item.type === "questionnaire" ? copy.questionnaire : copy.framework}</span>
                  <span className="text-[10px] text-mute">{copy.version} {item.version}</span>
                </div>
                <h2 className="text-[14px] font-semibold leading-snug text-[var(--text)]">{item.name}</h2>
                <p className="mt-2 flex-1 text-[11.5px] leading-relaxed text-dim">{item.description}</p>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {item.tags.slice(0, 4).map((tag) => <span key={tag} className="rounded-md border border-line bg-tint-4 px-1.5 py-1 text-[9.5px] text-mute">{tag}</span>)}
                </div>
                <div className="mt-3 flex items-center justify-between border-t border-line-soft pt-3">
                  <span className="text-[10.5px] tabular-nums text-mute">{item.item_count} {copy.items}</span>
                  <div className="flex gap-1.5">
                    <button className="btn-ghost h-8 px-2.5 text-[11px]" onClick={() => void preview(item)}>{copy.preview}</button>
                    <button className="btn-primary h-8 px-2.5 text-[11px]" onClick={() => void apply(item)} disabled={applying === item.id}>{applying === item.id ? copy.working : copy.use}</button>
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      )}

      <div className="mt-5 rounded-xl border border-line bg-tint-4 px-3.5 py-3 text-[10.5px] leading-relaxed text-mute">{copy.note}</div>

      {detailLoading && <div className="fixed inset-0 z-50 flex items-center justify-center bg-[var(--scrim-60)]"><div className="card flex items-center gap-2 px-4 py-3 text-[12px] text-dim"><IconRefresh size={15} className="animate-spin" />{copy.loading}</div></div>}
      {selected && (
        <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-label={selected.name}>
          <button className="absolute inset-0 bg-[var(--scrim-60)] backdrop-blur-sm" aria-label={copy.close} onClick={() => setSelected(null)} />
          <section className="animate-in relative flex h-full w-full max-w-2xl flex-col border-s border-line bg-[var(--bg-soft)] shadow-[var(--shadow-3)]">
            <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
              <div><p className="eyebrow">{copy.preview} · {TYPE_META[selected.type as Exclude<TemplateType, "all">].label}</p><h2 className="mt-1 text-[18px] font-semibold text-[var(--text)]">{selected.name}</h2><p className="mt-1 text-[11.5px] text-dim">{selected.description}</p></div>
              <button className="btn-ghost h-8 w-8 shrink-0 p-0" onClick={() => setSelected(null)} aria-label={copy.close}><IconX size={16} /></button>
            </header>
            <div className="flex-1 space-y-4 overflow-y-auto p-5">
              <div className="flex flex-wrap gap-1.5">{selected.tags.map((tag) => <span key={tag} className="rounded-md border border-line bg-tint-4 px-2 py-1 text-[10px] text-mute">{tag}</span>)}</div>
              {!!selected.framework_refs.length && <div><p className="panel-title mb-2">{copy.refs}</p><div className="flex flex-wrap gap-1.5">{selected.framework_refs.map((ref) => <span key={ref} className="pill border border-line bg-tint-4 text-[10px]">{ref}</span>)}</div></div>}
              {typeof selected.body_md === "string" && <pre className="whitespace-pre-wrap rounded-xl border border-line bg-[var(--panel)] p-4 font-sans text-[11.5px] leading-relaxed text-dim">{selected.body_md}</pre>}
              {Array.isArray(selected.questions) && <div className="space-y-2">{(selected.questions as string[]).map((question, index) => <div key={index} className="flex gap-2 rounded-lg border border-line bg-[var(--panel)] px-3 py-2.5"><span className="text-[10px] font-semibold tabular-nums text-accent">{String(index + 1).padStart(2, "0")}</span><p className="text-[11.5px] leading-relaxed text-dim">{question}</p></div>)}</div>}
              {Array.isArray(selected.controls) && <div className="space-y-2">{(selected.controls as [string, string, string][]).map((control) => <div key={control[0]} className="rounded-lg border border-line bg-[var(--panel)] px-3 py-2.5"><div className="flex items-center gap-2"><span className="text-[10px] font-semibold text-accent">{control[0]}</span><p className="text-[11.5px] font-semibold text-[var(--text)]">{control[1]}</p></div><p className="mt-1 text-[11px] leading-relaxed text-dim">{control[2]}</p></div>)}</div>}
              {selected.type === "risk" && <div className="rounded-xl border border-warn-soft bg-warn-soft/40 p-3 text-[11px] leading-relaxed text-dim">{copy.riskNote}</div>}
              {selected.type === "policy" && <div className="rounded-xl border border-line bg-tint-4 p-3 text-[11px] text-dim">{copy.policyNote}</div>}
              {selected.type === "questionnaire" && <div className="rounded-xl border border-line bg-tint-4 p-3 text-[11px] text-dim">{copy.questionNote}</div>}
              {selected.type === "framework" && <div className="rounded-xl border border-warn-soft bg-warn-soft/40 p-3 text-[11px] leading-relaxed text-dim">{copy.frameworkNote}. {copy.note}</div>}
            </div>
            <footer className="flex items-center justify-between gap-3 border-t border-line px-5 py-4"><span className="text-[10.5px] text-mute">{copy.source}</span><button className="btn-primary h-9 px-4 text-[12px]" onClick={() => void apply(selected)} disabled={!!applying}>{applying ? copy.working : copy.use}</button></footer>
          </section>
        </div>
      )}
    </AppShell>
  );
}
