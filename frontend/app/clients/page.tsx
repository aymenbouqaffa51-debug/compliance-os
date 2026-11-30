"use client";

/**
 * Client workspaces — the practice's book of business.
 *
 * WHAT THIS SCREEN IS FOR
 * A consultancy running KratoSsec has one workspace per client company, and the
 * answers stored on each record are what decide which of the 64 curated frameworks and
 * 1,054 controls apply. So the list is not a phone book: every row carries the
 * scope answers, the derived readiness, and the one or two flags (CIN, transfer)
 * that change what the engagement has to produce.
 *
 * TWO SURFACES, ONE SOURCE
 *   table   the default — scannable at 1280px, sorts on any column, one row per
 *           client, readiness and gap counts visible without opening anything
 *   cards   the fallback below 900px, where eight table columns would collapse
 *           into unreadable slivers. Same data, same actions, different shape.
 * Both are driven by the same filtered array, so a filter can never disagree
 * between the two.
 *
 * READINESS IS FETCHED, NOT GUESSED
 * `GET /api/clients` deliberately does not compute scores (that is per-framework
 * arithmetic over ~1,054 rows). Each row's readiness comes from its own `/score`
 * call, resolved in parallel with a small concurrency cap and cached for the
 * session. A row whose score has not arrived shows a skeleton, never a 0% — a
 * zero would read as "this client is failing" when it means "not measured yet".
 *
 * NOTHING IS INVENTED
 * The gate facts, obligation areas and transfer position are all real fields on
 * the record. Where the API cannot return something (IF number, signatory title)
 * the drawer says so instead of rendering an editable input that would silently
 * fail to save.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { Metric } from "@/components/ui/Metric";
import { Bar } from "@/components/ui/Bar";
import { CreateClient } from "@/components/CreateClient";
import {
  ALL_GATES, DEFAULT_GATES, ENGAGEMENTS, engagementLabel, gateChips,
  obligationsOf, cleanDomain, domainProblem, emailProblem, COUNTRY_GROUPS,
} from "@/components/CreateClient";
import type { Client, GateKey } from "@/components/CreateClient";
import { api, apiClient, ApiError, getSelectedClient } from "@/lib/api";
import type { Score } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import type { MessageKey } from "@/lib/i18n";
import {
  IconShield, IconAlert, IconCheck, IconRefresh, IconSparkles,
  IconArrowRight, IconPulse, IconSearch, IconEdit, IconClock, IconPlug,
  IconChevron, IconClose, IconPlus, IconGauge,
} from "@/components/ui/Icons";
import { Check, Minus } from "lucide-react";

// ────────────────────────────────────────────────────────────── list fetching

/**
 * `apiClient.clients()` is typed against the narrow `ClientRow`; the endpoint
 * returns the full fact set. One cast at the boundary, typed from there on.
 */
async function fetchClients(): Promise<Client[]> {
  const rows = await apiClient.clients();
  return rows as unknown as Client[];
}

/** PATCH accepts only these keys (verified against `ClientUpdateIn`). */
const PATCHABLE_TEXT = [
  "legal_name", "sector", "headcount", "rc", "ice", "address",
  "contact_name", "contact_email", "hosting_region", "hosting_country",
] as const;

type PatchTextKey = (typeof PATCHABLE_TEXT)[number];

const TEXT_LABEL_KEY: Record<PatchTextKey, MessageKey> = {
  legal_name: "clients.field.legalName",
  sector: "clients.field.sector",
  headcount: "clients.field.headcount",
  rc: "clients.field.rc",
  ice: "clients.field.ice",
  address: "clients.field.address",
  contact_name: "clients.field.contactName",
  contact_email: "clients.field.contactEmail",
  hosting_region: "clients.field.hostingRegion",
  hosting_country: "clients.field.hostingCountry",
};

/** Fields the API cannot give back, so the UI must not pretend to edit them. */
const WRITE_ONLY_ON_CREATE: { labelKey: MessageKey; whyKey: MessageKey }[] = [
  { labelKey: "clients.readonly.ifNumber", whyKey: "clients.readonly.ifNumberWhy" },
  { labelKey: "clients.readonly.signatory", whyKey: "clients.readonly.signatoryWhy" },
  { labelKey: "clients.readonly.notes", whyKey: "clients.readonly.notesWhy" },
];

const ENGAGEMENT_LABEL_KEY: Record<string, MessageKey> = {
  readiness_check: "clients.engagement.readinessCheck",
  readiness_program: "clients.engagement.readinessProgram",
  retainer: "clients.engagement.retainer",
};

function engagementKey(value: string): MessageKey {
  return ENGAGEMENT_LABEL_KEY[value] ?? "clients.engagement.readinessCheck";
}

type SortKey = "name" | "sector" | "readiness" | "gaps" | "areas";
type ViewMode = "table" | "cards";
type ReadinessFilter = "all" | "measured" | "unmeasured" | "below70" | "below40";

/** Concurrency cap for the per-client score fetch: a 60-client book stays quick. */
const SCORE_CONCURRENCY = 6;

// ───────────────────────────────────────────────────────────────── pieces

function Chip({
  children, tone = "neutral", title,
}: {
  children: React.ReactNode;
  tone?: "neutral" | "accent" | "warn" | "ok";
  title?: string;
}) {
  const map: Record<string, string> = {
    neutral: "border-line bg-tint-4 text-dim",
    accent: "border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent-soft-text)]",
    warn: "border-[var(--warn-border)] bg-[var(--warn-soft)] text-warn",
    ok: "border-[var(--ok-border)] bg-[var(--ok-soft)] text-ok",
  };
  return (
    <span className={`pill text-[10.5px] ${map[tone]}`} title={title}>
      {children}
    </span>
  );
}

function FactRow({ label, value }: { label: string; value: React.ReactNode }) {
  const empty = value === "" || value === null || value === undefined;
  return (
    <div className="flex items-baseline justify-between gap-3 border-b border-[var(--line-soft)] py-1.5 last:border-0">
      <span className="shrink-0 text-[11px] text-mute">{label}</span>
      <span className="min-w-0 truncate text-end text-[12px] text-[var(--text)]">
        {empty ? <span className="text-mute">—</span> : value}
      </span>
    </div>
  );
}

function FactGroup({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <h4 className="panel-title mb-1">{title}</h4>
      <div>{children}</div>
    </div>
  );
}

function ReadinessCell({
  state, label, notAssessedLabel,
}: {
  state: { status: "loading" } | { status: "error" } | { status: "unassessed"; applicable: number; frameworks: number } | { status: "ok"; pct: number };
  label: string;
  notAssessedLabel: string;
}) {
  if (state.status === "loading") {
    return <span className="block h-[18px] w-[92px] rounded-[4px] shimmer opacity-[.45]" aria-label={label} />;
  }
  if (state.status === "error") {
    return (
      <span className="inline-flex items-center gap-1 text-[11px] text-mute" title={label}>
        <IconAlert size={10} className="text-warn" />
        —
      </span>
    );
  }
  if (state.status === "unassessed") {
    return <span className="text-[11px] text-mute" title={`${state.applicable} applicable controls across ${state.frameworks} frameworks; no assessments yet`}>{notAssessedLabel}</span>;
  }
  return (
    <span className="flex items-center gap-2">
      <Bar pct={state.pct} tone={state.pct >= 90 ? "ok" : state.pct >= 40 ? "warn" : "bad"} height={5} label={label} />
      <span className="w-[40px] shrink-0 text-end text-[11.5px] tabular-nums text-dim">
        {Math.round(state.pct)}%
      </span>
    </span>
  );
}

// ──────────────────────────────────────────────────────────── detail drawer

function ClientDetail({
  client, scoreState, onClose, onSaved, onOpenDashboard, onRunMonitor,
}: {
  client: Client;
  scoreState: ReadinessState | undefined;
  onClose: () => void;
  onSaved: (next: Client) => void;
  onOpenDashboard: (id: string) => void;
  onRunMonitor: (id: string) => Promise<void>;
}) {
  const { t, n, d } = useI18n();
  const [tab, setTab] = useState<"scope" | "profile">("scope");
  const [editing, setEditing] = useState(false);
  const [draftText, setDraftText] = useState<Record<PatchTextKey, string>>(
    () => Object.fromEntries(PATCHABLE_TEXT.map((k) => [k, String(client[k] ?? "")])) as Record<PatchTextKey, string>,
  );
  const [draftGates, setDraftGates] = useState<Record<GateKey, boolean>>(() => {
    const out = { ...DEFAULT_GATES };
    for (const g of ALL_GATES) out[g.key] = Boolean(client[g.key]);
    return out;
  });
  const [draftMarkets, setDraftMarkets] = useState<string[]>(client.export_markets ?? []);
  const [draftDomain, setDraftDomain] = useState(client.domain ?? "");
  const [draftEngagement, setDraftEngagement] = useState(client.engagement || "readiness_check");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [savedFlash, setSavedFlash] = useState(false);
  const [monitorBusy, setMonitorBusy] = useState(false);
  const [monitorMsg, setMonitorMsg] = useState("");

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape" && !busy) {
        if (editing) setEditing(false);
        else onClose();
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, editing, onClose]);

  const trueFacts = useMemo(() => gateChips(client as unknown as Record<GateKey, boolean>), [client]);
  const obligations = useMemo(
    () => obligationsOf(client as unknown as Record<GateKey, boolean>),
    [client],
  );

  function resetDrafts() {
    setDraftText(
      Object.fromEntries(PATCHABLE_TEXT.map((k) => [k, String(client[k] ?? "")])) as Record<PatchTextKey, string>,
    );
    const out = { ...DEFAULT_GATES };
    for (const g of ALL_GATES) out[g.key] = Boolean(client[g.key]);
    setDraftGates(out);
    setDraftMarkets(client.export_markets ?? []);
    setDraftDomain(client.domain ?? "");
    setDraftEngagement(client.engagement || "readiness_check");
    setError("");
  }

  const editDomain = cleanDomain(draftDomain);
  const editDomainErr = domainProblem(editDomain);
  const editEmailErr = emailProblem(draftText.contact_email);
  const editNameErr =
    draftText.legal_name.trim().length < 2 ? t("clients.validation.nameLength") : "";

  async function save() {
    setError("");
    if (editNameErr || editDomainErr || editEmailErr) {
      setError(editNameErr || editDomainErr || editEmailErr);
      return;
    }
    setBusy(true);
    try {
      // Send only what changed. A PATCH carrying every field would rewrite fields
      // the operator never touched — and mask a wrong value behind a no-op write
      // in the audit log.
      const body: Record<string, unknown> = {};
      for (const key of PATCHABLE_TEXT) {
        const before = String(client[key] ?? "");
        const after = draftText[key].trim();
        if (after !== before) body[key] = after;
      }
      if (editDomain !== (client.domain ?? "")) body.domain = editDomain;
      for (const g of ALL_GATES) {
        if (draftGates[g.key] !== Boolean(client[g.key])) body[g.key] = draftGates[g.key];
      }
      const marketsBefore = (client.export_markets ?? []).join("|");
      if (draftMarkets.join("|") !== marketsBefore) body.export_markets = draftMarkets;
      if (draftEngagement !== (client.engagement || "readiness_check")) {
        body.engagement = draftEngagement;
      }

      if (Object.keys(body).length === 0) {
        setEditing(false);
        return;
      }

      const next = (await apiClient.updateClient(client.id, body)) as unknown as Client;
      onSaved(next);
      setEditing(false);
      setSavedFlash(true);
      window.setTimeout(() => setSavedFlash(false), 2400);
    } catch (err) {
      if (err instanceof ApiError && err.status === 422) {
        setError(t("clients.error.fieldRejected", { detail: err.message }));
      } else {
        setError(err instanceof Error ? err.message : t("clients.error.saveFailed"));
      }
    } finally {
      setBusy(false);
    }
  }

  async function runCheck() {
    setMonitorBusy(true);
    setMonitorMsg("");
    setError("");
    try {
      await onRunMonitor(client.id);
      setMonitorMsg(t("clients.detail.checkQueued"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("clients.error.checkFailed"));
    } finally {
      setMonitorBusy(false);
    }
  }

  const field = (key: PatchTextKey, opts?: { mono?: boolean; placeholder?: string }) => (
    <div>
      <label className="label" htmlFor={`ed-${key}`}>{t(TEXT_LABEL_KEY[key])}</label>
      <input
        id={`ed-${key}`}
        className={`input ${opts?.mono ? "font-mono text-[12.5px]" : ""}`}
        value={draftText[key]}
        onChange={(e) => setDraftText((p) => ({ ...p, [key]: e.target.value }))}
        placeholder={opts?.placeholder}
      />
    </div>
  );

  const measured = scoreState?.status === "ok" ? scoreState.pct : null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-label={client.legal_name}>
      <div
        className="absolute inset-0 bg-scrim-65 backdrop-blur-sm"
        onClick={() => !busy && onClose()}
      />

      <div className="relative flex h-full w-full max-w-2xl flex-col border-s border-line bg-[var(--bg-soft)] shadow-2xl animate-in">
        {/* header */}
        <header className="border-b border-line px-5 py-4">
          <div className="flex items-start gap-3">
            <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] border border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent-soft-text)]">
              <IconShield size={16} />
            </span>
            <div className="min-w-0 flex-1">
              <h2 className="truncate text-[16px] font-semibold leading-tight">{client.legal_name}</h2>
              <p className="mt-0.5 flex flex-wrap items-center gap-x-1.5 text-[11.5px] text-dim">
                <span>{client.sector || t("clients.row.sectorUnset")}</span>
                {client.headcount && (
                  <span className="text-mute">
                    · {t("clients.row.people", { count: n(Number(client.headcount) || 0) })}
                  </span>
                )}
                {client.domain && (
                  <span className="font-mono text-[11px] text-mute">· {client.domain}</span>
                )}
              </p>
            </div>
            <button
              onClick={() => !busy && onClose()}
              className="rounded-md p-1.5 text-mute transition hover:bg-[var(--surface-2)] hover:text-[var(--text)]"
              aria-label={t("clients.detail.close")}
            >
              <IconClose size={16} />
            </button>
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-1.5">
            <Chip tone="accent">{t(engagementKey(client.engagement))}</Chip>
            <Chip><span className="font-mono">{client.slug}</span></Chip>
            <Chip>
              {obligations.length === 1
                ? t("clients.row.areaOne")
                : t("clients.row.areas", { count: n(obligations.length) })}
            </Chip>
            {measured !== null && (
              <Chip tone={measured >= 70 ? "ok" : measured >= 40 ? "warn" : "neutral"}>
                <IconGauge size={10} /> {t("clients.detail.readinessChip", {
                  pct: n(measured, { maximumFractionDigits: 1 }),
                })}
              </Chip>
            )}
            {savedFlash && (
              <span className="pill border-[var(--ok-border)] bg-[var(--ok-soft)] text-[10.5px] text-ok">
                <IconCheck size={10} /> {t("clients.detail.saved")}
              </span>
            )}
          </div>

          <div className="mt-3 flex gap-1" role="tablist" aria-label={t("clients.detail.tabsLabel")}>
            {([
              ["scope", "clients.detail.tabScope"],
              ["profile", "clients.detail.tabProfile"],
            ] as const).map(([key, labelKey]) => (
              <button
                key={key}
                role="tab"
                aria-selected={tab === key}
                onClick={() => setTab(key)}
                className={`rounded-[8px] px-3 py-1.5 text-[12px] transition ${
                  tab === key
                    ? "bg-tint-6 font-medium text-[var(--text)]"
                    : "text-mute hover:text-[var(--text)]"
                }`}
              >
                {t(labelKey)}
              </button>
            ))}
          </div>
        </header>

        {/* body */}
        <div className="flex-1 overflow-y-auto px-5 py-4 scrollbar-thin">
          {error && (
            <div className="mb-3 flex items-start gap-2 rounded-[9px] border border-[var(--bad-border)] bg-[var(--bad-soft)] px-3 py-2 text-[12px] text-bad">
              <IconAlert size={13} className="mt-0.5 shrink-0" />
              <span className="leading-relaxed">{error}</span>
            </div>
          )}
          {monitorMsg && (
            <div className="mb-3 flex items-start gap-2 rounded-[9px] border border-[var(--ok-border)] bg-[var(--ok-soft)] px-3 py-2 text-[12px] text-ok">
              <IconCheck size={13} className="mt-0.5 shrink-0" />
              <span className="leading-relaxed">{monitorMsg}</span>
            </div>
          )}

          {tab === "scope" ? (
            <div className="space-y-5">
              {/* what is in scope, and why */}
              <section>
                <div className="mb-2 flex items-baseline justify-between gap-2">
                  <h3 className="panel-title">{t("clients.detail.obligationTitle")}</h3>
                  <span className="text-[10.5px] text-mute">{t("clients.detail.obligationHint")}</span>
                </div>
                {obligations.length === 0 ? (
                  <p className="rounded-[9px] border border-line bg-[var(--surface)] px-3 py-2.5 text-[11.5px] leading-relaxed text-dim">
                    {t("clients.detail.obligationEmpty")}
                  </p>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {obligations.map((o) => <Chip key={o} tone="accent">{o}</Chip>)}
                  </div>
                )}
                <p className="mt-2 text-[10.5px] leading-relaxed text-mute">
                  {t("clients.detail.obligationNote")}
                </p>
              </section>

              <div className="divider" />

              {/* the facts, answer by answer */}
              <section>
                <div className="mb-2 flex items-baseline justify-between gap-2">
                  <h3 className="panel-title">{t("clients.detail.answersTitle")}</h3>
                  <span className="text-[10.5px] tabular-nums text-mute">
                    {t("clients.detail.answersCount", {
                      yes: n(trueFacts.length),
                      total: n(ALL_GATES.length),
                    })}
                  </span>
                </div>
                <div className="space-y-1">
                  {ALL_GATES.map((g) => {
                    const yes = Boolean(client[g.key]);
                    return (
                      <div
                        key={g.key}
                        className="flex items-start gap-2.5 rounded-[8px] border border-[var(--line-soft)] px-2.5 py-1.5"
                      >
                        <span
                          className={`mt-[3px] flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full text-[9px] font-bold ${
                            yes ? "bg-[var(--ok-soft)] text-ok" : "bg-tint-5 text-mute"
                          }`}
                          aria-hidden="true"
                        >
                          {yes ? (<Check size={14} strokeWidth={1.5} className="text-ok" aria-hidden="true" />) : (<Minus size={14} strokeWidth={1.5} className="text-mute" aria-hidden="true" />)}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="text-[12px] leading-snug text-[var(--text)]">{g.label}</div>
                          {yes && (
                            <div className="mt-0.5 text-[10.5px] leading-relaxed text-mute">{g.help}</div>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
                {client.accepts_card_present_payments === false && (
                  <p className="mt-2 text-[10.5px] leading-relaxed text-mute">
                    {t("clients.detail.pciNote")}
                  </p>
                )}
              </section>

              <div className="divider" />

              <section>
                <h3 className="panel-title mb-1">{t("clients.detail.transferTitle")}</h3>
                <FactRow
                  label={t("clients.detail.exportMarkets")}
                  value={(client.export_markets ?? []).join(", ")}
                />
                <FactRow label={t("clients.field.hostingCountry")} value={client.hosting_country} />
                <FactRow label={t("clients.field.hostingRegion")} value={client.hosting_region} />
                <FactRow
                  label={t("clients.detail.dataLeaves")}
                  value={
                    client.transfers_abroad || (client.export_markets ?? []).length > 0
                      ? <span className="text-warn">{t("clients.detail.transferYes")}</span>
                      : <span className="text-dim">{t("clients.detail.transferNo")}</span>
                  }
                />
              </section>

              <section>
                <h3 className="panel-title mb-1">{t("clients.detail.contactTitle")}</h3>
                <FactRow label={t("clients.field.contactName")} value={client.contact_name} />
                <FactRow label={t("clients.field.contactEmail")} value={client.contact_email} />
                <FactRow label={t("clients.field.address")} value={client.address} />
              </section>

              <section>
                <h3 className="panel-title mb-1">{t("clients.detail.legalTitle")}</h3>
                <FactRow label={t("clients.field.rc")} value={<span className="font-mono">{client.rc}</span>} />
                <FactRow label={t("clients.field.ice")} value={<span className="font-mono">{client.ice}</span>} />
                <FactRow
                  label={t("clients.readonly.ifNumber")}
                  value={<span className="text-mute">{t("clients.detail.notReturned")}</span>}
                />
                <FactRow label={t("clients.detail.created")} value={d(client.created_at)} />
              </section>
            </div>
          ) : !editing ? (
            <div className="space-y-5">
              <div className="flex items-start gap-2 rounded-[10px] border border-line bg-[var(--surface)] px-3 py-2.5">
                <IconEdit size={13} className="mt-[2px] shrink-0 text-[var(--accent-soft-text)]" />
                <p className="text-[11.5px] leading-relaxed text-dim">
                  {t("clients.detail.editNote")}
                </p>
              </div>

              <FactGroup title={t("clients.detail.groupCompany")}>
                <FactRow label={t("clients.field.legalName")} value={client.legal_name} />
                <FactRow label={t("clients.detail.slug")} value={<span className="font-mono">{client.slug}</span>} />
                <FactRow label={t("clients.field.sector")} value={client.sector} />
                <FactRow label={t("clients.field.headcount")} value={client.headcount} />
                <FactRow label={t("clients.detail.domain")} value={client.domain} />
              </FactGroup>

              <FactGroup title={t("clients.detail.groupLegal")}>
                <FactRow label={t("clients.field.rc")} value={<span className="font-mono">{client.rc}</span>} />
                <FactRow label={t("clients.field.ice")} value={<span className="font-mono">{client.ice}</span>} />
              </FactGroup>

              <FactGroup title={t("clients.detail.contactTitle")}>
                <FactRow label={t("clients.field.contactName")} value={client.contact_name} />
                <FactRow label={t("clients.field.contactEmail")} value={client.contact_email} />
                <FactRow label={t("clients.field.address")} value={client.address} />
              </FactGroup>

              <FactGroup title={t("clients.detail.groupContext")}>
                <FactRow label={t("clients.detail.engagementTier")} value={t(engagementKey(client.engagement))} />
                <FactRow label={t("clients.field.hostingCountry")} value={client.hosting_country} />
                <FactRow label={t("clients.field.hostingRegion")} value={client.hosting_region} />
                <FactRow
                  label={t("clients.detail.exportMarkets")}
                  value={(client.export_markets ?? []).join(", ")}
                />
              </FactGroup>

              <div className="rounded-[10px] border border-[var(--warn-border)] bg-[var(--warn-soft)] px-3 py-2.5">
                <p className="mb-1 flex items-center gap-1.5 text-[10.5px] font-medium uppercase tracking-wider text-warn">
                  <IconAlert size={11} /> {t("clients.detail.notEditable")}
                </p>
                <ul className="space-y-1">
                  {WRITE_ONLY_ON_CREATE.map((w) => (
                    <li key={w.labelKey} className="text-[11px] leading-relaxed text-dim">
                      <span className="text-[var(--text)]">{t(w.labelKey)}</span> — {t(w.whyKey)}.
                    </li>
                  ))}
                  <li className="text-[11px] leading-relaxed text-dim">
                    <span className="text-[var(--text)]">{t("clients.detail.slug")}</span> —{" "}
                    {t("clients.detail.slugWhy")}
                  </li>
                </ul>
              </div>

              <button className="btn-primary w-full" onClick={() => { resetDrafts(); setEditing(true); }}>
                <IconEdit size={14} />
                {t("clients.detail.editCta")}
              </button>
            </div>
          ) : (
            <div className="space-y-5">
              <section>
                <h3 className="panel-title mb-2">{t("clients.detail.groupCompany")}</h3>
                <div className="grid gap-3 sm:grid-cols-2">
                  {field("legal_name")}
                  {field("sector", { placeholder: t("clients.form.sectorPlaceholder") })}
                  {field("headcount", { placeholder: "42" })}
                  <div>
                    <label className="label" htmlFor="ed-domain">{t("clients.detail.domain")}</label>
                    <input
                      id="ed-domain"
                      className="input font-mono text-[12.5px]"
                      value={draftDomain}
                      onChange={(e) => setDraftDomain(e.target.value)}
                      placeholder="atlas.ma"
                    />
                    {editDomainErr && <p className="mt-1 text-[10.5px] text-bad">{editDomainErr}</p>}
                  </div>
                  {field("rc", { mono: true, placeholder: "123456" })}
                  {field("ice", { mono: true, placeholder: "001234567000012" })}
                  {field("contact_name", { placeholder: "Sara Benali" })}
                  <div>
                    <label className="label" htmlFor="ed-contact_email">{t("clients.field.contactEmail")}</label>
                    <input
                      id="ed-contact_email"
                      className="input"
                      value={draftText.contact_email}
                      onChange={(e) => setDraftText((p) => ({ ...p, contact_email: e.target.value }))}
                      placeholder="sara@atlas.ma"
                    />
                    {editEmailErr && <p className="mt-1 text-[10.5px] text-bad">{editEmailErr}</p>}
                  </div>
                  <div className="sm:col-span-2">
                    {field("address", { placeholder: t("clients.form.addressPlaceholder") })}
                  </div>
                </div>
              </section>

              <div className="divider" />

              <section>
                <h3 className="panel-title mb-2">{t("clients.detail.groupContext")}</h3>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label className="label" htmlFor="ed-hosting_country">{t("clients.field.hostingCountry")}</label>
                    <select
                      id="ed-hosting_country"
                      className="input cursor-pointer"
                      value={draftText.hosting_country}
                      onChange={(e) => setDraftText((p) => ({ ...p, hosting_country: e.target.value }))}
                    >
                      {/* Keep the stored value selectable even if it is a country
                          the grouped list does not ship, so editing another field
                          cannot silently rewrite residency. */}
                      {!COUNTRY_GROUPS.some((g) => g.countries.includes(draftText.hosting_country)) &&
                        draftText.hosting_country && (
                          <option value={draftText.hosting_country}>{draftText.hosting_country}</option>
                        )}
                      {COUNTRY_GROUPS.map((g) => (
                        <optgroup key={g.label} label={g.label}>
                          {g.countries.map((country) => (
                            <option key={country} value={country}>{country}</option>
                          ))}
                        </optgroup>
                      ))}
                    </select>
                  </div>
                  {field("hosting_region", { mono: true, placeholder: "eu-west-3" })}
                  <div>
                    <label className="label" htmlFor="ed-engagement">{t("clients.detail.engagementTier")}</label>
                    <select
                      id="ed-engagement"
                      className="input cursor-pointer"
                      value={draftEngagement}
                      onChange={(e) => setDraftEngagement(e.target.value)}
                    >
                      {ENGAGEMENTS.map((e) => (
                        <option key={e.value} value={e.value}>{t(engagementKey(e.value))}</option>
                      ))}
                    </select>
                  </div>
                </div>

                <div className="mt-3">
                  <label className="label" htmlFor="ed-markets">{t("clients.detail.exportMarkets")}</label>
                  <input
                    id="ed-markets"
                    className="input"
                    value={draftMarkets.join(", ")}
                    onChange={(e) =>
                      setDraftMarkets(
                        e.target.value.split(",").map((s) => s.trim()).filter(Boolean),
                      )
                    }
                    placeholder={t("clients.form.marketsPlaceholder")}
                  />
                  <p className="mt-1 text-[10.5px] leading-relaxed text-mute">
                    {t("clients.form.marketsHint")}
                  </p>
                </div>
              </section>

              <div className="divider" />

              <section>
                <h3 className="panel-title mb-2">{t("clients.detail.obligationsApply")}</h3>
                <p className="mb-2 text-[11px] leading-relaxed text-mute">
                  {t("clients.detail.obligationsApplyNote")}
                </p>
                <div className="space-y-1.5">
                  {ALL_GATES.map((g) => {
                    const changed = draftGates[g.key] !== Boolean(client[g.key]);
                    return (
                      <label
                        key={g.key}
                        className={`flex cursor-pointer items-start gap-2.5 rounded-[8px] border px-2.5 py-2 transition ${
                          changed
                            ? "border-[var(--accent-border)] bg-[var(--accent-tint)]"
                            : "border-[var(--line-soft)]"
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={draftGates[g.key]}
                          onChange={(e) => setDraftGates((p) => ({ ...p, [g.key]: e.target.checked }))}
                          className="mt-[3px] h-3.5 w-3.5 shrink-0 accent-[var(--accent)]"
                        />
                        <span className="min-w-0">
                          <span className="text-[12px] leading-snug text-[var(--text)]">{g.label}</span>
                          {changed && (
                            <span className="ms-1.5 text-[10px] text-[var(--accent-soft-text)]">
                              {t("clients.detail.changed")}
                            </span>
                          )}
                          <span className="mt-0.5 block text-[10.5px] leading-relaxed text-mute">
                            {g.help}
                          </span>
                        </span>
                      </label>
                    );
                  })}
                </div>
              </section>

              <div className="rounded-[10px] border border-line bg-[var(--surface)] px-3 py-2.5">
                <p className="text-[11px] leading-relaxed text-dim">
                  <span className="text-[var(--text)]">{t("clients.detail.readOnlyHere")}</span>{" "}
                  {t("clients.detail.readOnlyHereBody", {
                    fields: WRITE_ONLY_ON_CREATE.map((w) => t(w.labelKey)).join(", "),
                  })}
                </p>
              </div>
            </div>
          )}
        </div>

        {/* footer */}
        <div className="border-t border-line bg-[var(--bg-soft)] px-5 py-3">
          {editing ? (
            <div className="flex flex-wrap items-center gap-2">
              <p className="me-auto text-[10.5px] text-mute">{t("clients.detail.onlyChanged")}</p>
              <button className="btn-ghost" onClick={() => { resetDrafts(); setEditing(false); }} disabled={busy}>
                {t("common.cancel")}
              </button>
              <button className="btn-primary" onClick={save} disabled={busy}>
                <IconCheck size={14} />
                {busy ? t("clients.detail.saving") : t("clients.detail.save")}
              </button>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <button className="btn-ghost" onClick={() => onOpenDashboard(client.id)}>
                {t("clients.detail.openReadiness")}
                <IconArrowRight size={13} />
              </button>
              <button
                className="btn-ghost"
                onClick={runCheck}
                disabled={monitorBusy}
                title={t("clients.detail.runCheckTitle")}
              >
                <IconPulse size={13} />
                {monitorBusy ? t("clients.detail.runningCheck") : t("clients.detail.runCheck")}
              </button>
              <div className="ms-auto flex gap-2">
                <button className="btn-ghost" onClick={onClose}>{t("common.close")}</button>
                <button className="btn-primary" onClick={() => { resetDrafts(); setEditing(true); }}>
                  <IconEdit size={14} />
                  {t("common.edit")}
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ──────────────────────────────────────────────────────────────────── page

type ReadinessState =
  | { status: "loading" }
  | { status: "error" }
  | { status: "unassessed"; applicable: number; frameworks: number }
  | { status: "ok"; pct: number; gaps: number; applicable: number; frameworks: number };

export default function ClientsPage() {
  const router = useRouter();
  const { t, n, d } = useI18n();

  const [clients, setClients] = useState<Client[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [sectorFilter, setSectorFilter] = useState("");
  const [engagementFilter, setEngagementFilter] = useState("");
  const [readinessFilter, setReadinessFilter] = useState<ReadinessFilter>("all");
  const [view, setView] = useState<ViewMode>("table");
  const [sort, setSort] = useState<{ key: SortKey; dir: "asc" | "desc" }>({ key: "name", dir: "asc" });
  const [selectedId, setSelectedId] = useState<string>("");
  const [createOpen, setCreateOpen] = useState(false);
  const [activeId, setActiveId] = useState("");
  const [readiness, setReadiness] = useState<Record<string, ReadinessState>>({});
  const bootRef = useRef(false);
  const scoresRef = useRef(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const rows = await fetchClients();
      setClients(rows);
      setActiveId(getSelectedClient());
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) router.push("/login");
      else setError(e instanceof Error ? e.message : t("clients.error.loadFailed"));
    } finally {
      setLoading(false);
    }
  }, [router, t]);

  useEffect(() => {
    if (bootRef.current) return;
    bootRef.current = true;
    load();
  }, [load]);

  // Keep the row highlight in sync with the global client selector in AppShell.
  useEffect(() => {
    function sync() {
      setActiveId(getSelectedClient());
    }
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener("compliance:client-changed", sync);
      window.removeEventListener("storage", sync);
    };
  }, []);

  /**
   * Fetch one readiness figure per client, capped at SCORE_CONCURRENCY in flight.
   *
   * 64 curated frameworks x 1,054 controls is not something the list endpoint computes, so
   * each row asks for its own score. A failed request marks that row as
   * unmeasured (an em dash) rather than 0%, because "not measured" and "failing"
   * are different claims and only one of them is true.
   */
  const loadScores = useCallback(async (rows: Client[]) => {
    if (scoresRef.current) return;
    scoresRef.current = true;
    const queue = [...rows];
    setReadiness((prev) => {
      const next = { ...prev };
      for (const c of rows) if (!next[c.id]) next[c.id] = { status: "loading" };
      return next;
    });

    async function worker() {
      for (;;) {
        const client = queue.shift();
        if (!client) return;
        try {
          const scores = await api<Score[]>(`/api/clients/${client.id}/score`);
          const applicable = scores.filter((s) => s.applicable > 0);
          const controlCount = applicable.reduce((sum, s) => sum + s.applicable, 0);
          const weight = applicable.reduce((sum, s) => sum + s.weight_applicable, 0);
          const earned = applicable.reduce((sum, s) => sum + s.weight_earned, 0);
          const assessed = applicable.reduce((sum, s) => sum + s.assessed, 0);
          if (!assessed || !weight) {
            setReadiness((prev) => ({
              ...prev,
              [client.id]: { status: "unassessed", applicable: controlCount, frameworks: applicable.length },
            }));
            continue;
          }
          setReadiness((prev) => ({
            ...prev,
            [client.id]: {
              status: "ok",
              pct: 100 * earned / weight,
              gaps: applicable.reduce((sum, s) => sum + s.gaps, 0),
              applicable: controlCount,
              frameworks: applicable.length,
            },
          }));
        } catch {
          setReadiness((prev) => ({ ...prev, [client.id]: { status: "error" } }));
        }
      }
    }

    await Promise.all(Array.from({ length: Math.min(SCORE_CONCURRENCY, rows.length) }, worker));
  }, []);

  useEffect(() => {
    if (clients.length && !scoresRef.current) loadScores(clients);
  }, [clients, loadScores]);

  /** Sectors and engagement tiers actually present — a filter with dead options lies. */
  const facets = useMemo(() => {
    const sectors = new Set<string>();
    const engagements = new Set<string>();
    for (const c of clients) {
      if (c.sector) sectors.add(c.sector);
      if (c.engagement) engagements.add(c.engagement);
    }
    return {
      sectors: Array.from(sectors).sort((a, b) => a.localeCompare(b)),
      engagements: Array.from(engagements).sort((a, b) => a.localeCompare(b)),
    };
  }, [clients]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return clients.filter((c) => {
      if (sectorFilter && c.sector !== sectorFilter) return false;
      if (engagementFilter && (c.engagement || "readiness_check") !== engagementFilter) return false;

      if (readinessFilter !== "all") {
        const state = readiness[c.id];
        if (readinessFilter === "unmeasured" && state?.status === "ok") return false;
        if (readinessFilter === "measured" && state?.status !== "ok") return false;
        if (readinessFilter === "below70" && !(state?.status === "ok" && state.pct < 70)) return false;
        if (readinessFilter === "below40" && !(state?.status === "ok" && state.pct < 40)) return false;
      }

      if (!q) return true;
      return [c.legal_name, c.slug, c.sector, c.domain, c.contact_name, c.contact_email, c.hosting_country]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [clients, query, sectorFilter, engagementFilter, readinessFilter, readiness]);

  const sorted = useMemo(() => {
    const rows = [...filtered];
    const dir = sort.dir === "asc" ? 1 : -1;
    rows.sort((a, b) => {
      if (sort.key === "name") return a.legal_name.localeCompare(b.legal_name) * dir;
      if (sort.key === "sector") {
        return (a.sector || "").localeCompare(b.sector || "") * dir;
      }
      if (sort.key === "areas") {
        const av = obligationsOf(a as unknown as Record<GateKey, boolean>).length;
        const bv = obligationsOf(b as unknown as Record<GateKey, boolean>).length;
        return (av - bv) * dir;
      }
      const as = readiness[a.id];
      const bs = readiness[b.id];
      // Unmeasured rows sort last regardless of direction: they have no value to
      // rank, and floating them to the top would bury the real numbers.
      if (as?.status !== "ok" && bs?.status !== "ok") return a.legal_name.localeCompare(b.legal_name);
      if (as?.status !== "ok") return 1;
      if (bs?.status !== "ok") return -1;
      if (sort.key === "gaps") return (as.gaps - bs.gaps) * dir;
      return (as.pct - bs.pct) * dir;
    });
    return rows;
  }, [filtered, sort, readiness]);

  const stats = useMemo(() => {
    const measured = Object.values(readiness).filter(
      (r): r is Extract<ReadinessState, { status: "ok" }> => r.status === "ok",
    );
    const avg = measured.length
      ? measured.reduce((sum, r) => sum + r.pct, 0) / measured.length
      : null;
    const gaps = measured.reduce((sum, r) => sum + r.gaps, 0);
    const below = measured.filter((r) => r.pct < 70).length;
    return {
      measured: measured.length,
      avg,
      gaps,
      below,
      withCin: clients.filter((c) => c.handles_cin).length,
      withTransfer: clients.filter((c) => c.transfers_abroad || (c.export_markets ?? []).length > 0).length,
    };
  }, [clients, readiness]);

  const activeFilters =
    (sectorFilter ? 1 : 0) + (engagementFilter ? 1 : 0) + (readinessFilter !== "all" ? 1 : 0);

  function resetFilters() {
    setQuery("");
    setSectorFilter("");
    setEngagementFilter("");
    setReadinessFilter("all");
  }

  const selected = useMemo(
    () => clients.find((c) => c.id === selectedId) ?? null,
    [clients, selectedId],
  );

  function openDashboard(id: string) {
    window.localStorage.setItem("compliance_client_id", id);
    window.dispatchEvent(new CustomEvent("compliance:client-changed", { detail: id }));
    router.push("/dashboard");
  }

  function handleCreated(created: Client) {
    setCreateOpen(false);
    setClients((prev) => [created, ...prev.filter((c) => c.id !== created.id)]);
    setSelectedId(created.id);
    window.localStorage.setItem("compliance_client_id", created.id);
    window.dispatchEvent(new CustomEvent("compliance:client-changed", { detail: created.id }));
    // Re-read so the row shows what the server actually persisted.
    load();
  }

  function handleSaved(next: Client) {
    setClients((prev) => prev.map((c) => (c.id === next.id ? { ...c, ...next } : c)));
    if (next.id === activeId) {
      window.dispatchEvent(new CustomEvent("compliance:client-changed", { detail: next.id }));
    }
    // Scope answers may have changed, which moves every score.
    scoresRef.current = false;
    setReadiness({});
  }

  async function runMonitorFor(id: string) {
    await apiClient.runMonitor(id);
    scoresRef.current = false;
    setReadiness({});
    await loadScores(clients);
  }

  function sortBy(key: SortKey) {
    setSort((prev) => prev.key === key
      ? { key, dir: prev.dir === "asc" ? "desc" : "asc" }
      : { key, dir: key === "gaps" ? "desc" : "asc" });
  }
  const arrow = (key: SortKey) => (sort.key === key ? (sort.dir === "asc" ? "↑" : "↓") : "");

  /* ── render ─────────────────────────────────────────────────────────── */

  return (
    <AppShell>
      {/* ── header ─────────────────────────────────────────────────────── */}
      <header className="mb-5 flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <p className="eyebrow">{t("clients.eyebrow")}</p>
          <h1 className="h1 mt-1.5">{t("clients.title")}</h1>
          <p className="mt-1 max-w-2xl text-[12.5px] leading-relaxed text-dim">
            {t("clients.subtitle")}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button className="btn-ghost" onClick={load} disabled={loading}>
            <IconRefresh size={14} />
            {loading ? t("common.loading") : t("common.refresh")}
          </button>
          <button className="btn-primary" onClick={() => setCreateOpen(true)}>
            <IconPlus size={14} />
            {t("clients.addClient")}
          </button>
        </div>
      </header>

      {error && (
        <div className="mb-4 flex items-start gap-2 rounded-[10px] border border-[var(--bad-border)] bg-[var(--bad-soft)] px-3.5 py-2.5 text-[12.5px] text-bad">
          <IconAlert size={14} className="mt-0.5 shrink-0" />
          <span className="flex-1 leading-relaxed">{error}</span>
          <button className="shrink-0 text-[11px] text-mute hover:text-bad" onClick={() => setError("")}>
            {t("common.dismiss")}
          </button>
        </div>
      )}

      {loading && clients.length === 0 ? (
        <div className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {[0, 1, 2, 3].map((i) => <div key={i} className="metric h-[104px] shimmer opacity-[.45]" />)}
          </div>
          <div className="card p-0">
            <div className="border-b border-line px-4 py-3">
              <div className="h-[14px] w-[180px] rounded-[4px] shimmer opacity-[.4]" />
            </div>
            <div className="space-y-1 p-4">
              {[0, 1, 2, 3, 4].map((i) => <div key={i} className="h-[38px] rounded-[8px] shimmer opacity-[.4]" />)}
            </div>
          </div>
        </div>
      ) : clients.length === 0 ? (
        /* ── the first screen a trial tenant sees ───────────────────────── */
        <div className="card">
          <Empty
            icon={<IconShield size={22} />}
            title={t("clients.empty.title")}
            body={t("clients.empty.body")}
            action={
              <button className="btn-primary" onClick={() => setCreateOpen(true)}>
                <IconPlus size={14} />
                {t("clients.empty.cta")}
              </button>
            }
            secondary={t("clients.empty.secondary")}
          />
          <div className="mt-2 grid gap-2.5 border-t border-line pt-4 sm:grid-cols-3">
            {([
              ["clients.empty.step1Title", "clients.empty.step1Body"],
              ["clients.empty.step2Title", "clients.empty.step2Body"],
              ["clients.empty.step3Title", "clients.empty.step3Body"],
            ] as const).map(([titleKey, bodyKey], i) => (
              <div key={titleKey} className="rounded-[10px] border border-line-soft bg-tint-1 px-3 py-2.5">
                <div className="flex items-center gap-1.5">
                  <span className="flex h-4 w-4 items-center justify-center rounded-full bg-[var(--accent-tint)] font-mono text-[9.5px] text-[var(--accent-soft-text)]">
                    {i + 1}
                  </span>
                  <span className="text-[11.5px] font-medium">{t(titleKey)}</span>
                </div>
                <p className="mt-1 text-[10.5px] leading-relaxed text-mute">{t(bodyKey)}</p>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <>
          {/* ── portfolio KPIs ──────────────────────────────────────────── */}
          <section aria-labelledby="clients-kpi">
            <h2 id="clients-kpi" className="sr-only">{t("clients.kpi.sectionLabel")}</h2>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Metric
                label={t("clients.kpi.book")}
                value={n(clients.length)}
                hint={clients.length === 1 ? t("clients.kpi.bookOne") : t("clients.kpi.bookMany", { count: n(clients.length) })}
                icon={<IconShield size={14} />}
              />
              <Metric
                label={t("clients.kpi.avgReadiness")}
                value={stats.avg === null ? "—" : `${n(stats.avg, { maximumFractionDigits: 1 })}%`}
                tone={stats.avg === null ? "neutral" : stats.avg >= 70 ? "ok" : stats.avg >= 40 ? "warn" : "bad"}
                hint={
                  stats.avg === null
                    ? t("clients.kpi.avgPending")
                    : t("clients.kpi.avgHint", { measured: n(stats.measured), total: n(clients.length) })
                }
                icon={<IconGauge size={14} />}
              />
              <Metric
                label={t("clients.kpi.openGaps")}
                value={stats.measured ? n(stats.gaps) : "—"}
                tone={stats.gaps ? "bad" : stats.measured ? "ok" : "neutral"}
                hint={stats.below ? t("clients.kpi.below70", { count: n(stats.below) }) : t("clients.kpi.below70None")}
                icon={<IconAlert size={14} />}
              />
              <Metric
                label={t("clients.kpi.sensitive")}
                value={n(stats.withCin + stats.withTransfer)}
                tone={stats.withCin || stats.withTransfer ? "warn" : "neutral"}
                hint={t("clients.kpi.sensitiveHint", {
                  cin: n(stats.withCin),
                  transfer: n(stats.withTransfer),
                })}
                icon={<IconSparkles size={14} />}
              />
            </div>
          </section>

          {/* ── toolbar: search, filters, view ─────────────────────────── */}
          <section className="card mt-4 p-3" aria-label={t("clients.filters.label")}>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-[220px] max-w-sm flex-1">
                <span className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-mute">
                  <IconSearch size={14} />
                </span>
                <input
                  className="input ps-9"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={t("clients.searchPlaceholder")}
                  aria-label={t("clients.searchLabel")}
                  type="search"
                />
              </div>

              <label className="sr-only" htmlFor="filter-sector">{t("clients.filters.sector")}</label>
              <select
                id="filter-sector"
                className="input h-[36px] w-auto cursor-pointer py-0 text-[12px]"
                value={sectorFilter}
                onChange={(e) => setSectorFilter(e.target.value)}
              >
                <option value="">{t("clients.filters.allSectors")}</option>
                {facets.sectors.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>

              <label className="sr-only" htmlFor="filter-engagement">{t("clients.filters.engagement")}</label>
              <select
                id="filter-engagement"
                className="input h-[36px] w-auto cursor-pointer py-0 text-[12px]"
                value={engagementFilter}
                onChange={(e) => setEngagementFilter(e.target.value)}
              >
                <option value="">{t("clients.filters.allEngagements")}</option>
                {facets.engagements.map((v) => (
                  <option key={v} value={v}>{t(engagementKey(v))}</option>
                ))}
              </select>

              <label className="sr-only" htmlFor="filter-readiness">{t("clients.filters.readiness")}</label>
              <select
                id="filter-readiness"
                className="input h-[36px] w-auto cursor-pointer py-0 text-[12px]"
                value={readinessFilter}
                onChange={(e) => setReadinessFilter(e.target.value as ReadinessFilter)}
              >
                <option value="all">{t("clients.filters.anyReadiness")}</option>
                <option value="measured">{t("clients.filters.measured")}</option>
                <option value="unmeasured">{t("clients.filters.unmeasured")}</option>
                <option value="below70">{t("clients.filters.below70")}</option>
                <option value="below40">{t("clients.filters.below40")}</option>
              </select>

              {activeFilters > 0 && (
                <button className="btn-ghost h-[36px] px-2.5 text-[11.5px]" onClick={resetFilters}>
                  <IconClose size={12} />
                  {t("clients.filters.clear")}
                </button>
              )}

              <div className="ms-auto flex items-center gap-1" role="group" aria-label={t("clients.view.label")}>
                <button
                  className={view === "table" ? "btn-primary h-[32px] px-2.5 text-[11.5px]" : "btn-ghost h-[32px] px-2.5 text-[11.5px]"}
                  onClick={() => setView("table")}
                  aria-pressed={view === "table"}
                >
                  {t("clients.view.table")}
                </button>
                <button
                  className={view === "cards" ? "btn-primary h-[32px] px-2.5 text-[11.5px]" : "btn-ghost h-[32px] px-2.5 text-[11.5px]"}
                  onClick={() => setView("cards")}
                  aria-pressed={view === "cards"}
                >
                  {t("clients.view.cards")}
                </button>
              </div>
            </div>

            <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] text-mute" aria-live="polite">
              <span>
                {visibleCountLabel(sorted.length, clients.length, t, n)}
              </span>
              <span className="tabular-nums">
                {t("clients.kpi.openGaps")}: {n(sorted.reduce((sum, c) => {
                  const r = readiness[c.id];
                  return sum + (r?.status === "ok" ? r.gaps : 0);
                }, 0))}
              </span>
            </div>
          </section>

          {/* ── no match ───────────────────────────────────────────────── */}
          {sorted.length === 0 ? (
            <div className="card mt-3.5">
              <Empty
                compact
                icon={<IconSearch size={18} />}
                title={t("clients.noMatch.title")}
                body={t("clients.noMatch.body")}
                action={
                  <button className="btn-ghost" onClick={resetFilters}>
                    {t("clients.noMatch.clear")}
                  </button>
                }
              />
            </div>
          ) : view === "table" ? (
            /* ── table view ───────────────────────────────────────────── */
            <section className="card mt-3.5 overflow-hidden p-0">
              <div className="overflow-x-auto">
                <table className="table">
                  <caption className="sr-only">{t("clients.table.caption")}</caption>
                  <thead>
                    <tr>
                      <th className="ps-4">
                        <button className="hover:text-[var(--text)]" onClick={() => sortBy("name")}>
                          {t("clients.table.colClient")} {arrow("name")}
                        </button>
                      </th>
                      <th className="w-[140px]">
                        <button className="hover:text-[var(--text)]" onClick={() => sortBy("sector")}>
                          {t("clients.table.colSector")} {arrow("sector")}
                        </button>
                      </th>
                      <th className="w-[168px]">
                        <button className="hover:text-[var(--text)]" onClick={() => sortBy("readiness")}>
                          {t("clients.table.colReadiness")} {arrow("readiness")}
                        </button>
                      </th>
                      <th className="w-[78px] text-end">
                        <button className="hover:text-[var(--text)]" onClick={() => sortBy("gaps")}>
                          {t("clients.table.colGaps")} {arrow("gaps")}
                        </button>
                      </th>
                      <th className="w-[86px] text-end">
                        <button className="hover:text-[var(--text)]" onClick={() => sortBy("areas")}>
                          {t("clients.table.colAreas")} {arrow("areas")}
                        </button>
                      </th>
                      <th className="w-[132px]">{t("clients.table.colScope")}</th>
                      <th className="w-[104px]">{t("clients.table.colEngagement")}</th>
                      <th className="w-[92px] pe-4 text-end">{t("clients.table.colActions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sorted.map((c) => {
                      const state = readiness[c.id];
                      const obligations = obligationsOf(c as unknown as Record<GateKey, boolean>);
                      const chips = gateChips(c as unknown as Record<GateKey, boolean>);
                      const isActive = c.id === activeId;
                      const transfer = c.transfers_abroad || (c.export_markets ?? []).length > 0;
                      return (
                        <tr key={c.id} className={isActive ? "bg-tint-1" : undefined}>
                          <td className="ps-4">
                            <button
                              className="flex min-w-0 flex-col items-start text-start"
                              onClick={() => setSelectedId(c.id)}
                            >
                              <span className="flex flex-wrap items-center gap-1.5">
                                <span className="text-[12.5px] font-medium leading-snug">{c.legal_name}</span>
                                {isActive && (
                                  <span className="pill border-[var(--accent-border)] bg-[var(--accent-tint)] text-[9px] text-[var(--accent-soft-text)]">
                                    {t("clients.row.active")}
                                  </span>
                                )}
                              </span>
                              <span className="mt-0.5 flex flex-wrap items-center gap-x-1.5 text-[10px] text-mute">
                                <span className="font-mono">{c.slug}</span>
                                {c.domain ? (
                                  <span className="font-mono">· {c.domain}</span>
                                ) : (
                                  <span className="text-warn">· {t("clients.row.noDomain")}</span>
                                )}
                              </span>
                            </button>
                          </td>
                          <td>
                            <span className="block truncate text-[11.5px] text-dim">
                              {c.sector || <span className="text-mute">{t("clients.row.sectorUnset")}</span>}
                            </span>
                            <span className="text-[10px] text-mute">
                              {c.hosting_country || "—"}
                            </span>
                          </td>
                          <td>
                            <ReadinessCell
                              state={state ?? { status: "loading" }}
                              label={t("clients.table.readinessLabel", { client: c.legal_name })}
                              notAssessedLabel={t("status.notAssessed")}
                            />
                          </td>
                          <td className={`text-end tabular-nums ${state?.status === "ok" && state.gaps ? "text-bad" : "text-mute"}`}>
                            {state?.status === "ok" ? n(state.gaps) : "—"}
                          </td>
                          <td className="text-end tabular-nums text-dim">
                            {obligations.length ? n(obligations.length) : "—"}
                          </td>
                          <td>
                            <span className="flex flex-wrap gap-1">
                              {transfer && <Chip tone="warn">{t("clients.row.transfer")}</Chip>}
                              {c.handles_cin && <Chip tone="warn">{t("clients.row.cin")}</Chip>}
                              {!transfer && !c.handles_cin && (
                                <span className="text-[10.5px] text-mute">
                                  {chips.length
                                    ? t("clients.row.facts", { count: n(chips.length) })
                                    : t("clients.row.baseline")}
                                </span>
                              )}
                            </span>
                          </td>
                          <td>
                            <span className="pill border-line bg-tint-3 text-[10px] text-dim">
                              {t(engagementKey(c.engagement))}
                            </span>
                          </td>
                          <td className="pe-4">
                            <span className="flex items-center justify-end gap-1">
                              <button
                                className="btn-ghost h-7 px-2 text-[11px]"
                                onClick={() => openDashboard(c.id)}
                                title={t("clients.row.openReadiness")}
                                aria-label={t("clients.row.openReadinessFor", { client: c.legal_name })}
                              >
                                {t("clients.row.open")}
                              </button>
                              <button
                                className="btn-ghost h-7 px-2 text-[11px]"
                                onClick={() => setSelectedId(c.id)}
                                title={t("clients.row.inspect")}
                                aria-label={t("clients.row.inspectFor", { client: c.legal_name })}
                              >
                                <IconEdit size={12} />
                              </button>
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          ) : (
            /* ── card view (also the <900px fallback) ────────────────── */
            <div className="mt-3.5 space-y-2.5">
              {sorted.map((c) => {
                const state = readiness[c.id];
                const chips = gateChips(c as unknown as Record<GateKey, boolean>);
                const obligations = obligationsOf(c as unknown as Record<GateKey, boolean>);
                const isActive = c.id === activeId;
                const transfer = c.transfers_abroad || (c.export_markets ?? []).length > 0;
                return (
                  <div
                    key={c.id}
                    className={`card card-hover w-full ${
                      isActive ? "border-[color-mix(in_srgb,var(--accent)_42%,transparent)]" : ""
                    }`}
                  >
                    <div className="flex flex-wrap items-start gap-3">
                      <button
                        className="min-w-0 flex-1 text-start"
                        onClick={() => setSelectedId(c.id)}
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[13.5px] font-medium text-[var(--text)]">
                            {c.legal_name}
                          </span>
                          {isActive && (
                            <span className="pill border-[var(--accent-border)] bg-[var(--accent-tint)] text-[9.5px] text-[var(--accent-soft-text)]">
                              {t("clients.row.active")}
                            </span>
                          )}
                          <Chip tone="accent">{t(engagementKey(c.engagement))}</Chip>
                        </div>

                        <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11.5px] text-mute">
                          <span>{c.sector || t("clients.row.sectorUnset")}</span>
                          {c.headcount && (
                            <>
                              <span className="text-[var(--line)]" aria-hidden="true">·</span>
                              <span>{t("clients.row.people", { count: n(Number(c.headcount) || 0) })}</span>
                            </>
                          )}
                          <span className="text-[var(--line)]" aria-hidden="true">·</span>
                          {c.domain ? (
                            <span className="font-mono text-[11px]">{c.domain}</span>
                          ) : (
                            <span className="text-warn">{t("clients.row.noDomain")}</span>
                          )}
                          <span className="text-[var(--line)]" aria-hidden="true">·</span>
                          <span>{d(c.created_at)}</span>
                        </div>

                        <div className="mt-2 flex flex-wrap items-center gap-1.5">
                          {chips.length === 0 ? (
                            <Chip>{t("clients.row.baseline")}</Chip>
                          ) : (
                            chips.map((g) => <Chip key={g.key} title={g.help}>{g.chip}</Chip>)
                          )}
                          {transfer && <Chip tone="warn">{t("clients.row.transfer")}</Chip>}
                          {c.handles_cin && <Chip tone="warn">{t("clients.row.cin")}</Chip>}
                        </div>
                      </button>

                      <div className="shrink-0 text-end">
                        <div className="w-[104px]">
                          <ReadinessCell
                            state={state ?? { status: "loading" }}
                            label={t("clients.table.readinessLabel", { client: c.legal_name })}
                            notAssessedLabel={t("status.notAssessed")}
                          />
                        </div>
                        <div className="mt-1.5 text-[10px] uppercase tracking-wider text-mute">
                          {t("clients.table.colReadiness")}
                        </div>
                        <div className="mt-2 flex items-center justify-end gap-2 text-[10.5px] text-mute">
                          <span className="tabular-nums">
                            {obligations.length
                              ? obligations.length === 1
                                ? t("clients.row.areaOne")
                                : t("clients.row.areas", { count: n(obligations.length) })
                              : "—"}
                          </span>
                          <button
                            className="btn-ghost h-6 px-1.5 text-[10.5px]"
                            onClick={() => openDashboard(c.id)}
                          >
                            {t("clients.row.open")}
                            <IconArrowRight size={11} />
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          <p className="mt-5 border-t border-line pt-4 text-[10.5px] leading-relaxed text-mute">
            {t("clients.footnote")}
          </p>
        </>
      )}

      {createOpen && (
        <CreateClient
          onClose={() => setCreateOpen(false)}
          onCreated={handleCreated}
        />
      )}

      {selected && (
        <ClientDetail
          client={selected}
          scoreState={readiness[selected.id]}
          onClose={() => setSelectedId("")}
          onSaved={handleSaved}
          onOpenDashboard={openDashboard}
          onRunMonitor={runMonitorFor}
        />
      )}
    </AppShell>
  );
}

/** "{shown} of {total} workspaces" — kept out of JSX so the plural branch is one place. */
function visibleCountLabel(
  shown: number,
  total: number,
  t: (key: MessageKey, vars?: Record<string, string | number>) => string,
  n: (v: number) => string,
): string {
  return shown === total
    ? total === 1
      ? t("clients.count.allOne")
      : t("clients.count.all", { count: n(total) })
    : t("clients.count.filtered", { shown: n(shown), total: n(total) });
}
