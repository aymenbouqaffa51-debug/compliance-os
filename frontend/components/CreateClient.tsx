"use client";

/**
 * Create a client workspace.
 *
 * WHY THIS FORM IS LONG
 * ---------------------
 * `POST /api/clients` accepts a set of *gate facts*. Each one is read by the
 * assessment engine through a conditional control's `condition`, so every answer
 * changes which controls apply to that client. An earlier version of this form
 * asked for a name, a domain, a sector and three checkboxes, which meant the
 * engine evaluated its own dataclass defaults instead: a Casablanca bookkeeper
 * who touches no personal data was still assessed against 19 SOC 2 privacy
 * criteria and 12 GDPR articles it is not subject to.
 *
 * So the form asks every question that decides scope, in plain language, grouped
 * the way an operator actually thinks, with the consequence of each answer
 * written underneath it. A checkbox nobody understands is worse than none.
 *
 * WHAT THIS FORM REFUSES TO DO
 * ----------------------------
 * 1. It does not invent a framework count. The scope preview counts *obligation
 *    areas* derived from the answers given. Per-control applicability is decided
 *    server-side by `scoring.applicability`; a fabricated "you will be assessed
 *    against 12 frameworks" would be a number we cannot defend, so the preview
 *    says what it actually knows and points at the dashboard for the real list.
 * 2. It does not hide which fields the API cannot read back. `if_number`,
 *    `signatory_title` and `notes` are accepted on write but absent from
 *    `ClientOut`, and `accepts_card_present_payments` is stored but not
 *    projected by the current serializer. Those are labelled rather than
 *    presented as ordinary round-tripping fields.
 *
 * COPY AND DATA
 * -------------
 * Every human-readable string below is a message key resolved through `t()`, so
 * the modal is fully bilingual. What is deliberately NOT translated: the gate-fact
 * identifiers (`has_cloud`, `is_iiv`…), which are the JSON keys the engine reads;
 * the `obligations` arrays, which are framework names and article references; the
 * country names, which are the values persisted as `hosting_country`; and the
 * Moroccan example data in placeholders, which illustrates the market it will be
 * used in and reads identically in both languages.
 */

import { KratoSsecMark } from "@/components/Brand";
import { useEffect, useMemo, useState } from "react";
import { apiClient, ApiError } from "@/lib/api";
import type { ClientRow } from "@/lib/api";
import { translate, type MessageKey } from "@/lib/i18n";
import { useI18n } from "@/lib/locale";
import {
  IconShield, IconAlert, IconCheck, IconPulse, IconSparkles,
} from "@/components/ui/Icons";

/** A translate function with the same shape as `useI18n().t`. */
type Translator = (key: MessageKey | string, vars?: Record<string, string | number>) => string;

/** English resolver, for the exported helpers that are still called without a locale. */
const enT: Translator = (key, vars) => translate("en", key, vars);

// ─────────────────────────────────────────────────────────────── shared types

/**
 * The gate facts returned by `GET /api/clients` and `GET /api/clients/{id}`.
 *
 * Declared here rather than widened in `lib/api.ts` because `ClientRow` there is
 * the narrow list projection and another worker owns that file. A page that
 * renders a client must see the facts, and a missing field must be a type error.
 */
export type ClientFacts = {
  domain: string;
  engagement: string;
  contact_name: string;
  contact_email: string;
  address: string;
  export_markets: string[];
  hosting_region: string;
  hosting_country: string;
  handles_personal_data: boolean;
  handles_sensitive_data: boolean;
  handles_cin: boolean;
  is_public_entity: boolean;
  is_iiv: boolean;
  hosts_within_morocco: boolean;
  has_cloud: boolean;
  has_source_code: boolean;
  has_employees: boolean;
  transfers_abroad: boolean;
  offers_to_eu_without_establishment: boolean;
  processes_children_data: boolean;
  is_joint_controller: boolean;
  is_group_with_binding_corporate_rules: boolean;
  accepts_card_present_payments: boolean;
};

export type Client = ClientRow & ClientFacts;

// ─────────────────────────────────────────────────────────── the gate facts
// Each entry carries the plain-language consequence of answering yes. Those
// sentences are the reason a non-lawyer can fill this in honestly.

export type GateKey =
  | "handles_personal_data"
  | "handles_sensitive_data"
  | "handles_cin"
  | "has_cloud"
  | "has_source_code"
  | "has_employees"
  | "hosts_within_morocco"
  | "is_public_entity"
  | "is_iiv"
  | "transfers_abroad"
  | "offers_to_eu_without_establishment"
  | "processes_children_data"
  | "is_joint_controller"
  | "is_group_with_binding_corporate_rules"
  | "accepts_card_present_payments";

export type GateDef = {
  key: GateKey;
  /** Message keys — what this surface renders, so the modal follows the locale. */
  labelKey: MessageKey;
  helpKey: MessageKey;
  chipKey: MessageKey;
  /**
   * English text for consumers that still render these fields directly (the
   * client list and detail views). They resolve from the same dictionary entry,
   * so there is one source of copy, and they never carry a hardcoded sentence.
   */
  label: string;
  help: string;
  chip: string;
  /** Obligation areas this answer pulls into scope. Empty = it narrows scope. */
  obligations: string[];
  /** false when the API stores the answer but does not return it. */
  readBack?: boolean;
};

export type GateGroup = { titleKey: MessageKey; noteKey: MessageKey; facts: GateDef[] };

/** Build one gate from its identifier; the copy comes from the dictionary only. */
function gate(key: GateKey, obligations: string[], readBack?: boolean): GateDef {
  const labelKey = `cc.gate.${key}.label` as MessageKey;
  const helpKey = `cc.gate.${key}.help` as MessageKey;
  const chipKey = `cc.gate.${key}.chip` as MessageKey;
  return {
    key,
    labelKey,
    helpKey,
    chipKey,
    label: enT(labelKey),
    help: enT(helpKey),
    chip: enT(chipKey),
    obligations,
    ...(readBack === undefined ? {} : { readBack }),
  };
}

export const GATE_GROUPS: GateGroup[] = [
  {
    titleKey: "cc.gateGroup.data.title",
    noteKey: "cc.gateGroup.data.note",
    facts: [
      gate("handles_personal_data", ["GDPR", "SOC 2 privacy (P)", "ISO 27701", "SOC 3"]),
      gate("handles_sensitive_data", ["Loi 09-08 art. 1", "GDPR art. 9", "ISO 27701"]),
      gate("handles_cin", ["CNDP prior authorisation (art. 12)"]),
    ],
  },
  {
    titleKey: "cc.gateGroup.operate.title",
    noteKey: "cc.gateGroup.operate.note",
    facts: [
      gate("has_cloud", ["SOC 2 Availability (A1)", "ISO 27017", "ISO 27018"]),
      gate("has_source_code", ["SOC 2 Processing Integrity (PI1)", "NIST CSF 2.0"]),
      gate("has_employees", ["NIST CSF 2.0 employment controls"]),
      gate("hosts_within_morocco", []),
    ],
  },
  {
    titleKey: "cc.gateGroup.legal.title",
    noteKey: "cc.gateGroup.legal.note",
    facts: [
      gate("is_public_entity", ["Loi 05-20"]),
      gate("is_iiv", ["Loi 05-20 (OIV)"]),
    ],
  },
  {
    titleKey: "cc.gateGroup.reach.title",
    noteKey: "cc.gateGroup.reach.note",
    facts: [
      gate("transfers_abroad", ["GDPR Chapter V", "Loi 09-08 art. 5"]),
      gate("offers_to_eu_without_establishment", ["GDPR art. 27"]),
    ],
  },
  {
    titleKey: "cc.gateGroup.gdpr.title",
    noteKey: "cc.gateGroup.gdpr.note",
    facts: [
      gate("processes_children_data", ["GDPR art. 8"]),
      gate("is_joint_controller", ["GDPR art. 26"]),
      gate("is_group_with_binding_corporate_rules", ["GDPR art. 47"]),
    ],
  },
  {
    titleKey: "cc.gateGroup.payments.title",
    noteKey: "cc.gateGroup.payments.note",
    facts: [
      gate("accepts_card_present_payments", ["PCI DSS 4.0 physical terminal"], false),
    ],
  },
];

export const ALL_GATES: GateDef[] = GATE_GROUPS.flatMap((g) => g.facts);

/** The API defaults, mirrored so the form opens on the values the engine would
 *  use for an absent field. Diverging here would silently mis-scope a client. */
export const DEFAULT_GATES: Record<GateKey, boolean> = {
  handles_personal_data: true,
  handles_sensitive_data: false,
  handles_cin: false,
  has_cloud: true,
  has_source_code: true,
  has_employees: true,
  hosts_within_morocco: false,
  is_public_entity: false,
  is_iiv: false,
  transfers_abroad: false,
  offers_to_eu_without_establishment: false,
  processes_children_data: false,
  is_joint_controller: false,
  is_group_with_binding_corporate_rules: false,
  accepts_card_present_payments: false,
};

/**
 * Obligation areas pulled into scope by a set of answers.
 *
 * Shared by the create form and the client list so the chip vocabulary and the
 * "in scope" count can never disagree between the two screens. This is NOT a
 * framework count: several frameworks live inside one area.
 */
export function obligationsOf(facts: Partial<Record<GateKey, boolean>>): string[] {
  const seen = new Map<string, string>();
  for (const def of ALL_GATES) {
    if (!facts[def.key]) continue;
    for (const o of def.obligations) {
      const k = o.toLowerCase();
      if (!seen.has(k)) seen.set(k, o);
    }
  }
  return [...seen.values()];
}

/** True facts, as short chips. A chip present means the answer is yes. */
export function gateChips(facts: Partial<Record<GateKey, boolean>>): GateDef[] {
  return ALL_GATES.filter((d) => facts[d.key]);
}

// ─────────────────────────────────────────────────────────── commercial context

export const ENGAGEMENTS: { value: string; labelKey: MessageKey; label: string }[] = [
  {
    value: "readiness_check",
    labelKey: "cc.engagement.readinessCheck",
    label: enT("cc.engagement.readinessCheck"),
  },
  {
    value: "readiness_program",
    labelKey: "cc.engagement.readinessProgram",
    label: enT("cc.engagement.readinessProgram"),
  },
  {
    value: "retainer",
    labelKey: "cc.engagement.retainer",
    label: enT("cc.engagement.retainer"),
  },
];

/**
 * Label for an engagement enum value. `tr` lets a locale-aware caller translate;
 * without it the English dictionary entry is returned, which keeps the exported
 * signature usable from call sites that have no provider in scope.
 */
export function engagementLabel(value: string, tr: Translator = enT): string {
  const found = ENGAGEMENTS.find((e) => e.value === value);
  return found ? tr(found.labelKey) : tr("cc.engagement.readinessCheck");
}

// ─────────────────────────────────────────────────────────── country options
// Grouped by CNDP status so the residency answer carries its own consequence.
// The adequacy list mirrors compliance_os/cndp.py (deliberation 236-2015).
// Country names themselves are values persisted as `hosting_country`, so they
// stay as the API spells them; only the group captions are copy.

export const COUNTRY_GROUPS: { labelKey: MessageKey; label: string; countries: string[] }[] = [
  {
    labelKey: "cc.countryGroup.morocco",
    label: enT("cc.countryGroup.morocco"),
    countries: ["Morocco"],
  },
  {
    labelKey: "cc.countryGroup.adequate",
    label: enT("cc.countryGroup.adequate"),
    countries: [
      "France", "Germany", "Spain", "Italy", "Netherlands", "Belgium",
      "Luxembourg", "Ireland", "Portugal", "Austria", "Denmark", "Finland",
      "Sweden", "Poland", "Czech Republic", "Slovakia", "Slovenia", "Hungary",
      "Romania", "Bulgaria", "Greece", "Croatia", "Cyprus", "Estonia",
      "Latvia", "Lithuania", "Malta", "Iceland", "Liechtenstein", "Norway",
      "United Kingdom", "Switzerland", "Canada",
    ],
  },
  {
    labelKey: "cc.countryGroup.notAdequate",
    label: enT("cc.countryGroup.notAdequate"),
    countries: [
      "United States", "India", "China", "Brazil", "Australia", "Japan",
      "Singapore", "United Arab Emirates", "Saudi Arabia", "Qatar", "Turkey",
      "Tunisia", "Egypt", "South Africa", "Nigeria", "Kenya",
    ],
  },
];

export const ADEQUATE_COUNTRIES = new Set(COUNTRY_GROUPS[1].countries);

// ────────────────────────────────────────────────────── obligation-area labels
// The obligation strings above are the canonical identifiers `obligationsOf()`
// returns, and several screens dedupe on them, so they must stay exactly as
// written. This maps each one to the copy that is actually displayed, which is
// how the scope-preview pills read in French without changing the identifiers.

const OBLIGATION_KEY: Record<string, MessageKey> = {
  "GDPR": "cc.obligation.gdpr",
  "SOC 2 privacy (P)": "cc.obligation.soc2Privacy",
  "ISO 27701": "cc.obligation.iso27701",
  "SOC 3": "cc.obligation.soc3",
  "Loi 09-08 art. 1": "cc.obligation.loi0908Art1",
  "GDPR art. 9": "cc.obligation.gdprArt9",
  "CNDP prior authorisation (art. 12)": "cc.obligation.cndpPriorAuthorisation",
  "SOC 2 Availability (A1)": "cc.obligation.soc2Availability",
  "ISO 27017": "cc.obligation.iso27017",
  "ISO 27018": "cc.obligation.iso27018",
  "SOC 2 Processing Integrity (PI1)": "cc.obligation.soc2ProcessingIntegrity",
  "NIST CSF 2.0": "cc.obligation.nistCsf",
  "NIST CSF 2.0 employment controls": "cc.obligation.nistCsfEmployment",
  "Loi 05-20": "cc.obligation.loi0520",
  "Loi 05-20 (OIV)": "cc.obligation.loi0520Oiv",
  "GDPR Chapter V": "cc.obligation.gdprChapterV",
  "Loi 09-08 art. 5": "cc.obligation.loi0908Art5",
  "GDPR art. 27": "cc.obligation.gdprArt27",
  "GDPR art. 8": "cc.obligation.gdprArt8",
  "GDPR art. 26": "cc.obligation.gdprArt26",
  "GDPR art. 47": "cc.obligation.gdprArt47",
  "PCI DSS 4.0 physical terminal": "cc.obligation.pciPhysicalTerminal",
};

/**
 * Display label for an obligation-area identifier. An identifier with no entry
 * is returned unchanged — a framework added to a gate must render something on
 * screen rather than a raw message key.
 */
export function obligationLabel(value: string, tr: Translator = enT): string {
  const key = OBLIGATION_KEY[value];
  return key ? tr(key) : value;
}

// ─────────────────────────────────────────────────────────────────── helpers

/** Mirror of `registry.slugify`, for the on-screen preview only. The server is
 *  the authority; this exists so the operator sees the slug before submitting. */
export function slugify(v: string): string {
  return v
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);
}

/** Strip a pasted scheme, credentials, path, port and query to a bare hostname. */
export function cleanDomain(v: string): string {
  let d = v.trim().toLowerCase();
  d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  d = d.split("/")[0].split("?")[0].split("#")[0].split("@").pop() || "";
  d = d.split(":")[0];
  return d;
}

export function domainProblem(d: string, tr: Translator = enT): string {
  if (!d) return "";
  if (/\s/.test(d)) return tr("cc.valid.domainSpace");
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d)) {
    return tr("cc.valid.domainShape");
  }
  return "";
}

export function emailProblem(v: string, tr: Translator = enT): string {
  if (!v.trim()) return "";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v.trim())) return tr("cc.valid.email");
  return "";
}

// ────────────────────────────────────────────────────────────── subcomponents

function Section({ title, note, children }: { title: string; note?: string; children: React.ReactNode }) {
  return (
    <section>
      <div className="mb-2.5 flex items-baseline justify-between gap-3">
        <h3 className="panel-title">{title}</h3>
        {note && <span className="text-[10.5px] text-mute">{note}</span>}
      </div>
      {children}
    </section>
  );
}

function Field({
  label, hint, htmlFor, tone, children,
}: {
  label: string;
  hint?: React.ReactNode;
  htmlFor?: string;
  tone?: "bad";
  children: React.ReactNode;
}) {
  return (
    <div>
      <label className="label" htmlFor={htmlFor}>{label}</label>
      {children}
      {hint && (
        <p className={`mt-1 text-[10.5px] leading-relaxed ${tone === "bad" ? "text-bad" : "text-mute"}`}>
          {hint}
        </p>
      )}
    </div>
  );
}

function GateRow({ def, checked, onToggle }: { def: GateDef; checked: boolean; onToggle: (v: boolean) => void }) {
  const { t } = useI18n();
  return (
    <label
      className={`flex cursor-pointer items-start gap-2.5 rounded-[9px] border px-3 py-2.5 transition ${
        checked
          ? "border-[rgba(200,50,46,.34)] bg-[rgba(200,50,46,.07)]"
          : "border-line bg-[var(--bg-soft)] hover:border-[var(--text-mute)]"
      }`}
    >
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onToggle(e.target.checked)}
        className="mt-[3px] h-3.5 w-3.5 shrink-0 accent-[var(--accent)]"
      />
      <span className="min-w-0">
        <span className="flex flex-wrap items-center gap-1.5">
          <span className="text-[12.5px] font-medium leading-snug text-[var(--text)]">{t(def.labelKey)}</span>
          {def.readBack === false && (
            <span
              className="pill border-[rgba(245,181,68,.30)] bg-[rgba(245,181,68,.10)] text-[9.5px] text-warn"
              title={t("cc.gate.notReadBackTitle")}
            >
              {t("cc.gate.notReadBack")}
            </span>
          )}
        </span>
        <span className="mt-0.5 block text-[11px] leading-relaxed text-mute">{t(def.helpKey)}</span>
      </span>
    </label>
  );
}

function ChipInput({
  values, onChange, placeholder, suggestions,
}: {
  values: string[];
  onChange: (next: string[]) => void;
  placeholder: string;
  suggestions: string[];
}) {
  const { t } = useI18n();
  const [draft, setDraft] = useState("");

  function add(raw: string) {
    const parts = raw.split(",").map((p) => p.trim()).filter(Boolean);
    if (!parts.length) return;
    const next = [...values];
    for (const p of parts) {
      if (!next.some((v) => v.toLowerCase() === p.toLowerCase())) next.push(p);
    }
    onChange(next);
    setDraft("");
  }

  return (
    <div>
      <div className="flex flex-wrap items-center gap-1.5 rounded-[10px] border border-line bg-[var(--bg-soft)] px-2 py-1.5 focus-within:border-accent focus-within:shadow-[0_0_0_3px_rgba(200,50,46,.20)]">
        {values.map((v) => (
          <span key={v} className="pill border-[color-mix(in_srgb,var(--accent)_28%,transparent)] bg-[color-mix(in_srgb,var(--accent)_12%,transparent)] text-[11px] text-[var(--accent-soft-text)]">
            {v}
            <button
              type="button"
              onClick={() => onChange(values.filter((x) => x !== v))}
              className="ms-0.5 text-[13px] leading-none text-[color-mix(in_srgb,var(--accent-soft-text)_70%,transparent)] hover:text-[var(--text)]"
              aria-label={t("cc.aria.removeMarket", { value: v })}
            >
              ×
            </button>
          </span>
        ))}
        <input
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === ",") {
              e.preventDefault();
              add(draft);
            } else if (e.key === "Backspace" && !draft && values.length) {
              onChange(values.slice(0, -1));
            }
          }}
          onBlur={() => draft && add(draft)}
          placeholder={values.length ? "" : placeholder}
          aria-label={t("cc.aria.addMarket")}
          className="min-w-[130px] flex-1 bg-transparent px-1 py-1 text-[13px] text-[var(--text)] outline-none placeholder:text-mute"
        />
      </div>
      <div className="mt-1.5 flex flex-wrap gap-1.5">
        {suggestions
          .filter((s) => !values.some((v) => v.toLowerCase() === s.toLowerCase()))
          .slice(0, 6)
          .map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => add(s)}
              className="rounded-full border border-line px-2 py-[2px] text-[10.5px] text-mute transition hover:border-[var(--text-mute)] hover:text-[var(--text)]"
            >
              + {s}
            </button>
          ))}
      </div>
    </div>
  );
}

// ────────────────────────────────────────────────────────────────── component

export function CreateClient({
  onClose, onCreated,
}: {
  onClose: () => void;
  /** Called with the created client. When omitted the form just closes. */
  onCreated?: (client: Client) => void;
}) {
  const { t } = useI18n();
  const [text, setText] = useState({
    legal_name: "",
    slug: "",
    sector: "",
    headcount: "",
    domain: "",
    rc: "",
    ice: "",
    if_number: "",
    address: "",
    contact_name: "",
    contact_email: "",
    hosting_country: "France",
    hosting_region: "eu-west-3",
    engagement: "readiness_check",
    signatory_title: "",
    notes: "",
  });
  const [gates, setGates] = useState<Record<GateKey, boolean>>({ ...DEFAULT_GATES });
  const [markets, setMarkets] = useState<string[]>([]);
  const [scanNow, setScanNow] = useState(true);

  const [library, setLibrary] = useState<{ frameworks: number; controls: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState<"" | "creating" | "scanning">("");
  const [error, setError] = useState("");
  const [touched, setTouched] = useState(false);

  // One cheap call so the sidebar can state the real size of the library
  // instead of a hard-coded number that drifts from the YAML.
  useEffect(() => {
    let alive = true;
    apiClient
      .frameworks()
      .then((rows) => {
        if (!alive) return;
        setLibrary({
          frameworks: rows.length,
          controls: rows.reduce((n, f) => n + (f.control_count || 0), 0),
        });
      })
      .catch(() => {
        /* The preview degrades to a sentence; it never blocks creation. */
      });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape" && !busy) onClose();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, onClose]);

  const domain = cleanDomain(text.domain);
  const domainErr = domainProblem(domain, t);
  const emailErr = emailProblem(text.contact_email, t);
  const nameErr = text.legal_name.trim().length < 2 ? t("cc.valid.nameShort") : "";
  const slugPreview = slugify(text.slug || text.legal_name);

  // Scope preview, derived only from the answers given. See the module comment:
  // this counts obligation areas, never a fabricated framework total.
  const obligations = useMemo(() => obligationsOf(gates), [gates]);
  const answersOn = ALL_GATES.filter((d) => gates[d.key]).length;
  const canSubmit = !busy && !nameErr && !domainErr && !emailErr;

  function setTextValue<K extends keyof typeof text>(key: K, value: string) {
    setText((prev) => ({ ...prev, [key]: value }));
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setTouched(true);
    setError("");
    if (nameErr || domainErr || emailErr) return;

    setBusy(true);
    setStage("creating");
    try {
      // Every gate fact is sent explicitly. Omitting one is not "using the
      // default" — it lets a dataclass default decide this client's scope
      // without the operator ever seeing the question. The keys are the
      // identifiers the engine reads, so they are never translated.
      const payload: Record<string, unknown> = {
        legal_name: text.legal_name.trim(),
        sector: text.sector.trim(),
        headcount: text.headcount.trim(),
        rc: text.rc.trim(),
        ice: text.ice.trim(),
        if_number: text.if_number.trim(),
        address: text.address.trim(),
        contact_name: text.contact_name.trim(),
        contact_email: text.contact_email.trim(),
        export_markets: markets,
        domain,
        hosting_country: text.hosting_country,
        hosting_region: text.hosting_region.trim(),
        engagement: text.engagement,
        signatory_title: text.signatory_title.trim(),
        notes: text.notes.trim(),
        ...gates,
      };
      if (text.slug.trim()) payload.slug = text.slug.trim();

      const created = (await apiClient.createClient(payload)) as unknown as Client;

      if (scanNow && domain) {
        setStage("scanning");
        try {
          await apiClient.runMonitor(created.id);
        } catch {
          // A failed scan must never lose the client that was just created.
          // The Monitors screen will show the reason.
        }
      }

      if (onCreated) onCreated(created);
      else onClose();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setError(t("cc.error.slugTaken", { slug: slugPreview }));
      } else if (err instanceof ApiError && err.status === 422) {
        setError(t("cc.error.rejected", { error: err.message }));
      } else {
        setError(err instanceof Error ? err.message : t("cc.error.create"));
      }
    } finally {
      setBusy(false);
      setStage("");
    }
  }

  return (
    <>
      <div
        className="fixed inset-0 z-40 bg-scrim-65 backdrop-blur-[2px] animate-in"
        onClick={() => !busy && onClose()}
      />

      <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto p-3 sm:p-6">
        <div
          role="dialog"
          aria-modal="true"
          aria-label={t("cc.dialogAria")}
          className="w-full max-w-[1000px] animate-in overflow-hidden rounded-[16px] border border-line bg-[var(--bg-soft)] shadow-[0_28px_90px_rgba(0,0,0,.65)]"
        >
          {/* header */}
          <div className="flex items-start gap-3 border-b border-line px-5 py-4">
            <KratoSsecMark size={15} />
            <div className="min-w-0 leading-tight">
              <div className="text-[14px] font-semibold">{t("cc.title")}</div>
              <div className="mt-0.5 text-[11px] leading-relaxed text-mute">
                {t("cc.subtitle")}
              </div>
            </div>
            <button
              type="button"
              onClick={() => !busy && onClose()}
              className="ms-auto rounded-md p-1.5 text-mute transition hover:bg-[var(--surface-2)] hover:text-[var(--text)]"
              aria-label={t("cc.close")}
            >
              <svg width="17" height="17" viewBox="0 0 20 20" fill="none" aria-hidden="true">
                <path d="M5 5l10 10M15 5L5 15" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
              </svg>
            </button>
          </div>

          <form onSubmit={submit}>
            <div className="grid max-h-[calc(100vh-230px)] overflow-y-auto lg:grid-cols-[minmax(0,1fr)_292px]">
              {/* ── form column ─────────────────────────────────────── */}
              <div className="space-y-6 p-5">
                <Section title={t("cc.section.company")} note={t("cc.section.companyNote")}>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="sm:col-span-2">
                      <Field
                        label={t("cc.field.legalName")}
                        htmlFor="cc-name"
                        hint={touched && nameErr ? nameErr : t("cc.field.legalNameHint")}
                        tone={touched && nameErr ? "bad" : undefined}
                      >
                        <input
                          id="cc-name"
                          className="input"
                          value={text.legal_name}
                          autoFocus
                          onChange={(e) => setTextValue("legal_name", e.target.value)}
                          placeholder={t("cc.placeholder.legalName")}
                        />
                      </Field>
                    </div>

                    <div className="sm:col-span-2">
                      <Field
                        label={t("cc.field.slug")}
                        htmlFor="cc-slug"
                        hint={
                          slugPreview
                            ? t("cc.field.slugHintUsed", { slug: slugPreview })
                            : t("cc.field.slugHintDerived")
                        }
                      >
                        <input
                          id="cc-slug"
                          className="input font-mono text-[12.5px]"
                          value={text.slug}
                          onChange={(e) => setTextValue("slug", e.target.value)}
                          placeholder={slugPreview || t("cc.placeholder.slug")}
                        />
                      </Field>
                    </div>

                    <Field label={t("cc.field.sector")} htmlFor="cc-sector">
                      <input
                        id="cc-sector"
                        className="input"
                        value={text.sector}
                        onChange={(e) => setTextValue("sector", e.target.value)}
                        placeholder={t("cc.placeholder.sector")}
                      />
                    </Field>

                    <Field
                      label={t("cc.field.headcount")}
                      htmlFor="cc-head"
                      hint={t("cc.field.headcountHint")}
                    >
                      <input
                        id="cc-head"
                        className="input"
                        inputMode="numeric"
                        value={text.headcount}
                        onChange={(e) => setTextValue("headcount", e.target.value)}
                        placeholder={t("cc.placeholder.headcount")}
                      />
                    </Field>

                    <div className="sm:col-span-2">
                      <Field
                        label={t("cc.field.domain")}
                        htmlFor="cc-domain"
                        hint={
                          touched && domainErr
                            ? domainErr
                            : t("cc.field.domainHint")
                        }
                        tone={touched && domainErr ? "bad" : undefined}
                      >
                        <input
                          id="cc-domain"
                          className="input font-mono text-[12.5px]"
                          value={text.domain}
                          onChange={(e) => setTextValue("domain", e.target.value)}
                          placeholder={t("cc.placeholder.domain")}
                        />
                      </Field>
                    </div>
                  </div>
                </Section>

                <div className="divider" />

                <Section title={t("cc.section.legal")} note={t("cc.section.legalNote")}>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label={t("cc.field.rc")} htmlFor="cc-rc">
                      <input
                        id="cc-rc"
                        className="input font-mono text-[12.5px]"
                        value={text.rc}
                        onChange={(e) => setTextValue("rc", e.target.value)}
                        placeholder={t("cc.placeholder.rc")}
                      />
                    </Field>
                    <Field label={t("cc.field.ice")} htmlFor="cc-ice">
                      <input
                        id="cc-ice"
                        className="input font-mono text-[12.5px]"
                        value={text.ice}
                        onChange={(e) => setTextValue("ice", e.target.value)}
                        placeholder={t("cc.placeholder.ice")}
                      />
                    </Field>
                    <Field
                      label={t("cc.field.ifNumber")}
                      htmlFor="cc-if"
                      hint={t("cc.field.ifNumberHint")}
                    >
                      <input
                        id="cc-if"
                        className="input font-mono text-[12.5px]"
                        value={text.if_number}
                        onChange={(e) => setTextValue("if_number", e.target.value)}
                        placeholder={t("cc.placeholder.ifNumber")}
                      />
                    </Field>
                    <Field
                      label={t("cc.field.signatory")}
                      htmlFor="cc-sig"
                      hint={t("cc.field.signatoryHint")}
                    >
                      <input
                        id="cc-sig"
                        className="input"
                        value={text.signatory_title}
                        onChange={(e) => setTextValue("signatory_title", e.target.value)}
                        placeholder={t("cc.placeholder.signatory")}
                      />
                    </Field>
                    <div className="sm:col-span-2">
                      <Field label={t("cc.field.address")} htmlFor="cc-addr">
                        <input
                          id="cc-addr"
                          className="input"
                          value={text.address}
                          onChange={(e) => setTextValue("address", e.target.value)}
                          placeholder={t("cc.placeholder.address")}
                        />
                      </Field>
                    </div>
                  </div>
                </Section>

                <div className="divider" />

                <Section title={t("cc.section.contact")} note={t("cc.section.contactNote")}>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label={t("cc.field.contactName")} htmlFor="cc-cname">
                      <input
                        id="cc-cname"
                        className="input"
                        value={text.contact_name}
                        onChange={(e) => setTextValue("contact_name", e.target.value)}
                        placeholder={t("cc.placeholder.contactName")}
                      />
                    </Field>
                    <Field
                      label={t("cc.field.contactEmail")}
                      htmlFor="cc-cemail"
                      hint={touched && emailErr ? emailErr : undefined}
                      tone={touched && emailErr ? "bad" : undefined}
                    >
                      <input
                        id="cc-cemail"
                        className="input"
                        value={text.contact_email}
                        onChange={(e) => setTextValue("contact_email", e.target.value)}
                        placeholder={t("cc.placeholder.contactEmail")}
                      />
                    </Field>
                  </div>
                </Section>

                <div className="divider" />

                <Section title={t("cc.section.markets")} note={t("cc.section.marketsNote")}>
                  <Field
                    label={t("cc.field.markets")}
                    hint={t("cc.field.marketsHint")}
                  >
                    <ChipInput
                      values={markets}
                      onChange={setMarkets}
                      placeholder={t("cc.placeholder.markets")}
                      suggestions={[
                        "France", "Spain", "Germany", "Italy", "Netherlands",
                        "Belgium", "United Kingdom", "Switzerland", "Canada",
                        "United States", "United Arab Emirates", "Saudi Arabia",
                      ]}
                    />
                  </Field>
                </Section>

                <div className="divider" />

                <Section title={t("cc.section.operate")} note={t("cc.section.operateNote")}>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field
                      label={t("cc.field.hostingCountry")}
                      htmlFor="cc-hc"
                      hint={
                        text.hosting_country === "Morocco"
                          ? t("cc.hint.hostingMorocco")
                          : ADEQUATE_COUNTRIES.has(text.hosting_country)
                            ? t("cc.hint.hostingAdequate")
                            : t("cc.hint.hostingNotAdequate")
                      }
                    >
                      <select
                        id="cc-hc"
                        className="input cursor-pointer"
                        value={text.hosting_country}
                        onChange={(e) => setTextValue("hosting_country", e.target.value)}
                      >
                        {COUNTRY_GROUPS.map((g) => (
                          <optgroup key={g.labelKey} label={t(g.labelKey)}>
                            {g.countries.map((c) => (
                              <option key={c} value={c}>{c}</option>
                            ))}
                          </optgroup>
                        ))}
                      </select>
                    </Field>

                    <Field
                      label={t("cc.field.hostingRegion")}
                      htmlFor="cc-hr"
                      hint={t("cc.field.hostingRegionHint")}
                    >
                      <input
                        id="cc-hr"
                        className="input font-mono text-[12.5px]"
                        value={text.hosting_region}
                        onChange={(e) => setTextValue("hosting_region", e.target.value)}
                        placeholder={t("cc.placeholder.hostingRegion")}
                      />
                    </Field>

                    <Field
                      label={t("cc.field.engagement")}
                      htmlFor="cc-eng"
                      hint={t("cc.field.engagementHint")}
                    >
                      <select
                        id="cc-eng"
                        className="input cursor-pointer"
                        value={text.engagement}
                        onChange={(e) => setTextValue("engagement", e.target.value)}
                      >
                        {ENGAGEMENTS.map((e) => (
                          <option key={e.value} value={e.value}>{t(e.labelKey)}</option>
                        ))}
                      </select>
                    </Field>

                    <div className="sm:col-span-2">
                      <Field
                        label={t("cc.field.notes")}
                        htmlFor="cc-notes"
                        hint={t("cc.field.notesHint")}
                      >
                        <textarea
                          id="cc-notes"
                          className="input min-h-[64px] resize-y"
                          value={text.notes}
                          onChange={(e) => setTextValue("notes", e.target.value)}
                          placeholder={t("cc.placeholder.notes")}
                        />
                      </Field>
                    </div>
                  </div>
                </Section>

                <div className="divider" />

                {/* ── the gate facts ─────────────────────────────────── */}
                <Section title={t("cc.section.gates")} note={t("cc.section.gatesNote")}>
                  <div className="mb-4 flex items-start gap-2 rounded-[10px] border border-[color-mix(in_srgb,var(--accent)_28%,transparent)] bg-[color-mix(in_srgb,var(--accent)_6%,transparent)] px-3 py-2.5">
                    <IconSparkles size={13} className="mt-[2px] shrink-0 text-[var(--accent-soft-text)]" />
                    <p className="text-[11.5px] leading-relaxed text-dim">
                      {t("cc.gates.intro")}
                    </p>
                  </div>

                  <div className="space-y-4">
                    {GATE_GROUPS.map((group) => (
                      <div key={group.titleKey}>
                        <div className="mb-2 flex items-baseline gap-2">
                          <span className="text-[11.5px] font-semibold text-[var(--text)]">{t(group.titleKey)}</span>
                          <span className="text-[10.5px] text-mute">{t(group.noteKey)}</span>
                        </div>
                        <div className="grid gap-2 sm:grid-cols-2">
                          {group.facts.map((def) => (
                            <GateRow
                              key={def.key}
                              def={def}
                              checked={gates[def.key]}
                              onToggle={(v) => setGates((prev) => ({ ...prev, [def.key]: v }))}
                            />
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </Section>
              </div>

              {/* ── scope sidebar ──────────────────────────────────── */}
              <aside className="border-t border-line bg-[color-mix(in_srgb,var(--surface)_50%,transparent)] p-5 lg:border-s lg:border-t-0">
                <div className="lg:sticky lg:top-0">
                  <h3 className="panel-title">{t("cc.sidebar.title")}</h3>

                  <div className="mt-3 flex items-end gap-2">
                    <span className="text-[30px] font-semibold leading-none tabular-nums text-[var(--text)]">
                      {obligations.length}
                    </span>
                    <span className="pb-1 text-[11px] leading-tight text-mute">
                      {obligations.length === 1
                        ? t("cc.sidebar.areaOne")
                        : t("cc.sidebar.areaMany")}
                      <br />
                      {t("cc.sidebar.inScope")}
                    </span>
                  </div>

                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {obligations.length === 0 ? (
                      <span className="text-[11.5px] leading-relaxed text-mute">
                        {t("cc.sidebar.empty")}
                      </span>
                    ) : (
                      obligations.map((o) => (
                        <span
                          key={o}
                          className="pill border-[color-mix(in_srgb,var(--accent)_28%,transparent)] bg-[color-mix(in_srgb,var(--accent)_12%,transparent)] text-[10.5px] text-[var(--accent-soft-text)]"
                        >
                          {obligationLabel(o, t)}
                        </span>
                      ))
                    )}
                  </div>

                  <div className="mt-4 rounded-[9px] border border-line bg-[var(--bg-soft)] px-3 py-2.5">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-mute">{t("cc.sidebar.answers")}</span>
                      <span className="tabular-nums text-[var(--text)]">{answersOn}/{ALL_GATES.length}</span>
                    </div>
                    <div className="mt-1.5 flex items-center justify-between text-[11px]">
                      <span className="text-mute">{t("cc.sidebar.library")}</span>
                      <span className="tabular-nums text-[var(--text)]">
                        {library
                          ? library.frameworks === 1
                            ? t("cc.sidebar.frameworksOne")
                            : t("cc.sidebar.frameworks", { count: library.frameworks })
                          : "—"}
                      </span>
                    </div>
                    {library && (
                      <div className="mt-1.5 flex items-center justify-between text-[11px]">
                        <span className="text-mute">{t("cc.sidebar.controls")}</span>
                        <span className="tabular-nums text-[var(--text)]">{library.controls}</span>
                      </div>
                    )}
                  </div>

                  <p className="mt-3 text-[10.5px] leading-relaxed text-mute">
                    {t("cc.sidebar.noteBefore")}{" "}
                    <em>{t("cc.sidebar.noteEmphasis")}</em>{" "}
                    {t("cc.sidebar.noteAfter")}
                  </p>

                  <div className="mt-4 border-t border-line pt-3">
                    <label
                      className={`flex cursor-pointer items-start gap-2.5 text-[11.5px] ${
                        domain ? "text-dim" : "text-mute"
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={scanNow && Boolean(domain)}
                        disabled={!domain}
                        onChange={(e) => setScanNow(e.target.checked)}
                        className="mt-[2px] h-3.5 w-3.5 accent-[var(--accent)] disabled:opacity-40"
                      />
                      <span>
                        <span className="flex items-center gap-1.5">
                          <IconPulse size={11} className={domain ? "text-[var(--accent-soft-text)]" : "text-mute"} />
                          {t("cc.sidebar.scanNow")}
                        </span>
                        <span className="mt-0.5 block text-[10.5px] leading-relaxed text-mute">
                          {domain
                            ? t("cc.sidebar.scanHint", { domain })
                            : t("cc.sidebar.scanHintNoDomain")}
                        </span>
                      </span>
                    </label>
                  </div>
                </div>
              </aside>
            </div>

            {/* ── footer ─────────────────────────────────────────── */}
            <div className="border-t border-line bg-[var(--bg-soft)] px-5 py-3.5">
              {error && (
                <div className="mb-3 flex items-start gap-2 rounded-[9px] border border-[rgba(255,92,108,.28)] bg-[rgba(255,92,108,.08)] px-3 py-2 text-[12px] text-bad">
                  <IconAlert size={13} className="mt-0.5 shrink-0" />
                  <span className="leading-relaxed">{error}</span>
                </div>
              )}

              {stage === "scanning" && (
                <div className="mb-3 flex items-center gap-2 rounded-[9px] border border-[color-mix(in_srgb,var(--accent)_28%,transparent)] bg-[color-mix(in_srgb,var(--accent)_12%,transparent)] px-3 py-2 text-[12px] text-[var(--accent-soft-text)]">
                  <span className="h-1.5 w-1.5 rounded-full bg-[var(--accent)] animate-pulse-dot" />
                  {t("cc.scanningNotice", { domain })}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <p className="me-auto text-[10.5px] leading-relaxed text-mute">
                  {t("cc.footerNote")}
                </p>
                <button type="button" className="btn-ghost" onClick={onClose} disabled={busy}>
                  {t("cc.cancel")}
                </button>
                <button type="submit" className="btn-primary" disabled={!canSubmit}>
                  {busy ? (
                    stage === "scanning" ? t("cc.scanning") : t("cc.creating")
                  ) : (
                    <>
                      <IconCheck size={14} />
                      {t("cc.create")}
                    </>
                  )}
                </button>
              </div>
            </div>
          </form>
        </div>
      </div>
    </>
  );
}
