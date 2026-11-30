"use client";

/**
 * Dashboard data layer.
 *
 * WHY A HOOK AND NOT INLINE FETCHING
 * The overview screen composes EIGHT independent endpoints. Each must be able to
 * fail on its own: a dead risk endpoint must not blank the readiness gauge, and an
 * empty integration list is not the same fact as a failed integration request. One
 * hook holds them as separate slots so the view can render a per-region failure
 * instead of one page-wide spinner.
 *
 * EVERY VALUE HERE IS EITHER FROM THE SERVER OR ABSENT
 * There is no default that reads as data. `null` means "unknown", `[]` means "the
 * server said empty", and `error` means "we do not know". The view is required to
 * distinguish all three, which is why each slot carries its own status.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, apiClient, getSelectedClient } from "@/lib/api";

/* ─────────────────────────────────────────────────────────────── types */

export type ReadinessFramework = {
  framework_id: string;
  name: string;
  total: number;
  applicable: number;
  score_pct: number | null;
  score_available?: boolean;
  verdict: string;
  gap: number;
  partial: number;
  implemented: number;
  not_assessed: number;
  not_applicable: number;
  assessed: number;
};

export type Readiness = {
  client_id: string;
  overall_pct: number | null;
  score_available?: boolean;
  verdict: string;
  totals: {
    gap: number;
    partial: number;
    implemented: number;
    not_assessed: number;
    not_applicable: number;
  };
  open_gaps: number;
  assessed: number;
  denominator: number;
  frameworks: ReadinessFramework[];
};

export type EvidenceAlert = {
  control_id?: string;
  summary?: string;
  review_state?: string;
  framework_id?: string;
  next_review_at?: string | null;
  expires_at?: string | null;
};

export type Freshness = {
  counts?: Record<string, number>;
  total?: number;
  rows?: { control_id?: string; state?: string; next_review_at?: string | null }[];
};

export type RiskSummary = {
  total?: number;
  open?: number;
  high?: number;
  critical?: number;
  by_status?: Record<string, number>;
  by_rating?: Record<string, number>;
};

export type Risk = {
  id: string;
  title?: string;
  status?: string;
  severity?: string;
  owner?: string;
  due_date?: string | null;
  residual_rating?: string;
};

export type Integration = {
  provider: string;
  connected?: boolean;
  last_success_at?: string | null;
  last_attempted_at?: string | null;
  last_error_at?: string | null;
  last_error?: string | null;
  status?: string;
};

export type AuditRow = {
  action: string;
  object_type: string;
  object_id: string;
  actor_email: string;
  created_at: string;
};

export type EvidenceRowLite = {
  id: string;
  control_id: string;
  summary: string;
  sha256?: string;
  collected_at?: string;
  review_state?: string;
};

/** One independently-failing data slot. */
type Slot<T> = {
  data: T | null;
  error: string | null;
  loading: boolean;
};

const emptySlot = <T,>(): Slot<T> => ({ data: null, error: null, loading: true });

/* ─────────────────────────────────────────────────────────────── hook */

/** Policy register counts. `with_review_date` is carried so the UI can refuse to show an
 *  overdue figure for a register that has no review dates to be overdue against. */
export type PolicySummary = {
  total: number;
  by_status: Record<string, number>;
  published: number;
  awaiting_approval: number;
  overdue_count: number;
  due_soon_count: number;
  with_review_date: number;
};

export type PersonnelSummary = {
  total: number;
  by_status: Record<string, number>;
  active_headcount: number;
  contractors: number;
  mfa_gaps: number;
  mfa_coverage_pct: number;
  training_lapses: number;
};

export type VendorSummary = {
  total: number;
  by_criticality: Record<string, number>;
  by_status: Record<string, number>;
  dpa_missing: number;
  dpa_coverage_pct: number;
  reviews_overdue: number;
};

export type MonitorRun = {
  fingerprint: string;
  score: number;
  counts: Record<string, number>;
  sources: string[];
  started_at: string;
  finished_at: string;
  results: { check_id?: string; title?: string; outcome?: string; severity?: string }[];
};

export function useOverview() {
  const [clientId, setClientId] = useState("");
  const [clientName, setClientName] = useState("");
  const [clients, setClients] = useState<{ id: string; legal_name?: string; slug?: string }[]>([]);

  const [readiness, setReadiness] = useState<Slot<Readiness>>(emptySlot);
  const [alerts, setAlerts] = useState<Slot<EvidenceAlert[]>>(emptySlot);
  const [freshness, setFreshness] = useState<Slot<Freshness>>(emptySlot);
  const [risks, setRisks] = useState<Slot<Risk[]>>(emptySlot);
  const [riskSummary, setRiskSummary] = useState<Slot<RiskSummary>>(emptySlot);
  const [integrations, setIntegrations] = useState<Slot<Integration[]>>(emptySlot);
  const [audit, setAudit] = useState<Slot<AuditRow[]>>(emptySlot);
  const [evidence, setEvidence] = useState<Slot<EvidenceRowLite[]>>(emptySlot);
  // Pillar data. Deliberately the same endpoints the dedicated pages read: a dashboard
  // number that disagrees with the page it links to is worse than no number.
  const [policySummary, setPolicySummary] = useState<Slot<PolicySummary>>(emptySlot);
  const [personnelSummary, setPersonnelSummary] = useState<Slot<PersonnelSummary>>(emptySlot);
  const [vendorSummary, setVendorSummary] = useState<Slot<VendorSummary>>(emptySlot);
  const [monitorRun, setMonitorRun] = useState<Slot<MonitorRun | null>>(emptySlot);

  const [reloading, setReloading] = useState(false);
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);

  /* --------------------------------------------------------- workspace */
  const loadClients = useCallback(async () => {
    try {
      const list = await apiClient.clients();
      if (!alive.current) return;
      const rows = Array.isArray(list) ? list : [];
      setClients(rows);
      const saved = getSelectedClient();
      const pick = rows.find((c) => c.id === saved)?.id || rows[0]?.id || "";
      setClientId(pick);
      setClientName(rows.find((c) => c.id === pick)?.legal_name || "");
    } catch {
      if (alive.current) setClients([]);
    }
  }, []);

  useEffect(() => { void loadClients(); }, [loadClients]);

  /* ------------------------------------------------------- all panels */
  const load = useCallback(async (id: string) => {
    if (!id) return;
    setReloading(true);

    // Each panel owns its own promise. `Promise.allSettled` semantics are implicit
    // here because every slot has its own catch -- a rejected risk call cannot
    // touch the readiness slot.
    const guard = <T,>(p: Promise<T>, set: (s: Slot<T>) => void) => {
      set({ data: null, error: null, loading: true });
      return p
        .then((d) => { if (alive.current) set({ data: d, error: null, loading: false }); })
        .catch((e: unknown) => {
          if (!alive.current) return;
          set({
            data: null,
            error: e instanceof Error ? e.message : "Request failed",
            loading: false,
          });
        });
    };

    await Promise.all([
      guard(api<Readiness>(`/api/clients/${id}/readiness`), setReadiness),
      guard(
        // The endpoint returns an ENVELOPE. Unwrap it HERE so every later consumer
        // keeps a plain array; reading `.alerts` at the single entry point is what
        // stops this crashing again if another page starts reading the slot.
        api<{ count: number; alerts: EvidenceAlert[] }>(
          `/api/clients/${id}/evidence/alerts`,
        ).then((r) => r.alerts ?? []),
        setAlerts,
      ),
      guard(
        api<Freshness>(`/api/auditor/evidence-freshness?client_id=${encodeURIComponent(id)}`),
        setFreshness,
      ),
      guard(api<Risk[]>("/api/risks?status=open"), setRisks),
      guard(api<RiskSummary>("/api/risks/summary"), setRiskSummary),
      guard(api<Integration[]>(`/api/clients/${id}/integrations`), setIntegrations),
      guard(api<AuditRow[]>("/api/audit-log?limit=8"), setAudit),
      guard(api<EvidenceRowLite[]>(`/api/clients/${id}/evidence`), setEvidence),
      guard(api<PolicySummary>(`/api/clients/${id}/policies/summary`), setPolicySummary),
      guard(api<PersonnelSummary>("/api/personnel/summary"), setPersonnelSummary),
      guard(api<VendorSummary>("/api/vendors/summary"), setVendorSummary),
      // Tolerant client call: a workspace that has never been scanned resolves to
      // null (rendering an em dash) instead of surfacing an error.
      guard(apiClient.monitorLatest(id), setMonitorRun),
    ]);

    if (alive.current) setReloading(false);
  }, []);

  useEffect(() => {
    if (clientId) void load(clientId);
  }, [clientId, load]);

  const refresh = useCallback(() => {
    void loadClients();
    if (clientId) void load(clientId);
  }, [clientId, load, loadClients]);

  /* ------------------------------------------------------ derived view */

  /**
   * Evidence coverage: collected vs expected.
   *
   * `expected` is the number of controls that ARE applicable (readiness
   * denominator). `collected` counts distinct controls that have at least one
   * evidence item -- not raw item count, because ten files attached to one control
   * is one covered control, and reporting 10/1054 would be a fiction.
   */
  const evidenceCoverage = useMemo(() => {
    const expected = readiness.data?.denominator ?? null;
    if (expected === null) return { collected: null as number | null, expected: null as number | null, pct: null as number | null };
    const rows = evidence.data;
    if (rows === null) return { collected: null, expected, pct: null };
    const distinct = new Set(rows.map((r) => r.control_id).filter(Boolean));
    const pct = expected > 0 ? (distinct.size / expected) * 100 : null;
    return { collected: distinct.size, expected, pct };
  }, [evidence.data, readiness.data]);

  /** Controls passing = implemented / applicable, straight from the server totals. */
  const controlsPassing = useMemo(() => {
    const r = readiness.data;
    if (!r) return null;
    return {
      implemented: r.totals.implemented,
      applicable: r.denominator,
      pct: r.denominator > 0 ? (r.totals.implemented / r.denominator) * 100 : null,
      gaps: r.totals.gap,
      partial: r.totals.partial,
      unassessed: r.totals.not_assessed,
    };
  }, [readiness.data]);

  /**
   * The attention queue.
   *
   * Composed from three real sources and ranked, because "what needs me today" is one
   * question even though the answer lives in three tables:
   *   1. overdue / expired evidence  (a commitment already broken)
   *   2. high-severity open risks    (potential loss)
   *   3. due-soon evidence           (commitment about to break)
   *
   * Ranks are assigned here, not by the server, and the item carries its source so
   * the UI can link to the right register.
   */
  const attention = useMemo(() => {
    type Item = {
      id: string;
      title: string;
      subtitle: string;
      tone: "bad" | "warn";
      href: string;
      due?: string | null;
      owner?: string;
      initials?: string;
    };
    const out: Item[] = [];

    for (const a of alerts.data ?? []) {
      const overdue = a.review_state === "expired" || a.review_state === "overdue";
      out.push({
        id: `alert-${a.control_id}-${a.summary}`,
        title: a.summary || a.control_id || "Evidence review",
        subtitle: overdue ? "Evidence overdue" : "Review due soon",
        tone: overdue ? "bad" : "warn",
        href: "/evidence",
        due: a.next_review_at ?? a.expires_at ?? null,
      });
    }

    for (const r of risks.data ?? []) {
      const sev = (r.severity || r.residual_rating || "").toLowerCase();
      if (sev !== "high" && sev !== "critical") continue;
      const initials = (r.owner || "")
        .split(/[\s@.]+/)
        .filter(Boolean)
        .slice(0, 2)
        .map((s) => s[0]?.toUpperCase())
        .join("");
      out.push({
        id: `risk-${r.id}`,
        title: r.title || r.id,
        subtitle: sev === "critical" ? "Critical risk" : "High risk",
        tone: sev === "critical" ? "bad" : "warn",
        href: "/risks",
        due: r.due_date ?? null,
        owner: r.owner,
        initials,
      });
    }

    // Overdue first, then warnings, then by due date ascending (soonest first).
    const rank = (i: Item) => (i.tone === "bad" ? 0 : 1);
    out.sort((a, b) => {
      const byRank = rank(a) - rank(b);
      if (byRank !== 0) return byRank;
      const da = a.due ? Date.parse(a.due) : Number.MAX_SAFE_INTEGER;
      const db = b.due ? Date.parse(b.due) : Number.MAX_SAFE_INTEGER;
      return (Number.isNaN(da) ? Number.MAX_SAFE_INTEGER : da) -
             (Number.isNaN(db) ? Number.MAX_SAFE_INTEGER : db);
    });

    return out;
  }, [alerts.data, risks.data]);

  /**
   * Sparkline series.
   *
   * Deliberately EMPTY. The backend stores control state, not a time series of
   * readiness, so there is no historical array to plot. The reference's curves are
   * illustrative; drawing a shape here would be inventing a trend. The view omits
   * the sparkline when this is empty rather than faking one.
   */
  const trendSeries: number[] = [];

  const needsAttention = attention.filter((a) => a.tone === "bad").length + attention.filter((a) => a.tone === "warn").length;

  return {
    clientId, clientName, clients,
    readiness, alerts, freshness, risks, riskSummary, integrations, audit, evidence,
    controlsPassing, evidenceCoverage, attention, trendSeries, needsAttention,
    policySummary, personnelSummary, vendorSummary, monitorRun,
    reloading, refresh,
  };
}
