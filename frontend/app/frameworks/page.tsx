"use client";

/**
 * Framework catalogue.
 *
 * WHAT A BUYER ACTUALLY DOES HERE
 * They arrive carrying one obligation — "our French client sent a 120-question
 * security questionnaire", "we are told we need NIS 2" — scan by region and then
 * by category, and open exactly one standard. So the page is a filterable
 * catalogue with a detail drawer, not a table and not a dropdown.
 *
 * THREE THINGS THIS PAGE REFUSES TO DO
 *
 * 1. **Never present a curated subset as the whole standard.** When the registry
 *    reports `granularity` or `coverage_note` the card and the drawer say so.
 *    Rendering "12 NIST 800-53 families" as "NIST 800-53" is the claim an
 *    auditor disproves in one question.
 *
  * 2. **Never dress a reference-only entry up as an assessment.** 136 of the 200
 *    catalogue entries ship no controls at all, so a readiness bar for them can
 *    only ever read 0%. A 0% bar is not a neutral placeholder: on a readiness
 *    dashboard it asserts "you have implemented none of this", which is false for
 *    a standard the product does not assess. Those cards therefore show an
 *    informational state and a "View Details" action instead of a number.
 *
 * 3. **Never imply certification.** The drawer shows the framework's own
 *    disclaimer verbatim. ISO and AICPA issue certificates through accredited
 *    bodies; this product produces readiness evidence.
 *
 * WHY THE OVERLAP MATRIX IS COLLAPSED
  * The cross-framework matrix is a 64 x 63 / 2 = 2016-pair grid if it is drawn
 * over the whole curated catalogue, and the endpoint returns pairs only for
 * frameworks this workspace has touched. Painting 946 rows above the catalogue
 * pushed the thing the visitor came for below the fold. It now opens on request,
 * is scoped to the assessed set by default, and states how many pairs of what
 * total it is showing rather than implying the list is complete.
 *
 * READINESS IS PER CLIENT, SO IT COSTS ONE REQUEST
 * "How ready are we against ISO 27001?" is only answerable for one client. The
 * `/score` response already carries every framework in scope for that client, so
 * a single call decorates the whole catalogue. A framework the client's facts
 * exclude is reported as not applicable rather than as 0% — the distinction the
 * dashboard spends a whole panel explaining.
 *
 * TRANSLATION BOUNDARY
 * Framework names and their published descriptions are DATA: ISO 27001:2022,
 * SOC 2 and Loi 09-08 stay as published, and a French-authored standard keeps
 * its French description. Every label, chip, footer and empty state this page
 * authors goes through the dictionary.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { SetupChecklist } from "@/components/SetupChecklist";
import { ApprovalWorkflow } from "@/components/ApprovalWorkflow";
import { Empty } from "@/components/ui/Empty";
import { Bar } from "@/components/ui/Bar";
import { api, apiClient, getSelectedClient } from "@/lib/api";
import { FrameworkIcon } from "@/components/FrameworkIcon";
import type { ControlRow, FrameworkRow, Score } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import {
  IconAlert, IconArrowRight, IconChevron, IconClose, IconDoc, IconGlobe,
  IconLayers, IconRefresh, IconSearch, IconX,
} from "@/components/ui/Icons";

/* --------------------------------------------------------------- constants */

/** Cards per page. Twelve reads as a catalogue spread at 3-up, 4 rows deep. */
const PAGE_SIZE = 12;

/** How many shared mapping groups the expanded matrix lists before it stops. */
const GROUP_LIMIT = 8;

/**
 * Region pills, in the order a reader scans them.
 *
 * `""` is the unfiltered state; `global` is the set actually issued globally.
 * They stay separate keys because collapsing them would make "All" and "Global"
 * one pill with two meanings.
 */
const REGION_FILTERS: { key: "" | Region; labelKey: string }[] = [
  { key: "", labelKey: "frame.region.any" },
  { key: "morocco", labelKey: "frame.region.morocco" },
  { key: "eu", labelKey: "frame.region.eu" },
  { key: "us", labelKey: "frame.region.us" },
  { key: "global", labelKey: "frame.region.global" },
  { key: "regional", labelKey: "frame.region.regional" },
];

const CATEGORY_FILTERS: { key: string; labelKey: string }[] = [
  { key: "security", labelKey: "frame.filter.security" },
  { key: "privacy", labelKey: "frame.filter.privacy" },
  { key: "ai", labelKey: "frame.filter.ai" },
  { key: "cloud", labelKey: "frame.filter.cloud" },
  { key: "software", labelKey: "frame.filter.software" },
  { key: "industrial", labelKey: "frame.filter.industrial" },
  { key: "government", labelKey: "frame.filter.government" },
  { key: "financial", labelKey: "frame.filter.financial" },
  { key: "healthcare", labelKey: "frame.filter.healthcare" },
  { key: "other", labelKey: "frame.filter.other" },
];

/* ----------------------------------------------------------------- regions */

type Region = "global" | "eu" | "us" | "regional" | "morocco";

/**
 * Region, derived from the publishing authority.
 *
 * The publishing authority is the honest source: a standard is "EU" because the
 * European Union issued it, not because a customer there happens to buy it.
 * Moroccan instruments have their own facet so they are not hidden under Global.
 * This mirrors the derivation the API applies in `_framework_meta`, so the card
 * pills and the region pills agree with what the catalogue itself reports.
 */
function regionOf(f: FrameworkRow): Region {
  const reported = String(f.region || "").trim().toLowerCase();
  if (["global", "eu", "us", "regional", "morocco"].includes(reported)) {
    return reported as Region;
  }
  const signal = `${f.authority} ${f.id}`.toLowerCase();
  if (/dgssi|cndp|morocco|maroc|loi-0/.test(signal)) return "morocco";
  // MENA and Asia-Pacific supervisory bodies are "regional" rather than
  // "global": they bind one jurisdiction's regulated entities, and filing them
  // under Global would tell a buyer the standard applies everywhere. The list
  // grows as the catalogue does -- Saudi NCA, SAMA, UAE IA, Qatar NIA, Bank
  // Al-Maghrib, ANRT and DGSSI instruments are all region-scoped.
  if (
    /apra|acsc|ncsc|mas |uae|saudi|sama|qatar|singapore|australia|nca ecc|nesa|nia|bank al-maghrib|anrt/.test(
      signal,
    )
  ) {
    return "regional";
  }
  if (/european union|union europ|parlement et conseil|enisa|bsi|enx association/.test(signal)) {
    return "eu";
  }
  if (
    /nist|aicpa|fedramp|new york state|fbi|u\.s\.|department of health|pcaob|securities and exchange|americains|cyber risk institute|hitrust|cisa|ftc/.test(
      signal,
    )
  ) {
    return "us";
  }
  return "global";
}

/**
 * Morocco and the surrounding region.
 *
 * SETUP.md publishes this facet as 23, and 23 is what the catalogue holds: two
 * statutory instruments (Loi 09-08, Loi 05-20) carry no `region` key and are
 * identifiable only by their CNDP and DGSSI authorities, so a facet that trusted
 * the `region` field alone would report 17 and silently drop the country's two
 * most cited laws. Detection here therefore matches the API's own fallback.
 */
function isMorocco(f: FrameworkRow): boolean {
  if (f.region === "morocco") return true;
  return /dgssi|cndp|morocco|maroc|loi-0/i.test(`${f.authority} ${f.id}`);
}

/* ------------------------------------------------------------------- pills */

/** Category accent, expressed with the semantic palette only. */
const CATEGORY_TEXT: Record<string, string> = {
  security: "text-accent",
  privacy: "text-info",
  ai: "text-ok",
  cloud: "text-info",
  software: "text-accent",
  industrial: "text-warn",
  government: "text-warn",
  financial: "text-bad",
  healthcare: "text-info",
  other: "text-dim",
  "": "text-dim",
};

const CATEGORY_PILL: Record<string, string> = {
  security:
    "border-[color-mix(in_srgb,var(--accent)_30%,transparent)] bg-[color-mix(in_srgb,var(--accent)_12%,transparent)] text-[var(--accent-soft-text)]",
  privacy: "border-[var(--info-border)] bg-[var(--info-soft)] text-[var(--info)]",
  ai: "border-[var(--ok-border)] bg-[var(--ok-soft)] text-[var(--ok)]",
  cloud: "border-[var(--info-border)] bg-[var(--info-soft)] text-[var(--info)]",
  software:
    "border-[color-mix(in_srgb,var(--accent)_30%,transparent)] bg-[color-mix(in_srgb,var(--accent)_12%,transparent)] text-[var(--accent-soft-text)]",
  industrial: "border-[var(--warn-border)] bg-[var(--warn-soft)] text-[var(--warn)]",
  government: "border-[var(--warn-border)] bg-[var(--warn-soft)] text-[var(--warn)]",
  financial: "border-[var(--bad-border)] bg-[var(--bad-soft)] text-[var(--bad)]",
  healthcare: "border-[var(--info-border)] bg-[var(--info-soft)] text-[var(--info)]",
  other: "border-line bg-tint-4 text-dim",
  "": "border-line bg-tint-4 text-dim",
};

function Pill({ tone, children, title }: { tone: string; children: React.ReactNode; title?: string }) {
  const cls = CATEGORY_PILL[tone] ?? CATEGORY_PILL.other;
  return (
    <span className={`pill border text-[10px] ${cls}`} title={title}>
      {children}
    </span>
  );
}

/**
 * The curated / reference distinction badge.
 *
 * This is the most consequential label on the card: it tells the visitor whether
 * the card can carry a readiness figure at all. Emerald for a set the product
 * assesses, neutral slate for one it only indexes.
 */
function DistinctionBadge({ type, label }: { type: "curated" | "reference"; label: string }) {
  const curated =
    "border-[color-mix(in_srgb,var(--ok)_38%,transparent)] bg-[color-mix(in_srgb,var(--ok)_12%,transparent)] text-[var(--ok)]";
  const reference = "border-line bg-tint-4 text-dim";
  return (
    <span
      className={`pill border text-[10px] font-semibold ${
        type === "curated" ? curated : reference
      }`}
    >
      <span
        aria-hidden="true"
        className={`h-1.5 w-1.5 rounded-full ${
          type === "curated" ? "bg-[var(--ok)]" : "bg-[var(--text-mute)]"
        }`}
      />
      {label}
    </span>
  );
}

/** True when the shipped set is a deliberate subset of a larger catalogue. */
function isSubset(f: FrameworkRow): boolean {
  return Boolean(f.granularity || f.coverage_note);
}

/** `1 control` / `12 controls`, without an interpolated English "s". */
function controlCountLabel(
  f: FrameworkRow,
  t: (key: string, vars?: Record<string, string | number>) => string,
  n: (v: number, o?: Intl.NumberFormatOptions) => string,
): string {
  return f.control_count === 1
    ? t("frame.card.controlsOne")
    : t("frame.card.controls", { count: n(f.control_count) });
}

/* -------------------------------------------------------------------- page */

type LoadState = "idle" | "loading" | "ready" | "error";

type CoverageResponse = {
  frameworks: {
    framework_id: string;
    name: string;
    control_count: number;
    assessed: number;
    implemented: number;
    partial: number;
    gaps: number;
    not_assessed: number;
  }[];
  matrix: {
    source_framework_id: string;
    target_framework_id: string;
    shared_controls: number;
    shared_evidence: number;
  }[];
  shared_control_groups: {
    mapping_reference: string;
    framework_count: number;
    framework_ids: string[];
    members: {
      framework_id: string;
      framework_name: string;
      control_id: string;
      title: string;
      state: string;
      evidence_count: number;
    }[];
    shared_evidence_hashes: number;
  }[];
  summary: {
    active_frameworks: number;
    shared_mapping_groups: number;
    mapped_control_members: number;
    remaining_gaps: number;
    partial_controls: number;
    unassessed_controls: number;
    evidence_reuse_groups: number;
  };
  remaining_gaps: {
    framework_id: string;
    framework_name: string;
    control_id: string;
    title: string;
    state: string;
  }[];
};

type Facet = "" | "curated" | "reference" | "morocco";

export default function FrameworksPage() {
  const { t, n } = useI18n();

  const [frameworks, setFrameworks] = useState<FrameworkRow[]>([]);
  const [state, setState] = useState<LoadState>("loading");
  const [error, setError] = useState("");

  const [scores, setScores] = useState<Score[]>([]);
  const [clientId, setClientId] = useState("");
  const [scopeIds, setScopeIds] = useState<string[]>([]);
  const [scopeLoading, setScopeLoading] = useState(false);
  const [scopeSaving, setScopeSaving] = useState(false);
  const [scopeError, setScopeError] = useState("");
  const [scopeNotice, setScopeNotice] = useState("");
  const [scopeQuery, setScopeQuery] = useState("");
  const [scoreError, setScoreError] = useState("");
  const [coverage, setCoverage] = useState<CoverageResponse | null>(null);
  const [coverageLoading, setCoverageLoading] = useState(false);
  const [coverageError, setCoverageError] = useState("");

  const [facet, setFacet] = useState<Facet>("");
  const [category, setCategory] = useState("");
  const [region, setRegion] = useState<"" | Region>("");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);

  /** Collapsed by default: the 946-row grid must not be painted on arrival. */
  const [matrixOpen, setMatrixOpen] = useState(false);
  const [matrixAll, setMatrixAll] = useState(false);
  const [matrixQuery, setMatrixQuery] = useState("");

  const [open, setOpen] = useState<FrameworkRow | null>(null);
  const [controls, setControls] = useState<ControlRow[] | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");
  const [approvalControl, setApprovalControl] = useState<string | null>(null);

  /* -- data ------------------------------------------------------------- */

  const loadCatalogue = useCallback(async () => {
    setState("loading");
    setError("");
    try {
      const rows = await apiClient.frameworks();
      setFrameworks(rows);
      setState("ready");
    } catch (e) {
      setFrameworks([]);
      setError(e instanceof Error ? e.message : "");
      setState("error");
    }
  }, []);

  useEffect(() => {
    loadCatalogue();
  }, [loadCatalogue]);

  /**
   * The active client comes from the shell's selector, which writes localStorage
   * and fires `compliance:client-changed`. Both are read in effects only, so the
   * server render and the first client render agree.
   */
  useEffect(() => {
    let cancelled = false;
    let requestVersion = 0;

    async function loadScoresFor(id: string, version: number) {
      if (!id) {
        if (!cancelled && version === requestVersion) {
          setScores([]);
          setScoreError("");
        }
        return;
      }
      try {
        const rows = await apiClient.scores(id);
        if (!cancelled && version === requestVersion) {
          setScores(rows);
          setScoreError("");
        }
      } catch (e) {
        if (!cancelled && version === requestVersion) {
          setScores([]);
          setScoreError(e instanceof Error ? e.message : "");
        }
      }
    }

    async function loadCoverageFor(id: string, version: number) {
      if (!id) {
        if (!cancelled && version === requestVersion) setCoverage(null);
        return;
      }
      setCoverageLoading(true);
      try {
        const result = await api<CoverageResponse>(
          `/api/clients/${encodeURIComponent(id)}/frameworks/coverage`,
        );
        if (!cancelled && version === requestVersion) {
          setCoverage(result);
          setCoverageError("");
        }
      } catch (e) {
        if (!cancelled && version === requestVersion) {
          setCoverage(null);
          setCoverageError(e instanceof Error ? e.message : "");
        }
      } finally {
        if (!cancelled && version === requestVersion) setCoverageLoading(false);
      }
    }

    function sync() {
      const id = getSelectedClient();
      const version = ++requestVersion;
      setClientId(id);
      setScopeIds([]);
      setScopeError("");
      loadScoresFor(id, version);
      loadCoverageFor(id, version);
    }

    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    return () => {
      cancelled = true;
      window.removeEventListener("compliance:client-changed", sync);
      window.removeEventListener("storage", sync);
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    if (!clientId) {
      setScopeIds([]);
      setScopeError("");
      setScopeNotice("");
      return;
    }
    setScopeLoading(true);
    setScopeError("");
    apiClient.frameworkSelection(clientId)
      .then((result) => { if (!cancelled) setScopeIds(result.framework_ids || []); })
      .catch((e) => { if (!cancelled) setScopeError(e instanceof Error ? e.message : t("frame.scope.loadFailed")); })
      .finally(() => { if (!cancelled) setScopeLoading(false); });
    return () => { cancelled = true; };
  }, [clientId, t]);

  const scopeCandidates = useMemo(() => {
    const q = scopeQuery.trim().toLowerCase();
    return frameworks
      .filter((f) => f.catalogue_type === "curated")
      .filter((f) => !q || `${f.name} ${f.id} ${f.authority || ""}`.toLowerCase().includes(q));
  }, [frameworks, scopeQuery]);

  async function saveFrameworkScope() {
    if (!clientId || !scopeIds.length) return;
    setScopeSaving(true);
    setScopeError("");
    setScopeNotice("");
    try {
      const saved = await apiClient.saveFrameworkSelection(clientId, scopeIds);
      setScopeIds(saved.framework_ids);
      setScopeNotice(t("frame.scope.saved"));
      const [freshScores, freshCoverage] = await Promise.all([
        apiClient.scores(clientId).catch(() => null),
        api<Record<string, unknown>>(`/api/clients/${encodeURIComponent(clientId)}/frameworks/coverage`).catch(() => null),
      ]);
      if (freshScores) setScores(freshScores);
      if (freshCoverage) setCoverage(freshCoverage as unknown as CoverageResponse);
    } catch (e) {
      setScopeError(e instanceof Error ? e.message : t("frame.scope.saveFailed"));
    } finally {
      setScopeSaving(false);
    }
  }

  /* -- derived ---------------------------------------------------------- */

  const scoreByFramework = useMemo(() => {
    const map = new Map<string, Score>();
    for (const s of scores) map.set(s.framework_id, s);
    return map;
  }, [scores]);

  /**
   * Catalogue facets, counted from the loaded rows rather than hardcoded.
   *
   * The KPI strip and the tabs share these numbers, so the strip can never claim
   * 200 while the "All" tab says something else.
   */
  const facets = useMemo(() => {
    let curated = 0;
    let reference = 0;
    let morocco = 0;
    let controls = 0;
    for (const f of frameworks) {
      if (f.catalogue_type === "curated") curated += 1;
      else reference += 1;
      if (isMorocco(f)) morocco += 1;
      controls += f.control_count || 0;
    }
    return { total: frameworks.length, curated, reference, morocco, controls };
  }, [frameworks]);

  const categoryCounts = useMemo(() => {
    const out: Record<string, number> = {};
    for (const f of frameworks) {
      if (!f.category) continue;
      out[f.category] = (out[f.category] || 0) + 1;
    }
    return out;
  }, [frameworks]);

  /** Categories actually present, so the dropdown never offers an empty option. */
  const categoryOptions = useMemo(
    () => CATEGORY_FILTERS.filter((c) => (categoryCounts[c.key] || 0) > 0),
    [categoryCounts],
  );

  const regionCounts = useMemo(() => {
    const out: Record<string, number> = { "": frameworks.length };
    for (const key of ["global", "eu", "us", "regional", "morocco"]) out[key] = 0;
    for (const f of frameworks) out[regionOf(f)] += 1;
    return out;
  }, [frameworks]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return frameworks.filter((f) => {
      if (facet === "curated" && f.catalogue_type !== "curated") return false;
      if (facet === "reference" && f.catalogue_type !== "reference") return false;
      if (facet === "morocco" && !isMorocco(f)) return false;
      if (category && f.category !== category) return false;
      if (region && regionOf(f) !== region) return false;
      if (!q) return true;
      return (
        f.name.toLowerCase().includes(q) ||
        f.id.toLowerCase().includes(q) ||
        (f.authority || "").toLowerCase().includes(q) ||
        (f.description || "").toLowerCase().includes(q) ||
        (f.sector || "").toLowerCase().includes(q) ||
        (f.source_url || "").toLowerCase().includes(q)
      );
    });
  }, [frameworks, facet, category, region, query]);

  const pageCount = Math.max(1, Math.ceil(visible.length / PAGE_SIZE));
  /**
   * Clamp rather than reset in an effect: a filter change can shorten the list
   * below the current page between renders, and painting "Page 4 of 2" for one
   * frame is exactly the flicker a catalogue should not have.
   */
  const currentPage = Math.min(page, pageCount);
  const pageRows = useMemo(
    () => visible.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE),
    [visible, currentPage],
  );
  const rangeFrom = visible.length === 0 ? 0 : (currentPage - 1) * PAGE_SIZE + 1;
  const rangeTo = Math.min(visible.length, currentPage * PAGE_SIZE);

  const filtersActive = Boolean(facet || category || region || query);
  const activeFilterCount =
    (facet ? 1 : 0) + (category ? 1 : 0) + (region ? 1 : 0) + (query.trim() ? 1 : 0);

  /** Pagination returns to the first page whenever the result set changes. */
  function applyFilter(apply: () => void) {
    apply();
    setPage(1);
  }

  function resetFilters() {
    setFacet("");
    setCategory("");
    setRegion("");
    setQuery("");
    setPage(1);
  }

  /**
   * Overlap-matrix scope: which frameworks count as assessed.
   *
   * A framework counts only when the active client has a recorded verdict
   * against it. The honest test is evidence of work, not presence in a payload:
   * `assessed` in the score response counts controls whose state is not
   * `not_assessed`, and a framework can appear in the coverage list with every
   * one of its controls still unassessed (the seeded workspace does exactly that
   * for DORA: 12 controls, 0 assessed). Treating presence as assessment would
   * put DORA pairs in a view labelled "assessed only".
   *
   * If the score payload has not arrived, coverage's own per-framework `assessed`
   * count is used, so the scope keeps meaning the same thing instead of silently
   * widening to "everything".
   */
  const assessedIds = useMemo(() => {
    const ids = new Set<string>();
    if (scores.length > 0) {
      for (const s of scores) {
        if (s.applicable > 0 && s.unassessed < s.applicable) ids.add(s.framework_id);
      }
      return ids;
    }
    for (const f of coverage?.frameworks ?? []) {
      if (f.assessed > 0) ids.add(f.framework_id);
    }
    return ids;
  }, [scores, coverage]);

  const curatedIds = useMemo(
    () => new Set(frameworks.filter((f) => f.catalogue_type === "curated").map((f) => f.id)),
    [frameworks],
  );

  /**
   * Both ends of a pair must be curated control sets: a reference entry carries
   * no controls, so it can never share one, and including it would pad the grid
   * with rows that are structurally zero.
   */
  const matrixUniverse = useMemo(() => {
    if (!coverage) return [];
    return coverage.matrix.filter(
      (row) => curatedIds.has(row.source_framework_id) && curatedIds.has(row.target_framework_id),
    );
  }, [coverage, curatedIds]);

  const matrixRows = useMemo(() => {
    const q = matrixQuery.trim().toLowerCase();
    return matrixUniverse.filter((row) => {
      const a = row.source_framework_id;
      const b = row.target_framework_id;
      /**
       * "Assessed only" keeps pairs wholly inside the assessed set. A pair whose
       * other half was never assessed is not reuse the reader can act on; it is a
       * mapping into a framework they have not started.
       */
      if (!matrixAll && !(assessedIds.has(a) && assessedIds.has(b))) return false;
      if (!q) return true;
      return a.toLowerCase().includes(q) || b.toLowerCase().includes(q);
    });
  }, [matrixUniverse, assessedIds, matrixAll, matrixQuery]);

  const matrixGroups = useMemo(() => {
    if (!coverage) return [];
    const groups = coverage.shared_control_groups;
    if (matrixAll) return groups;
    /** Only groups that actually span a pair still on screen, so the list below
     *  the table cannot claim overlap for frameworks the table excluded. */
    return groups.filter((g) =>
      matrixRows.some(
        (row) =>
          g.framework_ids.includes(row.source_framework_id) &&
          g.framework_ids.includes(row.target_framework_id),
      ),
    );
  }, [coverage, matrixAll, matrixRows]);

  /* -- drawer ----------------------------------------------------------- */

  async function openFramework(f: FrameworkRow) {
    setOpen(f);
    setControls(null);
    setApprovalControl(null);
    setDetailError("");
    setDetailLoading(true);
    try {
      const body = await api<FrameworkRow & { controls: ControlRow[] }>(
        `/api/frameworks/${encodeURIComponent(f.id)}`,
      );
      setControls(body.controls || []);
    } catch (e) {
      setControls([]);
      setDetailError(e instanceof Error ? e.message : "");
    } finally {
      setDetailLoading(false);
    }
  }

  const closeDrawer = useCallback(() => {
    setOpen(null);
    setControls(null);
    setApprovalControl(null);
    setDetailError("");
  }, []);

  useEffect(() => {
    if (!open) return;
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") closeDrawer();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, closeDrawer]);

  /* -- copy helpers ----------------------------------------------------- */

  function categoryLabelKey(key: string): string {
    const found = CATEGORY_FILTERS.find((c) => c.key === key && c.key !== "");
    return found ? found.labelKey : "frame.card.core";
  }

  /**
   * The blurb is the framework's own published description when the registry
   * carries one, and a generated sentence when it does not. The generated
   * sentence is honest about that: it states the count and names the authority,
   * or says the catalogue does not name one.
   */
  function blurb(f: FrameworkRow): string {
    if (f.description) return f.description;
    if (f.custom) return t("frame.blurb.custom");
    if (f.authority) {
      return t("frame.blurb.fromAuthority", {
        count: n(f.control_count),
        authority: f.authority,
      });
    }
    return t("frame.blurb.fromBody", { count: n(f.control_count) });
  }

  function readinessOf(f: FrameworkRow): Score | null {
    return scoreByFramework.get(f.id) ?? null;
  }

  /**
   * Is there a readiness figure this card may honestly show?
   *
   * A reference-only entry never: it ships no controls. A curated set only when
   * the active client has at least one applicable control and has assessed some
   * of them; otherwise the card says "not scored" instead of drawing a 0% bar.
   */
  function readinessVerdict(f: FrameworkRow):
    | { kind: "scored"; score: Score; pct: number }
    | { kind: "not-scored" } {
    if (clientId && scopeIds.length > 0 && !scopeIds.includes(f.id)) return { kind: "not-scored" };
    const score = readinessOf(f);
    if (!score) return { kind: "not-scored" };
    if (score.applicable <= 0 || !score.score_available || score.pct === null) return { kind: "not-scored" };
    // `pct` is returned alongside the record so callers receive an already-narrowed
    // number. `Score.pct` is `number | null` by design (null means unassessed), and the
    // branch above has just proven it is not null here — returning it removes the
    // need for every consumer to re-narrow a fact this function already established.
    return { kind: "scored", score, pct: score.pct };
  }

  /**
   * Why a curated card has no figure. Ordered so the most specific true reason
   * wins: no active client at all, then an access failure, then a framework the
   * client's own facts exclude, and finally "assessed by nobody yet".
   */
  function unscoredReason(f: FrameworkRow): string {
    if (!clientId) return t("frame.card.noClient");
    if (scoreError) return t("frame.card.noClient");
    const score = readinessOf(f);
    if (scopeIds.length > 0 && !scopeIds.includes(f.id)) return t("frame.card.outOfScope");
    if (score && score.applicable <= 0) return t("frame.card.notApplicable");
    return t("frame.card.notAssessed");
  }

  const drawerScore = open ? readinessOf(open) : null;
  const drawerVerdict = open ? readinessVerdict(open) : { kind: "not-scored" as const };
  /** Narrowed percentage for the drawer, or null when the card must say "not assessed". */
  const drawerPct: number | null = drawerVerdict.kind === "scored" ? drawerVerdict.pct : null;

  /* -- render ----------------------------------------------------------- */

  return (
    <AppShell>
      {/* -- header ------------------------------------------------------- */}
      {clientId ? <SetupChecklist clientId={clientId} /> : null}
      <header className="mb-6 flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <p className="eyebrow">{t("frame.eyebrow")}</p>
          <h1 className="mt-1.5 h1">{t("frame.title")}</h1>
          <p className="mt-1.5 max-w-3xl text-[13px] leading-relaxed text-dim">
            {t("frame.subtitle", {
              frameworks: n(facets.total),
              controls: n(facets.controls),
              curated: n(facets.curated),
              references: n(facets.reference),
            })}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link href="/templates" className="btn-secondary h-9 px-3 text-[11px]">
            {t("nav.templates")}
          </Link>
          <Link href="/frameworks/custom" className="btn-secondary h-9 px-3 text-[11px]">
            <IconLayers size={14} />
            {t("nav.customFrameworks")}
          </Link>
          <button
            className="btn-ghost"
            onClick={loadCatalogue}
            disabled={state === "loading"}
            aria-label={t("common.refresh")}
          >
            <IconRefresh size={14} />
            {state === "loading" ? t("common.loadingShort") : t("common.refresh")}
          </button>
        </div>
      </header>

      {/* -- declared assessment scope: selection is metadata; reconcile commits state */}
      {clientId && (
        <section className="card mb-5" aria-labelledby="framework-scope-title">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="eyebrow">{t("frame.scope.eyebrow")}</p>
              <h2 id="framework-scope-title" className="mt-1 text-[15px] font-semibold">{t("frame.scope.title")}</h2>
              <p className="mt-1 max-w-3xl text-[11.5px] leading-relaxed text-dim">{t("frame.scope.description")}</p>
            </div>
            <span className="rounded-full border border-line bg-[var(--bg-soft)] px-2.5 py-1 text-[10.5px] tabular-nums text-mute">
              {t("frame.scope.selected", { count: n(scopeIds.length) })}
            </span>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <input className="input h-8 max-w-xs text-[11.5px]" value={scopeQuery} onChange={(e) => setScopeQuery(e.target.value)} placeholder={t("frame.scope.search")} aria-label={t("frame.scope.search")} />
            <button type="button" className="btn-primary h-8 px-3 text-[11px]" onClick={() => void saveFrameworkScope()} disabled={scopeLoading || scopeSaving || !scopeIds.length}>
              {scopeSaving ? t("frame.scope.saving") : t("frame.scope.save")}
            </button>
            {scopeLoading && <span className="text-[10.5px] text-mute">{t("common.loadingShort")}</span>}
          </div>
          {scopeError && <p role="alert" className="mt-2 text-[11px] text-bad">{scopeError}</p>}
          {scopeNotice && <p role="status" className="mt-2 text-[11px] text-[var(--ok)]">{scopeNotice}</p>}
          <div className="mt-3 grid max-h-48 gap-1 overflow-y-auto rounded-[9px] border border-line-soft bg-[var(--surface-2)] p-2 sm:grid-cols-2 lg:grid-cols-3">
            {state === "loading" ? <p className="col-span-full px-2 py-3 text-[11px] text-mute">{t("common.loadingShort")}</p> : state === "error" ? <p className="col-span-full px-2 py-3 text-[11px] text-bad">{error}</p> : scopeCandidates.map((framework) => (
              <label key={framework.id} className="flex min-w-0 items-start gap-2 rounded-[6px] px-2 py-1.5 text-[11px] hover:bg-[var(--tint-2)]">
                <input type="checkbox" className="mt-0.5" checked={scopeIds.includes(framework.id)} onChange={(e) => setScopeIds((current) => e.target.checked ? [...current, framework.id] : current.filter((id) => id !== framework.id))} />
                <span className="min-w-0"><span className="block truncate font-medium">{framework.name}</span><span className="block truncate font-mono text-[9.5px] text-mute">{framework.id}</span></span>
              </label>
            ))}
            {state === "ready" && scopeCandidates.length === 0 && <p className="col-span-full px-2 py-3 text-[11px] text-mute">{t("frame.scope.noMatches")}</p>}
          </div>
          <p className="mt-2 text-[10.5px] leading-relaxed text-mute">{t("frame.scope.commitHint")}</p>
        </section>
      )}

      {/* -- KPI strip: four figures, all derived from the loaded catalogue */}
      {state === "ready" && (
        <section
          className="mb-5 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4"
          aria-label={t("frame.kpi.entries")}
        >
          {[
            { key: "entries", labelKey: "frame.kpi.entries", value: facets.total },
            { key: "curated", labelKey: "frame.kpi.curated", value: facets.curated },
            { key: "references", labelKey: "frame.kpi.references", value: facets.reference },
            {
              key: "morocco",
              labelKey: "frame.kpi.morocco",
              value: facets.morocco,
              title: t("frame.kpi.moroccoTitle"),
            },
          ].map((kpi) => (
            <div key={kpi.key} className="metric" title={kpi.title}>
              <span className="panel-title">{t(kpi.labelKey)}</span>
              <div className="font-display mt-2 text-[30px] leading-none tabular-nums text-[var(--text)]">
                {n(kpi.value)}
              </div>
            </div>
          ))}
        </section>
      )}

      {/* -- overlap matrix: collapsed by default ------------------------- */}
      {clientId && (
        <section className="card mb-4" aria-labelledby="cross-framework-coverage-title">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="eyebrow">{t("frame.coverage.eyebrow")}</p>
              <h2
                id="cross-framework-coverage-title"
                className="mt-1 text-[15px] font-semibold text-[var(--text)]"
              >
                {t("frame.matrix.title")}
              </h2>
              <p className="mt-1 max-w-3xl text-[11.5px] leading-relaxed text-dim">
                {t("frame.matrix.subtitle")}
              </p>
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-2">
              {coverageLoading && (
                <span className="text-[11px] text-mute">{t("common.loadingShort")}</span>
              )}
              <button
                type="button"
                className={
                  matrixOpen
                    ? "btn-ghost h-8 px-3 text-[11.5px]"
                    : "btn-secondary h-8 px-3 text-[11.5px]"
                }
                onClick={() => setMatrixOpen((v) => !v)}
                aria-expanded={matrixOpen}
                aria-controls="cross-framework-matrix"
              >
                {matrixOpen ? t("frame.matrix.hide") : t("frame.matrix.show")}
                <IconChevron
                  size={12}
                  className={
                    matrixOpen ? "rotate-180 transition-transform" : "transition-transform"
                  }
                />
              </button>
            </div>
          </div>

          {coverageError ? (
            <p className="mt-3 rounded-[9px] border border-[var(--bad-border)] bg-[var(--bad-soft)] px-3 py-2 text-[11.5px] text-bad">
              {coverageError}
            </p>
          ) : coverage ? (
            <>
              {/* Summary KPIs stay visible: they are the reason to expand. */}
              <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                {[
                  [t("frame.coverage.active"), coverage.summary.active_frameworks],
                  [t("frame.coverage.sharedGroups"), coverage.summary.shared_mapping_groups],
                  [t("frame.coverage.gaps"), coverage.summary.remaining_gaps],
                  [t("frame.coverage.reuse"), coverage.summary.evidence_reuse_groups],
                ].map(([label, value]) => (
                  <div
                    key={String(label)}
                    className="rounded-[9px] border border-line bg-[var(--surface)] px-3 py-2.5"
                  >
                    <p className="panel-title">{label}</p>
                    <p className="mt-1 font-display text-[22px] leading-none tabular-nums text-[var(--text)]">
                      {n(Number(value))}
                    </p>
                  </div>
                ))}
              </div>

              {/* This wrapper always exists so the toggle's aria-controls target
                  is never a dangling reference while the panel is collapsed. */}
              <div id="cross-framework-matrix">
              {matrixOpen && (
                <div className="mt-3 space-y-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setMatrixAll(false)}
                      aria-pressed={!matrixAll}
                      className={
                        matrixAll
                          ? "btn-ghost h-7 px-2.5 text-[11.5px]"
                          : "btn-primary h-7 px-2.5 text-[11.5px]"
                      }
                    >
                      {t("frame.matrix.scopeAssessed")}
                    </button>
                    <button
                      type="button"
                      onClick={() => setMatrixAll(true)}
                      aria-pressed={matrixAll}
                      className={
                        matrixAll
                          ? "btn-primary h-7 px-2.5 text-[11.5px]"
                          : "btn-ghost h-7 px-2.5 text-[11.5px]"
                      }
                    >
                      {t("frame.matrix.scopeAll")}
                    </button>
                    <div className="relative min-w-[200px] max-w-xs flex-1">
                      <span className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-mute">
                        <IconSearch size={13} />
                      </span>
                      <input
                        type="search"
                        className="input h-8 ps-9 text-[12px]"
                        value={matrixQuery}
                        onChange={(e) => setMatrixQuery(e.target.value)}
                        placeholder={t("frame.matrix.searchPlaceholder")}
                        aria-label={t("frame.matrix.searchLabel")}
                      />
                    </div>
                    <p className="text-[11px] tabular-nums text-mute">
                      {t("frame.matrix.showing", {
                        shown: n(matrixRows.length),
                        total: n(matrixUniverse.length),
                      })}
                    </p>
                  </div>

                  <p className="text-[10.5px] leading-relaxed text-mute">
                    {t("frame.matrix.scopeNote")}
                  </p>

                  {matrixRows.length ? (
                    <div className="max-h-[420px] overflow-auto rounded-[9px] border border-line">
                      <table className="w-full min-w-[540px] text-start text-[11.5px]">
                        <thead className="sticky top-0 bg-[var(--surface-2)] text-mute">
                          <tr>
                            <th scope="col" className="px-3 py-2 font-medium">
                              {t("frame.coverage.frameworkPair")}
                            </th>
                            <th scope="col" className="px-3 py-2 text-end font-medium">
                              {t("frame.coverage.sharedControls")}
                            </th>
                            <th scope="col" className="px-3 py-2 text-end font-medium">
                              {t("frame.coverage.sharedEvidence")}
                            </th>
                          </tr>
                        </thead>
                        <tbody>
                          {matrixRows.map((row) => (
                            <tr
                              key={`${row.source_framework_id}:${row.target_framework_id}`}
                              className="border-t border-line-soft transition-colors hover:bg-[var(--tint-2)]"
                            >
                              <td className="px-3 py-2 text-[var(--text)]">
                                {row.source_framework_id}{" "}
                                <span className="text-mute" aria-hidden="true">
                                  {"\u2194"}
                                </span>{" "}
                                {row.target_framework_id}
                              </td>
                              <td className="px-3 py-2 text-end tabular-nums">
                                {n(row.shared_controls)}
                              </td>
                              <td className="px-3 py-2 text-end tabular-nums">
                                {n(row.shared_evidence)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <p className="rounded-[9px] border border-line bg-[var(--surface)] px-3 py-3 text-[11.5px] text-dim">
                      {matrixUniverse.length
                        ? t("frame.matrix.noMatch")
                        : t("frame.coverage.noOverlap")}
                    </p>
                  )}

                  {matrixGroups.length > 0 ? (
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <p className="panel-title">{t("frame.matrix.groupsTitle")}</p>
                        <p className="text-[10.5px] tabular-nums text-mute">
                          {t("frame.matrix.groupsShowing", {
                            shown: n(Math.min(matrixGroups.length, GROUP_LIMIT)),
                            total: n(matrixGroups.length),
                          })}
                        </p>
                      </div>
                      <div className="grid gap-1.5 sm:grid-cols-2">
                        {matrixGroups.slice(0, GROUP_LIMIT).map((group) => (
                          <div
                            key={group.mapping_reference}
                            className="flex items-center justify-between gap-3 rounded-[8px] border border-line-soft bg-[var(--surface)] px-3 py-2"
                          >
                            <div className="min-w-0">
                              <p className="font-mono text-[10.5px] text-accent">
                                {group.mapping_reference}
                              </p>
                              <p className="truncate text-[10.5px] text-dim">
                                {group.framework_ids.join(" \u00b7 ")}
                              </p>
                            </div>
                            <span className="shrink-0 text-[10.5px] tabular-nums text-mute">
                              {n(group.members.length)} {t("frame.coverage.members")}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <p className="rounded-[9px] border border-line bg-[var(--surface)] px-3 py-3 text-[11.5px] text-dim">
                      {t("frame.matrix.noGroups")}
                    </p>
                  )}
                </div>
              )}
              </div>
            </>
          ) : (
            <p className="mt-3 rounded-[9px] border border-line bg-[var(--surface)] px-3 py-3 text-[11.5px] text-dim">
              {t("frame.coverage.noActive")}
            </p>
          )}
        </section>
      )}

      {/* -- filters ------------------------------------------------------ */}
      <div className="card mb-4 space-y-3">
        {/* Facet tabs: the primary way to narrow the 200-entry catalogue to a readable set. */}
        <div
          className="flex flex-wrap items-center gap-1.5"
          role="group"
          aria-label={t("frame.tab.label")}
        >
          {(
            [
              { key: "", labelKey: "frame.tab.all", count: facets.total },
              { key: "curated", labelKey: "frame.tab.curated", count: facets.curated },
              { key: "reference", labelKey: "frame.tab.reference", count: facets.reference },
              { key: "morocco", labelKey: "frame.tab.morocco", count: facets.morocco },
            ] as const
          ).map((tab) => {
            const active = facet === tab.key;
            return (
              <button
                key={tab.key || "all"}
                type="button"
                onClick={() => applyFilter(() => setFacet(tab.key))}
                aria-pressed={active}
                className={
                  active ? "btn-primary h-8 px-3 text-[11.5px]" : "btn-ghost h-8 px-3 text-[11.5px]"
                }
              >
                {t(tab.labelKey)}
                <span className="ms-1 tabular-nums opacity-70">{n(tab.count)}</span>
              </button>
            );
          })}
        </div>

        <div className="hairline" />

        {/* Region pills. */}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <span className="panel-title me-1">{t("frame.region.label")}</span>
          {REGION_FILTERS.map((r) => {
            const active = region === r.key;
            return (
              <button
                key={r.key || "all-regions"}
                type="button"
                onClick={() => applyFilter(() => setRegion(r.key))}
                aria-pressed={active}
                className={
                  active ? "btn-primary h-7 px-2.5 text-[11.5px]" : "btn-ghost h-7 px-2.5 text-[11.5px]"
                }
              >
                {t(r.labelKey)}
                <span className="ms-1 tabular-nums opacity-70">{n(regionCounts[r.key] || 0)}</span>
              </button>
            );
          })}
        </div>

        <div className="hairline" />

        {/* Category + search + result count. */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <label htmlFor="frame-category" className="panel-title">
              {t("common.category")}
            </label>
            <select
              id="frame-category"
              className="input h-8 w-auto min-w-[150px] py-0 text-[12px]"
              value={category}
              onChange={(e) => applyFilter(() => setCategory(e.target.value))}
            >
              <option value="">{t("frame.filter.all")}</option>
              {categoryOptions.map((c) => (
                <option key={c.key} value={c.key}>
                  {t(c.labelKey)} ({n(categoryCounts[c.key] || 0)})
                </option>
              ))}
            </select>
          </div>

          <div className="relative min-w-[220px] max-w-sm flex-1">
            <span className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-mute">
              <IconSearch size={14} />
            </span>
            <input
              type="search"
              className="input ps-9"
              value={query}
              onChange={(e) => applyFilter(() => setQuery(e.target.value))}
              placeholder={t("frame.search.placeholder")}
              aria-label={t("frame.search.label")}
            />
          </div>

          {state === "ready" && (
            <p className="whitespace-nowrap text-[11.5px] tabular-nums text-mute" aria-live="polite">
              {t("frame.filters.summary", {
                shown: n(visible.length),
                total: n(facets.total),
              })}
            </p>
          )}

          {filtersActive && (
            <button
              type="button"
              onClick={resetFilters}
              className="inline-flex items-center gap-1.5 text-[11.5px] text-mute underline underline-offset-4 hover:text-[var(--text)]"
            >
              <IconX size={11} />
              {t("frame.reset")}
              <span className="tabular-nums opacity-70">({n(activeFilterCount)})</span>
            </button>
          )}
        </div>
      </div>

      {/* -- body --------------------------------------------------------- */}
      {state === "loading" && frameworks.length === 0 ? (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <div key={i} className="card h-[210px] shimmer opacity-[.5]" />
          ))}
        </div>
      ) : state === "error" ? (
        <div className="card border-[var(--bad-border)] bg-[var(--bad-soft)]">
          <div className="flex items-start gap-2.5">
            <IconAlert size={15} className="mt-0.5 shrink-0 text-bad" />
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-medium">{t("frame.error.title")}</div>
              <p className="mt-1 break-words text-[12px] leading-relaxed text-dim">
                {t("frame.error.body")}
              </p>
              {error && (
                <p className="mt-1.5 break-words font-mono text-[10.5px] leading-relaxed text-mute">
                  {error}
                </p>
              )}
            </div>
            <button className="btn-ghost h-8 shrink-0 px-3 text-[12px]" onClick={loadCatalogue}>
              {t("common.retry")}
            </button>
          </div>
        </div>
      ) : visible.length === 0 ? (
        <Empty
          icon={<IconLayers size={22} />}
          title={t("frame.empty.title")}
          body={t("frame.empty.body")}
          action={
            <button className="btn-ghost" onClick={resetFilters}>
              <IconRefresh size={14} />
              {t("frame.empty.reset")}
            </button>
          }
        />
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {pageRows.map((f) => {
              const readiness = readinessVerdict(f);
              const isReference = f.catalogue_type === "reference";
              const version = f.version && f.version !== "n/a" ? f.version : "";
              return (
                <button
                  key={f.id}
                  onClick={() => openFramework(f)}
                  className="card card-hover group flex h-full flex-col text-start"
                  aria-label={f.name}
                >
                  {/* seal + identity */}
                  <div className="flex items-start gap-3">
                    <span className="seal-plate mt-px h-[64px] w-[64px] shrink-0 p-[3px] transition group-hover:border-[color-mix(in_srgb,var(--accent)_38%,var(--line))]">
                      <FrameworkIcon slug={f.id} size={56} variant="seal" />
                    </span>
                    <div className="min-w-0 flex-1">
                      <h3 className="text-[13.5px] font-semibold leading-snug text-[var(--text)] transition group-hover:text-[var(--accent-soft-text)]">
                        {f.name}
                      </h3>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        {version && (
                          <span className="font-mono text-[10px] tabular-nums text-mute">
                            {t("frame.card.version", { version })}
                          </span>
                        )}
                        <Pill tone="other">{t(`frame.region.${regionOf(f)}`)}</Pill>
                        {isSubset(f) && (
                          <Pill tone="government" title={f.coverage_note}>
                            {t("frame.card.subset")}
                          </Pill>
                        )}
                        {f.custom && <Pill tone="other">{t("frame.card.custom")}</Pill>}
                      </div>
                    </div>
                  </div>

                  {/* the distinction badge: can this card carry a figure at all? */}
                  <div className="mt-2.5">
                    <DistinctionBadge
                      type={isReference ? "reference" : "curated"}
                      label={t(isReference ? "frame.badge.reference" : "frame.badge.curated")}
                    />
                  </div>

                  <p className="mt-2 line-clamp-3 flex-1 text-[11.5px] leading-relaxed text-dim">
                    {blurb(f)}
                  </p>

                  {/* readiness: honest about absence, never a fake 0% */}
                  <div className="mt-3 border-t border-line-soft pt-2.5">
                    {readiness.kind === "scored" ? (
                      <>
                        <div className="flex items-baseline justify-between gap-2">
                          <span className="panel-title">{t("dash.coverage.colReadiness")}</span>
                          <span className="text-[11.5px] font-semibold tabular-nums text-[var(--text)]">
                            {t("frame.card.readiness", {
                              pct: n(readiness.pct, { maximumFractionDigits: 1 }),
                            })}
                          </span>
                        </div>
                        <div className="mt-1.5">
                          <Bar
                            pct={readiness.pct}
                            tone={
                              readiness.pct >= 90
                                ? "ok"
                                : readiness.pct >= 40
                                  ? "warn"
                                  : "bad"
                            }
                            label={f.name}
                          />
                        </div>
                        <div className="mt-1.5 flex items-center justify-between gap-2 text-[10.5px] tabular-nums text-mute">
                          <span>{controlCountLabel(f, t, n)}</span>
                          <span className="inline-flex items-center gap-1 text-accent transition-all group-hover:gap-1.5">
                            {t("frame.card.inspect")}
                          </span>
                        </div>
                      </>
                    ) : (
                      <>
                        <p className="text-[10.5px] leading-relaxed text-mute">
                          {isReference ? t("frame.card.referenceState") : controlCountLabel(f, t, n)}
                        </p>
                        <div className="mt-1.5 flex items-center justify-between gap-2 text-[10.5px]">
                          <span className="text-mute">{isReference ? "" : unscoredReason(f)}</span>
                          <span className="inline-flex items-center gap-1 text-dim transition-all group-hover:gap-1.5">
                            {isReference ? t("frame.card.viewDetails") : t("frame.card.inspect")}
                            <IconArrowRight size={10} />
                          </span>
                        </div>
                      </>
                    )}
                  </div>
                </button>
              );
            })}
          </div>

          {/* -- pagination ---------------------------------------------- */}
          {pageCount > 1 && (
            <nav
              className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-line pt-3"
              aria-label={t("frame.page.status", {
                page: n(currentPage),
                pages: n(pageCount),
              })}
            >
              <p className="text-[11px] tabular-nums text-mute">
                {t("frame.page.summary", {
                  page: n(currentPage),
                  pages: n(pageCount),
                  from: n(rangeFrom),
                  to: n(rangeTo),
                  total: n(visible.length),
                })}
              </p>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  className="btn-ghost h-8 px-3 text-[11.5px]"
                  onClick={() => setPage(Math.max(1, currentPage - 1))}
                  disabled={currentPage <= 1}
                  aria-disabled={currentPage <= 1}
                  aria-label={t("frame.page.previousLabel")}
                >
                  {t("frame.page.previous")}
                </button>
                <span className="text-[11.5px] tabular-nums text-dim" aria-live="polite">
                  {t("frame.page.status", { page: n(currentPage), pages: n(pageCount) })}
                </span>
                <button
                  type="button"
                  className="btn-ghost h-8 px-3 text-[11.5px]"
                  onClick={() => setPage(Math.min(pageCount, currentPage + 1))}
                  disabled={currentPage >= pageCount}
                  aria-disabled={currentPage >= pageCount}
                  aria-label={t("frame.page.nextLabel")}
                >
                  {t("frame.page.next")}
                </button>
              </div>
            </nav>
          )}
        </>
      )}

      <p className="mt-6 border-t border-line pt-4 text-[10.5px] leading-relaxed text-mute">
        {t("frame.footnote")}
      </p>

      {/* -- detail drawer ----------------------------------------------- */}
      {open && (
        <div
          className="fixed inset-0 z-50 flex justify-end"
          role="dialog"
          aria-modal="true"
          aria-label={open.name}
        >
          <button
            className="absolute inset-0 bg-[var(--scrim-60)] backdrop-blur-sm"
            aria-label={t("frame.drawer.close")}
            onClick={closeDrawer}
          />
          <div className="animate-in relative flex h-full w-full max-w-2xl flex-col border-s border-line bg-[var(--bg-soft)] shadow-[var(--shadow-3)]">
            <header className="border-b border-line px-5 py-4">
              <div className="mb-2 flex flex-wrap items-center gap-1.5">
                <Pill tone={open.category || ""}>
                  <span className={CATEGORY_TEXT[open.category || ""] ?? CATEGORY_TEXT.other}>
                    {t(categoryLabelKey(open.category))}
                  </span>
                </Pill>
                <Pill tone="other">{t(`frame.region.${regionOf(open)}`)}</Pill>
                <DistinctionBadge
                  type={open.catalogue_type === "reference" ? "reference" : "curated"}
                  label={t(
                    open.catalogue_type === "reference"
                      ? "frame.badge.reference"
                      : "frame.badge.curated",
                  )}
                />
                {isSubset(open) && <Pill tone="government">{t("frame.drawer.subset")}</Pill>}
                {open.custom && <Pill tone="other">{t("frame.card.custom")}</Pill>}
                <button
                  onClick={closeDrawer}
                  className="btn-subtle ms-auto h-7 w-7 shrink-0 p-0"
                  aria-label={t("common.close")}
                >
                  <IconClose size={15} />
                </button>
              </div>
              <h2 className="text-[17px] font-semibold leading-snug text-[var(--text)]">
                {open.name}
              </h2>
              <p className="mt-1 flex flex-wrap items-center gap-x-2 text-[11.5px] text-dim">
                <span>{open.authority || t("common.unknown")}</span>
                {open.version && open.version !== "n/a" && (
                  <>
                    <span className="text-[var(--line)]">{"\u00b7"}</span>
                    <span>{t("frame.drawer.version", { version: open.version })}</span>
                  </>
                )}
                <span className="text-[var(--line)]">{"\u00b7"}</span>
                <span className="tabular-nums">
                  {open.control_count === 1
                    ? t("dash.coverage.controlsOne")
                    : t("dash.coverage.controls", { count: n(open.control_count) })}
                </span>
              </p>
            </header>

            <div className="scrollbar-thin flex-1 overflow-y-auto px-5 py-4">
              <p className="text-[12.5px] leading-relaxed text-dim">{blurb(open)}</p>
              {open.source_url && (
                <a
                  href={open.source_url}
                  target="_blank"
                  rel="noreferrer"
                  className="mt-2 inline-flex text-[11.5px] text-accent hover:underline"
                >
                  {t("frame.catalogue.officialSource")}
                </a>
              )}

              {/* readiness for the active client */}
              <div className="mt-3 rounded-[10px] border border-line bg-[var(--surface)] px-3.5 py-3">
                <div className="flex items-baseline justify-between gap-2">
                  <span className="panel-title">{t("frame.drawer.readiness")}</span>
                  <span className="text-[11.5px] font-semibold tabular-nums">
                    {drawerPct !== null
                      ? t("frame.card.readiness", {
                          pct: n(drawerPct, { maximumFractionDigits: 1 }),
                        })
                      : t("frame.card.notAssessed")}
                  </span>
                </div>
                {drawerPct !== null && drawerScore ? (
                  <>
                    <div className="mt-2">
                      <Bar
                        pct={drawerPct}
                        tone={
                          drawerPct >= 90 ? "ok" : drawerPct >= 40 ? "warn" : "bad"
                        }
                        label={open.name}
                      />
                    </div>
                    <p className="mt-1.5 text-[10.5px] tabular-nums text-mute">
                      {t("frame.drawer.applicable", { count: n(drawerScore.applicable) })}
                    </p>
                  </>
                ) : (
                  <p className="mt-1.5 text-[10.5px] leading-relaxed text-mute">
                    {open.catalogue_type === "reference"
                      ? t("frame.card.referenceState")
                      : unscoredReason(open)}
                  </p>
                )}
              </div>

              {/* granularity honesty block */}
              {(open.granularity || open.coverage_note) && (
                <div className="mt-3 rounded-[10px] border border-[var(--warn-border)] bg-[var(--warn-soft)] px-3.5 py-3">
                  <p className="panel-title text-warn">{t("frame.drawer.scopeTitle")}</p>
                  {open.coverage_note && (
                    <p className="mt-1.5 text-[12px] leading-relaxed text-[var(--text)]">
                      {open.coverage_note}
                    </p>
                  )}
                  {open.granularity && (
                    <p className="mt-1.5 text-[10.5px] text-mute">
                      {t("frame.drawer.granularity", { value: open.granularity })}
                    </p>
                  )}
                </div>
              )}

              {/* disclaimer, verbatim: it is the framework's own text */}
              {open.disclaimer && (
                <div className="mt-3 rounded-[10px] border border-line bg-[var(--surface)] px-3.5 py-3">
                  <p className="panel-title">{t("frame.drawer.important")}</p>
                  <p className="mt-1.5 text-[12px] leading-relaxed text-dim">{open.disclaimer}</p>
                </div>
              )}

              <div className="mt-5 flex flex-wrap items-center justify-between gap-2">
                <h3 className="panel-title">{t("frame.drawer.controlsTitle")}</h3>
                {clientId ? (
                  <Link href="/dashboard" className="text-[11.5px] text-accent hover:underline">
                    {t("frame.drawer.assess")}
                  </Link>
                ) : null}
              </div>

              {detailLoading ? (
                <div className="mt-2 space-y-1.5">
                  {[0, 1, 2, 3, 4].map((i) => (
                    <div key={i} className="h-[58px] rounded-[9px] shimmer opacity-[.45]" />
                  ))}
                </div>
              ) : detailError ? (
                <div className="mt-2 flex items-start gap-2 rounded-[9px] border border-[var(--bad-border)] bg-[var(--bad-soft)] px-3 py-2 text-[11.5px] text-bad">
                  <IconAlert size={12} className="mt-0.5 shrink-0" />
                  <span className="flex-1 break-words">{detailError}</span>
                </div>
              ) : controls && controls.length > 0 ? (
                <ul className="mt-2 space-y-1.5">
                  {controls.map((c) => (
                    <li
                      key={c.id}
                      className="rounded-[9px] border border-line bg-[var(--surface)] px-3 py-2.5"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="font-mono text-[10.5px] text-accent">{c.ref || c.id}</p>
                          <p className="mt-0.5 text-[12.5px] font-medium leading-snug text-[var(--text)]">
                            {c.title}
                          </p>
                        </div>
                        <div className="flex shrink-0 flex-col items-end gap-1">
                          <span className="text-[10px] tabular-nums text-mute">
                            {t("frame.drawer.weight", { weight: c.weight })}
                          </span>
                          {c.applicability === "conditional" && (
                            <Pill tone="government">{t("frame.drawer.conditional")}</Pill>
                          )}
                        </div>
                      </div>
                      {c.objective && (
                        <p className="mt-1.5 line-clamp-3 text-[11.5px] leading-relaxed text-dim">
                          {c.objective}
                        </p>
                      )}
                      {c.evidence?.length > 0 && (
                        <p className="mt-1.5 text-[10.5px] leading-relaxed text-mute">
                          <span className="text-dim">{t("frame.drawer.evidence")}:</span>{" "}
                          {c.evidence.slice(0, 2).join(" \u00b7 ")}
                          {c.evidence.length > 2 ? ` +${c.evidence.length - 2}` : ""}
                        </p>
                      )}
                      {c.applicability === "conditional" && c.condition && (
                        <p className="mt-1 break-words font-mono text-[10px] leading-relaxed text-warn">
                          {c.condition}
                        </p>
                      )}
                      {clientId && (
                        <div className="mt-2">
                          <button
                            type="button"
                            className="btn btn-xs"
                            onClick={() => setApprovalControl(approvalControl === c.id ? null : c.id)}
                          >
                            {approvalControl === c.id ? t("common.close") : t("approval.title")}
                          </button>
                          {approvalControl === c.id && (
                            <ApprovalWorkflow
                              clientId={clientId}
                              objectType="control_assessment"
                              objectId={`${open.id}/${c.id}`}
                            />
                          )}
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-2 rounded-[9px] border border-line bg-[var(--surface)] px-3.5 py-3 text-[12px] leading-relaxed text-dim">
                  {open.catalogue_type === "reference"
                    ? t("frame.card.referenceState")
                    : open.custom
                      ? t("frame.drawer.emptyCustom")
                      : t("frame.drawer.empty")}
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2 border-t border-line bg-[var(--bg-soft)] px-5 py-3">
              <span className="me-auto flex items-center gap-1.5 text-[10.5px] text-mute">
                <IconGlobe size={11} />
                {t(`frame.region.${regionOf(open)}`)}
              </span>
              {clientId ? (
                <Link href="/dashboard" className="btn-ghost">
                  <IconDoc size={13} />
                  {t("frame.drawer.openReadiness")}
                </Link>
              ) : null}
              <button className="btn-primary" onClick={closeDrawer}>
                {t("common.close")}
              </button>
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
