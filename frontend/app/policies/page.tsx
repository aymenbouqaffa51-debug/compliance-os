"use client";

/**
 * Policy register — the controlled-document surface.
 *
 * WHAT THIS PAGE HAS TO PROVE
 * Two sequences, in this order, because they are what an auditor samples:
 *
 *     draft  →  in review  →  APPROVED (named person, dated)  →  published
 *     published version  →  acknowledgement rows  →  acceptance rate
 *
 * So the register is presented as a lifecycle table, not a file list:
 *
 * 1. Every row shows where it sits in the lifecycle and the next legitimate
 *    action, so an operator never has to remember the rule.
 * 2. Publication is refused before approval. The refusal comes from the API and
 *    is shown verbatim in the drawer instead of a silently disabled toggle — a
 *    greyed-out control with no explanation is how people conclude the product
 *    is broken.
 * 3. Acknowledgement is only meaningful against a *published version*, so the
 *    rate column reads "Awaiting Source" for a register entry that has never
 *    been published rather than claiming 0 %. That distinction ("not measured"
 *    vs "nobody signed") is the difference between a dashboard and an excuse.
 *
 * TWO PIPELINES, ONE TABLE
 * `/api/clients/{id}/policies` returns hand-maintained register rows AND
 * generated, hash-stamped published versions (see routers/policies_api.py). Each
 * row carries `source`, so the table labels which is which and the filter strip
 * can isolate either. Version rows do not have register fields (owner, category,
 * review date), so every read is normalised before it is rendered — a missing
 * field renders as "not set", never as `undefined` or a crash.
 *
 * All user-visible copy comes from lib/messages/governance.ts (`pol.*`) plus the
 * shared `common.*` / `status.*` keys. API enum values stay untranslated: the
 * word changes with the locale, the datum does not.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { ApprovalWorkflow } from "@/components/ApprovalWorkflow";
import { Empty } from "@/components/ui/Empty";
import { Metric } from "@/components/ui/Metric";
import {
  StatusBadge, Table, Td, Th, THead, Tr, type Tone,
} from "@/components/ui/DataTable";
import { Drawer } from "@/components/ui/Drawer";
import { useToast } from "@/components/ui/Toast";
import { useI18n } from "@/lib/locale";
import {
  api,
  apiClient,
  ApiError,
  getSelectedClient,
  policyApi,
  type ClientRow,
  type PolicyCategory,
  type PolicyStatus,
  type PolicySummary,
} from "@/lib/api";
import {
  IconCheck,
  IconClipboard,
  IconDoc,
  IconHash,
  IconRefresh,
  IconShield,
} from "@/components/ui/Icons";

/* ────────────────────────────────────────────────────────────── local types */

/** A register row or a generated published version. `source` says which. */
type PolicyItem = {
  id: string;
  title: string;
  category: string;
  version: number;
  status: string;
  owner: string;
  approved_by: string;
  approved_at: string;
  review_due: string;
  review_overdue: boolean;
  review_in_days: number | null;
  framework_refs: string[];
  published: boolean;
  published_at: string;
  body_md: string;
  source: "register" | "published_version";
  /** Present on generated versions only. */
  policy_id?: string;
  language?: string;
  content_sha256?: string;
  requires_acknowledgement?: boolean;
  is_current?: boolean;
};

type Acceptance = {
  policy_id: string;
  version: number;
  acknowledged: number;
  expected: number | null;
  rate: number | null;
  people: { person_email: string; person_name: string; acknowledged_at: string }[];
};

type AckResult = { already_acknowledged: boolean; acknowledged_at: string };

/** API enum -> message key. Greppable and type-checked, unlike string concat. */
const STATUS_KEY: Record<string, string> = {
  draft: "status.draft",
  in_review: "status.awaitingReview",
  approved: "status.approved",
  published: "status.published",
  retired: "status.retired",
  superseded: "pol.type.version",
};

const STATUS_ORDER: string[] = ["draft", "in_review", "approved", "published", "retired"];

const CATEGORY_KEYS: Record<string, string> = {
  access: "pol.cat.access",
  security: "pol.cat.security",
  privacy: "pol.cat.privacy",
  operations: "pol.cat.operations",
  hr: "pol.cat.hr",
  continuity: "pol.cat.continuity",
  other: "pol.cat.other",
};

const CATEGORY_VALUES: PolicyCategory[] = [
  "access",
  "security",
  "privacy",
  "operations",
  "hr",
  "continuity",
  "other",
];

/**
 * Policy lifecycle -> semantic tone for the shared StatusBadge.
 *
 * The tones are byte-for-byte the ones this page painted before: approved is ok,
 * published is the accent/info treatment, in_review is warn, retired is muted and
 * a draft is neutral. Only the geometry is now shared with the other seven
 * registers. `superseded` keeps the neutral default.
 */
const STATUS_TONE: Record<string, Tone> = {
  approved: "ok",
  published: "info",
  in_review: "warn",
  retired: "muted",
  draft: "neutral",
  superseded: "neutral",
};

/**
 * Normalise a row from either pipeline.
 *
 * The list endpoint merges hand-maintained register rows with generated
 * published versions, and a version has no owner, category or review date. Every
 * field is therefore defaulted once here so the render path cannot hit
 * `undefined.length` — which is exactly what the previous table did.
 */
function normalise(raw: Record<string, unknown>): PolicyItem {
  const refs = raw.framework_refs;
  return {
    id: String(raw.id ?? ""),
    title: String(raw.title ?? ""),
    category: String(raw.category ?? ""),
    version: Number(raw.version ?? 1),
    status: String(raw.status ?? "draft"),
    owner: String(raw.owner ?? ""),
    approved_by: String(raw.approved_by ?? ""),
    approved_at: String(raw.approved_at ?? ""),
    review_due: String(raw.review_due ?? ""),
    review_overdue: Boolean(raw.review_overdue),
    review_in_days:
      raw.review_in_days === null || raw.review_in_days === undefined
        ? null
        : Number(raw.review_in_days),
    framework_refs: Array.isArray(refs) ? (refs as string[]) : [],
    published: Boolean(raw.published) || String(raw.source ?? "") === "published_version",
    published_at: String(raw.published_at ?? ""),
    body_md: String(raw.body_md ?? ""),
    source: String(raw.source ?? "register") === "published_version"
      ? "published_version"
      : "register",
    policy_id: raw.policy_id ? String(raw.policy_id) : undefined,
    language: raw.language ? String(raw.language) : undefined,
    content_sha256: raw.content_sha256 ? String(raw.content_sha256) : undefined,
    requires_acknowledgement:
      raw.requires_acknowledgement === undefined
        ? undefined
        : Boolean(raw.requires_acknowledgement),
    is_current: raw.is_current === undefined ? undefined : Boolean(raw.is_current),
  };
}

/** A minimal markdown renderer: headings, lists, paragraphs.
 *  Deliberately not a dependency — the policy body is prose, and pulling a
 *  markdown library in to render headings would be a new npm dependency for one
 *  drawer. Anything it cannot handle renders as text, which is honest. */
function Markdown({ text, empty }: { text: string; empty: string }) {
  if (!text.trim()) {
    return <p className="text-[12.5px] text-mute">{empty}</p>;
  }
  return (
    <div className="space-y-2.5">
      {text.split(/\n{2,}/).map((block, i) => {
        const trimmed = block.trim();
        if (!trimmed) return null;
        if (/^#{1,6}\s/.test(trimmed)) {
          const level = (trimmed.match(/^#+/) || ["#"])[0].length;
          return (
            <p
              key={i}
              className={
                level <= 2
                  ? "mt-4 text-[14px] font-semibold tracking-tight text-[var(--text)]"
                  : "mt-3 text-[11px] font-semibold uppercase tracking-[.13em] text-mute"
              }
            >
              {trimmed.replace(/^#+\s*/, "")}
            </p>
          );
        }
        if (/^[-*]\s/.test(trimmed)) {
          return (
            <ul key={i} className="ms-4 list-disc space-y-1 text-[12.5px] leading-relaxed text-dim">
              {trimmed.split("\n").map((line, j) => (
                <li key={j}>{line.replace(/^[-*]\s*/, "")}</li>
              ))}
            </ul>
          );
        }
        return (
          <p key={i} className="whitespace-pre-wrap text-[12.5px] leading-relaxed text-dim">
            {trimmed}
          </p>
        );
      })}
    </div>
  );
}

/** Acknowledgement cell: a rate when a roster exists, a count when it does not,
 *  and an explicit "Awaiting Source" when the record has never been in force. */
function AckCell({
  item,
  acceptance,
  loading,
}: {
  item: PolicyItem;
  acceptance: Acceptance | null;
  loading: boolean;
}) {
  const { t } = useI18n();
  if (loading) {
    return <span className="shimmer inline-block h-3 w-16 rounded" />;
  }
  if (!acceptance) {
    return (
      <span className="pill border-line bg-tint-4 text-[10.5px] text-mute">
        {t("pol.ack.notTracked")}
      </span>
    );
  }
  const pct = acceptance.rate === null ? null : Math.round(acceptance.rate * 100);
  return (
    <div className="min-w-[104px]">
      <div className="flex items-baseline justify-between gap-2 text-[11.5px] tabular-nums">
        <span className="font-medium text-[var(--text)]">
          {pct === null ? acceptance.acknowledged : `${pct}%`}
        </span>
        <span className="text-mute">
          {acceptance.expected === null
            ? t("pol.ack.countOnly", { acknowledged: acceptance.acknowledged })
            : `${acceptance.acknowledged}/${acceptance.expected}`}
        </span>
      </div>
      <div className="track mt-1 h-1">
        <span
          style={{
            width: `${pct === null ? 0 : Math.max(2, pct)}%`,
            background: pct !== null && pct >= 80 ? "var(--ok)" : "var(--warn)",
          }}
        />
      </div>
    </div>
  );
}

export default function PoliciesPage() {
  const { t, d } = useI18n();

  const [clients, setClients] = useState<ClientRow[]>([]);
  const [clientId, setClientId] = useState("");
  const [rows, setRows] = useState<PolicyItem[]>([]);
  const [summary, setSummary] = useState<PolicySummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const toast = useToast();

  const [category, setCategory] = useState<PolicyCategory | "">("");
  const [statusFilter, setStatusFilter] = useState<PolicyStatus | "">("");
  const [recordFilter, setRecordFilter] = useState<"" | "register" | "published_version">("");

  /* drawer */
  const [open, setOpen] = useState<PolicyItem | null>(null);
  const [detail, setDetail] = useState<PolicyItem | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [body, setBody] = useState("");
  const [bodyDirty, setBodyDirty] = useState(false);
  const [approver, setApprover] = useState("");
  const [reviewDue, setReviewDue] = useState("");
  const [busy, setBusy] = useState(false);
  const [drawerError, setDrawerError] = useState("");
  const drawerRef = useRef<HTMLDivElement | null>(null);
  const approveRef = useRef<HTMLHeadingElement | null>(null);

  /* acknowledgement */
  const [acceptance, setAcceptance] = useState<Record<string, Acceptance | null>>({});
  const [ackLoading, setAckLoading] = useState(false);
  const [ackEmail, setAckEmail] = useState("");
  const [ackName, setAckName] = useState("");
  const [ackBusy, setAckBusy] = useState(false);
  const [ackError, setAckError] = useState("");

  /* create form */
  const [creating, setCreating] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newCategory, setNewCategory] = useState<PolicyCategory>("security");
  const [newOwner, setNewOwner] = useState("");
  const [newReviewDue, setNewReviewDue] = useState("");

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
        if (e instanceof ApiError && e.status === 401) setError(t("pol.error.session"));
      });
  }, [t]);

  const load = useCallback(async () => {
    if (!clientId) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const [list, sum] = await Promise.all([
        policyApi.list(clientId, {
          category: category || undefined,
          status: statusFilter || undefined,
        }) as Promise<unknown[]>,
        policyApi.summary(clientId),
      ]);
      setRows(list.map((r) => normalise(r as Record<string, unknown>)));
      setSummary(sum);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("pol.error.load"));
    } finally {
      setLoading(false);
    }
  }, [clientId, category, statusFilter, t]);

  useEffect(() => {
    void load();
  }, [load]);

  /**
   * Acceptance rates for published versions.
   *
   * Bounded on purpose: at most 40 version rows are queried, in one wave. The
   * acceptance endpoint keys on the generated document id, so a register row
   * simply has no rate to report — which is why the cell says "Awaiting Source"
   * rather than inventing a 0 %.
   */
  useEffect(() => {
    const versions = rows.filter((r) => r.source === "published_version").slice(0, 40);
    if (!clientId || versions.length === 0) {
      setAcceptance({});
      return;
    }
    let cancelled = false;
    setAckLoading(true);
    (async () => {
      const entries = await Promise.all(
        versions.map(async (r) => {
          try {
            const out = await api<Acceptance>(
              `/api/clients/${clientId}/policies/${r.id}/acceptance`,
            );
            return [r.id, out] as const;
          } catch {
            return [r.id, null] as const;
          }
        }),
      );
      if (cancelled) return;
      setAcceptance(Object.fromEntries(entries));
      setAckLoading(false);
    })();
    return () => {
      cancelled = true;
    };
  }, [rows, clientId]);

  async function openPolicy(item: PolicyItem, focus: "approve" | "ack" | null = null) {
    setOpen(item);
    setDetail(null);
    setDetailLoading(true);
    setDrawerError("");
    setAckError("");
    setApprover("");
    setReviewDue("");
    try {
      // The detail path serves both pipelines: a version id falls through to the
      // workspace handler, which returns its rendered body and hash.
      const raw = (await policyApi.get(clientId, item.id)) as unknown as Record<string, unknown>;
      const normalised = normalise({ ...raw, source: raw.source ?? item.source });
      setDetail(normalised);
      setBody(normalised.body_md);
      setBodyDirty(false);
      setApprover(normalised.approved_by || "");
      setReviewDue(normalised.review_due || "");
    } catch (e) {
      setDrawerError(e instanceof Error ? e.message : t("pol.error.detail"));
    } finally {
      setDetailLoading(false);
    }
    // Defer the scroll until the drawer has painted.
    if (focus) {
      setTimeout(() => {
        const el = focus === "approve" ? approveRef.current : drawerRef.current;
        el?.scrollIntoView({ block: "start", behavior: "smooth" });
      }, 90);
    }
  }

  function closeDrawer() {
    setOpen(null);
    setDetail(null);
    setBodyDirty(false);
    setDrawerError("");
    setAckError("");
    setAckEmail("");
    setAckName("");
  }

  /** Re-read one policy after a mutation so the list can never show a stale status. */
  async function refreshOne(id: string) {
    try {
      const raw = (await policyApi.get(clientId, id)) as unknown as Record<string, unknown>;
      const normalised = normalise(raw);
      setDetail(normalised);
      setOpen(normalised);
      setBody(normalised.body_md);
      setBodyDirty(false);
    } catch {
      /* the reload below is what matters */
    }
    await load();
  }

  async function saveBody() {
    if (!detail) return;
    setBusy(true);
    setDrawerError("");
    try {
      await policyApi.patch(clientId, detail.id, { body_md: body });
      toast.success(t("pol.notice.saved", { title: detail.title }));
      await refreshOne(detail.id);
    } catch (e) {
      setDrawerError(e instanceof Error ? e.message : t("pol.error.save"));
    } finally {
      setBusy(false);
    }
  }

  async function approve() {
    if (!detail) return;
    setBusy(true);
    setDrawerError("");
    try {
      await policyApi.approve(clientId, detail.id, approver, reviewDue);
      toast.success(t("pol.notice.approved", { title: detail.title, name: approver }));
      await refreshOne(detail.id);
    } catch (e) {
      setDrawerError(e instanceof Error ? e.message : t("pol.error.approve"));
    } finally {
      setBusy(false);
    }
  }

  async function setPublished(publish: boolean) {
    if (!detail) return;
    setBusy(true);
    setDrawerError("");
    try {
      await policyApi.patch(clientId, detail.id, { published: publish });
      toast.success(
        publish
          ? t("pol.notice.published", { title: detail.title, version: detail.version })
          : t("pol.notice.unpublished", { title: detail.title }),
      );
      await refreshOne(detail.id);
    } catch (e) {
      // The refusal text is the useful part: show it, never swallow it.
      setDrawerError(e instanceof Error ? e.message : t("pol.error.publish"));
    } finally {
      setBusy(false);
    }
  }

  async function setStatus(next: PolicyStatus) {
    if (!detail) return;
    setBusy(true);
    setDrawerError("");
    try {
      await policyApi.patch(clientId, detail.id, { status: next });
      await refreshOne(detail.id);
    } catch (e) {
      setDrawerError(e instanceof Error ? e.message : t("pol.error.status"));
    } finally {
      setBusy(false);
    }
  }

  async function retire() {
    if (!detail) return;
    setBusy(true);
    setDrawerError("");
    try {
      await policyApi.retire(clientId, detail.id);
      toast.success(t("pol.notice.retired", { title: detail.title }));
      await refreshOne(detail.id);
    } catch (e) {
      setDrawerError(e instanceof Error ? e.message : t("pol.error.retire"));
    } finally {
      setBusy(false);
    }
  }

  /**
   * Record one person's acknowledgement of one published version.
   *
   * This is the evidence row: a policy nobody has signed is a document, not a
   * control. The endpoint keys on the generated version id, so it is offered only
   * where that id exists.
   */
  async function recordAcknowledgement() {
    if (!detail || detail.source !== "published_version") return;
    const email = ackEmail.trim();
    if (!email) return;
    setAckBusy(true);
    setAckError("");
    try {
      const out = await api<AckResult>(
        `/api/clients/${clientId}/policies/${detail.id}/acknowledge`,
        {
          method: "POST",
          body: JSON.stringify({ person_email: email, person_name: ackName.trim(), method: "web" }),
        },
      );
      const ackMessage = out.already_acknowledged
        ? t("pol.ack.already", { email })
        : t("pol.ack.recorded", { email });
      toast.success(ackMessage);
      setAckEmail("");
      setAckName("");
      const fresh = await api<Acceptance>(
        `/api/clients/${clientId}/policies/${detail.id}/acceptance`,
      );
      setAcceptance((prev) => ({ ...prev, [detail.id]: fresh }));
    } catch (e) {
      setAckError(e instanceof Error ? e.message : t("pol.error.ack"));
    } finally {
      setAckBusy(false);
    }
  }

  async function create() {
    if (!clientId || newTitle.trim().length < 3) return;
    setBusy(true);
    setError("");
    try {
      const created = (await policyApi.create(clientId, {
        title: newTitle.trim(),
        category: newCategory,
        owner: newOwner.trim(),
        review_due: newReviewDue,
        framework_refs: [],
        body_md: "",
      })) as unknown as Record<string, unknown>;
      setCreating(false);
      setNewTitle("");
      setNewOwner("");
      setNewReviewDue("");
      toast.success(t("pol.notice.created", { title: String(created.title ?? "") }));
      await load();
      await openPolicy(normalise({ ...created, source: "register" }));
    } catch (e) {
      setError(e instanceof Error ? e.message : t("pol.error.create"));
    } finally {
      setBusy(false);
    }
  }

  /* ───────────────────────────────────────────────────────── derived views */

  const overdueIds = useMemo(
    () => new Set((summary?.overdue || []).map((o) => o.id)),
    [summary],
  );

  const visible = useMemo(() => {
    if (!recordFilter) return rows;
    return rows.filter((r) => r.source === recordFilter);
  }, [rows, recordFilter]);

  const statusCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const r of rows) counts[r.status] = (counts[r.status] || 0) + 1;
    return counts;
  }, [rows]);

  const filtersActive = Boolean(category || statusFilter || recordFilter);

  /* ────────────────────────────────────────────────────────────── render */

  if (!loading && clients.length === 0) {
    return (
      <AppShell>
        <div className="shell py-10">
          <Empty
            icon={<IconDoc size={22} />}
            title={t("pol.noClient.title")}
            body={t("pol.noClient.body")}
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
            <p className="eyebrow">{t("pol.eyebrow")}</p>
            <h1 className="h1 mt-1.5">{t("pol.title")}</h1>
            <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-dim">{t("pol.lead")}</p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void load()}
              className="btn btn-ghost"
              disabled={loading}
              aria-label={t("common.refresh")}
            >
              <IconRefresh size={14} />
              <span>{t("common.refresh")}</span>
            </button>
            <button
              type="button"
              onClick={() => setCreating((v) => !v)}
              className="btn btn-primary"
              aria-expanded={creating}
            >
              {t("pol.new")}
            </button>
          </div>
        </header>

        {error && (
          <div className="card mb-4 border-bad-soft animate-in" role="alert">
            <p className="text-[12.5px] leading-relaxed text-bad">{error}</p>
            <button type="button" onClick={() => void load()} className="btn btn-ghost mt-2.5">
              {t("common.retry")}
            </button>
          </div>
        )}

        {/* ── KPI strip ──────────────────────────────────────────────── */}
        {summary ? (
          <div className="mb-5 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
            <Metric
              label={t("pol.kpi.total")}
              value={summary.total}
              hint={t("pol.kpi.totalHint")}
            />
            <Metric
              label={t("pol.kpi.inForce")}
              value={summary.published}
              tone={summary.published > 0 ? "ok" : "neutral"}
              hint={t("pol.kpi.inForceHint")}
            />
            <Metric
              label={t("pol.kpi.awaiting")}
              value={summary.awaiting_approval}
              tone={summary.awaiting_approval > 0 ? "warn" : "neutral"}
              hint={t("pol.kpi.awaitingHint")}
            />
            <Metric
              label={t("pol.kpi.overdue")}
              value={summary.overdue_count}
              tone={
                summary.overdue_count > 0 ? "bad" : summary.with_review_date > 0 ? "ok" : "neutral"
              }
              hint={
                summary.with_review_date === 0
                  ? t("pol.kpi.overdueHintNone")
                  : t("pol.kpi.overdueHint", { count: summary.with_review_date })
              }
            />
            <Metric
              label={t("pol.kpi.dueSoon")}
              value={summary.due_soon_count}
              tone={summary.due_soon_count > 0 ? "warn" : "neutral"}
              hint={t("pol.kpi.dueSoonHint")}
            />
          </div>
        ) : (
          <div className="mb-5 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
            {Array.from({ length: 5 }).map((_, i) => (
              <div key={i} className="metric">
                <div className="shimmer h-2.5 w-20 rounded" />
                <div className="shimmer mt-3 h-7 w-12 rounded" />
              </div>
            ))}
          </div>
        )}

        {/* ── overdue callout: the most actionable fact on the page ──── */}
        {summary && summary.overdue_count > 0 && (
          <div className="card mb-5 border-bad-soft">
            <div className="mb-2 flex items-center justify-between gap-3">
              <h2 className="panel-title">{t("pol.overdue.title")}</h2>
              <span className="pill border-bad-soft bg-bad-soft text-[10.5px] text-bad">
                {summary.overdue_count}
              </span>
            </div>
            <ul className="space-y-0.5">
              {summary.overdue.slice(0, 5).map((o) => {
                const row = rows.find((r) => r.id === o.id);
                const late = Math.abs(o.days);
                return (
                  <li key={o.id}>
                    <button
                      type="button"
                      onClick={() => row && void openPolicy(row)}
                      className="flex w-full items-center justify-between gap-3 rounded-[7px] px-1.5 py-1.5 text-start transition hover:bg-tint-3"
                    >
                      <span className="truncate text-[12.5px]">{o.title}</span>
                      <span className="shrink-0 text-[11.5px] tabular-nums text-bad">
                        {late === 1
                          ? t("pol.overdue.dayLate")
                          : t("pol.overdue.daysLate", { count: late })}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
            {summary.overdue_count > 5 && (
              <p className="px-1.5 pt-1.5 text-[11px] text-mute">
                {t("pol.overdue.more", { count: summary.overdue_count - 5 })}
              </p>
            )}
          </div>
        )}

        {/* ── create form ────────────────────────────────────────────── */}
        {creating && (
          <section className="card mb-5 animate-in" aria-labelledby="pol-create-title">
            <h2 id="pol-create-title" className="h2">
              {t("pol.create.title")}
            </h2>
            <p className="mt-1 text-[12.5px] leading-relaxed text-mute">
              {t("pol.create.subtitle")}
            </p>
            <div className="mt-4 grid gap-3 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <label className="label" htmlFor="pol-new-title">
                  {t("pol.field.title")}
                </label>
                <input
                  id="pol-new-title"
                  className="input"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder={t("pol.field.titlePlaceholder")}
                />
              </div>
              <div>
                <label className="label" htmlFor="pol-new-category">
                  {t("pol.field.category")}
                </label>
                <select
                  id="pol-new-category"
                  className="input"
                  value={newCategory}
                  onChange={(e) => setNewCategory(e.target.value as PolicyCategory)}
                >
                  {CATEGORY_VALUES.map((c) => (
                    <option key={c} value={c}>
                      {t(CATEGORY_KEYS[c])}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="label" htmlFor="pol-new-owner">
                  {t("pol.field.owner")}
                </label>
                <input
                  id="pol-new-owner"
                  className="input"
                  value={newOwner}
                  onChange={(e) => setNewOwner(e.target.value)}
                  placeholder={t("pol.field.ownerPlaceholder")}
                />
              </div>
              <div>
                <label className="label" htmlFor="pol-new-due">
                  {t("pol.field.reviewDue")}
                </label>
                <input
                  id="pol-new-due"
                  type="date"
                  className="input"
                  value={newReviewDue}
                  onChange={(e) => setNewReviewDue(e.target.value)}
                />
                <p className="mt-1 text-[11px] leading-snug text-mute">
                  {t("pol.field.reviewDueHint")}
                </p>
              </div>
            </div>
            <div className="mt-4 flex items-center gap-2">
              <button
                type="button"
                onClick={() => void create()}
                className="btn btn-primary"
                disabled={busy || newTitle.trim().length < 3}
              >
                {busy ? t("pol.create.creating") : t("pol.create.submit")}
              </button>
              <button type="button" onClick={() => setCreating(false)} className="btn btn-ghost">
                {t("common.cancel")}
              </button>
            </div>
          </section>
        )}

        {/* ── filters ────────────────────────────────────────────────── */}
        <div className="mb-3 flex flex-wrap items-center gap-1.5" role="group" aria-label={t("common.filter")}>
          {[
            { key: "" as const, label: t("pol.filter.record") },
            { key: "register" as const, label: t("pol.filter.recordRegister") },
            { key: "published_version" as const, label: t("pol.filter.recordVersions") },
          ].map((opt) => {
            const active = recordFilter === opt.key;
            return (
              <button
                key={opt.key || "all"}
                type="button"
                onClick={() => setRecordFilter(opt.key)}
                aria-pressed={active}
                className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
                  active
                    ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                    : "border-line text-dim hover:text-[var(--text)]"
                }`}
              >
                {opt.label}
              </button>
            );
          })}

          <span className="mx-1 h-4 w-px bg-[var(--line)]" aria-hidden="true" />

          <button
            type="button"
            onClick={() => setCategory("")}
            aria-pressed={category === ""}
            className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
              category === ""
                ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                : "border-line text-dim hover:text-[var(--text)]"
            }`}
          >
            {t("pol.filter.category")}
          </button>
          {CATEGORY_VALUES.map((c) => {
            const active = category === c;
            return (
              <button
                key={c}
                type="button"
                onClick={() => setCategory(c)}
                aria-pressed={active}
                className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
                  active
                    ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                    : "border-line text-dim hover:text-[var(--text)]"
                }`}
              >
                {t(CATEGORY_KEYS[c])}
              </button>
            );
          })}

          <span className="mx-1 h-4 w-px bg-[var(--line)]" aria-hidden="true" />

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
            {t("pol.filter.status")}
          </button>
          {STATUS_ORDER.map((s) => {
            const active = statusFilter === s;
            const count = statusCounts[s] || 0;
            return (
              <button
                key={s}
                type="button"
                onClick={() => setStatusFilter(s as PolicyStatus)}
                aria-pressed={active}
                className={`rounded-full border px-3 py-1.5 text-[12px] transition ${
                  active
                    ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                    : "border-line text-dim hover:text-[var(--text)]"
                }`}
              >
                {t(STATUS_KEY[s] || "status.draft")}
                <span className="ms-1.5 text-[11px] tabular-nums text-mute">{count}</span>
              </button>
            );
          })}
        </div>

        {/* ── table ──────────────────────────────────────────────────── */}
        {loading ? (
          <div className="card p-0" aria-busy="true" aria-label={t("common.loading")}>
            <div className="space-y-2 p-4">
              {Array.from({ length: 6 }).map((_, i) => (
                <div key={i} className="shimmer h-9 rounded-[var(--radius-sm)]" />
              ))}
            </div>
          </div>
        ) : visible.length === 0 ? (
          <Empty
            icon={<IconClipboard size={22} />}
            title={filtersActive ? t("pol.empty.filtered") : t("pol.empty.title")}
            body={filtersActive ? t("pol.empty.filteredBody") : t("pol.empty.body")}
            action={
              filtersActive ? (
                <button
                  type="button"
                  onClick={() => {
                    setCategory("");
                    setStatusFilter("");
                    setRecordFilter("");
                  }}
                  className="btn btn-ghost"
                >
                  {t("pol.empty.clear")}
                </button>
              ) : (
                <button type="button" onClick={() => setCreating(true)} className="btn btn-primary">
                  {t("pol.new")}
                </button>
              )
            }
          />
        ) : (
          <Table label={t("pol.title")} minWidth="1000px">
            <THead>
              <Tr>
                <Th edge="start">{t("pol.col.policy")}</Th>
                <Th>{t("pol.col.status")}</Th>
                <Th>{t("pol.col.owner")}</Th>
                <Th>{t("pol.col.approvedBy")}</Th>
                <Th>{t("pol.col.reviewDue")}</Th>
                <Th>{t("pol.col.ack")}</Th>
                <Th edge="end" align="end">
                  {t("pol.col.next")}
                </Th>
              </Tr>
            </THead>
              <tbody>
                {visible.map((p) => {
                  const overdue = overdueIds.has(p.id) || p.review_overdue;
                  const isVersion = p.source === "published_version";
                  return (
                    <Tr key={`${p.source}-${p.id}`} onClick={() => void openPolicy(p)}>
                      <Td edge="start">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void openPolicy(p);
                          }}
                          className="block max-w-[340px] truncate text-start text-[13px] font-medium text-[var(--text)] hover:text-[var(--accent-soft-text)]"
                        >
                          {p.title}
                        </button>
                        <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[10.5px] text-mute">
                          <span className="rounded border border-line bg-tint-3 px-1 py-px font-mono">
                            v{p.version}
                          </span>
                          <span className="uppercase tracking-[.1em]">
                            {isVersion ? t("pol.type.version") : t("pol.type.register")}
                          </span>
                          {p.category && <span>· {t(CATEGORY_KEYS[p.category] || p.category)}</span>}
                          {p.framework_refs.length > 0 && (
                            <span>· {t("pol.mappedCount", { count: p.framework_refs.length })}</span>
                          )}
                        </div>
                      </Td>
                      <Td>
                        <StatusBadge
                          value={p.status}
                          tone={STATUS_TONE[p.status]}
                          label={t(STATUS_KEY[p.status] || "status.draft")}
                        />
                      </Td>
                      <Td className="text-[12.5px] text-dim">
                        {p.owner || <span className="faint">—</span>}
                      </Td>
                      <Td className="text-[12.5px] text-dim">
                        {p.approved_by || <span className="faint">—</span>}
                      </Td>
                      <Td numeric>
                        {p.review_due ? (
                          <span
                            className={`text-[12.5px] tabular-nums ${
                              overdue ? "font-medium text-bad" : "text-dim"
                            }`}
                          >
                            {d(p.review_due)}
                            {overdue && p.review_in_days !== null && (
                              <span className="ms-1 text-[10.5px]">
                                ({t("pol.review.overdueDays", { count: Math.abs(p.review_in_days) })})
                              </span>
                            )}
                          </span>
                        ) : (
                          <span className="text-[12px] text-mute">{t("pol.review.notSet")}</span>
                        )}
                      </Td>
                      <Td>
                        {isVersion ? (
                          <AckCell
                            item={p}
                            acceptance={acceptance[p.id] ?? null}
                            loading={ackLoading && !(p.id in acceptance)}
                          />
                        ) : (
                          <StatusBadge
                            value="not_tracked"
                            tone="muted"
                            className="text-[10.5px]"
                            label={t("pol.ack.notTracked")}
                          />
                        )}
                      </Td>
                      <Td edge="end" align="end">
                        <div className="flex items-center justify-end gap-1.5">
                          {(p.status === "draft" || p.status === "in_review") && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                void openPolicy(p, "approve");
                              }}
                              className="btn btn-ghost px-2 py-1 text-[11.5px]"
                              title={t("pol.next.approveHint")}
                            >
                              {t("pol.next.approve")}
                            </button>
                          )}
                          {p.status === "approved" && !p.published && (
                            <button
                              type="button"
                              onClick={async (e) => {
                                e.stopPropagation();
                                setBusy(true);
                                try {
                                  await policyApi.patch(clientId, p.id, { published: true });
                                  toast.success(
                                    t("pol.notice.published", {
                                      title: p.title,
                                      version: p.version,
                                    }),
                                  );
                                  await load();
                                } catch (err) {
                                  setError(
                                    err instanceof Error ? err.message : t("pol.error.publish"),
                                  );
                                } finally {
                                  setBusy(false);
                                }
                              }}
                              disabled={busy}
                              className="btn btn-ghost px-2 py-1 text-[11.5px]"
                              title={t("pol.next.publishHint")}
                            >
                              {t("pol.next.publish")}
                            </button>
                          )}
                          {isVersion && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                void openPolicy(p, "ack");
                              }}
                              className="btn btn-subtle px-2 py-1 text-[11.5px]"
                              title={t("pol.ack.subtitle")}
                            >
                              {t("pol.col.ack")}
                            </button>
                          )}
                          {p.status !== "retired" && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                void openPolicy(p);
                              }}
                              className="btn btn-subtle px-2 py-1 text-[11.5px]"
                              aria-label={`${t("common.view")} ${p.title}`}
                            >
                              {t("common.view")}
                            </button>
                          )}
                        </div>
                      </Td>
                    </Tr>
                  );
                })}
            </tbody>
          </Table>
        )}

        {visible.length > 0 && (
          <p className="mt-3 text-[11.5px] leading-relaxed text-mute">{t("pol.footnote")}</p>
        )}
      </div>

      {/* ── drawer ─────────────────────────────────────────────────────── */}
      <Drawer
        open={Boolean(open)}
        onClose={closeDrawer}
        title={open ? open.title : ""}
        width="640px"
        initialFocusRef={drawerRef}
        status={
          open && (
            <>
              <StatusBadge
                value={open.status}
                tone={STATUS_TONE[open.status]}
                label={t(STATUS_KEY[open.status] || "status.draft")}
              />
              <span className="rounded border border-line bg-tint-3 px-1 py-px font-mono text-[10px] text-mute">
                v{open.version}
              </span>
              <span className="text-[10.5px] uppercase tracking-[.1em] text-mute">
                {open.source === "published_version"
                  ? t("pol.type.version")
                  : t("pol.type.register")}
              </span>
              {open.published && (
                <StatusBadge
                  value="in_force"
                  tone="info"
                  className="text-[10px]"
                  label={t("pol.publish.inForce")}
                />
              )}
            </>
          )
        }
      >
        {open && (
          <>
              {drawerError && (
                <div className="mb-4 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2.5" role="alert">
                  <p className="text-[12px] leading-relaxed text-bad">{drawerError}</p>
                </div>
              )}

              {detailLoading || !detail ? (
                <div className="space-y-2" aria-busy="true">
                  <div className="shimmer h-4 w-2/3 rounded" />
                  <div className="shimmer h-20 rounded" />
                  <div className="shimmer h-32 rounded" />
                </div>
              ) : (
                <>
                  {/* lifecycle rail: the sequence, made visible */}
                  <section className="mb-4 rounded-[10px] border border-line bg-tint-1 p-3">
                    <h3 className="panel-title mb-2">{t("pol.lifecycle")}</h3>
                    <ol className="flex items-center gap-1.5">
                      {STATUS_ORDER.filter((s) => s !== "retired").map((s, i, arr) => {
                        const reached =
                          STATUS_ORDER.indexOf(detail.status) >= STATUS_ORDER.indexOf(s) &&
                          detail.status !== "retired";
                        return (
                          <li key={s} className="flex flex-1 items-center gap-1.5">
                            <span
                              className={`flex-1 rounded-[6px] px-1.5 py-1 text-center text-[9.5px] uppercase tracking-[.1em] ${
                                reached
                                  ? "bg-[var(--accent-tint)] font-medium text-[var(--accent-soft-text)]"
                                  : "bg-tint-3 text-mute"
                              }`}
                            >
                              {t(STATUS_KEY[s] || "status.draft")}
                            </span>
                            {i < arr.length - 1 && (
                              <span className="text-[9px] text-mute" aria-hidden="true">
                                ›
                              </span>
                            )}
                          </li>
                        );
                      })}
                    </ol>
                    {detail.approved_by ? (
                      <p className="mt-2 text-[11px] leading-relaxed text-mute">
                        {t("pol.lifecycle.approvedBy", {
                          name: detail.approved_by,
                          date: detail.approved_at ? d(detail.approved_at) : "—",
                        })}
                      </p>
                    ) : (
                      detail.status !== "retired" && (
                        <p className="mt-2 text-[11px] leading-relaxed text-warn">
                          {t("pol.lifecycle.noApprover")}
                        </p>
                      )
                    )}
                    {(detail.content_sha256 || detail.language) && (
                      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] text-mute">
                        {detail.language && (
                          <span>
                            {t("pol.language")}: <span className="font-mono uppercase">{detail.language}</span>
                          </span>
                        )}
                        {detail.content_sha256 && (
                          <span className="inline-flex items-center gap-1">
                            <IconHash size={10} />
                            {t("pol.hash")}:{" "}
                            <span className="font-mono text-dim">
                              {detail.content_sha256.slice(0, 16)}…
                            </span>
                          </span>
                        )}
                      </div>
                    )}
                  </section>

                  <ApprovalWorkflow clientId={clientId} objectType="policy" objectId={detail.id} />

                  {/* approve block */}
                  {detail.status !== "published" && detail.status !== "retired" && (
                    <section className="mb-4 rounded-[10px] border border-ok-soft bg-ok-soft p-3">
                      <h3 ref={approveRef} className="panel-title mb-2">
                        {t("pol.approve.title")}
                      </h3>
                      <div className="grid gap-2 sm:grid-cols-2">
                        <div>
                          <label className="label" htmlFor="pol-approve-by">
                            {t("pol.approve.by")}
                          </label>
                          <input
                            id="pol-approve-by"
                            className="input"
                            value={approver}
                            onChange={(e) => setApprover(e.target.value)}
                            placeholder={t("pol.approve.byPlaceholder")}
                          />
                        </div>
                        <div>
                          <label className="label" htmlFor="pol-approve-due">
                            {t("pol.approve.reviewDue")}
                          </label>
                          <input
                            id="pol-approve-due"
                            type="date"
                            className="input"
                            value={reviewDue}
                            onChange={(e) => setReviewDue(e.target.value)}
                          />
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void approve()}
                        className="btn btn-primary mt-2.5"
                        disabled={busy || !approver.trim()}
                      >
                        <IconCheck size={13} />
                        {busy ? t("pol.approve.busy") : t("pol.approve.submit")}
                      </button>
                      {!approver.trim() && (
                        <p className="mt-1.5 text-[11px] leading-snug text-mute">
                          {t("pol.approve.needsName")}
                        </p>
                      )}
                    </section>
                  )}

                  {/* publication control */}
                  {detail.status !== "retired" && detail.source === "register" && (
                    <section className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-line bg-tint-1 px-3 py-2.5">
                      <div className="min-w-0">
                        <div className="text-[12.5px] font-medium text-[var(--text)]">
                          {detail.published ? t("pol.publish.inForce") : t("pol.publish.notPublished")}
                        </div>
                        <div className="text-[11px] leading-snug text-mute">
                          {detail.published
                            ? t("pol.publish.inForceBody")
                            : detail.status === "approved"
                              ? t("pol.publish.ready")
                              : t("pol.publish.blocked")}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void setPublished(!detail.published)}
                        disabled={
                          busy || (detail.status !== "approved" && detail.status !== "published")
                        }
                        className={detail.published ? "btn btn-ghost" : "btn btn-primary"}
                      >
                        {busy
                          ? t("pol.publish.busy")
                          : detail.published
                            ? t("pol.publish.unpublish")
                            : t("pol.publish.publish")}
                      </button>
                    </section>
                  )}

                  {/* review date */}
                  <div className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px] text-mute">
                    <span>
                      {t("pol.review.label")}:{" "}
                      <span className={detail.review_overdue ? "font-medium text-bad" : "text-dim"}>
                        {detail.review_due ? d(detail.review_due) : t("pol.review.notSet")}
                      </span>
                    </span>
                    {detail.review_in_days !== null && (
                      <span>
                        {detail.review_in_days < 0
                          ? t("pol.review.overdue", { count: Math.abs(detail.review_in_days) })
                          : t("pol.review.remaining", { count: detail.review_in_days })}
                      </span>
                    )}
                  </div>

                  {/* acknowledgement — evidence rows for a published version.
                      `drawerRef` lives here so the "Acknowledge" row action can
                      scroll the acknowledgement evidence into view; the Drawer
                      also uses it as the initial focus target. */}
                  <section
                    ref={drawerRef}
                    tabIndex={-1}
                    className="mb-4 rounded-[10px] border border-line bg-tint-1 p-3 outline-none"
                  >
                    <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                      <h3 className="panel-title">{t("pol.ack.title")}</h3>
                      {detail.source === "published_version" && acceptance[detail.id] && (
                        <span className="text-[11.5px] tabular-nums text-dim">
                          {acceptance[detail.id]?.rate !== null &&
                          acceptance[detail.id]?.expected !== null
                            ? t("pol.ack.rate", {
                                acknowledged: acceptance[detail.id]?.acknowledged ?? 0,
                                expected: acceptance[detail.id]?.expected ?? 0,
                              })
                            : t("pol.ack.countOnly", {
                                acknowledged: acceptance[detail.id]?.acknowledged ?? 0,
                              })}
                        </span>
                      )}
                    </div>
                    <p className="text-[11.5px] leading-relaxed text-mute">{t("pol.ack.subtitle")}</p>

                    {detail.source !== "published_version" ? (
                      <StatusBadge
                        value="not_tracked"
                        tone="muted"
                        className="mt-2.5 text-[10.5px]"
                        label={`${t("pol.ack.notTracked")} · ${t("pol.ack.notTrackedHint")}`}
                      />
                    ) : (
                      <>
                        <div className="mt-2.5">
                          {ackError && (
                            <p className="mb-2 rounded-md border border-bad-soft bg-bad-soft px-2 py-1.5 text-[11.5px] text-bad">
                              {ackError}
                            </p>
                          )}
                          <div className="grid gap-2 sm:grid-cols-2">
                            <div>
                              <label className="label" htmlFor="pol-ack-email">
                                {t("pol.ack.email")}
                              </label>
                              <input
                                id="pol-ack-email"
                                type="email"
                                className="input"
                                value={ackEmail}
                                onChange={(e) => setAckEmail(e.target.value)}
                                placeholder="name@company.com"
                              />
                            </div>
                            <div>
                              <label className="label" htmlFor="pol-ack-name">
                                {t("pol.ack.name")}
                              </label>
                              <input
                                id="pol-ack-name"
                                className="input"
                                value={ackName}
                                onChange={(e) => setAckName(e.target.value)}
                              />
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() => void recordAcknowledgement()}
                            className="btn btn-ghost mt-2.5"
                            disabled={ackBusy || !ackEmail.trim()}
                          >
                            <IconShield size={13} />
                            {ackBusy ? t("pol.ack.recording") : t("pol.ack.submit")}
                          </button>
                        </div>

                        {acceptance[detail.id]?.expected === null && (
                          <p className="mt-2 text-[11px] leading-relaxed text-mute">
                            {t("pol.ack.noRoster")}
                          </p>
                        )}
                        {acceptance[detail.id]?.expected !== null &&
                          acceptance[detail.id]?.expected !== undefined && (
                            <p className="mt-2 text-[11px] leading-relaxed text-mute">
                              {t("pol.ack.rosterHint")}
                            </p>
                          )}

                        {acceptance[detail.id]?.people.length ? (
                          <ul className="mt-2.5 space-y-1">
                            {acceptance[detail.id]?.people.slice(0, 8).map((person) => (
                              <li
                                key={person.person_email}
                                className="flex items-center justify-between gap-2 text-[11.5px]"
                              >
                                <span className="truncate text-dim">
                                  {person.person_name || person.person_email}
                                </span>
                                <span className="shrink-0 tabular-nums text-mute">
                                  {d(person.acknowledged_at)}
                                </span>
                              </li>
                            ))}
                          </ul>
                        ) : (
                          <p className="mt-2 text-[11.5px] text-mute">{t("pol.ack.none")}</p>
                        )}
                      </>
                    )}
                  </section>

                  {/* body editor */}
                  <div className="mb-1.5 flex items-center justify-between">
                    <span className="panel-title">{t("pol.body.title")}</span>
                    {bodyDirty && detail.source === "register" && (
                      <button
                        type="button"
                        onClick={() => void saveBody()}
                        className="btn btn-ghost px-2 py-1 text-[11.5px]"
                        disabled={busy}
                      >
                        {busy ? t("pol.body.saving") : t("pol.body.save")}
                      </button>
                    )}
                  </div>
                  {detail.source === "register" ? (
                    <>
                      <textarea
                        className="input min-h-[180px] resize-y font-mono text-[12px] leading-relaxed"
                        value={body}
                        onChange={(e) => {
                          setBody(e.target.value);
                          setBodyDirty(true);
                        }}
                        placeholder={t("pol.body.placeholder")}
                        aria-label={t("pol.body.editor")}
                      />
                      {bodyDirty && (
                        <p className="mt-1.5 text-[11px] leading-snug text-warn">
                          {t("pol.body.unsaved")}
                        </p>
                      )}
                    </>
                  ) : (
                    <p className="text-[11.5px] leading-relaxed text-mute">
                      {t("pol.type.version")} · {t("pol.hash")}{" "}
                      <span className="font-mono text-dim">
                        {detail.content_sha256?.slice(0, 16) || "—"}…
                      </span>
                    </p>
                  )}

                  {/* rendered preview */}
                  <section className="mt-4 rounded-[10px] border border-line bg-[var(--surface)] p-3.5">
                    <h3 className="panel-title mb-2">{t("pol.body.rendered")}</h3>
                    <div aria-label={t("pol.body.renderedLabel")}>
                      <Markdown
                        text={detail.source === "register" ? body : detail.body_md}
                        empty={t("pol.body.empty")}
                      />
                    </div>
                  </section>

                  {/* framework refs */}
                  {detail.framework_refs.length > 0 && (
                    <section className="mt-4">
                      <h3 className="panel-title mb-1.5">{t("pol.mapped")}</h3>
                      <div className="flex flex-wrap gap-1.5">
                        {detail.framework_refs.map((ref) => (
                          <span
                            key={ref}
                            className="rounded-md border border-line bg-tint-3 px-1.5 py-0.5 font-mono text-[10.5px] text-dim"
                          >
                            {ref}
                          </span>
                        ))}
                      </div>
                    </section>
                  )}

                  {/* retire / reopen, kept at the bottom and separate */}
                  {detail.source === "register" && (
                    <div className="mt-5 border-t border-line pt-3">
                      {detail.status !== "retired" ? (
                        <>
                          <button
                            type="button"
                            onClick={() => void retire()}
                            disabled={busy}
                            className="btn btn-danger"
                          >
                            {t("pol.retire")}
                          </button>
                          <p className="mt-1.5 text-[11px] leading-relaxed text-mute">
                            {t("pol.retire.hint")}
                          </p>
                        </>
                      ) : (
                        <button
                          type="button"
                          onClick={() => void setStatus("draft")}
                          disabled={busy}
                          className="btn btn-ghost"
                        >
                          {t("pol.reopen")}
                        </button>
                      )}
                    </div>
                  )}
                </>
              )}
          </>
        )}
      </Drawer>
    </AppShell>
  );
}
