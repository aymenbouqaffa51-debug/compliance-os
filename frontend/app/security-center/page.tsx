"use client";

/**
 * Security & Access Control Center.
 *
 * WHAT THIS PAGE IS FOR
 * Four questions a security lead has to be able to answer on demand, and one
 * screen that answers all four from the database: who can act in this workspace
 * (Team & Access), how they prove it is them (Two-Factor & Sessions), what
 * machine credentials exist (API Keys), and what changed and when (Audit Trail).
 *
 * NO NUMBER ON THIS PAGE IS INVENTED
 * Every row, count, badge and hash comes from `/api/security-center/*` on
 * mount. There is no fixture array, no placeholder metric and no timer that
 * pretends to load: a value the server has not returned yet renders as an
 * explicit pending state, and a request that fails renders the failure with a
 * retry that re-issues THAT request. A zero would be a lie in both cases — "no
 * members" and "we did not ask" are different facts.
 *
 * THE ONE-TIME SECRETS
 * Three things on this page exist in exactly one response and can never be read
 * back: an invitation token, the TOTP recovery codes, and a raw `ks_live_…` API
 * key. Each lives in component state only, is shown with a warning that says so,
 * and is CLEARED when its panel closes — so re-opening the dialog starts a fresh
 * flow instead of re-displaying a stale secret that looks retrievable.
 *
 * WHAT IS ADMIN-ONLY, AND HOW THAT IS HANDLED
 * Member management, the workspace MFA policy, key revocation and the audit
 * export are admin surfaces server-side. Rather than hiding those sections (an
 * auditor needs to know they exist) the page renders them with the reason
 * stated, and a 403 that arrives anyway maps to the same sentence instead of a
 * raw status code. Read-only is a state, not a missing feature.
 *
 * DESIGN
 * Layered neutral surfaces, 1px hairlines, one accent, semantic status pills,
 * tabular figures on every count and timestamp, 11px tracked headers — the same
 * vocabulary as the rest of the registers, borrowed from the shared primitives
 * (`Table`, `StatusBadge`, `Metric`, `Empty`, `Toast`, `SlideOver`, `Modal`)
 * rather than re-implemented here.
 */

import {
  cloneElement,
  isValidElement,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { Metric } from "@/components/ui/Metric";
import { Modal } from "@/components/ui/Drawer";
import { SlideOver } from "@/components/ui/SlideOver";
import {
  StatusBadge,
  Table,
  TableEmpty,
  Td,
  Th,
  THead,
  Tr,
} from "@/components/ui/DataTable";
import { useToast } from "@/components/ui/Toast";
import { useI18n } from "@/lib/locale";
import type { MessageKey } from "@/lib/i18n";
import {
  apiClient,
  ApiError,
  download,
  securityAuditQueryString,
  securityCenterApi,
  type SecurityApiKey,
  type SecurityApiKeyCreated,
  type SecurityAuditPage,
  type SecurityAuditVerification,
  type SecurityAuditWindow,
  type SecurityInvite,
  type SecurityMember,
  type SecurityMfaEnrollment,
  type SecurityMfaStatus,
  type SecuritySession,
} from "@/lib/api";
import {
  IconAlert,
  IconCheck,
  IconCheckCircle,
  IconClock,
  IconCopy,
  IconFingerprint,
  IconHash,
  IconKey,
  IconLock,
  IconPlus,
  IconRefresh,
  IconSearch,
  IconShield,
  IconTerminal,
  IconUserPlus,
  IconUsers,
} from "@/components/ui/Icons";

/* ──────────────────────────────────────────────────────────── vocabulary (data) */

/**
 * The four workspace roles, in descending authority.
 *
 * The VALUES are the API enum and are never translated — they are what the PATCH
 * body must carry. The label a person reads comes from `shell.role.*` in
 * `core.ts`, which already names these four roles in both languages; this page
 * does not introduce a second spelling of "Admin".
 */
const ROLES = ["admin", "compliance_manager", "auditor", "employee"] as const;

const ROLE_LABEL: Record<string, MessageKey> = {
  admin: "shell.role.admin",
  compliance_manager: "shell.role.compliance_manager",
  auditor: "shell.role.auditor",
  employee: "shell.role.employee",
};

/**
 * The three API-key scopes the backend accepts.
 *
 * `label` and `hint` are copy; `value` is the string that goes into the request
 * body and into the `scopes[]` column, so it is rendered verbatim as a chip and
 * translated only in the checkbox list.
 */
const KEY_SCOPES: { value: string; label: MessageKey; hint: MessageKey }[] = [
  { value: "read:posture", label: "sc.keys.scope.read", hint: "sc.keys.scope.readHint" },
  { value: "write:evidence", label: "sc.keys.scope.write", hint: "sc.keys.scope.writeHint" },
  { value: "ci:ingest", label: "sc.keys.scope.ci", hint: "sc.keys.scope.ciHint" },
];

/** One audit page. 25 rows is what fills a laptop viewport without scrolling. */
const AUDIT_LIMIT = 25;

/** Loose on purpose: the server validates; this only spares a round trip. */
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

type TabKey = "team" | "mfa" | "keys" | "audit";

const TABS: {
  key: TabKey;
  label: MessageKey;
  Icon: React.ComponentType<{ className?: string; size?: number }>;
}[] = [
  { key: "team", label: "sc.tab.team", Icon: IconUsers },
  { key: "mfa", label: "sc.tab.mfa", Icon: IconShield },
  { key: "keys", label: "sc.tab.keys", Icon: IconKey },
  { key: "audit", label: "sc.tab.audit", Icon: IconHash },
];

const TAB_ORDER: TabKey[] = ["team", "mfa", "keys", "audit"];

/* ─────────────────────────────────────────────────────────────── utilities */

/**
 * A message a human can act on.
 *
 * A 403 is not "the request failed" — it is "your role cannot do this", and the
 * difference decides whether the reader retries or asks an admin. Everything
 * else keeps the server's own detail, which is more specific than anything this
 * page could invent for it.
 */
function failureMessage(error: unknown, forbidden: string, fallback?: string): string {
  if (error instanceof ApiError) {
    /* 403 first: the server's generic "Forbidden" is less useful than the
       translated sentence that tells the reader to ask an admin. */
    if (error.status === 403) return forbidden;
    return error.message || fallback || `HTTP ${error.status}`;
  }
  if (error instanceof Error && error.message) return error.message;
  return fallback ?? String(error);
}

/** `Browser · OS` from a User-Agent, for a dense device column. */
function deviceLabel(userAgent: string, fallback: string): string {
  const ua = (userAgent || "").trim();
  if (!ua) return fallback;
  const os = /Windows/i.test(ua)
    ? "Windows"
    : /Macintosh|Mac OS X/i.test(ua)
      ? "macOS"
      : /Android/i.test(ua)
        ? "Android"
        : /iPhone|iPad|iOS/i.test(ua)
          ? "iOS"
          : /Linux/i.test(ua)
            ? "Linux"
            : "";
  const browser = /Edg\//i.test(ua)
    ? "Edge"
    : /Firefox\//i.test(ua)
      ? "Firefox"
      : /Chrome\//i.test(ua)
        ? "Chrome"
        : /Safari\//i.test(ua)
          ? "Safari"
          : /curl\//i.test(ua)
            ? "curl"
            : /python/i.test(ua)
              ? "Python"
              : "";
  const label = [browser, os].filter(Boolean).join(" · ");
  return label || ua.slice(0, 48);
}

/** Pretty-print an audit payload whatever shape the server stored. */
function prettyPayload(detail: unknown): string {
  if (detail === null || detail === undefined) return "";
  if (typeof detail === "string") {
    const text = detail.trim();
    if (!text) return "";
    try {
      return JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      return text;
    }
  }
  try {
    return JSON.stringify(detail, null, 2);
  } catch {
    return String(detail);
  }
}

/** Shorten a digest for a table cell; the whole value belongs in the inspector. */
function shortHash(hash: string): string {
  if (!hash) return "—";
  return hash.length > 16 ? `${hash.slice(0, 12)}…` : hash;
}

/** Split a one-identifier-per-line textarea back into a clean string array. */
function parseList(value: string): string[] {
  const seen = new Set<string>();
  for (const raw of value.split(/[\n,;]+/)) {
    const item = raw.trim();
    if (item) seen.add(item);
  }
  return Array.from(seen);
}

/* ═══════════════════════════════════════════════════════════════ the page */

export default function SecurityCenterPage() {
  const { t, n } = useI18n();

  const [tab, setTab] = useState<TabKey>("team");
  const tabRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  /*
   * The active tab is mirrored into `?tab=`, so a link to "the audit trail" or a
   * notification pointing at the two-factor tab lands on that tab instead of the
   * first one. It is read once on mount (a URL is an entry point, not a
   * controlled input) and then kept in step with `replaceState`, which updates
   * the address bar without adding a history entry per tab click — a back button
   * that walks backwards through tabs before leaving the page is not what a
   * reader means by "back".
   */
  useEffect(() => {
    const requested = new URLSearchParams(window.location.search).get("tab");
    const match = TAB_ORDER.find((key) => key === requested);
    if (match) setTab(match);
  }, []);

  const selectTab = useCallback((key: TabKey) => {
    setTab(key);
    const url = new URL(window.location.href);
    url.searchParams.set("tab", key);
    window.history.replaceState(null, "", url.toString());
  }, []);

  /*
   * Identity first: it decides which sections may be WRITTEN, and it marks the
   * caller's own row in the members table. A failure here is not fatal — every
   * section still loads; the page simply offers no writes, which is the safe
   * default.
   */
  const [me, setMe] = useState<{ id: string; email: string; role: string } | null>(null);

  const [members, setMembers] = useState<SecurityMember[]>([]);
  const [membersLoading, setMembersLoading] = useState(true);
  const [membersError, setMembersError] = useState("");

  const [mfa, setMfa] = useState<SecurityMfaStatus | null>(null);
  const [mfaLoading, setMfaLoading] = useState(true);
  const [mfaError, setMfaError] = useState("");

  const [sessions, setSessions] = useState<SecuritySession[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(true);
  const [sessionsError, setSessionsError] = useState("");

  const [keys, setKeys] = useState<SecurityApiKey[]>([]);
  const [keysLoading, setKeysLoading] = useState(true);
  const [keysError, setKeysError] = useState("");

  const [refreshing, setRefreshing] = useState(false);

  const forbidden = t("sc.forbidden");
  const isAdmin = !!me && ["platform_admin", "client_admin"].includes(me.role);

  /* ── the four loaders ──────────────────────────────────────────────────── */

  const loadMembers = useCallback(async () => {
    setMembersLoading(true);
    setMembersError("");
    try {
      setMembers(await securityCenterApi.members());
    } catch (e) {
      setMembers([]);
      setMembersError(failureMessage(e, forbidden));
    } finally {
      setMembersLoading(false);
    }
  }, [forbidden]);

  const loadMfa = useCallback(async () => {
    setMfaLoading(true);
    setMfaError("");
    try {
      setMfa(await securityCenterApi.mfaStatus());
    } catch (e) {
      setMfa(null);
      setMfaError(failureMessage(e, forbidden));
    } finally {
      setMfaLoading(false);
    }
  }, [forbidden]);

  const loadSessions = useCallback(async () => {
    setSessionsLoading(true);
    setSessionsError("");
    try {
      setSessions(await securityCenterApi.sessions());
    } catch (e) {
      setSessions([]);
      setSessionsError(failureMessage(e, forbidden));
    } finally {
      setSessionsLoading(false);
    }
  }, [forbidden]);

  const loadKeys = useCallback(async () => {
    setKeysLoading(true);
    setKeysError("");
    try {
      setKeys(await securityCenterApi.apiKeys());
    } catch (e) {
      setKeys([]);
      setKeysError(failureMessage(e, forbidden));
    } finally {
      setKeysLoading(false);
    }
  }, [forbidden]);

  const loadAll = useCallback(async () => {
    setRefreshing(true);
    /*
     * `allSettled`, not `all`: four independent endpoints. One 403 on an admin
     * surface must not blank the two personal ones, and every section carries
     * its own error, so a partial answer is rendered as exactly that.
     */
    await Promise.allSettled([loadMembers(), loadMfa(), loadSessions(), loadKeys()]);
    setRefreshing(false);
  }, [loadMembers, loadMfa, loadSessions, loadKeys]);

  useEffect(() => {
    let current = true;
    apiClient
      .me()
      .then((profile) => {
        if (current) setMe({ id: profile.id, email: profile.email, role: profile.role });
      })
      .catch(() => {
        if (current) setMe(null);
      });
    void loadAll();
    return () => {
      current = false;
    };
    // The identity probe and the four loaders run once per mount; `loadAll` is
    // stable because every loader it calls is memoised on `forbidden` only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /* ── derived KPI facts, all from already-loaded rows ───────────────────── */

  const kpi = useMemo(() => {
    const active = members.filter((m) => m.is_active).length;
    const enrolled = members.filter((m) => m.totp_enabled).length;
    const activeKeys = keys.filter((k) => k.active).length;
    return {
      membersTotal: members.length,
      active,
      suspended: members.length - active,
      enrolled,
      /** The workspace enforcement denominator, counted from real rows. */
      withoutMfa: members.length - enrolled,
      liveSessions: sessions.filter((s) => !s.revoked_at).length,
      activeKeys,
      revokedKeys: keys.length - activeKeys,
    };
  }, [members, sessions, keys]);

  const mfaPct = kpi.membersTotal > 0 ? Math.round((kpi.enrolled / kpi.membersTotal) * 100) : 0;

  /* ── tab keyboard navigation: the ARIA tabs pattern, not a button row ──── */

  function onTabKeyDown(event: React.KeyboardEvent<HTMLDivElement>) {
    const index = TAB_ORDER.indexOf(tab);
    let next = -1;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") next = (index + 1) % TAB_ORDER.length;
    else if (event.key === "ArrowLeft" || event.key === "ArrowUp")
      next = (index - 1 + TAB_ORDER.length) % TAB_ORDER.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = TAB_ORDER.length - 1;
    if (next < 0) return;
    event.preventDefault();
    const key = TAB_ORDER[next];
    selectTab(key);
    tabRefs.current[key]?.focus();
  }

  const pending = t("sc.kpi.pending");

  /** Shared by the three one-time-secret panels; a copy failure must not throw. */
  const copy = useCallback(
    (value: string) => {
      void navigator.clipboard?.writeText(value).catch(() => {
        /* The value stays select-all in the panel, so a refused clipboard is
           recoverable by hand rather than a dead end. */
      });
    },
    [],
  );

  return (
    <AppShell>
      <div className="shell py-7">
        {/* ── header ─────────────────────────────────────────────────────── */}
        <header className="mb-5 flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <p className="eyebrow">{t("sc.eyebrow")}</p>
            <h1 className="h1 mt-1.5">{t("sc.title")}</h1>
            <p className="mt-2 max-w-2xl text-[13px] leading-relaxed text-dim">{t("sc.lead")}</p>
          </div>
          <button
            type="button"
            onClick={() => void loadAll()}
            className="btn btn-ghost"
            disabled={refreshing}
            aria-busy={refreshing}
          >
            <IconRefresh size={14} />
            <span>{t("common.refresh")}</span>
          </button>
        </header>

        {me && !isAdmin && (
          <p
            className="mb-4 flex items-start gap-2 rounded-[10px] border border-line bg-tint-3 px-3.5 py-2.5 text-[12px] leading-relaxed text-dim"
            role="note"
          >
            <IconLock size={13} />
            <span>{t("sc.readOnlyNotice")}</span>
          </p>
        )}

        {/* ── KPI strip: four counts, each derived from the rows below ───── */}
        <div className="mb-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <Metric
            label={t("sc.kpi.members")}
            value={membersLoading ? pending : n(kpi.membersTotal)}
            tone="neutral"
            icon={<IconUsers size={14} />}
            hint={
              membersLoading
                ? undefined
                : t("sc.kpi.membersHint", {
                    active: n(kpi.active),
                    suspended: n(kpi.suspended),
                  })
            }
          />
          <Metric
            label={t("sc.kpi.mfa")}
            value={mfaLoading || membersLoading ? pending : `${n(mfaPct)}%`}
            tone={mfaLoading || membersLoading ? "neutral" : mfaPct === 100 ? "ok" : "warn"}
            icon={<IconFingerprint size={14} />}
            hint={
              mfaLoading || membersLoading || mfaError
                ? undefined
                : `${t("sc.kpi.mfaHint", {
                    enrolled: n(kpi.enrolled),
                    total: n(kpi.membersTotal),
                  })} · ${mfa?.enforce_mfa ? t("sc.kpi.mfaPolicyOn") : t("sc.kpi.mfaPolicyOff")}`
            }
          />
          <Metric
            label={t("sc.kpi.sessions")}
            value={sessionsLoading ? pending : n(kpi.liveSessions)}
            tone="info"
            icon={<IconTerminal size={14} />}
            hint={
              sessionsLoading
                ? undefined
                : t("sc.kpi.sessionsHint", { count: n(kpi.liveSessions) })
            }
          />
          <Metric
            label={t("sc.kpi.keys")}
            value={keysLoading ? pending : n(kpi.activeKeys)}
            tone={keysError ? "warn" : "neutral"}
            icon={<IconKey size={14} />}
            hint={keysLoading ? undefined : t("sc.kpi.keysHint", { count: n(kpi.revokedKeys) })}
          />
        </div>

        {/* ── tabs ───────────────────────────────────────────────────────── */}
        <div
          role="tablist"
          aria-label={t("sc.tabsAria")}
          aria-orientation="horizontal"
          onKeyDown={onTabKeyDown}
          className="-mx-1 mb-4 flex gap-1 overflow-x-auto px-1 pb-1 scrollbar-thin"
        >
          {TABS.map(({ key, label, Icon }) => {
            const selected = tab === key;
            const count =
              key === "team"
                ? membersLoading
                  ? null
                  : kpi.membersTotal
                : key === "keys"
                  ? keysLoading
                    ? null
                    : keys.length
                  : key === "mfa"
                    ? sessionsLoading
                      ? null
                      : kpi.liveSessions
                    : null;
            return (
              <button
                key={key}
                ref={(el) => {
                  tabRefs.current[key] = el;
                }}
                type="button"
                role="tab"
                id={`sc-tab-${key}`}
                aria-selected={selected}
                aria-controls={`sc-panel-${key}`}
                tabIndex={selected ? 0 : -1}
                onClick={() => selectTab(key)}
                className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-3 py-1.5 text-[12px] transition focus-visible:ring-2 focus-visible:ring-[var(--accent-lit)] ${
                  selected
                    ? "border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text)]"
                    : "border-line text-dim hover:border-[var(--accent-border)] hover:text-[var(--text)]"
                }`}
              >
                <Icon size={13} />
                <span>{t(label)}</span>
                {count !== null && (
                  <span className="tabular-nums text-[11px] text-mute">{n(count)}</span>
                )}
              </button>
            );
          })}
        </div>

        {/* ── panels ─────────────────────────────────────────────────────── */}
        {TAB_ORDER.map((key) => (
          <div
            key={key}
            role="tabpanel"
            id={`sc-panel-${key}`}
            aria-labelledby={`sc-tab-${key}`}
            hidden={tab !== key}
            tabIndex={0}
            className="outline-none"
          >
            {key === "team" && (
              <TeamTab
                isAdmin={isAdmin}
                meId={me?.id ?? ""}
                members={members}
                loading={membersLoading}
                error={membersError}
                onReload={loadMembers}
                onMembersChanged={loadMembers}
                onMfaMaybeChanged={loadMfa}
                onCopy={copy}
              />
            )}

            {key === "mfa" && (
              <MfaTab
                isAdmin={isAdmin}
                status={mfa}
                membersWithoutMfa={kpi.withoutMfa}
                membersLoading={membersLoading}
                membersError={membersError}
                membersCount={kpi.membersTotal}
                loading={mfaLoading}
                error={mfaError}
                onReload={loadMfa}
                onPersonalChange={async () => {
                  await Promise.allSettled([loadMfa(), loadMembers()]);
                }}
                sessions={sessions}
                sessionsLoading={sessionsLoading}
                sessionsError={sessionsError}
                onReloadSessions={loadSessions}
              />
            )}

            {key === "keys" && (
              <KeysTab
                isAdmin={isAdmin}
                keys={keys}
                loading={keysLoading}
                error={keysError}
                onReload={loadKeys}
                onCopy={copy}
              />
            )}

            {key === "audit" && (
              <AuditTab isAdmin={isAdmin} active={tab === "audit"} onCopy={copy} />
            )}
          </div>
        ))}
      </div>
    </AppShell>
  );
}

/* ═════════════════════════════════════════════ shared presentational pieces */

/** Shimmer rows, so a loading table keeps the height of the table it replaces. */
function SkeletonRows({ colSpan, rows = 4 }: { colSpan: number; rows?: number }) {
  return (
    <>
      {Array.from({ length: rows }).map((_, index) => (
        <tr key={index} aria-hidden="true">
          <td colSpan={colSpan} className="py-2.5 ps-4 pe-3">
            <span
              className="shimmer block h-3 rounded-full"
              style={{ width: `${72 - index * 8}%` }}
            />
          </td>
        </tr>
      ))}
    </>
  );
}

/** A loading placeholder for a card body that is not a table. */
function SkeletonBlock({ lines = 3 }: { lines?: number }) {
  return (
    <div className="space-y-2" aria-hidden="true">
      {Array.from({ length: lines }).map((_, index) => (
        <span
          key={index}
          className="shimmer block h-3 rounded-full"
          style={{ width: `${64 - index * 9}%` }}
        />
      ))}
    </div>
  );
}

/**
 * A failed section: what could not be loaded, why, and one button that re-issues
 * exactly that request. The detail is the server's own message, translated only
 * when it was a 403.
 */
function SectionError({
  title,
  error,
  onRetry,
}: {
  title: string;
  error: string;
  onRetry: () => void;
}) {
  const { t } = useI18n();
  return (
    <div className="card border-bad-soft" role="alert">
      <div className="flex items-start gap-2.5">
        <span className="mt-0.5 shrink-0 text-[var(--bad)]" aria-hidden="true">
          <IconAlert size={14} />
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-[13px] font-medium text-[var(--text)]">{title}</p>
          <p className="mt-1 break-words text-[12px] leading-relaxed text-dim">{error}</p>
          <button type="button" onClick={onRetry} className="btn btn-ghost mt-2.5">
            <IconRefresh size={13} />
            <span>{t("common.retry")}</span>
          </button>
        </div>
      </div>
    </div>
  );
}

/**
 * A one-time secret: monospace, selectable, with a copy control and the warning
 * that turns "shown once" into something the reader has been told rather than
 * something they discover later.
 */
function OneTimeSecret({
  label,
  ariaLabel,
  value,
  warning,
  onCopy,
}: {
  label: string;
  ariaLabel: string;
  value: string;
  warning: string;
  onCopy: (value: string) => void;
}) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 2000);
    return () => window.clearTimeout(timer);
  }, [copied]);

  return (
    <div className="mt-3">
      <p className="label">{label}</p>
      <div className="flex items-stretch gap-2">
        <code
          aria-label={ariaLabel}
          className="min-w-0 flex-1 select-all overflow-x-auto whitespace-pre-wrap break-all rounded-[9px] border border-line bg-[var(--bg-soft)] px-3 py-2 font-mono text-[12px] leading-relaxed text-[var(--text)] scrollbar-thin"
        >
          {value}
        </code>
        <button
          type="button"
          className="btn btn-ghost shrink-0 self-start"
          onClick={() => {
            onCopy(value);
            setCopied(true);
          }}
          aria-label={copied ? t("common.copied") : t("common.copy")}
        >
          {copied ? <IconCheck size={13} /> : <IconCopy size={13} />}
          <span>{copied ? t("common.copied") : t("common.copy")}</span>
        </button>
      </div>
      <p className="mt-2 flex items-start gap-1.5 text-[11.5px] leading-relaxed text-warn">
        <IconAlert size={12} />
        <span>{warning}</span>
      </p>
    </div>
  );
}

/** A labelled control: one `<label htmlFor>` per field, always. */
function Field({
  id,
  label,
  hint,
  error,
  children,
}: {
  id: string;
  label: string;
  hint?: string;
  error?: string;
  children: React.ReactNode;
}) {
  /*
   * The hint and the error both join `aria-describedby`, attached to the control
   * itself rather than left to each call site: a field that carries an
   * explanation and then gets a validation error must not LOSE the explanation,
   * because the correction usually depends on it ("one identifier per line" is
   * what makes "an empty list is allowed" make sense). Call sites therefore never
   * have to remember to wire `aria-describedby` by hand.
   */
  const describedBy =
    [hint ? `${id}-hint` : null, error ? `${id}-error` : null].filter(Boolean).join(" ") ||
    undefined;

  const control =
    describedBy && isValidElement(children)
      ? cloneElement(children as React.ReactElement<{ "aria-describedby"?: string }>, {
          "aria-describedby": describedBy,
        })
      : children;

  return (
    <div>
      <label className="label" htmlFor={id}>
        {label}
      </label>
      {control}
      {hint && (
        <p id={`${id}-hint`} className="mt-1 text-[11px] leading-relaxed text-mute">
          {hint}
        </p>
      )}
      {error && (
        <p id={`${id}-error`} role="alert" className="mt-1 text-[11px] text-bad">
          {error}
        </p>
      )}
    </div>
  );
}

/** The role pill. The value rides along as the discoverable datum. */
function RoleBadge({ role }: { role: string }) {
  const { t } = useI18n();
  const key = ROLE_LABEL[role];
  return (
    <StatusBadge
      value={role}
      label={key ? t(key) : role.replace(/_/g, " ")}
      tone={role === "admin" ? "info" : role === "auditor" ? "neutral" : "muted"}
    />
  );
}

/* ══════════════════════════════════════════════ TAB 1 — team & RBAC */

/**
 * The member register.
 *
 * A row carries the four facts an access review needs in one line — who, which
 * role, whether the second factor is on, and whether the account can still sign
 * in — plus the scopes, which are the reason a workspace needs granular RBAC at
 * all. Actions are per-row because they act on that row: the role select writes
 * on change (a select plus a Save button for one field is two clicks for one
 * decision), while the destructive ones confirm.
 */
function TeamTab({
  isAdmin,
  meId,
  members,
  loading,
  error,
  onReload,
  onMembersChanged,
  onMfaMaybeChanged,
  onCopy,
}: {
  isAdmin: boolean;
  meId: string;
  members: SecurityMember[];
  loading: boolean;
  error: string;
  onReload: () => Promise<void>;
  onMembersChanged: () => Promise<void>;
  onMfaMaybeChanged: () => Promise<void>;
  onCopy: (value: string) => void;
}) {
  const { t, n, d } = useI18n();
  const toast = useToast();

  /** Which row has a request in flight, so only that row reports `aria-busy`. */
  const [busyId, setBusyId] = useState("");

  const [inviteOpen, setInviteOpen] = useState(false);
  const [inviteEmail, setInviteEmail] = useState("");
  /** When set, the dialog is reissuing an existing invitation instead. */
  const [resendFor, setResendFor] = useState<SecurityMember | null>(null);
  const [inviteRole, setInviteRole] = useState<string>("employee");
  const [inviteBusy, setInviteBusy] = useState(false);
  const [inviteError, setInviteError] = useState("");
  const [emailError, setEmailError] = useState("");
  /** The one-time token. Cleared on close, so it can never look retrievable. */
  const [invite, setInvite] = useState<SecurityInvite | null>(null);

  const emailFieldId = useId();
  const roleFieldId = useId();

  const [scopeMember, setScopeMember] = useState<SecurityMember | null>(null);

  const invitedLabel = invite?.email ?? "";

  function openInvite(member?: SecurityMember) {
    setInvite(null);
    setInviteError("");
    setEmailError("");
    if (member) {
      setResendFor(member);
      setInviteEmail(member.email);
      setInviteRole(member.role);
    } else {
      setResendFor(null);
      setInviteEmail("");
      setInviteRole("employee");
    }
    setInviteOpen(true);
  }

  function closeInvite() {
    setInviteOpen(false);
    /* The token is a one-time secret: dropping it here is what makes the
       "shown once" warning true rather than a claim in the copy. */
    setInvite(null);
    setResendFor(null);
    setInviteEmail("");
    setInviteError("");
    setEmailError("");
  }

  async function submitInvite() {
    setInviteError("");
    setEmailError("");
    const email = inviteEmail.trim();
    if (!EMAIL_RE.test(email)) {
      setEmailError(t("sc.invite.invalidEmail"));
      return;
    }
    setInviteBusy(true);
    try {
      const result = await securityCenterApi.inviteMember(email, inviteRole);
      setInvite(result);
      toast.success(
        resendFor
          ? t("sc.invite.reissued", { email: result.email })
          : t("sc.invite.created", { email: result.email }),
      );
      await onMembersChanged();
      await onMfaMaybeChanged();
    } catch (e) {
      setInviteError(failureMessage(e, t("sc.forbidden"), t("sc.invite.failed")));
    } finally {
      setInviteBusy(false);
    }
  }

  async function changeRole(member: SecurityMember, role: string) {
    if (role === member.role) return;
    setBusyId(member.user_id);
    try {
      await securityCenterApi.patchMember(member.user_id, { role });
      toast.success(t("sc.team.roleChanged", { email: member.email }));
      await onMembersChanged();
    } catch (e) {
      toast.error(t("sc.team.roleError"), failureMessage(e, t("sc.forbidden")));
    } finally {
      setBusyId("");
    }
  }

  async function toggleActive(member: SecurityMember) {
    setBusyId(member.user_id);
    try {
      if (member.is_active) await securityCenterApi.suspendMember(member.user_id);
      else await securityCenterApi.reactivateMember(member.user_id);
      toast.success(
        member.is_active
          ? t("sc.team.suspended", { email: member.email })
          : t("sc.team.reactivated", { email: member.email }),
      );
      await onMembersChanged();
    } catch (e) {
      toast.error(
        member.is_active ? t("sc.team.suspendError") : t("sc.team.reactivateError"),
        failureMessage(e, t("sc.forbidden")),
      );
    } finally {
      setBusyId("");
    }
  }

  const COLS = 7;

  return (
    <section aria-labelledby="sc-team-title">
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id="sc-team-title" className="h2">
            {t("sc.tab.team")}
          </h2>
          <p className="mt-1 max-w-2xl text-[12px] leading-relaxed text-dim">
            {t("sc.team.lead")}
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => openInvite()}
          disabled={!isAdmin}
          title={isAdmin ? undefined : t("sc.readOnlyNotice")}
        >
          <IconUserPlus size={14} />
          <span>{t("sc.team.invite")}</span>
        </button>
      </div>

      {error ? (
        <SectionError
          title={t("sc.sectionUnavailable")}
          error={error}
          onRetry={() => void onReload()}
        />
      ) : (
        <Table label={t("sc.tab.team")} minWidth="980px">
          <THead>
            <Tr>
              <Th edge="start">{t("sc.team.colMember")}</Th>
              <Th>{t("sc.team.colRole")}</Th>
              <Th>{t("sc.team.colMfa")}</Th>
              <Th>{t("sc.team.colStatus")}</Th>
              <Th align="end">{t("sc.team.colAssignments")}</Th>
              <Th>{t("sc.team.colLastLogin")}</Th>
              <Th edge="end" align="end">
                {t("common.actions")}
              </Th>
            </Tr>
          </THead>
          <tbody>
            {loading ? (
              <SkeletonRows colSpan={COLS} rows={5} />
            ) : members.length === 0 ? (
              <TableEmpty colSpan={COLS}>
                <Empty
                  compact
                  icon={<IconUsers size={18} />}
                  title={t("sc.team.emptyTitle")}
                  body={t("sc.team.emptyBody")}
                  action={
                    isAdmin ? (
                      <button type="button" className="btn btn-primary" onClick={() => openInvite()}>
                        <IconUserPlus size={13} />
                        <span>{t("sc.team.emptyAction")}</span>
                      </button>
                    ) : undefined
                  }
                />
              </TableEmpty>
            ) : (
              members.map((member) => {
                const self = member.user_id === meId;
                const scopes =
                  member.assigned_controls.length +
                  member.assigned_policies.length +
                  member.assigned_tasks.length;
                const busy = busyId === member.user_id;
                return (
                  <Tr key={member.user_id} className={member.is_active ? "" : "opacity-70"}>
                    <Td edge="start">
                      <div className="min-w-0">
                        <span className="block truncate text-[13px] text-[var(--text)]">
                          {member.email}
                        </span>
                        <span className="mt-0.5 flex flex-wrap items-center gap-1.5">
                          {self && (
                            <span className="pill border-line bg-tint-3 text-[10px] text-mute">
                              {t("sc.team.you")}
                            </span>
                          )}
                          <span className="text-[11px] tabular-nums text-mute">
                            {t("sc.team.memberSince", { date: d(member.created_at) })}
                          </span>
                        </span>
                      </div>
                    </Td>

                    <Td>
                      {isAdmin && !self ? (
                        <select
                          className="input h-8 w-[160px] py-1 text-[12px]"
                          value={member.role}
                          aria-label={t("sc.team.roleAria", { email: member.email })}
                          disabled={busy}
                          onChange={(e) => void changeRole(member, e.target.value)}
                        >
                          {ROLES.map((role) => (
                            <option key={role} value={role}>
                              {t(ROLE_LABEL[role])}
                            </option>
                          ))}
                          {/* A role the build does not know is still shown, so a
                              newer server enum is visible rather than silently
                              rewritten to the first option. */}
                          {!ROLES.includes(member.role as (typeof ROLES)[number]) && (
                            <option value={member.role}>{member.role.replace(/_/g, " ")}</option>
                          )}
                        </select>
                      ) : (
                        <RoleBadge role={member.role} />
                      )}
                    </Td>

                    <Td>
                      <StatusBadge
                        value={member.totp_enabled ? "enrolled" : "not_enrolled"}
                        label={member.totp_enabled ? t("sc.team.mfaOn") : t("sc.team.mfaOff")}
                        tone={member.totp_enabled ? "ok" : "warn"}
                        dot
                      />
                    </Td>

                    <Td>
                      <StatusBadge
                        value={member.is_active ? "active" : "suspended"}
                        label={
                          member.is_active ? t("sc.team.stateActive") : t("sc.team.stateSuspended")
                        }
                        tone={member.is_active ? "ok" : "muted"}
                      />
                    </Td>

                    <Td align="end">
                      <span className="tabular-nums text-[12px] text-dim">
                        {scopes > 0 ? t("sc.team.scopesCount", { count: n(scopes) }) : t("sc.team.scopesNone")}
                      </span>
                      <span className="mt-0.5 block text-[10.5px] tabular-nums text-mute">
                        {t("sc.scopes.summary", {
                          controls: n(member.assigned_controls.length),
                          policies: n(member.assigned_policies.length),
                          tasks: n(member.assigned_tasks.length),
                        })}
                      </span>
                    </Td>

                    <Td>
                      <span className="tabular-nums text-[12px] text-dim">
                        {member.last_login_at ? d(member.last_login_at) : t("sc.team.neverSignedIn")}
                      </span>
                    </Td>

                    <Td edge="end" align="end">
                      <div className="flex flex-wrap items-center justify-end gap-1">
                        <button
                          type="button"
                          className="btn btn-ghost px-2 py-1 text-[11.5px]"
                          onClick={() => setScopeMember(member)}
                          disabled={!isAdmin}
                          aria-label={t("sc.team.editScopesAria", { email: member.email })}
                        >
                          {t("sc.team.editScopes")}
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost px-2 py-1 text-[11.5px]"
                          onClick={() => openInvite(member)}
                          disabled={!isAdmin}
                          aria-label={t("sc.team.resendAria", { email: member.email })}
                        >
                          {t("sc.team.resend")}
                        </button>
                        <button
                          type="button"
                          className={`${member.is_active ? "btn btn-danger" : "btn btn-ghost"} px-2 py-1 text-[11.5px]`}
                          onClick={() => void toggleActive(member)}
                          disabled={!isAdmin || self || busy}
                          aria-busy={busy}
                        >
                          {member.is_active ? t("sc.team.suspend") : t("sc.team.reactivate")}
                        </button>
                      </div>
                    </Td>
                  </Tr>
                );
              })
            )}
          </tbody>
        </Table>
      )}

      {/* ── invite / reissue dialog ──────────────────────────────────────── */}
      <Modal
        open={inviteOpen}
        onClose={closeInvite}
        title={resendFor ? t("sc.invite.resendTitle") : t("sc.invite.title")}
        width="540px"
        describedBy="sc-invite-lead"
        footer={
          invite ? (
            <button type="button" className="btn btn-primary ms-auto" onClick={closeInvite}>
              {t("sc.invite.done")}
            </button>
          ) : (
            <>
              <button type="button" className="btn btn-ghost" onClick={closeInvite}>
                {t("common.cancel")}
              </button>
              <button
                type="button"
                className="btn btn-primary ms-auto"
                onClick={() => void submitInvite()}
                disabled={inviteBusy}
                aria-busy={inviteBusy}
              >
                {inviteBusy
                  ? t("sc.invite.sending")
                  : resendFor
                    ? t("sc.invite.submitResend")
                    : t("sc.invite.submit")}
              </button>
            </>
          )
        }
      >
        <p id="sc-invite-lead" className="text-[12px] leading-relaxed text-dim">
          {resendFor ? t("sc.invite.resendLead") : t("sc.invite.lead")}
        </p>

        {inviteError && (
          <p
            role="alert"
            className="mt-3 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2 text-[12px] leading-relaxed text-bad"
          >
            {inviteError}
          </p>
        )}

        {invite ? (
          <>
            <OneTimeSecret
              label={t("sc.invite.tokenTitle")}
              ariaLabel={t("sc.invite.tokenAria", { email: invitedLabel })}
              value={invite.invite_token}
              warning={t("sc.invite.tokenWarning")}
              onCopy={onCopy}
            />
            <dl className="mt-4 grid gap-2 border-t border-line pt-3 text-[12px] sm:grid-cols-2">
              <div>
                <dt className="label">{t("sc.invite.email")}</dt>
                <dd className="text-[var(--text)]">{invite.email}</dd>
              </div>
              <div>
                <dt className="label">{t("sc.invite.role")}</dt>
                <dd>
                  <RoleBadge role={invite.role} />
                </dd>
              </div>
            </dl>
          </>
        ) : (
          <form
            className="mt-4 space-y-3"
            noValidate
            onSubmit={(e) => {
              e.preventDefault();
              void submitInvite();
            }}
          >
            <Field
              id={emailFieldId}
              label={t("sc.invite.email")}
              error={emailError}
            >
              <input
                id={emailFieldId}
                type="email"
                inputMode="email"
                autoComplete="email"
                className="input"
                placeholder={t("sc.invite.emailPlaceholder")}
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                aria-invalid={emailError ? true : undefined}
                aria-describedby={emailError ? `${emailFieldId}-error` : undefined}
                readOnly={!!resendFor}
                required
              />
            </Field>

            <Field id={roleFieldId} label={t("sc.invite.role")} hint={t("sc.invite.roleHint")}>
              <select
                id={roleFieldId}
                className="input"
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value)}
              >
                {ROLES.map((role) => (
                  <option key={role} value={role}>
                    {t(ROLE_LABEL[role])}
                  </option>
                ))}
              </select>
            </Field>
          </form>
        )}
      </Modal>

      {/* ── scope editor (slide-over) ───────────────────────────────────── */}
      <ScopeEditor
        member={scopeMember}
        onClose={() => setScopeMember(null)}
        onSaved={onMembersChanged}
      />
    </section>
  );
}

/**
 * The scope editor, in the 520px slide-over.
 *
 * WHY A SLIDE-OVER AND NOT A DIALOG
 * The operator is editing one member's scopes while looking at the register: an
 * over-long denial, an auditor role, a suspended account next to it. A drawer
 * keeps that context on screen, and it is the same inspector the audit payload
 * uses, so the page has one detail pattern rather than two.
 *
 * THREE TEXTAREAS, NOT A PICKER
 * The API accepts identifier lists, and the identifiers live in three other
 * registers (controls, policies, evidence tasks). A picker would either duplicate
 * those registers here or silently narrow to whatever this build happened to
 * fetch; one identifier per line is honest about what is being stored and works
 * with a paste from a spreadsheet. `parseList` de-duplicates and drops blanks.
 */
function ScopeEditor({
  member,
  onClose,
  onSaved,
}: {
  member: SecurityMember | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const { t, n } = useI18n();
  const toast = useToast();

  const [controls, setControls] = useState("");
  const [policies, setPolicies] = useState("");
  const [tasks, setTasks] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const controlsId = useId();
  const policiesId = useId();
  const tasksId = useId();

  /*
   * Seed the fields from the member the panel was opened for. Keyed on the id so
   * opening a different row re-seeds; opening the SAME row again after a
   * cancelled edit also re-seeds, because the panel is unmounted while closed.
   */
  const memberId = member?.user_id ?? "";
  useEffect(() => {
    /*
     * Seeded from the member the panel was opened for, keyed on the ID rather
     * than the object: a background refresh of the members list hands over a new
     * object with the same identity, and re-seeding on that would silently
     * discard whatever the operator had typed.
     */
    const selected = member;
    if (!selected) return;
    setControls(selected.assigned_controls.join("\n"));
    setPolicies(selected.assigned_policies.join("\n"));
    setTasks(selected.assigned_tasks.join("\n"));
    setError("");
    setBusy(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [memberId]);

  const parsed = useMemo(
    () => ({
      controls: parseList(controls),
      policies: parseList(policies),
      tasks: parseList(tasks),
    }),
    [controls, policies, tasks],
  );

  async function save() {
    if (!member) return;
    setBusy(true);
    setError("");
    try {
      await securityCenterApi.patchMember(member.user_id, {
        assigned_controls: parsed.controls,
        assigned_policies: parsed.policies,
        assigned_tasks: parsed.tasks,
      });
      toast.success(t("sc.scopes.saved", { email: member.email }));
      await onSaved();
      onClose();
    } catch (e) {
      setError(failureMessage(e, t("sc.forbidden"), t("sc.scopes.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <SlideOver
      open={!!member}
      onClose={onClose}
      eyebrow={t("sc.scopes.eyebrow")}
      title={t("sc.scopes.title", { email: member?.email ?? "" })}
      description={t("sc.scopes.lead")}
      status={member ? <RoleBadge role={member.role} /> : undefined}
      footer={
        <>
          <button type="button" className="btn btn-ghost" onClick={onClose} disabled={busy}>
            {t("common.cancel")}
          </button>
          <button
            type="button"
            className="btn btn-primary ms-auto"
            onClick={() => void save()}
            disabled={busy}
            aria-busy={busy}
          >
            {busy ? t("sc.scopes.saving") : t("sc.scopes.save")}
          </button>
        </>
      }
    >
      {error && (
        <p
          role="alert"
          className="mb-3 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2 text-[12px] leading-relaxed text-bad"
        >
          {error}
        </p>
      )}

      <div className="space-y-4">
        <Field id={controlsId} label={t("sc.scopes.controls")} hint={t("sc.scopes.controlsHint")}>
          <textarea
            id={controlsId}
            className="input min-h-[92px] font-mono text-[12px]"
            value={controls}
            onChange={(e) => setControls(e.target.value)}
            rows={4}
            spellCheck={false}
          />
        </Field>

        <Field id={policiesId} label={t("sc.scopes.policies")} hint={t("sc.scopes.policiesHint")}>
          <textarea
            id={policiesId}
            className="input min-h-[92px] font-mono text-[12px]"
            value={policies}
            onChange={(e) => setPolicies(e.target.value)}
            rows={4}
            spellCheck={false}
          />
        </Field>

        <Field id={tasksId} label={t("sc.scopes.tasks")} hint={t("sc.scopes.tasksHint")}>
          <textarea
            id={tasksId}
            className="input min-h-[92px] font-mono text-[12px]"
            value={tasks}
            onChange={(e) => setTasks(e.target.value)}
            rows={4}
            spellCheck={false}
          />
        </Field>

        <p className="rounded-[9px] border border-line bg-tint-3 px-3 py-2 text-[11.5px] tabular-nums leading-relaxed text-dim">
          {t("sc.scopes.summary", {
            controls: n(parsed.controls.length),
            policies: n(parsed.policies.length),
            tasks: n(parsed.tasks.length),
          })}
        </p>
      </div>
    </SlideOver>
  );
}

/* ══════════════════════════════════════════ TAB 2 — two-factor & sessions */

/**
 * The caller's second factor, the workspace policy that mandates it, and the
 * session registry.
 *
 * THE ENROLMENT IS A THREE-STEP STATE MACHINE, NOT A FORM
 * `idle → armed (secret + URI shown) → verified (recovery codes shown once)`.
 * Splitting it lets the panel tell the truth at each point: before arming there
 * is no secret, after arming the secret is real but not yet in effect, and after
 * verification the recovery codes exist and will never be shown again. Collapsing
 * those into one form would tempt the page into saying "enabled" while the
 * server had only issued a secret.
 *
 * THE DISABLE FORM ASKS FOR BOTH FACTORS
 * A password alone would let a stolen password remove the second factor; a code
 * alone would let a stolen device remove the password's protection. The contract
 * asks for both, so the form does too — and it says which field is missing rather
 * than failing with a bare 422.
 */
function MfaTab({
  isAdmin,
  status,
  membersWithoutMfa,
  membersLoading,
  membersError,
  membersCount,
  loading,
  error,
  onReload,
  onPersonalChange,
  sessions,
  sessionsLoading,
  sessionsError,
  onReloadSessions,
}: {
  isAdmin: boolean;
  status: SecurityMfaStatus | null;
  /** Members with no second factor, counted from the member list. */
  membersWithoutMfa: number;
  /** Whether the member list is still in flight / failed / how many it found. */
  membersLoading: boolean;
  membersError: string;
  membersCount: number;
  loading: boolean;
  error: string;
  onReload: () => Promise<void>;
  onPersonalChange: () => Promise<void>;
  sessions: SecuritySession[];
  sessionsLoading: boolean;
  sessionsError: string;
  onReloadSessions: () => Promise<void>;
}) {
  const { t, n, d } = useI18n();
  const toast = useToast();

  /* ── enrolment ─────────────────────────────────────────────────────────── */
  const [enrollment, setEnrollment] = useState<SecurityMfaEnrollment | null>(null);
  const [enrollBusy, setEnrollBusy] = useState(false);
  const [enrollError, setEnrollError] = useState("");
  const [code, setCode] = useState("");
  const [codeError, setCodeError] = useState("");
  const [verifyBusy, setVerifyBusy] = useState(false);
  /** Recovery codes, held in state only: the server returns them once. */
  const [recovery, setRecovery] = useState<string[] | null>(null);

  const codeFieldId = useId();

  /* ── disabling ─────────────────────────────────────────────────────────── */
  const [disableOpen, setDisableOpen] = useState(false);
  const [disablePassword, setDisablePassword] = useState("");
  const [disableCode, setDisableCode] = useState("");
  const [passwordError, setPasswordError] = useState("");
  const [disableCodeError, setDisableCodeError] = useState("");
  const [disableBusy, setDisableBusy] = useState(false);
  const [disableError, setDisableError] = useState("");

  const passwordFieldId = useId();
  const disableCodeFieldId = useId();

  /* ── workspace policy ──────────────────────────────────────────────────── */
  const [policyConfirm, setPolicyConfirm] = useState<null | boolean>(null);
  const [policyBusy, setPolicyBusy] = useState(false);

  /* ── sessions ──────────────────────────────────────────────────────────── */
  const [sessionBusy, setSessionBusy] = useState("");
  const [revokeOthersBusy, setRevokeOthersBusy] = useState(false);

  async function startEnroll() {
    setEnrollBusy(true);
    setEnrollError("");
    setCodeError("");
    try {
      setEnrollment(await securityCenterApi.mfaEnroll());
      setCode("");
      setRecovery(null);
    } catch (e) {
      setEnrollError(failureMessage(e, t("sc.forbidden"), t("sc.mfa.enrollFailed")));
    } finally {
      setEnrollBusy(false);
    }
  }

  async function verifyCode() {
    setCodeError("");
    const digits = code.replace(/\D/g, "");
    if (digits.length !== 6) {
      setCodeError(t("sc.mfa.codeInvalid"));
      return;
    }
    setVerifyBusy(true);
    try {
      const result = await securityCenterApi.mfaVerify(digits);
      setRecovery(Array.isArray(result.recovery_codes) ? result.recovery_codes : []);
      setEnrollment(null);
      setCode("");
      toast.success(t("sc.mfa.enabled"));
      await onPersonalChange();
    } catch (e) {
      setCodeError(failureMessage(e, t("sc.mfa.verifyFailed")));
    } finally {
      setVerifyBusy(false);
    }
  }

  async function submitDisable() {
    setPasswordError("");
    setDisableCodeError("");
    setDisableError("");
    let bad = false;
    if (!disablePassword) {
      setPasswordError(t("sc.mfa.passwordRequired"));
      bad = true;
    }
    const digits = disableCode.replace(/\D/g, "");
    if (digits.length !== 6) {
      setDisableCodeError(t("sc.mfa.codeInvalid"));
      bad = true;
    }
    if (bad) return;
    setDisableBusy(true);
    try {
      await securityCenterApi.mfaDisable(disablePassword, digits);
      toast.success(t("sc.mfa.disabled"));
      setDisableOpen(false);
      setDisablePassword("");
      setDisableCode("");
      await onPersonalChange();
    } catch (e) {
      setDisableError(failureMessage(e, t("sc.mfa.disableFailed")));
    } finally {
      setDisableBusy(false);
    }
  }

  async function applyPolicy(enforce: boolean) {
    setPolicyBusy(true);
    try {
      await securityCenterApi.mfaPolicy(enforce);
      toast.success(t("sc.mfa.policySaved"));
      setPolicyConfirm(null);
      await onReload();
    } catch (e) {
      toast.error(t("sc.mfa.policyFailed"), failureMessage(e, t("sc.forbidden")));
    } finally {
      setPolicyBusy(false);
    }
  }

  async function revokeOne(session: SecuritySession) {
    setSessionBusy(session.id);
    try {
      await securityCenterApi.revokeSession(session.id);
      toast.success(t("sc.sessions.revoked"));
      await onReloadSessions();
    } catch (e) {
      toast.error(t("sc.sessions.revokeFailed"), failureMessage(e, t("sc.forbidden")));
    } finally {
      setSessionBusy("");
    }
  }

  async function revokeOthers() {
    setRevokeOthersBusy(true);
    try {
      const result = await securityCenterApi.revokeOtherSessions();
      toast.success(t("sc.sessions.revokedOthers", { count: n(result.revoked) }));
      await onReloadSessions();
    } catch (e) {
      toast.error(t("sc.sessions.revokeOthersFailed"), failureMessage(e, t("sc.forbidden")));
    } finally {
      setRevokeOthersBusy(false);
    }
  }

  /*
   * Derived, not read. `/mfa/status` answers about the CALLER; the count of
   * members who have not enrolled comes from the member list the page already
   * loaded. Reading a `members_without_mfa` property off the status response
   * would have compiled against the old spec and rendered `0` in production —
   * i.e. it would have told an admin "everyone is enrolled" while the
   * confirmation dialog said nothing needed doing.
   */
  const missing = membersWithoutMfa;
  const enrolled = !!status?.totp_enabled;
  const enforce = !!status?.enforce_mfa;
  const liveOthers = sessions.filter((s) => !s.current && !s.revoked_at).length;

  return (
    <div className="space-y-5">
      <p className="max-w-2xl text-[12px] leading-relaxed text-dim">{t("sc.mfa.lead")}</p>

      {error && (
        <SectionError
          title={t("sc.sectionUnavailable")}
          error={error}
          onRetry={() => void onReload()}
        />
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        {/* ── my second factor ─────────────────────────────────────────── */}
        <section className="card" aria-labelledby="sc-mfa-mine-title">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <h2 id="sc-mfa-mine-title" className="h2">
                {t("sc.mfa.mineTitle")}
              </h2>
              <p className="mt-1 text-[12px] leading-relaxed text-dim">{t("sc.mfa.mineBody")}</p>
            </div>
            {loading ? (
              <span className="shimmer h-5 w-20 shrink-0 rounded-full" aria-hidden="true" />
            ) : (
              <StatusBadge
                value={enrolled ? "enabled" : "disabled"}
                label={enrolled ? t("sc.mfa.stateOn") : t("sc.mfa.stateOff")}
                tone={enrolled ? "ok" : "warn"}
                dot
              />
            )}
          </div>

          {loading ? (
            <div className="mt-4">
              <SkeletonBlock lines={3} />
            </div>
          ) : (
            <>
              {enrollError && (
                <p
                  role="alert"
                  className="mt-3 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2 text-[12px] leading-relaxed text-bad"
                >
                  {enrollError}
                </p>
              )}

              {/* Step 2 — the secret exists but is not yet in effect. */}
              {enrollment ? (
                <div className="mt-4">
                  <p className="text-[12px] font-medium text-[var(--text)]">
                    {t("sc.mfa.enrollTitle")}
                  </p>
                  <p className="mt-1 text-[11.5px] leading-relaxed text-mute">
                    {t("sc.mfa.enrollLead")}
                  </p>
                  <OneTimeSecret
                    label={t("sc.mfa.secret")}
                    ariaLabel={t("sc.mfa.secretAria")}
                    value={enrollment.secret}
                    warning={t("sc.mfa.secretHint")}
                    onCopy={(value) => {
                      void navigator.clipboard?.writeText(value).catch(() => {});
                    }}
                  />
                  <div className="mt-3">
                    <p className="label">{t("sc.mfa.uri")}</p>
                    <code
                      aria-label={t("sc.mfa.uriAria")}
                      className="block select-all overflow-x-auto rounded-[9px] border border-line bg-[var(--bg-soft)] px-3 py-2 font-mono text-[11px] leading-relaxed text-dim scrollbar-thin"
                    >
                      {enrollment.uri}
                    </code>
                  </div>

                  <form
                    className="mt-4 flex flex-wrap items-end gap-2"
                    noValidate
                    onSubmit={(e) => {
                      e.preventDefault();
                      void verifyCode();
                    }}
                  >
                    <div className="min-w-[160px] flex-1">
                      <Field
                        id={codeFieldId}
                        label={t("sc.mfa.code")}
                        hint={t("sc.mfa.codeHint")}
                        error={codeError}
                      >
                        <input
                          id={codeFieldId}
                          className="input font-mono tracking-[.2em]"
                          inputMode="numeric"
                          autoComplete="one-time-code"
                          maxLength={6}
                          value={code}
                          onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                          aria-invalid={codeError ? true : undefined}
                          aria-describedby={codeError ? `${codeFieldId}-error` : undefined}
                        />
                      </Field>
                    </div>
                    <button
                      type="submit"
                      className="btn btn-primary"
                      disabled={verifyBusy}
                      aria-busy={verifyBusy}
                    >
                      {verifyBusy ? t("sc.mfa.verifying") : t("sc.mfa.verify")}
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      onClick={() => {
                        setEnrollment(null);
                        setCode("");
                        setCodeError("");
                      }}
                    >
                      {t("common.cancel")}
                    </button>
                  </form>
                </div>
              ) : null}

              {/* Step 3 — recovery codes, shown once. */}
              {recovery ? (
                <div className="mt-4 rounded-[10px] border border-warn-soft bg-warn-soft px-3.5 py-3">
                  <p className="text-[12px] font-medium text-[var(--text)]">
                    {t("sc.mfa.recoveryTitle")}
                  </p>
                  <ul
                    aria-label={t("sc.mfa.recoveryAria")}
                    className="mt-2 grid grid-cols-2 gap-1 font-mono text-[12px] tabular-nums text-[var(--text)]"
                  >
                    {recovery.map((item) => (
                      <li key={item} className="select-all">
                        {item}
                      </li>
                    ))}
                  </ul>
                  <p className="mt-2 flex items-start gap-1.5 text-[11.5px] leading-relaxed text-warn">
                    <IconAlert size={12} />
                    <span>{t("sc.mfa.recoveryWarning")}</span>
                  </p>
                  <button
                    type="button"
                    className="btn btn-ghost mt-2.5"
                    onClick={() => setRecovery(null)}
                  >
                    <IconCheck size={13} />
                    <span>{t("sc.mfa.recoveryDone")}</span>
                  </button>
                </div>
              ) : null}

              {/* Step 1 — the entry point, and the exit. */}
              {!enrollment && (
                <div className="mt-4 flex flex-wrap gap-2">
                  {!enrolled && (
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => void startEnroll()}
                      disabled={enrollBusy}
                      aria-busy={enrollBusy}
                    >
                      <IconFingerprint size={14} />
                      <span>{enrollBusy ? t("sc.mfa.preparing") : t("sc.mfa.enable")}</span>
                    </button>
                  )}
                  {enrolled && (
                    <button
                      type="button"
                      className="btn btn-danger"
                      onClick={() => {
                        setDisableError("");
                        setPasswordError("");
                        setDisableCodeError("");
                        setDisableOpen(true);
                      }}
                    >
                      {t("sc.mfa.disable")}
                    </button>
                  )}
                </div>
              )}
            </>
          )}
        </section>

        {/* ── workspace policy ─────────────────────────────────────────── */}
        <section className="card" aria-labelledby="sc-mfa-policy-title">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <h2 id="sc-mfa-policy-title" className="h2">
                {t("sc.mfa.policyTitle")}
              </h2>
              <p className="mt-1 text-[12px] leading-relaxed text-dim">{t("sc.mfa.policyBody")}</p>
            </div>
            {!loading && (
              <StatusBadge
                value={enforce ? "required" : "optional"}
                label={enforce ? t("sc.mfa.policyOn") : t("sc.mfa.policyOff")}
                tone={enforce ? "ok" : "neutral"}
              />
            )}
          </div>

          {loading ? (
            <div className="mt-4">
              <SkeletonBlock lines={2} />
            </div>
          ) : (
            <>
              <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-line bg-tint-3 px-3.5 py-2.5">
                <div className="min-w-0">
                  <p className="text-[12.5px] text-[var(--text)]">{t("sc.mfa.policyToggle")}</p>
                  <p
                    className={`mt-0.5 text-[11.5px] tabular-nums leading-relaxed ${
                      missing > 0 ? "text-warn" : "text-dim"
                    }`}
                  >
                    {/*
                      * Three different facts, three different sentences. The
                      * member list is an ADMIN surface: for a reviewer it comes
                      * back 403, and a zero from an absent list must never be
                      * rendered as "everyone has enrolled".
                      */}
                    {membersLoading
                      ? t("common.loading")
                      : membersError || membersCount === 0
                        ? t("sc.mfa.policyUnknown")
                        : missing > 0
                          ? t("sc.mfa.policyMissing", { count: n(missing) })
                          : t("sc.mfa.policyMissingNone")}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={enforce}
                  aria-label={t("sc.mfa.policyToggle")}
                  disabled={!isAdmin || policyBusy}
                  onClick={() => setPolicyConfirm(!enforce)}
                  className={`relative h-6 w-11 shrink-0 rounded-full border transition focus-visible:ring-2 focus-visible:ring-[var(--accent-lit)] disabled:opacity-45 ${
                    enforce
                      ? "border-[var(--accent-border)] bg-[var(--accent)]"
                      : "border-line bg-[var(--bg-soft)]"
                  }`}
                >
                  <span
                    aria-hidden="true"
                    className={`absolute top-[3px] h-[18px] w-[18px] rounded-full bg-white shadow-sm transition-all ${
                      enforce ? "start-[22px]" : "start-0.5"
                    }`}
                  />
                </button>
              </div>

              {!isAdmin && (
                <p className="mt-2 flex items-start gap-1.5 text-[11.5px] leading-relaxed text-mute">
                  <IconLock size={12} />
                  <span>{t("sc.mfa.policyReadOnly")}</span>
                </p>
              )}
            </>
          )}
        </section>
      </div>

      {/* ── sessions ─────────────────────────────────────────────────────── */}
      <section aria-labelledby="sc-sessions-title">
        <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
          <div className="min-w-0">
            <h2 id="sc-sessions-title" className="h2">
              {t("sc.sessions.title")}
            </h2>
            <p className="mt-1 max-w-2xl text-[12px] leading-relaxed text-dim">
              {t("sc.sessions.lead")}
            </p>
          </div>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => void revokeOthers()}
            disabled={revokeOthersBusy || liveOthers === 0}
            aria-busy={revokeOthersBusy}
            aria-label={t("sc.sessions.revokeOthersAria")}
          >
            {revokeOthersBusy ? t("sc.sessions.revoking") : t("sc.sessions.revokeOthers")}
            {liveOthers > 0 && (
              <span className="tabular-nums text-[11px] text-mute">{n(liveOthers)}</span>
            )}
          </button>
        </div>

        {sessionsError ? (
          <SectionError
            title={t("sc.sectionUnavailable")}
            error={sessionsError}
            onRetry={() => void onReloadSessions()}
          />
        ) : (
          <Table label={t("sc.sessions.title")} minWidth="860px">
            <THead>
              <Tr>
                <Th edge="start">{t("sc.sessions.colDevice")}</Th>
                <Th>{t("sc.sessions.colIp")}</Th>
                <Th>{t("sc.sessions.colCreated")}</Th>
                <Th>{t("sc.sessions.colLastSeen")}</Th>
                <Th>{t("sc.sessions.colState")}</Th>
                <Th edge="end" align="end">
                  {t("common.actions")}
                </Th>
              </Tr>
            </THead>
            <tbody>
              {sessionsLoading ? (
                <SkeletonRows colSpan={6} rows={3} />
              ) : sessions.length === 0 ? (
                <TableEmpty colSpan={6}>
                  <Empty
                    compact
                    icon={<IconTerminal size={18} />}
                    title={t("sc.sessions.emptyTitle")}
                    body={t("sc.sessions.emptyBody")}
                    action={
                      <button
                        type="button"
                        className="btn btn-ghost"
                        onClick={() => void onReloadSessions()}
                      >
                        <IconRefresh size={13} />
                        <span>{t("common.refresh")}</span>
                      </button>
                    }
                  />
                </TableEmpty>
              ) : (
                sessions.map((session) => {
                  const device = deviceLabel(session.user_agent, t("sc.sessions.unknownDevice"));
                  const revoked = !!session.revoked_at;
                  return (
                    <Tr key={session.id} className={revoked ? "opacity-60" : ""}>
                      <Td edge="start">
                        <span className="flex flex-wrap items-center gap-1.5">
                          <span className="text-[13px] text-[var(--text)]">{device}</span>
                          {session.current && (
                            <span className="pill border-[var(--accent-border)] bg-[var(--accent-tint)] text-[10px] text-[var(--accent-soft-text)]">
                              {t("sc.sessions.current")}
                            </span>
                          )}
                        </span>
                        <span className="mt-0.5 block max-w-[320px] truncate text-[11px] text-mute">
                          {session.user_agent || t("sc.sessions.unknownDevice")}
                        </span>
                      </Td>
                      <Td>
                        <span className="font-mono text-[12px] tabular-nums text-dim">
                          {session.ip_address || "—"}
                        </span>
                      </Td>
                      <Td>
                        <span className="tabular-nums text-[12px] text-dim">
                          {d(session.created_at)}
                        </span>
                      </Td>
                      <Td>
                        <span className="tabular-nums text-[12px] text-dim">
                          {session.last_seen_at ? d(session.last_seen_at) : t("common.never")}
                        </span>
                      </Td>
                      <Td>
                        <StatusBadge
                          value={revoked ? "revoked" : "active"}
                          label={
                            revoked ? t("sc.sessions.stateRevoked") : t("sc.sessions.stateActive")
                          }
                          tone={revoked ? "muted" : "ok"}
                        />
                      </Td>
                      <Td edge="end" align="end">
                        <button
                          type="button"
                          className="btn btn-ghost px-2 py-1 text-[11.5px]"
                          onClick={() => void revokeOne(session)}
                          disabled={revoked || sessionBusy === session.id}
                          aria-busy={sessionBusy === session.id}
                          aria-label={t("sc.sessions.revokeAria", { device })}
                        >
                          {sessionBusy === session.id
                            ? t("sc.sessions.revoking")
                            : t("sc.sessions.revoke")}
                        </button>
                      </Td>
                    </Tr>
                  );
                })
              )}
            </tbody>
          </Table>
        )}
      </section>

      {/* ── disable dialog ───────────────────────────────────────────────── */}
      <Modal
        open={disableOpen}
        onClose={() => setDisableOpen(false)}
        title={t("sc.mfa.disableTitle")}
        describedBy="sc-mfa-disable-lead"
        footer={
          <>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => setDisableOpen(false)}
              disabled={disableBusy}
            >
              {t("common.cancel")}
            </button>
            <button
              type="button"
              className="btn btn-danger ms-auto"
              onClick={() => void submitDisable()}
              disabled={disableBusy}
              aria-busy={disableBusy}
            >
              {disableBusy ? t("sc.mfa.disabling") : t("sc.mfa.disable")}
            </button>
          </>
        }
      >
        <p id="sc-mfa-disable-lead" className="text-[12px] leading-relaxed text-dim">
          {t("sc.mfa.disableLead")}
        </p>

        {disableError && (
          <p
            role="alert"
            className="mt-3 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2 text-[12px] leading-relaxed text-bad"
          >
            {disableError}
          </p>
        )}

        <div className="mt-4 space-y-3">
          <Field id={passwordFieldId} label={t("sc.mfa.password")} error={passwordError}>
            <input
              id={passwordFieldId}
              type="password"
              autoComplete="current-password"
              className="input"
              value={disablePassword}
              onChange={(e) => setDisablePassword(e.target.value)}
              aria-invalid={passwordError ? true : undefined}
              aria-describedby={passwordError ? `${passwordFieldId}-error` : undefined}
            />
          </Field>
          <Field id={disableCodeFieldId} label={t("sc.mfa.code")} error={disableCodeError}>
            <input
              id={disableCodeFieldId}
              className="input font-mono tracking-[.2em]"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              value={disableCode}
              onChange={(e) => setDisableCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              aria-invalid={disableCodeError ? true : undefined}
              aria-describedby={disableCodeError ? `${disableCodeFieldId}-error` : undefined}
            />
          </Field>
        </div>
      </Modal>

      {/* ── policy confirmation: state the consequence before it happens ─── */}
      <Modal
        open={policyConfirm !== null}
        onClose={() => setPolicyConfirm(null)}
        title={
          policyConfirm
            ? t("sc.mfa.policyConfirmOnTitle")
            : t("sc.mfa.policyConfirmOffTitle")
        }
        describedBy="sc-mfa-policy-confirm-body"
        footer={
          <>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => setPolicyConfirm(null)}
              disabled={policyBusy}
            >
              {t("common.cancel")}
            </button>
            <button
              type="button"
              className="btn btn-primary ms-auto"
              onClick={() => void applyPolicy(!!policyConfirm)}
              disabled={policyBusy}
              aria-busy={policyBusy}
            >
              {policyBusy ? t("common.saving") : t("common.confirm")}
            </button>
          </>
        }
      >
        <p id="sc-mfa-policy-confirm-body" className="text-[12.5px] leading-relaxed text-dim">
          {policyConfirm
            ? t("sc.mfa.policyConfirmOnBody", { count: n(missing) })
            : t("sc.mfa.policyConfirmOffBody")}
        </p>
      </Modal>
    </div>
  );
}

/* ══════════════════════════════════════════════════════ TAB 3 — API keys */

/**
 * Scoped machine credentials.
 *
 * THE RAW KEY IS SHOWN ONCE, AND THE PAGE ACTS LIKE IT
 * `POST /api-keys` is the only response that carries `ks_live_…`. The dialog
 * switches to a reveal step holding that string in state, warns that it will not
 * be shown again, and drops it on close. The table itself can only ever show the
 * `key_prefix` the list endpoint returns, which is what makes the warning true
 * rather than theatrical: there is no second call that could produce the secret.
 *
 * REVOCATION CONFIRMS, AND NAMES THE PREFIX
 * A key is used by a pipeline nobody is watching. Revoking it is instant and
 * irreversible, so the confirmation repeats the prefix that will start failing —
 * the operator can check it against their CI config before committing.
 */
function KeysTab({
  isAdmin,
  keys,
  loading,
  error,
  onReload,
  onCopy,
}: {
  isAdmin: boolean;
  keys: SecurityApiKey[];
  loading: boolean;
  error: string;
  onReload: () => Promise<void>;
  onCopy: (value: string) => void;
}) {
  const { t, d } = useI18n();
  const toast = useToast();

  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>(["read:posture"]);
  const [nameError, setNameError] = useState("");
  const [scopeError, setScopeError] = useState("");
  const [createError, setCreateError] = useState("");
  const [createBusy, setCreateBusy] = useState(false);
  /** The one-time raw key. Cleared on close, so it cannot look retrievable. */
  const [created, setCreated] = useState<SecurityApiKeyCreated | null>(null);

  const nameFieldId = useId();

  const [revokeTarget, setRevokeTarget] = useState<SecurityApiKey | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);

  function openCreate() {
    setName("");
    setScopes(["read:posture"]);
    setNameError("");
    setScopeError("");
    setCreateError("");
    setCreated(null);
    setCreateOpen(true);
  }

  function closeCreate() {
    setCreateOpen(false);
    setCreated(null);
    setName("");
    setNameError("");
    setScopeError("");
    setCreateError("");
  }

  function toggleScope(value: string) {
    setScopes((prev) =>
      prev.includes(value) ? prev.filter((item) => item !== value) : [...prev, value],
    );
  }

  async function submit() {
    setNameError("");
    setScopeError("");
    setCreateError("");
    let bad = false;
    if (!name.trim()) {
      setNameError(t("sc.keys.nameRequired"));
      bad = true;
    }
    if (scopes.length === 0) {
      setScopeError(t("sc.keys.scopesRequired"));
      bad = true;
    }
    if (bad) return;
    setCreateBusy(true);
    try {
      const result = await securityCenterApi.createApiKey(name.trim(), scopes);
      setCreated(result);
      toast.success(t("sc.keys.created", { name: result.name }));
      await onReload();
    } catch (e) {
      setCreateError(failureMessage(e, t("sc.forbidden"), t("sc.keys.createFailed")));
    } finally {
      setCreateBusy(false);
    }
  }

  async function revoke() {
    if (!revokeTarget) return;
    setRevokeBusy(true);
    try {
      await securityCenterApi.revokeApiKey(revokeTarget.id);
      toast.success(t("sc.keys.revoked"));
      setRevokeTarget(null);
      await onReload();
    } catch (e) {
      toast.error(t("sc.keys.revokeFailed"), failureMessage(e, t("sc.forbidden")));
    } finally {
      setRevokeBusy(false);
    }
  }

  const COLS = 6;

  return (
    <section aria-labelledby="sc-keys-title">
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id="sc-keys-title" className="h2">
            {t("sc.tab.keys")}
          </h2>
          <p className="mt-1 max-w-2xl text-[12px] leading-relaxed text-dim">{t("sc.keys.lead")}</p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={openCreate}
          disabled={!isAdmin}
          title={isAdmin ? undefined : t("sc.readOnlyNotice")}
        >
          <IconPlus size={14} />
          <span>{t("sc.keys.create")}</span>
        </button>
      </div>

      {error ? (
        <SectionError
          title={t("sc.sectionUnavailable")}
          error={error}
          onRetry={() => void onReload()}
        />
      ) : (
        <Table label={t("sc.tab.keys")} minWidth="900px">
          <THead>
            <Tr>
              <Th edge="start">{t("sc.keys.colName")}</Th>
              <Th>{t("sc.keys.colPrefix")}</Th>
              <Th>{t("sc.keys.colScopes")}</Th>
              <Th>{t("sc.keys.colLastUsed")}</Th>
              <Th>{t("sc.keys.colState")}</Th>
              <Th edge="end" align="end">
                {t("common.actions")}
              </Th>
            </Tr>
          </THead>
          <tbody>
            {loading ? (
              <SkeletonRows colSpan={COLS} rows={3} />
            ) : keys.length === 0 ? (
              <TableEmpty colSpan={COLS}>
                <Empty
                  compact
                  icon={<IconKey size={18} />}
                  title={t("sc.keys.emptyTitle")}
                  body={t("sc.keys.emptyBody")}
                  action={
                    isAdmin ? (
                      <button type="button" className="btn btn-primary" onClick={openCreate}>
                        <IconPlus size={13} />
                        <span>{t("sc.keys.emptyAction")}</span>
                      </button>
                    ) : undefined
                  }
                />
              </TableEmpty>
            ) : (
              keys.map((key) => {
                const revoked = !key.active;
                return (
                  <Tr key={key.id} className={revoked ? "opacity-60" : ""}>
                    <Td edge="start">
                      <span className="block text-[13px] text-[var(--text)]">{key.name}</span>
                      <span className="mt-0.5 block text-[11px] tabular-nums text-mute">
                        {t("sc.keys.colCreated")}: {d(key.created_at)}
                      </span>
                    </Td>
                    <Td>
                      <code className="font-mono text-[12px] text-dim">{key.key_prefix}</code>
                    </Td>
                    <Td>
                      <span className="flex flex-wrap gap-1">
                        {key.scopes.length === 0 ? (
                          <span className="text-[12px] text-mute">{t("common.none")}</span>
                        ) : (
                          key.scopes.map((scope) => (
                            <span
                              key={scope}
                              className="pill border-line bg-tint-3 font-mono text-[10.5px] text-dim"
                            >
                              {scope}
                            </span>
                          ))
                        )}
                      </span>
                    </Td>
                    <Td>
                      <span className="tabular-nums text-[12px] text-dim">
                        {key.last_used_at ? d(key.last_used_at) : t("sc.keys.neverUsed")}
                      </span>
                    </Td>
                    <Td>
                      <StatusBadge
                        value={revoked ? "revoked" : "active"}
                        label={revoked ? t("sc.keys.stateRevoked") : t("sc.keys.stateActive")}
                        tone={revoked ? "muted" : "ok"}
                        dot
                      />
                    </Td>
                    <Td edge="end" align="end">
                      <button
                        type="button"
                        className="btn btn-ghost px-2 py-1 text-[11.5px]"
                        onClick={() => setRevokeTarget(key)}
                        disabled={revoked || !isAdmin}
                        aria-label={t("sc.keys.revokeAria", { name: key.name })}
                      >
                        {t("sc.keys.revoke")}
                      </button>
                    </Td>
                  </Tr>
                );
              })
            )}
          </tbody>
        </Table>
      )}

      {/* ── create dialog / reveal step ──────────────────────────────────── */}
      <Modal
        open={createOpen}
        onClose={closeCreate}
        title={created ? t("sc.keys.tokenTitle") : t("sc.keys.createTitle")}
        width="560px"
        describedBy="sc-keys-create-lead"
        footer={
          created ? (
            <button type="button" className="btn btn-primary ms-auto" onClick={closeCreate}>
              {t("sc.keys.done")}
            </button>
          ) : (
            <>
              <button type="button" className="btn btn-ghost" onClick={closeCreate}>
                {t("common.cancel")}
              </button>
              <button
                type="button"
                className="btn btn-primary ms-auto"
                onClick={() => void submit()}
                disabled={createBusy}
                aria-busy={createBusy}
              >
                {createBusy ? t("sc.keys.creating") : t("sc.keys.submit")}
              </button>
            </>
          )
        }
      >
        {created ? (
          <>
            <p id="sc-keys-create-lead" className="text-[12px] leading-relaxed text-dim">
              {t("sc.keys.tokenLead")}
            </p>
            <OneTimeSecret
              label={created.name}
              ariaLabel={t("sc.keys.tokenAria")}
              value={created.key}
              warning={t("sc.keys.tokenWarning")}
              onCopy={onCopy}
            />
          </>
        ) : (
          <>
            <p id="sc-keys-create-lead" className="text-[12px] leading-relaxed text-dim">
              {t("sc.keys.createLead")}
            </p>

            {createError && (
              <p
                role="alert"
                className="mt-3 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2 text-[12px] leading-relaxed text-bad"
              >
                {createError}
              </p>
            )}

            <div className="mt-4 space-y-4">
              <Field id={nameFieldId} label={t("sc.keys.name")} error={nameError}>
                <input
                  id={nameFieldId}
                  className="input"
                  placeholder={t("sc.keys.namePlaceholder")}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  aria-invalid={nameError ? true : undefined}
                  aria-describedby={nameError ? `${nameFieldId}-error` : undefined}
                  maxLength={120}
                />
              </Field>

              <fieldset>
                <legend className="label">{t("sc.keys.scopes")}</legend>
                <div className="space-y-1.5">
                  {KEY_SCOPES.map((scope) => {
                    const checked = scopes.includes(scope.value);
                    return (
                      <label
                        key={scope.value}
                        className={`flex cursor-pointer items-start gap-2.5 rounded-[9px] border px-3 py-2 transition ${
                          checked
                            ? "border-[var(--accent-border)] bg-[var(--accent-tint)]"
                            : "border-line hover:border-[var(--accent-border)]"
                        }`}
                      >
                        <input
                          type="checkbox"
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-[var(--accent)]"
                          checked={checked}
                          onChange={() => toggleScope(scope.value)}
                        />
                        <span className="min-w-0">
                          <span className="flex flex-wrap items-baseline gap-1.5">
                            <span className="text-[12.5px] text-[var(--text)]">
                              {t(scope.label)}
                            </span>
                            <code className="font-mono text-[10.5px] text-mute">{scope.value}</code>
                          </span>
                          <span className="mt-0.5 block text-[11px] leading-relaxed text-mute">
                            {t(scope.hint)}
                          </span>
                        </span>
                      </label>
                    );
                  })}
                </div>
                {scopeError && (
                  <p role="alert" className="mt-1 text-[11px] text-bad">
                    {scopeError}
                  </p>
                )}
              </fieldset>
            </div>
          </>
        )}
      </Modal>

      {/* ── revoke confirmation ──────────────────────────────────────────── */}
      <Modal
        open={!!revokeTarget}
        onClose={() => setRevokeTarget(null)}
        title={t("sc.keys.revokeTitle")}
        describedBy="sc-keys-revoke-body"
        footer={
          <>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => setRevokeTarget(null)}
              disabled={revokeBusy}
            >
              {t("common.cancel")}
            </button>
            <button
              type="button"
              className="btn btn-danger ms-auto"
              onClick={() => void revoke()}
              disabled={revokeBusy}
              aria-busy={revokeBusy}
            >
              {revokeBusy ? t("sc.keys.revoking") : t("sc.keys.revoke")}
            </button>
          </>
        }
      >
        <p id="sc-keys-revoke-body" className="text-[12.5px] leading-relaxed text-dim">
          {t("sc.keys.revokeBody", { prefix: revokeTarget?.key_prefix ?? "" })}
        </p>
      </Modal>
    </section>
  );
}

/* ══════════════════════════════════════════════════════ TAB 4 — audit trail */

/**
 * The hash-chained audit trail.
 *
 * WHY THE VERIFY RESULT IS RENDERED AS THREE DIFFERENT FACTS
 * "The chain is intact", "the chain is broken, and here is the first record that
 * fails", and "the check itself did not run" are different answers to different
 * questions, and a single green tick collapses all three into the first. The
 * panel therefore distinguishes: `ok` with a record count, `ok: false` WITH a
 * reason, `ok: false` WITHOUT one (stated as unverified rather than implied
 * broken), and a transport failure. An empty trail gets its own line, because
 * verifying zero records is vacuously true and saying so avoids the impression
 * that something was checked.
 *
 * `ok: false` without a reason is deliberately NOT rendered as "the trail is
 * intact": the server said it failed, and the page must not upgrade that into a
 * pass because the explanation was missing.
 *
 * FILTERS AND PAGING GO TO THE SERVER
 * The table is a window on a tenant-wide trail, and the export carries the SAME
 * query string — a CSV that disagrees with the screen it came from is a support
 * call that is very hard to close. Paging is explicit (previous/next with a
 * range readout) rather than infinite scroll, so a reader can cite "page 3 of
 * the 12 March window" in a review note.
 */
function AuditTab({
  isAdmin,
  active,
  onCopy,
}: {
  isAdmin: boolean;
  /** True while this panel is the visible tab. Gates the first request. */
  active: boolean;
  onCopy: (value: string) => void;
}) {
  const { t, n, d } = useI18n();
  const toast = useToast();

  /* Draft filters are what the inputs hold; `applied` is what the server was
   * asked for. Keeping them apart means typing in the actor box does not fire a
   * request per keystroke, and "Apply filters" is the one moment the window
   * changes. */
  const [draft, setDraft] = useState<SecurityAuditWindow>({
    actor: "",
    action: "",
    object_type: "",
    from: "",
    to: "",
  });
  const [applied, setApplied] = useState<SecurityAuditWindow>({});
  const [offset, setOffset] = useState(0);

  const [page, setPage] = useState<SecurityAuditPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [verification, setVerification] = useState<SecurityAuditVerification | null>(null);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [verifyError, setVerifyError] = useState("");

  const [exporting, setExporting] = useState<"" | "csv" | "json">("");
  const [inspected, setInspected] = useState<SecurityAuditPage["rows"][number] | null>(null);

  const actorId = useId();
  const actionId = useId();
  const objectId = useId();
  const fromId = useId();
  const toId = useId();

  const loadPage = useCallback(
    async (window: SecurityAuditWindow, nextOffset: number) => {
      setLoading(true);
      setError("");
      try {
        const result = await securityCenterApi.audit({
          ...window,
          limit: AUDIT_LIMIT,
          offset: nextOffset,
        });
        setPage(result);
      } catch (e) {
        setPage(null);
        setError(failureMessage(e, t("sc.forbidden")));
      } finally {
        setLoading(false);
      }
    },
    [t],
  );

  /*
   * First load: the unfiltered window at offset 0, issued when the panel is
   * first OPENED rather than when the page mounts. The trail is the heaviest
   * endpoint on this page and it is admin-only, so a visitor who never opens the
   * tab should not make the request at all — and `started` makes the guard
   * survive a tab switch, so returning to the panel does not re-query what is
   * already on screen.
   */
  const started = useRef(false);
  useEffect(() => {
    if (!active || started.current) return;
    started.current = true;
    void loadPage({}, 0);
  }, [active, loadPage]);

  function applyFilters() {
    const next: SecurityAuditWindow = {
      actor: draft.actor?.trim() || undefined,
      action: draft.action?.trim() || undefined,
      object_type: draft.object_type?.trim() || undefined,
      from: draft.from || undefined,
      to: draft.to || undefined,
    };
    setApplied(next);
    setOffset(0);
    void loadPage(next, 0);
  }

  function clearFilters() {
    setDraft({ actor: "", action: "", object_type: "", from: "", to: "" });
    setApplied({});
    setOffset(0);
    void loadPage({}, 0);
  }

  function goTo(nextOffset: number) {
    setOffset(nextOffset);
    void loadPage(applied, nextOffset);
  }

  async function verify() {
    setVerifyBusy(true);
    setVerifyError("");
    setVerification(null);
    try {
      setVerification(await securityCenterApi.verifyAuditChain());
    } catch (e) {
      setVerifyError(failureMessage(e, t("sc.forbidden")));
    } finally {
      setVerifyBusy(false);
    }
  }

  async function exportAs(kind: "csv" | "json") {
    setExporting(kind);
    try {
      /* The export reuses `securityAuditQueryString` so the file and the table
       * describe the same window: same filters, whole result set, no paging.
       * `fmt` is appended by hand rather than passed in, because the shared
       * serialiser deliberately knows only the FILTER parameters — a helper that
       * also carried an output format would be the wrong abstraction for the
       * table's own requests. */
      const filterQs = securityAuditQueryString(applied);
      const qs = `${filterQs ? `${filterQs}&` : ""}fmt=${kind}`;
      await download(
        `/api/security-center/audit/export?${qs}`,
        `audit-trail-${new Date().toISOString().slice(0, 10)}.${kind}`,
      );
      toast.success(t("sc.audit.exported"));
    } catch (e) {
      toast.error(t("sc.audit.exportFailed"), failureMessage(e, t("sc.forbidden")));
    } finally {
      setExporting("");
    }
  }

  const total = page?.total ?? 0;
  const rows = page?.rows ?? [];
  const filtered = Boolean(
    applied.actor || applied.action || applied.object_type || applied.from || applied.to,
  );

  const verifyLine = (() => {
    if (verifyError) {
      return { tone: "bad" as const, text: t("sc.audit.verifyError"), detail: verifyError };
    }
    if (!verification) return null;
    if (!verification.ok) {
      /*
       * A broken chain names the record that first fails, when the server found
       * it. That is the difference between "something is wrong" (which sends an
       * operator to re-run the check) and "record 4,102 is the tampered one"
       * (which sends them to look at four rows). A reason without a location is
       * possible — schema drift, a truncated table — so both are optional.
       */
      return {
        tone: "bad" as const,
        text: verification.reason
          ? t("sc.audit.verifyFailed", { reason: verification.reason })
          : t("sc.audit.verifyFailedNoReason"),
        detail:
          verification.broken_at !== null && verification.broken_at !== undefined
            ? t("sc.audit.verifyBrokenAt", { seq: n(verification.broken_at) })
            : "",
      };
    }
    return {
      tone: "ok" as const,
      text:
        verification.records > 0
          ? t("sc.audit.verifyOk", { count: n(verification.records) })
          : t("sc.audit.verifyOkEmpty"),
      detail: "",
    };
  })();

  return (
    <section aria-labelledby="sc-audit-title">
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id="sc-audit-title" className="h2">
            {t("sc.tab.audit")}
          </h2>
          <p className="mt-1 max-w-2xl text-[12px] leading-relaxed text-dim">
            {t("sc.audit.lead")}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => void verify()}
            disabled={verifyBusy}
            aria-busy={verifyBusy}
          >
            <IconCheckCircle size={14} />
            <span>{verifyBusy ? t("sc.audit.verifying") : t("sc.audit.verify")}</span>
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => void exportAs("csv")}
            disabled={exporting !== "" || !isAdmin}
            aria-busy={exporting === "csv"}
            title={isAdmin ? undefined : t("sc.readOnlyNotice")}
          >
            <IconCopy size={14} />
            <span>{exporting === "csv" ? t("sc.audit.exporting") : t("sc.audit.exportCsv")}</span>
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => void exportAs("json")}
            disabled={exporting !== "" || !isAdmin}
            aria-busy={exporting === "json"}
            title={isAdmin ? undefined : t("sc.readOnlyNotice")}
          >
            <IconHash size={14} />
            <span>{exporting === "json" ? t("sc.audit.exporting") : t("sc.audit.exportJson")}</span>
          </button>
        </div>
      </div>

      {/* ── the verification verdict, announced when it arrives ──────────── */}
      {verifyLine && (
        <div
          role="status"
          aria-live="polite"
          className={`mb-3 flex items-start gap-2.5 rounded-[10px] border px-3.5 py-2.5 ${
            verifyLine.tone === "ok"
              ? "border-ok-soft bg-ok-soft text-ok"
              : "border-bad-soft bg-bad-soft text-bad"
          }`}
        >
          <span className="mt-0.5 shrink-0" aria-hidden="true">
            {verifyLine.tone === "ok" ? <IconCheckCircle size={14} /> : <IconAlert size={14} />}
          </span>
          <div className="min-w-0">
            <p className="text-[12.5px] leading-relaxed">{verifyLine.text}</p>
            {verifyLine.detail && (
              <p className="mt-0.5 break-words text-[11.5px] leading-relaxed opacity-80">
                {verifyLine.detail}
              </p>
            )}
          </div>
        </div>
      )}

      {/* ── filters ──────────────────────────────────────────────────────── */}
      <form
        className="card mb-3"
        aria-label={t("sc.audit.filtersAria")}
        onSubmit={(e) => {
          e.preventDefault();
          applyFilters();
        }}
      >
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
          <Field id={actorId} label={t("sc.audit.filterActor")}>
            <input
              id={actorId}
              className="input h-9 py-1 text-[12px]"
              placeholder={t("sc.audit.filterActorPlaceholder")}
              value={draft.actor ?? ""}
              onChange={(e) => setDraft({ ...draft, actor: e.target.value })}
            />
          </Field>
          <Field id={actionId} label={t("sc.audit.filterAction")}>
            <input
              id={actionId}
              className="input h-9 py-1 font-mono text-[12px]"
              placeholder={t("sc.audit.filterActionPlaceholder")}
              value={draft.action ?? ""}
              onChange={(e) => setDraft({ ...draft, action: e.target.value })}
            />
          </Field>
          <Field id={objectId} label={t("sc.audit.filterObject")}>
            <input
              id={objectId}
              className="input h-9 py-1 font-mono text-[12px]"
              placeholder={t("sc.audit.filterObjectPlaceholder")}
              value={draft.object_type ?? ""}
              onChange={(e) => setDraft({ ...draft, object_type: e.target.value })}
            />
          </Field>
          <Field id={fromId} label={t("sc.audit.filterFrom")}>
            <input
              id={fromId}
              type="date"
              className="input h-9 py-1 tabular-nums text-[12px]"
              value={draft.from ?? ""}
              onChange={(e) => setDraft({ ...draft, from: e.target.value })}
            />
          </Field>
          <Field id={toId} label={t("sc.audit.filterTo")}>
            <input
              id={toId}
              type="date"
              className="input h-9 py-1 tabular-nums text-[12px]"
              value={draft.to ?? ""}
              onChange={(e) => setDraft({ ...draft, to: e.target.value })}
            />
          </Field>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button type="submit" className="btn btn-primary" disabled={loading} aria-busy={loading}>
            <IconSearch size={13} />
            <span>{t("sc.audit.apply")}</span>
          </button>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={clearFilters}
            disabled={loading}
          >
            {t("sc.audit.reset")}
          </button>
        </div>
      </form>

      {error ? (
        <SectionError
          title={t("sc.sectionUnavailable")}
          error={error}
          onRetry={() => void loadPage(applied, offset)}
        />
      ) : (
        <>
          <Table label={t("sc.tab.audit")} minWidth="1040px">
            <THead>
              <Tr>
                <Th edge="start" width="72px">
                  {t("sc.audit.colSeq")}
                </Th>
                <Th>{t("sc.audit.colWhen")}</Th>
                <Th>{t("sc.audit.colActor")}</Th>
                <Th>{t("sc.audit.colAction")}</Th>
                <Th>{t("sc.audit.colObject")}</Th>
                <Th>{t("sc.audit.colHash")}</Th>
                <Th edge="end" align="end">
                  {t("common.details")}
                </Th>
              </Tr>
            </THead>
            <tbody>
              {loading ? (
                <SkeletonRows colSpan={7} rows={6} />
              ) : rows.length === 0 ? (
                <TableEmpty colSpan={7}>
                  <Empty
                    compact
                    icon={<IconHash size={18} />}
                    title={
                      filtered ? t("sc.audit.emptyFilteredTitle") : t("sc.audit.emptyTitle")
                    }
                    body={
                      filtered ? t("sc.audit.emptyFilteredBody") : t("sc.audit.emptyBody")
                    }
                    action={
                      filtered ? (
                        <button type="button" className="btn btn-ghost" onClick={clearFilters}>
                          {t("sc.audit.reset")}
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-ghost"
                          onClick={() => void loadPage(applied, offset)}
                        >
                          <IconRefresh size={13} />
                          <span>{t("common.refresh")}</span>
                        </button>
                      )
                    }
                  />
                </TableEmpty>
              ) : (
                rows.map((row) => (
                  <Tr
                    key={`${row.seq}-${row.hash}`}
                    interactive
                    onClick={() => setInspected(row)}
                  >
                    <Td edge="start" numeric>
                      <span className="text-[12px] text-mute">{n(row.seq)}</span>
                    </Td>
                    <Td>
                      <span className="tabular-nums text-[12px] text-dim">{d(row.created_at)}</span>
                    </Td>
                    <Td>
                      <span className="block max-w-[220px] truncate text-[12.5px] text-[var(--text)]">
                        {row.actor_email || "—"}
                      </span>
                    </Td>
                    <Td>
                      <code className="text-[12px] text-[var(--accent-soft-text)]">
                        {row.action}
                      </code>
                    </Td>
                    <Td>
                      <span className="text-[12px] text-dim">{row.object_type}</span>
                      {row.object_id && (
                        <span className="mt-0.5 block max-w-[200px] truncate font-mono text-[10.5px] text-mute">
                          {row.object_id}
                        </span>
                      )}
                    </Td>
                    <Td>
                      <span
                        className="font-mono text-[11px] tabular-nums text-mute"
                        title={row.hash}
                      >
                        {shortHash(row.hash)}
                      </span>
                    </Td>
                    <Td edge="end" align="end">
                      <button
                        type="button"
                        className="btn btn-ghost px-2 py-1 text-[11.5px]"
                        onClick={() => setInspected(row)}
                        aria-label={t("sc.audit.inspectAria", { seq: n(row.seq) })}
                      >
                        {t("sc.audit.inspect")}
                      </button>
                    </Td>
                  </Tr>
                ))
              )}
            </tbody>
          </Table>

          {/* ── paging ─────────────────────────────────────────────────────── */}
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11.5px] tabular-nums text-mute">
              {t("sc.audit.range", {
                from: n(total === 0 ? 0 : offset + 1),
                to: n(Math.min(offset + rows.length, total)),
                total: n(total),
              })}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                className="btn btn-ghost px-2.5 py-1 text-[11.5px]"
                onClick={() => goTo(Math.max(0, offset - AUDIT_LIMIT))}
                disabled={loading || offset === 0}
                aria-label={t("sc.audit.prev")}
              >
                {t("common.previous")}
              </button>
              <button
                type="button"
                className="btn btn-ghost px-2.5 py-1 text-[11.5px]"
                onClick={() => goTo(offset + AUDIT_LIMIT)}
                disabled={loading || offset + rows.length >= total}
                aria-label={t("sc.audit.next")}
              >
                {t("common.next")}
              </button>
            </div>
          </div>
        </>
      )}

      {/* ── payload inspector (520px slide-over) ─────────────────────────── */}
      <SlideOver
        open={!!inspected}
        onClose={() => setInspected(null)}
        eyebrow={t("sc.audit.payloadEyebrow")}
        title={t("sc.audit.payloadTitle", { seq: n(inspected?.seq ?? 0) })}
        description={
          inspected
            ? t("sc.audit.payloadObject", {
                type: inspected.object_type,
                id: inspected.object_id || "—",
              })
            : undefined
        }
        status={
          inspected ? (
            <StatusBadge value={inspected.action} label={inspected.action} tone="info" />
          ) : undefined
        }
        footer={
          <button
            type="button"
            className="btn btn-ghost ms-auto"
            onClick={() => setInspected(null)}
          >
            {t("common.close")}
          </button>
        }
      >
        {inspected && <AuditPayload row={inspected} onCopy={onCopy} />}
      </SlideOver>
    </section>
  );
}

/**
 * The body of the payload inspector: the pretty-printed JSON, then the two
 * digests that make the record verifiable by hand — this record's hash and the
 * one it chains to. Both are rendered in full, because a truncated hash cannot
 * be checked against anything, and both are copyable because the check is
 * usually done somewhere else.
 */
function AuditPayload({
  row,
  onCopy,
}: {
  row: SecurityAuditPage["rows"][number];
  onCopy: (value: string) => void;
}) {
  const { t, d } = useI18n();
  /*
   * `detail_json` is the payload the server already parsed. Prefer it; the raw
   * `detail` string is only the fallback for text that was not valid JSON, which
   * is exactly the case `prettyPayload` exists to handle.
   */
  const payload = prettyPayload(row.detail_json ?? row.detail);

  return (
    <div className="space-y-4">
      <dl className="grid gap-2 text-[12px] sm:grid-cols-2">
        <div>
          <dt className="label">{t("sc.audit.colWhen")}</dt>
          <dd className="tabular-nums text-[var(--text)]">{d(row.created_at)}</dd>
        </div>
        <div>
          <dt className="label">{t("sc.audit.colActor")}</dt>
          <dd className="break-all text-[var(--text)]">{row.actor_email || "—"}</dd>
        </div>
      </dl>

      <div>
        <div className="mb-1 flex items-center justify-between gap-2">
          <p className="label mb-0">{t("sc.audit.payloadLabel")}</p>
          {payload && (
            <button
              type="button"
              className="btn btn-ghost px-2 py-0.5 text-[11px]"
              onClick={() => onCopy(payload)}
            >
              <IconCopy size={11} />
              <span>{t("common.copy")}</span>
            </button>
          )}
        </div>
        {payload ? (
          <pre className="max-h-[340px] overflow-auto whitespace-pre-wrap break-words rounded-[9px] border border-line bg-[var(--bg-soft)] px-3 py-2 font-mono text-[11.5px] leading-relaxed text-[var(--text)] scrollbar-thin">
            {payload}
          </pre>
        ) : (
          <p className="rounded-[9px] border border-line bg-tint-3 px-3 py-2 text-[11.5px] text-mute">
            {t("sc.audit.payloadNone")}
          </p>
        )}
      </div>

      <div className="border-t border-line pt-3">
        <p className="label">{t("sc.audit.hashLabel")}</p>
        <code className="block select-all break-all font-mono text-[11px] leading-relaxed text-[var(--text)]">
          {row.hash}
        </code>
      </div>

      <div>
        <p className="label">{t("sc.audit.previousHashLabel")}</p>
        {row.previous_hash ? (
          <code className="block select-all break-all font-mono text-[11px] leading-relaxed text-dim">
            {row.previous_hash}
          </code>
        ) : (
          <p className="flex items-center gap-1.5 text-[11.5px] text-mute">
            <IconClock size={11} />
            <span>{t("sc.audit.genesis")}</span>
          </p>
        )}
      </div>
    </div>
  );
}
