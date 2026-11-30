"use client";

/**
 * Enterprise identity: single sign-on, provisioning, group mapping, activity.
 *
 * WHY THIS PAGE EXISTS
 * The backend has implemented OIDC, SAML 2.0 and SCIM 2.0 since 7.2.0 — signed
 * assertion validation, PKCE, JWKS rotation, replay protection, bearer-token
 * rotation, explicit group-to-role mapping, all covered by tests. Eighteen routes
 * had no frontend at all, so the capability was unreachable in practice: an admin
 * would have had to hand-write HTTP requests to configure Entra ID.
 *
 * WHAT THIS PAGE REFUSES TO DO
 *   * It never shows a client secret. `oidc_client_secret` is write-only on the
 *     server; the field renders "a secret is stored" and an empty input, so no
 *     code path can imply the value is readable.
 *   * It never offers "administrator" in the default-role or group-mapping
 *     selectors. A provisioning rule that can grant admin turns the identity
 *     provider into a privilege-escalation path, and the server refuses it too —
 *     the UI just does not tempt anyone into the 422.
 *   * It never shows a saved configuration as enabled. `is_enabled` is a separate
 *     switch and the status pill reads the real flag.
 *   * It never invents a redirect URL. Those come from `GET /api/sso/presets`,
 *     which builds them from the deployment's public origin.
 *
 * PERMISSIONS
 * Every endpoint here is `require_admin`. A non-admin gets a real 403 and this
 * page renders a permission-denied state rather than an empty form — hiding a
 * menu item is not an access control, and showing a disabled form would suggest
 * the data is merely unavailable.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { StatusBadge } from "@/components/ui/DataTable";
import { Empty } from "@/components/ui/Empty";
import { SlideOver } from "@/components/ui/SlideOver";
import { useToast } from "@/components/ui/Toast";
import { ApiError, api, getSelectedClient } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import type { MessageKey } from "@/lib/i18n";
import {
  IconAlert, IconCheck, IconClipboard, IconClose, IconGlobe, IconKey,
  IconLock, IconPlus, IconRefresh, IconShield,
} from "@/components/ui/Icons";

/* ────────────────────────────────────────────────────────────────── types */

type Preset = {
  id: string;
  protocol: "oidc" | "saml";
  display_name: string;
  discovery_url?: string;
  scopes?: string;
  email_claim?: string;
  name_claim?: string;
  help?: string;
};

type PresetsOut = {
  presets: Preset[];
  oidc_callback_url: string;
  saml_acs_url: string;
  sp_entity_id: string;
};

type SsoConfig = {
  protocol: "oidc" | "saml";
  preset?: string;
  display_name?: string;
  is_enabled?: boolean;
  issuer?: string;
  discovery_url?: string;
  client_id?: string;
  has_client_secret?: boolean;
  scopes?: string;
  email_claim?: string;
  name_claim?: string;
  saml_entity_id?: string;
  saml_sso_url?: string;
  saml_slo_url?: string;
  saml_audience?: string;
  has_saml_certificate?: boolean;
  auto_provision?: boolean;
  default_role?: string;
  allowed_email_domains?: string;
};

type ConfigOut = { configurations: SsoConfig[] };

type IdentityStatus = {
  sso: { protocol: string; enabled: boolean; preset: string; display_name: string }[];
  sso_enabled_count: number;
  scim: {
    total_tokens: number;
    active_tokens: number;
    group_mappings: number;
    active_group_mappings: number;
  };
  enforced_mfa: boolean;
};

type ScimToken = {
  id: string;
  label: string;
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
};

type GroupMapping = {
  id: string;
  group_key: string;
  display_name: string;
  role: string;
  is_active: boolean;
};

type ScimEvent = {
  id: string;
  event_type: string;
  actor: string;
  created_at: string;
};

type Tab = "sso" | "scim" | "groups" | "events";

/** Roles offered in provisioning selectors. Administrator is deliberately absent. */
const PROVISION_ROLES = ["employee", "auditor", "compliance_manager"] as const;

/* ────────────────────────────────────────────────────────────────── helpers */

/**
 * Copy a value without revealing what it was, and without a false success.
 *
 * `navigator.clipboard` is unavailable on an insecure origin. Falling back to a
 * silent `catch` would leave the button lying, so the failure is surfaced.
 */
async function copyValue(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
    const el = document.createElement("textarea");
    el.value = text;
    el.setAttribute("readonly", "");
    el.style.position = "fixed";
    el.style.opacity = "0";
    document.body.appendChild(el);
    el.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(el);
    return ok;
  } catch {
    return false;
  }
}

function formatDate(value: string | null | undefined): string {
  if (!value) return "";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toISOString().slice(0, 10);
}

/* ────────────────────────────────────────────────────────────────── page */

export default function IdentitySettingsPage() {
  const { t } = useI18n();
  const toast = useToast();

  const [tab, setTab] = useState<Tab>("sso");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [denied, setDenied] = useState(false);

  const [presets, setPresets] = useState<PresetsOut | null>(null);
  const [configs, setConfigs] = useState<SsoConfig[]>([]);
  const [status, setStatus] = useState<IdentityStatus | null>(null);
  const [tokens, setTokens] = useState<ScimToken[]>([]);
  const [groups, setGroups] = useState<GroupMapping[]>([]);
  const [events, setEvents] = useState<ScimEvent[]>([]);

  const [editing, setEditing] = useState<SsoConfig | null>(null);
  const [issuedToken, setIssuedToken] = useState<string | null>(null);

  /* ------------------------------------------------------------- loading */
  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    setDenied(false);
    try {
      const [p, c, s] = await Promise.all([
        api<PresetsOut>("/api/sso/presets"),
        api<ConfigOut>("/api/sso/configuration"),
        api<IdentityStatus>("/api/identity/status"),
      ]);
      setPresets(p);
      setConfigs(c.configurations ?? []);
      setStatus(s);
    } catch (err) {
      if (err instanceof ApiError && (err.status === 403 || err.status === 401)) {
        setDenied(true);
      } else {
        setError(err instanceof Error ? err.message : t("idp.loadFailed"));
      }
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => { void load(); }, [load]);

  // SCIM and group data are only fetched when their tab is opened. Loading every
  // tab up front would issue three requests for two panels the user may never
  // look at, on a page an admin visits to flip one switch.
  const loadScim = useCallback(async () => {
    try {
      const [tk, gr] = await Promise.all([
        api<ScimToken[]>("/api/identity/scim/tokens"),
        api<GroupMapping[]>("/api/identity/scim/groups"),
      ]);
      setTokens(Array.isArray(tk) ? tk : []);
      setGroups(Array.isArray(gr) ? gr : []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("idp.loadFailed"));
    }
  }, [t, toast]);

  const loadEvents = useCallback(async () => {
    try {
      const ev = await api<ScimEvent[]>("/api/identity/scim/events");
      setEvents(Array.isArray(ev) ? ev : []);
    } catch {
      // A missing events feed is not a page failure; the tab says so.
      setEvents([]);
    }
  }, []);

  useEffect(() => {
    if (tab === "scim" || tab === "groups") void loadScim();
    if (tab === "events") void loadEvents();
  }, [tab, loadScim, loadEvents]);

  const configFor = useMemo(() => {
    const map = new Map<string, SsoConfig>();
    for (const c of configs) map.set(c.protocol, c);
    return map;
  }, [configs]);

  /* -------------------------------------------------------------- render */
  if (denied) {
    return (
      <AppShell>
        <div className="shell py-10">
          <Empty
            title={t("idp.permissionDenied")}
            body={t("idp.permissionDeniedBody")}
            action={<Link href="/dashboard" className="btn-ghost">{t("nav.readiness")}</Link>}
          />
        </div>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <div className="shell py-8">
        {/* ---- header ---- */}
        <header className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-[62ch]">
            <p className="eyebrow">{t("nav.group.admin")}</p>
            <h1 className="mt-1.5 h1">{t("idp.title")}</h1>
            <p className="mt-2 text-[13px] leading-relaxed text-dim">{t("idp.subtitle")}</p>
          </div>
          <button
            type="button"
            onClick={() => void load()}
            className="btn-ghost"
            disabled={loading}
          >
            <IconRefresh size={13} className={loading ? "animate-spin" : ""} />
            {t("idp.retry")}
          </button>
        </header>

        {error && (
          <div role="alert" className="mt-4 flex items-start gap-2 rounded-[var(--radius)] border border-bad-border bg-bad-soft px-3.5 py-2.5 text-[12.5px] text-bad">
            <IconAlert size={14} className="mt-0.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {/* ---- overview ---- */}
        {status && (
          <section className="mt-6" aria-labelledby="idp-overview">
            <h2 id="idp-overview" className="panel-title">{t("idp.overviewTitle")}</h2>
            <div className="mt-2.5 grid gap-px overflow-hidden rounded-[var(--radius)] border border-line bg-[var(--line)] sm:grid-cols-2 lg:grid-cols-4">
              <Stat
                label={t("idp.overviewSso")}
                value={t("idp.overviewSsoOn", {
                  on: status.sso_enabled_count,
                  total: Math.max(status.sso.length, 1) === 1 && status.sso.length === 0 ? 0 : status.sso.length,
                })}
                tone={status.sso_enabled_count > 0 ? "ok" : "mute"}
              />
              <Stat
                label={t("idp.overviewTokens")}
                value={t("idp.overviewTokensOn", { on: status.scim.active_tokens })}
                tone={status.scim.active_tokens > 0 ? "ok" : "mute"}
              />
              <Stat
                label={t("idp.overviewGroups")}
                value={t("idp.overviewGroupsOn", { on: status.scim.active_group_mappings })}
                tone={status.scim.active_group_mappings > 0 ? "info" : "mute"}
              />
              <Stat
                label={t("idp.overviewMfa")}
                value={status.enforced_mfa ? t("idp.overviewMfaOn") : t("idp.overviewMfaOff")}
                tone={status.enforced_mfa ? "ok" : "warn"}
              />
            </div>
          </section>
        )}

        {/* ---- tabs ---- */}
        <div role="tablist" aria-label={t("idp.title")} className="mt-7 flex flex-wrap gap-1 border-b border-line">
          {([
            ["sso", "idp.tabSso"],
            ["scim", "idp.tabScim"],
            ["groups", "idp.tabGroups"],
            ["events", "idp.tabEvents"],
          ] as [Tab, MessageKey][]).map(([id, key]) => (
            <button
              key={id}
              role="tab"
              type="button"
              aria-selected={tab === id}
              onClick={() => setTab(id)}
              className={`-mb-px border-b-2 px-3 py-2 text-[12.5px] font-medium transition ${
                tab === id
                  ? "border-[var(--accent)] text-[var(--text)]"
                  : "border-transparent text-mute hover:text-dim"
              }`}
            >
              {t(key)}
            </button>
          ))}
        </div>

        <div className="mt-5">
          {tab === "sso" && (
            <SsoTab
              presets={presets}
              configFor={configFor}
              loading={loading}
              onEdit={setEditing}
              onReload={load}
            />
          )}
          {tab === "scim" && (
            <ScimTab
              tokens={tokens}
              issuedToken={issuedToken}
              onIssue={setIssuedToken}
              onReload={loadScim}
            />
          )}
          {tab === "groups" && (
            <GroupsTab groups={groups} onReload={loadScim} />
          )}
          {tab === "events" && <EventsTab events={events} />}
        </div>
      </div>

      {/* ---- editor ---- */}
      {editing && (
        <ConfigEditor
          initial={editing}
          presets={presets}
          onClose={() => setEditing(null)}
          onSaved={async () => { setEditing(null); await load(); }}
        />
      )}
    </AppShell>
  );
}

/* ─────────────────────────────────────────────────────────────── subviews */

function Stat({ label, value, tone }: { label: string; value: string; tone: "ok" | "warn" | "info" | "mute" }) {
  const color =
    tone === "ok" ? "text-ok" : tone === "warn" ? "text-warn" : tone === "info" ? "text-info" : "text-mute";
  return (
    <div className="bg-[var(--surface)] px-4 py-3">
      <p className="panel-title !text-[9.5px]">{label}</p>
      <p className={`mt-1 font-mono text-[13px] tabular-nums ${color}`}>{value}</p>
    </div>
  );
}

function SsoTab({
  presets, configFor, loading, onEdit, onReload,
}: {
  presets: PresetsOut | null;
  configFor: Map<string, SsoConfig>;
  loading: boolean;
  onEdit: (c: SsoConfig) => void;
  onReload: () => Promise<void>;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);

  async function setEnabled(protocol: string, enabled: boolean) {
    setBusy(protocol);
    try {
      await api(`/api/sso/configuration/${protocol}`, {
        method: "PUT",
        body: JSON.stringify({ is_enabled: enabled }),
      });
      toast.success(enabled ? t("idp.enabled") : t("idp.disabled"));
      await onReload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("idp.saveFailed"));
    } finally {
      setBusy(null);
    }
  }

  if (loading && !presets) {
    return <div className="shimmer h-40 rounded-[var(--radius)]" />;
  }

  if (!presets) {
    return <Empty title={t("idp.loadFailed")} body={t("idp.retry")} />;
  }

  if (presets.presets.length === 0) {
    return <Empty title={t("idp.nothingConfigured")} body={t("idp.nothingConfiguredBody")} />;
  }

  return (
    <div className="space-y-6">
      {/* ---- guided setup values ---- */}
      <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
        <h2 className="panel-title">{t("idp.setupTitle")}</h2>
        <p className="mt-1.5 text-[12px] leading-relaxed text-dim">{t("idp.setupBody")}</p>
        <div className="mt-3 space-y-2">
          <CopyRow label={t("idp.callbackUrl")} value={presets.oidc_callback_url} />
          <CopyRow label={t("idp.acsUrl")} value={presets.saml_acs_url} />
          <CopyRow label={t("idp.entityId")} value={presets.sp_entity_id} />
        </div>
      </section>

      {/* ---- providers ---- */}
      <section>
        <h2 className="panel-title">{t("idp.providersTitle")}</h2>
        <div className="mt-2.5 grid gap-2.5 sm:grid-cols-2 xl:grid-cols-3">
          {presets.presets.map((preset) => {
            const cfg = configFor.get(preset.protocol);
            const enabled = !!cfg?.is_enabled;
            const configured = !!cfg;
            return (
              <article
                key={`${preset.protocol}-${preset.id}`}
                className="flex flex-col rounded-[var(--radius)] border border-line bg-[var(--surface)] p-3.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <h3 className="truncate text-[13.5px] font-semibold">{preset.display_name}</h3>
                    <p className="mt-0.5 font-mono text-[10px] uppercase tracking-[.08em] text-mute">
                      {preset.protocol.toUpperCase()}
                    </p>
                  </div>
                  <StatusBadge
                    value={enabled ? "ok" : configured ? "warn" : "muted"}
                    label={
                      enabled ? t("idp.statusEnabled")
                        : configured ? t("idp.statusDisabled")
                          : t("idp.statusUnset")
                    }
                  />
                </div>

                {preset.help && (
                  <p className="mt-2 line-clamp-3 text-[11.5px] leading-relaxed text-dim">{preset.help}</p>
                )}

                <div className="mt-auto flex items-center gap-2 pt-3">
                  <button
                    type="button"
                    className="btn-ghost"
                    onClick={() => onEdit({
                      protocol: preset.protocol,
                      preset: preset.id,
                      display_name: cfg?.display_name || preset.display_name,
                      ...(cfg ?? {}),
                    })}
                  >
                    {configured ? t("idp.configure") : t("idp.configure")}
                  </button>
                  {configured && (
                    <button
                      type="button"
                      className="btn-ghost"
                      disabled={busy === preset.protocol}
                      onClick={() => void setEnabled(preset.protocol, !enabled)}
                    >
                      {enabled ? t("idp.disable") : t("idp.enable")}
                    </button>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      </section>
    </div>
  );
}

function CopyRow({ label, value }: { label: string; value: string }) {
  const { t } = useI18n();
  const toast = useToast();
  const [done, setDone] = useState(false);

  async function copy() {
    const ok = await copyValue(value);
    if (!ok) {
      toast.error(t("idp.copyFailed"));
      return;
    }
    setDone(true);
    window.setTimeout(() => setDone(false), 1600);
  }

  return (
    <div className="flex flex-wrap items-center gap-2 rounded-[var(--radius-sm)] border border-line-soft bg-[var(--bg-soft)] px-2.5 py-1.5">
      <span className="panel-title !text-[9px] !tracking-[.1em]">{label}</span>
      <code className="min-w-0 flex-1 truncate font-mono text-[11px] text-dim">{value}</code>
      <button type="button" onClick={() => void copy()} className="btn-ghost !px-2 !py-1 !text-[11px]">
        {done ? <IconCheck size={11} /> : <IconClipboard size={11} />}
        {done ? t("idp.copied") : t("idp.copy")}
      </button>
    </div>
  );
}

function ScimTab({
  tokens, issuedToken, onIssue, onReload,
}: {
  tokens: ScimToken[];
  issuedToken: string | null;
  onIssue: (v: string | null) => void;
  onReload: () => Promise<void>;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [label, setLabel] = useState("");
  const [expiry, setExpiry] = useState("");
  const [busy, setBusy] = useState(false);

  async function issue() {
    setBusy(true);
    try {
      const days = expiry.trim() ? Number(expiry) : null;
      const res = await api<{ token: string }>("/api/identity/scim/tokens", {
        method: "POST",
        body: JSON.stringify({
          label: label.trim(),
          expires_in_days: Number.isFinite(days as number) ? days : null,
        }),
      });
      onIssue(res.token);
      setOpen(false);
      setLabel("");
      setExpiry("");
      toast.success(t("idp.scimTokenCreated"));
      await onReload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("idp.saveFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function revoke(id: string) {
    if (!window.confirm(t("idp.scimRevokeConfirm"))) return;
    try {
      await api(`/api/identity/scim/tokens/${id}`, { method: "DELETE" });
      toast.success(t("idp.scimRevoked"));
      await onReload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("idp.saveFailed"));
    }
  }

  async function rotate(id: string) {
    if (!window.confirm(t("idp.scimRotateConfirm"))) return;
    try {
      const res = await api<{ token: string }>(`/api/identity/scim/tokens/${id}/rotate`, {
        method: "POST",
      });
      onIssue(res.token);
      toast.success(t("idp.scimRotated"));
      await onReload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("idp.saveFailed"));
    }
  }

  return (
    <div className="space-y-5">
      <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="max-w-[62ch]">
            <h2 className="panel-title">{t("idp.scimTitle")}</h2>
            <p className="mt-1.5 text-[12px] leading-relaxed text-dim">{t("idp.scimBody")}</p>
          </div>
          <button type="button" className="btn-primary" onClick={() => setOpen(true)}>
            <IconPlus size={13} />
            {t("idp.scimIssue")}
          </button>
        </div>

        {/* The token is shown exactly once, by design: only its hash is stored. */}
        {issuedToken && (
          <div className="mt-4 rounded-[var(--radius-sm)] border border-warn-border bg-warn-soft p-3">
            <p className="flex items-start gap-2 text-[11.5px] leading-relaxed text-warn">
              <IconLock size={13} className="mt-0.5 shrink-0" />
              <span>{t("idp.scimTokenOnce")}</span>
            </p>
            <CopyRow label="Bearer" value={issuedToken} />
            <button
              type="button"
              className="btn-ghost mt-2 !text-[11px]"
              onClick={() => onIssue(null)}
            >
              <IconClose size={11} />
              {t("common.close")}
            </button>
          </div>
        )}

        {tokens.length === 0 ? (
          <p className="mt-4 text-[12px] text-mute">{t("idp.scimEmpty")}</p>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-[12px]">
              <thead>
                <tr className="border-b border-line text-start">
                  <th className="panel-title !text-[9px] py-2 text-start">{t("idp.scimLabel")}</th>
                  <th className="panel-title !text-[9px] py-2 text-start">{t("idp.scimCreated")}</th>
                  <th className="panel-title !text-[9px] py-2 text-start">{t("idp.scimLastUsed")}</th>
                  <th className="panel-title !text-[9px] py-2 text-start">{t("idp.scimExpires")}</th>
                  <th className="panel-title !text-[9px] py-2 text-start">{t("shell.role.admin")}</th>
                  <th className="py-2" />
                </tr>
              </thead>
              <tbody>
                {tokens.map((tk) => {
                  const revoked = !!tk.revoked_at;
                  return (
                    <tr key={tk.id} className="border-b border-line-soft">
                      <td className="py-2 pe-3">{tk.label || "—"}</td>
                      <td className="py-2 pe-3 font-mono tabular-nums text-mute">{formatDate(tk.created_at)}</td>
                      <td className="py-2 pe-3 font-mono tabular-nums text-mute">
                        {tk.last_used_at ? formatDate(tk.last_used_at) : t("idp.scimNever")}
                      </td>
                      <td className="py-2 pe-3 font-mono tabular-nums text-mute">
                        {tk.expires_at ? formatDate(tk.expires_at) : t("idp.scimNoExpiry")}
                      </td>
                      <td className="py-2 pe-3">
                        <StatusBadge
                          value={revoked ? "muted" : "ok"}
                          label={revoked ? t("idp.scimInactive") : t("idp.scimActive")}
                        />
                      </td>
                      <td className="py-2 text-end">
                        {!revoked && (
                          <span className="inline-flex gap-1">
                            <button type="button" className="btn-ghost !px-2 !py-1 !text-[11px]" onClick={() => void rotate(tk.id)}>
                              {t("idp.scimRotate")}
                            </button>
                            <button type="button" className="btn-ghost !px-2 !py-1 !text-[11px]" onClick={() => void revoke(tk.id)}>
                              {t("idp.scimRevoke")}
                            </button>
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {open && (
        <SlideOver open title={t("idp.scimIssue")} onClose={() => setOpen(false)}>
          <div className="space-y-3.5">
            <Field label={t("idp.scimLabel")} hint={t("idp.scimLabelHint")}>
              <input className="input" value={label} onChange={(e) => setLabel(e.target.value)} maxLength={120} />
            </Field>
            <Field label={t("idp.scimExpiry")} hint={t("idp.scimExpiryHint")}>
              <input
                className="input font-mono"
                inputMode="numeric"
                value={expiry}
                onChange={(e) => setExpiry(e.target.value.replace(/\D/g, ""))}
                placeholder="365"
              />
            </Field>
            <div className="flex justify-end gap-2 pt-1">
              <button type="button" className="btn-ghost" onClick={() => setOpen(false)}>{t("common.cancel")}</button>
              <button type="button" className="btn-primary" disabled={busy} onClick={() => void issue()}>
                {busy ? t("idp.saving") : t("idp.scimIssue")}
              </button>
            </div>
          </div>
        </SlideOver>
      )}
    </div>
  );
}

function GroupsTab({ groups, onReload }: { groups: GroupMapping[]; onReload: () => Promise<void> }) {
  const { t } = useI18n();
  const toast = useToast();
  const [key, setKey] = useState("");
  const [display, setDisplay] = useState("");
  const [role, setRole] = useState<string>("employee");
  const [busy, setBusy] = useState(false);

  async function add() {
    if (!key.trim()) return;
    setBusy(true);
    try {
      await api("/api/identity/scim/groups", {
        method: "POST",
        body: JSON.stringify({
          group_key: key.trim(),
          display_name: display.trim(),
          role,
          is_active: true,
        }),
      });
      toast.success(t("idp.groupAdded"));
      setKey("");
      setDisplay("");
      await onReload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("idp.groupAddFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function changeRole(id: string, next: string) {
    try {
      await api(`/api/identity/scim/groups/${id}/role`, {
        method: "PUT",
        body: JSON.stringify({ role: next }),
      });
      await onReload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("idp.saveFailed"));
    }
  }

  async function remove(id: string) {
    if (!window.confirm(t("idp.groupRemoveConfirm"))) return;
    try {
      await api(`/api/identity/scim/groups/${id}`, { method: "DELETE" });
      toast.success(t("idp.groupRemoved"));
      await onReload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("idp.saveFailed"));
    }
  }

  return (
    <div className="space-y-5">
      <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
        <h2 className="panel-title">{t("idp.groupsTitle")}</h2>
        <p className="mt-1.5 text-[12px] leading-relaxed text-dim">{t("idp.groupsBody")}</p>

        <div className="mt-3.5 grid gap-2.5 sm:grid-cols-[1fr_1fr_auto_auto] sm:items-end">
          <Field label={t("idp.groupKey")} hint={t("idp.groupKeyHint")}>
            <input className="input font-mono" value={key} onChange={(e) => setKey(e.target.value)} maxLength={200} />
          </Field>
          <Field label={t("idp.groupDisplay")}>
            <input className="input" value={display} onChange={(e) => setDisplay(e.target.value)} maxLength={200} />
          </Field>
          <Field label={t("idp.groupRole")}>
            <select className="input" value={role} onChange={(e) => setRole(e.target.value)}>
              {PROVISION_ROLES.map((r) => (
                <option key={r} value={r}>{r.replace(/_/g, " ")}</option>
              ))}
            </select>
          </Field>
          <button type="button" className="btn-primary" disabled={busy || !key.trim()} onClick={() => void add()}>
            <IconPlus size={13} />
            {t("idp.groupAdd")}
          </button>
        </div>

        <p className="mt-2 flex items-start gap-1.5 text-[11px] leading-relaxed text-mute">
          <IconShield size={11} className="mt-0.5 shrink-0" />
          <span>{t("idp.groupNoAdmin")}</span>
        </p>

        {groups.length === 0 ? (
          <p className="mt-4 text-[12px] text-mute">{t("idp.groupsEmpty")}</p>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-[12px]">
              <thead>
                <tr className="border-b border-line">
                  <th className="panel-title !text-[9px] py-2 text-start">{t("idp.groupKey")}</th>
                  <th className="panel-title !text-[9px] py-2 text-start">{t("idp.groupDisplay")}</th>
                  <th className="panel-title !text-[9px] py-2 text-start">{t("idp.groupRole")}</th>
                  <th className="panel-title !text-[9px] py-2 text-start">{t("idp.scimActive")}</th>
                  <th className="py-2" />
                </tr>
              </thead>
              <tbody>
                {groups.map((g) => (
                  <tr key={g.id} className="border-b border-line-soft">
                    <td className="py-2 pe-3 font-mono text-[11px]">{g.group_key}</td>
                    <td className="py-2 pe-3">{g.display_name || "—"}</td>
                    <td className="py-2 pe-3">
                      <select
                        className="input !py-1 !text-[11px]"
                        value={g.role}
                        onChange={(e) => void changeRole(g.id, e.target.value)}
                      >
                        {PROVISION_ROLES.map((r) => (
                          <option key={r} value={r}>{r.replace(/_/g, " ")}</option>
                        ))}
                      </select>
                    </td>
                    <td className="py-2 pe-3">
                      <StatusBadge value={g.is_active ? "ok" : "muted"} label={g.is_active ? t("idp.scimActive") : t("idp.scimInactive")} />
                    </td>
                    <td className="py-2 text-end">
                      <button type="button" className="btn-ghost !px-2 !py-1 !text-[11px]" onClick={() => void remove(g.id)}>
                        {t("idp.remove")}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function EventsTab({ events }: { events: ScimEvent[] }) {
  const { t } = useI18n();
  if (events.length === 0) {
    return <Empty title={t("idp.eventsEmpty")} body={t("idp.eventsFailed")} />;
  }
  return (
    <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
      <h2 className="panel-title">{t("idp.eventsTitle")}</h2>
      <div className="mt-3 overflow-x-auto">
        <table className="w-full text-[12px]">
          <thead>
            <tr className="border-b border-line">
              <th className="panel-title !text-[9px] py-2 text-start">{t("idp.eventType")}</th>
              <th className="panel-title !text-[9px] py-2 text-start">{t("idp.eventActor")}</th>
              <th className="panel-title !text-[9px] py-2 text-start">{t("idp.eventWhen")}</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.id} className="border-b border-line-soft">
                <td className="py-2 pe-3 font-mono text-[11px]">{e.event_type}</td>
                <td className="py-2 pe-3 text-dim">{e.actor || "—"}</td>
                <td className="py-2 pe-3 font-mono tabular-nums text-mute">{formatDate(e.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/* ────────────────────────────────────────────────────────── config editor */

function ConfigEditor({
  initial, presets, onClose, onSaved,
}: {
  initial: SsoConfig;
  presets: PresetsOut | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const [form, setForm] = useState<SsoConfig>(initial);
  const [secret, setSecret] = useState("");
  const [cert, setCert] = useState("");
  const [busy, setBusy] = useState(false);
  const [validating, setValidating] = useState(false);

  const isOidc = form.protocol === "oidc";

  function set<K extends keyof SsoConfig>(key: K, value: SsoConfig[K]) {
    setForm((f) => ({ ...f, [key]: value }));
  }

  /** Apply a preset's published endpoints without clobbering anything typed. */
  function applyPreset(presetId: string) {
    const p = presets?.presets.find((x) => x.id === presetId && x.protocol === form.protocol);
    if (!p) return;
    setForm((f) => ({
      ...f,
      preset: presetId,
      display_name: f.display_name || p.display_name,
      discovery_url: f.discovery_url || p.discovery_url || "",
      scopes: f.scopes || p.scopes || "",
      email_claim: f.email_claim || p.email_claim || "",
      name_claim: f.name_claim || p.name_claim || "",
    }));
  }

  async function save() {
    setBusy(true);
    try {
      // Secrets are only sent when the administrator typed one. An empty field
      // means "leave the stored ciphertext alone", which is why the server treats
      // the field as write-only rather than round-tripping it.
      const body: Record<string, unknown> = { ...form };
      delete body.has_client_secret;
      delete body.has_saml_certificate;
      if (secret.trim()) body.oidc_client_secret = secret.trim();
      if (cert.trim()) body.saml_idp_certificate = cert.trim();

      await api(`/api/sso/configuration/${form.protocol}`, {
        method: "PUT",
        body: JSON.stringify(body),
      });
      toast.success(t("idp.saved"));
      await onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("idp.saveFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function validate() {
    setValidating(true);
    try {
      await api(`/api/sso/configuration/${form.protocol}/validate`, { method: "POST" });
      toast.success(t("idp.validateOk"));
    } catch (err) {
      toast.error(
        err instanceof Error ? `${t("idp.validateFailed")}: ${err.message}` : t("idp.validateFailed"),
      );
    } finally {
      setValidating(false);
    }
  }

  return (
    <SlideOver open title={`${form.protocol.toUpperCase()} · ${form.display_name || ""}`} onClose={onClose}>
      <div className="space-y-4">
        {presets && (
          <Field label={t("idp.protocol")} hint={t("idp.presetHint")}>
            <select
              className="input"
              value={form.preset || ""}
              onChange={(e) => applyPreset(e.target.value)}
            >
              <option value="">—</option>
              {presets.presets
                .filter((p) => p.protocol === form.protocol)
                .map((p) => (
                  <option key={p.id} value={p.id}>{p.display_name}</option>
                ))}
            </select>
          </Field>
        )}

        <Field label={t("idp.fieldDisplayName")} hint={t("idp.fieldDisplayNameHint")}>
          <input className="input" value={form.display_name || ""} onChange={(e) => set("display_name", e.target.value)} maxLength={120} />
        </Field>

        {isOidc ? (
          <>
            <h3 className="panel-title pt-1">{t("idp.oidcTitle")}</h3>
            <Field label={t("idp.fieldIssuer")} hint={t("idp.fieldIssuerHint")}>
              <input className="input font-mono !text-[11.5px]" value={form.issuer || ""} onChange={(e) => set("issuer", e.target.value)} />
            </Field>
            <Field label={t("idp.fieldDiscovery")} hint={t("idp.fieldDiscoveryHint")}>
              <input className="input font-mono !text-[11.5px]" value={form.discovery_url || ""} onChange={(e) => set("discovery_url", e.target.value)} />
            </Field>
            <Field label={t("idp.fieldClientId")}>
              <input className="input font-mono !text-[11.5px]" value={form.client_id || ""} onChange={(e) => set("client_id", e.target.value)} />
            </Field>
            <Field
              label={t("idp.fieldClientSecret")}
              hint={form.has_client_secret ? t("idp.fieldClientSecretSet") : t("idp.fieldClientSecretUnset")}
            >
              <input
                className="input font-mono !text-[11.5px]"
                type="password"
                autoComplete="new-password"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder={form.has_client_secret ? "••••••••" : ""}
              />
            </Field>
            <div className="grid grid-cols-2 gap-2.5">
              <Field label={t("idp.fieldScopes")} hint={t("idp.fieldScopesHint")}>
                <input className="input font-mono !text-[11.5px]" value={form.scopes || ""} onChange={(e) => set("scopes", e.target.value)} />
              </Field>
              <Field label={t("idp.fieldEmailClaim")}>
                <input className="input font-mono !text-[11.5px]" value={form.email_claim || ""} onChange={(e) => set("email_claim", e.target.value)} />
              </Field>
            </div>
          </>
        ) : (
          <>
            <h3 className="panel-title pt-1">{t("idp.samlTitle")}</h3>
            <Field label={t("idp.fieldSamlEntityId")}>
              <input className="input font-mono !text-[11.5px]" value={form.saml_entity_id || ""} onChange={(e) => set("saml_entity_id", e.target.value)} />
            </Field>
            <Field label={t("idp.fieldSamlSsoUrl")}>
              <input className="input font-mono !text-[11.5px]" value={form.saml_sso_url || ""} onChange={(e) => set("saml_sso_url", e.target.value)} />
            </Field>
            <Field label={t("idp.fieldSamlSloUrl")}>
              <input className="input font-mono !text-[11.5px]" value={form.saml_slo_url || ""} onChange={(e) => set("saml_slo_url", e.target.value)} />
            </Field>
            <Field
              label={t("idp.fieldSamlCert")}
              hint={form.has_saml_certificate ? t("idp.fieldClientSecretSet") : t("idp.fieldSamlCertHint")}
            >
              <textarea
                className="input min-h-[90px] font-mono !text-[10.5px]"
                value={cert}
                onChange={(e) => setCert(e.target.value)}
                placeholder="-----BEGIN CERTIFICATE-----"
              />
            </Field>
            <Field label={t("idp.fieldSamlAudience")}>
              <input className="input font-mono !text-[11.5px]" value={form.saml_audience || ""} onChange={(e) => set("saml_audience", e.target.value)} />
            </Field>
          </>
        )}

        <h3 className="panel-title pt-1">{t("idp.policyTitle")}</h3>
        <p className="-mt-1.5 text-[11.5px] leading-relaxed text-dim">{t("idp.policyBody")}</p>

        <label className="flex items-start gap-2 text-[12px]">
          <input
            type="checkbox"
            className="mt-0.5"
            checked={!!form.auto_provision}
            onChange={(e) => set("auto_provision", e.target.checked)}
          />
          <span>
            <span className="font-medium">{t("idp.fieldAutoProvision")}</span>
            <span className="mt-0.5 block text-[11px] leading-relaxed text-mute">
              {t("idp.fieldAutoProvisionHint")}
            </span>
          </span>
        </label>

        <Field label={t("idp.fieldDefaultRole")} hint={t("idp.fieldDefaultRoleHint")}>
          <select
            className="input"
            value={form.default_role || "employee"}
            onChange={(e) => set("default_role", e.target.value)}
          >
            {PROVISION_ROLES.map((r) => (
              <option key={r} value={r}>{r.replace(/_/g, " ")}</option>
            ))}
          </select>
        </Field>

        <Field label={t("idp.fieldAllowedDomains")} hint={t("idp.fieldAllowedDomainsHint")}>
          <input
            className="input font-mono !text-[11.5px]"
            value={form.allowed_email_domains || ""}
            onChange={(e) => set("allowed_email_domains", e.target.value)}
            placeholder="acme.com, acme.ma"
          />
        </Field>

        <div className="flex flex-wrap justify-end gap-2 border-t border-line pt-3">
          <button type="button" className="btn-ghost" onClick={onClose}>{t("common.cancel")}</button>
          <button type="button" className="btn-ghost" disabled={validating} onClick={() => void validate()}>
            {validating ? t("idp.validating") : t("idp.validate")}
          </button>
          <button type="button" className="btn-primary" disabled={busy} onClick={() => void save()}>
            {busy ? t("idp.saving") : t("idp.save")}
          </button>
        </div>
      </div>
    </SlideOver>
  );
}

function Field({
  label, hint, children,
}: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="label">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[10.5px] leading-relaxed text-mute">{hint}</span>}
    </label>
  );
}
