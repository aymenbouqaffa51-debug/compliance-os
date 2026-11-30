"use client";

/**
 * Settings.
 *
 * ORGANISED BY WHAT THE USER CAME TO CHANGE, NOT BY DATABASE TABLE
 * Four sections, each answering one question an operator actually asks:
 *
 *   Profile        who am I here, and what is protecting my account
 *   Organization   what does this workspace look like to a buyer
 *   Preferences    language and appearance
 *   System         is this deployment healthy (read-only, from the probes)
 *
 * WHAT IS DELIBERATELY READ-ONLY
 * Email, role and tenant are shown but not editable. The backend has no endpoint to
 * change a member's own email or role, and a form that posts nowhere is worse than
 * a labelled value. Role changes happen in Security Center by an admin; email changes
 * are not supported at all, so the page says so rather than offering a disabled field
 * that implies the feature exists behind a permission.
 *
 * THE SYSTEM SECTION IS HONEST ABOUT SCOPE
 * `/api/health/readyz` is an authenticated endpoint that reports dependency state. It is
 * rendered here because an operator debugging an integration needs it, and it is
 * labelled as a deployment check rather than a customer-facing metric.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { StatusBadge } from "@/components/ui/DataTable";
import { LanguageToggle, ThemeToggle } from "@/components/ui/ThemeLocale";
import { useToast } from "@/components/ui/Toast";
import { ApiError, api, getSelectedClient } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import type { MessageKey } from "@/lib/i18n";
import {
  IconAlert, IconCheck, IconGlobe, IconKey, IconLock, IconShield,
} from "@/components/ui/Icons";

type Me = {
  id: string;
  email: string;
  role: string;
  tenant_name: string;
  tenant_id?: string;
  totp_enabled: boolean;
};

type ClientRow = {
  id: string;
  legal_name?: string;
  slug?: string;
  sector?: string;
  headcount?: string;
  country?: string;
};

type Ready = {
  ready: boolean;
  failing: string[];
  version: string;
  components: Record<
    string,
    { ok: boolean; detail?: string; dialect?: string; current?: string; head?: string; configured?: boolean }
  >;
};

type Section = "profile" | "org" | "prefs" | "system";

export default function SettingsPage() {
  const { t } = useI18n();
  const toast = useToast();

  const [section, setSection] = useState<Section>("profile");
  const [me, setMe] = useState<Me | null>(null);
  const [client, setClient] = useState<ClientRow | null>(null);
  const [ready, setReady] = useState<Ready | null>(null);
  const [readyFailed, setReadyFailed] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [legalName, setLegalName] = useState("");
  const [sector, setSector] = useState("");
  const [headcount, setHeadcount] = useState("");
  const [saving, setSaving] = useState(false);

  /* --------------------------------------------------------------- load */
  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const profile = await api<Me>("/api/auth/me");
      setMe(profile);

      const clientId = getSelectedClient();
      if (clientId) {
        const row = await api<ClientRow>(`/api/clients/${clientId}`);
        setClient(row);
        setLegalName(row.legal_name || "");
        setSector(row.sector || "");
        setHeadcount(row.headcount || "");
      }

      try {
        const r = await api<Ready>("/api/health/readyz");
        setReady(r);
        setReadyFailed(false);
      } catch {
        setReadyFailed(true);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t("set.loadFailed"));
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => { void load(); }, [load]);

  /* --------------------------------------------------------------- save */
  async function saveOrg() {
    const clientId = getSelectedClient();
    if (!clientId) return;
    setSaving(true);
    try {
      await api(`/api/clients/${clientId}`, {
        method: "PATCH",
        body: JSON.stringify({
          legal_name: legalName,
          sector,
          headcount,
        }),
      });
      toast.success(t("set.saved"));
      await load();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        toast.error(t("set.orgNoWrite"));
      } else {
        toast.error(err instanceof Error ? err.message : t("set.saveFailed"));
      }
    } finally {
      setSaving(false);
    }
  }

  const sections = useMemo(
    () => ([
      ["profile", "set.tabProfile", IconShield],
      ["org", "set.tabOrg", IconGlobe],
      ["prefs", "set.tabPrefs", IconKey],
      ["system", "set.tabSystem", IconLock],
    ] as [Section, MessageKey, (p: { size?: number; className?: string }) => React.JSX.Element][]),
    [],
  );

  return (
    <AppShell>
      <div className="shell py-8">
        <header className="max-w-[62ch]">
          <p className="eyebrow">{t("nav.group.admin")}</p>
          <h1 className="mt-1.5 h1">{t("set.title")}</h1>
          <p className="mt-2 text-[13px] leading-relaxed text-dim">{t("set.subtitle")}</p>
        </header>

        {error && (
          <div role="alert" className="mt-4 flex items-start gap-2 rounded-[var(--radius)] border border-bad-border bg-bad-soft px-3.5 py-2.5 text-[12.5px] text-bad">
            <IconAlert size={14} className="mt-0.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="mt-6 grid gap-6 lg:grid-cols-[190px_minmax(0,1fr)]">
          {/* ---- section nav ---- */}
          <nav aria-label={t("set.title")} className="flex gap-1 overflow-x-auto lg:flex-col">
            {sections.map(([id, key, Icon]) => (
              <button
                key={id}
                type="button"
                aria-current={section === id ? "page" : undefined}
                onClick={() => setSection(id)}
                className={`flex flex-none items-center gap-2 rounded-[var(--radius-sm)] px-2.5 py-1.5 text-[12.5px] transition ${
                  section === id
                    ? "bg-[var(--accent-tint)] font-medium text-[var(--accent-soft-text)]"
                    : "text-dim hover:bg-[var(--tint-3)]"
                }`}
              >
                <Icon size={13} />
                {t(key)}
              </button>
            ))}
          </nav>

          {/* ---- panel ---- */}
          <div className="min-w-0">
            {loading ? (
              <div className="shimmer h-48 rounded-[var(--radius)]" />
            ) : section === "profile" ? (
              <Card title={t("set.profileTitle")} body={t("set.profileBody")}>
                <dl className="grid gap-2.5 sm:grid-cols-2">
                  <Row label={t("set.email")} value={me?.email || "—"} mono />
                  <Row label={t("set.role")} value={me?.role || "—"} />
                  <Row label={t("set.workspace")} value={me?.tenant_name || "—"} />
                  <div>
                    <dt className="panel-title !text-[9px]">{t("set.twoFactor")}</dt>
                    <dd className="mt-1">
                      <StatusBadge
                        value={me?.totp_enabled ? "ok" : "warn"}
                        label={me?.totp_enabled ? t("set.twoFactorOn") : t("set.twoFactorOff")}
                        dot
                      />
                    </dd>
                  </div>
                </dl>

                <p className="mt-3 flex items-start gap-1.5 text-[11px] leading-relaxed text-mute">
                  <IconLock size={11} className="mt-0.5 shrink-0" />
                  <span>{t("set.identityReadOnly")}</span>
                </p>

                <div className="mt-4 flex flex-wrap gap-2">
                  <Link href="/security-center" className="btn-ghost">
                    <IconShield size={13} />
                    {t("set.manageSecurity")}
                  </Link>
                  <Link href="/settings/sso" className="btn-ghost">
                    <IconKey size={13} />
                    {t("nav.sso")}
                  </Link>
                </div>
              </Card>
            ) : section === "org" ? (
              client ? (
                <Card title={t("set.orgTitle")} body={t("set.orgBody")}>
                  <div className="space-y-2.5">
                    <label className="block">
                      <span className="label">{t("set.legalName")}</span>
                      <input
                        className="input"
                        value={legalName}
                        onChange={(e) => setLegalName(e.target.value)}
                      />
                    </label>
                    <div className="grid gap-2.5 sm:grid-cols-2">
                      <label className="block">
                        <span className="label">{t("set.sector")}</span>
                        <input className="input" value={sector} onChange={(e) => setSector(e.target.value)} />
                      </label>
                      <label className="block">
                        <span className="label">{t("set.headcount")}</span>
                        <input className="input" value={headcount} onChange={(e) => setHeadcount(e.target.value)} />
                      </label>
                    </div>
                    <Row label={t("set.slug")} value={client.slug || "—"} mono />
                  </div>
                  <div className="mt-3 flex justify-end gap-2">
                    <button type="button" className="btn-ghost" onClick={() => void load()}>
                      {t("set.reset")}
                    </button>
                    <button type="button" className="btn-primary" disabled={saving} onClick={() => void saveOrg()}>
                      {saving ? t("common.saving") : t("set.save")}
                    </button>
                  </div>
                </Card>
              ) : (
                <Empty title={t("set.noClient")} body={t("set.noClientBody")} />
              )
            ) : section === "prefs" ? (
              <Card title={t("set.prefsTitle")} body={t("set.prefsBody")}>
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line-soft py-2.5">
                  <div>
                    <p className="text-[12.5px] font-medium">{t("set.appearance")}</p>
                    <p className="mt-0.5 text-[11px] leading-relaxed text-mute">{t("set.appearanceHint")}</p>
                  </div>
                  <ThemeToggle />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3 py-2.5">
                  <div>
                    <p className="text-[12.5px] font-medium">{t("set.language")}</p>
                    <p className="mt-0.5 text-[11px] leading-relaxed text-mute">{t("set.languageHint")}</p>
                  </div>
                  <LanguageToggle />
                </div>
              </Card>
            ) : (
              <Card title={t("set.systemTitle")} body={t("set.systemBody")}>
                {readyFailed || !ready ? (
                  <p className="flex items-start gap-1.5 text-[12px] leading-relaxed text-bad">
                    <IconAlert size={12} className="mt-0.5 shrink-0" />
                    <span>{t("set.systemUnavailable")}</span>
                  </p>
                ) : (
                  <>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge
                        value={ready.ready ? "ok" : "bad"}
                        label={ready.ready ? t("set.systemReady") : t("set.systemNotReady")}
                        dot
                      />
                      <span className="font-mono text-[11px] tabular-nums text-mute">v{ready.version}</span>
                    </div>
                    <dl className="mt-3 space-y-1.5">
                      {Object.entries(ready.components).map(([name, comp]) => (
                        <div key={name} className="flex items-start gap-2 border-b border-line-soft py-1.5">
                          <StatusBadge value={comp.ok ? "ok" : "bad"} label={comp.ok ? "ok" : "failing"} />
                          <span className="w-24 shrink-0 font-mono text-[11px] text-dim">{name}</span>
                          <span className="min-w-0 flex-1 text-[11px] leading-relaxed text-mute">
                            {comp.detail
                              || (comp.current ? `migration ${comp.current}` : "")
                              || (comp.dialect ? comp.dialect : "")}
                          </span>
                        </div>
                      ))}
                    </dl>
                    {ready.failing.length > 0 && (
                      <p className="mt-2 text-[11px] text-bad">
                        {t("set.systemFailing")}: {ready.failing.join(", ")}
                      </p>
                    )}
                  </>
                )}
              </Card>
            )}
          </div>
        </div>
      </div>
    </AppShell>
  );
}

function Card({
  title, body, children,
}: { title: string; body: string; children: React.ReactNode }) {
  return (
    <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
      <h2 className="text-[14px] font-semibold">{title}</h2>
      <p className="mt-1 text-[12px] leading-relaxed text-dim">{body}</p>
      <div className="mt-3.5">{children}</div>
    </section>
  );
}

function Row({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <dt className="panel-title !text-[9px]">{label}</dt>
      <dd className={`mt-0.5 truncate text-[12.5px] text-dim ${mono ? "font-mono" : ""}`}>{value}</dd>
    </div>
  );
}
