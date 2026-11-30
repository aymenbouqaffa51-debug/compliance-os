"use client";

/**
 * Reports.
 *
 * WHAT ACTUALLY EXISTS ON THE SERVER, AND WHAT THIS PAGE THEREFORE OFFERS
 * The backend exposes exactly two reporting surfaces:
 *
 *   GET /api/clients/{id}/reports/executive   -> a rendered HTML executive summary
 *   GET /api/public/audit-package/{id}?token= -> a token-gated audit package manifest
 *
 * There is no "report builder", no saved report definitions, no scheduling and no
 * report history table. So this page offers two real actions and no fake catalogue
 * of report templates. Inventing a grid of eight plausible reports would look more
 * impressive and would be a lie a buyer could click on.
 *
 * WHY THE EXECUTIVE REPORT IS FETCHED, NOT JUST LINKED
 * The endpoint requires a bearer token, so a plain `<a href>` would 401. It is
 * fetched with the token, turned into a Blob and saved. That also means the failure
 * case is visible: a 403 from the role check renders as a permission message rather
 * than a broken download.
 *
 * THE AUDIT PACKAGE IS DELIBERATELY ASK-FOR-A-TOKEN
 * `token` is the only credential for that endpoint and it is not stored in a form
 * this page can read. The UI asks for it and passes it through. It never guesses,
 * never caches it in localStorage, and never prints it back.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { Empty } from "@/components/ui/Empty";
import { StatusBadge } from "@/components/ui/DataTable";
import { useToast } from "@/components/ui/Toast";
import { ApiError, api, getSelectedClient } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import {
  IconAlert, IconCheck, IconClipboard, IconDoc, IconLock, IconShield,
} from "@/components/ui/Icons";

type ClientRow = { id: string; legal_name?: string; slug?: string };

export default function ReportsPage() {
  const { t } = useI18n();
  const toast = useToast();

  const [clientId, setClientId] = useState("");
  const [clients, setClients] = useState<ClientRow[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [packageId, setPackageId] = useState("");
  const [packageToken, setPackageToken] = useState("");
  const [manifest, setManifest] = useState<Record<string, unknown> | null>(null);

  /* ---------------------------------------------------------------- load */
  const load = useCallback(async () => {
    try {
      const list = await api<ClientRow[]>("/api/clients");
      setClients(Array.isArray(list) ? list : []);
      setClientId(getSelectedClient() || list?.[0]?.id || "");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("rep.loadFailed"));
    }
  }, [t]);

  useEffect(() => { void load(); }, [load]);

  const currentClient = useMemo(
    () => clients.find((c) => c.id === clientId),
    [clients, clientId],
  );

  /* --------------------------------------------------- executive report */
  async function exportExecutive() {
    if (!clientId) return;
    setBusy("executive");
    setError(null);
    try {
      // Cookie auth: no token is readable by script any more, so the browser sends the
      // httpOnly session itself. `credentials: "include"` is required or the cookie is
      // omitted on this non-`api()` fetch.
      const res = await fetch(`/api/clients/${clientId}/reports/executive`, {
        credentials: "include",
        headers: { "X-Requested-With": "XMLHttpRequest" },
      });
      if (!res.ok) {
        if (res.status === 403) {
          throw new Error(t("rep.executiveForbidden"));
        }
        throw new Error(`${t("rep.exportFailed")} (${res.status})`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `kratossec-executive-${currentClient?.slug || clientId}.html`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success(t("rep.exported"));
    } catch (err) {
      const message = err instanceof Error ? err.message : t("rep.exportFailed");
      setError(message);
      toast.error(message);
    } finally {
      setBusy(null);
    }
  }

  /* ---------------------------------------------------- audit package */
  async function openPackage() {
    if (!packageId.trim() || !packageToken.trim()) return;
    setBusy("package");
    setManifest(null);
    setError(null);
    try {
      const res = await api<Record<string, unknown>>(
        `/api/public/audit-package/${encodeURIComponent(packageId.trim())}?token=${encodeURIComponent(packageToken.trim())}`,
      );
      setManifest(res);
    } catch (err) {
      // 401 and 410 mean different things and the user must be able to tell them
      // apart: a wrong token versus an expired or revoked link.
      if (err instanceof ApiError) {
        setError(
          err.status === 410 ? t("rep.packageExpired")
            : err.status === 401 ? t("rep.packageUnauthorized")
              : err.message,
        );
      } else {
        setError(err instanceof Error ? err.message : t("rep.loadFailed"));
      }
    } finally {
      setBusy(null);
    }
  }

  return (
    <AppShell>
      <div className="shell py-8">
        <header className="max-w-[62ch]">
          <p className="eyebrow">{t("nav.group.admin")}</p>
          <h1 className="mt-1.5 h1">{t("rep.title")}</h1>
          <p className="mt-2 text-[13px] leading-relaxed text-dim">{t("rep.subtitle")}</p>
        </header>

        {error && (
          <div role="alert" className="mt-4 flex items-start gap-2 rounded-[var(--radius)] border border-bad-border bg-bad-soft px-3.5 py-2.5 text-[12.5px] text-bad">
            <IconAlert size={14} className="mt-0.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {clients.length === 0 ? (
          <div className="mt-6">
            <Empty title={t("rep.noClients")} body={t("rep.noClientsBody")} />
          </div>
        ) : (
          <div className="mt-6 space-y-4">
            {/* ---- client selector ---- */}
            <div className="flex flex-wrap items-center gap-2">
              <label className="label !mb-0" htmlFor="rep-client">{t("rep.workspace")}</label>
              <select
                id="rep-client"
                className="input max-w-xs"
                value={clientId}
                onChange={(e) => setClientId(e.target.value)}
              >
                {clients.map((c) => (
                  <option key={c.id} value={c.id}>{c.legal_name || c.slug || c.id}</option>
                ))}
              </select>
            </div>

            {/* ---- the two real reports ---- */}
            <div className="grid gap-3 lg:grid-cols-2">
              <article className="flex flex-col rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h2 className="text-[14px] font-semibold">{t("rep.executiveTitle")}</h2>
                    <p className="mt-0.5 font-mono text-[10px] uppercase tracking-[.08em] text-mute">
                      GET /reports/executive
                    </p>
                  </div>
                  <span className="pill border-line bg-[var(--tint-3)] font-mono text-[9.5px] text-dim">HTML</span>
                </div>
                <p className="mt-2 flex-1 text-[12px] leading-relaxed text-dim">{t("rep.executiveBody")}</p>
                <p className="mt-2 flex items-start gap-1.5 text-[10.5px] leading-relaxed text-mute">
                  <IconShield size={10} className="mt-0.5 shrink-0" />
                  <span>{t("rep.executiveRole")}</span>
                </p>
                <button
                  type="button"
                  className="btn-primary mt-3 self-start"
                  disabled={busy === "executive" || !clientId}
                  onClick={() => void exportExecutive()}
                >
                  <IconDoc size={13} />
                  {busy === "executive" ? t("rep.working") : t("rep.exportExecutive")}
                </button>
              </article>

              <article className="flex flex-col rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h2 className="text-[14px] font-semibold">{t("rep.packageTitle")}</h2>
                    <p className="mt-0.5 font-mono text-[10px] uppercase tracking-[.08em] text-mute">
                      GET /public/audit-package/&#123;id&#125;
                    </p>
                  </div>
                  <span className="pill border-line bg-[var(--tint-3)] font-mono text-[9.5px] text-dim">JSON</span>
                </div>
                <p className="mt-2 text-[12px] leading-relaxed text-dim">{t("rep.packageBody")}</p>

                <div className="mt-3 space-y-2">
                  <label className="block">
                    <span className="label">{t("rep.packageId")}</span>
                    <input
                      className="input font-mono !text-[11.5px]"
                      value={packageId}
                      onChange={(e) => setPackageId(e.target.value)}
                      placeholder="pkg_…"
                    />
                  </label>
                  <label className="block">
                    <span className="label">{t("rep.packageToken")}</span>
                    <input
                      className="input font-mono !text-[11.5px]"
                      type="password"
                      autoComplete="off"
                      value={packageToken}
                      onChange={(e) => setPackageToken(e.target.value)}
                    />
                    <span className="mt-1 flex items-start gap-1.5 text-[10.5px] leading-relaxed text-mute">
                      <IconLock size={10} className="mt-0.5 shrink-0" />
                      <span>{t("rep.packageTokenHint")}</span>
                    </span>
                  </label>
                </div>

                <button
                  type="button"
                  className="btn-ghost mt-3 self-start"
                  disabled={busy === "package" || !packageId.trim() || !packageToken.trim()}
                  onClick={() => void openPackage()}
                >
                  <IconClipboard size={13} />
                  {busy === "package" ? t("rep.working") : t("rep.openPackage")}
                </button>
              </article>
            </div>

            {/* ---- manifest view ---- */}
            {manifest && (
              <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
                <div className="flex items-center gap-2">
                  <IconCheck size={13} className="text-ok" />
                  <h2 className="panel-title !text-[10px]">{t("rep.manifestTitle")}</h2>
                  <StatusBadge value="ok" label={t("rep.manifestVerified")} />
                </div>
                <p className="mt-1.5 text-[11.5px] leading-relaxed text-dim">{t("rep.manifestBody")}</p>
                <pre className="mt-2 max-h-[320px] overflow-auto rounded-[var(--radius-sm)] border border-line-soft bg-[var(--bg-soft)] p-3 font-mono text-[10.5px] leading-relaxed text-dim">
{JSON.stringify(manifest, null, 2)}
                </pre>
              </section>
            )}
          </div>
        )}
      </div>
    </AppShell>
  );
}
