"use client";

/**
 * Domain ownership proof, front and centre.
 *
 * WHY THIS EXISTS AS A COMPONENT
 * Proving a domain used to require: open Integrations, pick the Internet Perimeter card,
 * scroll its detail panel, type the host, press "request proof", then read three unlabelled
 * `<code>` blocks and copy them by hand into DNS. The challenge was rendered in the SAME panel
 * as the provider's credential form, so on first visit a new client saw an empty config box and
 * nothing else. Verification is the first thing a workspace must do -- every automated check
 * depends on it -- so it cannot be a detail-panel paywalled behind a card click.
 *
 * One component, two mount points:
 *   - Overview / Setup step 1, inline and already expanded when nothing is verified yet.
 *   - Integrations -> Internet Perimeter, on the main card.
 *
 * WHAT A CLIENT ACTUALLY SEES
 *   Record type (TXT), Host (`_kratossec-challenge.<domain>`), Value
 *   (`kratossec-verify-...`) -- each with its own Copy button, because the three strings are
 *   typed into three different DNS fields and copying all three at once is useless.
 *
 * STATUS IS STATED, NOT IMPLIED. "Pending DNS propagation" while a record is unpublished, then
 * "Verified" with the expiry date. A pending state that looks like success is how people close
 * the tab and wonder why the scan found nothing.
 */

import { useCallback, useState } from "react";
import { assetApi, type AssetChallenge, type VerifiedAsset } from "@/lib/api";
import { useI18n } from "@/lib/locale";

/** One copyable DNS field. Copy is per-field on purpose: three fields, three DNS inputs. */
function CopyField({
  label, value, copyLabel, copiedLabel, mono = true,
}: {
  label: string;
  value: string;
  copyLabel: string;
  copiedLabel: string;
  mono?: boolean;
}) {
  const [copied, setCopied] = useState(false);

  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      // Clipboard is unavailable on insecure origins and in some embedded webviews. Falling
      // back to a hidden textarea keeps the button useful instead of silently doing nothing.
      const el = document.createElement("textarea");
      el.value = value;
      el.style.position = "fixed";
      el.style.opacity = "0";
      document.body.appendChild(el);
      el.select();
      try { document.execCommand("copy"); } catch { /* nothing else to try */ }
      document.body.removeChild(el);
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  }, [value]);

  return (
    <div className="min-w-0">
      <div className="text-[10px] font-semibold uppercase tracking-wider text-mute">{label}</div>
      <div className="mt-1 flex items-stretch gap-1.5">
        <code
          className={`min-w-0 flex-1 select-all break-all rounded-[7px] border border-line bg-[var(--tint-3)] px-2 py-1.5 text-[11.5px] leading-relaxed ${mono ? "font-mono" : ""}`}
        >
          {value}
        </code>
        <button
          type="button"
          onClick={() => void copy()}
          className="btn-ghost h-auto shrink-0 px-2.5 text-[11px]"
          aria-label={`${copyLabel}: ${label}`}
        >
          {copied ? copiedLabel : copyLabel}
        </button>
      </div>
    </div>
  );
}

/**
 * Full verify-and-connect surface.
 *
 * `compact` is used on the Overview, where vertical space is scarce and the card sits inside a
 * numbered step; the Integrations variant is the full-width version with the connected domain
 * banner.
 */
export function DomainVerify({
  clientId,
  assets,
  connectedDomain,
  onChanged,
  compact = false,
}: {
  clientId: string;
  /** Verified-state assets for this workspace, already loaded by the host page. */
  assets: VerifiedAsset[];
  /** The domain currently selected as the perimeter scan target, if any. */
  connectedDomain: string;
  /** Re-fetch hook so the host page's own state stays the single source of truth. */
  onChanged?: () => void | Promise<void>;
  compact?: boolean;
}) {
  const { t, d } = useI18n();
  const [hostname, setHostname] = useState("");
  const [method, setMethod] = useState<"dns_txt" | "http_file">("dns_txt");
  const [challenge, setChallenge] = useState<AssetChallenge | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const requestProof = useCallback(async () => {
    if (!clientId || !hostname.trim() || busy) return;
    setBusy("add");
    setError("");
    setNotice("");
    setChallenge(null);
    try {
      const next = await assetApi.add(clientId, hostname.trim().toLowerCase(), method);
      setChallenge(next);
      setHostname("");
    } catch (e) {
      setError(e instanceof Error ? e.message : t("dv.err.request"));
    } finally {
      setBusy("");
    }
  }, [clientId, hostname, method, busy, t]);

  const verify = useCallback(async (assetId: string) => {
    if (busy) return;
    setBusy(assetId);
    setError("");
    try {
      const result = await assetApi.verify(clientId, assetId);
      if (result.verified) {
        setChallenge(null);
        setNotice(t("dv.verifiedNotice", { hostname: result.hostname }));
        await onChanged?.();
      } else {
        setError(result.reason || t("dv.err.notYet"));
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : t("dv.err.verify"));
    } finally {
      setBusy("");
    }
  }, [clientId, busy, onChanged, t]);

  const connect = useCallback(async (assetId: string) => {
    if (busy) return;
    setBusy(assetId);
    setError("");
    try {
      const result = await assetApi.connectPerimeter(clientId, assetId);
      setNotice(t("dv.connectedNotice", { domain: result.domain }));
      await onChanged?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("dv.err.connect"));
    } finally {
      setBusy("");
    }
  }, [clientId, busy, onChanged, t]);

  const verified = assets.filter((a) => a.verified);
  const pending = assets.filter((a) => !a.verified);

  return (
    <div className={`rounded-[10px] border border-line bg-[var(--surface-2)] ${compact ? "p-3" : "p-3.5"}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-[12px] font-semibold">{t("dv.title")}</div>
          <p className="mt-1 text-[11.5px] leading-relaxed text-dim">{t("dv.lead")}</p>
        </div>
        {connectedDomain && (
          <span className="shrink-0 rounded-full border border-[var(--ok-border)] bg-[var(--ok-soft)] px-2 py-0.5 text-[10px] font-semibold text-ok">
            {t("dv.connected", { domain: connectedDomain })}
          </span>
        )}
      </div>

      {/* ── add a domain ───────────────────────────────────────────────── */}
      <form
        onSubmit={(e) => { e.preventDefault(); void requestProof(); }}
        className="mt-2.5 grid gap-2 sm:grid-cols-[minmax(0,1fr)_auto_auto] sm:items-end"
      >
        <label className="min-w-0">
          <span className="label">{t("dv.hostname")}</span>
          <input
            className="input font-mono text-[12px]"
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            placeholder={t("dv.hostnamePlaceholder")}
            autoComplete="off"
            spellCheck={false}
            disabled={!clientId || !!busy}
            aria-describedby="dv-hostname-hint"
          />
        </label>
        <label>
          <span className="label">{t("dv.method")}</span>
          <select
            className="input text-[12px]"
            value={method}
            onChange={(e) => setMethod(e.target.value as "dns_txt" | "http_file")}
            disabled={!!busy}
          >
            <option value="dns_txt">{t("dv.methodDns")}</option>
            <option value="http_file">{t("dv.methodHttp")}</option>
          </select>
        </label>
        <button
          className="btn-primary"
          type="submit"
          disabled={!clientId || !hostname.trim() || !!busy}
        >
          {busy === "add" ? t("dv.requesting") : t("dv.request")}
        </button>
      </form>
      <p id="dv-hostname-hint" className="mt-1 text-[10.5px] text-mute">{t("dv.hostnameHint")}</p>

      {/* ── the record to publish ──────────────────────────────────────── */}
      {challenge && (
        <div className="mt-2.5 rounded-lg border border-[var(--warn-border)] bg-[var(--warn-soft)] p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-[11.5px] font-semibold">{t("dv.publish")}</div>
            <span className="rounded-full border border-[var(--warn-border)] px-2 py-0.5 text-[10px] font-semibold text-warn">
              {t("dv.pending")}
            </span>
          </div>
          <div className="mt-2 grid gap-2">
            <CopyField
              label={t("dv.recordType")}
              value={challenge.instructions.type || "TXT"}
              copyLabel={t("dv.copy")}
              copiedLabel={t("dv.copied")}
            />
            {challenge.instructions.name && (
              <CopyField
                label={t("dv.host")}
                value={challenge.instructions.name}
                copyLabel={t("dv.copy")}
                copiedLabel={t("dv.copied")}
              />
            )}
            {challenge.instructions.url && (
              <CopyField
                label={t("dv.url")}
                value={challenge.instructions.url}
                copyLabel={t("dv.copy")}
                copiedLabel={t("dv.copied")}
              />
            )}
            <CopyField
              label={t("dv.value")}
              value={challenge.instructions.value ?? challenge.instructions.content ?? ""}
              copyLabel={t("dv.copy")}
              copiedLabel={t("dv.copied")}
            />
          </div>
          <p className="mt-2 text-[10.5px] leading-relaxed text-dim">{t("dv.propagation")}</p>
          <div className="mt-2.5 flex flex-wrap gap-2">
            <button
              className="btn-primary"
              type="button"
              disabled={!!busy}
              onClick={() => void verify(challenge.id)}
            >
              {busy === challenge.id ? t("dv.verifying") : t("dv.verify")}
            </button>
            <button
              className="btn-ghost"
              type="button"
              onClick={() => { setChallenge(null); setError(""); }}
            >
              {t("dv.dismiss")}
            </button>
          </div>
        </div>
      )}

      {/* ── domains on this workspace ──────────────────────────────────── */}
      {(verified.length > 0 || pending.length > 0) && (
        <ul className="mt-2.5 space-y-1.5">
          {[...pending, ...verified].map((asset) => {
            const isConnected = connectedDomain && asset.hostname.toLowerCase() === connectedDomain.toLowerCase();
            return (
              <li
                key={asset.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-[var(--surface)] px-3 py-2"
              >
                <div className="min-w-0">
                  <div className="truncate font-mono text-[12px] font-semibold">{asset.hostname}</div>
                  <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10.5px]">
                    {asset.verified ? (
                      <span className="font-semibold text-ok">
                        {t("dv.verified")}
                        {asset.verified_until ? ` · ${t("dv.expires", { date: d(asset.verified_until) })}` : ""}
                      </span>
                    ) : (
                      <span className="font-semibold text-warn">{t("dv.awaitingDns")}</span>
                    )}
                  </div>
                </div>
                <div className="flex shrink-0 flex-wrap gap-1.5">
                  {!asset.verified && (
                    <button
                      className="btn-secondary text-[11.5px]"
                      type="button"
                      disabled={!!busy}
                      onClick={() => void verify(asset.id)}
                    >
                      {busy === asset.id ? t("dv.verifying") : t("dv.verify")}
                    </button>
                  )}
                  {asset.verified && !isConnected && (
                    <button
                      className="btn-primary text-[11.5px]"
                      type="button"
                      disabled={!!busy}
                      onClick={() => void connect(asset.id)}
                    >
                      {busy === asset.id ? t("dv.connecting") : t("dv.connect")}
                    </button>
                  )}
                  {isConnected && (
                    <span className="rounded-full border border-[var(--ok-border)] bg-[var(--ok-soft)] px-2 py-0.5 text-[10px] font-semibold text-ok">
                      {t("dv.connectedShort")}
                    </span>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {notice && (
        <p role="status" className="mt-2 rounded-[7px] border border-[var(--ok-border)] bg-[var(--ok-soft)] px-2.5 py-1.5 text-[11.5px] text-ok">
          {notice}
        </p>
      )}
      {error && (
        <p role="alert" className="mt-2 rounded-[7px] border border-bad-soft bg-bad-soft px-2.5 py-1.5 text-[11.5px] text-bad">
          {error}
        </p>
      )}
    </div>
  );
}
