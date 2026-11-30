"use client";

/**
 * Verified assets: prove you own a host before it can be scanned.
 *
 * Why this screen exists
 * ----------------------
 * The scan endpoint refuses any target that is not a verified asset of the client
 * (403). That is the correct behaviour, but a correct refusal with nowhere to go is
 * just a dead end. This component is the other half of the control: it issues the
 * challenge, shows the exact record or file to publish, and re-checks it.
 *
 * Design decisions worth stating
 * ------------------------------
 * * **The token is shown as selectable text, not hidden.** It is published in public
 *   DNS by design, so treating it as a secret would be theatre and would make the
 *   customer's job harder.
 * * **Both methods are offered up front.** Many companies cannot edit DNS but can
 *   deploy a file; forcing the DNS path would block them for no security benefit.
 * * **Stale proofs are shown as stale, not hidden.** If a verification expired, the
 *   row says so plainly. Hiding it would let a customer believe they are covered
 *   when a scan would be refused.
 * * **No fabricated state.** Every row comes from the API. There is no optimistic
 *   "verified" until the server says so.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { assetApi, type VerifiedAsset } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import { IconCheck, IconAlert, IconLayers, IconRefresh } from "@/components/ui/Icons";

type Props = {
  clientId: string;
  /** Whether the current user may add/verify (read-only roles can only look). */
  canWrite?: boolean;
};

export function VerifiedAssetsPanel({ clientId, canWrite = true }: Props) {
  const { t } = useI18n();
  const [assets, setAssets] = useState<VerifiedAsset[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [hostname, setHostname] = useState("");
  const [method, setMethod] = useState<"dns_txt" | "http_file">("dns_txt");
  const [adding, setAdding] = useState(false);
  const [challenge, setChallenge] = useState<null | {
    id: string;
    instructions: { type: string; name?: string; value?: string; url?: string; content?: string };
  }>(null);
  const [verifyMsg, setVerifyMsg] = useState("");
  const [busyId, setBusyId] = useState("");

  // Fallback error copy is produced inside fetch callbacks; keep `t` in a ref so
  // a locale switch does not invalidate `load` and re-fetch the asset list.
  const tRef = useRef(t);
  // Written in an EFFECT, not during render: React may render a tree that never
  // commits, and a render-phase ref write would leave `tRef` holding a value from an
  // abandoned render. The value is only read from async callbacks after commit.
  useEffect(() => {
    tRef.current = t;
  }, [t]);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setAssets(await assetApi.list(clientId));
    } catch (e) {
      setError(e instanceof Error ? e.message : tRef.current("vap.error.load"));
    } finally {
      setLoading(false);
    }
  }, [clientId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function onAdd(e: React.FormEvent) {
    e.preventDefault();
    const host = hostname.trim();
    if (!host) return;
    setAdding(true);
    setError("");
    setChallenge(null);
    setVerifyMsg("");
    try {
      const res = await assetApi.add(clientId, host, method);
      setChallenge({ id: res.id, instructions: res.instructions });
      setHostname("");
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("vap.error.add"));
    } finally {
      setAdding(false);
    }
  }

  async function onVerify(assetId: string) {
    setBusyId(assetId);
    setVerifyMsg("");
    setError("");
    try {
      const res = await assetApi.verify(clientId, assetId);
      if (res.verified) {
        setVerifyMsg(t("vap.verifiedMsg", { hostname: res.hostname }));
        setChallenge(null);
      } else {
        // Report the server's own reason: it names the exact record to publish.
        setVerifyMsg(res.reason || t("vap.notFound"));
      }
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("vap.error.verify"));
    } finally {
      setBusyId("");
    }
  }

  return (
    <section className="panel">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-5 py-4">
        <div className="min-w-0">
          <h2 className="text-[15px] font-semibold">{t("vap.title")}</h2>
          <p className="mt-1 max-w-prose text-[12.5px] leading-relaxed text-dim">
            {t("vap.lede")}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link href="/security-testing" className="btn btn-ghost">{t("vap.scopeLink")}</Link>
          <button className="btn btn-ghost" onClick={() => void load()} disabled={loading}>
            <IconRefresh size={13} aria-hidden="true" />
            {t("vap.refresh")}
          </button>
        </div>
      </div>

      {canWrite ? (
        <form onSubmit={onAdd} className="flex flex-wrap items-end gap-2.5 border-b border-line px-5 py-4">
          <label className="min-w-[220px] flex-1">
            <span className="mb-1.5 block text-[11px] font-medium text-dim">{t("vap.hostname")}</span>
            <input
              className="input font-mono text-[12.5px]"
              autoComplete="off"
              spellCheck={false}
              placeholder={t("vap.hostnamePlaceholder")}
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              disabled={adding}
            />
          </label>
          <label>
            <span className="mb-1.5 block text-[11px] font-medium text-dim">{t("vap.method")}</span>
            <select
              className="input text-[12.5px]"
              value={method}
              onChange={(e) => setMethod(e.target.value as "dns_txt" | "http_file")}
              disabled={adding}
            >
              <option value="dns_txt">{t("vap.method.dns")}</option>
              <option value="http_file">{t("vap.method.http")}</option>
            </select>
          </label>
          <button className="btn btn-primary" type="submit" disabled={adding || !hostname.trim()}>
            <IconLayers size={13} aria-hidden="true" />
            {adding ? t("vap.adding") : t("vap.getProof")}
          </button>
        </form>
      ) : null}

      {challenge ? (
        <div className="border-b border-line bg-[var(--bg-soft)] px-5 py-4">
          <div className="text-[12px] font-medium">{t("vap.publishThenVerify")}</div>
          <dl className="mt-2.5 grid gap-1.5 text-[12px]">
            {challenge.instructions.name ? (
              <div className="flex flex-wrap gap-2">
                <dt className="w-[74px] shrink-0 text-mute">{t("vap.record")}</dt>
                <dd className="font-mono">{challenge.instructions.name}</dd>
              </div>
            ) : null}
            {challenge.instructions.url ? (
              <div className="flex flex-wrap gap-2">
                <dt className="w-[74px] shrink-0 text-mute">{t("vap.fileUrl")}</dt>
                <dd className="break-all font-mono">{challenge.instructions.url}</dd>
              </div>
            ) : null}
            <div className="flex flex-wrap gap-2">
              <dt className="w-[74px] shrink-0 text-mute">{t("vap.value")}</dt>
              <dd className="break-all font-mono select-all">
                {challenge.instructions.value ?? challenge.instructions.content}
              </dd>
            </div>
          </dl>
          <p className="mt-2.5 text-[11.5px] leading-relaxed text-mute">
            {t("vap.propagation")}
          </p>
          <button
            className="btn btn-primary mt-3"
            onClick={() => void onVerify(challenge.id)}
            disabled={busyId === challenge.id}
          >
            {busyId === challenge.id ? t("vap.checking") : t("vap.checkNow")}
          </button>
        </div>
      ) : null}

      {verifyMsg ? (
        <div
          role="status"
          aria-live="polite"
          className="border-b border-line px-5 py-3 text-[12px] text-dim"
        >
          {verifyMsg}
        </div>
      ) : null}
      {error ? (
        <div
          role="alert"
          className="flex items-start gap-2 border-b border-line px-5 py-3 text-[12px] text-[var(--bad)]"
        >
          <IconAlert size={13} aria-hidden="true" />
          <span>{error}</span>
        </div>
      ) : null}

      {loading ? (
        <div className="px-5 py-6 text-[12.5px] text-mute">{t("vap.loading")}</div>
      ) : assets.length === 0 ? (
        <div className="px-5 py-6">
          <div className="text-[12.5px] text-dim">{t("vap.emptyTitle")}</div>
          <p className="mt-1 text-[12px] leading-relaxed text-mute">
            {t("vap.emptyBody")}
          </p>
        </div>
      ) : (
        <ul aria-busy={loading} aria-label={t("vap.listAria")} className="divide-y divide-[var(--line-soft)]">
          {assets.map((a) => (
            <li key={a.id} className="flex flex-wrap items-center gap-3 px-5 py-3">
              <span dir="ltr" className="min-w-0 flex-1 font-mono text-[12.5px]">
                {a.hostname}
              </span>
              <span className="text-[11px] text-mute">
                {a.method === "dns_txt" ? t("vap.method.dnsShort") : t("vap.method.httpShort")}
              </span>
              {a.verified && a.current ? (
                <span className="inline-flex items-center gap-1 text-[11.5px] text-[var(--ok)]">
                  <IconCheck size={12} aria-hidden="true" /> {t("vap.verified")}
                </span>
              ) : a.verified && !a.current ? (
                <span className="inline-flex items-center gap-1 text-[11.5px] text-[var(--warn)]">
                  <IconAlert size={12} aria-hidden="true" /> {t("vap.expired")}
                </span>
              ) : (
                <span className="text-[11.5px] text-mute">{t("vap.notVerified")}</span>
              )}
              {canWrite && !(a.verified && a.current) ? (
                <button
                  className="btn btn-ghost"
                  onClick={() => void onVerify(a.id)}
                  disabled={busyId === a.id}
                  aria-label={t("vap.verifyAria", { hostname: a.hostname })}
                >
                  {busyId === a.id ? t("vap.checking") : t("vap.verify")}
                </button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
