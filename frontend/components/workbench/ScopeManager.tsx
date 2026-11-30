/**
 * `ScopeManager` — the authorization gate the scan launcher depends on.
 *
 * WHY THE TOGGLE IS THE MOST IMPORTANT CONTROL IN THIS PRODUCT
 * Assessment requests are limited to the exact assets, approving contact and time window recorded
 * by the customer. A bare checkbox is not enough: the SCOPE is the part that matters, because
 * authorizing `staging.acme.ma` does not authorize `acme.ma`.
 *
 * THE UI IS NOT THE CONTROL. The server returns 403 for an unauthorized target regardless of what
 * this component renders. Disabling the button is a courtesy so an operator does not hit an error
 * they could have seen coming -- if it were the only guard, the gate would be advisory.
 */
"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";

import { apiClient } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import { Card, CardEmpty, CardError, MicroLabel, Skeleton, StatusPill } from "@/components/ui/DesignSystem";

type AuthState = {
  authorization_confirmed: boolean;
  confirmed_at: string;
  confirmed_by: string;
  scope: string;
};

export function ScopeManager({
  clientId, onChange,
}: {
  clientId: string;
  /** Called after any change so the launcher can re-read the gate. */
  onChange?: (confirmed: boolean) => void;
}) {
  const { t } = useI18n();
  const [state, setState] = useState<AuthState | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [editing, setEditing] = useState(false);
  const [scope, setScope] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await apiClient.scanAuthorization(clientId);
      setState(res);
      setScope(res.scope || "");
      onChange?.(res.authorization_confirmed);
    } catch (e) {
      // A failed gate read must NOT render as "not authorized": that would imply a definite
      // server state when we simply do not know it. Show an error with a retry instead.
      setError(e instanceof Error ? e.message : t("asmt.scope.error.read"));
    } finally {
      setLoading(false);
    }
  }, [clientId, onChange, t]);

  useEffect(() => { void load(); }, [load]);

  const confirm = async () => {
    setBusy(true);
    setError("");
    try {
      const res = await apiClient.confirmScanAuthorization(clientId, scope);
      setState(res);
      setEditing(false);
      onChange?.(res.authorization_confirmed);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("asmt.scope.error.record"));
    } finally {
      setBusy(false);
    }
  };

  const revoke = async () => {
    setBusy(true);
    setError("");
    try {
      await apiClient.revokeScanAuthorization(clientId);
      // Re-read rather than assume: the server keeps the history of who granted it.
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("asmt.scope.error.revoke"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <div className="flex items-start justify-between gap-3">
        <div>
          <MicroLabel>{t("asmt.scope.title")}</MicroLabel>
          <p className="mt-1 text-[11.5px] leading-relaxed text-mute">
            {t("asmt.scope.body")}
          </p>
          <Link href="/integrations" className="mt-1.5 inline-flex text-[11px] font-medium text-[var(--accent)] underline underline-offset-2">
            {t("asmt.scope.ownershipLink")}
          </Link>
        </div>
        {state && (
          <StatusPill tone={state.authorization_confirmed ? "ok" : "warn"}>
            {state.authorization_confirmed ? t("asmt.scope.confirmed") : t("asmt.scope.notConfirmed")}
          </StatusPill>
        )}
      </div>

      {loading ? (
        <div className="mt-3 space-y-2"><Skeleton h={38} /><Skeleton h={20} /></div>
      ) : error ? (
        <div className="mt-3"><CardError title={error} onRetry={() => void load()} /></div>
      ) : !state ? (
        <CardEmpty title={t("asmt.scope.unavailable")} />
      ) : (
        <div className="mt-3">
          {state.authorization_confirmed && !editing ? (
            <>
              <dl className="mb-2 grid grid-cols-2 gap-x-4 gap-y-1.5 text-[11.5px]">
                <div>
                  <dt className="text-mute">{t("asmt.scope.confirmedBy")}</dt>
                  <dd className="text-ink">{state.confirmed_by || "—"}</dd>
                </div>
                <div>
                  <dt className="text-mute">{t("asmt.scope.at")}</dt>
                  <dd className="text-ink">{state.confirmed_at || "—"}</dd>
                </div>
              </dl>
              <pre className="mb-2 max-h-[110px] overflow-auto rounded-[var(--radius-sm)] border border-line bg-[var(--bg-soft)] p-2 font-mono text-[10.5px] leading-relaxed text-ink whitespace-pre-wrap break-all">
                {state.scope || t("asmt.scope.none")}
              </pre>
              <div className="flex gap-2">
                <button type="button" className="btn btn-ghost px-2.5 py-1 text-[11.5px]" onClick={() => setEditing(true)}>
                  {t("asmt.scope.edit")}
                </button>
                <button
                  type="button"
                  className="btn btn-ghost px-2.5 py-1 text-[11.5px]"
                  disabled={busy}
                  onClick={() => void revoke()}
                >
                  {t("asmt.scope.revoke")}
                </button>
              </div>
            </>
          ) : (
            <>
              <label htmlFor="scope-input" className="mb-1 block text-[11px] text-dim">
                Authorized targets — one per line. A leading <code>.</code> covers subdomains
                (<code>.acme.ma</code>); a bare domain matches only itself.
              </label>
              <textarea
                id="scope-input"
                value={scope}
                onChange={(e) => setScope(e.target.value)}
                rows={4}
                placeholder={"app.acme.ma\n.acme-staging.ma"}
                className="input mb-2 w-full font-mono text-[11px]"
              />
              <label className="mb-2 flex items-start gap-2 text-[11.5px] text-dim">
                <input
                  type="checkbox"
                  className="mt-0.5"
                  checked={scope.trim().length > 0}
                  readOnly
                  aria-describedby="scope-gate-hint"
                />
                <span>
                  <strong>{t("asmt.scope.confirmed")}</strong> — {t("asmt.scope.confirmLabel")}
                  <span id="scope-gate-hint" className="mt-0.5 block text-[10.5px] text-mute">
                    {t("asmt.scope.confirmHint")}
                  </span>
                </span>
              </label>
              <button
                type="button"
                className="btn btn-primary px-2.5 py-1 text-[11.5px]"
                disabled={busy || !scope.trim()}
                onClick={() => void confirm()}
              >
                {busy ? t("asmt.scope.recording") : t("asmt.scope.record")}
              </button>
            </>
          )}
        </div>
      )}
    </Card>
  );
}
