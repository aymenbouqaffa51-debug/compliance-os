/**
 * Guided setup checklist: the four steps from "client selected" to "frameworks scored".
 *
 * WHY THIS EXISTS
 * The product could already do every step in the chain -- verify a host, run monitors, reconcile
 * evidence into control state, assess controls -- but each step was reachable only from a different
 * page, and no screen said what was missing or what to do next. A user selected a client, picked
 * frameworks, and landed on a list of "Not scored" cards with no explanation. That is the complaint
 * this component answers.
 *
 * DESIGN RULES
 * 1. Every step states its CURRENT state, not just its name. A "Run checks" button that has already
 *    run is a lie.
 * 2. A step that cannot be attempted yet says WHY, and its prerequisite is one click away.
 * 3. Nothing is auto-run. Step 3 (reconcile) WRITES control state, so it runs only when pressed and
 *    reports counts, so the user sees what changed.
 */
"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { Card, MicroLabel, StatusPill } from "@/components/ui/DesignSystem";
import { api, apiClient, assetApi } from "@/lib/api";
import type { AssetChallenge, ReconcileResult, VerifiedAsset } from "@/lib/api";
import { DomainVerify } from "@/components/DomainVerify";
import { useI18n } from "@/lib/locale";

type StepState = "done" | "ready" | "blocked" | "unknown";

type Step = {
  n: number;
  title: string;
  body: string;
  state: StepState;
  detail?: string;
  action?: React.ReactNode;
  href?: string;
  hrefLabel?: string;
};

export function SetupChecklist({ clientId }: { clientId: string }) {
  const { t } = useI18n();
  const [assets, setAssets] = useState<VerifiedAsset[]>([]);
  // Which domain the perimeter scan currently targets. Without it the card cannot tell a
  // verified-but-unconnected domain from a connected one, and would offer Connect forever.
  const [perimeterDomain, setPerimeterDomain] = useState<string>("");
  const [monitorAt, setMonitorAt] = useState<string | null>(null);
  const [busy, setBusy] = useState<"checks" | "reconcile" | null>(null);
  const [result, setResult] = useState<ReconcileResult | null>(null);
  const [error, setError] = useState("");
  const [assetLoadFailed, setAssetLoadFailed] = useState(false);
  const [monitorLoadFailed, setMonitorLoadFailed] = useState(false);
  const requestVersion = useRef(0);

  const load = useCallback(async () => {
    const version = ++requestVersion.current;
    if (!clientId) return;
    const [a, m, c] = await Promise.allSettled([
      assetApi.list(clientId),
      apiClient.monitorLatest(clientId),
      api<{ provider?: string; config?: { domain?: string } }[]>(`/api/clients/${clientId}/integrations`),
    ]);
    if (version !== requestVersion.current) return;
    setAssetLoadFailed(a.status === "rejected");
    setMonitorLoadFailed(m.status === "rejected");
    setAssets(a.status === "fulfilled" ? a.value as VerifiedAsset[] : []);
    if (c.status === "fulfilled") {
      const row = c.value.find((x) => x.provider === "perimeter");
      setPerimeterDomain(String(row?.config?.domain ?? ""));
    } else {
      setPerimeterDomain("");
    }
    // `monitorLatest` resolves to NULL when the workspace has never run checks, and that is a
    // FULFILLED promise. Reading `.started_at` off it threw "Cannot read properties of null"
    // on the first visit of every new tenant -- exactly the moment this checklist is meant to
    // guide them. A rejected call must also stay null rather than becoming "a run happened".
    const mon = m.status === "fulfilled" ? (m.value as { started_at?: string } | null) : null;
    setMonitorAt(mon?.started_at ?? null);
  }, [clientId]);

  useEffect(() => {
    // A client switch must never display the previous workspace's proof or sync result.
    setAssets([]);
    setMonitorAt(null);
    setResult(null);
    setError("");
    setAssetLoadFailed(false);
    setMonitorLoadFailed(false);
    if (!clientId) return;
    void load();
    return () => { requestVersion.current += 1; };
  }, [clientId, load]);

  async function runChecks() {
    setBusy("checks");
    setResult(null);
    setError("");
    try {
      await apiClient.runMonitor(clientId);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("setup.runChecksFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function reconcile() {
    setBusy("reconcile");
    setResult(null);
    setError("");
    try {
      setResult(await apiClient.reconcile(clientId));
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("setup.reconcileFailed"));
    } finally {
      setBusy(null);
    }
  }

  if (!clientId) return null;

  const verifiedHost = assets.some((a) => a.verified && a.current);
  const hasAssets = assets.length > 0;

  const steps: Step[] = [
    {
      n: 1,
      title: t("setup.step1.title"),
      body: t("setup.step1.body"),
      state: assetLoadFailed ? "unknown" : verifiedHost ? "done" : hasAssets ? "ready" : "blocked",
      detail: assetLoadFailed
        ? t("setup.loadFailed")
        : verifiedHost
          ? t("setup.step1.done")
          : hasAssets
            ? t("setup.step1.pending")
            : t("setup.step1.none"),
      href: "/integrations",
      hrefLabel: t("setup.step1.link"),
    },
    {
      n: 2,
      title: t("setup.step2.title"),
      body: t("setup.step2.body"),
      state: monitorLoadFailed ? "unknown" : monitorAt ? "done" : "ready",
      detail: monitorLoadFailed
        ? t("setup.loadFailed")
        : monitorAt
          ? t("setup.step2.done", { at: monitorAt.slice(0, 16).replace("T", " ") })
          : t("setup.step2.none"),
      action: (
        <button
          type="button"
          className="btn btn-secondary px-2.5 py-1 text-[11px]"
          disabled={busy !== null}
          onClick={() => void runChecks()}
        >
          {busy === "checks" ? t("setup.running") : monitorAt ? t("setup.step2.again") : t("setup.step2.action")}
        </button>
      ),
      href: "/monitors",
      hrefLabel: t("setup.step2.link"),
    },
    {
      n: 3,
      title: t("setup.step3.title"),
      body: t("setup.step3.body"),
      // A successful reconcile is a completed action, not a perpetual "Ready" state.
      state: result ? "done" : monitorLoadFailed ? "unknown" : monitorAt ? "ready" : "blocked",
      detail: monitorLoadFailed
        ? t("setup.loadFailed")
        : !monitorAt
          ? t("setup.step3.blocked")
          : result
            ? t("setup.step3.result", {
                created: String(result.created),
                updated: String(result.updated),
                unchanged: String(result.unchanged),
                gaps: String(result.gaps),
                conflicts: String(result.conflicts),
              })
            : t("setup.step3.ready"),
      action: (
        <button
          type="button"
          className="btn btn-primary px-2.5 py-1 text-[11px]"
          disabled={busy !== null || !monitorAt}
          onClick={() => void reconcile()}
        >
          {busy === "reconcile" ? t("setup.syncing") : result ? t("setup.step3.again") : t("setup.step3.action")}
        </button>
      ),
    },
    {
      n: 4,
      title: t("setup.step4.title"),
      body: t("setup.step4.body"),
      state: result
        ? (result.gaps + result.partial + result.not_assessed === 0 ? "done" : "ready")
        : "unknown",
      detail: result
        ? t("setup.step4.detail", {
            gaps: String(result.gaps),
            partial: String(result.partial),
            unassessed: String(result.not_assessed),
          })
        : t("setup.step4.hint"),
      href: "/controls?state=gap",
      hrefLabel: t("setup.step4.link"),
    },
  ];

  const tone: Record<StepState, "ok" | "warn" | "info" | "mute"> = {
    done: "ok",
    ready: "info",
    blocked: "warn",
    unknown: "mute",
  };
  const label: Record<StepState, string> = {
    done: t("setup.state.done"),
    ready: t("setup.state.ready"),
    blocked: t("setup.state.blocked"),
    unknown: t("setup.state.todo"),
  };

  return (
    <Card className="mb-5">
      <MicroLabel>{t("setup.eyebrow")}</MicroLabel>
      <p className="mb-3 mt-1 text-[11.5px] leading-relaxed text-mute">{t("setup.lead")}</p>

      <div className="mb-3 flex flex-wrap items-center gap-2 rounded-[var(--radius-sm)] border border-line-soft bg-[var(--bg-soft)] px-3 py-2">
        <p className="min-w-0 flex-1 text-[11px] leading-relaxed text-mute">{t("setup.boundary")}</p>
        {(assetLoadFailed || monitorLoadFailed) && <button type="button" className="btn btn-ghost px-2 py-1 text-[10.5px]" onClick={() => void load()}>{t("setup.retry")}</button>}
      </div>

      {error && (
        <p role="alert" className="mb-2 text-[11px] text-bad">
          {error}
        </p>
      )}

      <ol className="space-y-2">
        {steps.map((s) => (
          <li
            key={s.n}
            className="flex flex-wrap items-start gap-x-3 gap-y-1.5 border-b border-line-soft pb-2 last:border-0"
          >
            <span
              aria-hidden="true"
              className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-line text-[10.5px] font-semibold text-dim"
            >
              {s.n}
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[12.5px] font-medium text-ink">{s.title}</span>
                <StatusPill tone={tone[s.state]}>{label[s.state]}</StatusPill>
              </div>
              <p className="mt-0.5 text-[11px] leading-relaxed text-dim">{s.body}</p>
              {s.detail && (
                <p className="mt-0.5 text-[11px] leading-relaxed text-mute">{s.detail}</p>
              )}
              {/* STEP 1, INLINE AND EXPANDED.
                  Rendered only when nothing is verified yet: once a domain is proven the step is
                  DONE and repeating the full form would push steps 2-4 off the screen for a task
                  the client has already finished. The status line above still reports the domain
                  and its expiry, and the Integrations card remains the permanent home. */}
              {s.n === 1 && !verifiedHost && !assetLoadFailed && (
                <div className="mt-2.5">
                  <DomainVerify
                    clientId={clientId}
                    assets={assets}
                    connectedDomain={perimeterDomain}
                    onChanged={async () => { await load(); }}
                    compact
                  />
                </div>
              )}
            </div>
            <div className="flex shrink-0 items-center gap-1.5">
              {s.action}
              {s.href && (
                <Link href={s.href} className="btn btn-ghost px-2 py-1 text-[11px]">
                  {s.hrefLabel}
                </Link>
              )}
              {s.n === 1 && (
                <Link href="/security-testing" className="btn btn-ghost px-2 py-1 text-[11px]">
                  {t("setup.scopeLink")}
                </Link>
              )}
              {s.n === 4 && (
                <Link href="/controls?state=not_assessed" className="btn btn-ghost px-2 py-1 text-[11px]">
                  {t("setup.step4.unassessedLink")}
                </Link>
              )}
            </div>
          </li>
        ))}
      </ol>
    </Card>
  );
}
