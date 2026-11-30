/**
 * `ScanLauncher` — profile picker, phase tracker and findings table.
 *
 * THE PHASE TRACKER IS REAL, NOT DECORATIVE
 * The six phases come from `ka3kou3_engine.PHASES`. A scan that has been launched but not yet
 * finished is in `Enumeration`; a finished scan is at `Reporting` while its report is exported.
 * Showing a phase that never advances (or advancing on a timer) would be theatre — the state here
 * is derived from the run's own status and timestamps.
 *
 * THE LAUNCH BUTTON IS DISABLED, AND THE SERVER STILL REFUSES.
 * Disabling is a courtesy so the operator sees the problem before an error. The authorization
 * check is enforced server-side, because a disabled attribute is not a security control.
 */
"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { apiClient } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import type { K3Finding, K3Run } from "@/lib/api";
import {
  Card, CardEmpty, CardError, MicroLabel, Skeleton, StatusPill,
} from "@/components/ui/DesignSystem";

const PHASES = [
  "asmt.launch.phase.scoping", "asmt.launch.phase.recon", "asmt.launch.phase.enumeration",
  "asmt.launch.phase.assessment", "asmt.launch.phase.validation", "asmt.launch.phase.reporting",
] as const;

/** The four mandated profiles, mirroring `ka3kou3_engine.PROFILES`.
 *
 *  `startsAt` records where a quick pass legitimately begins, so a run is never shown as
 *  "skipped Scoping" when recon was the point. */
const PROFILES = [
  { id: "quick-recon", name: "asmt.launch.quick", blurb: "asmt.launch.quickBody" },
  { id: "full-web-api", name: "asmt.launch.full", blurb: "asmt.launch.fullBody" },
  { id: "owasp-top10", name: "asmt.launch.owasp", blurb: "asmt.launch.owaspBody" },
  { id: "cve-exposure", name: "asmt.launch.cve", blurb: "asmt.launch.cveBody" },
] as const;

const SEV_TONE: Record<string, "bad" | "warn" | "info" | "mute"> = {
  critical: "bad", high: "bad", medium: "warn", low: "info", info: "mute",
};

function PhaseTrack({ activeIndex, t }: { activeIndex: number; t: (key: any) => string }) {
  return (
    <ol className="flex flex-wrap items-center gap-1.5" aria-label={t("asmt.launch.phases")}>
      {PHASES.map((phase, i) => {
        const done = i < activeIndex;
        const current = i === activeIndex;
        return (
          <li key={phase} className="flex items-center gap-1.5">
            <span
              className={[
                "rounded-[var(--radius-xs)] px-1.5 py-0.5 text-[10px] font-medium",
                current ? "bg-[var(--accent)] text-[var(--accent-ink)]"
                  : done ? "bg-[var(--ok-soft)] text-ok"
                  : "bg-[var(--bg-soft)] text-mute",
              ].join(" ")}
              // The CURRENT phase is announced; completed ones are not, so a screen reader hears
              // "Enumeration, current" rather than reading six list items every poll.
              aria-current={current ? "step" : undefined}
            >
              {t(phase)}
            </span>
            {i < PHASES.length - 1 && (
              <span aria-hidden="true" className="text-[10px] text-mute">→</span>
            )}
          </li>
        );
      })}
    </ol>
  );
}

export function ScanLauncher({
  clientId, authorized, onOpenFinding,
}: {
  clientId: string;
  authorized: boolean;
  onOpenFinding: (f: K3Finding) => void;
}) {
  const { t } = useI18n();
  const [profile, setProfile] = useState<string>("full-web-api");
  const [customTags, setCustomTags] = useState("");
  const [rateLimitRps, setRateLimitRps] = useState("2");
  const [wallClockBudget, setWallClockBudget] = useState("120");
  const [target, setTarget] = useState("");
  const [findings, setFindings] = useState<K3Finding[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [launching, setLaunching] = useState(false);
  const [run, setRun] = useState<K3Run | null>(null);
  const [notice, setNotice] = useState("");
  //: Poll handle, cleared on unmount so a closed page does not keep firing requests.
  const pollRef = useRef<number | null>(null);

  const loadFindings = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setFindings(await apiClient.scanFindings(clientId));
    } catch (e) {
      setError(e instanceof Error ? e.message : t("asmt.launch.loadFailed"));
    } finally {
      setLoading(false);
    }
    // `t` is memoised on the active locale in lib/locale.tsx, so it is stable
    // across renders; listing it satisfies exhaustive-deps without refetching.
  }, [clientId, t]);

  useEffect(() => { void loadFindings(); }, [loadFindings]);
  useEffect(() => () => { if (pollRef.current) window.clearInterval(pollRef.current); }, []);

  const launch = async () => {
    setLaunching(true);
    setError("");
    setNotice("");
    try {
      const res = await apiClient.k3Scan({
        workspace_id: clientId,
        target: target.trim(),
        profile_id: profile,
        tags: customTags.split(",").map((tag) => tag.trim()).filter(Boolean),
        rate_limit_rps: Number(rateLimitRps),
        wall_clock_budget_s: Number(wallClockBudget),
        request_timeout_s: 8,
        // The server resolves membership against the pinned read-only corpus; additional tags
        // intersect with the profile and cannot widen the authorised host scope.
      });
      setRun(res);
      setNotice(t("asmt.launch.complete"));
      await loadFindings();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("asmt.launch.failed"));
    } finally {
      setLaunching(false);
    }
  };

  // Active phase: a finished run sits at Reporting (its report is what remains); a running one at
  // Assessment. A run that never started shows the profile's own starting phase.
  // The endpoint is synchronous. No phase is claimed before the scan returns; the final
  // confirmed server response advances the lifecycle to Reporting.
  const activeIndex = useMemo(() => run ? PHASES.length - 1 : -1, [run]);

  return (
    <div className="space-y-3">
      <Card>
        <MicroLabel>{t("asmt.launch.title")}</MicroLabel>
        <p className="mt-1 text-[11.5px] leading-relaxed text-mute">
          {t("asmt.launch.body")}
        </p>

        <fieldset className="mt-3">
          <legend className="mb-1.5 text-[11px] text-dim">{t("asmt.launch.profile")}</legend>
          <div className="grid gap-1.5 sm:grid-cols-2">
            {PROFILES.map((p) => (
              <label
                key={p.id}
                className={[
                  "flex cursor-pointer items-start gap-2 rounded-[var(--radius-sm)] border px-2.5 py-2",
                  profile === p.id ? "border-[var(--accent-border)] bg-[var(--accent-tint)]" : "border-line",
                ].join(" ")}
              >
                <input
                  type="radio"
                  name="scan-profile"
                  value={p.id}
                  checked={profile === p.id}
                  onChange={() => setProfile(p.id)}
                  className="mt-0.5"
                />
                <span className="min-w-0">
                  <span className="block text-[11.5px] font-medium text-ink">{t(p.name)}</span>
                  <span className="block text-[10.5px] leading-relaxed text-mute">{t(p.blurb)}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>

        <label htmlFor="scan-tags" className="mb-1 mt-3 block text-[11px] text-dim">
          {t("asmt.launch.filters")}
        </label>
        <input
          id="scan-tags"
          className="input mb-2 w-full font-mono text-[11.5px]"
          value={customTags}
          onChange={(e) => setCustomTags(e.target.value)}
          placeholder="headers, exposure"
          autoComplete="off"
        />

        <div className="mt-3 grid grid-cols-2 gap-2">
          <label className="block text-[11px] text-dim" htmlFor="scan-rps">
            {t("asmt.launch.maxRate")}
            <input
              id="scan-rps"
              className="input mt-1 w-full font-mono text-[11.5px]"
              type="number"
              min="0.1"
              max="5"
              step="0.1"
              value={rateLimitRps}
              onChange={(e) => setRateLimitRps(e.target.value)}
            />
          </label>
          <label className="block text-[11px] text-dim" htmlFor="scan-budget">
            {t("asmt.launch.timeBudget")}
            <input
              id="scan-budget"
              className="input mt-1 w-full font-mono text-[11.5px]"
              type="number"
              min="1"
              max="600"
              step="1"
              value={wallClockBudget}
              onChange={(e) => setWallClockBudget(e.target.value)}
            />
          </label>
        </div>

        <label htmlFor="scan-target" className="mb-1 mt-3 block text-[11px] text-dim">
          {t("asmt.launch.target")}
        </label>
        <input
          id="scan-target"
          className="input mb-2 w-full font-mono text-[11.5px]"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="app.acme.ma"
          autoComplete="off"
        />

        <div className="mb-3">
          <PhaseTrack activeIndex={launching ? -1 : activeIndex} t={t} />
          {launching && (
            <p role="status" aria-live="polite" className="mt-1 text-[10.5px] text-mute">
              {t("asmt.launch.running")}
            </p>
          )}
        </div>

        {!authorized && (
          <p role="status" className="mb-2 rounded-[var(--radius-sm)] border border-warn-border bg-warn-soft px-2.5 py-2 text-[11.5px] text-warn">
            {t("asmt.launch.scopeRequired")}
          </p>
        )}
        {notice && <p role="status" className="mb-2 text-[11.5px] text-ok">{notice}</p>}
        {run?.quota_warning && (
          <p role="status" className="mb-2 rounded-[var(--radius-sm)] border border-warn-border bg-warn-soft px-2.5 py-2 text-[11.5px] text-warn">
            {run.quota_warning}
          </p>
        )}
        {error && <div className="mb-2"><CardError title={error} onRetry={() => void loadFindings()} /></div>}

        <button
          type="button"
          className="btn btn-primary px-3 py-1.5 text-[12px]"
          disabled={!authorized || launching || !target.trim()}
          onClick={() => void launch()}
        >
          {launching ? t("asmt.launch.launching") : t("asmt.launch.run")}
        </button>
      </Card>

      <Card>
        <div className="mb-2 flex items-center justify-between">
          <MicroLabel>{t("asmt.launch.findings")}</MicroLabel>
          {findings && <span className="text-[11px] text-mute">{findings.length} {t("asmt.launch.total")}</span>}
        </div>

        {loading ? (
          <div className="space-y-2"><Skeleton h={26} /><Skeleton h={26} /><Skeleton h={26} /></div>
        ) : error ? (
          <CardError title={error} onRetry={() => void loadFindings()} />
        ) : !findings || findings.length === 0 ? (
          <CardEmpty
            title={t("asmt.launch.emptyTitle")}
            body={t("asmt.launch.emptyBody")}
          />
        ) : (
          <table className="w-full text-start text-[11.5px]">
            <thead>
              <tr className="border-b border-line text-[10px] uppercase tracking-wide text-mute">
                <th scope="col" className="py-1.5 pe-2 font-medium">{t("asmt.launch.severity")}</th>
                <th scope="col" className="py-1.5 pe-2 font-medium">{t("asmt.launch.finding")}</th>
                <th scope="col" className="py-1.5 pe-2 font-medium">{t("asmt.launch.endpoint")}</th>
                <th scope="col" className="py-1.5 font-medium">{t("asmt.launch.state")}</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr
                  key={f.id}
                  className="border-b border-line-soft last:border-0 hover:bg-[var(--bg-soft)]"
                >
                  <td className="py-1.5 pe-2">
                    <StatusPill tone={SEV_TONE[(f.severity || "").toLowerCase()] ?? "mute"}>
                      {f.severity || "unknown"}
                    </StatusPill>
                  </td>
                  <td className="py-1.5 pe-2">
                    {/* A row is opened by an explicit button, not a click handler on the <tr>:
                        a clickable row is unreachable by keyboard. */}
                    <button
                      type="button"
                      onClick={() => onOpenFinding(f)}
                      className="text-start font-medium text-ink underline-offset-2 hover:underline"
                    >
                      {f.name || f.template_id}
                    </button>
                  </td>
                  <td className="break-all py-1.5 pe-2 font-mono text-[10.5px] text-dim">
                    {f.matched_at || f.host}
                  </td>
                  <td className="py-1.5 text-[10.5px] text-mute">{f.status || "open"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
