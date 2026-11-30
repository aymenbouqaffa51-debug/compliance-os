/**
 * `FindingDrawer` — the finding inspector.
 *
 * WHAT IT MUST SHOW, AND WHY EACH ITEM IS THERE
 * An assessment observation is only actionable if a reader can answer four questions without leaving the
 * page: how bad is it (severity/CVSS/CWE), where exactly is it (endpoint/parameter), what did we
 * actually see (the HTTP exchange), and what do I do (remediation). The three one-click actions
 * then turn reading into acting: promote to the risk register, map to the failing control, or
 * export the report.
 *
 * THE PoC IS ALREADY MASKED SERVER-SIDE. It is rendered as TEXT, never as HTML: a captured body
 * is attacker-influenced content, and `dangerouslySetInnerHTML` on it would turn the evidence
 * viewer into a stored-XSS sink. `redactions` is surfaced so the reader knows the excerpt is
 * scrubbed rather than complete.
 */
"use client";

import { useCallback, useEffect, useState } from "react";

import { apiClient } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import type { K3Finding } from "@/lib/api";
import { CardEmpty, CardError, Skeleton, StatusPill } from "@/components/ui/DesignSystem";
import { DetailDrawer } from "@/components/ui/DetailDrawer";

/** The dismissal reasons, mirroring `ka3kou3_engine.VALID_FP_REASONS` exactly.
 *
 *  Duplicated deliberately as a WEB-SAFE list: the UI must offer the same closed set the server
 *  enforces. If they drift, the server rejects a choice the UI offered -- which reads as a bug
 *  rather than a validation rule. */
const FP_REASONS = [
  { id: "not_reproducible", key: "asmt.finding.reason.notReproducible" },
  { id: "expected_behaviour", key: "asmt.finding.reason.expected" },
  { id: "out_of_scope", key: "asmt.finding.reason.outOfScope" },
  { id: "test_environment", key: "asmt.finding.reason.environment" },
  { id: "false_positive_pattern", key: "asmt.finding.reason.pattern" },
  { id: "other", key: "asmt.finding.reason.other" },
] as const;

const SEV_TONE: Record<string, "bad" | "warn" | "info" | "ok" | "mute"> = {
  critical: "bad",
  high: "bad",
  medium: "warn",
  low: "info",
  info: "mute",
};

function severityLabel(s: string): string {
  const v = (s || "unknown").toLowerCase();
  return v.charAt(0).toUpperCase() + v.slice(1);
}

export function FindingDrawer({
  clientId, finding, onClose, onChanged,
}: {
  clientId: string;
  finding: K3Finding | null;
  onClose: () => void;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const [controls, setControls] = useState<
    { framework: string; control: string; rationale: string; status: string }[]
  >([]);
  const [loadingControls, setLoadingControls] = useState(false);
  const [controlsError, setControlsError] = useState("");
  const [busy, setBusy] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  //: The dismissal form is opened explicitly so a mis-click cannot dismiss a real finding.
  const [dismissing, setDismissing] = useState(false);
  const [reason, setReason] = useState("");
  const [note, setNote] = useState("");

  const open = finding !== null;

  const loadControls = useCallback(async () => {
    if (!finding) return;
    setLoadingControls(true);
    setControlsError("");
    try {
      const res = await apiClient.findingControls(clientId, finding.id);
      setControls(res.mappings || []);
    } catch (e) {
      // A failed mapping lookup must NOT render as "no mappings": that would tell the reader a
      // finding evidences nothing when the request simply failed.
      setControlsError(e instanceof Error ? e.message : t("asmt.finding.loadMappingFailed"));
    } finally {
      setLoadingControls(false);
    }
    // `t` is memoised on the active locale in lib/locale.tsx, so it is stable
    // across renders; listing it satisfies exhaustive-deps without refetching.
  }, [clientId, finding, t]);

  useEffect(() => {
    if (!open) {
      setControls([]);
      setNotice("");
      setError("");
      setDismissing(false);
      setReason("");
      setNote("");
      return;
    }
    void loadControls();
  }, [open, loadControls]);

  const run = async (label: string, fn: () => Promise<string>) => {
    setBusy(label);
    setError("");
    setNotice("");
    try {
      setNotice(await fn());
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("asmt.finding.actionFailed"));
    } finally {
      setBusy("");
    }
  };

  if (!finding) return null;

  const f = finding as K3Finding & {
    fp_reason?: string; last_retest_verdict?: string; last_retest_at?: string;
  };
  const isDismissed = (f.status || "").toLowerCase() === "false_positive";

  return (
    <DetailDrawer
      open={open}
      onClose={onClose}
      width={620}
      title={f.name || f.template_id}
      subtitle={
        <span className="flex items-center gap-2">
          <StatusPill tone={SEV_TONE[(f.severity || "").toLowerCase()] ?? "mute"}>
            {severityLabel(f.severity)}
          </StatusPill>
          {f.cvss_score != null && <span>CVSS {f.cvss_score}</span>}
          {f.cwe_ids && f.cwe_ids.length > 0 && <span>{f.cwe_ids.join(", ")}</span>}
          {isDismissed && <StatusPill tone="mute">{t("asmt.finding.falsePositive")}</StatusPill>}
        </span>
      }
      footer={
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!!busy || isDismissed}
            onClick={() =>
              run("promote", async () => {
                await apiClient.k3Promote(f.id, { title: f.name });
                return t("asmt.finding.addedRisk");
              })
            }
            className="btn btn-primary px-3 py-1.5 text-[12px]"
          >
            {busy === "promote" ? t("asmt.finding.promoting") : t("asmt.finding.promote")}
          </button>
          <button
            type="button"
            disabled={!!busy}
            onClick={() => setDismissing((v) => !v)}
            className="btn btn-ghost px-3 py-1.5 text-[12px]"
          >
            {dismissing ? t("asmt.finding.cancelDismiss") : t("asmt.finding.dismiss")}
          </button>
          <a
            className="btn btn-ghost px-3 py-1.5 text-[12px]"
            href={`/api/clients/${clientId}/audit-binder.zip`}
            // The binder is generated server-side with a SHA-256 manifest; this is the same
            // export the auditor receives, not a print stylesheet.
            download
          >
            {t("asmt.finding.export")}
          </a>
        </div>
      }
    >
      {notice && (
        <div role="status" className="mb-3 rounded-[var(--radius-sm)] border border-ok-border bg-ok-soft px-2.5 py-2 text-[11.5px] text-ok">
          {notice}
        </div>
      )}
      {error && <div className="mb-3"><CardError title={error} /></div>}

      {/* ---- location ---- */}
      <dl className="mb-4 grid grid-cols-2 gap-x-4 gap-y-2 text-[11.5px]">
        <div>
          <dt className="text-mute">{t("asmt.finding.endpoint")}</dt>
          <dd className="break-all font-mono text-[11px] text-ink">{f.matched_at || f.host || "—"}</dd>
        </div>
        <div>
          <dt className="text-mute">{t("asmt.finding.template")}</dt>
          <dd className="break-all font-mono text-[11px] text-ink">{f.template_id}</dd>
        </div>
        <div>
          <dt className="text-mute">{t("asmt.finding.firstSeen")}</dt>
          <dd className="text-ink">{f.first_seen || "—"}</dd>
        </div>
        <div>
          <dt className="text-mute">{t("asmt.finding.lastSeen")}</dt>
          <dd className="text-ink">{f.last_seen || "—"}</dd>
        </div>
      </dl>

      {/* ---- HTTP proof ---- */}
      <h3 className="mb-1.5 text-[12px] font-semibold text-ink">{t("asmt.finding.exchange")}</h3>
      <p className="mb-2 text-[11px] leading-relaxed text-mute">
        {t("asmt.finding.proofBody")}
      </p>
      {(() => {
        const poc = f.poc as
          | { request?: string; response?: string; redactions?: number; truncated?: boolean }
          | undefined;
        if (!poc || (!poc.request && !poc.response)) {
          return (
            <CardEmpty
              title={t("asmt.finding.noExchangeTitle")}
              body={t("asmt.finding.noExchangeBody")}
            />
          );
        }
        return (
          <div className="mb-4 space-y-2">
            {(poc.redactions ?? 0) > 0 && (
              <p className="text-[11px] text-warn">
                {poc.redactions} {t("asmt.finding.redactions")}
              </p>
            )}
            {poc.request && (
              <pre className="max-h-[180px] overflow-auto rounded-[var(--radius-sm)] border border-line bg-[var(--bg-soft)] p-2.5 font-mono text-[10.5px] leading-relaxed text-ink whitespace-pre-wrap break-all">
                {poc.request}
              </pre>
            )}
            {poc.response && (
              <pre className="max-h-[220px] overflow-auto rounded-[var(--radius-sm)] border border-line bg-[var(--bg-soft)] p-2.5 font-mono text-[10.5px] leading-relaxed text-ink whitespace-pre-wrap break-all">
                {poc.response}
              </pre>
            )}
            {poc.truncated && (
              <p className="text-[10.5px] text-mute">{t("asmt.finding.truncated")}</p>
            )}
          </div>
        );
      })()}

      {/* ---- remediation ---- */}
      {f.remediation && (
        <>
          <h3 className="mb-1 text-[12px] font-semibold text-ink">{t("asmt.finding.remediation")}</h3>
          <p className="mb-4 text-[11.5px] leading-relaxed text-dim">{f.remediation}</p>
        </>
      )}

      {/* ---- control mapping ---- */}
      <h3 className="mb-1.5 text-[12px] font-semibold text-ink">{t("asmt.finding.controlMapping")}</h3>
      <p className="mb-2 text-[11px] leading-relaxed text-mute">
        {t("asmt.finding.mappingExplanation")}
      </p>
      {loadingControls ? (
        <div className="space-y-2"><Skeleton h={34} /><Skeleton h={34} /></div>
      ) : controlsError ? (
        <CardError title={controlsError} onRetry={() => void loadControls()} />
      ) : controls.length === 0 ? (
        <CardEmpty
          title={t("asmt.finding.noControlTitle")}
          body={t("asmt.finding.noControlBody")}
        />
      ) : (
        <ul className="mb-4 space-y-1.5">
          {controls.map((m) => (
            <li
              key={`${m.framework}:${m.control}`}
              className="flex items-start gap-2 rounded-[var(--radius-sm)] border border-line px-2.5 py-2"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] text-ink">{m.control}</span>
                  <StatusPill tone={m.status === "confirmed" ? "ok" : "warn"}>
                    {m.status === "confirmed" ? t("asmt.finding.confirmed") : t("asmt.finding.suggested")}
                  </StatusPill>
                </div>
                <p className="mt-0.5 text-[10.5px] leading-relaxed text-mute">
                  {m.framework}
                  {m.rationale ? ` — ${m.rationale}` : ""}
                </p>
              </div>
              {m.status !== "confirmed" && (
                <button
                  type="button"
                  disabled={!!busy}
                  onClick={() =>
                    run("confirm", async () => {
                      await apiClient.confirmFindingControl(clientId, f.id, {
                        framework: m.framework, control: m.control,
                      });
                      await loadControls();
                      return t("asmt.finding.confirmControlSuccess", { control: m.control });
                    })
                  }
                  className="btn btn-ghost px-2.5 py-1 text-[11.5px] shrink-0"
                >
                  {t("asmt.finding.confirmControl")}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}

      {/* ---- retest ---- */}
      <h3 className="mb-1.5 text-[12px] font-semibold text-ink">{t("asmt.finding.retest")}</h3>
      <p className="mb-2 text-[11px] leading-relaxed text-mute">
        {t("asmt.finding.retestExplanation")}
      </p>
      {f.last_retest_verdict && (
        <p className="mb-2 text-[11px] text-dim">
          {t("asmt.finding.lastRetest")}: <StatusPill tone={f.last_retest_verdict === "fixed" ? "ok" : "warn"}>
            {f.last_retest_verdict.replace("_", " ")}
          </StatusPill>{" "}
          {f.last_retest_at}
        </p>
      )}
      <button
        type="button"
        disabled={!!busy}
        onClick={() =>
          run("retest", async () => {
            const res = await apiClient.retestFinding(clientId, f.id);
            if (res.verdict === "unverified") {
              return res.detail || t("asmt.finding.retestUnknown");
            }
            return res.verdict === "fixed" ? t("asmt.finding.retestResultFixed") : t("asmt.finding.retestResultOpen");
          })
        }
        className="btn btn-ghost px-3 py-1.5 text-[12px] mb-4"
      >
        {busy === "retest" ? t("asmt.finding.retesting") : t("asmt.finding.retestAction")}
      </button>

      {/* ---- dismissal ---- */}
      {dismissing && (
        <div className="mb-4 rounded-[var(--radius-sm)] border border-line bg-[var(--bg-soft)] p-3">
          <h3 className="mb-1.5 text-[12px] font-semibold text-ink">{t("asmt.finding.dismissTitle")}</h3>
          <p className="mb-2 text-[11px] leading-relaxed text-mute">
            {t("asmt.finding.dismissExplanation")}
          </p>
          <label className="mb-1 block text-[11px] text-dim" htmlFor="fp-reason">{t("asmt.finding.reason")}</label>
          <select
            id="fp-reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            className="input mb-2 w-full"
          >
            <option value="">{t("asmt.finding.selectReason")}</option>
            {FP_REASONS.map((r) => (
              <option key={r.id} value={r.id}>{t(r.key)}</option>
            ))}
          </select>
          <label className="mb-1 block text-[11px] text-dim" htmlFor="fp-note">{t("asmt.finding.note")}</label>
          <textarea
            id="fp-note"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            rows={2}
            className="input mb-2 w-full"
          />
          <button
            type="button"
            disabled={!reason || !!busy}
            onClick={() =>
              run("dismiss", async () => {
                await apiClient.triageFinding(clientId, f.id, {
                  status: "false_positive", reason, note,
                });
                setDismissing(false);
                await loadControls();
                return t("asmt.finding.dismissed");
              })
            }
            className="btn btn-primary px-3 py-1.5 text-[12px]"
          >
            {busy === "dismiss" ? "Dismissing…" : "Confirm dismissal"}
          </button>
        </div>
      )}
    </DetailDrawer>
  );
}
