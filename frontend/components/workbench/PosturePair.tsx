/**
 * `PosturePair` — GRC readiness and assessment posture, side by side.
 *
 * THE CONTRACT THIS COMPONENT EXISTS TO ENFORCE
 * Every figure is `number | null`, and `null` MUST render as "Unknown", never as `0`.
 *
 * WHY THAT IS NOT PEDANTRY
 * A workspace that has never been scanned has UNKNOWN assessment posture. Rendering `0 open findings`
 * makes it identical, on screen, to a workspace that was fully tested and found clean. Those are
 * opposite facts — one is "we have no idea", the other is "we looked and it is fine" — and the
 * difference is exactly what a client is paying to know. The same applies to a GRC readiness of
 * `0%` on a register that has no controls in it yet: that is not "0% ready", it is unassessed.
 *
 * So the type is `number | null` end to end (server and client), and this component is the single
 * place the rendering decision is made.
 */
"use client";

import { Card, CardEmpty, CardError, MicroLabel, Skeleton, StatusPill } from "@/components/ui/DesignSystem";
import { useI18n } from "@/lib/locale";

type Posture = {
  grc: { readiness_pct: number | null; controls_total: number; controls_implemented: number };
  pentest: {
    scanned: boolean;
    last_scan_at: string | null;
    open_findings: number | null;
    by_severity: Record<string, number> | null;
    authorization_confirmed: boolean;
    authorized_scope: string;
  };
};

/** Render a possibly-unknown metric.
 *
 *  `Unknown` is styled differently from a number on purpose: a reader scanning the cards must be
 *  able to tell "not measured" from "measured as zero" without reading the label. */
function Metric({ label, value, suffix, hint }: {
  label: string; value: number | null; suffix?: string; hint?: string;
}) {
  const { t } = useI18n();
  const unknown = value === null;
  return (
    <div>
      <MicroLabel>{label}</MicroLabel>
      <p
        className={
          unknown
            ? "mt-0.5 text-[19px] font-semibold text-mute"
            : "mt-0.5 text-[19px] font-semibold text-ink"
        }
      >
        {unknown ? t("asmt.posture.unknown") : `${value}${suffix ?? ""}`}
      </p>
      {hint && <p className="text-[10.5px] leading-relaxed text-mute">{unknown ? t("asmt.posture.notMeasured") : hint}</p>}
    </div>
  );
}

export function PosturePair({
  posture, loading, error, onRetry,
}: {
  posture: Posture | null;
  loading: boolean;
  error: string;
  onRetry?: () => void;
}) {
  const { t } = useI18n();
  if (loading) {
    return (
      <div className="grid gap-3 sm:grid-cols-2">
        {[0, 1].map((i) => (
          <Card key={i}><Skeleton h={14} /><div className="mt-2" /><Skeleton h={30} /><div className="mt-2" /><Skeleton h={12} /></Card>
        ))}
      </div>
    );
  }
  if (error) return <CardError title={error} onRetry={onRetry} />;
  if (!posture) return <CardEmpty title={t("asmt.posture.unavailable")} body={t("asmt.posture.noResponse")} />;

  const { grc, pentest } = posture;

  return (
    <div className="grid gap-3 sm:grid-cols-2">
      {/* ---- GRC ---- */}
      <Card>
        <div className="mb-2 flex items-center justify-between">
          <MicroLabel>{t("asmt.posture.readiness")}</MicroLabel>
          <StatusPill tone={grc.readiness_pct === null ? "mute" : "info"}>
            {grc.readiness_pct === null ? t("asmt.posture.notAssessed") : t("asmt.posture.measured")}
          </StatusPill>
        </div>
        <Metric
          label={t("asmt.posture.readiness")}
          value={grc.readiness_pct}
          suffix="%"
          hint={`${grc.controls_implemented} of ${grc.controls_total} ${t("asmt.posture.implemented")}`}
        />
        {grc.controls_total === 0 && (
          <p className="mt-2 text-[10.5px] leading-relaxed text-mute">
            {t("asmt.posture.noControls")}
          </p>
        )}
      </Card>

      {/* ---- Assessment ---- */}
      <Card>
        <div className="mb-2 flex items-center justify-between">
          <MicroLabel>{t("asmt.posture.title")}</MicroLabel>
          <StatusPill tone={pentest.scanned ? "info" : "mute"}>
            {pentest.scanned ? t("asmt.posture.measured") : t("asmt.posture.notAssessed")}
          </StatusPill>
        </div>
        <Metric
          label={t("asmt.posture.openFindings")}
          value={pentest.open_findings}
          hint={pentest.last_scan_at ? `${t("asmt.posture.lastAssessment")} ${pentest.last_scan_at.slice(0, 10)}` : undefined}
        />
        {pentest.by_severity && Object.keys(pentest.by_severity).length > 0 && (
          <ul className="mt-2 flex flex-wrap gap-1.5">
            {Object.entries(pentest.by_severity)
              .sort((a, b) => b[1] - a[1])
              .map(([sev, n]) => (
                <li key={sev}>
                  <StatusPill tone={sev === "critical" || sev === "high" ? "bad" : sev === "medium" ? "warn" : "mute"}>
                    {sev} {n}
                  </StatusPill>
                </li>
              ))}
          </ul>
        )}
        {!pentest.scanned && (
          <p className="mt-2 text-[10.5px] leading-relaxed text-mute">
            {t("asmt.posture.notRecorded")}
          </p>
        )}
        {!pentest.authorization_confirmed && (
          <p className="mt-2 text-[10.5px] leading-relaxed text-warn">
            {t("asmt.posture.scopeMissing")}
          </p>
        )}
      </Card>
    </div>
  );
}
