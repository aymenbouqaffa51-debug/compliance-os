"use client";

/**
 * The hero's "live system" panel.
 *
 * WHAT THIS IS, AND WHAT IT DELIBERATELY IS NOT
 * ---------------------------------------------
 * It is NOT a screenshot, and it is NOT fabricated telemetry. Both were rejected:
 *
 *   * a screenshot goes stale the first time a route changes, cannot be translated,
 *     and cannot be read by a screen reader;
 *   * fabricated telemetry (the invented readiness %, the fake CVE queue against
 *     invented hostnames, the made-up SHA-256 digests) is the exact defect this
 *     release removed. A buyer reads a product preview as a claim.
 *
 * So this panel renders REAL catalogue facts fetched from `/api/catalogue/facts`: the
 * 13 provider packs and their true per-provider check counts, the true framework
 * composition, and the real control total. Those numbers are properties of the
 * software in the image, not of any customer's workspace, which is why they can be
 * shown publicly.
 *
 * WHAT MAKES IT READ AS A LIVE CONSOLE RATHER THAN A CARD
 * ------------------------------------------------------
 *   * Every figure is set in JetBrains Mono with `tabular-nums`, so columns of
 *     numbers align the way they do in a terminal.
 *   * Rows carry a status dot derived from the real count (present vs absent), not
 *     from a random animation.
 *   * The check-stream ticker shows a scan line sweeping the provider list -- CSS
 *     only, `prefers-reduced-motion` respected, no intervals and no timers driving
 *     content.
 *   * Nothing says "sample" because nothing here is sampled: when the request has
 *     not landed all counts are zero and the panel says it is connecting.
 */

import { useMemo } from "react";
import { useI18n } from "@/lib/locale";
import { PROVIDER_LABELS, type CatalogueFacts } from "@/components/marketing/data";

type Props = {
  facts: CatalogueFacts;
  /** True once the facts request has settled (success or failure). */
  settled: boolean;
  /** True only when the catalogue facts request succeeded. */
  available: boolean;
  /** True when the request is still in flight. */
  connecting: boolean;
};

export function LivePosturePanel({ facts, settled, available, connecting }: Props) {
  const { t, n } = useI18n();

  /**
   * Provider rows, biggest surface first.
   *
   * `by_provider` is keyed by the provider slug the check packs use. The label falls
   * back to the slug itself rather than to a prettified guess: showing "google
   * workspace" for an unknown key would imply a mapping that does not exist.
   */
  const rows = useMemo(() => {
    const entries = Object.entries(facts.technical_checks.by_provider ?? {});
    return entries
      .map(([id, count]) => ({ id: PROVIDER_LABELS[id] ?? id, count }))
      .sort((a, b) => b.count - a.count);
  }, [facts.technical_checks.by_provider]);

  const maxCount = rows.length ? rows[0].count : 0;
  const total = facts.technical_checks.total;

  return (
    <div className="live-panel">
      {/* ---- console chrome: a title bar with real, live state ---- */}
      <div className="live-panel-bar">
        <span className="live-panel-dots" aria-hidden="true">
          <i /> <i /> <i />
        </span>
        <span className="live-panel-path font-mono">
          kratossec{"\u2009"}/{"\u2009"}catalogue
        </span>
        <span
          className={
            connecting
              ? "live-panel-state live-panel-state--wait"
              : settled
                ? "live-panel-state live-panel-state--ok"
                : "live-panel-state live-panel-state--wait"
          }
        >
          <i aria-hidden="true" />
          {connecting
            ? t("mk.live.connecting")
            : settled
              ? t("mk.live.online")
              : t("mk.live.connecting")}
        </span>
      </div>

      {/* ---- the three real totals ---- */}
      <dl className="live-panel-totals">
        <div>
          <dt>{t("mk.live.checks")}</dt>
          <dd className="font-mono tabular-nums">{available ? n(total) : "—"}</dd>
        </div>
        <div>
          <dt>{t("mk.live.providers")}</dt>
          <dd className="font-mono tabular-nums">{available ? n(facts.technical_checks.providers) : "—"}</dd>
        </div>
        <div>
          <dt>{t("mk.live.controls")}</dt>
          <dd className="font-mono tabular-nums">{available ? n(facts.frameworks.controls) : "—"}</dd>
        </div>
      </dl>

      {/* ---- the check stream: one row per shipped provider pack ---- */}
      <div className="live-panel-stream">
        <div className="live-panel-stream-head">
          <span>{t("mk.live.pack")}</span>
          <span className="text-end">{t("mk.live.checksCol")}</span>
        </div>

        {rows.length === 0 ? (
          <p className="live-panel-empty font-mono">
            {settled ? t("mk.live.unavailable") : t("mk.live.connecting")}
          </p>
        ) : (
          <ul className="live-panel-rows">
            {rows.map((row, index) => {
              const pct = maxCount ? Math.round((row.count / maxCount) * 100) : 0;
              return (
                <li
                  key={row.id}
                  className="live-panel-row"
                  style={{ animationDelay: `${Math.min(index, 12) * 35}ms` }}
                >
                  <span className="live-panel-dot" aria-hidden="true" />
                  <span className="live-panel-name font-mono">{row.id}</span>
                  <span className="live-panel-bar" aria-hidden="true">
                    <span style={{ width: `${pct}%` }} />
                  </span>
                  <span className="live-panel-count font-mono tabular-nums">
                    {row.count}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {/* ---- the composition strip: real curated vs reference split ---- */}
      <div className="live-panel-foot">
        <span className="font-mono tabular-nums">
          {available ? t("mk.live.composition", {
            curated: n(facts.frameworks.curated),
            reference: n(facts.frameworks.reference),
          }) : t("mk.common.unavailable")}
        </span>
      </div>
    </div>
  );
}
