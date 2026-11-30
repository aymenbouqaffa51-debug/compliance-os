"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import type { MessageKey } from "@/lib/i18n";
import { Badge } from "@/components/ui/Badge";
import { IconAlert, IconCheck, IconRefresh, IconShield } from "@/components/ui/Icons";

type Control = {
  framework_id: string;
  control_id: string;
  title: string;
  ref: string;
  theme: string;
  objective: string;
  guidance: string;
  evidence_expected: string[];
  maps_to: string[];
  state: string;
  notes: string;
  owner: string;
  due: string;
  signed_off_by: string;
  why: string;
  source: string;
  severity: string;
  signals: { source: string; direction: string; severity: string; detail: string; ref: string }[];
};

/**
 * Verdict buttons. `value` is the API enum and is sent unchanged; only the
 * visible label goes through the dictionary, so a French operator reads
 * "Écart" while the PATCH body still says `gap`.
 */
const VERDICTS: { value: string; labelKey: MessageKey }[] = [
  { value: "implemented", labelKey: "cd.verdict.implemented" },
  { value: "partial", labelKey: "cd.verdict.partial" },
  { value: "gap", labelKey: "cd.verdict.gap" },
  { value: "not_applicable", labelKey: "cd.verdict.notApplicable" },
];

/** Evidence source enum -> message key. The enum itself is data, not copy. */
const SOURCE_LABEL: Record<string, MessageKey> = {
  monitor: "cd.source.monitor",
  // The active check layer's evidence source. The backend normalises its own
  // legacy spelling to this value before the row reaches the client, so only
  // this key needs a label.
  active_check: "cd.source.activeCheck",
  cve: "cd.source.cve",
  offensive: "cd.source.offensive",
  policy: "cd.source.policy",
  manual: "cd.source.manual",
};

/**
 * Filter tabs. The value stays the API state (it filters `c.state`); only the
 * word on the button is translated, and it is a proper label rather than the raw
 * enum, so nobody is shown "not_assessed" as a tab.
 */
type Filter = "all" | "gap" | "partial" | "not_assessed";
const FILTERS: { value: Filter; labelKey: MessageKey }[] = [
  { value: "all", labelKey: "cd.tab.all" },
  { value: "gap", labelKey: "cd.tab.gap" },
  { value: "partial", labelKey: "cd.tab.partial" },
  { value: "not_assessed", labelKey: "cd.tab.notAssessed" },
];

/**
 * Drill-down for one framework's controls.
 *
 * The point of this panel is to answer "why is this control red?" without
 * making the user cross-reference six tables. Every row shows the deciding
 * source and can be overridden by a person, which records a name against the
 * decision so automation cannot silently undo it later.
 */
export function ControlDrawer({
  clientId, frameworkId, frameworkName, onClose, onChanged,
}: {
  clientId: string;
  frameworkId: string;
  frameworkName: string;
  onClose: () => void;
  onChanged: () => void;
}) {
  const { t } = useI18n();
  const [controls, setControls] = useState<Control[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [expanded, setExpanded] = useState("");

  // Error text is produced inside the fetch callback. Reading `t` through a ref
  // keeps `load` independent of the locale, so switching EN/FR never re-fetches
  // the whole control register just to change the language of a fallback
  // sentence.
  const tRef = useRef(t);
  // Written in an EFFECT, not during render: React may render a tree that never
  // commits, and a render-phase ref write would leave `tRef` holding a value from an
  // abandoned render. The value is only read from async callbacks after commit.
  useEffect(() => {
    tRef.current = t;
  }, [t]);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const rows = await api<Control[]>(
        `/api/clients/${clientId}/controls?framework_id=${encodeURIComponent(frameworkId)}`);
      setControls(rows);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : tRef.current("cd.error.load"));
    } finally {
      setLoading(false);
    }
  }, [clientId, frameworkId]);

  useEffect(() => { load(); }, [load]);

  async function setVerdict(c: Control, state: string) {
    setBusy(c.control_id);
    setError("");
    try {
      await api(`/api/clients/${clientId}/frameworks/${frameworkId}/controls/${c.control_id}`, {
        method: "PATCH",
        body: JSON.stringify({ state, signed_off: true }),
      });
      await load();
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("cd.error.save"));
    } finally {
      setBusy("");
    }
  }

  async function reconcile() {
    setBusy("__reconcile");
    try {
      await api(`/api/clients/${clientId}/reconcile`, { method: "POST" });
      await load();
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("cd.error.reconcile"));
    } finally {
      setBusy("");
    }
  }

  const shown = filter === "all" ? controls : controls.filter((c) => c.state === filter);
  const counts = {
    all: controls.length,
    gap: controls.filter((c) => c.state === "gap").length,
    partial: controls.filter((c) => c.state === "partial").length,
    not_assessed: controls.filter((c) => c.state === "not_assessed").length,
  };

  return (
    <>
      <div className="fixed inset-0 z-40 bg-scrim backdrop-blur-[2px]" onClick={onClose} />
      <div className="fixed inset-y-0 end-0 z-50 flex w-full max-w-[620px] flex-col border-s border-line bg-[var(--bg-soft)] shadow-[-24px_0_80px_rgba(0,0,0,.6)]">
        <div className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <IconShield size={14} className="text-[var(--accent-soft-text)]" />
              <span className="text-[13.5px] font-semibold">{frameworkName}</span>
            </div>
            <div className="mt-0.5 text-[11px] text-mute">
              {t("cd.summary", {
                gap: counts.gap,
                partial: counts.partial,
                notAssessed: counts.not_assessed,
              })}
            </div>
          </div>
          <div className="flex shrink-0 gap-1.5">
            <button className="btn-ghost h-7 px-2 text-[11.5px]" onClick={reconcile}
                    title={t("cd.recalculateTitle")}
                    disabled={busy === "__reconcile"}>
              <IconRefresh size={11} />
              {busy === "__reconcile" ? "…" : t("cd.recalculate")}
            </button>
            <button className="btn-ghost h-7 px-2 text-[11.5px]" onClick={onClose}>
              {t("cd.close")}
            </button>
          </div>
        </div>

        <div className="flex gap-1 border-b border-line px-5 py-2">
          {FILTERS.map((f) => (
            <button key={f.value}
                    className={filter === f.value ? "btn-primary h-6.5 px-2 text-[11px]" : "btn-ghost h-6.5 px-2 text-[11px]"}
                    onClick={() => setFilter(f.value)}>
              {t(f.labelKey)} {counts[f.value]}
            </button>
          ))}
        </div>

        {error && (
          <div className="mx-5 mt-3 flex items-start gap-2 rounded-[9px] border border-[rgba(255,92,108,.28)] bg-[rgba(255,92,108,.08)] px-3 py-2 text-[11.5px] text-bad">
            <IconAlert size={12} className="mt-0.5 shrink-0" /><span>{error}</span>
          </div>
        )}

        <div className="flex-1 overflow-y-auto">
          {loading ? (
            <div className="p-6 text-[12px] text-mute">{t("cd.loading")}</div>
          ) : shown.length === 0 ? (
            <div className="p-6 text-[12px] text-mute">{t("cd.empty")}</div>
          ) : (
            <div className="divide-y divide-[var(--line-soft)]">
              {shown.map((c) => {
                const open = expanded === c.control_id;
                return (
                  <div key={c.control_id} className="px-5 py-3">
                    <div className="flex cursor-pointer items-start gap-2.5"
                         onClick={() => setExpanded(open ? "" : c.control_id)}>
                      <Badge value={c.state} />
                      <div className="min-w-0 flex-1">
                        <div className="text-[12.5px] font-medium leading-snug">{c.title}</div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10.5px] text-mute">
                          <span className="font-mono">{c.control_id}</span>
                          {c.ref && <span>· {c.ref}</span>}
                          <span className="text-[var(--accent-soft-text)]">
                            · {SOURCE_LABEL[c.source] ? t(SOURCE_LABEL[c.source]) : c.source}
                          </span>
                        </div>
                      </div>
                    </div>

                    {!open && c.why && (
                      <p className="mt-1.5 ps-[52px] text-[11px] leading-relaxed text-dim">
                        {c.why}
                      </p>
                    )}

                    {open && (
                      <div className="mt-2.5 space-y-2.5 rounded-[9px] border border-line bg-[var(--surface)] p-3">
                        {c.objective && (
                          <div>
                            <div className="text-[10px] uppercase tracking-[.08em] text-mute">{t("cd.section.requirement")}</div>
                            <p className="mt-0.5 text-[11.5px] leading-relaxed text-dim">{c.objective}</p>
                          </div>
                        )}
                        <div>
                          <div className="text-[10px] uppercase tracking-[.08em] text-mute">{t("cd.section.why")}</div>
                          <p className="mt-0.5 text-[11.5px] leading-relaxed text-dim">{c.why}</p>
                        </div>

                        {c.signals.length > 0 && (
                          <div>
                            <div className="text-[10px] uppercase tracking-[.08em] text-mute">{t("cd.section.signals")}</div>
                            <ul className="mt-1 space-y-1">
                              {c.signals.map((s, i) => (
                                <li key={i} className="flex items-start gap-1.5 text-[11px] text-dim">
                                  <span className={`mt-1 h-1 w-1 shrink-0 rounded-full ${s.direction === "open" ? "bg-[var(--bad)]" : "bg-[var(--ok)]"}`} />
                                  <span>
                                    <span className="text-mute">{SOURCE_LABEL[s.source] ? t(SOURCE_LABEL[s.source]) : s.source}</span>
                                    {" "}<span className="font-mono text-[10px]">{s.ref}</span>
                                    {s.detail && <span className="text-mute"> — {s.detail}</span>}
                                  </span>
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}

                        {c.evidence_expected.length > 0 && (
                          <div>
                            <div className="text-[10px] uppercase tracking-[.08em] text-mute">{t("cd.section.evidence")}</div>
                            <ul className="mt-1 space-y-0.5">
                              {c.evidence_expected.slice(0, 4).map((e, i) => (
                                <li key={i} className="text-[11px] text-dim">· {e}</li>
                              ))}
                            </ul>
                          </div>
                        )}

                        {c.notes && (
                          <div>
                            <div className="text-[10px] uppercase tracking-[.08em] text-mute">{t("cd.section.note")}</div>
                            <p className="mt-0.5 text-[11px] leading-relaxed text-dim">{c.notes}</p>
                          </div>
                        )}

                        <div className="border-t border-line-soft pt-2.5">
                          <div className="mb-1.5 text-[10px] uppercase tracking-[.08em] text-mute">
                            {t("cd.section.verdict")}
                            {c.signed_off_by && (
                              <span className="normal-case"> {t("cd.lastBy", { name: c.signed_off_by })}</span>
                            )}
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {VERDICTS.map((v) => (
                              <button key={v.value}
                                      className={c.state === v.value
                                        ? "btn-primary h-7 px-2.5 text-[11px]"
                                        : "btn-ghost h-7 px-2.5 text-[11px]"}
                                      disabled={busy === c.control_id}
                                      onClick={() => setVerdict(c, v.value)}>
                                {v.value === "implemented" && <IconCheck size={10} />}
                                {t(v.labelKey)}
                              </button>
                            ))}
                          </div>
                          <p className="mt-1.5 text-[10px] leading-relaxed text-mute">
                            {t("cd.verdictNote")}
                          </p>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
