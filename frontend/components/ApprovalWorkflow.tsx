"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/locale";

/**
 * An approval record's lifecycle states, as the API stores them.
 *
 * `ApprovalState` adds one value the API never stores: `not_started`. An object
 * with no prior event has no state at all, and rendering that absence as
 * "draft" would claim a draft exists. Widening the union here -- rather than
 * leaving the sentinel to be inferred at the assignment -- is what makes the
 * `state === "not_started"` render branch type-check: without it TypeScript
 * narrows `state` to the four persisted values and the comparison has no
 * overlap, which is exactly the error the previous release hit.
 */
type PersistedApprovalState = "draft" | "in_review" | "approved" | "needs_renewal";
type ApprovalState = PersistedApprovalState | "not_started";

type ApprovalEvent = {
  id: string;
  object_type: string;
  object_id: string;
  state: PersistedApprovalState;
  reviewer_email: string;
  comment: string;
  event_hash: string;
  created_at: string;
};

type Membership = { role: string };

type Props = {
  clientId: string;
  objectType: "policy" | "control_assessment" | "risk_acceptance";
  objectId: string;
};

/**
 * The approval state to render: the latest event's, or `not_started` when the
 * object has no approval history at all.
 */
function currentApprovalState(latest: ApprovalEvent | undefined): ApprovalState {
  return latest?.state ?? "not_started";
}

export function ApprovalWorkflow({ clientId, objectType, objectId }: Props) {
  const { t, d } = useI18n();
  const [events, setEvents] = useState<ApprovalEvent[]>([]);
  const [role, setRole] = useState("unassigned");
  const [comment, setComment] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    if (!clientId || !objectId) return;
    setLoading(true);
    try {
      const [history, membership] = await Promise.all([
        api<ApprovalEvent[]>(`/api/clients/${clientId}/approvals`),
        api<Membership>(`/api/clients/${clientId}/membership`),
      ]);
      setEvents(history.filter((event) => event.object_type === objectType && event.object_id === objectId));
      setRole(membership.role);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : t("approval.loadFailed"));
    } finally {
      setLoading(false);
    }
  }, [clientId, objectId, objectType, t]);

  useEffect(() => { void refresh(); }, [refresh]);

  const latest = events[0];
  // Read through a function rather than an annotated const: TypeScript narrows a
  // const from its initialiser even when a type annotation is present, so an
  // inline `?? "not_started"` collapses `state` back to the four persisted
  // values at every later use site and the `not_started` branch stops
  // type-checking. A call signature keeps the declared union intact.
  const state = currentApprovalState(latest);
  const canManage = role === "admin" || role === "compliance_manager";

  async function transition(next: PersistedApprovalState) {
    setSaving(true);
    setError("");
    try {
      await api(`/api/clients/${clientId}/approvals`, {
        method: "POST",
        body: JSON.stringify({ object_type: objectType, object_id: objectId, state: next, comment }),
      });
      setComment("");
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("approval.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  if (!clientId || !objectId) return null;

  return (
    <section className="mt-3 rounded-[9px] border border-line bg-[var(--surface-2)] p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[10px] font-semibold uppercase tracking-[.1em] text-mute">{t("approval.title")}</span>
        <span className={`pill border text-[10px] ${state === "approved" ? "border-[var(--ok-border)] bg-[var(--ok-soft)] text-ok" : "border-line bg-tint-4 text-mute"}`}>
          {t(`approval.state.${state}`)}
        </span>
      </div>
      {latest && (
        <div className="mt-2 space-y-1 text-[10.5px] text-mute">
          <p>{t("approval.reviewer", { name: latest.reviewer_email, date: d(latest.created_at) })}</p>
          {latest.comment && <p className="text-dim">{latest.comment}</p>}
          <p className="font-mono">SHA-256 · {latest.event_hash.slice(0, 16)}…</p>
        </div>
      )}
      {error && <p role="alert" className="mt-2 text-[11px] text-bad">{error}</p>}
      {loading ? (
        <p className="mt-2 text-[11px] text-mute">{t("common.loadingShort")}</p>
      ) : canManage ? (
        <>
          <label className="label mt-2" htmlFor={`approval-comment-${objectId}`}>{t("approval.comment")}</label>
          <textarea
            id={`approval-comment-${objectId}`}
            className="input min-h-[56px] resize-y text-[11px]"
            value={comment}
            onChange={(event) => setComment(event.target.value)}
            maxLength={4000}
            placeholder={t("approval.commentPlaceholder")}
          />
          <div className="mt-2 flex flex-wrap gap-1.5">
            {state === "not_started" && <button type="button" className="btn btn-xs" disabled={saving} onClick={() => void transition("draft")}>{t("approval.action.createDraft")}</button>}
            {(state === "draft" || state === "needs_renewal") && <button type="button" className="btn btn-xs btn-primary" disabled={saving} onClick={() => void transition("in_review")}>{t("approval.action.submit")}</button>}
            {state === "in_review" && role === "admin" && <button type="button" className="btn btn-xs btn-primary" disabled={saving} onClick={() => void transition("approved")}>{t("approval.action.signOff")}</button>}
            {state === "in_review" && <button type="button" className="btn btn-xs btn-ghost" disabled={saving} onClick={() => void transition("draft")}>{t("approval.action.returnToDraft")}</button>}
            {state === "approved" && <button type="button" className="btn btn-xs btn-ghost" disabled={saving} onClick={() => void transition("needs_renewal")}>{t("approval.action.renewal")}</button>}
            {saving && <span className="self-center text-[10px] text-mute">{t("common.saving")}</span>}
          </div>
        </>
      ) : (
        <p className="mt-2 text-[10.5px] text-mute">{t("approval.readOnly")}</p>
      )}
    </section>
  );
}
