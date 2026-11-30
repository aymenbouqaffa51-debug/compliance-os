/**
 * `RegistersPanel` — Access Reviews, Incidents, BCP and Training in one place.
 *
 * WHY THESE FOUR SIT TOGETHER
 * They are the operational evidence behind ISO 27001 clauses an auditor asks about as a group:
 * A.5.15–A.5.18 (access), A.5.24–A.5.28 (incident), A.5.29–A.5.30 (continuity), A.7.2.2
 * (awareness). All four are per-client registers that existed on the server and were reachable
 * from NOTHING in the UI, which meant a customer could not actually see or close any of them.
 *
 * TWO THINGS EACH REGISTER MUST NOT DO
 *   1. Render a failed request as an empty table. "No incidents" and "we could not load incidents"
 *      are opposite claims, and the first one is what an auditor would read.
 *   2. Show a never-tested BCP plan as tested, or a record with no expiry as valid forever. Absent
 *      dates render as "Never" / "Not recorded", never as a green tick.
 */
"use client";

import { useCallback, useEffect, useState } from "react";

import { apiClient } from "@/lib/api";
import type { AccessReview, BcpPlan, Incident, TrainingRecord } from "@/lib/api";
import { DetailDrawer } from "@/components/ui/DetailDrawer";
import { StatusPill } from "@/components/ui/DesignSystem";
import { RegisterTable, type Column } from "@/components/registers/RegisterTable";

type Kind = "access" | "incidents" | "bcp" | "training";

const SEV_TONE: Record<string, "bad" | "warn" | "info" | "mute"> = {
  critical: "bad", high: "bad", medium: "warn", low: "info", info: "mute",
};

/** A register row that can be inspected. Kept as a union so one drawer serves four shapes. */
type Row = AccessReview | Incident | BcpPlan | TrainingRecord;

function dateOrNever(v?: string): string {
  return v && v.trim() ? v.slice(0, 10) : "Never";
}

export function RegistersPanel({ clientId }: { clientId: string }) {
  const [access, setAccess] = useState<AccessReview[] | null>(null);
  const [incidents, setIncidents] = useState<Incident[] | null>(null);
  const [bcp, setBcp] = useState<BcpPlan[] | null>(null);
  const [training, setTraining] = useState<TrainingRecord[] | null>(null);

  const [loading, setLoading] = useState(true);
  const [errors, setErrors] = useState<Record<Kind, string>>({
    access: "", incidents: "", bcp: "", training: "",
  });
  const [open, setOpen] = useState<{ kind: Kind; row: Row } | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    if (!clientId) return;
    setLoading(true);
    // Each register loads INDEPENDENTLY: one failing endpoint must not blank the other three,
    // and the failure must stay attached to its own table.
    const [a, i, b, t] = await Promise.allSettled([
      apiClient.listAccessReviews(clientId),
      apiClient.listIncidents(clientId),
      apiClient.listBcpPlans(clientId),
      apiClient.listTrainingRecords(clientId),
    ]);
    const next = { access: "", incidents: "", bcp: "", training: "" };
    if (a.status === "fulfilled") setAccess(a.value); else next.access = String(a.reason?.message ?? a.reason);
    if (i.status === "fulfilled") setIncidents(i.value); else next.incidents = String(i.reason?.message ?? i.reason);
    if (b.status === "fulfilled") setBcp(b.value); else next.bcp = String(b.reason?.message ?? b.reason);
    if (t.status === "fulfilled") setTraining(t.value); else next.training = String(t.reason?.message ?? t.reason);
    setErrors(next);
    setLoading(false);
  }, [clientId]);

  useEffect(() => { void load(); }, [load]);

  if (!clientId) {
    return (
      <section className="mb-4 rounded-[var(--radius)] border border-line bg-[var(--surface)] px-4 py-3">
        <p className="text-[12px] text-dim">Select a workspace to see its operational registers.</p>
      </section>
    );
  }

  const accessCols: Column<AccessReview>[] = [
    { header: "Campaign", wide: true, cell: (r) => r.name },
    { header: "Status", cell: (r) => <StatusPill tone={r.status === "closed" ? "ok" : "warn"}>{r.status || "open"}</StatusPill> },
    { header: "Due", cell: (r) => dateOrNever(r.due_on) },
    {
      header: "Progress",
      cell: (r) =>
        r.items_total ? `${r.items_decided ?? 0}/${r.items_total}` : "No items",
    },
  ];

  const incidentCols: Column<Incident>[] = [
    { header: "Incident", wide: true, cell: (r) => r.title },
    { header: "Severity", cell: (r) => <StatusPill tone={SEV_TONE[(r.severity || "").toLowerCase()] ?? "mute"}>{r.severity || "unknown"}</StatusPill> },
    {
      header: "Notification",
      // The deadline is the fact that matters: a reportable incident has a legal clock, and
      // "overdue" must be visible in the table rather than only in the drawer.
      cell: (r) =>
        r.hours_remaining == null ? (
          <span className="text-mute">Not applicable</span>
        ) : r.hours_remaining < 0 ? (
          <StatusPill tone="bad">Overdue</StatusPill>
        ) : (
          <span>{Math.round(r.hours_remaining)}h left</span>
        ),
    },
    { header: "Status", cell: (r) => r.status || "open" },
  ];

  const bcpCols: Column<BcpPlan>[] = [
    { header: "Plan", wide: true, cell: (r) => r.title },
    { header: "Status", cell: (r) => <StatusPill tone={r.status === "approved" ? "ok" : "warn"}>{r.status || "draft"}</StatusPill> },
    { header: "RTO / RPO", cell: (r) => `${r.rto_hours ?? "—"}h / ${r.rpo_hours ?? "—"}h` },
    {
      header: "Last tested",
      // A plan that was never tested is NOT "ready". Saying "Never" is the whole point.
      cell: (r) =>
        r.last_tested_on && r.last_tested_on.trim() ? (
          dateOrNever(r.last_tested_on)
        ) : (
          <StatusPill tone="warn">Never tested</StatusPill>
        ),
    },
  ];

  const trainingCols: Column<TrainingRecord>[] = [
    { header: "Person", wide: true, cell: (r) => r.person },
    { header: "Course", cell: (r) => r.course },
    { header: "Completed", cell: (r) => dateOrNever(r.completed_on) },
    {
      header: "Expires",
      cell: (r) =>
        r.expires_on && r.expires_on.trim() ? (
          dateOrNever(r.expires_on)
        ) : (
          <span className="text-mute">No expiry</span>
        ),
    },
  ];

  return (
    <section className="mb-5 space-y-3" aria-label="Operational registers">
      {notice && <p role="status" className="text-[11.5px] text-ok">{notice}</p>}

      <RegisterTable
        label="Access reviews"
        rows={access}
        columns={accessCols}
        loading={loading}
        error={errors.access}
        onRetry={() => void load()}
        onOpen={(row) => setOpen({ kind: "access", row })}
        openLabel="Open campaign"
        rowKey={(r) => r.name}
        emptyTitle="No access-review campaigns"
        emptyBody="An access review proves that every account still needs its access. Without one, an auditor cannot tell stale privileges from intended ones."
      />

      <RegisterTable
        label="Incidents"
        rows={incidents}
        columns={incidentCols}
        loading={loading}
        error={errors.incidents}
        onRetry={() => void load()}
        onOpen={(row) => setOpen({ kind: "incidents", row })}
        openLabel="Open incident"
        rowKey={(r) => r.title}
        emptyTitle="No incidents recorded"
        emptyBody="If nothing has been logged, that is a statement about the register, not proof that nothing happened."
      />

      <RegisterTable
        label="Business continuity"
        rows={bcp}
        columns={bcpCols}
        loading={loading}
        error={errors.bcp}
        onRetry={() => void load()}
        onOpen={(row) => setOpen({ kind: "bcp", row })}
        openLabel="Open plan"
        rowKey={(r) => r.title}
        emptyTitle="No continuity plans"
        emptyBody="A plan that has never been written cannot be tested, and ISO 27001 A.5.29 expects both."
      />

      <RegisterTable
        label="Training records"
        rows={training}
        columns={trainingCols}
        loading={loading}
        error={errors.training}
        onRetry={() => void load()}
        onOpen={(row) => setOpen({ kind: "training", row })}
        openLabel="Open record"
        rowKey={(r) => r.person}
        emptyTitle="No training records"
        emptyBody="Awareness training is audited per person. Import a CSV from the training register to populate this."
      />

      <DetailDrawer
        open={open !== null}
        onClose={() => setOpen(null)}
        width={520}
        title={
          open?.kind === "access" ? (open.row as AccessReview).name
            : open?.kind === "incidents" ? (open.row as Incident).title
            : open?.kind === "bcp" ? (open.row as BcpPlan).title
            : (open?.row as TrainingRecord | undefined)?.person ?? ""
        }
        subtitle={open ? <StatusPill tone="mute">{open.kind}</StatusPill> : undefined}
        footer={
          open?.kind === "incidents" && (open.row as Incident).status !== "closed" ? (
            <button
              type="button"
              className="btn btn-primary px-3 py-1.5 text-[12px]"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  const inc = open.row as Incident;
                  await apiClient.closeIncident(clientId, inc.id);
                  setNotice(`Closed “${inc.title}”.`);
                  setOpen(null);
                  await load();
                } catch (e) {
                  setNotice(e instanceof Error ? e.message : "Could not close the incident");
                } finally {
                  setBusy(false);
                }
              }}
            >
              {busy ? "Closing…" : "Close incident"}
            </button>
          ) : undefined
        }
      >
        {open && (
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[11.5px]">
            {Object.entries(open.row as unknown as Record<string, unknown>)
              .filter(([, v]) => v !== null && v !== undefined && typeof v !== "object")
              .map(([k, v]) => (
                <div key={k}>
                  <dt className="text-mute">{k.replace(/_/g, " ")}</dt>
                  {/* Rendered as text -- a title or a course name is user-supplied content. */}
                  <dd className="break-words text-ink">
                    {String(v) === "" ? <span className="text-mute">Not recorded</span> : String(v)}
                  </dd>
                </div>
              ))}
          </dl>
        )}
      </DetailDrawer>
    </section>
  );
}
