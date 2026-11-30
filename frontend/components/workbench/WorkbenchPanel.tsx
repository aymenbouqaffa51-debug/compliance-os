/**
 * `WorkbenchPanel` — the connected security-assessment workspace: posture, scope gate, launcher, inspector.
 *
 * WHY IT IS ONE COMPONENT MOUNTED INTO THE EXISTING PAGE
 * `/security-testing` already owns the manual-engagement flow (rules of engagement, scope assets,
 * retest evidence). Rewriting it would risk that logic for no user benefit. This panel ADDS the
 * automated half and reuses the same client, so an operator sees GRC readiness and assessment posture
 * together instead of in two unrelated screens.
 *
 * THE ORDER IS DELIBERATE, TOP TO BOTTOM:
 *   1. posture     — what is the state of things, including "never scanned"
 *   2. scope gate  — what am I allowed to touch
 *   3. launcher    — run a scan, on a profile, watching the phases
 *   4. inspector   — read one finding and act on it
 * A user cannot reach step 3 without seeing step 2, which is the point.
 */
"use client";

import { useCallback, useEffect, useState } from "react";

import { apiClient } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import type { K3Finding } from "@/lib/api";
import { PosturePair } from "@/components/workbench/PosturePair";
import { ScopeManager } from "@/components/workbench/ScopeManager";
import { ScanLauncher } from "@/components/workbench/ScanLauncher";
import { FindingDrawer } from "@/components/workbench/FindingDrawer";

type Posture = Parameters<typeof PosturePair>[0]["posture"];

export function WorkbenchPanel({ clientId }: { clientId: string }) {
  const { t } = useI18n();
  const [posture, setPosture] = useState<Posture>(null);
  const [postureLoading, setPostureLoading] = useState(true);
  const [postureError, setPostureError] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [selected, setSelected] = useState<K3Finding | null>(null);

  const loadPosture = useCallback(async () => {
    if (!clientId) return;
    setPostureLoading(true);
    setPostureError("");
    try {
      setPosture(await apiClient.posture(clientId));
    } catch (e) {
      setPostureError(e instanceof Error ? e.message : "Could not load posture");
    } finally {
      setPostureLoading(false);
    }
  }, [clientId]);

  useEffect(() => { void loadPosture(); }, [loadPosture]);

  if (!clientId) {
    return (
      <section className="mb-4 rounded-[var(--radius)] border border-line bg-[var(--surface)] px-4 py-3">
        <p className="text-[12px] text-dim">
          {t("asmt.workbench.empty")}
        </p>
      </section>
    );
  }

  return (
    <section className="mb-5 space-y-3" aria-label={t("asmt.workbench.aria")}>
      <PosturePair
        posture={posture}
        loading={postureLoading}
        error={postureError}
        onRetry={() => void loadPosture()}
      />

      <div className="grid gap-3 lg:grid-cols-[minmax(0,340px)_minmax(0,1fr)]">
        <ScopeManager clientId={clientId} onChange={setAuthorized} />
        <ScanLauncher
          clientId={clientId}
          authorized={authorized}
          onOpenFinding={setSelected}
        />
      </div>

      <FindingDrawer
        clientId={clientId}
        finding={selected}
        onClose={() => setSelected(null)}
        onChanged={() => void loadPosture()}
      />
    </section>
  );
}
