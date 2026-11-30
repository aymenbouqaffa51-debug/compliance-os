"use client";

/**
 * `/registers` — the operational registers an auditor asks for as a group.
 *
 * WHY A DEDICATED ROUTE
 * Access reviews, incidents, continuity plans and training records existed fully on the server and
 * were reachable from NOTHING in the UI. Folding them into `/controls` would have buried them under
 * a control register, and into `/commitments` would have mislabelled them as promises. They are
 * their own thing: the evidence that the operational clauses (A.5.15–A.5.30, A.7.2.2) are actually
 * running, rather than only documented.
 *
 * The page is deliberately thin — `RegistersPanel` owns the four tables so the loading / error /
 * empty behaviour is defined once rather than four times.
 */

import { useEffect, useState } from "react";

import { AppShell } from "@/components/AppShell";
import { PageHeader } from "@/components/ui/DesignSystem";
import { RegistersPanel } from "@/components/registers/RegistersPanel";
import { getSelectedClient } from "@/lib/api";
import { useI18n } from "@/lib/locale";

export default function RegistersPage() {
  const { t } = useI18n();
  const [workspaceId, setWorkspaceId] = useState("");

  useEffect(() => {
    const sync = () => setWorkspaceId(getSelectedClient() || "");
    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener("compliance:client-changed", sync);
      window.removeEventListener("storage", sync);
    };
  }, []);

  return (
    <AppShell>
      <div className="mx-auto max-w-[1400px] px-5 py-6">
        <PageHeader
          title={t("registers.title")}
          description={t("registers.subtitle")}
        />
        <RegistersPanel clientId={workspaceId} />
      </div>
    </AppShell>
  );
}
