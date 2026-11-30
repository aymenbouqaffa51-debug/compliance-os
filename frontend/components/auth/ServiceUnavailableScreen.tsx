"use client";

import Link from "next/link";
import { CloudOff } from "lucide-react";
import { useI18n } from "@/lib/locale";

export function ServiceUnavailableScreen({ returnTo = "/dashboard" }: { returnTo?: string }) {
  const { t } = useI18n();
  return (
    <main className="ks-access-page">
      <section className="ks-access-card" aria-labelledby="service-title">
        <div className="ks-access-icon"><CloudOff size={24} aria-hidden="true" /></div>
        <p className="ks-access-eyebrow">{t("auth.service.eyebrow")}</p>
        <h1 id="service-title">{t("auth.service.title")}</h1>
        <p>{t("auth.service.body")}</p>
        <div className="ks-access-actions">
          <Link href={returnTo} className="btn-primary">{t("auth.service.retry")}</Link>
          <Link href="/login" className="btn-ghost">{t("auth.service.signin")}</Link>
        </div>
        <p className="ks-access-foot">{t("auth.service.foot")}</p>
      </section>
    </main>
  );
}
