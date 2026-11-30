"use client";

import Link from "next/link";
import { ShieldAlert } from "lucide-react";
import { useI18n } from "@/lib/locale";

export function AccessUnavailableScreen() {
  const { t } = useI18n();
  return (
    <main className="ks-access-page">
      <section className="ks-access-card" aria-labelledby="access-title">
        <div className="ks-access-icon"><ShieldAlert size={24} aria-hidden="true" /></div>
        <p className="ks-access-eyebrow">{t("auth.access.eyebrow")}</p>
        <h1 id="access-title">{t("auth.access.title")}</h1>
        <p>{t("auth.access.body")}</p>
        <div className="ks-access-actions">
          <Link href="/" className="btn-ghost">{t("auth.access.home")}</Link>
          <Link href="/login" className="btn-primary">{t("auth.access.account")}</Link>
        </div>
        <p className="ks-access-foot">{t("auth.access.foot")}</p>
      </section>
    </main>
  );
}
