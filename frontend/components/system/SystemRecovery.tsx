"use client";

import Link from "next/link";
import { ArrowLeft, ArrowUpRight, CircleAlert, Home, RefreshCw, SearchX, ShieldCheck } from "lucide-react";
import { BrandLogo } from "@/components/BrandLogo";
import { useI18n } from "@/lib/locale";

/** Shared, localised recovery surfaces. Never render an exception message here. */
export function NotFoundScreen() {
  const { t } = useI18n();

  return (
    <main className="ks-recovery" aria-labelledby="not-found-title">
      <header className="ks-recovery-brand">
        <Link href="/" aria-label="KratoSsec home" className="ks-recovery-brand-link">
          <BrandLogo size={34} glow={false} />
        </Link>
        <span className="ks-recovery-context">{t("system.recovery.workspace")}</span>
      </header>

      <section className="ks-recovery-panel">
        <div className="ks-recovery-topline">
          <span className="ks-recovery-icon" aria-hidden="true"><SearchX size={19} /></span>
          <span className="ks-recovery-eyebrow">{t("system.notFound.eyebrow")}</span>
        </div>
        <div className="ks-recovery-code" aria-hidden="true">404</div>
        <h1 id="not-found-title" className="ks-recovery-title">{t("system.notFound.title")}</h1>
        <p className="ks-recovery-copy">{t("system.notFound.body")}</p>
        <div className="ks-recovery-actions">
          <Link href="/dashboard" className="btn-primary ks-recovery-primary">
            <Home size={15} aria-hidden="true" />
            {t("system.notFound.workspaceAction")}
            <ArrowUpRight size={14} aria-hidden="true" />
          </Link>
          <Link href="/" className="btn-ghost ks-recovery-secondary">
            <ArrowLeft size={14} aria-hidden="true" />
            {t("system.notFound.homeAction")}
          </Link>
        </div>
        <div className="ks-recovery-footnote">
          <ShieldCheck size={13} aria-hidden="true" />
          <span>{t("system.recovery.securityNote")}</span>
        </div>
      </section>
      <footer className="ks-recovery-footer">KRATOSSEC · SECURITY &amp; COMPLIANCE OPERATIONS</footer>
    </main>
  );
}

export function RouteErrorScreen({ reset, digest }: { reset: () => void; digest?: string }) {
  const { t } = useI18n();

  return (
    <main className="ks-recovery" aria-labelledby="route-error-title">
      <header className="ks-recovery-brand">
        <Link href="/" aria-label="KratoSsec home" className="ks-recovery-brand-link">
          <BrandLogo size={34} glow={false} />
        </Link>
        <span className="ks-recovery-context">{t("system.recovery.workspace")}</span>
      </header>

      <section className="ks-recovery-panel">
        <div className="ks-recovery-topline">
          <span className="ks-recovery-icon ks-recovery-icon-warn" aria-hidden="true"><CircleAlert size={19} /></span>
          <span className="ks-recovery-eyebrow">{t("system.error.eyebrow")}</span>
        </div>
        <h1 id="route-error-title" className="ks-recovery-title ks-recovery-title-error">{t("system.error.title")}</h1>
        <p className="ks-recovery-copy">{t("system.error.body")}</p>
        {digest ? (
          <p className="ks-recovery-reference">
            <span>{t("system.error.reference")}</span>
            <code>{digest}</code>
          </p>
        ) : null}
        <div className="ks-recovery-actions">
          <button type="button" className="btn-primary ks-recovery-primary" onClick={reset}>
            <RefreshCw size={15} aria-hidden="true" />
            {t("system.error.retry")}
          </button>
          <Link href="/dashboard" className="btn-ghost ks-recovery-secondary">
            <Home size={14} aria-hidden="true" />
            {t("system.error.workspaceAction")}
          </Link>
        </div>
        <div className="ks-recovery-footnote">
          <ShieldCheck size={13} aria-hidden="true" />
          <span>{t("system.recovery.securityNote")}</span>
        </div>
      </section>
      <footer className="ks-recovery-footer">KRATOSSEC · SECURITY &amp; COMPLIANCE OPERATIONS</footer>
    </main>
  );
}
