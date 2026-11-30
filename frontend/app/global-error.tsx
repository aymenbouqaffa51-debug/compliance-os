"use client";

import "./globals.css";
import { RefreshCw, ShieldCheck } from "lucide-react";

/** Last-resort boundary for root-layout failures; deliberately dependency-light. */
export default function GlobalError({ reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <html lang="en" dir="ltr">
      <body className="min-h-screen antialiased">
        <main className="ks-recovery" aria-labelledby="global-error-title">
          <section className="ks-recovery-panel ks-recovery-panel-global">
            <div className="ks-recovery-topline">
              <span className="ks-recovery-icon ks-recovery-icon-warn" aria-hidden="true">!</span>
              <span className="ks-recovery-eyebrow">KRATOSSEC · SYSTEM RECOVERY</span>
            </div>
            <h1 id="global-error-title" className="ks-recovery-title ks-recovery-title-error">
              This workspace could not be loaded
            </h1>
            <p className="ks-recovery-copy">
              The application encountered an unexpected error. Your workspace data has not been changed by this screen.
            </p>
            <div className="ks-recovery-actions">
              <button type="button" className="btn-primary ks-recovery-primary" onClick={reset}>
                <RefreshCw size={15} aria-hidden="true" /> Try again
              </button>
              {/* Plain anchor on purpose: this boundary renders when the root layout
                  itself failed, so a client-side router transition is not guaranteed
                  to work. A full document load is the reliable escape. */}
              {/* eslint-disable-next-line @next/next/no-html-link-for-pages */}
              <a href="/" className="btn-ghost ks-recovery-secondary">Return to KratoSsec</a>
            </div>
            <div className="ks-recovery-footnote">
              <ShieldCheck size={13} aria-hidden="true" />
              <span>Technical details withheld.</span>
            </div>
          </section>
        </main>
      </body>
    </html>
  );
}
