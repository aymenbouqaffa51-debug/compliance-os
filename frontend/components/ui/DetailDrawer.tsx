/**
 * `DetailDrawer` — the right-side inspector every data screen uses.
 *
 * WHY A SHARED COMPONENT RATHER THAN A MODAL PER PAGE
 * The accessibility contract for a slide-over is easy to get half-right: close on Esc but forget
 * to return focus; trap focus but lose the trigger; set `aria-modal` but leave the background
 * tabbable. Each page implementing its own drawer means each page gets a different subset right.
 * One component, one contract, asserted once.
 *
 * THE CONTRACT
 *   * `Esc` closes.
 *   * Focus MOVES INTO the drawer on open and RETURNS to the element that opened it on close —
 *     without the return, a keyboard user is dropped at the top of the document.
 *   * Tab is trapped inside while open (the background is not reachable).
 *   * The page behind is `aria-hidden` and scroll-locked, so a screen reader cannot wander into
 *     the list underneath.
 *   * The header is a labelled `role="dialog"`, so it is announced with a name rather than as
 *     "dialog".
 */
"use client";

import { useCallback, useEffect, useRef, type ReactNode } from "react";

const FOCUSABLE =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), ' +
  'select:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function DetailDrawer({
  open, onClose, title, subtitle, children, footer, width = 520,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
}) {
  const panelRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  //: The element that had focus before opening. Restored on close.
  const triggerRef = useRef<HTMLElement | null>(null);

  // Capture the trigger BEFORE the drawer takes focus, and hand focus back afterwards.
  useEffect(() => {
    if (!open) return;
    triggerRef.current = (document.activeElement as HTMLElement) ?? null;
    // Focus the close button rather than the panel: a panel with tabindex=-1 announces
    // nothing, while the button gives the user an immediate, obvious action.
    const id = window.setTimeout(() => closeRef.current?.focus(), 0);
    return () => {
      window.clearTimeout(id);
      triggerRef.current?.focus?.();
    };
  }, [open]);

  const onKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        onClose();
        return;
      }
      if (e.key !== "Tab") return;
      // Trap: cycle within the panel so Tab cannot reach the page behind.
      const nodes = panelRef.current?.querySelectorAll<HTMLElement>(FOCUSABLE);
      if (!nodes || nodes.length === 0) return;
      const list = Array.from(nodes).filter((n) => n.offsetParent !== null);
      if (list.length === 0) return;
      const first = list[0];
      const last = list[list.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    },
    [onClose],
  );

  // Scroll-lock and hide the background from assistive tech while open.
  useEffect(() => {
    if (!open) return;
    const root = document.getElementById("ks-app-root");
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    root?.setAttribute("aria-hidden", "true");
    return () => {
      document.body.style.overflow = prevOverflow;
      root?.removeAttribute("aria-hidden");
    };
  }, [open]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50" onKeyDown={onKeyDown}>
      {/* Scrim: a real button so a mouse user can dismiss without hunting for the X. */}
      <button
        type="button"
        aria-label="Close panel"
        onClick={onClose}
        className="absolute inset-0 bg-[var(--scrim-60)]"
        tabIndex={-1}
      />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="ks-drawer-title"
        className="absolute inset-y-0 end-0 flex w-full flex-col border-s border-line bg-[var(--surface)] shadow-[var(--shadow-3)]"
        style={{ maxWidth: width }}
      >
        <div className="flex items-start gap-3 border-b border-line px-4 py-3">
          <div className="min-w-0 flex-1">
            <h2 id="ks-drawer-title" className="truncate text-[13.5px] font-semibold text-ink">
              {title}
            </h2>
            {subtitle && <div className="mt-0.5 text-[11.5px] text-dim">{subtitle}</div>}
          </div>
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            aria-label="Close panel"
            className="btn btn-ghost px-2 py-1 shrink-0"
          >
            <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true">
              <path d="M2 2l10 10M12 2L2 12" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
            </svg>
          </button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">{children}</div>

        {footer && <div className="border-t border-line px-4 py-3">{footer}</div>}
      </div>
    </div>
  );
}
