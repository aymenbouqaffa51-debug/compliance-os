"use client";

/**
 * The slide-over, with the whole dialog contract in one place.
 *
 * WHAT WAS WRONG BEFORE
 * Every register hand-rolled the same drawer: a fixed scrim `<button>`, an
 * `<aside role="dialog" aria-modal="true">`, and a bespoke Escape listener (or, on
 * five of the eight pages, none at all). Three defects recurred:
 *
 *   1. FOCUS WAS NEVER MOVED. Opening a drawer left focus on the row behind the
 *      scrim, so the first Tab press walked the register underneath the overlay
 *      while the user believed they were in the form.
 *   2. FOCUS WAS NEVER RETURNED. Closing dropped focus to <body>, which loses a
 *      keyboard user's place entirely.
 *   3. THE PAGE SCROLLED UNDERNEATH. On mobile a swipe inside the drawer's empty
 *      area scrolled the list behind it.
 *
 * This component fixes all three, and adds the two that are easy to forget:
 * focus is trapped while open (Tab cannot escape to the page behind), and the
 * panel is named by its own heading via `aria-labelledby` rather than relying on
 * `aria-label` text that drifts from what the header actually says.
 *
 * WHY A SLIDE-OVER AND NOT A CENTRED MODAL
 * Seven of the eight registers already opened a right-hand drawer for
 * create/edit/detail, and that is the right shape for this product: a register row
 * stays visible next to the record being edited, which is how an operator checks
 * their work. Forcing those into centred modals would be a behaviour change
 * dressed up as consistency. `Modal` below exists for a genuinely centred
 * confirmation, and shares the same contract.
 *
 * `initialFocusRef` exists because the policy drawer opens *scrolled to* the
 * approval section; focusing the first field would fight that intent.
 */

import { useCallback, useEffect, useId, useRef, type ReactNode } from "react";
import { useI18n } from "@/lib/locale";
import { IconX } from "@/components/ui/Icons";

const FOCUSABLE =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

/** Everything the two overlays share: focus trap, Escape, scroll lock, restore. */
function useDialogBehaviour({
  open,
  onClose,
  panelRef,
  initialFocusRef,
}: {
  open: boolean;
  onClose: () => void;
  panelRef: React.RefObject<HTMLElement | null>;
  initialFocusRef?: React.RefObject<HTMLElement | null>;
}) {
  /* Remember what had focus before opening, so it can be handed back on close. */
  const restoreTo = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) return;

    restoreTo.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    /* Move focus in after paint, so the panel exists and its scroll position is set. */
    const raf = window.requestAnimationFrame(() => {
      const target =
        initialFocusRef?.current ?? panelRef.current?.querySelector<HTMLElement>(FOCUSABLE);
      (target ?? panelRef.current)?.focus();
    });

    /* Background scroll lock. Compensate for the scrollbar so the page does not
       visibly jump sideways when it disappears. */
    const body = document.body;
    const prevOverflow = body.style.overflow;
    const prevPadding = body.style.paddingInlineEnd;
    const gap = window.innerWidth - document.documentElement.clientWidth;
    body.style.overflow = "hidden";
    if (gap > 0) body.style.paddingInlineEnd = `${gap}px`;

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        e.stopPropagation();
        onClose();
        return;
      }
      if (e.key !== "Tab") return;
      const panel = panelRef.current;
      if (!panel) return;
      const nodes = Array.from(panel.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
        (el) => el.offsetParent !== null || el === document.activeElement,
      );
      if (nodes.length === 0) {
        e.preventDefault();
        panel.focus();
        return;
      }
      const first = nodes[0];
      const last = nodes[nodes.length - 1];
      const active = document.activeElement as HTMLElement | null;
      if (!e.shiftKey && active === last) {
        e.preventDefault();
        first.focus();
      } else if (e.shiftKey && (active === first || active === panel)) {
        e.preventDefault();
        last.focus();
      }
    }

    document.addEventListener("keydown", onKeyDown);
    return () => {
      window.cancelAnimationFrame(raf);
      document.removeEventListener("keydown", onKeyDown);
      body.style.overflow = prevOverflow;
      body.style.paddingInlineEnd = prevPadding;
      /* Hand focus back to the trigger, but never steal it if the page already
         moved it somewhere deliberate (e.g. a newly created row's title). */
      const back = restoreTo.current;
      if (back && document.contains(back)) back.focus({ preventScroll: true });
    };
  }, [open, onClose, panelRef, initialFocusRef]);
}

/**
 * Right-hand slide-over.
 *
 * `width` is a max-width token, not a fixed width: the panel is `w-full` below it
 * so a 400px phone gets the full screen instead of a 560px panel clipped on both
 * sides. That is the whole responsive story for an overlay.
 */
export function Drawer({
  open,
  onClose,
  title,
  eyebrow,
  children,
  footer,
  width = "640px",
  initialFocusRef,
  describedBy,
  status,
}: {
  open: boolean;
  onClose: () => void;
  /** Panel heading. Also the accessible name, via aria-labelledby. */
  title: ReactNode;
  /** Small line above the title (already translated). */
  eyebrow?: ReactNode;
  children: ReactNode;
  /** Sticky action row at the bottom of the panel. */
  footer?: ReactNode;
  width?: string;
  initialFocusRef?: React.RefObject<HTMLElement | null>;
  /** id of an element inside the panel that describes it. */
  describedBy?: string;
  /** Optional badges rendered beside the title (status pill, version chip…). */
  status?: ReactNode;
}) {
  const { t } = useI18n();
  const panelRef = useRef<HTMLDivElement | null>(null);
  const titleId = useId();

  useDialogBehaviour({ open, onClose, panelRef, initialFocusRef });

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-40 flex justify-end" role="presentation">
      {/* The scrim. A real button so it is keyboard-reachable and named; it sits
          behind the panel in DOM order so the panel's own controls come first. */}
      <button
        type="button"
        className="absolute inset-0 bg-scrim backdrop-blur-[2px]"
        onClick={onClose}
        aria-label={t("common.close")}
        tabIndex={-1}
      />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={describedBy}
        tabIndex={-1}
        style={{ maxWidth: width }}
        className="animate-in relative flex h-full w-full flex-col border-s border-line bg-[var(--bg-soft)] shadow-[var(--shadow-3)] outline-none"
      >
        <div className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0">
            {eyebrow && <p className="eyebrow">{eyebrow}</p>}
            {status && <div className="mb-1.5 flex flex-wrap items-center gap-2">{status}</div>}
            <h2
              id={titleId}
              className={`${eyebrow ? "mt-1" : ""} truncate text-[15px] font-semibold text-[var(--text)]`}
            >
              {title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="btn btn-ghost shrink-0 px-2.5 py-1"
            aria-label={t("common.close")}
          >
            <IconX size={13} />
            <span className="sr-only">{t("common.close")}</span>
          </button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4 scrollbar-thin">{children}</div>

        {footer && (
          <div className="border-t border-line bg-[var(--bg-soft)] px-5 py-3">{footer}</div>
        )}
      </div>
    </div>
  );
}

/**
 * The centred modal, for a short confirmation or a small form that is not a
 * record view. Same contract as the drawer (focus in, focus back, Escape, scroll
 * lock, trap, labelled) — only the geometry differs.
 */
export function Modal({
  open,
  onClose,
  title,
  children,
  footer,
  width = "480px",
  initialFocusRef,
  describedBy,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: string;
  initialFocusRef?: React.RefObject<HTMLElement | null>;
  describedBy?: string;
}) {
  const { t } = useI18n();
  const panelRef = useRef<HTMLDivElement | null>(null);
  const titleId = useId();

  useDialogBehaviour({ open, onClose, panelRef, initialFocusRef });

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="presentation">
      <button
        type="button"
        className="absolute inset-0 bg-scrim backdrop-blur-[2px]"
        onClick={onClose}
        aria-label={t("common.close")}
        tabIndex={-1}
      />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={describedBy}
        tabIndex={-1}
        style={{ maxWidth: width }}
        className="animate-in relative flex max-h-[85vh] w-full flex-col overflow-hidden rounded-[var(--radius)] border border-line bg-[var(--bg-soft)] shadow-[var(--shadow-3)] outline-none"
      >
        <div className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <h2 id={titleId} className="text-[15px] font-semibold text-[var(--text)]">
            {title}
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="btn btn-ghost shrink-0 px-2.5 py-1"
            aria-label={t("common.close")}
          >
            <IconX size={13} />
            <span className="sr-only">{t("common.close")}</span>
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4 scrollbar-thin">{children}</div>
        {footer && (
          <div className="flex flex-wrap items-center gap-2 border-t border-line px-5 py-3">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * Hook form of the same behaviour, for the two registers whose overlay is a
 * bespoke layout (the questionnaire detail is a two-column workspace, not a
 * drawer) and that therefore cannot be replaced wholesale without changing what
 * the page does. Exposes only the contract, not the chrome.
 */
export function useDialogA11y({
  open,
  onClose,
  initialFocusRef,
}: {
  open: boolean;
  onClose: () => void;
  initialFocusRef?: React.RefObject<HTMLElement | null>;
}) {
  const panelRef = useRef<HTMLDivElement | null>(null);
  const stableClose = useCallback(() => onClose(), [onClose]);
  useDialogBehaviour({ open, onClose: stableClose, panelRef, initialFocusRef });
  return panelRef;
}
