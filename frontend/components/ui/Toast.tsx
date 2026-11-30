"use client";

/**
 * Toasts: the outcome of an action, said once, out of the way.
 *
 * WHY THIS IS A PRIMITIVE AND NOT EIGHT LOCAL `notice` STRINGS
 * Seven of the eight registers carried their own `notice` state and their own
 * `{notice && <div className="card border-ok-soft">}` banner at the top of the
 * page. Two problems, both real:
 *
 *   1. It is not a live region, so a screen-reader user who just pressed "Delete
 *      vendor" is told nothing at all. The banner appears above the fold, far
 *      from the button and far from the reading position.
 *   2. It pushes the layout down whenever it appears, which means the table the
 *      operator was reading jumps at the exact moment they finish an action.
 *
 * A toast fixes both: it is announced politely by assistive technology and it
 * overlays instead of reflowing.
 *
 * SCOPE DISCIPLINE - TOASTS ARE FOR OUTCOMES, NOT VALIDATION
 * A toast reports something the *server* already decided: created, saved,
 * deleted, refused, failed. Field-level problems ("a name needs two characters",
 * "publishing needs an approver") stay inline next to the field they belong to,
 * because a toast that scrolls away cannot tell you which input to fix. Pages keep
 * their inline `drawerError` / `detailError` exactly as they were.
 *
 * ONE TOAST PER ACTION. `toast()` returns its id so a caller can replace or
 * dismiss a specific one, but no page needs to; the restraint is the point. A
 * stack of six toasts is a log file rendered as confetti.
 *
 * ACCESSIBILITY CONTRACT
 *   - the stack is `role="status"` + `aria-live="polite"`, so it never interrupts
 *     what the user is currently hearing; assertive announcements are for
 *     validation errors, which stay inline (above);
 *   - `aria-atomic="false"` so only the new toast is read, not the whole stack;
 *   - every toast has a dismiss button with an accessible name;
 *   - the auto-dismiss timer pauses while the toast is hovered or contains focus,
 *     so a slow reader is never raced (WCAG 2.2.1 Timing Adjustable);
 *   - it is a plain `pointer-events-none` container with `pointer-events-auto`
 *     children, so an invisible region can never swallow a click on the page.
 */

import {
  createContext, useCallback, useContext, useEffect, useMemo, useRef, useState,
} from "react";
import { useI18n } from "@/lib/locale";
import { IconAlert, IconCheck, IconInfo } from "@/components/ui/Icons";

export type ToastVariant = "success" | "info" | "warn" | "error";

export type ToastOptions = {
  /** Already-translated message. Pages own their copy; this component owns none. */
  message: string;
  /** Optional second line, also already translated. */
  detail?: string;
  variant?: ToastVariant;
  /** Override the auto-dismiss delay in ms. 0 keeps it until dismissed. */
  duration?: number;
};

type ToastRecord = ToastOptions & { id: number; variant: ToastVariant };

type ToastApi = {
  /** Push one toast. Returns its id, for the rare targeted dismiss. */
  toast: (opts: ToastOptions) => number;
  /** Convenience wrappers: `toast.success(t("vendors.notice.created"))`. */
  success: (message: string, detail?: string) => number;
  info: (message: string, detail?: string) => number;
  warn: (message: string, detail?: string) => number;
  error: (message: string, detail?: string) => number;
  dismiss: (id: number) => void;
  dismissAll: () => void;
};

const Ctx = createContext<ToastApi | null>(null);

/** How long each variant stays. Errors linger: they are the ones worth re-reading. */
const DEFAULT_DURATION: Record<ToastVariant, number> = {
  success: 5000,
  info: 6000,
  warn: 8000,
  error: 9000,
};

/** Beyond this the oldest is dropped, so the stack can never become a wall. */
const MAX_VISIBLE = 4;

const TONE: Record<ToastVariant, string> = {
  success: "border-ok-soft bg-[var(--surface)] text-ok",
  info: "border-[var(--info-border)] bg-[var(--surface)] text-info",
  warn: "border-warn-soft bg-[var(--surface)] text-warn",
  error: "border-bad-soft bg-[var(--surface)] text-bad",
};

const ACCENT: Record<ToastVariant, string> = {
  success: "bg-[var(--ok)]",
  info: "bg-[var(--info)]",
  warn: "bg-[var(--warn)]",
  error: "bg-[var(--bad)]",
};

function ToastIcon({ variant }: { variant: ToastVariant }) {
  if (variant === "success") return <IconCheck size={14} />;
  if (variant === "info") return <IconInfo size={14} />;
  return <IconAlert size={14} />;
}

/** One toast, with its own pause-aware timer. */
function ToastItem({
  item,
  onDismiss,
}: {
  item: ToastRecord;
  onDismiss: (id: number) => void;
}) {
  const { t } = useI18n();
  const [paused, setPaused] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const duration = item.duration ?? DEFAULT_DURATION[item.variant];

  useEffect(() => {
    if (duration <= 0 || paused) return;
    timer.current = setTimeout(() => onDismiss(item.id), duration);
    return () => {
      if (timer.current) clearTimeout(timer.current);
      timer.current = null;
    };
  }, [duration, paused, item.id, onDismiss]);

  return (
    <div
      className={`pointer-events-auto relative flex w-[min(92vw,380px)] items-start gap-2.5 overflow-hidden rounded-[10px] border px-3.5 py-3 shadow-[var(--shadow-3)] animate-in ${TONE[item.variant]}`}
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocusCapture={() => setPaused(true)}
      onBlurCapture={() => setPaused(false)}
    >
      {/* Variant rail: the tone is legible even at a glance, without relying on colour alone. */}
      <span aria-hidden="true" className={`absolute inset-y-0 start-0 w-[3px] ${ACCENT[item.variant]}`} />
      <span aria-hidden="true" className="mt-0.5 shrink-0">
        <ToastIcon variant={item.variant} />
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-[12.5px] font-medium leading-snug text-[var(--text)]">{item.message}</p>
        {item.detail && (
          <p className="mt-0.5 text-[11.5px] leading-relaxed text-dim">{item.detail}</p>
        )}
      </div>
      <button
        type="button"
        onClick={() => onDismiss(item.id)}
        aria-label={t("common.dismiss")}
        className="-me-1 -mt-1 shrink-0 rounded-md p-1 text-mute transition hover:bg-[var(--tint-4)] hover:text-[var(--text)] focus-visible:ring-2 focus-visible:ring-[var(--accent)]"
      >
        <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true" fill="none">
          <path
            d="M2.5 2.5l7 7M9.5 2.5l-7 7"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
          />
        </svg>
      </button>
    </div>
  );
}

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<ToastRecord[]>([]);
  const seq = useRef(0);

  const dismiss = useCallback((id: number) => {
    setItems((prev) => prev.filter((x) => x.id !== id));
  }, []);

  const dismissAll = useCallback(() => setItems([]), []);

  const toast = useCallback((opts: ToastOptions) => {
    const id = ++seq.current;
    const variant = opts.variant ?? "info";
    setItems((prev) => [...prev, { ...opts, id, variant }].slice(-MAX_VISIBLE));
    return id;
  }, []);

  const api = useMemo<ToastApi>(
    () => ({
      toast,
      dismiss,
      dismissAll,
      success: (message, detail) => toast({ message, detail, variant: "success" }),
      info: (message, detail) => toast({ message, detail, variant: "info" }),
      warn: (message, detail) => toast({ message, detail, variant: "warn" }),
      error: (message, detail) => toast({ message, detail, variant: "error" }),
    }),
    [toast, dismiss, dismissAll],
  );

  return (
    <Ctx.Provider value={api}>
      {children}
      {/*
        Bottom-end on every viewport: a toast must never cover a page header or a
        drawer's close control, and bottom-end is the corner the eye returns to
        after a form submit. The container is inert to the pointer; only the
        toasts themselves accept clicks.
      */}
      <div
        role="status"
        aria-live="polite"
        aria-atomic="false"
        className="pointer-events-none fixed bottom-4 end-4 z-[60] flex flex-col items-end gap-2"
      >
        {items.map((item) => (
          <ToastItem key={item.id} item={item} onDismiss={dismiss} />
        ))}
      </div>
    </Ctx.Provider>
  );
}

/**
 * `useToast()` outside a provider is a programming error, not a user-facing one:
 * it returns a no-op API so a stray call site can never crash a page. The provider
 * is mounted once in `app/layout.tsx`, inside the locale provider (it needs `t()`
 * for the dismiss label).
 */
const NOOP: ToastApi = {
  toast: () => 0,
  success: () => 0,
  info: () => 0,
  warn: () => 0,
  error: () => 0,
  dismiss: () => {},
  dismissAll: () => {},
};

export function useToast(): ToastApi {
  return useContext(Ctx) ?? NOOP;
}
