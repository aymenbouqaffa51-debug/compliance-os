"use client";

/**
 * SlideOver — the 520px inspector panel.
 *
 * WHY A THIRD OVERLAY, WHEN `Drawer` AND `Modal` ALREADY EXIST
 * Those two are owned by the registers that first needed them and are tuned for
 * their shape: `Drawer` is a 640px record editor, `Modal` a centred form. The
 * Security Center inspects a narrower kind of thing — an audit payload, a team
 * member's access scopes, a key's metadata — where the register row behind the
 * panel still matters and 640px would push the page off a laptop screen. 520px
 * is the width at which a JSON payload or a three-field access editor is
 * readable while the table you opened it from stays partly visible.
 *
 * WHAT IS SHARED, AND WHAT IS NOT
 * The dialog CONTRACT is not re-implemented here. Focus moves in, focus returns
 * to the trigger, Escape closes, the page behind cannot scroll, and Tab is
 * trapped — all of it comes from `useDialogA11y` in `./Drawer`, the one place
 * this product decides what a dialog owes a keyboard user. If that contract
 * changes, it changes once and every overlay follows. Only the chrome is new:
 * a right-hand panel rather than a centred box, a 520px default, and a header
 * that accepts an optional status cluster (a role badge, a state pill) beside
 * the title, because an inspector's subject usually has a state worth showing
 * before you read the body.
 *
 * ACCESSIBLE NAME
 * The panel is `aria-labelledby` its own visible `<h2>`, so the name a screen
 * reader announces is exactly the heading a sighted user reads. `description`
 * is optional and only wired up when the caller supplies one — an empty
 * `aria-describedby` pointing at nothing is worse than none at all.
 */

import { useId, type ReactNode, type RefObject } from "react";
import { useDialogA11y } from "@/components/ui/Drawer";
import { useI18n } from "@/lib/locale";
import { IconX } from "@/components/ui/Icons";

export function SlideOver({
  open,
  onClose,
  title,
  eyebrow,
  description,
  status,
  children,
  footer,
  width = "520px",
  initialFocusRef,
}: {
  open: boolean;
  onClose: () => void;
  /** Panel heading. Also the accessible name, via aria-labelledby. */
  title: ReactNode;
  /** Small line above the title, already translated. */
  eyebrow?: ReactNode;
  /** Optional sentence under the heading; becomes the accessible description. */
  description?: ReactNode;
  /** Badges shown beside the heading (a role, a state, a hash prefix). */
  status?: ReactNode;
  children: ReactNode;
  /** Sticky action row at the bottom of the panel. */
  footer?: ReactNode;
  /** Max-width token, not a fixed width: the panel is w-full below it. */
  width?: string;
  /** For an inspector that opens scrolled to a section rather than a field. */
  initialFocusRef?: RefObject<HTMLElement | null>;
}) {
  const { t } = useI18n();
  /*
   * The hook is called before the early return so the hook ORDER is stable
   * across open/closed renders. Returning early above it would break the rules
   * of hooks the first time the panel closed.
   */
  const panelRef = useDialogA11y({ open, onClose, initialFocusRef });
  const titleId = useId();
  const descriptionId = useId();

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-40 flex justify-end" role="presentation">
      {/* The scrim is a real (but untabbable) button: a pointer user can dismiss
          with a click, and the keyboard path is Escape or the named close
          control, so it never becomes a stop in the tab order. */}
      <button
        type="button"
        tabIndex={-1}
        aria-label={t("common.close")}
        onClick={onClose}
        className="absolute inset-0 bg-scrim backdrop-blur-[2px]"
      />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descriptionId : undefined}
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
              className={`${eyebrow || status ? "mt-1" : ""} truncate text-[15px] font-semibold tracking-tight text-[var(--text)]`}
            >
              {title}
            </h2>
            {description && (
              <p
                id={descriptionId}
                className="mt-1 text-[11.5px] leading-relaxed text-mute"
              >
                {description}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="btn btn-ghost shrink-0 px-2.5 py-1 focus-visible:ring-2 focus-visible:ring-[var(--accent-lit)]"
            aria-label={t("common.close")}
          >
            <IconX size={13} />
          </button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4 scrollbar-thin">{children}</div>

        {footer && (
          <div className="flex flex-wrap items-center gap-2 border-t border-line bg-[var(--bg-soft)] px-5 py-3">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
