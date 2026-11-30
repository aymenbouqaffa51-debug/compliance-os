import { ReactNode } from "react";

/**
 * Empty state.
 *
 * This is the FIRST screen a new tenant sees on most pages, so it is not a
 * fallback — it is the onboarding. An empty state that says "No data" reads as a
 * broken product; one that states what would appear here and offers the action
 * that creates it reads as a product that is waiting for you.
 *
 * The icon sits in a tinted disc rather than floating, which gives the block a
 * visual anchor on both themes without needing a shadow (invisible on obsidian).
 */
export function Empty({
  icon, title, body, action, secondary, compact = false,
}: {
  icon?: ReactNode;
  title: string;
  body?: ReactNode;
  action?: ReactNode;
  secondary?: ReactNode;
  /** Tighter variant for an empty panel inside a populated page. */
  compact?: boolean;
}) {
  return (
    <div
      className={`flex flex-col items-center justify-center text-center ${
        compact ? "gap-1.5 py-8" : "gap-2.5 py-14"
      }`}
    >
      {icon && (
        <span
          className={`flex items-center justify-center rounded-full bg-[var(--accent-tint)] text-[var(--accent-soft-text)] ${
            compact ? "h-9 w-9" : "h-12 w-12"
          }`}
          aria-hidden="true"
        >
          {icon}
        </span>
      )}
      <div className={`${compact ? "text-[13px]" : "text-[15px]"} font-medium text-[var(--text)]`}>
        {title}
      </div>
      {body && (
        <div className="max-w-md text-[12.5px] leading-relaxed text-dim">{body}</div>
      )}
      {action && <div className="mt-2 flex flex-wrap items-center justify-center gap-2">{action}</div>}
      {secondary && <div className="mt-1 text-[11.5px] text-mute">{secondary}</div>}
    </div>
  );
}
