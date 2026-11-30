"use client";

/**
 * Quick navigation overlay for the workspace.
 *
 * Ctrl-K / Cmd-K was wired to the Copilot drawer. That is the wrong binding: in
 * every editor and IDE an operator arrives from, that chord means "jump to a
 * place", not "open a chat". The Copilot keeps Ctrl-J, which is what it is.
 *
 * Behaviour that matters more than the styling:
 *  - focus moves into the input on open and returns to the previous element on
 *    close, so a keyboard user is never stranded;
 *  - arrow keys move the highlight, Enter follows it, Escape closes;
 *  - the list is filtered on the translated label AND the raw key, so a French
 *    operator can type "conformite" and an English one "compliance" and reach the
 *    same route;
 *  - the motion is a single 120ms fade with no per-item stagger, and it is
 *    suppressed entirely under prefers-reduced-motion.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { NAV } from "@/components/nav-items";
import { useI18n } from "@/lib/locale";
import { IconSearch } from "@/components/ui/Icons";

export function CommandPalette({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const router = useRouter();
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const restoreRef = useRef<Element | null>(null);

  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    const all = NAV.flatMap((group) => group.items);
    if (!q) return all;
    return all.filter((i) => {
      const label = t(i.key).toLowerCase();
      return label.includes(q) || i.key.toLowerCase().includes(q) || i.href.includes(q);
    });
  }, [query, t]);

  useEffect(() => {
    if (!open) return;
    restoreRef.current = document.activeElement;
    setQuery("");
    setCursor(0);
    // Focus after paint so the element exists in the overlay tree.
    const id = window.setTimeout(() => inputRef.current?.focus(), 0);
    return () => {
      window.clearTimeout(id);
      if (restoreRef.current instanceof HTMLElement) restoreRef.current.focus();
    };
  }, [open]);

  useEffect(() => setCursor(0), [query]);

  const go = useCallback(
    (href: string) => {
      onClose();
      router.push(href);
    },
    [onClose, router],
  );

  const onKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setCursor((c) => (items.length ? (c + 1) % items.length : 0));
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setCursor((c) => (items.length ? (c - 1 + items.length) % items.length : 0));
        return;
      }
      if (e.key === "Enter" && items[cursor]) {
        e.preventDefault();
        go(items[cursor].href);
      }
    },
    [cursor, go, items, onClose],
  );

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-[70] flex items-start justify-center px-4 pt-[12vh]"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="absolute inset-0 bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-[2px]"
        aria-hidden="true"
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-label={t("shell.palette")}
        className="card relative w-full max-w-[560px] animate-scale-in p-0 shadow-e3"
        onKeyDown={onKeyDown}
      >
        <div className="flex items-center gap-2.5 border-b border-line px-3.5 py-3">
          <IconSearch size={15} className="shrink-0 text-mute" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("shell.palettePlaceholder")}
            aria-label={t("shell.palette")}
            className="w-full bg-transparent text-[13.5px] text-[var(--text)] outline-none placeholder:text-mute"
            autoComplete="off"
            spellCheck={false}
          />
          <kbd className="hidden shrink-0 rounded border border-line px-1.5 py-0.5 font-mono text-[10px] text-mute sm:block">
            Esc
          </kbd>
        </div>

        <ul className="max-h-[46vh] overflow-y-auto py-1.5" role="listbox">
          {items.length === 0 ? (
            <li className="px-3.5 py-3 text-[12.5px] text-mute">{t("shell.paletteEmpty")}</li>
          ) : (
            items.map((item, i) => {
              const active = i === cursor;
              return (
                <li key={item.key}>
                  <button
                    type="button"
                    role="option"
                    aria-selected={active}
                    onMouseEnter={() => setCursor(i)}
                    onClick={() => go(item.href)}
                    className={`flex w-full items-center gap-2.5 px-3.5 py-2 text-start text-[12.5px] transition-colors ${
                      active
                        ? "bg-[var(--accent-tint)] text-[var(--accent-soft-text)]"
                        : "text-dim hover:bg-[var(--surface-2)]"
                    }`}
                  >
                    <span className="flex-1 truncate">{t(item.key)}</span>
                    <span className="shrink-0 font-mono text-[10px] text-mute">{item.href}</span>
                  </button>
                </li>
              );
            })
          )}
        </ul>
      </div>
    </div>
  );
}
