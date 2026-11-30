/**
 * `RegisterTable` — one table component for the four §2a registers.
 *
 * WHY ONE COMPONENT FOR FOUR REGISTERS
 * Access reviews, incidents, BCP plans and training records differ in their COLUMNS but not in
 * their BEHAVIOUR: load, show a skeleton while loading, show a retryable error on failure, show an
 * actionable empty state, and open a detail drawer on row activation. Four hand-written tables
 * would be four chances to get the error state wrong — and the error state is the one that
 * matters, because rendering a failed request as an empty register tells an auditor "we have no
 * incidents" when the truth is "the request failed".
 *
 * KEYBOARD: a row is opened by a real `<button>` in the first cell, not a click handler on `<tr>`.
 * A clickable row is unreachable by keyboard and invisible to a screen reader.
 */
"use client";

import type { ReactNode } from "react";

import { Card, CardEmpty, CardError, MicroLabel, Skeleton } from "@/components/ui/DesignSystem";

export type Column<T> = {
  header: string;
  /** Rendered inside the row; keep it short — this is a scanning table, not a report. */
  cell: (row: T) => ReactNode;
  /** Widen the column for a title. */
  wide?: boolean;
};

export function RegisterTable<T extends { id: string }>({
  label,
  rows,
  columns,
  loading,
  error,
  onRetry,
  onOpen,
  emptyTitle,
  emptyBody,
  emptyAction,
  /** What the label on the row's open control should say, e.g. "Open incident". */
  openLabel = "Open",
  rowKey,
}: {
  label: string;
  rows: T[] | null;
  columns: Column<T>[];
  loading: boolean;
  error: string;
  onRetry?: () => void;
  onOpen: (row: T) => void;
  emptyTitle: string;
  emptyBody: string;
  emptyAction?: ReactNode;
  openLabel?: string;
  /** The field to use as the row's accessible name. */
  rowKey: (row: T) => string;
}) {
  return (
    <Card>
      <div className="mb-2 flex items-center justify-between">
        <MicroLabel>{label}</MicroLabel>
        {rows && <span className="text-[11px] text-mute">{rows.length} total</span>}
      </div>

      {loading ? (
        <div className="space-y-2">
          <Skeleton h={24} />
          <Skeleton h={24} />
          <Skeleton h={24} />
        </div>
      ) : error ? (
        // NEVER an empty table on error: an empty register reads as "nothing here", which is a
        // factual claim we cannot make when the request failed.
        <CardError title={error} onRetry={onRetry} />
      ) : !rows || rows.length === 0 ? (
        <CardEmpty title={emptyTitle} body={emptyBody} action={emptyAction} />
      ) : (
        <table className="w-full text-start text-[11.5px]">
          <thead>
            <tr className="border-b border-line text-[10px] uppercase tracking-wide text-mute">
              {columns.map((c) => (
                <th
                  key={c.header}
                  scope="col"
                  className={`py-1.5 pe-2 font-medium${c.wide ? " w-[40%]" : ""}`}
                >
                  {c.header}
                </th>
              ))}
              <th scope="col" className="py-1.5 font-medium">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr
                key={row.id}
                className="border-b border-line-soft last:border-0 hover:bg-[var(--bg-soft)]"
              >
                {columns.map((c, i) => (
                  <td key={c.header} className="py-1.5 pe-2 align-top">
                    {i === 0 ? (
                      <button
                        type="button"
                        onClick={() => onOpen(row)}
                        aria-label={`${openLabel}: ${rowKey(row)}`}
                        className="text-start font-medium text-ink underline-offset-2 hover:underline"
                      >
                        {c.cell(row)}
                      </button>
                    ) : (
                      c.cell(row)
                    )}
                  </td>
                ))}
                <td className="py-1.5 text-end">
                  <button
                    type="button"
                    onClick={() => onOpen(row)}
                    aria-label={`${openLabel}: ${rowKey(row)}`}
                    className="btn btn-ghost px-2 py-0.5 text-[11px]"
                  >
                    {openLabel}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}
