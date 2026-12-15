"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { fmtInt, fmtPct } from "@/lib/format";
import { cx } from "../ui";

export interface BarRow {
  key: string;
  label: ReactNode;
  /** Plain-text label for the tooltip and screen readers. */
  text: string;
  value: number;
  /** Fill class (key-s1 for one series; key-st-* when the row is a status level). */
  keyClass?: string;
  href?: string;
  leading?: ReactNode;
}

/** Sets the bar length through the CSSOM: no inline style attribute in server-rendered HTML. */
function barRef(fraction: number) {
  return (el: HTMLDivElement | null) => {
    if (el) el.style.width = `${Math.max(0, Math.min(1, fraction)) * 100}%`;
  };
}

/**
 * Horizontal bars for one whole split into parts or a ranked list. Values are direct labels at
 * the bar end; hover (or focus, on linked rows) shows the share of the total, which screen
 * readers get as part of the row text. Thin bars, rounded data end, square
 * baseline.
 */
export function BarList({
  rows,
  formatValue = fmtInt,
  ariaLabel,
  total,
  empty = "Nothing to show for this window.",
}: {
  rows: BarRow[];
  formatValue?: (n: number) => string;
  ariaLabel: string;
  total?: number;
  empty?: string;
}) {
  if (!rows.length) return <p className="py-4 text-sm text-ink-2">{empty}</p>;
  const max = Math.max(...rows.map((r) => r.value), 0) || 1;
  const sum = total ?? rows.reduce((acc, r) => acc + r.value, 0);
  return (
    <ul aria-label={ariaLabel} className="space-y-1">
      {rows.map((row) => {
        const share = sum > 0 ? row.value / sum : 0;
        const body = (
          <>
            <span className="flex min-w-0 items-center gap-1.5 text-sm text-ink">
              {row.leading}
              <span className="truncate">{row.label}</span>
            </span>
            <span className="flex h-full items-center" aria-hidden="true">
              <span ref={barRef(row.value / max)} className={cx("block h-2.5 rounded-r-[4px]", row.keyClass ?? "key-s1", row.value === 0 && "hidden")} />
            </span>
            <span className="num-col text-right text-sm font-medium text-ink">
              {formatValue(row.value)}
              <span className="sr-only">, {fmtPct(share)} of total</span>
            </span>
            {/* A visual repeat of the screen-reader text above, so it is hidden from assistive tech. */}
            <span
              aria-hidden="true"
              className="pointer-events-none absolute -top-7 right-0 z-10 hidden whitespace-nowrap rounded-md border border-line bg-raised px-2 py-1 text-xs text-ink shadow-lg group-hover:block group-focus-visible:block"
            >
              <strong className="font-semibold">{formatValue(row.value)}</strong>
              <span className="text-ink-2"> · {fmtPct(share)} of total · {row.text}</span>
            </span>
          </>
        );
        const cls = "group relative grid grid-cols-[minmax(0,40%)_minmax(0,1fr)_auto] items-center gap-3 rounded px-1.5 py-1 hover:bg-hover";
        return (
          <li key={row.key}>
            {row.href ? (
              <Link href={row.href} className={cls}>
                {body}
              </Link>
            ) : (
              <div className={cls}>{body}</div>
            )}
          </li>
        );
      })}
    </ul>
  );
}
