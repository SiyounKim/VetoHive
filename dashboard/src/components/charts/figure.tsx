"use client";

import { useId, useState, type ReactNode } from "react";
import { cx } from "../ui";

export interface LegendItem {
  label: string;
  /** Key class: key-s1..s3 or key-st-* (mirrors the mark). */
  keyClass: string;
  shape?: "rect" | "line";
}

export interface TableView {
  headers: string[];
  rows: (string | number)[][];
  /** Columns aligned as numbers. */
  numeric?: number[];
}

/**
 * Chart container: title, optional subtitle and legend, the chart, and its table-view twin (the
 * accessible equivalent of the chart, and the relief channel for sub-3:1 series colors).
 */
export function ChartFigure({
  title,
  subtitle,
  legend,
  table,
  children,
  actions,
  className,
}: {
  title: string;
  subtitle?: ReactNode;
  legend?: LegendItem[];
  table: TableView;
  children: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  const [showTable, setShowTable] = useState(false);
  const titleId = useId();
  return (
    <figure aria-labelledby={titleId} className={cx("rounded-lg border border-line bg-surface p-4", className)}>
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <figcaption id={titleId} className="text-sm font-semibold text-ink">
            {title}
          </figcaption>
          {subtitle && <p className="mt-0.5 text-xs text-ink-2">{subtitle}</p>}
        </div>
        <div className="flex items-center gap-2">
          {actions}
          <button
            type="button"
            aria-pressed={showTable}
            onClick={() => setShowTable((v) => !v)}
            className="rounded border border-line px-2 py-0.5 text-xs text-ink-2 hover:bg-hover hover:text-ink"
          >
            {showTable ? "Show chart" : "Show table"}
          </button>
        </div>
      </div>
      {legend && legend.length > 1 && !showTable && <Legend items={legend} />}
      {showTable ? <DataTableView title={title} table={table} /> : children}
    </figure>
  );
}

export function Legend({ items }: { items: LegendItem[] }) {
  return (
    <ul className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-2" aria-label="Legend">
      {items.map((item) => (
        <li key={item.label} className="flex items-center gap-1.5">
          <span
            aria-hidden="true"
            className={cx("inline-block", item.keyClass, item.shape === "line" ? "h-0.5 w-3.5" : "h-2.5 w-2.5 rounded-sm")}
          />
          {item.label}
        </li>
      ))}
    </ul>
  );
}

function DataTableView({ title, table }: { title: string; table: TableView }) {
  return (
    <div className="max-h-80 overflow-auto">
      <table className="w-full border-collapse text-left text-xs">
        <caption className="sr-only">{title} (table view)</caption>
        <thead className="sticky top-0 bg-surface">
          <tr className="border-b border-line">
            {table.headers.map((h, i) => (
              <th key={h} scope="col" className={cx("px-2 py-1.5 font-semibold text-ink-2", table.numeric?.includes(i) && "text-right")}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {table.rows.map((row, r) => (
            <tr key={r} className="border-b border-line last:border-0">
              {row.map((cell, c) => (
                <td key={c} className={cx("px-2 py-1 text-ink", table.numeric?.includes(c) && "num-col text-right")}>
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
