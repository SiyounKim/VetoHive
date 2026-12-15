import Link from "next/link";
import type { ReactNode } from "react";
import { StatusGlyph, type Tone } from "../icons";
import { cx } from "../ui";

/** A headline number: proportional figures, system sans, label above, context below. */
export function StatTile({
  label,
  value,
  sub,
  href,
  tone,
  className,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  href?: string;
  tone?: Tone;
  className?: string;
}) {
  const content = (
    <>
      {/* Room for a two-line label, so the numbers of a row of tiles stay on one baseline. */}
      <div className="flex min-h-8 items-start gap-1.5 text-xs font-medium text-ink-2">
        {tone && <StatusGlyph tone={tone} />}
        {label}
      </div>
      <div className="mt-1 text-3xl font-semibold leading-tight text-ink">{value}</div>
      {sub && <div className="mt-1 text-xs text-ink-2">{sub}</div>}
    </>
  );
  const cls = cx("block rounded-lg border border-line bg-surface p-4", href && "hover:bg-hover", className);
  return href ? (
    <Link href={href} className={cls}>
      {content}
    </Link>
  ) : (
    <div className={cls}>{content}</div>
  );
}
