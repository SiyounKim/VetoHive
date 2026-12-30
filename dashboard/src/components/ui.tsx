"use client";

import Link from "next/link";
import { useEffect } from "react";
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from "react";
import type { ApiError } from "@/lib/api";
import { errorMessage } from "@/lib/api";

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(" ");
}

type Variant = "primary" | "secondary" | "danger" | "ghost";

const VARIANT: Record<Variant, string> = {
  primary: "bg-accent text-white hover:bg-accent-hover border-transparent",
  secondary: "bg-surface text-ink border-line hover:bg-hover",
  danger: "bg-[#b42324] text-white hover:bg-[#9c1d1e] border-transparent",
  ghost: "bg-transparent text-ink border-transparent hover:bg-hover",
};

export function Button({
  variant = "secondary",
  size = "md",
  className,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: "sm" | "md" }) {
  return (
    <button
      type="button"
      {...props}
      className={cx(
        "inline-flex items-center justify-center gap-1.5 rounded-md border font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50",
        size === "sm" ? "px-2.5 py-1 text-xs" : "px-3.5 py-1.5 text-sm",
        VARIANT[variant],
        className,
      )}
    />
  );
}

export function Card({ title, actions, children, className }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cx("rounded-lg border border-line bg-surface", className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-3">
          {title && <h2 className="text-sm font-semibold text-ink">{title}</h2>}
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function PageHeader({ title, description, actions, meta, docTitle }: { title: ReactNode; description?: ReactNode; actions?: ReactNode; meta?: ReactNode; docTitle?: string }) {
  const tabTitle = docTitle ?? (typeof title === "string" ? title : undefined);
  useEffect(() => {
    if (tabTitle) document.title = `${tabTitle} · Honeybee Security`;
  }, [tabTitle]);
  return (
    <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold text-ink">{title}</h1>
        {meta && <div className="mt-1 flex flex-wrap items-center gap-2 text-sm text-ink-2">{meta}</div>}
        {description && <p className="mt-1 max-w-3xl text-sm text-ink-2">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

/** One filter row, above everything it scopes. */
export function FilterBar({ children, label = "Filters" }: { children: ReactNode; label?: string }) {
  return (
    <div role="group" aria-label={label} className="mb-4 flex flex-wrap items-end gap-3">
      {children}
    </div>
  );
}

export function Segmented<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: { value: T; label: string }[]; onChange: (v: T) => void }) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-md border border-line bg-surface p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          onClick={() => onChange(o.value)}
          className={cx(
            "rounded px-3 py-1 text-sm",
            value === o.value ? "bg-ink font-semibold text-page" : "text-ink-2 hover:bg-hover hover:text-ink",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

const CONTROL = "rounded-md border border-line bg-surface px-2.5 py-1.5 text-sm text-ink placeholder:text-ink-2";

export function Field({ label, hint, children, className }: { label: string; hint?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <label className={cx("flex max-w-full flex-col gap-1 text-sm", className)}>
      <span className="font-medium text-ink">{label}</span>
      {children}
      {hint && <span className="text-xs text-ink-2">{hint}</span>}
    </label>
  );
}

export function Input(props: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={cx(CONTROL, props.className)} />;
}

export function Select(props: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select {...props} className={cx(CONTROL, "max-w-full pr-7", props.className)} />;
}

export function Textarea(props: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...props} className={cx(CONTROL, "font-mono text-xs", props.className)} />;
}

export function ErrorBanner({ error, title = "Request failed" }: { error: unknown; title?: string }) {
  if (!error) return null;
  return (
    <div role="alert" className="mb-4 rounded-md border border-line bg-danger-wash px-3 py-2 text-sm text-ink">
      <strong className="font-semibold text-danger">{title}: </strong>
      {errorMessage(error)}
    </div>
  );
}

export function Notice({ children, tone = "info" }: { children: ReactNode; tone?: "info" | "success" }) {
  return (
    <div role="status" className="mb-4 rounded-md border border-line bg-surface px-3 py-2 text-sm text-ink">
      {tone === "success" && <span className="mr-1 font-semibold text-success-ink">Done.</span>}
      {children}
    </div>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <p className="py-6 text-center text-sm text-ink-2">{children}</p>;
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <p className="py-6 text-center text-sm text-ink-2" role="status" aria-live="polite">
      {label}…
    </p>
  );
}

/** Wraps data that is refetching: the previous render stays, dimmed (no skeleton flash). */
export function Refetch({ loading, children }: { loading: boolean; children: ReactNode }) {
  return (
    <div className={loading ? "refetching" : undefined} aria-busy={loading}>
      {children}
    </div>
  );
}

export function KeyValues({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(8rem,auto)_1fr] gap-x-4 gap-y-2 text-sm">
      {items.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-ink-2">{k}</dt>
          <dd className="min-w-0 break-words text-ink">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Mono({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <code className="rounded bg-hover px-1 py-0.5 font-mono text-xs text-ink" title={title}>
      {children}
    </code>
  );
}

export function Chips({ items, empty = "–" }: { items: readonly string[]; empty?: string }) {
  if (!items.length) return <span className="text-ink-2">{empty}</span>;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {items.map((item) => (
        <span key={item} className="rounded border border-line px-1.5 py-0.5 font-mono text-[11px] text-ink">
          {item}
        </span>
      ))}
    </span>
  );
}

export function TextLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <Link href={href} className="text-link underline decoration-1 underline-offset-2 hover:decoration-2">
      {children}
    </Link>
  );
}

export function LoadMore({ onClick, loading }: { onClick: () => void; loading: boolean }) {
  return (
    <div className="flex justify-center pt-3">
      <Button size="sm" onClick={onClick} disabled={loading}>
        {loading ? "Loading…" : "Load older"}
      </Button>
    </div>
  );
}

/**
 * Ref callback for a scrolling container: while its content overflows, it becomes a labelled
 * region in the tab order so keyboard users can scroll it (WCAG 2.1.1); otherwise it adds no stop.
 */
export function keyboardScrollable(label: string) {
  return (el: HTMLElement | null) => {
    if (!el) return;
    const update = () => {
      const overflows = el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1;
      if (overflows) {
        el.tabIndex = 0;
        el.setAttribute("role", "region");
        el.setAttribute("aria-label", label);
      } else {
        el.removeAttribute("tabindex");
        el.removeAttribute("role");
        el.removeAttribute("aria-label");
      }
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(el);
    if (el.firstElementChild) observer.observe(el.firstElementChild);
    return () => observer.disconnect();
  };
}

export function Table({ label, headers, children, numeric = [] }: { label: string; headers: ReactNode[]; children: ReactNode; numeric?: number[] }) {
  return (
    <div className="overflow-x-auto" ref={keyboardScrollable(label)}>
      <table className="w-full border-collapse text-left text-sm" aria-label={label}>
        <thead>
          <tr className="border-b border-line">
            {headers.map((h, i) => (
              <th
                key={i}
                scope="col"
                className={cx("whitespace-nowrap px-3 py-2 text-xs font-semibold text-ink-2", numeric.includes(i) && "text-right")}
              >
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="[&>tr]:border-b [&>tr]:border-line [&>tr:last-child]:border-0 [&>tr:hover]:bg-hover">{children}</tbody>
      </table>
    </div>
  );
}

export function Td({ children, numeric, className, title }: { children?: ReactNode; numeric?: boolean; className?: string; title?: string }) {
  return (
    <td className={cx("px-3 py-2 align-top text-ink", numeric && "num-col text-right", className)} title={title}>
      {children}
    </td>
  );
}

export function apiErrorCode(error: unknown): string | null {
  return error && typeof error === "object" && "code" in error ? String((error as ApiError).code) : null;
}
