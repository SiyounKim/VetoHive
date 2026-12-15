"use client";

import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { errorMessage } from "@/lib/api";
import { Button, Field, Textarea } from "./ui";

/**
 * Confirmation for state-changing operator actions. Uses the native <dialog> (focus is trapped
 * and restored by the browser; Escape cancels). A reason is required where the API requires one,
 * and the reason ends up in the audit log.
 */
export function ConfirmDialog({
  open,
  title,
  children,
  confirmLabel,
  variant = "primary",
  reason,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  children?: ReactNode;
  confirmLabel: string;
  variant?: "primary" | "danger";
  reason?: { label: string; minLength: number; required: boolean; placeholder?: string };
  onConfirm: (reason: string) => Promise<void>;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const titleId = useId();

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  }, [open]);

  const tooShort = reason?.required === true && text.trim().length < reason.minLength;

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (tooShort || busy) return;
    setBusy(true);
    setError(null);
    try {
      await onConfirm(text.trim());
      setText("");
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onClose={() => {
        setError(null);
        onClose();
      }}
      className="m-auto w-[min(32rem,calc(100vw-2rem))] rounded-lg border border-line bg-raised p-0 text-ink shadow-xl"
    >
      <form onSubmit={submit} className="flex flex-col gap-4 p-5">
        <h2 id={titleId} className="text-base font-semibold">
          {title}
        </h2>
        {children && <div className="text-sm text-ink-2">{children}</div>}
        {reason && (
          <Field
            label={reason.label}
            hint={reason.required ? `At least ${reason.minLength} characters. Recorded in the audit log.` : "Optional. Recorded in the audit log."}
          >
            <Textarea
              value={text}
              onChange={(e) => setText(e.target.value)}
              rows={3}
              maxLength={1000}
              placeholder={reason.placeholder}
              required={reason.required}
              className="font-sans text-sm"
            />
          </Field>
        )}
        {error !== null && (
          <p role="alert" className="text-sm text-danger">
            {errorMessage(error)}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button onClick={() => ref.current?.close()}>Cancel</Button>
          <Button type="submit" variant={variant} disabled={busy || tooShort}>
            {busy ? "Working…" : confirmLabel}
          </Button>
        </div>
      </form>
    </dialog>
  );
}
