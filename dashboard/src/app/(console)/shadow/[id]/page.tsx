"use client";

import { useParams, useRouter } from "next/navigation";
import { useState } from "react";
import { useAuth } from "@/components/auth";
import { ConfirmDialog } from "@/components/dialog";
import { ShadowReport } from "@/components/shadow-report";
import { Button, ErrorBanner, Loading, PageHeader, TextLink } from "@/components/ui";
import { api, apiPath, withQuery } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import type { StudyView } from "@/lib/shadow";
import { useApi } from "@/lib/use-api";

const FILES = [
  { format: "html", label: "Report as a page" },
  { format: "csv", label: "All lines (CSV)" },
  { format: "json", label: "Both (JSON)" },
] as const;

export default function ShadowStudyPage() {
  const { id } = useParams<{ id: string }>();
  const { can } = useAuth();
  const router = useRouter();
  const path = apiPath`/v1/admin/shadow/studies/${id}`;
  const { data, error } = useApi<StudyView>(path);
  const [deleting, setDeleting] = useState(false);

  if (error) return <ErrorBanner error={error} title="Could not load the evaluation" />;
  if (!data) return <Loading />;
  const { input } = data.report;
  return (
    <>
      <PageHeader
        title={data.name}
        docTitle="Shadow evaluation"
        meta={
          <>
            <TextLink href="/shadow">All evaluations</TextLink>
            <span>
              Refunds of {input.from} to {input.until}. Made {fmtDateTime(data.created_at)}, kept until {fmtDateTime(data.expires_at)}.
            </span>
          </>
        }
        actions={
          <>
            {FILES.map(({ format, label }) => (
              <a
                key={format}
                href={withQuery(`${path}/export`, { format })}
                download
                className="inline-flex items-center rounded-md border border-line bg-surface px-3.5 py-1.5 text-sm font-medium text-ink hover:bg-hover"
              >
                {label}
              </a>
            ))}
            {can("shadow:write") && (
              <Button variant="danger" onClick={() => setDeleting(true)}>
                Delete…
              </Button>
            )}
          </>
        }
      />
      <ShadowReport key={data.id} report={data.report} />
      <ConfirmDialog
        open={deleting}
        title="Delete this evaluation?"
        confirmLabel="Delete"
        variant="danger"
        onConfirm={async () => {
          await api.delete(path);
          router.replace("/shadow");
        }}
        onClose={() => setDeleting(false)}
      >
        The report and its lines are gone at once. The audit log keeps that there was one, with its digests.
      </ConfirmDialog>
    </>
  );
}
