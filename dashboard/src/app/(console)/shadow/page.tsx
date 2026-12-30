"use client";

import Link from "next/link";
import { useAuth } from "@/components/auth";
import { Card, EmptyState, ErrorBanner, Loading, Mono, PageHeader, Refetch, Table, Td, TextLink } from "@/components/ui";
import { fmtDateTime, fmtInt, fmtPct } from "@/lib/format";
import type { StudyView, Verdict } from "@/lib/shadow";
import { useApi } from "@/lib/use-api";

export default function ShadowPage() {
  const { can } = useAuth();
  const { data, error, loading } = useApi<{ studies: StudyView[] }>("/v1/admin/shadow/studies");
  return (
    <>
      <PageHeader
        title="Shadow evaluation"
        description="What your rules would have decided on refunds that your company has already dealt with. It takes an export from your books and nothing else: no agent, no connection to your systems, and no right to change anything there."
        actions={
          can("shadow:write") && (
            <Link
              href="/shadow/new"
              className="inline-flex items-center rounded-md bg-accent px-3.5 py-1.5 text-sm font-medium text-white hover:bg-accent-hover"
            >
              New evaluation
            </Link>
          )
        }
      />
      <ErrorBanner error={error} title="Could not load the evaluations" />
      <Card title="Evaluations">
        {!data ? (
          !error && <Loading />
        ) : data.studies.length === 0 ? (
          <EmptyState>
            None is kept. Begin with made-up refunds, if you only want to see what it is.
          </EmptyState>
        ) : (
          <Refetch loading={loading}>
            <Table
              label="Evaluations"
              headers={["Name", "Made", "Refunds", "Would run", "A person", "Refused", "Kept until"]}
              numeric={[2, 3, 4, 5]}
            >
              {data.studies.map(({ id, name, created_at, expires_at, report }) => {
                const last = report.stages.at(-1)!;
                const share = (verdict: Verdict) => fmtPct(last.verdicts[verdict].lines / report.input.read);
                return (
                  <tr key={id}>
                    <Td>
                      <TextLink href={`/shadow/${encodeURIComponent(id)}`}>{name}</TextLink>
                    </Td>
                    <Td className="whitespace-nowrap">{fmtDateTime(created_at)}</Td>
                    <Td numeric>{fmtInt(report.input.read)}</Td>
                    <Td numeric>{share("runs")}</Td>
                    <Td numeric>{share("person")}</Td>
                    <Td numeric>{share("refused")}</Td>
                    <Td className="whitespace-nowrap">{fmtDateTime(expires_at)}</Td>
                  </tr>
                );
              })}
            </Table>
            <p className="mt-3 text-sm text-ink-2">
              Shares with all four systems connected. What is missing to 100% is what the export does not say.
            </p>
          </Refetch>
        )}
      </Card>
      <p className="mt-4 max-w-3xl text-sm text-ink-2">
        No customer or payment has a name here, and evaluations are deleted by themselves. If not even that may leave your machine, the
        command <Mono>honeybee shadow</Mono> makes the same report there, without a network.
      </p>
    </>
  );
}
