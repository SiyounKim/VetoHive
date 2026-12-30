"use client";

import { useAuth } from "@/components/auth";
import { ShadowForm } from "@/components/shadow-form";
import { EmptyState, ErrorBanner, Loading, PageHeader, TextLink } from "@/components/ui";
import type { Catalogue } from "@/lib/shadow";
import { useApi } from "@/lib/use-api";

export default function NewShadowStudyPage() {
  const { can } = useAuth();
  const { data, error } = useApi<Catalogue>("/v1/admin/shadow/fields");
  return (
    <>
      <PageHeader
        title="New shadow evaluation"
        description="What your rules would have decided on refunds that your company has already dealt with. No system is asked, nothing is sent to one, and no refund is made."
        meta={<TextLink href="/shadow">All evaluations</TextLink>}
      />
      <ErrorBanner error={error} title="Could not load what an evaluation needs" />
      {!can("shadow:write") ? (
        <EmptyState>Your role can read evaluations, but not make any.</EmptyState>
      ) : data ? (
        <ShadowForm catalogue={data} />
      ) : (
        !error && <Loading />
      )}
    </>
  );
}
