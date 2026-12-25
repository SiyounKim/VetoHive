"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import { useParams } from "next/navigation";
import { useAuth } from "@/components/auth";
import { CheckStep, ChoicesForm, CredentialsStep, PreviewView, SaveStep } from "@/components/integration-setup";
import { ReplayPanel } from "@/components/replay";
import { Button, Card, EmptyState, ErrorBanner, Loading, PageHeader } from "@/components/ui";
import { ValidationDetails } from "@/components/validation";
import { api, apiPath } from "@/lib/api";
import type { Choices, Preview, Template } from "@/lib/integrations";
import { useApi } from "@/lib/use-api";

function begin(template: Template, id: string): Choices {
  const point = template.starting_points.find((p) => p.id === id) ?? template.starting_points[0]!;
  return { sources: point.sources, settings: point.settings };
}

/** A field that has to be filled in may be in a closed part of the form, where a browser cannot point at it. */
function openAround(field: Element) {
  for (let part = field.closest("details"); part; part = part.parentElement?.closest("details") ?? null) part.open = true;
}

/**
 * Step by step from a company's choices to a saved tool and a policy draft. The later steps work with the
 * last preview, and are only there while it says what the form says.
 */
function Setup({ template }: { template: Template }) {
  const { can } = useAuth();
  const [start, setStart] = useState(template.starting_points[0]!.id);
  const [choices, setChoices] = useState<Choices>(() => begin(template, start));
  const [previewed, setPreviewed] = useState<{ choices: Choices; answer: Preview } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const current = previewed !== null && JSON.stringify(previewed.choices) === JSON.stringify(choices);

  async function preview() {
    setBusy(true);
    setError(null);
    try {
      const answer = await api.post<Preview>(apiPath`/v1/admin/integrations/${template.id}/preview`, choices);
      setPreviewed({ choices, answer });
    } catch (err) {
      setPreviewed(null);
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const answer = previewed?.answer;
  const steps: [string, ReactNode][] = [];
  if (answer && current) {
    steps.push(["What it comes to", <PreviewView key="p" preview={answer} />]);
    steps.push([
      "Credentials",
      <CredentialsStep key="c" needed={answer.credentials} canStore={can("tools:write")} onStored={() => void preview()} />,
    ]);
    if (can("tools:write")) {
      steps.push(["Try it with one real case", <CheckStep key="k" template={template} choices={choices} preview={answer} />]);
    }
    if (can("tool_calls:read")) {
      steps.push([
        "Try it on past work",
        <ReplayPanel
          key="r"
          policy={{ document: answer.policy.document }}
          tool={answer.tool.definition.name}
          definition={answer.tool.definition}
        />,
      ]);
    }
    if (can("tools:write") && can("policies:write")) {
      steps.push(["Save it", <SaveStep key="s" template={template} choices={choices} preview={answer} />]);
    }
  }
  return (
    <div className="space-y-4">
      <Card title="1. Where your records are, and your rules">
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            void preview();
          }}
          onInvalidCapture={(e) => openAround(e.target as Element)}
        >
          <ChoicesForm
            template={template}
            choices={choices}
            start={start}
            onStart={(id) => {
              setStart(id);
              setChoices(begin(template, id));
            }}
            onChange={setChoices}
          />
          <div className="mt-4 flex flex-wrap items-center gap-3">
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? "Working it out…" : "Preview"}
            </Button>
            <span className="text-sm text-ink-2" role="status">
              {answer && !current ? "You have changed something since the last preview." : "Nothing is sent, saved or activated."}
            </span>
          </div>
        </form>
        <div className="mt-3">
          <ErrorBanner error={error} title="These choices do not work yet" />
          <ValidationDetails error={error} root="settings" />
        </div>
      </Card>
      {steps.map(([title, body], i) => (
        <Card key={title} title={`${i + 2}. ${title}`}>
          {body}
        </Card>
      ))}
    </div>
  );
}

export default function IntegrationSetupPage() {
  const { template: id } = useParams<{ template: string }>();
  const { can } = useAuth();
  const { data, error } = useApi<{ templates: Template[] }>("/v1/admin/integrations/templates");
  if (!data) return error ? <ErrorBanner error={error} title="Could not load the workflow" /> : <Loading />;
  const template = data.templates.find((t) => t.id === id);
  if (!template) return <EmptyState>There is no such ready-made workflow.</EmptyState>;
  return (
    <>
      <PageHeader title={`Set up ${template.title.toLowerCase()}`} description={template.description} />
      {can("policies:simulate") ? <Setup template={template} /> : <EmptyState>Your role cannot set up workflows.</EmptyState>}
    </>
  );
}
