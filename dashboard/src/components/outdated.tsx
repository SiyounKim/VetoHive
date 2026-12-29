import { StatusBadge } from "./badges";
import { TextLink } from "./ui";
import { revealInvisible } from "@/lib/text";

/**
 * What a policy from an earlier version of Honeybee says and does not do any more (ADR-0026). It goes on
 * working, and more waits for a person, so somebody has to be told why.
 */
export function OutdatedParts({ title, parts }: { title: string; parts: string[] }) {
  return (
    <section role="alert" className="mb-4 rounded-lg border border-line bg-surface px-4 py-3 text-sm text-ink">
      <h2 className="flex flex-wrap items-center gap-2 font-semibold">
        <StatusBadge tone="warning" label="Outdated" />
        {title}
      </h2>
      <ul className="mt-2 list-disc space-y-1 pl-5">
        {parts.map((part) => (
          <li key={part}>{revealInvisible(part)}.</li>
        ))}
      </ul>
      <p className="mt-2">
        A ready-made workflow can be set up again under <TextLink href="/integrations">Integrations</TextLink>, on top of this policy. Everything else in it stays.
      </p>
    </section>
  );
}
