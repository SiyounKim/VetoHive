# ADR-0028: A shadow evaluation knows no names and has nothing to act with

**Status:** Accepted · **Date:** 2026-12-30

## Context
A company that considers the gateway wants to know what it would do with *its* refunds. Until now the ways to find out
were a [replay](0019-evidence-from-several-systems.md) of calls that had already come through the gateway, or of cases
with the providers' answers. Both begin after the set-up: a tool, credentials for the systems, an agent. A
prospect has none of these, and should not have to give any before the first question is answered.

What a prospect does have is an export: when a refund was made, how much, for whom, who approved it. That file is
a list of customers with what they bought and complained about. To ask for it is to ask for the most that
could go wrong with a trial.

## Decision
**The evaluation is a function of a file and a policy** (`honeybee.shadow`). It has no client, no credential, no
connection to the database and no way to call the gateway: no module of it imports one, which a test holds it to.
It puts each line before the same policy engine, with the same ready-made workflow, as a call would be. So there is no
second set of rules that could say something else than the real one.

**Names stay with the company.**

- In the console, the browser reads the file. It sends only the columns that somebody has chosen, and only if
  they are ones that we know: amounts, times, states. Names of payments and customers are replaced by numbers, by the
  place where each comes first. That is enough to see whether two are the same, which is all that the rules ask.
- **The server does not trust the browser to do that.** In a column for names it takes whole numbers and nothing
  else. A script that sends a name gets a `422` that does not repeat it.
- The command `honeybee shadow` does all of it on the company's own machine. It refuses to open a connection
  or to start a program, and its documentation runs it in a container without a network.

**What is not known is said to be unknown.** A line that does not say whether the payment was disputed is not "in
order", nor "refused". It is counted on its own, as *your export does not say enough*, and savings are given as a range
from the certain to the possible. Minutes and money come from the company's own figures, or are not in the report.

**What is kept ends by itself**: 30 days unless the company says otherwise, a year at most. The application cannot
change an evaluation, only add and delete one. Making, exporting and deleting it is on the audit trail, with digests
of what went in and what came out, and without contents.

**An organization can be there for this alone** (`tenants.status = 'evaluation'`). Its people sign in, and every route
that needs any other permission refuses them, administrators included. Only the operator can lift that, as the owner of
the schema: the application's own role can no longer change the status of an organization. "It could not have done
anything" is then a property of the installation and not of how somebody has set it up.

**The refunds get a tool of their own** unless the policy already has the ready-made workflow. A company may well have
a tool that is called `payments.refund` with rules that ask for records of its own. Those rules know nothing of these
refunds, and with them the first version of this evaluation refused every line of a company whose policy had such a
tool.

### What it is not
- **No measurement of security.** It sees what reached the books, not what an attacker would have tried.
- **No proof that the company's records are right.** An approval in an export is a word in a file. The evaluation
  takes it as signed, because the question is what the rules would do *if* finance signed what it decides, and it
  says so on every report.
- **Not anonymous.** Amount and day can be enough to find somebody, for whoever knows them already.
- **No second policy beside live traffic.** Trying a new policy on the calls of today without letting it decide is on
  the [roadmap](../roadmap.md).

### Alternatives considered
- **Read-only credentials for the company's systems.** Truer than an export, because the gateway would read what it
  reads in operation. It is also the full set-up, with keys that can read every payment, before anybody knows
  whether it is worth it. That is the next step, with the [replay](../integrations.md) and test modes.
- **Taking the file as it is, and deleting names on the server.** Then they have been there: in the memory, perhaps in a
  log, in the hands of whoever controls the server.
- **Hashing the names.** Payment numbers and e-mail addresses can be guessed and hashed again. A number that says
  only "the third one in the file" has nothing in it to guess.
- **A spreadsheet with formulas for the rules.** Quick to hand out, and wrong as soon as the rules change.
- **Counting the unknown as "a person decides".** It looks careful. It hides from the company what its data lacks, and
  makes the savings look smaller or larger by accident.

## Consequences
- The verdicts are only as good as the export, and the columns have to be mapped by somebody who knows it.
- Whoever has the file can check a report: the same file, settings and policy give the same digests on any machine.
- The code that reads the file exists twice, in the browser (TypeScript) and in the command (Python). A test runs the
  same made-up file through both, and the reader was compared on 40,000 random tables when it was written.
- An older version of Honeybee does not know organizations that only evaluate. Nobody can sign in there after going
  back, which `honeybee check-rollback` says before.
- Exports carry amounts and days. Where they go after that is up to whoever has taken them out, and on record.
