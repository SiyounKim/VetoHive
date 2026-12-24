# ADR-0016: Memory carries its provenance

**Status:** Accepted · **Date:** 2026-12-24 · Replaces the first alternative rejected in the H2f
amendment of [ADR-0006](0006-session-information-flow-labels.md)

## Context
What an agent writes to its long-term memory outlives the session, and later sessions read it back.
Since H2f a memory write after untrusted content waits for a person. Two problems remained (RR-28):

- **An approved note was trusted for ever.** The reviewer looks at one text for a few seconds. From
  then on, no reader knew that it had come from an outside document.
- **Memory changed around the gateway was trusted like any other.** Whoever can write to the store can
  put words into the agent's own mouth.

It was also expensive. Saving a note about a document is ordinary work, and every such note
needed a person. In the evaluation, that alone brought the benign workflows that complete without
one from 46.5% down to 31.7%.

ADR-0006 rejected storing provenance with the text because Honeybee does not own the store and cannot
enforce what it returns. It can check what it returns, though, if the label is authenticated and all
reading goes through the gateway.

## Decision

### Writing: the gateway labels the entry
For a `memory_write` tool with `memory` configured, the gateway sends a label with the call
(`X-Honeybee-Provenance`), and the store keeps it with the entry:

`hb1.<key version>.<trusted|untrusted>.<tool call id>.<HMAC-SHA256>`

- The HMAC covers the tenant, the store's name, the trust, the tool call and the content fields. The
  key is derived from the gateway's encryption keys. The store and the agent cannot make a label.
- **`trusted` means**: neither this session nor what carries over to it holds untrusted content, the
  call was inspected completely, and nothing in it looked like an injection.
- **An approval does not change the label.** A person can let the write happen. That does not change
  where the text came from.

### Reading: the gateway checks every entry
For a `memory_read` tool, each entry's label is compared with the entry. The agent gets the entry with
`trust: trusted` or `trust: untrusted` in place of the label.

- **Without a valid label, an entry is untrusted**: written around the gateway, changed since, moved from
  another store or tenant, or older than this feature. That raises an event (`memory_provenance`).
- **Reading an untrusted entry marks the session**, exactly as reading an outside document does. The
  rules for egress, memory and privileged writes then apply. This is what makes the label more than
  a hint to the model.
- **`"untrusted": "omit"` leaves such entries out.** That is the setting for a store whose entries the
  agent follows, such as standing instructions.
- **Nothing outside the label puts words into a trusted entry.** Another field of the entry, the name of
  a field, or a remark next to the list of entries would do that. The agent gets of a trusted entry,
  and of what surrounds the entries, only the fields that the tool lists (`plain`), and those only
  while they hold a number, a date or an identifier.
- **A `memory_read` tool without this configuration returns untrusted content**, all of it.

### What this allows
`untrusted_memory_write_action: label`: an ordinary note after untrusted content is written without a
person, marked untrusted. It cannot launder what it says, because whoever reads it is marked in turn.
The default stays `require_approval`. A tool without labels waits for approval even with `label`.

### Privileged memory is something else
Some writes are followed later without being questioned: standing instructions, configuration,
permissions, group membership. Tools for them are marked `privileged` (tools of category `identity`
always count).

- A privileged write always needs a person (`privileged_write_requires_approval`), whatever the session
  has read.
- After untrusted content it is denied (`untrusted_privileged_write_action: deny`). A tenant can
  choose `require_approval` instead. It cannot choose `allow`; property test I19 holds the engine to
  that.
- `label` does not apply to them.

### Alternatives considered
- **Keep the memory in Honeybee.** Full control, and a second copy of the customer's data in the security
  product. Honeybee keeps no prompts and no outputs for good reason.
- **An unauthenticated flag in the entry.** Whoever can write to the store sets it as they like.
- **Sign the entry with the receipt key.** Anybody could then verify labels, which nobody needs, and the
  two uses of one key would have to be kept apart for ever.
- **Trust what a person approved.** This is what RR-28 was about.

## Consequences
- Untrusted text can be remembered, and it stays recognizable as such in every later session.
- **What remains.** A store that never returns an entry, or returns an old one with its old label,
  is not noticed: the label proves origin and integrity, not that it is the latest. Text that
  reached the session without a taint label (a prompt that the customer's own backend put together
  from an outside document) is written as `trusted`; RR-27 has the remedy. A memory tool registered
  under another category is not covered (RR-4). A memory that the agent keeps outside the gateway is not
  seen at all.
- **Notes from before are untrusted.** They have no label. There is no tool to bless them in bulk,
  because nobody knows where they came from. They can be written again from a clean session.
- **The store has to keep one more field** and return it. A store that cannot is read as untrusted.
- **An opaque cursor is dropped** with everything else that could be a text, so a store that returns
  its entries in pages has to number the pages, or go by date or id.
- **The label covers the entry, not its place.** Whoever can write to the store can file a trusted note
  about one customer under another. Naming the argument that says whom the note is about in `content`
  prevents that.
- **Keys.** Labels stay valid as long as the key version they name is still in
  `HONEYBEE_ENCRYPTION_KEYS`. Removing a version makes its entries untrusted.
