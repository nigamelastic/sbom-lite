# RFC process

An RFC is a short written proposal for a change that is expensive to undo or that changes the
project's contract. It exists so decisions are made in public and recorded, not so every change
needs paperwork.

The process is deliberately lighter than the Rust RFC process it is inspired by: a proposal is a
pull request into `docs/rfcs/`, reviewed for 14 days, and accepted by a maintainer.

## When an RFC is required

- A new collector family, identifier method, or exporter format.
- A change to `Component`, `Evidence`, confidence rules, or the index schema.
- A breaking CLI change or a new command that is not in `SPEC.md`.
- A change to the read-only guarantee, network policy, or supported Python versions.
- A new bundled data source or licence obligation.
- Anything that requires a new dependency with security or licensing impact.

## When it is not required

- Bug fixes, typo fixes, docs, tests, and fixtures.
- A new collector inside an existing family, following the existing pattern.
- Dependency updates that do not change the public contract.
- Reverting a change that broke `main`.

If you are unsure, open an issue first. A maintainer will say whether an RFC is needed.

## Lifecycle

1. **Draft** — copy [`rfcs/0000-template.md`](rfcs/0000-template.md) to
   `docs/rfcs/0000-short-name.md`, using the next number.
2. **Open** — pull request into `main`, labelled `needs-design`. The pull request description
   summarises the problem; the file contains the proposal.
3. **Review** — at least 14 days for comment. Significant objections are answered in the document,
   not only in the thread.
4. **Decision** — a maintainer marks the RFC `accepted` or `rejected` in the document header and
   merges or closes the pull request. The reason is recorded either way.
5. **Implement** — accepted RFCs become one or more task cards in `TASKS.md`. The implementation
   pull request links the RFC.

## RFC format

Keep it under two pages unless the topic genuinely needs more:

- **Summary** — one paragraph.
- **Motivation** — the user problem and why the current design fails.
- **Guide-level explanation** — what changes for a user.
- **Reference-level explanation** — data model, CLI, files, formats.
- **Drawbacks and alternatives** — including doing nothing.
- **Security and privacy** — read-only, network, credential, and data-handling impact.
- **Unresolved questions** — what review should settle.

## Relationship to ADRs

An RFC is a proposal before a decision. An ADR records a decision that was made and why. A merged
RFC usually produces or updates an ADR in [`adr/`](adr/). ADRs are short and are not edited after
acceptance except to add a superseding note.
