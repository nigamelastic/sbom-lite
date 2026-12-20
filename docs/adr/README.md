# Architecture Decision Records

An ADR records a decision that has been made, the context it was made in, and what it costs. ADRs
are immutable once accepted; a later ADR may supersede an earlier one.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-read-only-runtime-guard.md) | Enforce read-only operation with a runtime guard | Accepted |
| [0002](0002-honest-confidence.md) | Cap inferred confidence and force review below 0.7 | Accepted |
| [0003](0003-dev-branch-and-release-flow.md) | Use `dev` as the integration branch and PR-only releases | Superseded by 0004 |
| [0004](0004-main-only-trunk.md) | Return to a `main`-only trunk with PR-only changes | Accepted |
| [0005](0005-synthetic-index-policy.md) | Keep the bundled index synthetic; use local indexes for real data | Accepted |
| [0006](0006-targeted-metadata-reads.md) | Read bounded ELF metadata from files above the 8 MiB cap | Accepted |
| [0007](0007-absolute-symlinks.md) | Keep host containment for absolute symlinks in scanned trees | Proposed |

Proposed ADR 0007 (keep host containment for absolute symlinks) is open for review in PR #75 and
will be added to this table when accepted.

Template: copy the structure from any ADR below. Keep it to one page.

- **Context** — the forces at play.
- **Decision** — what we will do.
- **Consequences** — what becomes easier, what becomes harder, what we accept.
