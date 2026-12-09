# ADR 0005: Keep the bundled index synthetic; support local indexes

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

The bundled index is synthetic. Issue #9 asked whether to replace it with a real index built from
licensed data.

A bundled real index would need:

- a source that permits redistribution of the derived hash list,
- provenance and licence records for every source,
- a refresh process as packages change,
- a size and review burden that is disproportionate to a small project,
- and a security review of data that maps private software to identities.

At the same time, `index build` already produces a deterministic local index, and
`scan --index FILE` consumes it. A deployment can therefore build an index from its own known
artifacts without redistributing anything.

## Decision

- The repository continues to ship only a **synthetic** index, clearly marked
  `"synthetic": true`.
- Real indexes are built locally with either:
  - `index build --source DIR` for versioned filenames, or
  - `index build --manifest FILE` for explicit identities.
- `scan --index FILE` uses a local index. The bundled index remains the default.
- No third-party hash data is committed to this repository.
- Documentation explains the policy and the licensing constraints in `docs/index.md` and
  `src/sbom_lite/data/LICENSES.md`.
- Issue #9 is closed as resolved by this policy. Reopening requires a concrete licensed data source
  and a new ADR.

## Consequences

Easier: no unclear licensing, no stale bundled dataset, and users can index private software
without publishing it.

Harder: out-of-the-box hash matching cannot identify real files. Users who need it must build an
index first. This is stated in the README, limitations, and index docs.

Accepted: the synthetic index is a code-path fixture, not a product feature. Heuristics and package
databases remain the default identification methods.
