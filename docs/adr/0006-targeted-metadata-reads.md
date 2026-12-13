# 0006 — Read targeted metadata from files above the read cap

**Status:** Accepted · **Date:** 2026-12-13

## Context

The 8 MiB per-file read cap keeps memory bounded and scan time predictable. The field pilot showed
its cost: the 115 MB Gitea binary and the 26 MB Miniflux binary are the most important artifacts in
their images, and both were skipped entirely. Raising the cap would weaken the resource contract
and still fail on multi-gigabyte binaries.

Go embeds its module graph in a small `.go.buildinfo` section. The section is reachable through the
ELF section-header table, so it can be read without touching the rest of the file. Go's own
`debug/buildinfo` package uses the same approach.

## Decision

Keep the 8 MiB cap for whole-file reads. For a file above the cap, read only bounded ELF metadata:
the identifier, at most 256 KiB of section headers, at most 64 KiB of the section-name string
table, and at most 4 MiB of the `.go.buildinfo` section. Parse only the Go 1.18+ inline layout;
pre-1.18 pointer blobs need the executable's memory map and are skipped.

Components from this path are `golang`, `method="inferred"`, confidence `0.8`, with a byte-offset
evidence pointer and a note that the metadata is unsigned. The file stays in the skip report, with
a reason that records that only the build-info section was read. The skipped file is not hashed.

## Consequences

- Large Go application binaries contribute their main module, standard-library version, and module
  graph without changing the per-file cap. On the field targets the result matches
  `go version -m` exactly.
- Other large files remain uncovered. This decision does not make the cap optional.
- An attacker who can replace the binary controls the section headers and contents. Every offset,
  size, table count, and string length is bounds-checked, and the result stays below confidence
  `1.0`.
- Future targeted readers for other formats need their own size bounds and the same evidence and
  confidence discipline.
