# Architecture

The pipeline is: **target tree → collectors → identifiers → component model → exporters/review**.

- Collectors parse package databases and manifests; they never execute a package manager.
- Identifiers match SHA-256 digests and run bounded filename/binary heuristics.
- The component model enforces confidence caps and evidence.
- Exporters serialise; they never change meaning.

Read the full [ARCHITECTURE.md](https://github.com/nigamelastic/sbom-lite/blob/main/ARCHITECTURE.md)
and the [interactive diagram](https://github.com/nigamelastic/sbom-lite/blob/main/docs/architecture.html).

```text
target tree → collectors → identifiers → Component model → CycloneDX / SPDX / review
                    ▲              ▲
             read-only guard   bundled index
```

Key decisions are recorded in [ADRs](https://github.com/nigamelastic/sbom-lite/tree/main/docs/adr).
