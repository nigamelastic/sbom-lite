# Safety and limits

sbom-lite is read-only:

- No writes, deletes, renames, chmod, or chown on the target.
- No subprocesses, package-manager execution, or container tools.
- No network in the default path and no telemetry.
- 8 MiB per file, 100,000 files, and 10 minutes per scan; skips and timeouts are reported. The one
  targeted exception is a Go ELF binary's small `.go.buildinfo` section, read through bounded ELF
  headers so application binaries above the cap can still contribute their module graph.
- `--max-seconds N` lowers the time budget; a timed-out or file-capped scan exits with code `4`.
  The SBOM records `sbom-lite:scan:complete=false` (CycloneDX) or an `INCOMPLETE` note (SPDX).
- `index build` has the same budget. On expiry it exits `4` and writes no index, so a partial index
  cannot be mistaken for a complete one.
- The output file must be outside the scan root.

The runtime guard blocks write APIs and process execution. Collector tests run under the guard,
and a dedicated CI job runs the guard suite.

Confidence is honest: inferred results stay below 1.0, carry evidence and a note, and anything
below 0.7 is queued for review. The bundled index is synthetic.

Read [docs/safety-review.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/safety-review.md)
and [docs/limitations.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/limitations.md).
This is an inventory aid, not a certified SBOM.
