# Safety and limits

sbom-lite is read-only:

- No writes, deletes, renames, chmod, or chown on the target.
- No subprocesses, package-manager execution, or container tools.
- No network in the default path and no telemetry.
- 8 MiB per file, 100,000 files per scan; skips are reported.
- The output file must be outside the scan root.

The runtime guard blocks write APIs and process execution. Collector tests run under the guard,
and a dedicated CI job runs the guard suite.

Confidence is honest: inferred results stay below 1.0, carry evidence and a note, and anything
below 0.7 is queued for review. The bundled index is synthetic.

Read [docs/safety-review.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/safety-review.md)
and [docs/limitations.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/limitations.md).
This is an inventory aid, not a certified SBOM.
