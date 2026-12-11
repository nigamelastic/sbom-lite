# Component index

The index maps a file's SHA-256 digest to a component identity. `scan --index FILE` uses a local
index; the bundled index is synthetic and cannot identify real software. The repository does not
ship third-party hash data: a real bundled index would need a licensed, redistributable source,
provenance, and a refresh process. Build a local index instead (ADR 0005).

Build one from versioned filenames:

```bash
sbom-lite index build --source ./known-artifacts --out ./index.json
```

Or map identities explicitly with a manifest:

```bash
sbom-lite index build --source ./known-artifacts --manifest ./index-manifest.json --out ./index.json
```

Paths are relative to the source, escapes are rejected, files over 8 MiB are skipped with a
warning, and output is deterministic. Builds stop after 10 minutes by default; lower the limit with
`--max-seconds N`. Progress (`seen`, `hashed`, `skipped`) goes to stderr, and an expired build
exits `4` without writing an output file, because an index has no completeness marker. Full format,
examples, and licensing rules:
[docs/index.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/index.md).
