# Component index

The index maps a file's SHA-256 digest to a component identity. `scan` uses it to turn hashes into
`method="hash_index"` components with confidence `0.95`.

## Bundled index

The index shipped in `src/sbom_lite/data/index.json` is **synthetic**. It exists to exercise the
lookup path and cannot identify real software. The provenance and licence rules are in
[`src/sbom_lite/data/LICENSES.md`](../src/sbom_lite/data/LICENSES.md).

### Why it stays synthetic

A real bundled index would need a redistributable, licensed data source, provenance per entry,
a refresh process, and a review of data that maps private software to identities. Instead, real
indexes are built locally and passed with `--index`; nothing is redistributed. This is recorded
in [`adr/0005-synthetic-index-policy.md`](adr/0005-synthetic-index-policy.md).

## Build a local index

```bash
sbom-lite index build --source ./known-artifacts --out ./index.json
```

Two modes are supported.

### Filename mode

Files must carry a version in their name:

```text
known-artifacts/
├── libvendor-alpha.so.1.2.3
└── vendor-tool-2.0.0.jar
```

Supported shapes are versioned archives (`.jar`, `.tar.gz`, `.tgz`, `.zip`, `.gem`, `.deb`,
`.rpm`) and shared libraries (`lib*.so.<version>`). Anything else is ignored.

### Manifest mode

Use a manifest when the filename does not contain an identity:

```bash
sbom-lite index build \
  --source ./known-artifacts \
  --manifest ./index-manifest.json \
  --out ./index.json
```

```json
{
  "schema_version": 1,
  "files": [
    {
      "path": "vendor/blob.bin",
      "name": "vendor-lib",
      "version": "1.2.3",
      "package_type": "generic",
      "license": "MIT"
    }
  ]
}
```

Rules:

- Paths are relative to `--source`; absolute paths and `..` escapes are rejected.
- Every listed file must exist and be a regular file under the source root.
- Files larger than 8 MiB are skipped with a warning.
- `package_type` must be a purl type supported by sbom-lite (`generic`, `deb`, `rpm`, `apk`,
  `pypi`, `npm`, `gem`, `cargo`, `golang`).
- `license` is optional; leave it out rather than guessing.
- Output is sorted by digest, name, version, and purl, so the same inputs produce byte-identical
  JSON.
- Entries are marked `"synthetic": false`.

## Budget and progress

A build stops after 10 minutes by default. Lower the limit with `--max-seconds N`:

```bash
sbom-lite index build --source ./known-artifacts --out ./index.json --max-seconds 120
```

Progress goes to stderr, so stdout and the output file stay machine-readable:

```text
progress: 100 seen, 98 hashed, 2 skipped
progress: 200 seen, 197 hashed, 3 skipped
wrote 197 entries to /home/you/index.json (197 hashed, 3 skipped)
```

If the budget expires, the build stops, prints the reason, and exits with code `4` **without
writing an output file**. The index format has no completeness marker, so a partial index would be
indistinguishable from a complete one; refusing to write is the only honest behaviour. An existing
index at `--out` is left untouched, so a previous good index keeps working.

The 8 MiB per-file cap behaves like `scan`: oversized files are skipped, counted, and reported in
the progress line and warnings.

## Use a local index

```bash
sbom-lite scan /srv/legacy-app --index ./index.json --out sbom.json
```

The index file can live anywhere readable. Keep it outside the scanned tree so it does not become
part of the inventory.

## Licensing and sensitivity

A hash list is usually factual data, but an index built from private software still reveals which
versions you have. Do not commit an index built from code you cannot redistribute. Record the source
and licence in `src/sbom_lite/data/LICENSES.md` before adding any index to the repository.
