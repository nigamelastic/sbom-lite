# Example scan

`repo-scan.cdx.json` is a real CycloneDX 1.5 document produced from this repository at tag
`v0.5.0`. It is checked in so the output format, confidence labels, and evidence pointers can be
read without running a scan first.

```bash
git archive v0.5.0 | tar -x -C /tmp/sbom-lite-src
sbom-lite scan /tmp/sbom-lite-src --no-timestamps --out repo-scan.cdx.json
```

The export excludes `.git`, `.venv`, caches, and generated files, so the result depends only on
tracked files. `--no-timestamps` makes it byte-identical for the same tag and tool version.

## What it contains

The repository vendors realistic package databases and manifests under `tests/fixtures`, so the
scan exercises most collectors at once:

| Method | Components | Confidence | Source |
|---|---:|---|---|
| `package_db` | 10 | 0.90 | dpkg, npm, Cargo.lock, `go.mod`, pip fixture metadata |
| `hash_index` | 1 | 0.95 | SHA-256 match against the bundled synthetic index |
| `inferred` | 8 | 0.40–0.60 | filenames, gemspecs, and printable strings in binaries |

The document reports `sbom-lite:scan:complete=true`, zero skipped files, and two expected warnings:
one pip fixture has no name or version, and one npm fixture contains invalid JSON. Both are
deliberately broken fixtures used by the parser tests.

Every component name is synthetic (`synthetic-*`, `example.invalid/*`). **This is not sbom-lite's
dependency list.** It is a reproducible example of what the tool reports when a tree contains
package metadata, including the low-confidence guesses and their evidence paths. Those guesses are
what `sbom-lite review` explains for a human.

## Reading it

- `components[]` — one entry per identity, sorted deterministically.
- `components[].properties` — `sbom-lite:method`, `sbom-lite:confidence`, confidence band, and
  `sbom-lite:needs_review`.
- `components[].evidence` — file paths relative to the scan root, with line or byte offsets when
  the source is text.

The same tree with `--format spdx` produces an SPDX 2.3 document with equivalent fields. Format
behaviour and limitations are in [`../limitations.md`](../limitations.md).
