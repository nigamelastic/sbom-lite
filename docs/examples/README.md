# Example scans

Two real CycloneDX 1.5 documents are checked in so the output format, confidence labels, and
evidence pointers can be read without running a scan first.

| File | Source | Components | Confirmed | Inferred |
|---|---|---:|---:|---:|
| `repo-scan.cdx.json` | This repository at `v0.5.0` | 19 | 11 | 8 |
| `gitea-28.4.0.cdx.json` | `gitea/gitea:28.4.0`, `linux/amd64` | 238 | 87 | 151 |

Both were produced with `--no-timestamps` and are byte-identical when regenerated from the same
source and tool version. They are historical `v0.5.0` outputs; later versions change the counts,
as noted in [`../pilot-field.md`](../pilot-field.md).

## Repository scan

```bash
git archive v0.5.0 | tar -x -C /tmp/sbom-lite-src
sbom-lite scan /tmp/sbom-lite-src --no-timestamps --out repo-scan.cdx.json
```

The export excludes `.git`, `.venv`, caches, and generated files, so the result depends only on
tracked files. The repository vendors realistic package databases and manifests under
`tests/fixtures`, so the scan exercises most collectors at once:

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
package metadata, including the low-confidence guesses and their evidence paths.

## Real image scan

`gitea-28.4.0.cdx.json` comes from an exported container root filesystem, with no source code,
build file, or existing SBOM. The scan is offline:

```bash
docker create --name gitea-pilot \
  gitea/gitea@sha256:1565a01ff935d56156285149acfce48ecc19c5d4e8ed278bebcf06f44e148295
docker export gitea-pilot -o /tmp/gitea-rootfs.tar
mkdir -p /tmp/gitea-rootfs && tar -xf /tmp/gitea-rootfs.tar -C /tmp/gitea-rootfs
sbom-lite scan /tmp/gitea-rootfs --no-timestamps --out gitea-28.4.0.cdx.json
```

The 87 APK packages are confirmed from `/lib/apk/db/installed` at confidence 0.90. The 151 inferred
entries are the review queue: shared-library filenames, bytes inside real binaries, and some noise
such as `TLS 1.3` and `LIBPAM_EXTENSION 1.1.1`. They are leads, not inventory. Because the document
predates T-22 and T-23, it still contains that noise and does not include the Go module graph of
the 115 MB application binary.

Current scans of the same tree report 372 components: 87 confirmed packages, 66 filename or string
leads, and 219 Go components read from the binary's `.go.buildinfo` section. The rest of the binary
is still skipped by the 8 MiB per-file cap; see [`../pilot-field.md`](../pilot-field.md).

Both documents contain no host paths and no timestamps.

## Reading them

- `components[]` — one entry per identity, sorted deterministically.
- `components[].properties` — `sbom-lite:method`, `sbom-lite:confidence`, confidence band, and
  `sbom-lite:needs_review`.
- `components[].evidence` — file paths relative to the scan root, with line or byte offsets when
  the source is text.

The same trees with `--format spdx` produce SPDX 2.3 documents with equivalent fields. Format
behaviour and limitations are in [`../limitations.md`](../limitations.md).
