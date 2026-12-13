# Field pilot: two real self-hosted applications

The [synthetic pilot](pilot.md) measures regression against generated fixtures. This page measures
the tool on two real container images, where the only component source is the filesystem itself:
no source tree, no build file, and no SBOM.

> **Version note:** the numbers in the main tables describe `v0.5.0`. T-22 (`v0.6.0`) removes
> symlink and symbol-shaped noise, and T-23 (`v0.7.0`) adds the Go module graph from the application
> binaries; see [Effect of T-22](#effect-of-t-22-v060) and
> [Effect of T-23](#effect-of-t-23-v070). The checked-in Gitea document is the `v0.7.1` output.

## Targets

| Application | Image | Base | Root filesystem | APK packages |
|---|---|---|---:|---:|
| Gitea 28.4.0 | `gitea/gitea:28.4.0` | Alpine 3.24.4 | 180 MB | 87 |
| Miniflux 2.3.6 | `miniflux/miniflux:latest` | Alpine 3.24.4 | 36 MB | 18 |

Both are public, self-hosted services that small organizations commonly run, and both images ship
binaries and OS packages rather than source. Gitea is the larger stack (Git, OpenSSH, s6, TLS
certificates); Miniflux is a small single-binary service and serves as a contrast.

Pinned `linux/amd64` manifests, pulled on 2026-12-13:

| Image tag | Index digest | Amd64 manifest |
|---|---|---|
| `gitea/gitea:28.4.0` | `sha256:aa90e8f00b755b0d665214ab9c14447ea44d3190dbe6b6d0cb46cd9c4f55d309` | `sha256:1565a01ff935d56156285149acfce48ecc19c5d4e8ed278bebcf06f44e148295` |
| `miniflux/miniflux:latest` | `sha256:80e9be0525e4aa9f73af94eeead7aa95bbbde719539ca0622ff9c344c6c7e4bf` | `sha256:ae635713c6458777aa75d4f253269acb26075de0267bae024b7f161b2a20300e` |

## Method

1. Pull the image by digest and apply its layers in order to a local root filesystem. The checked-in
   Gitea document was produced this way; `docker export` on a stopped container gives the same tree.
2. Scan offline with the published `sbom-lite==0.5.0`:

   ```bash
   sbom-lite scan <rootfs> --no-timestamps --out <file>.cdx.json
   ```

3. Build ground truth independently: parse `/lib/apk/db/installed` and its `F:`/`R:` file lists with
   a standalone script, then compare the set of `(name, version)` pairs against every component
   whose `sbom-lite:method` is `package_db`.
4. Audit inferred components against that file-to-package map. This is a consistency check, not a
   precision score: a library name does not have to equal the name of the package that ships it.

The scan does not use the network, an index, or a timestamp. Repeating each scan produced a
byte-identical document.

## Results

| Metric | Gitea | Miniflux |
|---|---:|---:|
| APK packages in the image | 87 | 18 |
| Reported `package_db` components | 87 | 18 |
| Missing / extra / version mismatch | 0 / 0 / 0 | 0 / 0 / 0 |
| Package-database precision / recall | 1.000 / 1.000 | 1.000 / 1.000 |
| Inferred components | 151 | 6 |
| Components total | 238 | 24 |
| Scan time (best of three) | 11.8 s | 0.49 s |
| SBOM size | 189 KiB | 19 KiB |
| `sbom-lite:scan:complete` | `true` | `true` |

Both scans reported zero truncated files. The confirmed layer is exact: every package in each
image is present once, with the version from the package database. This measures parser
completeness and correctness against the database the image ships; it is not signature
verification, and all entries remain at confidence `0.90`.

The current checked-in Gitea document is
[`examples/gitea-28.4.0.cdx.json`](examples/gitea-28.4.0.cdx.json); it now holds the `v0.7.1`
output (372 components), while the table above records the historical `v0.5.0` result.

### Skips

The scan records skipped paths honestly. Before T-24, the language and identifier collectors each
walked the tree and recorded the same broken symlinks, so the raw event count was inflated. T-24
collapses repeated records by path when the scan is assembled:

| Image | Reported skipped paths | Reasons |
|---|---:|---|
| Gitea | 121 | 119 dangling certificate symlinks, 2 files over 8 MiB |
| Miniflux | 120 | 119 dangling certificate symlinks, 1 file over 8 MiB |

The pre-T-24 event counts were 240 and 239. No path was ever hidden; the same path was counted once
per walk.

The oversized files are:

- `/app/gitea/gitea` — 115 MB
- `/usr/bin/xgettext` — 9.7 MB
- `/usr/bin/miniflux` — 26 MB

T-23 reads the `.go.buildinfo` section of the two Go binaries and leaves the rest of each file
unread, so those paths remain in the skip report with a reason that says the build-info section was
read. `xgettext` is still skipped entirely. Before T-23 the SBOM covered only the operating-system
layer; now the two applications contribute their module graphs as well.

## What the inferred layer looks like

In the `v0.5.0` output, Gitea's 238 components are 87 confirmed packages and 151 inferred entries.
Each inferred entry is labelled `inferred` at confidence `0.40` or `0.50` and appears in
`sbom-lite review`. The audit of those 151 entries against package identity:

| Classification | Entries |
|---|---:|
| Exact package name and version | 11 |
| Package name, different version (usually an ABI or SONAME number) | 59 |
| Library name, package version | 12 |
| SONAME only (for example `libfoo.so.3` without the full file version) | 39 |
| No package-level match | 30 |

82 of the 151 evidence paths are symlinks, so the same library is often reported twice: once from
the `.so.N` symlink and once from the versioned `.so.N.M.P` file.

Representative entries:

- Useful leads: `Bash 5.3.9` (from `/bin/bash`), `BusyBox 1.37.0`, `libcurl 8.23.0`,
  `Libgcrypt 1.12.2`.
- ABI-version leads: `apk 3.0.0` from `libapk.so.3.0.0` while the package is `3.0.9-r0`;
  `curl 4.8.0` from `libcurl.so.4.8.0`.
- Noise: `TLS 1.3`, `Sfx 5.3`, `LIBXML2 2.4.30`, `LIBPAM_EXTENSION 1.1.1`, and
  `c.musl-x86_64` from `libc.musl-x86_64.so.1`.

Miniflux's 6 inferred entries contain `BusyBox 1.37.0` and `Sfx 5.3` from the same binary, plus
`crypto 3`, `ssl 3`, and `c.musl-x86_64 1` from shared-library filenames.

The conclusion is the one the confidence model already encodes: the confirmed layer is inventory,
the inferred layer is a lead queue. On a real 87-package image, that queue has 151 entries, which is
too large to review comfortably without collapsing symlink duplicates and rejecting obvious
symbol or protocol strings.

### Effect of T-22 (v0.6.0)

The pilot drove T-22. Re-running the same trees with that change leaves the confirmed layer
untouched and shrinks the inferred one:

| Metric | Gitea before | Gitea after | Miniflux before | Miniflux after |
|---|---:|---:|---:|---:|
| Confirmed packages | 87 | 87 | 18 | 18 |
| Inferred entries | 151 | 66 | 6 | 5 |
| Components total | 238 | 153 | 24 | 23 |
| Scan time (best of three) | 11.8 s | 1.35 s | 0.49 s | 0.49 s |

T-22 makes two changes:

1. **Symlinks are no longer inferred from.** The target is already walked under its real path, so
   inferring from both reported one library twice, once with the SONAME as its version. The Gitea
   tree also contains about 405 symlinks, many of them Git subcommand links to a 3.1 MB binary;
   skipping them removes hundreds of duplicate reads and is why the scan gets faster.
2. **Symbol-shaped binary strings are ignored.** Candidates whose name is all uppercase or contains
   an underscore are usually ELF symbol versions or protocol tokens, not component names. This
   removes `TLS 1.3`, `GDBM`, `LIBXML2_2.4.30`, `LIBPAM_EXTENSION_1.1.1`, and similar entries.

The remaining Gitea queue is 66 entries, mostly one identity per shared library
(`brotlicommon`, `xml2`, `sqlite3`, and so on). `Sfx 5.3`, a historical banner inside BusyBox,
still survives; it is exactly the kind of low-confidence lead the review queue is for.

### Effect of T-23 (v0.7.0)

The pilot also exposed the largest coverage gap: the 115 MB Gitea binary and the 26 MB Miniflux
binary are the most important artifacts in each image, and both were absent. Raising the 8 MiB
per-file cap was not acceptable, so T-23 reads only the small `.go.buildinfo` section through the
ELF section headers:

| Metric | Gitea before | Gitea after | Miniflux before | Miniflux after |
|---|---:|---:|---:|---:|
| Confirmed packages | 87 | 87 | 18 | 18 |
| Go modules | 0 | 217 | 0 | 34 |
| Main module + Go standard library | 0 | 2 | 0 | 2 |
| Inferred entries (all) | 66 | 285 | 5 | 41 |
| Components total | 153 | 372 | 23 | 59 |
| Review queue (`needs_review`) | 66 | 66 | 5 | 5 |
| Scan time (best of three) | 1.35 s | 1.50 s | 0.49 s | 0.54 s |
| SBOM size | 120 KiB | 314 KiB | 18 KiB | 50 KiB |

The section is 20,352 bytes in Gitea and 3,584 bytes in Miniflux. The rest of each file is still
never read, so the read cap is intact and the skip report keeps the file with a reason that says
the section was read.

The module list matches `go version -m` exactly for both binaries: 217/217 and 34/34 `(path,
version)` pairs, with no extras. Each module, the main module, and the Go standard-library version
becomes a `golang` component at confidence `0.8`, `method="inferred"`, with a note that the
metadata is unsigned and a byte offset inside the binary as evidence. `0.8` is above the `0.7`
review threshold, so the review queue does not grow: it stays at 66 and 5 low-confidence entries
while 219 and 36 high-confidence leads are added.

Limits of the reader, also recorded in [`limitations.md`](limitations.md):

- Only Go 1.18+ inline build info is parsed. Pre-1.18 binaries store pointers instead and are
  skipped.
- A binary whose section headers were removed or rewritten no longer advertises
  `.go.buildinfo`; the normal skip applies.
- A module replaced by a local directory is dropped, because the version that was built is
  unknown and reporting the original version would be wrong.
- The metadata is linker-written and unsigned. Anyone who can replace the binary can change it,
  which is why these components never reach confidence `1.0`.

## Findings

1. **Package-database inventory is exact on real images.** Both collectors reproduced every
   `(name, version)` pair in the APK database, with no extras and no version mismatches.
2. **The inferred layer is high-recall, low-precision.** Only 11 of 151 Gitea entries match a
   package name and version exactly; 82 point at symlink paths (so the same library is often
   reported twice) and 30 have no package-level match. `0.4`–`0.5` is the right confidence band,
   but the review queue needed de-noising; T-22 removes both sources (see the table above).
3. **Large application binaries need a targeted reader, not a bigger cap.** Before T-23, the main
   Gitea and Miniflux executables exceeded the 8 MiB cap and were skipped, so the most important
   artifact in each image was absent. T-23 reads only their `.go.buildinfo` section, keeps the
   resource contract, and reproduces `go version -m` exactly. The same approach can later cover
   other formats with small metadata sections.
4. **Skip accounting is now per path.** T-24 collapses duplicate records from the two walks, so the
   status reports 121 Gitea and 120 Miniflux skipped paths instead of 240 and 239 events. Component
   counts and completeness are unchanged.
5. **Throughput is adequate but not free.** 11.8 s for a 180 MB root filesystem is far below the
   600 s budget, but it is visible for an interactive scan.

## Reproduce

```bash
# Gitea
docker pull gitea/gitea@sha256:1565a01ff935d56156285149acfce48ecc19c5d4e8ed278bebcf06f44e148295
docker create --name gitea-pilot \
  gitea/gitea@sha256:1565a01ff935d56156285149acfce48ecc19c5d4e8ed278bebcf06f44e148295
docker export gitea-pilot -o /tmp/gitea-rootfs.tar
mkdir -p /tmp/gitea-rootfs && tar -xf /tmp/gitea-rootfs.tar -C /tmp/gitea-rootfs
sbom-lite scan /tmp/gitea-rootfs --no-timestamps --out gitea.cdx.json
```

For the package-database check, count `P:` and `V:` pairs in `/lib/apk/db/installed` and compare
them with the components that carry `sbom-lite:method=package_db`. The scan root can be removed
after the run; nothing in it is modified.

## Limitations

- **Both images are Alpine-based (`apk`).** Debian dpkg is measured separately on amd64 and arm64
  root filesystems in [`pilot-dpkg.md`](pilot-dpkg.md), and RPM on Rocky Linux 9 in
  [`pilot-rpm.md`](pilot-rpm.md).
- Only `linux/amd64` was tested, and only the tags above. Different tags, architectures, or build
  dates can contain different packages.
- The ground truth is the image's own package database. The pilot checks that sbom-lite reads it
  completely, not that the image's packages are trustworthy or correctly signed.
- The inference audit compares against package identity. A library can be named correctly while
  its owning package has a different name or version, so the classification understates useful
  library-level detail.
- A scan of a public image is not a security assessment, and no vulnerability claims are made.
