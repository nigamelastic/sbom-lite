# Field pilot: Debian rootfs on amd64 and arm64

The [synthetic pilot](pilot.md) measures regression against generated fixtures, and
[`pilot-field.md`](pilot-field.md) covers two real Alpine application images. This page adds the
missing package-manager and architecture dimension: Debian 12.15 (bookworm) slim root filesystems
for `amd64` and `arm64`, scanned offline with no source, build file, or existing SBOM.

Both scans were performed on an `x86_64` host. The arm64 tree is read as data; no arm64 binary is
executed.

> **Version note:** the scans used `main` at `72c6628`, which is `v0.7.0` plus the T-24 skip-count
> fix. T-24 changes the skip count from per-walk events to unique paths.

## Targets

The rootfs tarballs are the official debuerreotype builds used by the Debian Docker images. They
were downloaded on 2026-12-14 from the artifact repository branches below and pinned by commit.

| Target | Packages | Arch-specific | Rootfs size | Artifact commit | `rootfs.tar.gz` SHA-256 |
|---|---:|---:|---:|---|---|
| Debian 12.15 slim, `amd64` | 88 | 78 `amd64` + 10 `all` | 80 MB | `865e49bb5782df1fa4b4c4d8d474e3583b67bfda` | `b1dd3d113aab1041fd80cc61d9db7ffbc058f756bf46fc149a0d9aa8b85935f4` |
| Debian 12.15 slim, `arm64` | 88 | 78 `arm64` + 10 `all` | 101 MB | `657d5664bd8e7d6833fa48225b8110774cc17666` | `7f1aa0b5c351d0542b2066749ed47608e5873bcdd1fd14f4df6f0a05cac02f8e` |

Both were built by debuerreotype `0.17` from Debian `12.15`. The tarball paths are:

```text
bookworm/slim/oci/blobs/rootfs.tar.gz
```

The `dpkg` architecture file reports `amd64` and `arm64` respectively, so the trees are not
mislabeled.

## Method

1. Download the pinned tarball, verify its SHA-256, and extract it into a fresh directory.
2. Scan offline with `--no-timestamps`:

   ```bash
   sbom-lite scan rootfs --no-timestamps --out debian.cdx.json
   ```

3. Build ground truth independently: parse `/var/lib/dpkg/status`, keep stanzas whose
   `Status` is `install ok installed`, and compare the set of `(Package, Version)` pairs with the
   components carrying `sbom-lite:method=package_db`.
4. Re-run each scan and compare the documents byte for byte.
5. Run `sbom-lite review` on the result to count the lead queue.

No network, index, or timestamp is used by the scan itself.

## Results

| Metric | amd64 | arm64 |
|---|---:|---:|
| Installed packages in `status` | 88 | 88 |
| Reported `package_db` components | 88 | 88 |
| Missing / extra / version mismatch | 0 / 0 / 0 | 0 / 0 / 0 |
| Package-database precision / recall | 1.000 / 1.000 | 1.000 / 1.000 |
| Inferred components | 68 | 67 |
| Review queue (`needs_review`) | 68 | 67 |
| Components total | 156 | 155 |
| Skipped paths | 35 | 34 |
| Truncated files | 0 | 0 |
| `sbom-lite:scan:complete` | `true` | `true` |
| Scan time (best of three) | 2.09 s | 2.30 s |
| SBOM size | 113 KiB | 112 KiB |
| Repeat scans byte-identical | yes | yes |

The confirmed layer is exact on both architectures: every installed package appears once, with the
version from the package database, and there are no extra package-database entries. The inferred
layer differs by one entry between the two architectures; the confirmed package set is identical.

## What the inferred layer looks like

The 68 amd64 and 67 arm64 inferred entries are the usual filename and binary-string leads at
confidence `0.40` or `0.50`, and all are in the review queue. Typical examples:

- `acl 1.1.2301` from `usr/lib/x86_64-linux-gnu/libacl.so.1.1.2301` (amd64) and the equivalent
  `aarch64-linux-gnu` path on arm64.
- `Bash 5.2.15` from a version string in `usr/bin/bash`, at confidence `0.40`.
- `anl 1`, `crypt 1.1.0`, and `bz2 1.0.4` from shared-library filenames.

These are leads, not inventory. The Debian slim images contain no Go binaries, so T-23's
`.go.buildinfo` reader is not exercised here; that path is measured on the Gitea and Miniflux
application images.

## Skips

T-24 makes the skip count per path. Both trees report 35 and 34 skipped paths, all of the form
`symlink escapes scan root`: absolute symlinks that point inside the rootfs, such as:

```text
etc/localtime       -> /usr/share/zoneinfo/Etc/UTC
etc/rmt             -> /usr/sbin/rmt
etc/alternatives/awk -> /usr/bin/mawk
```

The containment check resolves absolute targets against the host, so it cannot distinguish an
intended in-root target from a host escape. The target files are still walked under their real
paths, so no package or target file is lost; what is lost is the ability to use the symlink name as
evidence. This is recorded in [`limitations.md`](limitations.md). Re-rooting absolute symlinks
inside the scan root is a candidate for a future task, with its own safety review.

## Findings

1. **The dpkg collector is exact on a real Debian tree.** 88/88 `(name, version)` pairs on both
   architectures, with no extras and no version mismatches. This is parser correctness against the
   database the rootfs ships, not signature verification.
2. **Architecture is not a barrier.** The same code, run on an `x86_64` host, reads an arm64 rootfs
   correctly because it only reads files. No target binary is executed.
3. **The inferred layer is stable across architectures.** Library leads differ only by the
   multiarch path (`x86_64-linux-gnu` versus `aarch64-linux-gnu`) and stay at `0.4`–`0.5`.
4. **Absolute internal symlinks are conservatively skipped.** The count is now honest (T-24), and
   the skip reason is explicit; the targets remain in the scan.
5. **The slim base does not exercise large-binary coverage.** It has no file above 8 MiB, so T-23
   remains measured by the application pilot rather than this one.

## Reproduce

```bash
BASE=https://raw.githubusercontent.com/debuerreotype/docker-debian-artifacts
mkdir -p /tmp/debian-amd64 && \
  curl -sL "$BASE/865e49bb5782df1fa4b4c4d8d474e3583b67bfda/bookworm/slim/oci/blobs/rootfs.tar.gz" \
  | tar -xz -C /tmp/debian-amd64
sbom-lite scan /tmp/debian-amd64 --no-timestamps --out debian-amd64.cdx.json

mkdir -p /tmp/debian-arm64 && \
  curl -sL "$BASE/657d5664bd8e7d6833fa48225b8110774cc17666/bookworm/slim/oci/blobs/rootfs.tar.gz" \
  | tar -xz -C /tmp/debian-arm64
sbom-lite scan /tmp/debian-arm64 --no-timestamps --out debian-arm64.cdx.json
```

The tarball checksums are in the target table. Nothing in either rootfs is modified.

## Limitations

- These are static rootfs tarballs, not running systems. Files created or modified after image
  build are outside the measurement.
- Ground truth is the image's own dpkg database. The scan checks that sbom-lite reads it completely;
  it does not prove that the packages are trustworthy or correctly signed.
- Debian dpkg is measured here; RPM is measured separately on Rocky Linux 9 in
  [`pilot-rpm.md`](pilot-rpm.md).
- The arm64 tree is scanned on an x86_64 host. That is representative for file parsing, but it is
  not a test on arm64 hardware.
- Absolute symlinks inside the rootfs are skipped conservatively, as described above.
- A scan of a public rootfs is not a security assessment, and no vulnerability claims are made.
