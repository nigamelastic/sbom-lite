# Field pilot: Rocky Linux 9 sqlite rpmdb

The Alpine pilot ([`pilot-field.md`](pilot-field.md)) and the Debian pilot
([`pilot-dpkg.md`](pilot-dpkg.md)) left RPM unmeasured. This page closes that gap on a real Rocky
Linux 9 container root filesystem, using the rootfs `rpm` binary as independent ground truth.

> **Version note:** the scans used `main` plus T-28 (unreleased at the time of measurement; planned
> for the next minor release). T-28 reads the sqlite rpmdb; text exports are still supported.

## Target

| Item | Value |
|---|---|
| Image | `rockylinux:9` container base |
| Artifact | `Rocky-9-Container-Base.latest.x86_64.tar.xz` |
| Artifact SHA-256 | `ff6bfc89dfbaf123cfcfd063f60ecd6b961d98d60e65e349fd2be44e6249369b` |
| OCI manifest | `sha256:99ce36ba9fd0abe9237a7afe2f7f5f2d9dc2ec400197f568b2848bf183ba616f` |
| Layer | `sha256:a6e1651b435264b3cde088b0ae30b2d73098fbaad50eb3a57468bb48d32c57a7` |
| Rootfs size | 184 MB |
| Packages in `rpmdb.sqlite` | 147 |
| RPM database | SQLite (`var/lib/rpm/rpmdb.sqlite`), RPM 4.16.1.3 |
| Downloaded | 2026-12-14 |

The tarball is an OCI image layout. Extract the single layer to get the root filesystem:

```bash
curl -sL https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-Container-Base.latest.x86_64.tar.xz \
  -o rocky9.tar.xz
mkdir rocky9 && tar -xJf rocky9.tar.xz -C rocky9
mkdir rootfs && tar -xf rocky9/blobs/sha256/a6e1651b435264b3cde088b0ae30b2d73098fbaad50eb3a57468bb48d32c57a7 \
  -C rootfs
```

## Method

1. Build ground truth by running the rootfs `rpm` binary with its own loader and libraries. This is
   a measurement step outside sbom-lite; the scanner itself never executes `rpm`.

   ```bash
   rootfs/lib64/ld-linux-x86-64.so.2 \
     --library-path rootfs/lib64:rootfs/usr/lib64 \
     rootfs/usr/bin/rpm \
     --rcfile "$PWD/rootfs/usr/lib/rpm/rpmrc" \
     --dbpath "$PWD/rootfs/var/lib/rpm" \
     -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n'
   ```

2. Scan offline with `--no-timestamps`:

   ```bash
   sbom-lite scan rootfs --no-timestamps --out rocky9.cdx.json
   ```

3. Compare every `(name, version-release)` pair from `rpm -qa` with the components carrying
   `sbom-lite:method=package_db` and the `pkg:rpm/` purl type.
4. Repeat the scan and compare byte for byte.
5. Run `sbom-lite review` and inspect the inferred layer.

## Results

| Metric | Value |
|---|---:|
| RPM packages in `rpm -qa` | 147 |
| Reported `pkg:rpm` components | 147 |
| Missing / extra / version mismatch | 0 / 0 / 0 |
| Package-database precision / recall | 1.000 / 1.000 |
| RPM components with a licence expression | 144 |
| Licence expressions omitted for length | 3 (`glibc`, `glibc-common`, `glibc-minimal-langpack`) |
| Other `package_db` components | 1 (`libcomps 0.1.18` from a Python `PKG-INFO`) |
| Inferred components | 336 |
| Review queue (`needs_review`) | 336 |
| Components total | 484 |
| Skipped paths | 166 |
| Truncated files | 0 |
| `sbom-lite:scan:complete` | `true` |
| Scan time (best of three) | 4.78 s |
| SBOM size | 392 KiB |
| Repeat scans byte-identical | yes |

The 147 RPM identities are exact. The extra `package_db` component is the Python `libcomps`
metadata under `site-packages`; it is not an RPM database entry and does not affect the comparison.

The 144 licence expressions come from the RPM `LICENSE` header tag. The three glibc packages carry
a 571-character SPDX expression, which is longer than the 256-character `Component.license` field.
They are omitted with a warning instead of being truncated or reported as unlicensed.

## Skips

The unique skipped paths are:

| Reason | Paths |
|---|---:|
| Broken symlinks | 124 |
| Absolute symlinks that point inside the rootfs | 37 |
| Read failed: permission denied | 4 |
| Larger than the 8 MiB cap | 1 |

The absolute-link behaviour is the same limitation measured on Debian: containment resolves the
target against the host, so the link name is not used, but target files are still walked. The
permission-denied paths are mode-000 files in the rootfs, reported rather than silently ignored.
The large file is the cracklib word list at `usr/share/cracklib/pw_dict.pwd` (9.0 MB); it is
skipped by the ordinary read cap.

## Inferred layer

The 336 inferred entries are all at confidence `0.40`–`0.50` and all appear in the review queue.
They are overwhelmingly shared-library filename leads (`libselinux.so.1.6`, `libcrypto.so.3`,
`libstdc++.so.6`, and similar), with a few binary-string leads. Rocky's base image has no Go
binaries, so T-23's `.go.buildinfo` reader is not exercised here.

This is the same conclusion as the Alpine and Debian pilots: the package database is inventory;
the inferred layer is a lead queue. The RPM database gives a much better confirmed layer than
filename inference alone.

## Findings

1. **The sqlite rpmdb is readable without `rpm`.** `rpmdb.sqlite` is SQLite with a `Packages` table
   whose `blob` column is a standard RPM header. 147/147 identities matched `rpm -qa`, including
   epoch-less versions and distribution release suffixes.
2. **Read-only mode leaves the database untouched.** `mode=ro&immutable=1` produced no WAL, SHM, or
   journal files; file sizes and mtimes were unchanged. The scanner never executes the rootfs
   `rpm` binary.
3. **Licences are available from the header tag.** 144/147 were stored; the three omitted
   expressions exceed the model field limit and are reported honestly.
4. **The confirmed layer is architecture-specific.** Library evidence uses `x86_64` paths, but the
   package identities are independent of the host architecture.
5. **Large-file coverage remains separate.** The only file above 8 MiB is a cracklib dictionary,
   not an application binary; T-23 remains measured on the Alpine application pilot.

## Reproduce

```bash
BASE=https://dl.rockylinux.org/pub/rocky/9/images/x86_64
curl -sL "$BASE/Rocky-9-Container-Base.latest.x86_64.tar.xz" -o rocky9.tar.xz
mkdir -p rocky9 rootfs
tar -xJf rocky9.tar.xz -C rocky9
tar -xf rocky9/blobs/sha256/a6e1651b435264b3cde088b0ae30b2d73098fbaad50eb3a57468bb48d32c57a7 -C rootfs
sbom-lite scan rootfs --no-timestamps --out rocky9.cdx.json
```

The artifact checksum is in the target table. Nothing in the rootfs is modified.

## Limitations

- The rootfs is a static container base, not a running system; post-build changes are outside the
  measurement.
- Ground truth is the image's own rpmdb, read by the image's own `rpm`. This checks parser
  completeness and correctness, not signature verification.
- `mode=ro&immutable=1` ignores WAL content. A non-empty `-wal` file produces a warning; live
  databases should be exported or quiesced before scanning.
- Berkeley DB (`Packages`) and NDB (`Packages.db`) formats are not decoded; text exports remain
  the fallback.
- Only `linux/amd64` was measured. An arm64 Rocky rootfs can be read the same way but was not
  scanned here.
- The inferred layer is high-recall, low-precision; it is not inventory.
- A scan of a public image is not a security assessment, and no vulnerability claims are made.
