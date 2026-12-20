# Field pilot: Rocky Linux 9 sqlite rpmdb on amd64 and arm64

The Alpine pilot ([`pilot-field.md`](pilot-field.md)) and the Debian pilot
([`pilot-dpkg.md`](pilot-dpkg.md)) left RPM unmeasured. This page closes that gap on real Rocky
Linux 9 container root filesystems for `amd64` and `arm64`, using the rootfs `rpm` binary as
independent ground truth. The arm64 tree is read as data on an x86_64 host; no arm64 binary is
executed.

> **Version note:** the scans used `v0.8.0`, which includes T-28. Text exports remain supported.

## Targets

| Item | amd64 | arm64 |
|---|---|---|
| Image | `rockylinux:9` container base | `rockylinux:9` container base |
| Artifact | `Rocky-9-Container-Base.latest.x86_64.tar.xz` | `Rocky-9-Container-Base.latest.aarch64.tar.xz` |
| Artifact SHA-256 | `ff6bfc89dfbaf123cfcfd063f60ecd6b961d98d60e65e349fd2be44e6249369b` | `db077e440c8808e4f94a500d96490758c0112fb79eec53f17f1669e61a38a1b2` |
| OCI manifest | `sha256:99ce36ba9fd0abe9237a7afe2f7f5f2d9dc2ec400197f568b2848bf183ba616f` | `sha256:e465af8e22d33db47bb0fa3978b45bf626620521fa876dfcf45550c9315fbc9e` |
| Layer | `sha256:a6e1651b435264b3cde088b0ae30b2d73098fbaad50eb3a57468bb48d32c57a7` | `sha256:f48c8872862aa9859ad290129f4e91cda64b9a6293424e7a82668f90380c5748` |
| Rootfs size | 184 MB | 199 MB |
| Packages in `rpmdb.sqlite` | 147 | 147 |
| Package architectures | 126 x86_64, 20 noarch, 1 `(none)` | 126 aarch64, 20 noarch, 1 `(none)` |
| RPM database | SQLite (`var/lib/rpm/rpmdb.sqlite`), RPM 4.16.1.3-43.el9_9 | same |
| Downloaded | 2026-12-14 | 2026-12-14 |

Both tarballs are OCI image layouts. Extract the single layer to get the root filesystem:

```bash
# amd64
curl -sL https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-Container-Base.latest.x86_64.tar.xz \
  -o rocky9-amd64.tar.xz
mkdir rocky9-amd64 && tar -xJf rocky9-amd64.tar.xz -C rocky9-amd64
mkdir rootfs-amd64 && tar -xf rocky9-amd64/blobs/sha256/a6e1651b435264b3cde088b0ae30b2d73098fbaad50eb3a57468bb48d32c57a7 \
  -C rootfs-amd64

# arm64
curl -sL https://dl.rockylinux.org/pub/rocky/9/images/aarch64/Rocky-9-Container-Base.latest.aarch64.tar.xz \
  -o rocky9-arm64.tar.xz
mkdir rocky9-arm64 && tar -xJf rocky9-arm64.tar.xz -C rocky9-arm64
mkdir rootfs-arm64 && tar -xf rocky9-arm64/blobs/sha256/f48c8872862aa9859ad290129f4e91cda64b9a6293424e7a82668f90380c5748 \
  -C rootfs-arm64
```

## Method

1. Build ground truth by running the **amd64** rootfs `rpm` binary with its own loader and libraries.
   For the arm64 tree, the same measurement helper reads the arm64 `--dbpath`; the rpmdb format is
   architecture-independent, and this is a measurement step outside sbom-lite. The scanner itself
   never executes `rpm`.

   ```bash
   x86root=rootfs-amd64
   "$x86root/lib64/ld-linux-x86-64.so.2" \
     --library-path "$x86root/lib64:$x86root/usr/lib64" \
     "$x86root/usr/bin/rpm" \
     --rcfile "$PWD/$x86root/usr/lib/rpm/rpmrc" \
     --dbpath "$PWD/rootfs-arm64/var/lib/rpm" \
     -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n'
   ```

2. Scan each tree offline with `--no-timestamps`:

   ```bash
   sbom-lite scan rootfs-amd64 --no-timestamps --out rocky9-amd64.cdx.json
   sbom-lite scan rootfs-arm64 --no-timestamps --out rocky9-arm64.cdx.json
   ```

3. Compare every `(name, version-release)` pair from `rpm -qa` with the components carrying
   `sbom-lite:method=package_db` and the `pkg:rpm/` purl type.
4. Repeat each scan and compare byte for byte.
5. Run `sbom-lite review` and inspect the inferred layer.

## Results

| Metric | amd64 | arm64 |
|---|---:|---:|
| RPM packages in `rpm -qa` | 147 | 147 |
| Reported `pkg:rpm` components | 147 | 147 |
| Missing / extra / version mismatch | 0 / 0 / 0 | 0 / 0 / 0 |
| Package-database precision / recall | 1.000 / 1.000 | 1.000 / 1.000 |
| RPM components with a licence expression | 144 | 144 |
| Licence expressions omitted for length | 3 | 3 |
| Other `package_db` components | 1 (`libcomps 0.1.18` from a Python `PKG-INFO`) | 1 (`libcomps 0.1.18`) |
| Inferred components | 336 | 334 |
| Review queue (`needs_review`) | 336 | 334 |
| Components total | 484 | 482 |
| Skipped paths | 166 | 88 |
| Truncated files | 0 | 0 |
| `sbom-lite:scan:complete` | `true` | `true` |
| Scan time (best of three) | 4.78 s | 5.36 s |
| SBOM size | 392 KiB | 390 KiB |
| Repeat scans byte-identical | yes | yes |

The 147 RPM identities are exact on both architectures. The extra `package_db` component is the
Python `libcomps` metadata under `site-packages`; it is not an RPM database entry and does not
affect the comparison.

The 144 licence expressions come from the RPM `LICENSE` header tag. The three glibc packages carry
a 571-character SPDX expression, which is longer than the 256-character `Component.license` field.
They are omitted with a warning instead of being truncated or reported as unlicensed.

## Skips

| Reason | amd64 | arm64 |
|---|---:|---:|
| Broken symlinks | 124 | 46 |
| Absolute symlinks that point inside the rootfs | 37 | 37 |
| Read failed: permission denied | 4 | 4 |
| Larger than the 8 MiB cap | 1 | 1 |
| **Total** | **166** | **88** |

The absolute-link behaviour is the same limitation measured on Debian: containment resolves the
target against the host, so the link name is not used, but target files are still walked. The
permission-denied paths are mode-000 files in the rootfs, reported rather than silently ignored.
The large file is the cracklib word list at `usr/share/cracklib/pw_dict.pwd` (9.0 MB); it is
skipped by the ordinary read cap.

## Inferred layer

The 336 amd64 and 334 arm64 inferred entries are all at confidence `0.40`–`0.50` and all appear in
the review queue. They are overwhelmingly shared-library filename leads (`libselinux.so.1.6`,
`libcrypto.so.3`, `libstdc++.so.6`, and similar), with a few binary-string leads. Rocky's base image
has no Go binaries, so T-23's `.go.buildinfo` reader is not exercised here.

This is the same conclusion as the Alpine and Debian pilots: the package database is inventory;
the inferred layer is a lead queue. The RPM database gives a much better confirmed layer than
filename inference alone.

## Findings

1. **The sqlite rpmdb is readable without `rpm`.** `rpmdb.sqlite` is SQLite with a `Packages` table
   whose `blob` column is a standard RPM header. 147/147 identities matched `rpm -qa` on both
   architectures, including epoch-less versions and distribution release suffixes.
2. **Read-only mode leaves the database untouched.** `mode=ro&immutable=1` produced no WAL, SHM, or
   journal files; file sizes and mtimes were unchanged. The scanner never executes the rootfs
   `rpm` binary.
3. **Licences are available from the header tag.** 144/147 were stored on both architectures; the
   three omitted expressions exceed the model field limit and are reported honestly.
4. **Architecture does not change identity extraction.** The same parser and bounds work on
   `x86_64` and `aarch64` rpmdbs; only the library evidence paths and inferred lead count differ.
5. **Large-file coverage remains separate.** The only file above 8 MiB is a cracklib dictionary,
   not an application binary; T-23 remains measured on the Alpine application pilot.

## Reproduce

```bash
BASE=https://dl.rockylinux.org/pub/rocky/9/images
curl -sL "$BASE/x86_64/Rocky-9-Container-Base.latest.x86_64.tar.xz" -o rocky9-amd64.tar.xz
curl -sL "$BASE/aarch64/Rocky-9-Container-Base.latest.aarch64.tar.xz" -o rocky9-arm64.tar.xz
mkdir -p rocky9-amd64 rootfs-amd64 rocky9-arm64 rootfs-arm64
tar -xJf rocky9-amd64.tar.xz -C rocky9-amd64
tar -xJf rocky9-arm64.tar.xz -C rocky9-arm64
tar -xf rocky9-amd64/blobs/sha256/a6e1651b435264b3cde088b0ae30b2d73098fbaad50eb3a57468bb48d32c57a7 -C rootfs-amd64
tar -xf rocky9-arm64/blobs/sha256/f48c8872862aa9859ad290129f4e91cda64b9a6293424e7a82668f90380c5748 -C rootfs-arm64
sbom-lite scan rootfs-amd64 --no-timestamps --out rocky9-amd64.cdx.json
sbom-lite scan rootfs-arm64 --no-timestamps --out rocky9-arm64.cdx.json
```

The artifact checksums are in the target table. Nothing in either rootfs is modified.

## Limitations

- The rootfs trees are static container bases, not running systems; post-build changes are outside
  the measurement.
- Ground truth is each image's own rpmdb, read by the rootfs `rpm`. This checks parser completeness
  and correctness, not signature verification.
- The arm64 tree was scanned on an x86_64 host and its rpmdb was read by the amd64 measurement
  helper. That is representative for file parsing but is not a test on arm64 hardware.
- `mode=ro&immutable=1` ignores WAL content. A non-empty `-wal` file produces a warning; live
  databases should be exported or quiesced before scanning.
- Berkeley DB (`Packages`) and NDB (`Packages.db`) formats are not decoded; they are reported as
  skipped, and text exports remain the fallback.
- The inferred layer is high-recall, low-precision; it is not inventory.
- A scan of a public image is not a security assessment, and no vulnerability claims are made.
