# Field pilots

The synthetic corpus measures regression. The field pilots measure the tool on real trees with no
source code, build file, or existing SBOM. Every scan is offline, read-only, and repeated with
`--no-timestamps` to prove determinism.

| Pilot | Target | Package inventory | Components | Inferred | Scan time | Full report |
|---|---|---|---:|---:|---:|---|
| Synthetic | 20 generated apps | 220/220 identities | 220 | — | 0.06 s | [pilot.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/pilot.md) |
| Alpine app | Gitea 28.4.0 | 87/87 APK | 372 | 285 | 1.50 s | [pilot-field.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/pilot-field.md) |
| Alpine app | Miniflux 2.3.6 | 18/18 APK | 59 | 41 | 0.54 s | [pilot-field.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/pilot-field.md) |
| Debian | 12.15 slim, amd64 | 88/88 dpkg | 156 | 68 | 2.09 s | [pilot-dpkg.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/pilot-dpkg.md) |
| Debian | 12.15 slim, arm64 | 88/88 dpkg | 155 | 67 | 2.30 s | [pilot-dpkg.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/pilot-dpkg.md) |
| Rocky | Linux 9 container base | 147/147 rpm | 484 | 336 | 4.78 s | [pilot-rpm.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/pilot-rpm.md) |
| Rocky arm64 | Linux 9 container base | 147/147 rpm | 482 | 334 | 5.36 s | [pilot-rpm.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/pilot-rpm.md) |
| Go binary | fzf 0.76.0 (5.4 MiB) | 9/9 Go identities | 9 | 9 | 0.28 s | [pilot-go-small.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/pilot-go-small.md) |
| Large non-Go | starship 1.28.0 (11.6 MiB) | skipped by read cap | 0 | 0 | 0.20 s | [pilot-large-non-go.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/pilot-large-non-go.md) |
| Java JAR | commons-lang3 3.14.0 | heuristic filename lead | 1 | 1 | 0.21 s | [pilot-java-dotnet.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/pilot-java-dotnet.md) |
| .NET package | Newtonsoft.Json 13.0.3 | no parser; 0 components | 0 | 0 | 0.47 s | [pilot-java-dotnet.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/pilot-java-dotnet.md) |

“Inferred” counts every `method="inferred"` component, including Go build-info modules at `0.8`.
“Components” includes confirmed and inferred identities. The package-inventory column compares
`(name, version)` pairs against the image's own package database; it is parser correctness, not
signature verification.

## Gitea and Miniflux (Alpine)

- Gitea 28.4.0, 180 MB rootfs, 87 APK packages, 372 components.
- Miniflux 2.3.6, 36 MB rootfs, 18 APK packages, 59 components.
- T-22 removed symlink and symbol-shaped inference noise: Gitea went from 151 to 66 low-confidence
  leads and from 11.8 s to 1.35 s.
- T-23 read the Go module graph from the 115 MB and 26 MB application binaries without raising the
  8 MiB cap. The 217/217 and 34/34 module pairs match `go version -m`; the Go components are
  `inferred` at `0.8`, so the review queue stayed at 66 and 5.

## Debian (dpkg, two architectures)

- Debian 12.15 slim rootfs from the official debuerreotype artifacts.
- amd64 and arm64, both 88/88 packages, 10 architecture-independent packages in each.
- Exact `(name, version)` sets: no missing, extra, or version-mismatched entries.
- 35/34 skipped paths, all internal absolute symlinks treated conservatively; target files are
  still walked.
- The arm64 tree was scanned on an x86_64 host; no target binary was executed.

## Rocky Linux 9 (sqlite rpmdb, amd64 and arm64)

- 147 packages in `var/lib/rpm/rpmdb.sqlite` on both architectures; independent ground truth from
  the rootfs `rpm -qa`.
- 147/147 RPM identities on each, plus one Python `libcomps` egg-info from site-packages.
- 144/147 RPM licence expressions stored on each; three glibc expressions exceed the
  256-character field and are omitted with a warning.
- `mode=ro&immutable=1` left the database directory unchanged: no WAL, SHM, journal, or mtime
  changes.
- amd64: 484 components, 336 inferred, 166 skipped, 4.78 s. arm64: 482 components, 334 inferred,
  88 skipped, 5.36 s (read as data on an x86_64 host; no arm64 binary executed).
- Skips: broken symlinks, internal absolute symlinks, permission-denied files, and one 9 MB
  cracklib dictionary above the read cap.

## fzf 0.76.0 (Go binary under the cap)

- 5.4 MiB static Go binary from a public GitHub release, asset and binary hashes recorded.
- 9 `golang` components: main module, standard library, and 7 dependencies, all `inferred` at 0.8.
- Exact parity with `go version -m`; evidence offsets point at the `go1.27.5`, `mod\t`, and
  `dep\t` lines in the binary.
- No skipped paths, 0.28 s scan, 8.3 KiB SBOM, byte-identical repeats. The review queue is empty
  because 0.8 is above the 0.7 threshold; the components are still `inferred`, not package facts.

## starship 1.28.0 (large non-Go binary)

- 11.6 MiB static-pie Rust binary above the 8 MiB cap, asset and binary hashes recorded.
- Reported as one skipped path with the read-cap reason; 0 components, complete, deterministic.
- No `.note.package`, Go build-info magic, or other structured package metadata section; `.comment`
  contains only the compiler string and is not a component identity.
- Confirms the non-Go large-binary gap is honest and needs a format-specific M7 design, not a
  larger blanket read cap.

## Java JAR and .NET package

- Apache Commons Lang 3.14.0 JAR: one `commons-lang3 3.14.0` generic inferred lead at 0.5 from its
  versioned filename. The embedded `pom.properties` (`groupId`, `artifactId`, `version`) and
  manifest are not read. The same JAR renamed without a version yields zero components.
- Newtonsoft.Json 13.0.3 NuGet package tree: zero components, zero skipped, complete. The `.nuspec`
  (id/version/MIT/dependencies) and DLL files are ignored; no false positives.
- Future archive support needs a bounded ZIP reader (central directory + tiny metadata allowlist),
  no extraction to disk, and it is a new collector family requiring an RFC.

## What the pilots establish

1. **The package databases are read exactly** on APK, dpkg, and RPM, including multi-architecture
   dpkg and the RPM 4.16+ sqlite format.
2. **The inferred layer is a lead queue.** It is high-recall and low-precision; `review` exists for
   it, and the review threshold is deliberate.
3. **Structured metadata beats string guessing.** Go build info and sqlite RPM headers produce
   high-confidence inferred components with exact identities.
4. **Large application binaries need targeted reads.** The 8 MiB cap is intact; `.go.buildinfo` is
   the one targeted exception, with its own bounds and ADR.

## Limitations

- The package database is ground truth. The pilots check parser completeness and correctness, not
  that packages are trustworthy or correctly signed.
- Images are public container bases, not running systems. Post-build changes are outside the
  measurement.
- Alpine, Debian, Rocky amd64/arm64, one small Go binary, and one Java/.NET sample are covered;
  other distributions, other Go build modes, and other Java/.NET layouts remain unmeasured.
- Absolute symlinks inside a scanned rootfs are still treated as host escapes; their targets are
  walked, but the link name is not used as evidence.
- Non-Go large binaries remain skipped, and the RPM Berkeley DB/NDB formats are not decoded.
- The inferred layer is not inventory, and a scan is not a security assessment.
