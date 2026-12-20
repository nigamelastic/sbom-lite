# Limitations

sbom-lite is an **inventory aid**, not a certified SBOM and not a compliance certificate. Read
this before you put its output in front of an auditor, a customer, or an incident responder.

---

## What the output means

- A component listed with confidence 1.0 came from a package database the caller declared signed.
  sbom-lite does not verify signatures.
- A confidence of 0.9 usually means "a package manager says this is installed". It is strong
  evidence, not proof that the files are still on disk or unmodified.
- A confidence of 0.95 means a file's SHA-256 matched an entry in the bundled index. The index is
  synthetic and must be replaced for real use; matching a synthetic hash proves nothing about a
  real system.
- Anything with `method="inferred"` is a guess from a string, a filename, or a partial match. It
  can be wrong in both directions: it can miss a component, and it can invent one that is not
  there. `review` exists for exactly this reason.

No output from this tool should be described as complete, certified, authoritative, or
vulnerability-free.

---

## Detection gaps

- **Hash matching requires a local index.** The bundled index is synthetic, and repository policy
  does not ship third-party hash data. Build one with `index build --manifest` and pass it with
  `scan --index`; see `docs/index.md` and ADR 0005.
- **No source, no lockfile, no package database** means detection relies on heuristics, which have
  the lowest confidence and the highest error rate.
- **Statically linked libraries** can be invisible unless a version string survived in the binary.
- **Go build info is unsigned metadata.** For a Go ELF binary, sbom-lite reads the small
  `.go.buildinfo` section and reports the main module, the Go standard-library version, and the
  module graph at confidence `0.8` with `method="inferred"`. Pre-1.18 pointer-format blobs are not
  parsed, a binary whose section headers were removed is not covered, and a module replaced by a
  local directory is dropped because the version that was actually built is unknown.
- **Stripped binaries** may contain no usable strings.
- **Minified or bundled JavaScript** rarely preserves package names and versions.
- **No Java/JVM or .NET/C# collectors.** JAR manifests, Maven/Gradle metadata, NuGet packages,
  `.deps.json`, and assembly metadata are not parsed. A versioned `name-1.2.3.jar` filename or a
  printable string can still become a low-confidence heuristic lead, and a local hash index can
  identify an exact file hash. PHP/Composer, Swift/CocoaPods, Dart, and Elixir are also not
  collected. See [`pilot-java-dotnet.md`](pilot-java-dotnet.md) for the measured behavior.
- **Renamed or vendored code** loses its provenance.
- **Symlinks are not used for inference.** The target is read under its real path, so a version
  that exists only in a symlink's name is not reported. Symlinks that escape the scan root are
  skipped entirely. In a container or rootfs tree, an absolute link such as
  `/etc/alternatives/awk -> /usr/bin/mawk` is treated as escaping because the host would resolve it
  outside the tree; the target is still walked, but the link name is not used as evidence.
- **Binary-string inference ignores some names.** All-caps candidates and names containing
  underscores are rejected as likely ELF symbol versions or protocol tokens, so an all-caps
  product banner can be missed along with the false positives it avoids.
- **Binary package databases.** The sqlite rpmdb (`var/lib/rpm/rpmdb.sqlite`, RPM 4.16+) is read
  read-only and immutable, with at most 64 KiB of each package header and 10,000 packages per scan.
  Berkeley DB (`Packages`) and NDB (`Packages.db`) formats are not decoded; they are detected and
  reported as skipped, so supply a text export instead. A binary file is never misread as text.
- **Homebrew receipts are unsigned.** A readable `INSTALL_RECEIPT.json` gives confidence `0.9`,
  not `1.0`. A missing or malformed receipt falls back to the Cellar directory name at
  confidence `0.8` and is marked `inferred`.
- **Nix store paths are names, not a database.** A path can identify a package and version,
  but outputs such as `-doc` and `-source`, derivations, and paths without a version are
  skipped. Nix profiles and the store database are not decoded.
- **Ruby gemspecs** are Ruby code. sbom-lite extracts simple assignments with a regular
  expression and does not execute them. Unusual gemspecs may be missed.
- **Go module cache** paths are decoded from the module cache naming scheme; the cache must be
  present on disk.
- **Container images** are read only after the user has unpacked the layers. sbom-lite does not
  pull images and does not call Docker, Podman, `crane`, or `skopeo`.
- **Licences** are reported only when the package metadata contains them. RPM headers carry a
  `LICENSE` tag, which is used when the expression fits the 256-character component field. Debian,
  for example, keeps licence text in `/usr/share/doc/<pkg>/copyright`, which is not parsed yet.
  Missing licence means "not found", not "no licence".

---

## Resource-limit gaps

- Files larger than 8 MiB are read only up to the cap, except for the bounded `.go.buildinfo`
  section of a Go ELF binary. Evidence elsewhere in a large file is missed, and the file is
  reported as skipped with a reason that records whether the build-info section was read.
- The sqlite rpmdb is opened with `mode=ro&immutable=1`. A non-empty `-wal` file is reported as a
  warning because immutable mode may not see recent transactions.
- Scans stop at 100,000 files by default and at 10 minutes by default. A scan that hits either
  limit is incomplete and says so. Lower the time budget with `--max-seconds N`; a timed-out
  scan writes partial output, records `sbom-lite:scan:complete=false`, and exits with code `4`.
  A timed-out scan is not reproducible byte for byte because the stopping point depends on
  machine speed.
- Sockets, devices, FIFOs, and symlinks that escape the scan root are skipped.

---

## Correctness and safety boundaries

- sbom-lite does **not** modify, install, patch, or remove anything. It also cannot fix a system.
- It does **not** check for vulnerabilities, score risk, or tell you whether a component is
  affected by a CVE. Join its output with a vulnerability database elsewhere.
- It does **not** verify package signatures, checksums against upstream sources, or file integrity.
- It does **not** prove that the scanned tree is the tree that is running.
- It does **not** upload anything and has no telemetry.
- Redaction catches common credential shapes. It cannot catch a secret that looks like ordinary
  text, and it cannot protect data you paste into an issue or a pull request.

---

## Determinism

Output is deterministic for the same input tree and the same tool version, apart from optional
timestamps. Ordering of filesystems is not guaranteed by the operating system, so sbom-lite sorts
everything it collects. If you see two different outputs from the same tree, treat it as a bug and
report it.

---

## Maturity

The project is pre-1.0. Schemas, CLI flags, and the index format may change between minor
versions. The CycloneDX and SPDX exporters target published 1.5 and 2.3 schemas respectively,
and the test suite validates real output against the official schemas vendored under
`tests/schemas/published/`. A future schema version will be added as a new format value rather
than silently changing output.
