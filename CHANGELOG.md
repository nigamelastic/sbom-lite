# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Every GitHub Actions workflow step now pins its external action to a full commit SHA, with a
  version comment for Dependabot updates. The PyPI trusted-publishing step is pinned to a commit
  on `release/v1` instead of the moving branch; OIDC trusted publishing is unchanged.
- CI lints all GitHub Actions workflow files with actionlint 1.7.12, installed from a
  checksum-verified release.

### Fixed

- NDB rpm databases (`var/lib/rpm/Packages.db` and `/usr/lib/sysimage/rpm/Packages.db`) are now
  detected and reported as unsupported instead of being silently ignored. A sqlite rpmdb in the
  same tree still takes precedence without an unsupported-format warning.

### Added

- A field pilot on a real Go binary under the 8 MiB cap: `fzf` 0.76.0 reports 9 `golang` components
  (main, stdlib, 7 modules) matching `go version -m`, with byte-offset evidence and no skipped
  paths. See [`docs/pilot-go-small.md`](docs/pilot-go-small.md).
- Expanded the Rocky Linux 9 RPM field pilot to arm64: 147/147 packages match `rpm -qa`, with 144
  licence expressions and deterministic scans; see [`docs/pilot-rpm.md`](docs/pilot-rpm.md).
- A field report on a large non-Go binary: `starship` 1.28.0 (11.6 MiB) is skipped by the read cap
  with zero invented components and no structured package metadata section; see
  [`docs/pilot-large-non-go.md`](docs/pilot-large-non-go.md).
- A Java and .NET field pilot: Apache Commons Lang 3.14.0 JAR yields only a 0.5 filename lead
  (its Maven metadata is ignored); Newtonsoft.Json 13.0.3 yields zero components and no false
  positives. See [`docs/pilot-java-dotnet.md`](docs/pilot-java-dotnet.md).

## [0.8.0] - 2026-12-14

### Added

- RPM 4.16+ sqlite rpmdb support. `var/lib/rpm/rpmdb.sqlite` (and the `/usr/lib/sysimage/rpm`
  location) is read read-only and immutable, with a bounded header prefix per package. The Rocky
  Linux 9 field target reports 147/147 packages matching `rpm -qa`, with 144 licence expressions
  and three over-length expressions omitted with a warning. See [`docs/pilot-rpm.md`](docs/pilot-rpm.md).
- A `package build` CI job builds the sdist and wheel on every pull request, checks metadata with
  `twine`, inspects the contents for caches, virtualenvs, environment files, keys, and scan outputs,
  and smoke-tests the wheel in a clean environment. The checker is in [`tools/check_dist.py`](tools/check_dist.py).

## [0.7.1] - 2026-12-14

### Added

- Repository secret scanning: TruffleHog 3.100.1 runs offline over the checked-out tree and full git
  history in CI, and `tests/test_secret_hygiene.py` guards token formats and personal paths in
  every test job. See [`docs/secret-hygiene.md`](docs/secret-hygiene.md).
- A Debian 12.15 slim field pilot on amd64 and arm64 root filesystems: 88/88 dpkg packages on both
  architectures, with pinned artifact commits, checksums, deterministic scans, and the absolute
  symlink limitation recorded. See [`docs/pilot-dpkg.md`](docs/pilot-dpkg.md).

### Fixed

- `sbom-lite:scan:skipped` and the stderr note count each skipped path once, not once per collector
  walk. On the Gitea and Miniflux field images the counts drop from 240/239 to the true 121/120,
  with no change to components or completeness.

## [0.7.0] - 2026-12-13

### Added

- Go build information is read from the `.go.buildinfo` section of ELF binaries. Application
  binaries above the 8 MiB per-file cap now contribute their main module, Go standard-library
  version, and module graph at confidence `0.8` and `method="inferred"`, with byte-offset
  evidence. Only the small section and bounded ELF headers are read; the rest of the file stays
  skipped. On the Gitea 28.4.0 and Miniflux 2.3.6 field targets the module list matches
  `go version -m` exactly (217/217 and 34/34), without the confirmed package counts changing.

### Changed

- The checked-in Gitea example is regenerated with `v0.7.0`. It now contains the 219 Go
  components read from the application binary and the de-noised inferred layer, for 372
  components in total.

## [0.6.0] - 2026-12-13

### Added

- A checked-in CycloneDX example produced by scanning this repository at `v0.5.0`, with a
  breakdown in [`docs/examples/README.md`](docs/examples/README.md) and a schema test that keeps
  it valid and free of host paths.
- A field pilot on the official Gitea 28.4.0 and Miniflux 2.3.6 container images: exact APK
  inventory (87/87 and 18/18 packages), an audit of every inferred entry, and a checked-in Gitea
  CycloneDX document. See [`docs/pilot-field.md`](docs/pilot-field.md).

### Changed

- Inferred results are quieter and faster: symlinks are no longer inferred separately from their
  targets, and binary strings that look like ELF symbol versions or all-caps protocol tokens are
  ignored. On the Gitea 28.4.0 field target this removed 85 of 151 inferred entries and cut scan
  time from 11.8 s to 1.35 s without changing the 87 confirmed packages.

## [0.5.0] - 2026-12-13

### Added

- Exporter output is validated against the official, vendored CycloneDX 1.5 and SPDX 2.3
  JSON Schemas in CI. Checksums and upstream URLs are recorded in
  `tests/schemas/published/SOURCES.json`, and refreshing them is documented.
- Homebrew collector: reads `Cellar/<name>/<version>/INSTALL_RECEIPT.json` under `/opt/homebrew`,
  `/usr/local/Cellar`, and `/home/linuxbrew/.linuxbrew/Cellar`, and falls back to the directory name
  when the receipt is missing or malformed.
- Nix collector: reads `nix/store/<hash>-<name>-<version>` path names and skips derivations, doc/source
  outputs, and entries with no version.
- `index build` accepts `--max-seconds N` (default 600), reports `seen`/`hashed`/`skipped` progress
  to stderr every 100 candidate files, and exits `4` without writing an output file when the budget
  expires, so a partial index is never mistaken for a complete one.
- End-to-end determinism guards: repeated `scan` and `layers` runs over the committed fixtures and
  the 20-app pilot corpus must be byte-identical with `--no-timestamps`; without it, the timestamp
  is the only field allowed to differ.
- The pilot harness records scan time and fails the suite if the 20-app corpus exceeds a generous
  30-second ceiling, catching order-of-magnitude regressions without measuring on CI noise.
- The read-only guard now also blocks `shutil.copy*`, `shutil.move`, `shutil.rmtree`, and
  `tempfile` creation outside an allowlisted directory. Directory-descriptor-relative writes
  (used by `shutil.rmtree`) are resolved before the allowlist check instead of being blocked
  as an unrelated path.
- Hypothesis fuzzing for the dpkg, apk, rpm, npm, gemspec, Cargo.lock, and go.mod parsers and
  for container layer precedence. Each property runs 50 examples with a 1 s deadline and no
  local example database, so arbitrary input cannot leak an unhandled exception.

### Documentation

- `docs/handoff.md` records the current release state, verification commands, invariants, and
  the next task queue so work can resume without prior context.
- `TASKS.md` marks T-01–T-15 done and adds T-16–T-21 for M6.

## [0.4.0] - 2026-12-10

### Added

- Scan completeness is recorded in exported SBOMs: `sbom-lite:scan:*` metadata properties in
  CycloneDX and a scan-status note in the SPDX document comment.

### Changed

- `diff` and `review` warn when an input SBOM is marked incomplete, because a partial inventory
  can make added or removed components look real or hide components that need review.

### Fixed

- Hitting the 100,000-file cap now marks the scan incomplete and exits `4`, matching the
  documented behaviour; previously it only printed a skip note.

## [0.3.0] - 2026-12-10

### Added

- `--max-seconds N` on `scan` and `layers`, enforcing the documented 10-minute wall-clock
  budget; a timed-out scan reports skipped work, writes partial output, and exits with code `4`.

### Changed

- Documented and ratified the synthetic-index policy (ADR 0005): the repository ships no
  third-party hash data and real indexes are built locally with `index build` and `scan --index`.

## [0.2.1] - 2026-12-09

### Fixed

- Corrected the project URLs published to PyPI; 0.2.0 still referenced the example
  placeholder in `project.urls`.

## [0.2.0] - 2026-12-09

### Added

- `index build --manifest` for explicit file-to-component identities, including path-escape
  and schema validation.
- `scan --index FILE` to use a locally built index instead of the bundled synthetic one.
- `docs/index.md` describing both index-building modes, usage, and licensing rules.

### Distribution

- PyPI trusted publishing through GitHub Actions OIDC; no long-lived token.

## [0.1.0] - 2026-12-08

### Added

- Project scaffolding: Apache-2.0 licence, contribution guide, code of conduct, security policy,
  governance notes, issue and pull request templates, and CI.
- `sbom_lite.safety.read_guard`: a runtime guard that raises on filesystem writes and process
  execution, with an allowlist for the SBOM output file. Enforced in tests.
- `sbom_lite.models`: `Component` and `Evidence` models with confidence bounds, automatic
  `needs_review` flagging below 0.7, and deterministic purl generation.
- `sbom_lite.redact`: redaction of credentials and private keys before anything is stored.
- `sbom_lite.indexer`: loader and lookup for the bundled, versioned, synthetic component index.
- `sbom_lite.identifiers`: SHA-256 index matching, shared-library and archive filename inference,
  and bounded printable-string extraction from binaries. Inferred results stay below 1.0,
  carry evidence offsets, and are queued for review.
- Bundled synthetic index with 20 obviously fake components and provenance notes.
- `sbom_lite.safefs`: bounded reads, root-containment checks, and a deterministic walk that
  skips sockets, devices, FIFOs, and escaping symlinks.
- dpkg, apk, and rpm (text export) collectors with synthetic fixture trees.
- pip, npm, gem, Cargo.lock, `go.mod`, and Go module-cache collectors. Ruby gemspecs and Go cache
  directories are parsed textually and marked `inferred`.
- CycloneDX 1.5 and SPDX 2.3 JSON exporters with deterministic output, confidence/evidence
  properties, and optional timestamps.
- `sbom_lite.collectors.container`: pre-unpacked layer reader with later-layer precedence and
  `.wh.` / opaque whiteout handling; stale components are dropped when their evidence is hidden.
- SBOM diffing for CycloneDX and SPDX files.
- `scan`, `layers`, `review`, `diff`, and `index build` CLI commands with documented exit codes
  and end-to-end tests.
- `sbom_lite.index_build`: deterministic local index construction from versioned artefacts.
- `sbom_lite.pilot`: deterministic 20-app synthetic corpus and precision/recall harness, with
  results recorded in `docs/pilot.md` and a reproducible `tools/run_pilot.py`.
- `docs/safety-review.md` and `docs/limitations.md` describing the safety model and the honest
  limits of the output.

[Unreleased]: https://github.com/nigamelastic/sbom-lite/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/nigamelastic/sbom-lite/releases/tag/v0.8.0
[0.7.1]: https://github.com/nigamelastic/sbom-lite/releases/tag/v0.7.1
[0.7.0]: https://github.com/nigamelastic/sbom-lite/releases/tag/v0.7.0
[0.6.0]: https://github.com/nigamelastic/sbom-lite/releases/tag/v0.6.0
[0.5.0]: https://github.com/nigamelastic/sbom-lite/releases/tag/v0.5.0
[0.4.0]: https://github.com/nigamelastic/sbom-lite/releases/tag/v0.4.0
[0.3.0]: https://github.com/nigamelastic/sbom-lite/releases/tag/v0.3.0
[0.2.1]: https://github.com/nigamelastic/sbom-lite/releases/tag/v0.2.1
[0.2.0]: https://github.com/nigamelastic/sbom-lite/releases/tag/v0.2.0
[0.1.0]: https://github.com/nigamelastic/sbom-lite/releases/tag/v0.1.0
