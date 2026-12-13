# Architecture

The pipeline is: **target tree → collectors → identifiers → component model → exporters/review**.

```text
target tree → collectors → identifiers → Component model → CycloneDX / SPDX / review
                    ▲              ▲
             read-only guard   bundled index
```

Read the full [ARCHITECTURE.md](https://github.com/nigamelastic/sbom-lite/blob/main/ARCHITECTURE.md)
and the [interactive diagram](https://github.com/nigamelastic/sbom-lite/blob/main/docs/architecture.html).

## Collectors

Collectors parse files and databases; they never execute a package manager.

| Source | What is read | Confidence |
|---|---|---|
| dpkg | `var/lib/dpkg/status` deb822 stanzas | 0.9, or 1.0 only when the caller declares it signed |
| RPM text export | `var/lib/rpm/Packages` or `/usr/lib/sysimage/rpm/Packages` as `rpm -qa` output | 0.9 |
| RPM sqlite | `var/lib/rpm/rpmdb.sqlite` or `/usr/lib/sysimage/rpm/rpmdb.sqlite`, read-only and immutable | 0.9 |
| apk | `lib/apk/db/installed` stanzas | 0.9 |
| pip/npm/Cargo | `*.dist-info`, `package.json`, `Cargo.lock` | 0.9 |
| Go modules | `go.mod` require entries; module-cache paths are inferred | 0.9 / 0.6 |
| Ruby gemspecs | narrow regex extraction, never executed | 0.6 inferred |
| Homebrew | `Cellar/<name>/<version>/INSTALL_RECEIPT.json` | 0.9, or 0.8 from the directory name |
| Nix | `nix/store/<hash>-<name>-<version>` paths | 0.8 inferred |
| Container layers | pre-unpacked layers, later-layer precedence, whiteouts | merged |

The sqlite RPM path reads at most 64 KiB of each package header and 10,000 packages. Berkeley DB
and NDB databases are reported as unsupported; a text export remains the fallback.

## Identifiers

- SHA-256 matches against the bundled or local index (`0.95`).
- Go build info from an ELF `.go.buildinfo` section (`0.8` inferred), including binaries above the
  8 MiB cap through a bounded section read (ADR 0006).
- Shared-library and archive filenames (`0.5`) and printable binary strings (`0.4`).
- Symlink paths are not used for inference; the target is walked under its real path.

Evidence is a file path plus a line for text sources or a byte offset for binary sources. The
sqlite RPM reader reports the database path without a line or offset because the record is a row,
not a line.

## Component model and output

- Confidence is bounded 0.0–1.0; anything below 0.7 gets `needs_review=true`.
- Inferred components must carry evidence and a plain-language note.
- CycloneDX 1.5 and SPDX 2.3 output is deterministic with `--no-timestamps`.
- Completeness, skipped paths, truncation, and time budget travel with the document.

## Assurance gates

- Read-only guard: write APIs and subprocess execution are blocked in tests and at runtime.
- TruffleHog secret scan over the current tree and full git history, offline.
- Package build: build wheel/sdist, `twine check`, inspect contents, smoke-scan in a clean venv.
- Published-schema validation, determinism checks, Hypothesis fuzzing, and a required CI matrix.

Key decisions are recorded in [ADRs](https://github.com/nigamelastic/sbom-lite/tree/main/docs/adr).
