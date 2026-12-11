# Architecture

This document explains how `sbom-lite` is put together, why the read-only guarantee is enforced
at runtime, and where to add a new collector or exporter. It is a map for contributors, not a
substitute for [`SPEC.md`](SPEC.md) or [`docs/safety-review.md`](docs/safety-review.md).

---

## 1. Constraints that shape the design

| Constraint | Consequence |
|---|---|
| The target must never be modified | Reads go through `safefs`; writes are blocked by `ReadOnlyGuard` |
| Output must be honest | The component model rejects inferred results at confidence `1.0` |
| No network by default | Collectors parse files; there is no HTTP client in the package |
| No package-manager execution | Every ecosystem parser is file-format based |
| Bounded work | 8 MiB per file, 100,000 files, 10-minute deadline, explicit skip reporting |
| Deterministic output | Every collection is sorted before serialisation; timestamps are optional |

---

## 2. System context

```text
                    ┌──────────────────────────────┐
                    │        Target tree           │
                    │  package DBs, manifests,     │
                    │  binaries, container layers  │
                    └──────────────┬───────────────┘
                                   │ read-only, bounded
                    ┌──────────────▼───────────────┐
                    │        collectors/           │
                    │ linux, native, languages,    │
                    │ container                    │
                    └──────────────┬───────────────┘
                                   │ observations
                    ┌──────────────▼───────────────┐
                    │       identifiers/           │
                    │  hash index, heuristics      │
                    └──────────────┬───────────────┘
                                   │ candidate components
                    ┌──────────────▼───────────────┐
                    │          models.py           │
                    │  confidence, method,         │
                    │  evidence, needs_review      │
                    └───────┬──────────────┬───────┘
                            │              │
                 ┌──────────▼───┐   ┌──────▼────────┐
                 │  exporters/  │   │   review.py   │
                 │ CycloneDX    │   │ plain-language│
                 │ SPDX, diff   │   │ review queue  │
                 └──────────────┘   └───────────────┘
```

The diagram above is also available as a rendered SVG in
[`docs/architecture.svg`](docs/architecture.svg) and as an interactive HTML page in
[`docs/architecture.html`](docs/architecture.html).

---

## 3. Module map

| Module | Responsibility | May write? |
|---|---|---|
| `sbom_lite.cli` | Argument parsing, guard installation, exit codes | Only through the allowlisted output path |
| `sbom_lite.collectors.linux` | dpkg, apk, and RPM text-export parsing | No |
| `sbom_lite.collectors.native` | Homebrew Cellar receipts and Nix store path names | No |
| `sbom_lite.collectors.languages` | pip, npm, gem, Cargo.lock, Go metadata | No |
| `sbom_lite.collectors.container` | Pre-unpacked OCI layers with whiteout precedence | No |
| `sbom_lite.identifiers` | Hash matching plus filename and binary-string heuristics | No |
| `sbom_lite.models` | `Component`, `Evidence`, confidence rules, purl builder | No |
| `sbom_lite.safefs` | Bounded reads, containment checks, deterministic walk | No |
| `sbom_lite.redact` | Credential redaction | No |
| `sbom_lite.indexer` | Index load and lookup | No |
| `sbom_lite.index_build` | Hash versioned artefacts into a local index | Only through the CLI output allowlist |
| `sbom_lite.exporters.cyclonedx` | CycloneDX 1.5 serialisation | No |
| `sbom_lite.exporters.spdx` | SPDX 2.3 serialisation | No |
| `sbom_lite.exporters.diff` | Read back and compare two SBOMs | No |
| `sbom_lite.review` | Explain flagged components | No |
| `sbom_lite.pilot` | Synthetic corpus and precision/recall harness (development only) | Only to the corpus destination |
| `sbom_lite.safety.read_guard` | Patch write APIs and process spawning at runtime | No |

---

## 4. Data flow

### 4.1 Collect

Collectors read one source each. They do not decide that two observations are the same component,
and they never invent a version. Missing metadata is reported as a warning or omitted, never
guessed.

- Linux databases are parsed from their documented text formats.
- npm and pip metadata are parsed as JSON and RFC-822 headers.
- `Cargo.lock` is parsed with `tomllib`.
- Ruby gemspecs are parsed with a narrow regular expression and marked `inferred`; Ruby is never
  executed.
- A binary RPM database is detected by NUL bytes and skipped with an explanation.
- Homebrew is read from `Cellar/<name>/<version>`; a readable `INSTALL_RECEIPT.json` is a
  package-database entry at confidence `0.9`, and a missing receipt falls back to the directory
  name at `0.8` with method `inferred`.
- Nix is read from `nix/store/<hash>-<name>-<version>` path names at confidence `0.8`. Derivation
  files, `-doc`/`-source`-style outputs, and unversioned paths are skipped; the store database is
  not decoded.
- Container layers are user-unpacked directories in image order. Later layers replace earlier
  paths, and `.wh.*` / `.wh..wh..opq` whiteouts hide lower-layer contents. A component survives
  only when its evidence path is supplied by the layer that produced it.

### 4.2 Identify

`identifiers/` turns observations into identities:

- An exact SHA-256 match against the bundled index is `method="hash_index"`, confidence `0.95`.
- A binary string or filename pattern is `method="inferred"`, confidence `0.4`–`0.5`, with an
  offset or line pointer and a note saying how to verify it.
- Two components that share a name, version, and package type collapse to the strongest evidence.

The bundled index is synthetic. It exercises the code path and cannot identify real software until
a real, licensed index is supplied. `sbom-lite index build` produces a local index from files
whose names already carry a `name-version` identity; it never guesses an identity from content.

### 4.3 Model

`models.Component` enforces the honesty rules:

- Confidence is `0.0`–`1.0`.
- Inferred components are capped at `0.8` and must carry notes and evidence.
- Confidence `1.0` is reserved for a package-database entry the caller declared signed.
- Unsigned package-database entries are capped at `0.9`.
- Anything below `0.7` is automatically flagged `needs_review`.
- Purls are deterministic and validated against known package types.

### 4.4 Export

Exporters sort components and serialise them. They never change confidence or drop evidence. The
project's honesty fields travel as `sbom-lite:*` properties in CycloneDX and as a structured
comment in SPDX. Scan completeness travels with them: CycloneDX metadata properties such as
`sbom-lite:scan:complete`, and a scan-status sentence in the SPDX document comment.

- CycloneDX output has `specVersion: "1.5"`.
- SPDX output has `spdxVersion: "SPDX-2.3"` and uses `NOASSERTION` when a licence is unknown.
- `--no-timestamps` removes CycloneDX timestamps and uses a documented fixed epoch in SPDX, where
  the schema requires a creation time.
- Tests validate real exporter output against the official CycloneDX 1.5 and SPDX 2.3 schemas
  vendored in `tests/schemas/published/`; no schema is fetched at test time.
- `diff` and `review` read the completeness marker and warn when an input was a partial scan.

---

## 5. Read-only guard

`ReadOnlyGuard` temporarily replaces write-capable functions with wrappers that raise
`ReadOnlyViolation`:

- `pathlib.Path`: `open`, `write_text`, `write_bytes`, `touch`, `mkdir`, `unlink`, `rmdir`,
  `rename`, `replace`, `chmod`, `symlink_to`, `hardlink_to`
- `os`: `open` with write flags, `mkdir`, `makedirs`, `remove`, `unlink`, `rmdir`, `removedirs`,
  `rename`, `replace`, `chmod`, `chown`, `lchown`, `truncate`, `utime`, `symlink`, `link`,
  `mknod`, `mkfifo`
- `builtins`/`io`: `open` with a write mode
- `subprocess.Popen` and `os.system`

Two lists control policy:

- `allowed_writes` — the SBOM output path.
- `protected_roots` — the scan root, which always wins over the allowlist.

A violation is recorded and raised. `assert_clean()` lets a test fail even if the exception was
caught. Guards cannot be nested, because the patched functions are process-wide.

The guard is a safety net against bugs and ordinary code, not a sandbox against a malicious
in-process dependency. Run untrusted targets as an unprivileged user with the tree mounted
read-only.

---

## 6. Resource and path safety

- `safefs.read_text_bounded` reads at most 8 MiB and decodes with replacement, so one bad byte
  cannot abort a scan.
- `safefs.walk_files` sorts directory entries, never follows directory symlinks, skips escaping
  symlinks, sockets, devices, and FIFOs, and stops at the file cap.
- `safefs.safe_path` resolves a candidate and rejects anything outside the scan root.
- Truncated files and skipped paths are returned to the caller and summarised by the CLI.

---

## 7. Determinism

Every stage sorts explicitly:

- `Component.sort_key` orders by case-folded name, version, then package type.
- `dedupe_components` keeps the highest-confidence observation with a deterministic tie-break.
- Exporters sort once more and use insertion-ordered dictionaries.
- Diff output is sorted by identity.
- Index entries are sorted by digest; the generator sorts JSON keys.

The only non-deterministic field is an optional timestamp. Tests run with timestamps disabled and
assert byte-identical output.

---

## 8. Adding a collector

1. Read one documented file format. Do not execute the tool that produced it.
2. Use `read_text_bounded` or `Path.open("rb")` with an explicit cap. Never call a write API.
3. Resolve paths through `safe_path`; skip anything outside the root.
4. Produce `Component` values with a real evidence pointer and the correct `method`.
5. Return a `CollectorResult` and report skipped or truncated files.
6. Add a synthetic fixture under `tests/fixtures/<source>/`.
7. Run the test under the `assert_read_only` fixture.
8. Add the source to the README table and the `CHANGELOG.md` entry.

If the source cannot be parsed honestly, report it as skipped. Do not guess a version from a
filename in a collector; that belongs in `identifiers/`, where it is labelled `inferred`.

---

## 9. Adding an exporter

1. Accept `Iterable[Component]`; do not read the filesystem.
2. Sort with `sort_components`.
3. Map confidence, method, review state, and evidence into a documented field of the target
   format.
4. Never invent a licence, version, or supplier.
5. Add a minimal vendored schema check and a byte-identical-output test.
6. Update the round-trip loader in `exporters/diff.py` if the format is new.

---

## 10. Known architectural gaps

- The bundled hash index is synthetic, so a fresh clone cannot match real software by hash.
- Heuristics trade recall for noise; every inferred result is queued for review below 0.7.
- Container collection reads pre-unpacked layers only; image pulling and layer unpacking are
  deliberately out of scope.
- `index build` accepts versioned filenames or an explicit manifest; it does not fetch data.
- The pilot corpus is synthetic and only covers supported formats; it is a regression harness,
  not a field-accuracy claim.
- The wall-clock scan budget is enforced by `--max-seconds`; a timed-out scan is incomplete.
- Signature verification is out of scope. `signed=True` is a caller assertion.
- Pilot measurements and future limits are tracked in [`TASKS.md`](TASKS.md).
