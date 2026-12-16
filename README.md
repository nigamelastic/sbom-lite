# sbom-lite

**Know what's inside, even without the source code.**

`sbom-lite` is a **read-only** SBOM generator for the long tail of software: bespoke applications,
legacy installs, and vendor binaries that have no source code, no lockfile, and no SBOM of their
own.

[![CI](https://github.com/nigamelastic/sbom-lite/actions/workflows/ci.yml/badge.svg)](https://github.com/nigamelastic/sbom-lite/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](pyproject.toml)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](ROADMAP.md)
[![Release](https://img.shields.io/github/v/release/nigamelastic/sbom-lite?label=release)](https://github.com/nigamelastic/sbom-lite/releases)
[![PyPI](https://img.shields.io/pypi/v/sbom-lite)](https://pypi.org/project/sbom-lite/)

[![Animated terminal demo: scan, heuristics, and review](docs/media/demo.gif)](docs/architecture.html)

*Animated demo: inventory, identify, and review. Click it for the interactive architecture diagram.*

> **Status: alpha.** [v0.8.0](https://github.com/nigamelastic/sbom-lite/releases/tag/v0.8.0) adds
> RPM 4.16+ sqlite rpmdb support and release-artifact checks. It builds on v0.7.1 (per-path skip
> counts, Debian amd64/arm64 field pilot, repository secret scanning), v0.7.0 (Go module graph from
> application binaries above the 8 MiB cap), and v0.6.0 (inference de-noising and the Gitea/Miniflux
> field pilot). Also included are Homebrew/Nix collection, published-schema validation, a bounded
> `index build`, determinism guards, an extended read-only guard, parser fuzzing, package and
> language collectors, container layers, hash matching, CycloneDX/SPDX export, diff, review, local
> index building, and a synthetic pilot corpus. M0–M6 and T-22 through T-28 are released; T-29–T-33
> (field reports, NDB reporting, and pinned CI actions) are on `main` for the next release. The
> bundled hash index is **synthetic** and identifies nothing real; build a local index with
> `index build --manifest` and pass it with `scan --index`. New contributors: start with
> [`docs/handoff.md`](docs/handoff.md).

---

## Why this exists

Small organizations depend on sector-specific and bespoke software that sits outside modern
security tooling. It has no source tree, no package manifest, and no SBOM, so scanners cannot see
inside it. When one of those systems is compromised, it can become a trusted stepping stone into a
larger supply chain.

`sbom-lite` makes that invisible software visible without asking for source code, install rights,
or network access. It follows the spirit of the [NTIA SBOM minimum elements](https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom)
and emits standard [CycloneDX](https://cyclonedx.org/) and [SPDX](https://spdx.dev/) documents.

---

## What it does

| Capability | Detail |
|---|---|
| System packages | dpkg (`var/lib/dpkg/status`), apk (`lib/apk/db/installed`), RPM text exports and the sqlite `rpmdb.sqlite` (Berkeley DB/NDB reported skipped), Homebrew Cellar receipts, Nix store paths |
| Language packages | Python pip metadata (`.dist-info/METADATA`, `.egg-info/PKG-INFO`), Node/npm installed `package.json` (including scoped), Ruby gemspecs, Rust `Cargo.lock`, Go `go.mod` and module cache, Go binary `.go.buildinfo` |
| Containers | `layers` command over pre-unpacked OCI layers, later-layer precedence, whiteouts |
| Identification | SHA-256 hash index (bundled index is synthetic), bounded binary-string heuristics, Go build info from ELF `.go.buildinfo` even above the read cap |
| Output | CycloneDX 1.5 JSON, SPDX 2.3 JSON |
| Confidence | Every component carries `confidence`, `method`, and an evidence pointer |
| Review | `sbom-lite review` explains low-confidence guesses in plain language |
| Repository hygiene | TruffleHog full-history scan, an offline pytest guard, a package build job that inspects wheel/sdist contents, and GitHub Actions pinned to commit SHAs; see [`docs/secret-hygiene.md`](docs/secret-hygiene.md) |
| Change tracking | `sbom-lite diff` reports added, removed, and changed components |
| Local index | Filename or manifest-driven `index build`, usable with `scan --index`; see [`docs/index.md`](docs/index.md) |
| Evaluation | 20-app synthetic corpus plus Gitea/Miniflux, Debian amd64/arm64, Rocky Linux 9 amd64/arm64, Go, non-Go, and Java/.NET artifact field pilots; see [`docs/pilot.md`](docs/pilot.md), [`docs/pilot-field.md`](docs/pilot-field.md), [`docs/pilot-dpkg.md`](docs/pilot-dpkg.md), [`docs/pilot-rpm.md`](docs/pilot-rpm.md), [`docs/pilot-go-small.md`](docs/pilot-go-small.md), [`docs/pilot-large-non-go.md`](docs/pilot-large-non-go.md), and [`docs/pilot-java-dotnet.md`](docs/pilot-java-dotnet.md) |
| Reproducibility | `--no-timestamps` produces byte-identical output for the same tree |

### Design principles

1. **Read-only.** Nothing on the target is created, modified, renamed, chmod'ed, or deleted.
   Enforced by a runtime guard and a test suite that fails on any write attempt.
2. **Honest confidence.** A guess is never presented as a fact. Anything inferred gets
   `method="inferred"`, confidence below `1.0`, evidence, and a plain-language note.
3. **Offline by default.** There is no network code in the default path and no telemetry.
4. **Bounded.** 8 MiB per file, 100,000 files per scan, and a 10-minute wall-clock budget
   (`--max-seconds`). There are two targeted exceptions: a Go binary's small `.go.buildinfo`
   section read through bounded ELF headers, and the read-only/immutable sqlite rpmdb (64 KiB of
   each package header, at most 10,000 packages). Skipped, truncated, and timed-out work is
   reported, never silently ignored.
5. **Deterministic.** The same tree produces the same bytes, apart from an optional timestamp.

### Coverage gaps

- **No Java/JVM collector** (JAR manifests, Maven/Gradle, `pom.properties`) and **no .NET/C#
  collector** (NuGet, `.deps.json`, assembly metadata). A versioned `name-1.2.3.jar` filename or
  printable string can still become a low-confidence heuristic lead, and a local hash index can
  identify an exact file hash, but there is no package-level parsing for these ecosystems. See
  [`docs/pilot-java-dotnet.md`](docs/pilot-java-dotnet.md) for the measured behavior.
- No PHP/Composer, Swift/CocoaPods, Dart, or Elixir collectors.
- No language lockfiles beyond `Cargo.lock` and `go.mod` (no `requirements.txt`, `poetry.lock`,
  `package-lock.json`, `yarn.lock`, `Gemfile.lock`, `Cargo.toml`, or `go.sum` parsing).
- No dependency graph yet: scans report installed components, not `depends-on` edges. Relationship
  export is proposed in [RFC 0001](https://github.com/nigamelastic/sbom-lite/pull/71).
- No source-code analysis. C/C++ and other binaries are covered only by bounded filename, string,
  hash-index, and Go build-info evidence.

### What it deliberately does not do

- No modifications, installs, patches, or removals on the target.
- No exploitation, network scanning, uploads, or telemetry.
- No executing package managers or container tools: no Docker, `rpm`, `dpkg`, `pip`, `npm`, `gem`,
  `cargo`, or `go` subprocesses.
- No claim that the output is a certified SBOM or that an inference is certain.

---

## Install

Requires **Python 3.12+**.

```bash
pip install sbom-lite
```

To work on sbom-lite itself, install from a clone:

```bash
git clone https://github.com/nigamelastic/sbom-lite.git
cd sbom-lite
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Quickstart

```bash
# Inventory the synthetic fixture tree.
sbom-lite scan tests/fixtures/linux/combined --out /tmp/bom.json --no-timestamps

# Explain anything that was guessed.
sbom-lite review /tmp/bom.json

# Compare two scans.
sbom-lite diff /tmp/previous.json /tmp/bom.json

# Inventory pre-unpacked container layers (base first).
sbom-lite layers ./layer1 ./layer2 --out /tmp/layers.json

# Build a local index from versioned artefacts (optional).
sbom-lite index build --source ./known-artifacts --out ./index.json

# Or map identities explicitly with a manifest.
sbom-lite index build --source ./known-artifacts --manifest ./index-manifest.json --out ./index.json
```

`scan` prints to stdout when `--out` is omitted. The output file must be **outside** the scanned
tree; asking to write inside it fails safely with exit code `3`. Scans stop after 10 minutes by
default; lower the budget with `--max-seconds N`. A timed-out or file-capped scan writes the
partial SBOM, records `sbom-lite:scan:complete=false` (or an `INCOMPLETE` note in SPDX), and
exits with code `4`. `index build` takes the same `--max-seconds` limit but writes nothing when it
expires, because an index has no completeness marker.

### Commands

```text
sbom-lite scan PATH [--format cyclonedx|spdx] [--out FILE] [--diff PREVIOUS] [--index INDEX]
                   [--max-seconds N] [--no-timestamps]
sbom-lite layers LAYER [LAYER ...] [--format cyclonedx|spdx] [--out FILE]
                [--max-seconds N] [--no-timestamps]
sbom-lite review FILE
sbom-lite diff PREVIOUS CURRENT
sbom-lite index build --source DIR --out FILE [--manifest FILE] [--index-version LABEL]
                     [--max-seconds N]
```

| Exit code | Meaning |
|---|---|
| `0` | Success |
| `1` | Permission or read error |
| `2` | Invalid format or usage |
| `3` | Unsafe path attempt (for example, output inside the scan root) |
| `4` | Scan incomplete because the time budget or file limit was reached; partial output is still written. An index build that hits its budget writes nothing |

### What review looks like

A real run against the synthetic identifier fixtures:

```text
$ sbom-lite review identifiers-bom.json
3 component(s) need a human to look at them.
These were guessed or only weakly confirmed, so treat them as leads, not facts.

1. libsynthetic-embedded (2.3.4)
   How it was identified: inferred, confidence 0.40 (1.00 would mean a signed package database entry).
   Why it is in the inventory: name and version appeared as a printable string in a binary; ...
   Evidence:
     - file:opt/app/synthetic-binary.bin:@5
   How to verify: check the application's own version output, ask the supplier, or inspect the evidence above.
```

Output shortened for readability; the note and evidence lines are reproduced exactly.

---

## Example: scanning this repository

The repo vendors realistic package databases and manifests under `tests/fixtures`, so a clean
export is a compact end-to-end example:

```bash
git archive v0.5.0 | tar -x -C /tmp/sbom-lite-src
sbom-lite scan /tmp/sbom-lite-src --no-timestamps --out repo-scan.cdx.json
```

The checked-in result is [`docs/examples/repo-scan.cdx.json`](docs/examples/repo-scan.cdx.json):
19 components, 10 package-database entries at confidence 0.9, one hash-index match at 0.95, and
eight inferred entries at 0.4–0.6. Every name is synthetic; it demonstrates the report shape and
the honest confidence labels, not sbom-lite's own dependencies. The two warnings are deliberately
broken fixtures. See [`docs/examples/README.md`](docs/examples/README.md) for the breakdown.

Field pilots cover real self-hosted images, distribution root filesystems, and release binaries:

- Gitea 28.4.0 and Miniflux 2.3.6 — exact APK inventory (87/87 and 18/18 packages) and an audit of
  the inferred entries in [`docs/pilot-field.md`](docs/pilot-field.md), with the Gitea document
  checked in beside the repository scan.
- Debian 12.15 slim amd64 and arm64 — 88/88 dpkg packages on both, in
  [`docs/pilot-dpkg.md`](docs/pilot-dpkg.md).
- Rocky Linux 9 amd64 and arm64 — 147/147 rpm packages from the sqlite rpmdb on both, in
  [`docs/pilot-rpm.md`](docs/pilot-rpm.md).
- fzf 0.76.0 (5.4 MiB Go binary) — 9/9 Go identities on the under-cap build-info path, in
  [`docs/pilot-go-small.md`](docs/pilot-go-small.md).
- starship 1.28.0 (11.6 MiB Rust binary) — clean skip with no structured metadata section, in
  [`docs/pilot-large-non-go.md`](docs/pilot-large-non-go.md).

---

## Safety model

Three layers enforce the read-only guarantee:

1. **Code shape** — collectors use bounded read helpers only; exporters write once, to a path you
   choose.
2. **Runtime guard** — `sbom_lite.safety.read_guard` patches write-capable `os`, `pathlib`, and
   `io` functions, plus `subprocess.Popen` and `os.system`, and raises on any attempt. The output
   file is allowlisted; the scan root is always protected.
3. **Tests and CI** — every collector test runs under the guard, and a dedicated CI job runs the
   guard suite so it cannot be silently skipped.

Credential-shaped strings are redacted before evidence or notes are stored. The full threat model
and known gaps are in [`docs/safety-review.md`](docs/safety-review.md); what the output does and
does not mean is in [`docs/limitations.md`](docs/limitations.md).

---

## Architecture

![sbom-lite architecture](docs/architecture.svg)

The short version: collectors observe a tree, identifiers decide identity from evidence, the
component model enforces honesty rules, and exporters serialise without changing meaning. See
[`ARCHITECTURE.md`](ARCHITECTURE.md) for the module map, data flow, guard design, and extension
guide.

---

## Roadmap

The read-only guarantee is a gate for every milestone. Full detail lives in [`ROADMAP.md`](ROADMAP.md).

| Milestone | Scope | State |
|---|---|---|
| **M0** Foundation | Package, CI, read-only guard, component model, synthetic index | Done, released in v0.1.0 |
| **M1** System collectors | dpkg/rpm/apk, container layer reader | Done |
| **M2** Language collectors | pip, npm, gem, cargo, Go | Done |
| **M3** Identification | Hash matching, binary/manifest heuristics, review queue | Done; synthetic corpus measured |
| **M4** Exporters | CycloneDX 1.5, SPDX 2.3, diff | Done |
| **M5** CLI and pilot | Full CLI, docs, sample tree, pilot notes | Done; v0.4.0 released |
| **M6** Coverage and assurance | Homebrew/Nix, schema checks, bounded `index build`, determinism, fuzzing | Done; v0.5.0 released |

Post-M6 field hardening — T-22 inference de-noising (v0.6.0), T-23 Go build-info coverage (v0.7.0),
T-24/T-25/T-26 skip accounting, Debian dpkg validation and secret scanning (v0.7.1), and
T-27/T-28 release-artifact checks plus sqlite rpmdb support (v0.8.0) — is released. T-29–T-33
(field reports, NDB reporting, and pinned CI actions) are on `main` for the next release. M7 draft
[RFC 0001](https://github.com/nigamelastic/sbom-lite/pull/71) and proposed
[ADR 0007](https://github.com/nigamelastic/sbom-lite/pull/75) are open for maintainer review.

Task-level status is tracked in [`TASKS.md`](TASKS.md). Current state and the next queue are in
[`docs/handoff.md`](docs/handoff.md). Pilot numbers and their caveats are in
[`docs/pilot.md`](docs/pilot.md).

---

## Project layout

```text
src/sbom_lite/
├── cli.py              # scan, layers, review, diff, index build
├── models.py           # Component + Evidence contract and honesty rules
├── safefs.py           # bounded reads, root containment, safe walk
├── redact.py           # credential redaction
├── indexer.py          # bundled index loader and lookup
├── index_build.py      # build a local index from versioned artefacts
├── review.py           # plain-language review view
├── safety/             # read-only runtime guard
├── collectors/         # dpkg/rpm/apk, Homebrew/Nix, pip/npm/gem/cargo/go, container layers
├── identifiers/        # hash matching, ELF/Go build info, filename and binary-string heuristics
├── exporters/          # CycloneDX, SPDX, diff
└── data/               # synthetic, versioned component index
tests/                  # unit, fixture, guard, exporter, CLI and E2E tests
docs/                   # safety review, limitations, handoff, architecture diagram, example scan
```

---

## Development

```bash
pip install -e ".[dev]"
ruff check src tests
ruff format --check src tests
mypy --strict src
bandit -c pyproject.toml -r src
pytest -q --cov --cov-report=term-missing
```

The suite runs offline. Collector fixtures are synthetic; no real credentials, hostnames, package
hashes, or proprietary binaries belong in this repository.

---

## Contributing

Read [`AGENTS.md`](AGENTS.md), [`docs/handoff.md`](docs/handoff.md), and
[`CONTRIBUTING.md`](CONTRIBUTING.md), then claim one task from [`TASKS.md`](TASKS.md).
The read-only guarantee is not negotiable, and every pull request, RFC, ADR, and release requires
review and approval from the maintainer (`@nigamelastic`). Authors never merge their own changes.

- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) — how we treat each other
- [`SECURITY.md`](SECURITY.md) — private vulnerability reporting, never a public issue
- [`GOVERNANCE.md`](GOVERNANCE.md) — decision-making and maintainership
- [`SUPPORT.md`](SUPPORT.md) — where to ask for help
- [Wiki](https://github.com/nigamelastic/sbom-lite/wiki) — the same guides for readers who do not browse the tree
- [`docs/branching-and-releases.md`](docs/branching-and-releases.md) — main-only PR and release flow
- [`docs/triage.md`](docs/triage.md) — labels, priorities, response targets
- [`docs/rfc-process.md`](docs/rfc-process.md) — proposals for contract changes
- [`docs/oss-practices.md`](docs/oss-practices.md) — what we borrowed from other projects
- [`docs/wiki/`](docs/wiki/) — wiki pages, mirrored for review
- [`CHANGELOG.md`](CHANGELOG.md) — what changed

---

## License

[Apache-2.0](LICENSE). Bundled index data is synthetic; real index data must record its origin
and licence in [`src/sbom_lite/data/LICENSES.md`](src/sbom_lite/data/LICENSES.md).
