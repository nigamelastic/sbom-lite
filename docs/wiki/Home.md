# sbom-lite

**Know what's inside, even without the source code.**

sbom-lite is a read-only SBOM generator for bespoke, legacy, and vendor software that has no
source code, build file, or existing SBOM. It reads package databases, language metadata,
binaries, and pre-unpacked container layers, then exports CycloneDX 1.5 or SPDX 2.3.

- [Repository](https://github.com/nigamelastic/sbom-lite)
- [README](https://github.com/nigamelastic/sbom-lite/blob/main/README.md)
- [Architecture](Architecture)
- [Field pilots](Field-Pilots)
- [Component index](Index)
- [Safety and limits](Safety-and-Limits)
- [Contributing](Contributing)
- [Branching and releases](Branching-and-Releases)
- [Triage](Triage)
- [Roadmap](Roadmap)
- [Support](Support)

Current release: **v0.8.0**. M0–M6 are released, along with the field-driven T-22 inference
de-noising, T-23 Go build-info coverage, T-24 per-path skip counts, T-25 Debian dpkg validation,
T-26 repository secret scanning, T-27 release-artifact checks, and T-28 sqlite rpmdb support. The
next milestone is to be defined by RFC. See the
[handoff brief](https://github.com/nigamelastic/sbom-lite/blob/main/docs/handoff.md) for state and next tasks.

## Recent changes

- **T-34 — Java/.NET field pilot.** Commons Lang JAR gets only a filename lead; Newtonsoft.Json
  NuGet tree yields zero components. See [Field pilots](Field-Pilots).
- **T-33 — large non-Go binary pilot.** starship 1.28.0 (11.6 MiB) is skipped cleanly with 0
  components; no structured metadata section exists. See [Field pilots](Field-Pilots).
- **T-32 — pinned GitHub Actions.** Every workflow action is pinned to a full commit SHA; Dependabot
  keeps pins and Python dependencies current.
- **T-31 — NDB rpm detection.** NDB `Packages.db` trees now report an unsupported-format warning
  instead of being silently ignored; sqlite still takes precedence.
- **T-30 — arm64 RPM pilot.** Rocky Linux 9 aarch64 reports 147/147 packages matching `rpm -qa`,
  with 144 licence expressions and deterministic scans. See [Field pilots](Field-Pilots).
- **T-29 — small Go binary pilot.** fzf 0.76.0 (5.4 MiB) reports 9 `golang` components matching
  `go version -m`, no skipped paths. See [Field pilots](Field-Pilots).
- **M7 RFC draft.** RFC 0001 (dependency relationships and licence evidence) is open for review;
  no M7 implementation cards until accepted.
- **ADR 0007 proposed.** Keep host containment for absolute symlinks inside scanned rootfs trees;
  open for decision in PR #75.
- **T-28 — sqlite rpmdb.** RPM 4.16+ `rpmdb.sqlite` is read read-only and immutable, with bounded
  headers. Rocky Linux 9 reports 147/147 packages against `rpm -qa`. See
  [Field pilots](Field-Pilots).
- **T-27 — release-artifact checks.** Every pull request builds the wheel and sdist, runs
  `twine check`, inspects the contents, and smoke-scans from a clean wheel install.
- **T-26 — secret scanning.** TruffleHog scans the current tree and full git history offline;
  a pytest guard covers token formats and personal paths. See
  [Safety and limits](Safety-and-Limits).
- **T-25 — Debian field pilot.** amd64 and arm64 root filesystems, 88/88 dpkg packages on both.
- **T-24 — per-path skip counts.** Gitea 240 → 121 and Miniflux 239 → 120, with no component
  changes.

## Install

```bash
pip install sbom-lite
```

## Quickstart

```bash
git clone https://github.com/nigamelastic/sbom-lite.git
cd sbom-lite
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
sbom-lite scan tests/fixtures/linux/combined --out /tmp/bom.json --no-timestamps
sbom-lite review /tmp/bom.json
```

> Alpha software. The bundled hash index is synthetic and identifies nothing real.
