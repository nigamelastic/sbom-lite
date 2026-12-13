# sbom-lite

**Know what's inside, even without the source code.**

sbom-lite is a read-only SBOM generator for bespoke, legacy, and vendor software that has no
source code, build file, or existing SBOM. It reads package databases, language metadata,
binaries, and pre-unpacked container layers, then exports CycloneDX 1.5 or SPDX 2.3.

- [Repository](https://github.com/nigamelastic/sbom-lite)
- [README](https://github.com/nigamelastic/sbom-lite/blob/main/README.md)
- [Architecture](Architecture)
- [Component index](Index)
- [Safety and limits](Safety-and-Limits)
- [Contributing](Contributing)
- [Branching and releases](Branching-and-Releases)
- [Triage](Triage)
- [Roadmap](Roadmap)
- [Support](Support)

Current release: **v0.7.1**. M0–M6 are released, along with the field-driven T-22 inference
de-noising, T-23 Go build-info coverage, T-24 per-path skip counts, T-25 Debian dpkg validation,
and T-26 repository secret scanning; the next milestone is to be defined by RFC. See the
[handoff brief](https://github.com/nigamelastic/sbom-lite/blob/main/docs/handoff.md) for state and next tasks.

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
