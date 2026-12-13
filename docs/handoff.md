# Handoff — current state and next steps

This page is the cold-start brief for a new contributor or agent. It records what is done, how to
prove it, and what to pick up next, so no conversation history is required.

**Last updated:** 2026-12-13 · **Latest release:** `v0.5.0` (commit `3e3427b`, GitHub and PyPI)
· **Unreleased on `main`:** nothing. **Next milestone:** M7, to be defined by RFC.

---

## 1. Where things stand

| Item | State |
|---|---|
| Version | `0.5.0` in `pyproject.toml` and `src/sbom_lite/__init__.py` |
| Release | [v0.5.0](https://github.com/nigamelastic/sbom-lite/releases/tag/v0.5.0) (commit `3e3427b`), published to [PyPI](https://pypi.org/project/sbom-lite/0.5.0/) via trusted publishing |
| Branch | `main` only; no feature branches, no open pull requests, no open issues |
| Tests | 318 passing in under two seconds; read-only guard active |
| CI | `main` green: lint, types, tests (3.12–3.14), read-only guarantee, dependency audit, dependency review, CodeQL |
| Milestones | M0–M6 released; M7 to be defined by RFC, in [`ROADMAP.md`](../ROADMAP.md) |
| Tasks | T-01–T-21 done in [`TASKS.md`](../TASKS.md) |
| Wiki | Synced from `docs/wiki/`; run `./tools/sync_wiki.sh` after editing those pages |

**Field validation:** Gitea 28.4.0 and Miniflux 2.3.6 container images were scanned offline. The
APK inventory matched 87/87 and 18/18 packages; the inferred layer is audited entry by entry in
[`pilot-field.md`](pilot-field.md). Debian/RPM targets, other architectures, and the application
binaries that exceed the 8 MiB read cap remain unmeasured.

---

## 2. Verify the baseline (no prior context needed)

```bash
git clone https://github.com/nigamelastic/sbom-lite.git
cd sbom-lite
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

ruff check src tests && ruff format --check src tests
mypy --strict src
bandit -c pyproject.toml -r src
pytest -q                       # 318 passed

# Published artefact, in a separate venv so the editable install is not replaced:
python -m venv /tmp/sbom-lite-pypi && /tmp/sbom-lite-pypi/bin/pip install sbom-lite==0.5.0
/tmp/sbom-lite-pypi/bin/sbom-lite scan tests/fixtures/linux/combined --out /tmp/bom.json --no-timestamps
sbom-lite review /tmp/bom.json
```

Expected: every command exits `0`, the SBOM contains `sbom-lite:scan:complete=true` in
`metadata.properties`, and `review` reports nothing to review for the synthetic fixture.

---

## 3. What is done

- **Collectors:** dpkg, rpm, apk, Homebrew Cellar receipts, Nix store paths, pip (`*.dist-info`),
  npm, gem, cargo, Go modules, pre-unpacked container layers with last-layer-wins precedence.
- **Identification:** SHA-256 lookup against a bundled **synthetic** index, binary string and
  manifest heuristics, every inferred result below confidence `1.0` with an evidence pointer.
- **Export:** deterministic CycloneDX 1.5 and SPDX 2.3 JSON, `--no-timestamps`, completeness
  metadata in both formats, and validation against the official vendored schemas in CI.
- **Commands:** `scan`, `layers`, `review`, `diff`, `index build`.
- **Safety:** read-only guard fixture covering `pathlib`, `os` (including `dir_fd`), `shutil`,
  `tempfile`, and process execution; 8 MiB per-file cap, 100,000-file cap, 600 s default time
  budget on `scan`, `layers`, and `index build`, exit code `4` for incomplete work,
  credential-shaped strings redacted.
- **Example output:** a checked-in CycloneDX scan of the repository at v0.5.0 and of the Gitea
  28.4.0 image, with their caveats, in [`examples/`](examples/README.md).
- **Field pilot:** Gitea and Miniflux images, exact package-database inventory, and an audit of the
  inferred layer in [`pilot-field.md`](pilot-field.md).
- **Assurance:** end-to-end determinism guards (byte-identical output, timestamps the only
  permitted difference), a 30 s ceiling on the 20-app pilot scan, and Hypothesis fuzzing for
  every parser and container-layer precedence.
- **Process:** CI, CodeQL, dependency review, PR-title check, release workflow, wiki sync, ADRs,
  RFC process, triage and release docs.

Full detail: [`TASKS.md`](../TASKS.md), [`CHANGELOG.md`](../CHANGELOG.md), [`ARCHITECTURE.md`](../ARCHITECTURE.md).

---

## 4. Release and next steps

Every M6 card is `[done]`. The only remaining milestone gate is releasing **`v0.5.0`**, following
[`docs/release-process.md`](release-process.md).

After the release:

- Run the **field pilot** on a sanitized real target tree. This is still blocked: no such tree has
  been supplied, and the synthetic corpus only proves regression, not field accuracy.
- Open an RFC for the next milestone (M7) rather than adding cards to M6.
- Keep `docs/handoff.md`, the wiki, and `TASKS.md` in sync as part of each change.

---

## 5. Needs a human before it can proceed

- **Field pilot.** Requires a sanitized real filesystem tree, or explicit permission to scan a
  local path with paths scrubbed before anything is committed. Do not commit real hostnames,
  usernames, or paths.
- **Format direction.** CycloneDX 1.6 and SPDX 3.0 are additive but are product decisions; write an
  RFC in `docs/rfcs/` first, then an ADR in `docs/adr/`.
- **Ecosystem priority.** Homebrew/Nix are done; Snap/Flatpak/JAR/Electron should be re-ranked by
  actual user requests rather than guesswork.
- **PyPI release gate.** The `pypi` environment requires explicit approval by design; do not remove
  that protection.

---

## 6. Invariants — do not break these

1. **Read-only.** No writes, `mkdir`, `unlink`, `chmod`, `chown`, or symlink creation against the
   target. No subprocess with write intent.
2. **Honest confidence.** Only a package database or signed manifest may reach `1.0`. Inferred
   results stay `< 1.0`, method `"inferred"`, with evidence.
3. **Deterministic output.** Same input tree → byte-identical SBOM when timestamps are disabled.
4. **Synthetic bundled index.** Never bundle real component hashes; real indexes are built locally
   and passed with `--index` (ADR 0005).
5. **No network by default.** Network enrichment only behind an explicit opt-in flag.
6. **Bounded resources.** Per-file 8 MiB, 100,000 files, 600 s default; overruns mark the scan
   incomplete and exit `4`.
7. **No secrets in output.** Credential-shaped strings are redacted before storage.

---

## 7. Known limitations (state them, do not paper over them)

- The bundled index is synthetic and identifies nothing real.
- Heuristics are guesses; `review` exists because they need human checking.
- Container support reads already-unpacked layers; `sbom-lite` never pulls images.
- A timed-out scan is intentionally not byte-reproducible; it is marked incomplete instead.
- Homebrew receipts are unsigned, so they cap at confidence `0.9`; a missing receipt falls
  back to the Cellar directory name at `0.8`.
- Nix store paths are names, not a database; outputs and unversioned paths are skipped.
- Snap, Flatpak, JAR, and Electron metadata are not collected yet.
- Schema validation covers CycloneDX 1.5 and SPDX 2.3 only, because those are the only formats
  the exporters emit.
- Not a certified SBOM and not a vulnerability scanner.

Canonical user-facing version: [`docs/limitations.md`](limitations.md).

---

## 8. Where the state lives

| Question | File |
|---|---|
| What to do next, card by card | `TASKS.md` |
| Milestones and exit gates | `ROADMAP.md` |
| User-facing changes | `CHANGELOG.md` |
| Architecture and data flow | `ARCHITECTURE.md`, `docs/architecture.html` |
| Decisions already made | `docs/adr/` |
| Safety envelope | `docs/safety-review.md`, `docs/limitations.md` |
| Release procedure | `docs/release-process.md` |
| Contribution rules | `AGENTS.md`, `CONTRIBUTING.md` |
