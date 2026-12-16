# Handoff — current state and next steps

This page is the cold-start brief for a new contributor or agent. It records what is done, how to
prove it, and what to pick up next, so no conversation history is required.

**Last updated:** 2026-12-16 · **Latest release:** `v0.8.0` (commit `7e33bfd`, GitHub and PyPI)
· **Unreleased on `main`:** T-29/T-30/T-33/T-34 field reports, T-31 NDB reporting fix, and T-32
  action pinning. **Next milestone:** M7 RFC review.

---

## 0. Start here

1. Read [`AGENTS.md`](../AGENTS.md) for the non-negotiable rules, then this page for state, then
   [`ROADMAP.md`](../ROADMAP.md) for where M7 is going.
2. Run the baseline in section 2. Do not start from a red `main`.
3. **There is no active implementation task.** The M7 draft RFC is open in PR #71 for the 14-day
   review, and proposed ADR 0007 (absolute symlinks) is in PR #75. Do not add M7 implementation
   cards until the RFC is accepted. The next queue is in section 4.
4. For field evidence, use [`pilot-field.md`](pilot-field.md), [`pilot-dpkg.md`](pilot-dpkg.md),
   [`pilot-rpm.md`](pilot-rpm.md), and [`pilot-go-small.md`](pilot-go-small.md), or the wiki
   [Field pilots](https://github.com/nigamelastic/sbom-lite/wiki/Field-Pilots) page.
5. **Maintainer review is mandatory.** The `main` ruleset requires an approving code-owner
   review from `@nigamelastic`. Never approve or merge your own PR, RFC, ADR, or release; wait
   for the maintainer. Releases require explicit approval of the `pypi` environment.

---

## 1. Where things stand

| Item | State |
|---|---|
| Version | `0.8.0` in `pyproject.toml` and `src/sbom_lite/__init__.py` |
| Release | [v0.8.0](https://github.com/nigamelastic/sbom-lite/releases/tag/v0.8.0) (commit `7e33bfd`), published to [PyPI](https://pypi.org/project/sbom-lite/0.8.0/) via trusted publishing |
| Branch | `main` only; no feature branches; design PRs #71 (M7 RFC) and #75 (ADR 0007) open; no open issues |
| Tests | 364 passing in under three seconds; read-only, secret-hygiene, artifact, and version guards active |
| CI | `main` green: lint, types, tests (3.12–3.14), read-only guarantee, dependency audit, dependency review, CodeQL, secret scan, package build; merge requires a code-owner approval |
| Milestones | M0–M6 released; M7 to be defined by RFC, in [`ROADMAP.md`](../ROADMAP.md) |
| Tasks | T-01–T-34 done, T-35 in review, in [`TASKS.md`](../TASKS.md) |
| Wiki | Synced from `docs/wiki/`; run `./tools/sync_wiki.sh` after editing those pages |

**Field validation:** Gitea 28.4.0 and Miniflux 2.3.6 container images were scanned offline. The
APK inventory matched 87/87 and 18/18 packages. T-22 cut the inferred queue from 151 to 66 entries
for Gitea and from 6 to 5 for Miniflux, and reduced Gitea scan time from 11.8 s to 1.35 s. T-23
then added the Go module graph read from the two application binaries: 217 and 34 modules plus the
main module and standard library, matching `go version -m` exactly. Resulting totals are 372 and
59 components, with the review queue unchanged at 66 and 5. T-24 fixed skip accounting, so the
status now reports the 121 and 120 unique skipped paths instead of walk events. The entry-by-entry
audit is in [`pilot-field.md`](pilot-field.md). The Debian 12.15 amd64 and arm64 pilot reports
88/88 dpkg packages on both, with deterministic scans; see [`pilot-dpkg.md`](pilot-dpkg.md). The
Rocky Linux 9 pilot reads the sqlite rpmdb on amd64 and arm64 and reports 147/147 packages
matching `rpm -qa` on both, with 144 licence expressions each; see [`pilot-rpm.md`](pilot-rpm.md). The fzf 0.76.0 pilot covers the
small-file Go path: 9 components matching `go version -m`, no skipped paths; see
[`pilot-go-small.md`](pilot-go-small.md). The starship 1.28.0 pilot measures the remaining large
non-Go gap: an 11.6 MiB Rust binary is skipped with no structured metadata section; see
[`pilot-large-non-go.md`](pilot-large-non-go.md). The Java/.NET pilot shows a versioned JAR gets
only a 0.5 filename lead and a NuGet package tree yields zero components; see
[`pilot-java-dotnet.md`](pilot-java-dotnet.md).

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
pytest -q                       # 364 passed

# Published artefact, in a separate venv so the editable install is not replaced:
python -m venv /tmp/sbom-lite-pypi && /tmp/sbom-lite-pypi/bin/pip install sbom-lite==0.8.0
/tmp/sbom-lite-pypi/bin/sbom-lite scan tests/fixtures/linux/combined --out /tmp/bom.json --no-timestamps
sbom-lite review /tmp/bom.json
```

Expected: every command exits `0`, the SBOM contains `sbom-lite:scan:complete=true` in
`metadata.properties`, and `review` reports nothing to review for the synthetic fixture.

---

## 3. What is done

- **Collectors:** dpkg, rpm (text export or sqlite rpmdb), apk, Homebrew Cellar receipts, Nix store
  paths, pip (`*.dist-info`), npm, gem, cargo, Go modules, pre-unpacked container layers with
  last-layer-wins precedence.
- **Identification:** SHA-256 lookup against a bundled **synthetic** index, Go build info from
  ELF `.go.buildinfo`, binary string and manifest heuristics, every inferred result below
  confidence `1.0` with an evidence pointer. Inference skips symlinks (their targets are already
  walked) and ignores ELF symbol versions and all-caps protocol tokens, so the review queue is not
  flooded with duplicates and false leads. Files above the 8 MiB cap can still be read for the
  bounded `.go.buildinfo` section (ADR 0006), which covers large Go application binaries. Skipped
  paths are counted once per scan, not once per collector walk.
- **Export:** deterministic CycloneDX 1.5 and SPDX 2.3 JSON, `--no-timestamps`, completeness
  metadata in both formats, and validation against the official vendored schemas in CI.
- **Commands:** `scan`, `layers`, `review`, `diff`, `index build`.
- **Safety:** read-only guard fixture covering `pathlib`, `os` (including `dir_fd`), `shutil`,
  `tempfile`, and process execution; 8 MiB per-file cap, 100,000-file cap, 600 s default time
  budget on `scan`, `layers`, and `index build`, exit code `4` for incomplete work,
  credential-shaped strings redacted. The Go build-info reader enforces its own bounds on ELF
  headers, the section table, the string table, and the section body. The sqlite rpmdb reader uses
  read-only immutable access, a 64 KiB header prefix per package, and a 10,000-package cap.
  TruffleHog and an offline pytest guard scan the repository and full git history for leaked
  secrets.
- **Repository hygiene:** TruffleHog 3.100.1 runs offline over the checked-out tree and full git
  history in CI; `tests/test_secret_hygiene.py` guards token formats and personal paths in every
  test job. The only history allowlist is the synthetic Postgres URI in the redaction tests; see
  [`secret-hygiene.md`](secret-hygiene.md).
- **Build artefacts:** a required `package build` job builds the wheel and sdist, runs
  `twine check`, inspects them for caches, virtualenvs, environment files, keys, and scan outputs,
  and installs the wheel in a clean venv for a fixture scan.
- **Example output:** a checked-in CycloneDX scan of the repository at v0.5.0 and of the Gitea
  28.4.0 image at v0.8.0, with their caveats, in [`examples/`](examples/README.md).
- **Field pilots:** Gitea and Miniflux images, exact APK inventory, and an audit of the inferred
  layer in [`pilot-field.md`](pilot-field.md); Debian 12.15 amd64/arm64 rootfs, exact dpkg
  inventory, in [`pilot-dpkg.md`](pilot-dpkg.md); Rocky Linux 9 sqlite rpmdb on amd64 and arm64,
  147/147 packages against `rpm -qa` on both, in [`pilot-rpm.md`](pilot-rpm.md); fzf 0.76.0 Go
  binary under the 8 MiB cap, exact module graph, in [`pilot-go-small.md`](pilot-go-small.md);
  starship 1.28.0 large non-Go binary gap, in
  [`pilot-large-non-go.md`](pilot-large-non-go.md). The Gitea audit drove T-22, which removed 85
  of its 151 inferred entries without touching the 87 confirmed packages, and T-23, which added
  the application module graphs without growing the review queue.
- **Assurance:** end-to-end determinism guards (byte-identical output, timestamps the only
  permitted difference), a 30 s ceiling on the 20-app pilot scan, and Hypothesis fuzzing for
  every parser and container-layer precedence.
- **Process:** CI, CodeQL, dependency review, PR-title check, release workflow, wiki sync, ADRs,
  RFC process, triage and release docs. External actions are pinned to full commit SHAs; Dependabot
  updates pins and Python dependencies.

Full detail: [`TASKS.md`](../TASKS.md), [`CHANGELOG.md`](../CHANGELOG.md), [`ARCHITECTURE.md`](../ARCHITECTURE.md).

---

## 4. Release and next steps

Every M0–M6 card plus the field-driven **T-22** through **T-34** are `[done]`. **`v0.8.0`** is
released following [`docs/release-process.md`](release-process.md); T-29–T-34 are on `main` and
unreleased. T-35 (maintainer-review enforcement and citation fix) is in review.

**Next queue, in order:**

1. **Review the M7 RFC (first).** Draft RFC 0001
   ([PR #71](https://github.com/nigamelastic/sbom-lite/pull/71)) proposes dependency relationships
   and licence evidence. Its file is on the RFC branch until review completes. It needs a maintainer decision after
   the review period; no M7 implementation cards until accepted.
2. **Decide the absolute-symlink policy.** Proposed ADR 0007 ([PR #75](https://github.com/nigamelastic/sbom-lite/pull/75))
   recommends keeping conservative host containment. It needs a maintainer decision; do not silently
   change containment.
3. **Then pick from the remaining pilot gaps:** non-Go large binaries, BDB/NDB decoding, or the next
   item accepted in the M7 RFC. Each needs its own bounded design.
4. Keep `docs/handoff.md`, the wiki, `ROADMAP.md`, and `TASKS.md` in sync as part of each change.

Do not add M7 cards to `TASKS.md` until the RFC is accepted. Small fixes and field reports that do
not change the contract can still use normal task cards.

---

## 5. Needs a human before it can proceed

- **M7 scope.** The M7 RFC needs a maintainer decision. Do not start implementation before it is
  accepted; the candidate gaps are listed in [`ROADMAP.md`](../ROADMAP.md).
- **Format direction.** CycloneDX 1.6 and SPDX 3.0 are additive but are product decisions; write an
  RFC in `docs/rfcs/` first, then an ADR in `docs/adr/`.
- **Ecosystem priority.** Homebrew/Nix are done; Java/JVM, .NET/C#, Snap/Flatpak, and Electron
  should be re-ranked by actual user requests rather than guesswork.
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
6. **Bounded resources.** Per-file 8 MiB, 100,000 files, 600 s default. The bounded exceptions are
   the Go `.go.buildinfo` section (ADR 0006) and the read-only/immutable sqlite rpmdb (64 KiB
   header prefix, 10,000 packages). Overruns mark the scan incomplete and exit `4`.
7. **No secrets in output.** Credential-shaped strings are redacted before storage.

---

## 7. Known limitations (state them, do not paper over them)

- The bundled index is synthetic and identifies nothing real.
- Heuristics are guesses; `review` exists because they need human checking.
- Inference does not read symlink paths, so a version that appears only in a symlink's name is
  missed. Binary-string inference ignores all-caps names and names containing underscores, so an
  all-caps product banner can be missed along with the symbol versions that are rejected.
- Absolute symlinks inside a container/rootfs (for example `/etc/alternatives/awk -> /usr/bin/mawk`)
  are treated as host escapes because containment resolves against the host. The target file is
  still walked, but the link name is not used as evidence. This is the next security-sensitive
  policy decision, not a one-line fix.
- Container support reads already-unpacked layers; `sbom-lite` never pulls images.
- A timed-out scan is intentionally not byte-reproducible; it is marked incomplete instead.
- Homebrew receipts are unsigned, so they cap at confidence `0.9`; a missing receipt falls
  back to the Cellar directory name at `0.8`.
- Go build info is linker-written and unsigned. Pre-1.18 pointer layouts, binaries whose section
  headers were removed, and modules replaced by a local directory are not covered.
- The sqlite rpmdb is read immutable, so a non-empty `-wal` file is warned about and its recent
  transactions may be missing. Berkeley DB (`Packages`) and NDB (`Packages.db`) rpmdb formats are
  not decoded; they are detected and reported as skipped.
- RPM licence expressions longer than 256 characters are omitted with a warning because they do
  not fit the component field.
- Nix store paths are names, not a database; outputs and unversioned paths are skipped.
- Java/JVM (JAR manifests, Maven/Gradle), .NET/C# (NuGet, `.deps.json`), PHP/Composer,
  Swift/CocoaPods, Dart, Elixir, Snap, Flatpak, and Electron metadata are not collected yet;
  versioned filenames or strings may still become low-confidence heuristic leads.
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
| Field evidence | `docs/pilot-field.md`, `docs/pilot-dpkg.md`, `docs/pilot-rpm.md`, wiki `Field-Pilots` |
| Release procedure | `docs/release-process.md` |
| Contribution rules | `AGENTS.md`, `CONTRIBUTING.md` |
