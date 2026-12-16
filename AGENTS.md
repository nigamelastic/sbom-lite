# AGENTS.md — sbom-lite

**Authoritative instructions. This file wins on conflict.**

---

## 1. Mission

Build a **read-only** open-source tool that produces a Software Bill of Materials (SBOM) for machines and applications that have no source code, no build file, and no existing SBOM — the "long tail" of small-organization software.

One-sentence product: *"Know what's inside, even without the source code."*

---

## 2. Scope guard

**IN SCOPE**
- Reading package-manager databases (dpkg, rpm, apk, pip, npm, gem, cargo, Go module cache).
- Reading container images and filesystem trees in read-only mode.
- Hash-based component identification against a bundled, versioned index.
- Heuristic extraction of names/versions from binary strings and manifests.
- Exporting CycloneDX 1.5 and SPDX 2.3 JSON.
- Confidence scores, evidence pointers, and a "needs review" queue.
- Synthetic test fixtures.

**OUT OF SCOPE**
- Modifying, installing, or uninstalling anything on the target.
- Exploitation, patching, or vulnerability exploitation.
- Network scanning or reaching arbitrary hosts.
- Claiming certainty for inferred results.
- Uploading SBOMs anywhere.
- Cracking, decrypting, or bypassing licensing/DRM.

Stop and ask a human if a task appears to require any of these.

---

## 3. Technical conventions

| Area | Decision |
|---|---|
| Language | Python 3.12+ |
| Layout | `src/sbom_lite/`, `collectors/`, `identifiers/`, `exporters/`, `tests/` |
| CLI | `typer` |
| Data | `pydantic` v2; CycloneDX 1.5 and SPDX 2.3 JSON via local schema models |
| Index | Bundled JSON index, versioned, offline by default |
| Testing | `pytest`; fixtures are synthetic directories/filesystems; coverage ≥85% |
| Lint | `ruff`, `ruff format --check`, `mypy --strict src`, `bandit` |
| License | Apache-2.0 |

**Commands:**
```bash
pip install -e ".[dev]"
ruff check src tests && ruff format --check src tests
mypy --strict src
pytest -q
sbom-lite --help
```

---

## 4. Working protocol

1. Read `AGENTS.md`, `README.md`, `SPEC.md`, `ROADMAP.md`, `TASKS.md`, and
   `docs/handoff.md` (current state, verification commands, next queue).
2. Claim **one** task ID and announce it.
3. Branch `task/T-0X-short-name` from `main`, touch only listed files.
4. Build synthetic fixtures before collectors where possible.
5. Run all checks; update status to `[review]`; open a pull request into `main`.
6. **Do not merge or approve your own pull request.** A maintainer (`@nigamelastic`) must review,
   approve, and merge every change, including docs, CI, dependency updates, RFCs, ADRs, and
   releases. If feedback arrives, address it with new commits and wait for re-approval.
7. After the maintainer merges the change, set the card to `[done]` and record it in
   `docs/handoff.md`.

**Commit style:** `T-05: add dpkg collector` — task ID prefix, under 72 chars.

---

## 5. Non-negotiable rules

1. **Read-only Guarantee.** No collector may call write, mkdir, unlink, chmod, chown, symlink creation, or subprocess with write intent. Enforce with a pytest guard that monkeypatches `os` and `pathlib` write functions to raise.
2. **Label inference honestly.** Any component not confirmed by a package DB or signed manifest gets `confidence < 1.0` and evidence field `"method": "inferred"`. Never present it as fact.
3. **Bounded resource use.** Cap file reads at 8 MiB each and total scan at a documented limit; skip large files with a warning.
4. **No secrets in SBOM.** Redact any string that looks like a credential before storing hashes and evidence.
5. **No network by default.** Optional enrichment is `--allow-network` only, documented, and never includes hostnames from the target in a request unless the user opts in explicitly.
6. **Deterministic output.** Same input tree → byte-identical SBOM (timestamps excepted, and those must be optional).
7. **No exploit content.** No payloads, no proof-of-concept code.
8. **Maintainer approval.** Every pull request, RFC, ADR, and release requires an explicit
   maintainer decision. Authors never approve or merge their own changes.

---

## 6. Definition of done

- [ ] Task acceptance criteria met.
- [ ] Tests pass, including read-only guard where relevant.
- [ ] `ruff`, format check, `mypy --strict`, `pytest` all pass.
- [ ] Inferred results clearly marked.
- [ ] Fixtures synthetic.
- [ ] Docs updated for user-visible changes.
- [ ] Status moved to `[review]`.

---

## 7. Task dispatch

| ID | Task | Primary files |
|---|---|---|
| T-01 | Bootstrap + read-only guard + CI | `pyproject.toml`, `tests/conftest.py`, CI |
| T-02 | Component model + confidence + evidence | `models.py`, tests |
| T-03 | Bundled component index (synthetic) | `index/`, `indexer.py`, tests |
| T-04 | dpkg / rpm / apk collectors | `collectors/linux.py`, fixtures, tests |
| T-05 | pip / npm / gem / cargo collectors | `collectors/languages.py`, fixtures, tests |
| T-06 | Binary string + manifest heuristics | `identifiers/heuristics.py`, tests |
| T-07 | Container image layer reader (read-only) | `collectors/container.py`, tests |
| T-08 | CycloneDX 1.5 exporter | `exporters/cyclonedx.py`, tests |
| T-09 | SPDX 2.3 exporter | `exporters/spdx.py`, tests |
| T-10 | CLI, diff between scans, docs, pilot | `cli.py`, `tests/test_e2e.py`, README |
| T-11 | Container layer CLI | `cli.py`, tests |
| T-12 | Pilot corpus and metrics | `pilot.py`, `tools/run_pilot.py`, `docs/pilot.md` |
| T-13 | Manifest index build and scan | `index_build.py`, `cli.py`, `docs/index.md`, tests |
| T-14 | Scan time budget | `safefs.py`, `collectors/`, `cli.py`, tests |
| T-15 | Scan completeness in the SBOM | `models.py`, `exporters/`, `cli.py`, tests |
| T-16 | Homebrew and Nix collectors | `collectors/native.py`, `models.py`, fixtures, tests |
| T-17 | Schema validation in CI | `tests/schemas/published/`, `tests/schema_support.py`, tests |
| T-18 | Bounded `index build` | `index_build.py`, `cli.py`, `safefs.py`, tests |
| T-19 | Determinism and performance guards | `tests/`, `tools/run_pilot.py`, `docs/pilot.md` |
| T-20 | Extended read-only guard | `tests/conftest.py`, `tests/test_read_only.py` |
| T-21 | Parser fuzzing | `tests/`, `collectors/`, `identifiers/`, `pyproject.toml` |
| T-22 | De-noise inferred results | `identifiers/heuristics.py`, tests, docs |
| T-23 | Go build info in large binaries | `identifiers/buildinfo.py`, `identifiers/heuristics.py`, tests, docs |
| T-24 | Count each skipped path once | `collectors/base.py`, `cli.py`, tests, docs |
| T-25 | Debian dpkg field validation (amd64, arm64) | `docs/pilot-dpkg.md`, README, pilot docs, handoff |
| T-26 | Secret scanning in CI and tests | `tests/test_secret_hygiene.py`, `.github/workflows/ci.yml`, `docs/secret-hygiene.md` |
| T-27 | Verify release artifacts in CI | `tools/check_dist.py`, `.github/workflows/ci.yml`, docs |
| T-28 | Read the sqlite rpm database | `collectors/linux.py`, `collectors/base.py`, tests, `docs/pilot-rpm.md` |
| T-29 | Field pilot: Go binary under 8 MiB | `docs/pilot-go-small.md`, docs, wiki |
| T-30 | RPM field pilot on arm64 | `docs/pilot-rpm.md`, docs, wiki |
| T-31 | Report NDB rpm databases honestly | `collectors/linux.py`, tests, docs |
| T-32 | Pin GitHub Actions to commit SHAs | `.github/workflows/*.yml`, docs |
| T-33 | Field pilot: large non-Go binary | `docs/pilot-large-non-go.md`, docs, wiki |
| T-34 | Field pilot: Java JAR and .NET package | `docs/pilot-java-dotnet.md`, docs, wiki |
| T-35 | Enforce maintainer review and fix citation version | `CITATION.cff`, `.github/`, process docs, tests |

**Current queue:** T-01–T-34 are done. T-35 (maintainer-review enforcement and citation fix) is
open for maintainer review. M7 draft RFC 0001 (PR #71) and proposed ADR 0007 (PR #75) are open
for review; do not add M7 implementation cards until the RFC is accepted. Maintainer approval is
required on every PR. See [`docs/handoff.md`](docs/handoff.md) section 4.

---

## 8. Stop conditions

- A collector needs to write to the target to work.
- A fixture contains a real credential or a real internal hostname.
- A task asks for certainty language about a heuristic result.
- Optional network enrichment would reveal target data without explicit opt-in.
- You find a real vulnerability in a dependency — report privately.

---

## 9. Vocabulary

| Term | Meaning here |
|---|---|
| SBOM | Machine-readable ingredients list of software components. |
| Collector | Module that reads one source of component information. |
| Inferred | Guessed from evidence, not confirmed by a package database. |
| Evidence pointer | Where the guess came from (file path + line/offset). |
| Confidence | 0.0–1.0 trust level; 1.0 reserved for confirmed sources. |
