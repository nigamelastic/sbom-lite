# TASKS.md — sbom-lite

Claim one card. **Read-only guarantee applies to every task.** Status: `[planned]` → `[in progress]` → `[review]` → `[done]`.

**Current queue:** T-01–T-34 are `[done]`; T-35 is `[review]`. M7 draft RFC 0001 (PR #71) and
proposed ADR 0007 (PR #75) are open for review; do not add M7 cards until the RFC is accepted.
Every PR needs maintainer approval. See [`docs/handoff.md`](docs/handoff.md) section 4.

---

## T-01 — Bootstrap, read-only guard, CI `[done]`

**Steps**
1. `pyproject.toml`: Python ≥3.12, typer, pydantic v2; dev extras pytest, ruff, mypy, bandit, pip-audit.
2. `tests/conftest.py`: fixture `assert_read_only` monkeypatching `pathlib.Path.write_text/write_bytes/mkdir/unlink`, `os.mkdir/os.remove/os.chmod/os.chown/os.symlink`, and `subprocess.Popen` to raise on any call during collector tests.
3. CI workflow: ruff, format check, mypy, pytest, bandit.
4. Trivial smoke test proving the guard fires when a write is attempted.

**Acceptance criteria**
- Guard demonstrably raises on a write attempt.
- Clean install and all checks pass.

**Files:** as listed. **Estimate:** 2 h. **Depends on:** none.

---

## T-02 — Component model `[done]`

**Steps**
1. `models.py`: `Component` per SPEC §5, `Evidence` model, `Method` enum.
2. Validators: confidence 0.0–1.0, `needs_review` auto-true when confidence < 0.7, `notes` non-empty for inferred.
3. Deterministic `purl` builder from name/version/type.
4. Tests for bounds, auto-review, purl generation.

**Acceptance criteria**
- All SPEC §5 fields present and validated.
- Inferred components cannot have confidence 1.0.

**Files:** `models.py`, tests. **Estimate:** 2 h. **Depends on:** T-01.

---

## T-03 — Bundled synthetic index `[done]`

**Steps**
1. `index/index.json` with 20 synthetic components (name, version, sha256, purl, license).
2. `index/VERSION`, `index/LICENSES.md` explaining all data is synthetic and how to replace it.
3. `indexer.py`: `load_index(path)`, `lookup(sha256)`, `lookup_many(hashes)`.
4. Tests: exact match, miss, duplicate hash handling, malformed index error.

**Acceptance criteria**
- No real component hashes or copyrighted data in the index.
- Deterministic ordering of results.

**Files:** `index/`, `indexer.py`, tests. **Estimate:** 2 h. **Depends on:** T-02.

---

## T-04 — dpkg / rpm / apk collectors `[done]`

**Steps**
1. `collectors/linux.py`: parse synthetic fixture trees for `/var/lib/dpkg/status`, `/var/lib/rpm/`, `/lib/apk/db/installed`.
2. Mark signed DB entries confidence 1.0, unsigned 0.9, method `package_db`.
3. Handle absent files gracefully.
4. Synthetic fixtures with 3–5 packages each.

**Acceptance criteria**
- Correct names, versions, licenses from fixtures.
- Read-only guard passes for every collector.
- Missing DB returns empty list, no error.

**Files:** `collectors/linux.py`, fixtures, tests. **Estimate:** 3 h. **Depends on:** T-02.

---

## T-05 — Language package collectors `[done]`

**Steps**
1. `collectors/languages.py`: pip (`*.dist-info/METADATA`), npm (`node_modules/*/package.json`), gem (`specifications/*.gemspec`), cargo (`Cargo.lock`), Go (`go.mod` + module cache dirs).
2. Never execute package managers. Parse files only.
3. Synthetic fixture tree with all five ecosystems.
4. Tests for each, including missing/partial metadata.

**Acceptance criteria**
- All five ecosystems produce Components with correct versions.
- Zero subprocess calls.
- Read-only guard passes.

**Files:** `collectors/languages.py`, fixtures, tests. **Estimate:** 4 h. **Depends on:** T-02.

---

## T-06 — Heuristics and inference `[done]`

**Steps**
1. `identifiers/heuristics.py`: hash lookup against bundled index; binary string extraction for `name-version` patterns; manifest filename/version inference.
2. Every heuristic result: `method="inferred"`, confidence 0.2–0.8, evidence pointer with file path and offset/line, plain-language note.
3. Bound reads at 8 MiB; count skipped large files.
4. Redact credential-looking strings before storing evidence.
5. Tests for a synthetic binary-like file with embedded version strings and a fake secret.

**Acceptance criteria**
- No heuristic result has confidence 1.0.
- Fake secret does not appear in output.
- Large-file skip is reported.

**Files:** `identifiers/`, tests. **Estimate:** 4 h. **Depends on:** T-03.

---

## T-07 — Container image layer reader `[done]`

**Steps**
1. `collectors/container.py`: read an exported layer directory (already unpacked by the user) — **do not invoke docker or crane**.
2. Reuse linux/language collectors on the layer root.
3. Handle duplicate paths across layers with a documented precedence rule.
4. Synthetic two-layer fixture.

**Acceptance criteria**
- Components from both layers merged with correct precedence.
- No external tool invoked; no writes.
- Read-only guard passes.

**Files:** `collectors/container.py`, fixtures, tests. **Estimate:** 3 h. **Depends on:** T-04, T-05.

---

## T-08 — CycloneDX exporter `[done]`

**Steps**
1. `exporters/cyclonedx.py`: produce CycloneDX 1.5 JSON with `bomFormat`, `specVersion`, `serialNumber` optional, `components[]` with type, name, version, purl, hashes, licenses, properties for confidence/method/evidence.
2. `--no-timestamps` omits all time fields.
3. Escape all strings properly; deterministic ordering.
4. Validate against a vendored minimal schema check in tests.

**Acceptance criteria**
- Output has correct `specVersion: "1.5"`.
- Two runs with `--no-timestamps` are byte-identical.
- Confidence/method visible as properties.

**Files:** `exporters/cyclonedx.py`, tests. **Estimate:** 3 h. **Depends on:** T-02.

---

## T-09 — SPDX exporter and diff `[done]`

**Steps**
1. `exporters/spdx.py`: SPDX 2.3 JSON with `spdxVersion`, `dataLicense`, `packages[]`, `relationships`, checksums, `licenseConcluded` only when known.
2. `diff.py`: added/removed/changed components between two SBOM JSON files.
3. Tests for schema fields and three diff cases.

**Acceptance criteria**
- `spdxVersion: "SPDX-2.3"` present.
- No invented license where unknown — use `NOASSERTION`.
- Diff reports correct counts.

**Files:** `exporters/spdx.py`, `diff.py`, tests. **Estimate:** 3 h. **Depends on:** T-02.

---

## T-10 — CLI, review command, docs, pilot `[done]`

**Steps**
1. `cli.py`: `scan`, `review`, `index build` commands per SPEC §8.
2. `review` prints low-confidence items in plain language with "how we guessed" and "how to verify".
3. End-to-end test on a synthetic mini filesystem tree.
4. README quickstart, `docs/safety-review.md`, `docs/limitations.md` (states this is an inventory aid, not a certified SBOM).
5. Record precision/recall from the 20-app corpus.

All CLI commands, the pilot corpus, and precision/recall measurement are implemented and tested.

**Acceptance criteria**
- E2E passes with read-only guard active.
- Non-expert can produce an SBOM from the sample tree in <10 min.
- No certainty or certification claim in docs.

**Files:** `cli.py`, tests, docs. **Estimate:** 4 h. **Depends on:** T-01–T-09.

---

## T-11 — Container layer CLI `[done]`

**Steps**
1. Add a `layers` command that accepts two or more pre-unpacked layer directories in image order.
2. Reuse `collect_container`, the exporters, and the read-only guard with every layer protected.
3. Add CLI tests for merged output, SPDX output, and an output path inside a layer.

**Acceptance criteria**
- Later layers win and stale components are absent from the exported SBOM.
- Writing inside any layer fails with exit code 3.
- No external container tool is invoked.

**Files:** `cli.py`, tests. **Estimate:** 2 h. **Depends on:** T-07.

---

## T-12 — Pilot corpus and precision/recall `[done]`

**Steps**
1. Add a generator for a synthetic 20-app corpus with ground-truth component lists.
2. Run `collect_linux`, `collect_languages`, and `collect_identifiers` over it.
3. Record precision and recall, per method, in `docs/pilot.md`.
4. Add a CI check that the corpus generator is deterministic.

**Acceptance criteria**
- Results are recorded with the tool version and commit.
- The document states that the corpus is synthetic, not field data.
- No certainty or certification claim appears in the results.

**Files:** `tools/`, `docs/pilot.md`, tests. **Estimate:** 4 h. **Depends on:** T-06.

---

## T-13 — Manifest-driven index build and scan `[done]`

**Steps**
1. Add an explicit `--manifest` mode to `index build` for files without a versioned filename.
2. Validate manifest paths, schema, file size, and package identity.
3. Add `scan --index FILE` so a local index can be used without replacing the bundled one.
4. Document the format, licensing rules, and examples in `docs/index.md`.

**Acceptance criteria**
- Manifest entries produce correct digests and purls.
- Absolute and escaping paths are rejected.
- `scan --index` finds a manifest-indexed file with method `hash_index` and confidence `0.95`.
- Output stays deterministic and the read-only guard remains active.

**Files:** `index_build.py`, `cli.py`, `docs/index.md`, tests. **Estimate:** 3 h. **Depends on:** T-03, T-06.

---

## T-14 — Enforce the scan time budget `[done]`

**Steps**
1. Add a monotonic `Deadline` to `safefs` and check it during the bounded walk.
2. Thread the deadline through Linux, language, identifier, and container collection.
3. Add `--max-seconds` to `scan` and `layers`, defaulting to 600 seconds.
4. Report budget expiry as an incomplete scan: warning, skipped-path record, and exit code `4`.

**Acceptance criteria**
- A scan that finishes inside the budget is unchanged and still exits `0`.
- A scan that hits the budget stops promptly, writes partial output, and says it is incomplete.
- Expiry is covered by tests with an injected clock, so the suite never sleeps.
- The read-only guarantee stays active, and output remains deterministic when the scan completes.

**Files:** `safefs.py`, `collectors/*.py`, `identifiers/heuristics.py`, `cli.py`, tests, docs.
**Estimate:** 2 h. **Depends on:** T-01, T-10.

---

## T-15 — Record scan completeness in the SBOM `[done]`

**Steps**
1. Distinguish a time-budget stop from the 100,000-file cap in the safe walk.
2. Carry an incomplete reason through collectors and mark file-capped scans incomplete.
3. Add `ScanStatus` to CycloneDX (`metadata.properties`) and SPDX (`creationInfo.comment`).
4. Exit `4` for either limit and document the machine-readable markers.
5. Make `diff` and `review` warn when an input SBOM is marked incomplete.

**Acceptance criteria**
- A complete scan records `sbom-lite:scan:complete=true` (or the SPDX equivalent).
- A timed-out or file-capped scan records `false` with a reason and still writes partial output.
- Both formats validate against the test schemas with the added status fields.
- Existing scans without status stay byte-identical when the argument is omitted.
- `diff` surfaces incomplete inputs instead of comparing them silently, and `review` warns that it
  may miss components.

**Files:** `models.py`, `safefs.py`, `collectors/*.py`, `exporters/*.py`, `cli.py`, tests, docs.
**Estimate:** 2 h. **Depends on:** T-14.

---

## T-16 — Homebrew and Nix collectors `[done]`

**Steps**
1. Add `collectors/native.py` and wire it into `scan` next to the Linux collectors.
2. Homebrew: read `Cellar/<name>/<version>/INSTALL_RECEIPT.json` under `/opt/homebrew`,
   `/usr/local/Cellar`, and `/home/linuxbrew/.linuxbrew/Cellar`. When the receipt is missing or
   malformed, fall back to the `Cellar/<name>/<version>` directory pair.
3. Nix: parse `/nix/store/<hash>-<name>-<version>` entry names; skip `.drv`, `-source`, `-doc`,
   `-man`, and `-dev` outputs, and entries with no usable version.
4. Add `brew` to `KNOWN_PURL_TYPES`. Keep Nix components as `generic` with a `nix` qualifier
   rather than inventing a purl type that the Package URL registry does not define.
5. Confidence: Homebrew receipt `0.9` with method `package_db` (unsigned ceiling); Homebrew
   directory fallback and Nix store names `0.8` with method `inferred` and an evidence path.
   Nothing reaches `1.0`.
6. Synthetic fixtures for both layouts, a malformed receipt, and a `.drv`-only store.

**Acceptance criteria**
- Fixtures yield exact names and versions, deduplicated, in deterministic order.
- A missing or malformed Homebrew receipt degrades to the directory pair instead of failing.
- No purl type outside the Package URL registry is emitted.
- The read-only guard passes for both collectors.
- Coverage for the new module is ≥85%.

**Files:** `collectors/native.py`, `collectors/container.py`, `collectors/__init__.py`,
`models.py`, `cli.py`, fixtures, tests.
**Estimate:** 3 h. **Depends on:** T-04.

---

## T-17 — Schema validation in CI `[done]`

**Steps**
1. Vendor the published CycloneDX 1.5 and SPDX 2.3 JSON Schemas under `tests/schemas/`, recording
   the source URL and SHA-256 of each file.
2. Use the existing `jsonschema` dev dependency and validate real output for the combined
   fixture, an inferred-heavy scan, and an incomplete scan.
3. Validate that extra `sbom-lite:*` properties still satisfy the schemas.
4. Run the check inside the existing pytest job; do not add a workflow.
5. Document how and when to refresh the vendored schemas, with source URLs and checksums.

**Acceptance criteria**
- Valid output passes both schemas.
- A deliberately mutated document fails the same validation, proving the check is live.
- Tests never fetch a schema at runtime.
- The suite stays offline, deterministic, and within its current runtime budget.

**Files:** `tests/schemas/published/`, `tests/schema_support.py`,
`tests/test_schema_validation.py`, `tests/test_exporters.py`, `tests/test_cli.py`.
**Estimate:** 2 h. **Depends on:** T-08, T-09.

---

## T-18 — `index build` time budget and progress `[done]`

**Steps**
1. Add `--max-seconds` to `index build` and thread a `Deadline` through the build walk.
2. Print progress to stderr: files seen, hashed, and skipped.
3. On expiry, stop, print the reason, and exit `4`. Never write a partial index silently, because
   the index format has no completeness marker.
4. Skip files above the 8 MiB cap with a counted warning, matching `scan`.
5. Tests use an injected clock; the suite must not sleep.

**Acceptance criteria**
- A build inside the budget is unchanged and exits `0`.
- An expired build writes no output file and exits `4` with a plain-language reason.
- Output is byte-identical for identical inputs.
- The read-only guard stays active.

**Files:** `index_build.py`, `cli.py`, `safefs.py`, tests, `docs/index.md`.
**Estimate:** 2 h. **Depends on:** T-13, T-14.

---

## T-19 — Determinism and performance guards `[done]`

**Steps**
1. Prove byte-identical output: run `scan` twice with `--no-timestamps` over the combined fixture
   and over the pilot corpus, and compare bytes.
2. Repeat for `layers`, `index build`, and both exporters.
3. Add a generous absolute ceiling for scanning the 20-app pilot corpus and record the measured
   time in `docs/pilot.md` with the version and commit.
4. Make `tools/run_pilot.py` the single source for those numbers so they can be reproduced.
5. Keep timestamps out of the comparison; they remain the only permitted difference.

**Acceptance criteria**
- Any nondeterminism fails a test, not a review.
- The ceiling is loose enough to stay stable on shared CI runners but catches order-of-magnitude
  regressions.
- No test sleeps or depends on wall-clock timing beyond the ceiling assertion.

**Files:** `tests/`, `tools/run_pilot.py`, `docs/pilot.md`.
**Estimate:** 2 h. **Depends on:** T-10, T-13.

---

## T-20 — Extend the read-only guard `[done]`

**Steps**
1. Extend `assert_read_only` to `shutil.copy*`, `shutil.move`, `shutil.rmtree`,
   `builtins.open` in write/append modes, `tempfile.*` created inside target roots, and
   `os.rename`, `os.replace`, `os.link`, `os.truncate`, `os.utime`.
2. Allow writes under `tmp_path` so tests can still build fixtures.
3. Add one negative test per guarded function proving the guard fires.
4. Run the entire collector and CLI suite under the extended guard.

**Acceptance criteria**
- Every guarded function demonstrably raises when called inside a target tree.
- The existing suite passes without false positives.
- The guard's behaviour is documented in `docs/safety-review.md`.

**Files:** `tests/conftest.py`, `tests/test_read_only.py`, `docs/safety-review.md`.
**Estimate:** 2 h. **Depends on:** T-01.

---

## T-21 — Fuzz the parsers `[done]`

**Steps**
1. Add `hypothesis` to the dev extras and cap examples and deadlines so the suite stays fast.
2. Write property tests for the dpkg deb822 parser, npm `package.json`, gem specifications,
   `Cargo.lock`, and the container layer precedence rule.
3. Assert every parser either returns components or raises a typed collector error — never an
   unhandled exception, and never a read beyond the 8 MiB cap.
4. Keep the suite offline and deterministic; no network, no sleeps.

**Acceptance criteria**
- Arbitrary bytes cannot crash a collector.
- Failures shrink to a minimal reproducing input.
- The full suite still runs in a few seconds on CI.

**Files:** `tests/`, `collectors/`, `identifiers/`, `pyproject.toml`.
**Estimate:** 3 h. **Depends on:** T-04, T-05.

---

## T-22 — De-noise inferred results `[done]`

**Steps**
1. Do not infer from symlink paths; the target is already walked under its real path, so a
   symlinked library currently produces a second component with the SONAME as its version.
2. Reject binary-string candidates whose name is all uppercase or contains an underscore; these
   are usually ELF symbol versions (`LIBXML2_2.4.30`, `LIBPAM_EXTENSION_1.1.1`) or protocol
   tokens (`TLS`), not component names.
3. Keep filename inference for legitimate names that contain underscores
   (`libgdbm_compat.so.4.0.0`).
4. Add synthetic tests for symlinks, symbol-version strings, and mixed-case banners, then
   re-run the field pilot to record the change.

**Acceptance criteria**
- A symlink and its target produce one inferred component, not two.
- Symbol-version and all-caps protocol strings no longer appear in the inferred layer.
- `Bash 5.3.9`, `BusyBox 1.37.0`, and `libgdbm_compat.so.4.0.0` still appear.
- The full suite and read-only guard pass.

**Files:** `identifiers/heuristics.py`, `tests/test_identifiers.py`, fixtures, `docs/`.
**Estimate:** 2 h. **Depends on:** T-06.

---

## T-23 — Read Go build info from large binaries `[done]`

**Steps**
1. Parse the Go build-info blob: inline strings, module lines, replacements, and the Go
   standard-library version.
2. Locate `.go.buildinfo` through the ELF section-header table and read only that section, so an
   application binary above the 8 MiB per-file cap can be covered without reading the whole file.
3. Emit the main module, Go standard library, and module dependencies as `inferred` components at
   0.8 with file-offset evidence, and keep the large file in the skipped report with a reason that
   says only the build-info section was read.
4. Add synthetic ELF fixtures and Hypothesis fuzzing for the parser and the section reader, then
   re-run the Gitea and Miniflux field targets.

**Acceptance criteria**
- Gitea and Miniflux application binaries contribute their main module and Go dependency graph.
- No single file read exceeds the 8 MiB cap; the ELF header, section table, string table, and
  build-info section are each bounded.
- Malformed ELF or build-info bytes return no components and cannot crash the scan.
- Confirmed package counts stay at 87/87 and 18/18; the full suite and read-only guard pass.

**Files:** `identifiers/buildinfo.py`, `identifiers/heuristics.py`, tests, docs.
**Estimate:** 3 h. **Depends on:** T-06, T-22.

---

## T-24 — Count each skipped path once `[done]`

**Steps**
1. De-duplicate skip records by relative path when `scan` assembles collector results, keeping the
   first recorded reason in deterministic walk order.
2. Count unique paths in `sbom-lite:scan:skipped`, the stderr note, and SPDX rather than
   per-walk events.
3. Add a CLI regression test over a tree with a dangling symlink; both the language and identifier
   walks see it, but the status must report one path.
4. Refresh the field-pilot skip table and finding now that Gitea reports 121 and Miniflux 120.

**Acceptance criteria**
- A tree with one dangling symlink reports `sbom-lite:scan:skipped=1`, not 2.
- Gitea and Miniflux skip counts drop from 240/239 to 121/120 with no other change.
- Component counts and completeness are unchanged; all checks pass.

**Files:** `collectors/base.py`, `cli.py`, `tests/test_cli.py`, docs.
**Estimate:** 1 h. **Depends on:** T-01, T-22, T-23.

---

## T-25 — Validate dpkg on Debian amd64 and arm64 `[done]`

**Steps**
1. Pull the pinned Debian 12.15 slim rootfs artefacts for amd64 and arm64 from the official
   debuerreotype artifacts, and record the branch commit and tarball SHA-256.
2. Scan both offline with `main` (v0.7.0 plus T-24) and compare every `(name, version)` pair with
   `/var/lib/dpkg/status`.
3. Record the inferred layer, skips, determinism, and scan time in `docs/pilot-dpkg.md`.
4. Update the pilot limitations, README evaluation row, and handoff with the dpkg and non-amd64
   evidence.

**Acceptance criteria**
- 88/88 exact packages on both architectures; no missing, extra, or version-mismatched entries.
- Scans are complete, offline, deterministic, and finish well inside the time budget.
- The report records artifact provenance and states what remains unmeasured: RPM, running-system
  state, and absolute internal symlinks.

**Files:** `docs/pilot-dpkg.md`, README, pilot docs, handoff. **Estimate:** 2 h.
**Depends on:** T-04, T-24.

---

## T-26 — Secret scanning in CI and tests `[done]`

**Steps**
1. Scan the working tree and full git history with TruffleHog 3.100.1 (pinned checksum), offline and
   without sending any candidate credential to a third-party verifier.
2. Add a pytest hygiene guard over tracked files for high-confidence token formats and personal
   absolute paths, with synthetic redaction fixtures explicitly allowlisted.
3. Add a CI job that runs TruffleHog over full history on pushes, pull requests, and a weekly
   schedule.
4. Record scope, findings, and the allowlist policy in `docs/secret-hygiene.md`; remove unrelated
   third-party PII found in generated documentation.

**Acceptance criteria**
- TruffleHog full history reports zero findings except the explicitly ignored synthetic redaction
  fixture.
- The pytest guard fails on a synthetic AWS key and passes the repository.
- CI runs both checks; no broad file exclusion hides source files.

**Files:** `tests/test_secret_hygiene.py`, `.github/workflows/ci.yml`, `docs/secret-hygiene.md`.
**Estimate:** 2 h. **Depends on:** T-01, T-17.

---

## T-27 — Verify release artifacts in CI `[done]`

**Steps**
1. Add `tools/check_dist.py` to inspect a built wheel and sdist for caches, virtualenvs, `.env`
   files, keys, scan outputs, and unexpected wheel members.
2. Add a `package build` CI job that builds the sdist and wheel, runs `twine check`, inspects the
   contents, installs the wheel in a clean venv, and smoke-scans the committed fixture tree.
3. Make the job a required check alongside the existing CI jobs.
4. Record the build checks in the release process and secret-hygiene notes.

**Acceptance criteria**
- A wheel containing a file outside `sbom_lite/` or its `dist-info` fails the check.
- An sdist containing a cache, virtualenv, `.env`, key, or scan output fails the check.
- The wheel installs in a clean venv and produces a complete 8-component fixture scan.
- The release process lists the new required check.

**Files:** `tools/check_dist.py`, `.github/workflows/ci.yml`, docs. **Estimate:** 1 h.
**Depends on:** T-01, T-17.

---

## T-28 — Read the sqlite rpm database `[done]`

**Steps**
1. Read `var/lib/rpm/rpmdb.sqlite` (and the `/usr/lib/sysimage/rpm` location) with SQLite
   `mode=ro&immutable=1`; never execute `rpm`, never write to the target.
2. Parse the bounded RPM header prefix for `NAME`, `VERSION`, `RELEASE`, and `LICENSE`, keep the
   existing text-export path, and report Berkeley DB/NDB formats as unsupported.
3. Add synthetic sqlite fixtures, read-only and no-write assertions, package/header caps, deadline
   handling, and fuzz coverage.
4. Validate against a Rocky 9 container rootfs with the rootfs `rpm -qa` as independent ground
   truth; record the result in `docs/pilot-rpm.md`.

**Acceptance criteria**
- A sqlite rpmdb yields the same `(name, version-release)` pairs as `rpm -qa` on the field rootfs.
- SQLite is opened read-only and immutable; no `-wal`/`-shm` side files are created by the scan.
- Text exports and the existing binary-database warning keep working.
- Header reads, package count, and scan time remain bounded and documented.

**Files:** `collectors/linux.py`, `collectors/base.py`, tests, `docs/pilot-rpm.md`, docs.
**Estimate:** 4 h. **Depends on:** T-02, T-04.

---

## T-29 — Field pilot: Go binary under 8 MiB `[done]`

**Steps**
1. Pick a public Go application release whose binary is below the 8 MiB read cap, pin the release
   archive and binary by SHA-256, and record the `go version -m` ground truth.
2. Scan the extracted binary offline and compare the main module, standard library, and every
   dependency with `go version -m`; verify evidence offsets point at header lines.
3. Record provenance, results, review queue, determinism, and limitations in
   `docs/pilot-go-small.md`.
4. Update README, handoff, roadmap, changelog, and the wiki Field-Pilots page.

**Acceptance criteria**
- The small-file build-info path is exercised (whole file under 8 MiB, no ELF-section read).
- Module identities match `go version -m` exactly; all components remain `inferred` at 0.8.
- Scan is complete, has no skipped paths, and is byte-identical on repeat.

**Files:** `docs/pilot-go-small.md`, docs, wiki. **Estimate:** 1 h. **Depends on:** T-23.

---

## T-30 — RPM field pilot on arm64 `[done]`

**Steps**
1. Pull the pinned Rocky Linux 9 aarch64 container base, record the artifact SHA-256, OCI manifest,
   layer digest, and rootfs size.
2. Scan offline with `sbom-lite` and compare every RPM `(name, version)` pair against `rpm -qa` run
   by the x86_64 measurement helper against the arm64 rpmdb (the database format is
   architecture-independent; no arm64 binary is executed).
3. Extend `docs/pilot-rpm.md` with amd64/arm64 results, licences, skips, timing, determinism, and
   limitations.
4. Update README, handoff, roadmap, changelog, and the wiki Field-Pilots page.

**Acceptance criteria**
- 147/147 ARM64 rpmdb identities match `rpm -qa`; no missing, extra, or version mismatches.
- Scan is complete, deterministic, and reports the same 144 licence expressions and 3 omissions.
- The report states that the tree is read as data on an x86_64 host.

**Files:** `docs/pilot-rpm.md`, docs, wiki. **Estimate:** 1 h. **Depends on:** T-28, T-29.

---

## T-31 — Report NDB rpm databases honestly `[done]`

**Steps**
1. Detect `var/lib/rpm/Packages.db` and `/usr/lib/sysimage/rpm/Packages.db` (RPM NDB format)
   when no sqlite or text rpmdb is readable, and emit a warning that the format is unsupported.
2. Keep behavior unchanged for text exports, binary Berkeley DB (`Packages`), and sqlite rpmdb.
3. Add synthetic tests for both NDB locations and a mixed tree with sqlite plus NDB.
4. Update limitations, handoff, roadmap, changelog, and wiki.

**Acceptance criteria**
- An NDB-only tree returns no components and a warning naming the NDB database.
- A sqlite rpmdb alongside an NDB file still reports sqlite packages with no unsupported warning.
- Existing text-export and binary-database tests remain green.

**Files:** `collectors/linux.py`, tests, docs. **Estimate:** 1 h. **Depends on:** T-04, T-28.

---

## T-32 — Pin GitHub Actions to commit SHAs `[done]`

**Steps**
1. Resolve every third-party action used by the CI, CodeQL, dependency-review, and release
   workflows to its current release commit, keeping a version comment for updates.
2. Pin the PyPI trusted-publishing action to its commit on `release/v1` instead of the moving
   branch.
3. Keep Dependabot's GitHub Actions updates enabled and document the pinning policy.
4. Validate the workflows on a pull request, including CodeQL, dependency review, secret scan,
   package build, and release-workflow syntax.

**Acceptance criteria**
- No workflow uses a mutable tag or branch for an external action.
- The release workflow still uses OIDC trusted publishing (no token, no secrets added).
- All required checks pass with the pinned SHAs.

**Files:** `.github/workflows/*.yml`, docs. **Estimate:** 1 h. **Depends on:** T-01, T-26.

---

## T-33 — Field pilot: large non-Go binary `[done]`

**Steps**
1. Pick a public non-Go application release above the 8 MiB cap, pin the archive and binary by
   SHA-256, and confirm it has no Go build info or package-metadata section.
2. Scan the extracted binary offline; record components, skipped paths, completeness, timing,
   determinism, and the skip reason.
3. Record provenance, findings, and limitations in `docs/pilot-large-non-go.md`.
4. Update README, handoff, roadmap, changelog, and wiki Field-Pilots.

**Acceptance criteria**
- The binary is reported as skipped for the read cap, with zero invented components.
- The report distinguishes the measured gap from a regression and links it to M7 scope.
- No code or contract changes are needed for the report.

**Files:** `docs/pilot-large-non-go.md`, docs, wiki. **Estimate:** 1 h. **Depends on:** T-23, T-29.

---

## T-34 — Field pilot: Java JAR and .NET package `[done]`

**Steps**
1. Pin one public Java JAR and one public NuGet package by SHA-256 and record the embedded
   Maven/manifest and `.nuspec` metadata.
2. Scan both extracted trees offline and record components, confidence, skipped paths,
   completeness, timing, and determinism.
3. Document what is currently recognized (heuristic filename lead for Java; nothing for .NET),
   what metadata is ignored, and the bounded archive-reading requirements for a future collector.
4. Update README, limitations, handoff, roadmap, changelog, and wiki Field-Pilots.

**Acceptance criteria**
- Java scan produces only the versioned-filename heuristic lead at 0.5.
- .NET scan produces zero components with no false positives and reports complete.
- No JAR/NuGet archive is extracted to disk by the scanner; both scans are deterministic.
- The report states that no Java/JVM or .NET/C# collector exists yet.

**Files:** `docs/pilot-java-dotnet.md`, docs, wiki. **Estimate:** 1 h. **Depends on:** T-22, T-06.

---

## T-35 — Enforce maintainer review and fix citation version `[review]`

**Steps**
1. Require a maintainer approval and code-owner review on `main`; keep required checks green and
   block self-merge/self-approval.
2. Update contribution, governance, branching/release, and agent instructions so every PR, RFC,
   ADR, and release explicitly goes through the maintainer (`@nigamelastic`).
3. Fix `CITATION.cff` version/date drift (was 0.6.0) and add a test that `pyproject.toml`,
   `sbom_lite.__version__`, and `CITATION.cff` agree, including the changelog release date.
4. Update the PR template, README maintenance notes, and handoff with the required-review rule.

**Acceptance criteria**
- The `main` ruleset requires at least one approving review, code-owner review, stale-review
  dismissal, and resolved conversations.
- `CITATION.cff` reports 0.8.0 and 2026-12-14, matching the package and changelog.
- A version-consistency test fails if any of the three metadata sources drifts.
- Process docs state that authors (including AI agents) never merge or approve their own changes.

**Files:** `CITATION.cff`, `.github/`, `AGENTS.md`, `CONTRIBUTING.md`, `GOVERNANCE.md`, docs, tests.
**Estimate:** 1 h. **Depends on:** T-01, T-17.
