# TASKS.md — sbom-lite

Claim one card. **Read-only guarantee applies to every task.** Status: `[planned]` → `[in progress]` → `[review]` → `[done]`.

---

## T-01 — Bootstrap, read-only guard, CI `[review]`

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

## T-02 — Component model `[review]`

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

## T-03 — Bundled synthetic index `[review]`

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

## T-04 — dpkg / rpm / apk collectors `[review]`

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

## T-05 — Language package collectors `[review]`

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

## T-06 — Heuristics and inference `[review]`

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

## T-07 — Container image layer reader `[review]`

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

## T-08 — CycloneDX exporter `[review]`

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

## T-09 — SPDX exporter and diff `[review]`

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

## T-14 — Enforce the scan time budget `[review]`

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

## T-15 — Record scan completeness in the SBOM `[review]`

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
