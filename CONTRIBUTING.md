# Contributing to sbom-lite

Thanks for helping make invisible software visible. This project is small on purpose, and the
rules below are what keep it trustworthy.

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). Security issues go to
[SECURITY.md](SECURITY.md), **never** to a public issue.

---

## Read this first

1. [`AGENTS.md`](AGENTS.md) — the authoritative project rules.
2. [`SPEC.md`](SPEC.md) — the data contract and requirements.
3. [`TASKS.md`](TASKS.md) — pick **one** task card.
4. [`ROADMAP.md`](ROADMAP.md) — how tasks group into milestones.

The **read-only guarantee** is not negotiable: sbom-lite may never modify the thing it scans.
A change that weakens `tests/conftest.py` or the read-only guard is rejected regardless of how
useful it is.

---

## Claiming work

1. Comment on the task or open an issue saying which task ID you are taking.
2. Move that card's status to `[in progress]` in `TASKS.md`.
3. Branch from `main` as `task/T-0X-short-name`
   (for example `task/T-04-dpkg-collector`).
4. Change only the files listed on the card. If you need more, say so in the issue first.
5. When done, move the card to `[review]` and open a pull request **into `main`**.
   Releases are tagged from `main` by a maintainer; see
   [`docs/branching-and-releases.md`](docs/branching-and-releases.md).

Small fixes (typos, docs) do not need a task card, but they still need a pull request.

Process documents: [branching and releases](docs/branching-and-releases.md),
[triage](docs/triage.md), [RFCs](docs/rfc-process.md), and
[architecture decisions](docs/adr/).

---

## Development setup

Requires Python 3.12 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Run everything CI runs before you push:

```bash
ruff check src tests
ruff format --check src tests
mypy --strict src
bandit -c pyproject.toml -r src
pytest -q --cov --cov-report=term-missing
```

If a check fails, fix the cause. Do not add `# noqa`, `# type: ignore`, or a bandit `# nosec`
without a comment explaining why the exception is safe.

---

## Rules that apply to every contribution

- **Read-only.** Never write to, create, delete, rename, chmod, or symlink anything under the
  scan target. Never shell out to `docker`, `rpm`, `dpkg`, `pip`, `npm`, `gem`, `cargo`, or `go`.
  Parse files; do not execute package managers.
- **No network.** Default code paths and the whole test suite must work offline.
- **Honest confidence.** Anything not confirmed by a package database or a signed manifest gets
  `method="inferred"`, confidence below `1.0`, and an evidence pointer. Do not describe guesses
  as facts in code, comments, documentation, or commit messages.
- **Synthetic fixtures only.** No real credentials, real hostnames, real customer paths, real
  package hashes, or proprietary binaries. Generate fixtures with obviously fake names.
- **Bounded reads.** Respect the 8 MiB per-file cap and the scan-wide limits in `SPEC.md` §7.
  Skipped files are reported, never silently dropped.
- **Redaction.** Run anything that may contain a credential through `sbom_lite.redact` before it
  reaches a component, an evidence pointer, or a log line.
- **Determinism.** Same input tree must produce byte-identical output (optional timestamps
  excepted). Sort every collection before serialising it.

If a task appears to require any of the out-of-scope behaviours in `AGENTS.md` §2, stop and ask
a maintainer instead of working around it.

---

## Tests

- Put fixtures under `tests/fixtures/<collector>/` and build them from plain text files.
- Collector tests must run under the `assert_read_only` fixture so any write fails the test.
- Add a regression test for every bug fix.
- Keep coverage at or above 85%; new modules should be higher.

```python
def test_collector_never_writes(assert_read_only, fixture_root):
    components = collect_dpkg(fixture_root)
    assert components
    assert assert_read_only.violations == []
```

---

## Commits and pull requests

- Commit style: `T-05: add pip collector` — task ID prefix, imperative, under 72 characters.
- Sign off every commit (`git commit -s`). This is a lightweight statement that you wrote the
  change or have the right to submit it, matching the Apache-2.0 "Submission of Contributions"
  clause.
- One logical change per pull request. Keep the diff focused.
- Fill in the pull request template, including the read-only and fixture checkboxes.
- If you used an AI assistant, say so in the pull request. You are still responsible for the
  result, including every line you did not personally write.

Reviewers look for: correctness, read-only safety, honest confidence, deterministic output,
synthetic fixtures, tests, and documentation for user-visible changes. Expect at least one
review round; a maintainer approves and merges when the definition of done in `AGENTS.md` §6 is
met. Authors never approve or merge their own pull requests, including docs and CI changes.

Release pull requests and the `pypi` environment require explicit maintainer approval. RFCs and
ADRs require a maintainer decision before implementation.

---


## AI-assisted contributions

AI assistants are allowed. The rules are the same as for any other tool:

- **You are responsible for the result**, including code you did not personally write. Do not
  submit a change you cannot explain or test.
- **Disclose it** in the pull request description. A short "used an AI assistant for X" is enough.
- **No unreviewed bulk output.** Large generated files, speculative collectors, or documentation
  that restates the code without evidence will be rejected.
- **Never paste real scan data, credentials, hostnames, or proprietary code** into a prompt or a
  pull request. Use synthetic fixtures.
- **The read-only guarantee, honest-confidence rules, and test requirements still apply.** "The
  model wrote it" is not a reason to waive a check.

Maintainers may ask you to redo a contribution by hand or reduce its scope.

## Licensing

sbom-lite is Apache-2.0. By submitting a pull request you agree that your contribution is
licensed under Apache-2.0 (inbound = outbound) and that you have the right to submit it.

Do not paste code from another project unless its licence is compatible and the source is
credited in the pull request. Do not add bundled data without recording its origin and licence
in `index/LICENSES.md`.
