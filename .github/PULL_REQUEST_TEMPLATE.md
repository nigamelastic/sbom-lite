## Task and summary

Task ID (or "docs"/"chore"): <!-- e.g. T-04 -->
What changed, in one or two sentences:

## Type of change

- [ ] New collector
- [ ] New identifier or heuristic
- [ ] Exporter or schema change
- [ ] CLI or documentation
- [ ] Bug fix
- [ ] Build, CI, or dependency update

## Definition of done

- [ ] This pull request is ready for maintainer review; the author will **not** approve or merge it.

- [ ] One task claimed and its status moved to `[review]` in `TASKS.md`.
- [ ] Tests added or updated, including a synthetic fixture where relevant.
- [ ] `ruff check src tests` passes.
- [ ] `ruff format --check src tests` passes.
- [ ] `mypy --strict src` passes.
- [ ] `bandit -c pyproject.toml -r src` passes.
- [ ] `pytest -q --cov` passes with coverage at or above 85%.
- [ ] Docs updated for user-visible changes.

## Safety review

- [ ] No writes, deletes, renames, chmod, chown, or symlink creation against the scan target.
- [ ] No subprocess call, package-manager execution, `eval`, or unpickling of untrusted input.
- [ ] No network access outside an explicit `--allow-network` path.
- [ ] Reads are bounded (8 MiB per file) and skipped files are reported.
- [ ] Credential-looking strings are redacted before they reach output, evidence, or logs.

## Honesty review

- [ ] Every inferred component has `method="inferred"`, confidence below `1.0`, an evidence
      pointer, and a plain-language note.
- [ ] No documentation, comment, or commit message claims certainty or certification.
- [ ] Output is deterministic; ordering is explicit.

## Fixtures and data

- [ ] All fixtures are synthetic.
- [ ] No real credentials, hostnames, customer paths, package hashes, or proprietary binaries.
- [ ] New bundled data records its origin and licence in `index/LICENSES.md`.

## Notes for reviewers

<!-- Anything you are unsure about, follow-ups, or decisions worth recording. -->
