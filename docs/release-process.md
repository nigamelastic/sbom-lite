# Release process

Releases are made from `main` and tagged. The release workflow builds the artefacts; it does not
publish to PyPI yet.

## Before the release pull request

- [ ] Every card for the milestone is `[done]` or explicitly deferred in `ROADMAP.md`.
- [ ] `CHANGELOG.md` has an entry for the version, with breaking changes called out.
- [ ] The version is bumped in `pyproject.toml`, `src/sbom_lite/__init__.py`, and `CITATION.cff`.
- [ ] `README.md`, `ARCHITECTURE.md`, and `TASKS.md` describe the current state honestly.
- [ ] All checks pass locally: ruff, format, mypy, bandit, pytest with coverage.
- [ ] The read-only tests pass: `pytest -q -m read_only`.
- [ ] No synthetic fixture contains a real credential, hostname, or proprietary name.

## Release pull request

1. Open `release: vX.Y.Z` from `dev` into `main`.
2. Confirm CI is green on the pull request.
3. Merge with a **merge commit** (not squash) so `dev` and `main` share history.
4. If the release introduced commits that are not on `dev` (for example a hotfix), open a
   `chore/sync-main-into-dev` pull request into `dev` and merge it.

## Tag and build

```bash
git checkout main
git pull --ff-only
git tag -s vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
```

The tag triggers `.github/workflows/release.yml`, which:

1. refuses to build if the tag does not match the version in `pyproject.toml`,
2. builds an sdist and wheel,
3. installs the wheel and checks `sbom-lite --version`,
4. creates a GitHub Release with generated notes and the artefacts attached.

If the workflow fails, delete the tag, fix the problem on `dev` through a pull request, and re-tag
after the fix is on `main`. Do not move a published tag.

## Verify

- `pip install` the wheel from the release in a clean virtual environment.
- Run `sbom-lite scan tests/fixtures/linux/combined --out /tmp/bom.json --no-timestamps`.
- Confirm the release notes mention the read-only guarantee and link `CHANGELOG.md`.
- Confirm `CITATION.cff` and the repository licence still resolve.

## PyPI

Not yet. PyPI publication requires a separate decision because it introduces a credential and a
permanent name. Until then, users install from a clone or a GitHub Release wheel.
