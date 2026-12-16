# Release process

Releases are tagged from `main`. The release workflow builds the artefacts and publishes them to
PyPI with trusted publishing.

## Before the release pull request

- [ ] Every card for the milestone is `[done]` or explicitly deferred in `ROADMAP.md`.
- [ ] `CHANGELOG.md` has an entry for the version, with breaking changes called out.
- [ ] The version is bumped in `pyproject.toml`, `src/sbom_lite/__init__.py`, and `CITATION.cff`.
- [ ] `README.md`, `ARCHITECTURE.md`, and `TASKS.md` describe the current state honestly.
- [ ] All checks pass locally: ruff, format, mypy, bandit, pytest with coverage.
- [ ] The read-only tests pass: `pytest -q -m read_only`.
- [ ] No synthetic fixture contains a real credential, hostname, or proprietary name.

## Release pull request

1. Create `release/vX.Y.Z` from an up-to-date `main`.
2. Bump the version in `pyproject.toml`, `src/sbom_lite/__init__.py`, and `CITATION.cff`, update
   `CHANGELOG.md`, then open `release: vX.Y.Z` against `main`.
3. Confirm required CI checks are green:
   `pr-title`, the Python 3.12–3.14 matrix, `read-only guarantee`, `dependency audit`,
   `dependency-review`, `CodeQL`, `secret scan`, and `package build`.
4. The maintainer reviews and approves the release pull request, then squash-merges it. The
   release author never self-approves or self-merges; the maintainer tags and approves the `pypi`
   deployment.
5. Merge any follow-up documentation fix through a normal pull request; never push to `main`.

## Tag and build

```bash
git checkout main
git pull --ff-only
git tag -a vX.Y.Z -m "vX.Y.Z"   # add -s if you sign tags
git push origin vX.Y.Z
```

The tag triggers `.github/workflows/release.yml`, which:

1. refuses to build if the tag does not match the version in `pyproject.toml`,
2. builds an sdist and wheel,
3. installs the wheel and checks `sbom-lite --version`,
4. creates a GitHub Release with generated notes and the artefacts attached.

If the workflow fails, delete the tag, fix the problem on `main` through a pull request, and re-tag
after the fix. Do not move a published tag.

## Verify

- `pip install sbom-lite==X.Y.Z` from PyPI in a clean virtual environment, and confirm the GitHub Release wheel installs too.
- Run `sbom-lite scan tests/fixtures/linux/combined --out /tmp/bom.json --no-timestamps`.
- Confirm the release notes mention the read-only guarantee and link `CHANGELOG.md`.
- Confirm `CITATION.cff` and the repository licence still resolve.

## PyPI

Publishing uses **trusted publishing** (OIDC), not an API token:

- The `publish-pypi` job targets the protected `pypi` environment.
- The environment allows only `v*` tags and requires maintainer approval.
- PyPI is configured with a trusted publisher for `nigamelastic/sbom-lite`, workflow
  `release.yml`, environment `pypi`.
- The job runs after the build job and before the GitHub Release job.

If publishing fails, fix the problem, delete the tag, and re-tag after the fix. A version that was
successfully uploaded cannot be reused.
