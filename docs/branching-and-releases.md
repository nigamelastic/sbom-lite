# Branching and releases

sbom-lite uses a **main-only trunk**. `main` is the default branch, the release branch, and the
only long-lived branch. Feature work happens on short-lived branches and lands through a pull
request.

```text
task/T-11-container-cli ─┐
docs/readme-demo ────────┼──► main ──► tag vX.Y.Z
fix/scan-exit-code ──────┘   (PR + checks)
```

## Branches

| Branch | Purpose | Merge target |
|---|---|---|
| `main` | Trunk, GitHub default. Every merge is release-ready. | Pull requests only |
| `task/T-XX-short-name` | One task card from `TASKS.md`. | `main` |
| `docs/short-name` | Documentation and process changes. | `main` |
| `fix/short-name` | Bug fix. | `main` |
| `chore/short-name` | Build, CI, dependency, or repository maintenance. | `main` |
| `release/X.Y` | Optional maintenance branch for an older minor release. | Backport PRs only |

Rules:

1. Branch from an up-to-date `main`.
2. Open the pull request against `main`.
3. Never force-push `main` or rewrite reviewed history.
4. Delete the feature branch after merge.
5. Keep one logical change per pull request.

## Pull request flow

1. Claim one task in `TASKS.md` and move it to `[in progress]`, or label the change `docs`, `fix`,
   or `chore`.
2. Create `task/T-XX-short-name` from `main`.
3. Make the change, add tests and synthetic fixtures, update docs.
4. Run the full local check suite from `CONTRIBUTING.md`.
5. Open the pull request against `main` and fill in the template.
6. Required checks must pass:
   - `pr-title` — the title matches `T-XX: ...`, `docs: ...`, `fix: ...`, or another allowed type.
   - `lint, types, tests (Python 3.12|3.13|3.14)`
   - `read-only guarantee`
   - `dependency audit`
   - `dependency-review` — no high-severity dependency change.
   - `secret scan`
   - `package build`
   - `CodeQL`
7. A maintainer (`@nigamelastic`, the code owner for `*` in `.github/CODEOWNERS`) reviews and
   **approves** the pull request. Address feedback with new commits; do not rewrite reviewed
   history. Approvals are dismissed when new commits are pushed.
8. **Only the maintainer merges.** Authors and AI agents never approve or merge their own pull
   requests, including docs, dependency, and CI changes.
9. Squash-merge. The squash subject follows `T-05: add pip collector`.
10. Move the task to `[done]` once it is on `main` and no follow-up is required.

## Releases

`main` is always release-ready. A release is a version-bump pull request followed by a tag:

1. Bump the version in `pyproject.toml`, `src/sbom_lite/__init__.py`, and `CITATION.cff`; the
   version-consistency test enforces this.
2. Update `CHANGELOG.md`.
3. Open `release: vX.Y.Z` against `main` (title type `release:`).
4. The maintainer reviews, approves, and merges after CI. The maintainer tags `vX.Y.Z` from
   `main` and approves the protected `pypi` deployment.
5. The release workflow builds the artefacts, checks that the tag matches the package version,
   smoke-tests the wheel, and creates the GitHub Release.

The detailed checklist is in [`release-process.md`](release-process.md).

## Hotfixes

1. Branch `hotfix/short-name` from `main`.
2. Fix, test, and open a pull request into `main`.
3. Tag a patch release when appropriate.
4. If an older `release/X.Y` line is supported, backport with a separate pull request.

## Versioning

The project follows [Semantic Versioning](https://semver.org/):

- `0.x` releases may change the CLI, index format, or schema fields in a minor release.
- `1.0.0` starts the compatibility promise for the CLI and exported schemas.
- A deprecation is announced in `CHANGELOG.md` at least one minor release before removal.

## Enforcement

The `main` branch ruleset requires a pull request, **at least one approving review**, code-owner
review, resolved conversations, stale-approval dismissal, the checks above, and blocks force
pushes and branch deletion. `@nigamelastic` is the code owner for every path in
`.github/CODEOWNERS`. PR titles are validated by `.github/workflows/pr-title.yml`; dependency
changes by `.github/workflows/dependency-review.yml`. Rules are recorded in GitHub so they cannot
be forgotten, and here so contributors can predict them.
