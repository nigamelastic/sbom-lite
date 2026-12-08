# Branching and releases

sbom-lite uses a small integration-branch model, similar to projects such as Home Assistant:
`dev` is the default branch where work lands, and `main` is the release branch.

```text
task/T-11-container-cli ─┐
docs/project-management ─┼──► dev ──► main ──► tag vX.Y.Z
fix/... ─────────────────┘        (PR)      (release PR)
```

## Branches

| Branch | Purpose | Who merges into it |
|---|---|---|
| `dev` | Integration branch, GitHub default. All feature work lands here. | Pull requests only |
| `main` | Release branch. Every commit on `main` is a released or release-ready state. | `dev` via release PR, or a `hotfix/*` PR |
| `task/T-XX-short-name` | One task card from `TASKS.md`. | PR into `dev` |
| `docs/short-name` | Documentation and process changes. | PR into `dev` |
| `fix/short-name` | Non-urgent bug fix. | PR into `dev` |
| `hotfix/short-name` | Urgent production fix. | PR into `main`, then back-merged into `dev` |
| `release/X.Y` | Maintenance branch for an older minor release. | Backport PRs only |

Rules:

1. Branch from `dev` unless you are fixing a released version.
2. Open the pull request against `dev`. Release and hotfix pull requests target `main`.
3. Never force-push a shared branch. Rewrite your own feature branch only before review.
4. Delete the feature branch after merge.
5. Keep one logical change per pull request.

## Pull request flow

1. Claim one task in `TASKS.md` and move it to `[in progress]`.
2. Create `task/T-XX-short-name` from `dev`.
3. Make the change, add tests and synthetic fixtures, update docs.
4. Run the full local check suite from `CONTRIBUTING.md`.
5. Open a pull request into `dev` and fill in the template.
6. CI must pass: lint, format, mypy, bandit, tests on 3.12–3.14, the read-only guarantee job,
   and the dependency audit.
7. A maintainer reviews. Address feedback with new commits; do not rewrite reviewed history.
8. Squash-merge. The squash subject follows `T-05: add pip collector`.
9. Move the task to `[done]` when the change is in `dev` and no follow-up is required.

## Release flow

`dev` is merged into `main` through a release pull request, never by direct push.

1. Confirm every card for the milestone is `[done]` or explicitly deferred.
2. Run the release checklist in [`release-process.md`](release-process.md).
3. Open a pull request titled `release: vX.Y.Z` from `dev` into `main`.
4. CI must pass. The release pull request uses a merge commit, not a squash, so `dev` and `main`
   share history and the next merge is clean.
5. Merge, tag `vX.Y.Z`, and let the release workflow build the artefacts.
6. If the release introduced commits that are not on `dev` (for example a hotfix), open a
   `chore/sync-main-into-dev` pull request into `dev` and merge it. A release whose content
   already came from `dev` needs no back-merge.

## Hotfixes

1. Branch `hotfix/short-name` from `main`.
2. Fix, test, and open a pull request into `main`.
3. After merge, tag a patch release if appropriate.
4. Merge `main` back into `dev` immediately. A hotfix that is not back-merged will be reverted by
   the next release merge.

## Versioning

The project follows [Semantic Versioning](https://semver.org/):

- `0.x` releases may change the CLI, index format, or schema fields in a minor release.
- `1.0.0` starts the compatibility promise for the CLI and exported schemas.
- A deprecation is announced in `CHANGELOG.md` at least one minor release before removal.

## Enforcement

Branch rulesets on `main` and `dev` require a pull request, the CI checks above, and block force
pushes and branch deletion. The rules are recorded in GitHub so they cannot be forgotten; the
intent is documented here so contributors can predict them.
