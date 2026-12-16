# Branching and releases

`main` is the only long-lived branch. It is the default branch and the release branch.

- Feature, docs, fix, and chore branches are short-lived and open a pull request into `main`.
- Required checks: `pr-title`, the Python 3.12–3.14 CI matrix, `read-only guarantee`,
  `dependency audit`, `dependency-review`, `CodeQL`, `secret scan`, and `package build`.
- Every pull request needs an approving code-owner review from `@nigamelastic`; authors never
  approve or merge their own changes. Stale approvals are dismissed on new commits.
- Releases are merged, tagged, and approved for PyPI deployment by the maintainer.
- Force pushes and branch deletion on `main` are blocked.
- Releases are version-bump pull requests followed by a `vX.Y.Z` tag on `main`.

Full detail: [docs/branching-and-releases.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/branching-and-releases.md)
and [docs/release-process.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/release-process.md).
