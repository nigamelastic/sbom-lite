# Branching and releases

- `dev` is the default integration branch. Feature and docs PRs target `dev`.
- `main` is the release branch. It changes only through a release PR from `dev` or an urgent
  `hotfix/*` PR.
- Feature PRs are squash-merged; release PRs use a merge commit, then `main` is merged back into
  `dev`.
- Branch rulesets require PRs and CI, and block force pushes and deletion.

Release: bump the version in `pyproject.toml`, `src/sbom_lite/__init__.py`, and `CITATION.cff`;
update `CHANGELOG.md`; open `release: vX.Y.Z` from `dev` to `main`; merge; tag `vX.Y.Z`.

Full detail: [docs/branching-and-releases.md](https://github.com/nigamelastic/sbom-lite/blob/dev/docs/branching-and-releases.md)
and [docs/release-process.md](https://github.com/nigamelastic/sbom-lite/blob/dev/docs/release-process.md).
