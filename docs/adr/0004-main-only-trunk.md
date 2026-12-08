# ADR 0004: Return to a main-only trunk

- **Status:** Accepted
- **Date:** 2026-12-08
- **Supersedes:** [ADR 0003](0003-dev-branch-and-release-flow.md)

## Context

ADR 0003 introduced `dev` as the integration branch and `main` as the release branch. In practice
the project has one maintainer, contributors expect to target `main`, and the `dev` branch adds a
synchronisation step: every release has to be merged back into `dev`, which itself requires a pull
request because the branch is protected. For a project of this size the extra branch created
confusion without a matching safety benefit.

## Decision

- `main` is the default branch, the trunk, and the release branch.
- All work happens on short-lived branches and lands through a pull request into `main`.
- `dev` is deleted.
- Releases are version-bump pull requests followed by a tag on `main`.
- Branch rulesets on `main` require a pull request, the full CI matrix, `pr-title`, and
  `dependency-review`; force pushes and deletion are blocked.
- ADR 0003 is superseded and kept for history.

## Consequences

Easier: one obvious target for contributors; no `main` ↔ `dev` synchronisation; release history is
linear and readable.

Harder: `main` must stay releasable, so every pull request needs the full check set. A broken
change on `main` is immediately visible and requires a hotfix.

Accepted: a solo maintainer can merge their own pull request because no approving review is
required; CI, the PR title check, dependency review, and the pull-request record remain mandatory.
