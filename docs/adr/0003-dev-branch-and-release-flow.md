# ADR 0003: Use `dev` as the integration branch and PR-only releases

- **Status:** Superseded by [ADR 0004](0004-main-only-trunk.md)
- **Date:** 2026-12-08

## Context

The project is public and accepts outside contributions. `main` is what users clone and what a
release tag points at. Letting unreviewed work land directly on `main` makes every push a release
candidate and forces users to track a moving target.

The project is also small. A heavy GitFlow model with release branches and long-lived feature
branches would add ceremony without adding safety.

## Decision

- `dev` is the GitHub default branch and the integration branch.
- Feature work branches from `dev` and opens a pull request into `dev`.
- `main` is the release branch. It changes only through a release pull request from `dev`, or an
  urgent `hotfix/*` pull request.
- Feature pull requests are squash-merged; release pull requests use a merge commit and `main` is
  merged back into `dev`.
- Branch rulesets require pull requests and CI on both `main` and `dev`, and block force pushes and
  deletion.

## Consequences

Easier: contributors have one obvious target (`dev`), `main` is always releasable, and release
history is explicit.

Harder: maintainers must remember to back-merge `main` into `dev` after a release or hotfix. The
release checklist and ruleset documentation exist for that reason.

Accepted: a solo maintainer can still merge their own pull request because no approving review is
required; CI and the pull-request record remain mandatory.
