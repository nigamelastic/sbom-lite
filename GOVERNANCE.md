# Governance

sbom-lite is a small, safety-focused project. Governance is deliberately lightweight: one or two
maintainers, public decisions, and a hard scope that does not change by majority vote.

## Roles

**Contributors** open issues, propose tasks, and send pull requests. Anyone can be a contributor.
See `CONTRIBUTING.md`.

**Reviewers** are contributors who have landed several accepted pull requests and consistently
apply the read-only and honest-confidence rules. Reviewers can approve pull requests but do not
merge them.

**Maintainers** review and approve pull requests, merge them, manage releases, handle private
security reports, and guard the scope. Authors (including AI agents) never approve or merge their
own pull requests. The current maintainers are recorded in `MAINTAINERS.md` (kept out of the task
list so it can be updated without a code review).

## How decisions are made

- **Scope and safety rules** (read-only guarantee, no network by default, honest confidence) are
  constitutional. They are changed only by an explicit maintainer decision recorded in
  `AGENTS.md`, and never to make a single feature easier.
- **Everything else** is decided by lazy consensus in the relevant issue or pull request. If
  consensus does not form, the maintainer who owns the area decides and explains why.
- **Rejected work** gets a reason, not silence.
- **Merge approval.** Every pull request needs an approving review from a maintainer who owns the
  changed files (`CODEOWNERS`). The `main` ruleset enforces this and dismisses stale approvals.

## Becoming a maintainer

A contributor is invited to become a maintainer after a sustained record of:

- pull requests that meet the definition of done in `AGENTS.md` §6,
- reviews that catch read-only or confidence problems,
- respectful handling of newcomers and security reports.

Invitations require agreement from the existing maintainers. There is no application form and no
quota.

## Stepping down and continuity

Maintainers who step away should say so and help hand over open security reports. If the project
becomes unmaintained, the Apache-2.0 licence means anyone may fork it; forks should not present
themselves as the official project or claim its maintainers' endorsement.

## Conflicts of interest

Maintainers disclose employers or clients with a stake in a decision (for example, a vendor whose
product would benefit from a detection rule) and recuse themselves from that decision.

## Code of Conduct

Enforcement is described in `CODE_OF_CONDUCT.md`. Maintainers who are the subject of a report do
not decide its outcome.
