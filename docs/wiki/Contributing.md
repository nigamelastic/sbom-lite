# Contributing

1. Read [AGENTS.md](https://github.com/nigamelastic/sbom-lite/blob/main/AGENTS.md) and
   [CONTRIBUTING.md](https://github.com/nigamelastic/sbom-lite/blob/main/CONTRIBUTING.md).
2. Claim one task in [TASKS.md](https://github.com/nigamelastic/sbom-lite/blob/main/TASKS.md).
3. Branch from `main` as `task/T-XX-short-name`.
4. Open a pull request into `main`; a maintainer (`@nigamelastic`) must review, approve, and merge it. Never approve or merge your own pull request.

Required checks: `pr-title`, ruff/format/mypy/bandit plus tests on 3.12–3.14, the read-only
guarantee job, the dependency audit, dependency review, CodeQL, the secret scan, and the package
build. The `main` ruleset also requires one code-owner approval and resolved conversations;
stale approvals are dismissed on new commits.

There is no active implementation card. The next step is the M7 RFC in `docs/rfcs/`; do not add
M7 cards before it is accepted. Small fixes and field reports can still use normal task cards.

AI-assisted contributions are allowed with disclosure; you remain responsible for the result.
Never paste real scan data, credentials, or proprietary code into a prompt or issue.

See [Branching and releases](Branching-and-Releases), [Triage](Triage), and the
[RFC process](https://github.com/nigamelastic/sbom-lite/blob/main/docs/rfc-process.md).
