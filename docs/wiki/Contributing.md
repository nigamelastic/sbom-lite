# Contributing

1. Read [AGENTS.md](https://github.com/nigamelastic/sbom-lite/blob/dev/AGENTS.md) and
   [CONTRIBUTING.md](https://github.com/nigamelastic/sbom-lite/blob/dev/CONTRIBUTING.md).
2. Claim one task in [TASKS.md](https://github.com/nigamelastic/sbom-lite/blob/dev/TASKS.md).
3. Branch from `dev` as `task/T-XX-short-name`.
4. Open a pull request into `dev`.

Required checks: ruff, format, mypy, bandit, tests on 3.12–3.14, the read-only guarantee job, and
the dependency audit.

AI-assisted contributions are allowed with disclosure; you remain responsible for the result.
Never paste real scan data, credentials, or proprietary code into a prompt or issue.

See [Branching and releases](Branching-and-Releases), [Triage](Triage), and the
[RFC process](https://github.com/nigamelastic/sbom-lite/blob/dev/docs/rfc-process.md).
