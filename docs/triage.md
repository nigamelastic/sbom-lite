# Triage

Triage keeps a small project usable without a full-time team. The goal is that every issue has a
state, an owner, and a next step, and that nothing rots silently.

## Labels

| Label | Meaning |
|---|---|
| `needs-triage` | New issue; a maintainer has not looked at it yet |
| `needs-repro` | Waiting for a minimal, synthetic reproduction |
| `needs-design` | The problem is understood, the approach is not |
| `accepted` | Agreed work; ready for a task card |
| `blocked` | Waiting on another issue, release, or decision |
| `bug` | Something does not behave as documented |
| `enhancement` | New capability or improvement |
| `documentation` | Docs, examples, or wiki |
| `security` | Security-sensitive; follow `SECURITY.md`, not the public thread |
| `good first issue` | Small, well-scoped, with pointers to the relevant files |
| `help wanted` | Maintainers would welcome a contributor |
| `dependencies` | Dependency or CI update |
| `area:collectors` | `src/sbom_lite/collectors/` |
| `area:identifiers` | `src/sbom_lite/identifiers/` |
| `area:exporters` | `src/sbom_lite/exporters/` |
| `area:cli` | `src/sbom_lite/cli.py` and commands |
| `area:docs` | Documentation and process |
| `priority:high` | A correctness or safety problem, or a release blocker |
| `priority:medium` | Planned for the current or next milestone |
| `priority:low` | Nice to have; no promise of a date |

## Issue lifecycle

```text
new issue
   │
   ├─ security? ──────────────► private report, close public issue if opened
   │
   ▼
needs-triage
   │
   ├─ missing reproduction ───► needs-repro
   ├─ needs a decision ───────► needs-design → RFC (docs/rfc-process.md)
   ├─ out of scope ───────────► closed with a reason
   ▼
accepted ──► task card in TASKS.md ──► milestone
   │
   ▼
pull request ──► review ──► main ──► release
```

## Response targets

These are targets for a volunteer project, not a commercial SLA.

| Event | Target |
|---|---|
| New issue acknowledged | 7 days |
| Security report acknowledged | 3 working days (see `SECURITY.md`) |
| Pull request first response | 10 days |
| `needs-repro` closed if silent | 30 days after the last request |

## Good first issues

An issue is a good first issue when:

- it can be described in one paragraph,
- the relevant files are named,
- the expected test is obvious,
- it does not touch the read-only guard, the confidence model, or the export schemas,
- a maintainer is willing to review it within the response target.

Documentation, fixture additions, and one-ecosystem collectors are typical candidates.

## Stale policy

- After 60 days without activity, a maintainer may add `needs-repro` or ask for an update.
- After 14 more days, the issue may be closed with a comment explaining how to reopen.
- Security reports and accepted, assigned work are never closed as stale.

## Milestones

Issues and pull requests are assigned to `M0`–`M5` from `ROADMAP.md`. A milestone closes only when
its exit gate in `ROADMAP.md` is met; closing a milestone is a maintainer decision recorded in the
release notes.

## Escalation

If an issue is stuck because maintainers disagree or are unavailable, say so in the issue. A
maintainer who owns the affected area makes the call and records it in an ADR or an RFC rather than
leaving the thread unresolved.
