# How other open-source projects run contributions

This project borrows the smallest useful parts of several well-run public projects. The point is
not to copy their scale; it is to copy the parts that keep a small project predictable.

| Project | Practice we adopted | What we deliberately did not copy |
|---|---|---|
| [Home Assistant](https://github.com/home-assistant/core/blob/dev/CONTRIBUTING.md) | A `dev` integration branch, pull requests against `dev`, an explicit AI-contribution policy | Its very large review and bot ecosystem |
| [Kubernetes community](https://github.com/kubernetes/community/blob/master/contributors/guide/README.md) | A contributor guide, code of conduct, role ladder, and public communication norms | CLA signing and SIG structure; this project uses DCO sign-off |
| [Rust RFCs](https://github.com/rust-lang/rfcs) | A written RFC process for changes that are expensive to undo, with public review before implementation | A separate sub-team and final-comment-period bureaucracy |
| [Django](https://docs.djangoproject.com/en/dev/internals/contributing/) | Triage states, clear “good first issue” criteria, and a documented review process | A ticket triager role and long deprecation timelines |
| [Keep a Changelog](https://keepachangelog.com/) / [SemVer](https://semver.org/) | Human-readable changelog and semantic versioning | — |
| [GitHub issue forms](https://docs.github.com/en/communities/using-templates-to-encourage-useful-issues-and-pull-requests) | Structured bug and feature reports that ask for synthetic reproductions | — |

## Mechanisms in this repository

| Mechanism | Where |
|---|---|
| Code of conduct and enforcement | `CODE_OF_CONDUCT.md` |
| Contribution guide, DCO, AI policy | `CONTRIBUTING.md` |
| Branching, review, and release flow | `docs/branching-and-releases.md`, `docs/adr/0003-*` |
| Triage labels, lifecycle, response targets | `docs/triage.md` |
| RFC process and template | `docs/rfc-process.md`, `docs/rfcs/` |
| Decision records | `docs/adr/` |
| Security disclosure and scope | `SECURITY.md` |
| Support routes | `SUPPORT.md` |
| Task cards and milestones | `TASKS.md`, `ROADMAP.md` |
| Issue forms and pull request checklist | `.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md` |
| CI, release, and label automation | `.github/workflows/`, `tools/setup_github.sh` |
| Wiki for readers who do not browse the tree | GitHub wiki, mirrored from `docs/wiki/` by `tools/sync_wiki.sh` |

## Principles behind the choices

1. **One obvious target.** Contributors open pull requests against `dev`; nobody has to guess
   whether `main` accepts changes.
2. **Decisions leave a trace.** A task card for ordinary work, an RFC for a contract change, an ADR
   for a decision that will be cited later.
3. **Automate enforcement, not conversation.** CI and branch rulesets enforce safety; labels and
   templates make reports useful; humans still make scope decisions.
4. **Keep the safety rules constitutional.** The read-only guarantee, offline default, and honest
   confidence are not changed by a normal pull request or a popular feature request.
5. **No process for its own sake.** A typo fix does not need an RFC, a milestone, or a design
   document.
