# Roadmap

| Milestone | Scope | State |
|---|---|---|
| M0 Foundation | Package, CI, guard, model, synthetic index | Done, released in v0.1.0 |
| M1 System collectors | dpkg/rpm/apk, container layers | Done |
| M2 Language collectors | pip, npm, gem, cargo, Go | Done |
| M3 Identification | Hash matching, heuristics, review | Done; synthetic corpus measured |
| M4 Exporters | CycloneDX 1.5, SPDX 2.3, diff | Done |
| M5 CLI and pilot | Full CLI, docs, pilot, release | Done; v0.4.0 released |
| M6 Coverage and assurance | Homebrew/Nix, schema checks, bounded `index build`, determinism, fuzzing | Done; v0.5.0 released |
| Post-M6 field hardening | T-22 inference de-noising and T-23 Go build info from large binaries, T-24 per-path skip counts, T-25 Debian dpkg validation, T-26 repository secret scanning, T-27 release-artifact checks, T-28 sqlite rpmdb validation | Done; v0.6.0, v0.7.0, v0.7.1, and v0.8.0 released |

No milestone is marked done until every card in it reaches `[done]` in `TASKS.md`.

**M7 is not yet defined.** The first action is an RFC in `docs/rfcs/`; no M7 implementation card
may be added before it is accepted. Candidate scope from the field pilots:

- Absolute symlinks inside a rootfs: re-root targets inside the scan root or keep conservative
  host containment. Security-sensitive; needs an ADR.
- Non-Go large binaries: targeted, bounded metadata readers, not a larger blanket read cap.
- RPM coverage: Berkeley DB/NDB databases and an arm64 target.
- Relationships and licences: dependency edges plus Debian copyright parsing with an explicit
  SPDX-expression policy.
- Format direction: CycloneDX 1.6 / SPDX 3.0, as a separate product decision.

The RFC must choose a bounded subset and define exit gates. Until then, `main` stays on post-M6
hardening and small fixes.

Task-level status: [TASKS.md](https://github.com/nigamelastic/sbom-lite/blob/main/TASKS.md).
Current state and the next queue: [docs/handoff.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/handoff.md).
Milestone gates: [ROADMAP.md](https://github.com/nigamelastic/sbom-lite/blob/main/ROADMAP.md).
