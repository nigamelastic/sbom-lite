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
| Post-M6 field reports | T-29 small Go binary under 8 MiB (fzf 0.76.0), T-30 Rocky Linux 9 arm64 RPM | Done on `main`, unreleased |
| Post-M6 fix | T-31 detect and report NDB rpm databases | Done on `main`, unreleased |
| Post-M6 security | T-32 pin GitHub Actions to full commit SHAs | Done on `main`, unreleased |
| Post-M6 field report | T-33 large non-Go binary (starship 1.28.0) | Done on `main`, unreleased |
| Post-M6 field report | T-34 Java JAR and .NET NuGet package behavior | Done on `main`, unreleased |

No milestone is marked done until every card in it reaches `[done]` in `TASKS.md`.

**M7 — RFC under review.** Draft RFC 0001 (dependency relationships and licence evidence) is open
for the 14-day review period in PR #71. No M7 implementation card may be added before an RFC is
accepted. Other candidate gaps remain:

- Absolute symlinks inside a rootfs: proposed ADR 0007 (PR #75) recommends keeping conservative
  host containment; decision pending.
- Non-Go large binaries: targeted, bounded metadata readers, not a larger blanket read cap.
- RPM coverage: Berkeley DB/NDB databases (the arm64 target is covered by T-30).
- Java/JVM and .NET/C# coverage: T-34 measures the gap; archive metadata reading needs an RFC.
- Format direction: CycloneDX 1.6 / SPDX 3.0, as a separate product decision.

Until an RFC is accepted, `main` stays on post-M6 hardening and small fixes.

Task-level status: [TASKS.md](https://github.com/nigamelastic/sbom-lite/blob/main/TASKS.md).
Current state and the next queue: [docs/handoff.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/handoff.md).
Milestone gates: [ROADMAP.md](https://github.com/nigamelastic/sbom-lite/blob/main/ROADMAP.md).
