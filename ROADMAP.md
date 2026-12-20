# ROADMAP.md — sbom-lite

The read-only guarantee is a gate for **every** milestone.

## Current state (2026-12-14)

| Milestone | State |
|---|---|
| M0 Foundation | Done — released in v0.1.0 |
| M1 System collectors | Done — dpkg/rpm/apk and the container layer reader released |
| M2 Language collectors | Done — pip, npm, gem, cargo, and Go released |
| M3 Identification & review | Done — hash matching, heuristics, review view, and synthetic corpus released |
| M4 Exporters & diff | Done — CycloneDX 1.5, SPDX 2.3, and diff released |
| M5 CLI & pilot | Done — CLI, pilot corpus, release workflow, and v0.4.0 |
| M6 Coverage & assurance | Done — released in v0.5.0 |
| Post-M6 field hardening | Done — T-22 (v0.6.0), T-23 (v0.7.0), T-24/T-25/T-26 (v0.7.1), T-27 artifact checks and T-28 sqlite rpmdb (v0.8.0); T-29/T-30/T-33/T-34 field reports, T-31 NDB reporting and T-32 action pinning (unreleased) |

No milestone is marked done until every card in it reaches `[done]` in `TASKS.md`.

**Latest release:** `v0.8.0` (GitHub and PyPI). **Unreleased on `main`:** T-29/T-30/T-33/T-34 field reports, T-31 NDB reporting and T-32 action pinning.
**Next milestone:** M7, RFC 0001 under review.
**Field validation:** Gitea 28.4.0 and Miniflux 2.3.6 images scanned; package-database inventory
exact. The generated audit in [`docs/pilot-field.md`](docs/pilot-field.md) drove T-22, which reduced
inferred entries from 151 to 66 (Gitea) and 6 to 5 (Miniflux) and cut Gitea scan time from 11.8 s
to 1.35 s. T-23 then read the Go module graph of both application binaries (217 and 34 modules,
matching `go version -m`) without raising the 8 MiB cap. T-24 corrected skip counts to unique paths,
T-25 measured Debian 12.15 amd64/arm64 rootfs at 88/88 dpkg packages; see
[`docs/pilot-dpkg.md`](docs/pilot-dpkg.md). T-28 measured Rocky Linux 9 at 147/147 rpm packages
from the sqlite rpmdb; see [`docs/pilot-rpm.md`](docs/pilot-rpm.md).
Cold-start brief: [`docs/handoff.md`](docs/handoff.md).

---

## M0 — Foundation *(T-01, T-02, T-03)*

**Deliverables:** package, CI, read-only guard fixture, `Component` model, synthetic bundled index.

**Exit gate**
- A deliberately write-attempting collector fails a test.
- Model validates confidence bounds, method enum, evidence pointer.
- Index loads and looks up a synthetic hash.
- All checks pass.

---

## M1 — System collectors *(T-04, T-07)*

**Deliverables:** dpkg/rpm/apk collectors, container layer reader.

**Exit gate**
- Synthetic fixture trees produce correct component lists.
- Zero writes asserted for each collector.
- Symlink escape produces a warning, not a failure or a write.

---

## M2 — Language collectors *(T-05)*

**Deliverables:** pip, npm, gem, cargo, Go module cache collectors.

**Exit gate**
- Each has a synthetic fixture and ≥85% coverage.
- Versions and licenses (where available) populated.
- No collector executes package-manager commands.

---

## M3 — Identification & review *(T-06)*

**Deliverables:** hash lookup, binary string heuristic, manifest heuristic, review queue.

**Exit gate**
- Every inferred component has confidence < 1.0 and method `"inferred"`.
- `review` command lists only `needs_review` items with plain-language notes.
- Precision/recall measured on the 20-app corpus and recorded.

---

## M4 — Exporters & diff *(T-08, T-09)*

**Deliverables:** CycloneDX 1.5, SPDX 2.3, `--diff`.

**Exit gate**
- Both outputs validate against published schemas.
- `--no-timestamps` yields byte-identical output across runs.
- Diff correctly reports added/removed/changed.

---

## M5 — CLI & pilot *(T-10)*

**Deliverables:** full CLI, docs, sample tree, pilot notes.

**Exit gate**
- A non-expert generates an SBOM from the sample in < 10 minutes.
- Safety review in `docs/safety-review.md` passes.
- No claim of certification or certainty in docs.

---

## M6 — Coverage & assurance *(T-16–T-21)*

**Deliverables:** Homebrew and Nix collectors, schema validation in CI, a bounded `index build`,
determinism and performance guards, a wider read-only guard, and parser fuzzing.

**Exit gate**
- New collectors have synthetic fixtures, are read-only, and emit only registered purl types.
- Exported SBOMs validate against the published CycloneDX 1.5 and SPDX 2.3 schemas offline.
- `index build` is bounded like `scan` and never writes a partial index silently.
- Byte-identical output is enforced by a test, not by convention.
- The extended guard fires on every write path it covers.
- Arbitrary bytes cannot crash a collector.
- v0.5.0 is released from `main` after the above.

---

## M7 — RFC under review

Draft [RFC 0001](https://github.com/nigamelastic/sbom-lite/pull/71) (dependency relationships and
licence evidence) is open for the 14-day review period in PR #71. No M7 implementation starts until an RFC
is accepted; do not add M7 cards to `TASKS.md` before then.

Candidate scope from the field pilots, to be narrowed by the RFC:

- **Absolute symlinks inside a rootfs.** Proposed [ADR 0007](https://github.com/nigamelastic/sbom-lite/pull/75)
  recommends keeping the conservative host-containment policy; decision pending.
- **Non-Go large binaries.** T-33 confirms the skip is clean and no structured metadata section
  is present in a large Rust binary; any targeted reader still needs a bounded, evidence-backed
  format. No blanket increase of the 8 MiB cap.
- **RPM coverage.** Berkeley DB/NDB databases (the arm64 target is now covered by T-30).
- **Relationships and licences.** Dependency edges for CycloneDX/SPDX, and Debian copyright parsing
  with a clear SPDX-expression policy.
- **Java/JVM and .NET/C# coverage.** T-34 measures the current gap; a bounded archive-metadata
  reader would be a new collector family and needs an RFC.
- **Format direction.** CycloneDX 1.6 / SPDX 3.0 are product decisions and need their own RFC.

**Exit gate (to be finalized by the accepted RFC):** read-only, bounded, no network by default,
evidence and confidence rules preserved, synthetic tests plus a field target, all checks green,
and a release note that states what remains unmeasured.

---

## Dependency graph

```
M0 ──► M1 ──┐
            ├──► M3 ──► M4 ──► M5 ──► M6
M0 ──► M2 ──┘
```

M6 work is independent of the field pilot. The pilot ran after M6 on public container images and is
tracked outside the milestone table; it produced T-22 (inference de-noising, v0.6.0), T-23 (Go
build info from large binaries, v0.7.0), and T-24 (per-path skip counts), T-25 (Debian dpkg
validation on amd64/arm64), and T-26 (repository secret scanning), all in v0.7.1; T-27
(release-artifact checks) and T-28 (sqlite rpmdb) in v0.8.0; T-29 (small-Go field report), T-30
(arm64 RPM), T-31 (NDB reporting), T-32 (pinned actions), and T-33 (large non-Go field report)
on `main`. M7 draft RFC 0001 is open for review.
