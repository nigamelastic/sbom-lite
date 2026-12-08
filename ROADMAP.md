# ROADMAP.md — sbom-lite

The read-only guarantee is a gate for **every** milestone.

## Current state (2026-12-08)

| Milestone | State |
|---|---|
| M0 Foundation | Implemented, in review |
| M1 System collectors | dpkg/rpm/apk implemented; container layer reader still planned (`T-07`) |
| M2 Language collectors | Implemented, in review |
| M3 Identification & review | Hash matching, heuristics, and review view implemented; corpus measurement pending |
| M4 Exporters & diff | Implemented, in review |
| M5 CLI & pilot | `scan`, `review`, and `diff` implemented; `index build` and pilot notes pending |

No milestone is marked done until every card in it reaches `[done]` in `TASKS.md`.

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

## Dependency graph

```
M0 ──► M1 ──┐
            ├──► M3 ──► M4 ──► M5
M0 ──► M2 ──┘
```
