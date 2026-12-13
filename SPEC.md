# SPEC.md — sbom-lite

`AGENTS.md` overrides anything here.

---

## 1. Goals

| ID | Goal | Target |
|---|---|---|
| G1 | Identify known components | ≥95% precision, ≥80% recall on a 20-app curated synthetic corpus |
| G2 | Read-only operation | Zero write syscalls on target, asserted in CI |
| G3 | Standard output | CycloneDX 1.5 and SPDX 2.3 validate against published schemas |
| G4 | Honest confidence | Every inferred component has confidence < 1.0 and an evidence pointer |
| G5 | Offline default | No network in default code path or test suite |
| G6 | Deterministic | Same tree → byte-identical output apart from optional timestamps |
| G7 | Usable by non-experts | `review` command explains low-confidence items in plain language |

## 2. Non-goals

No modifying the target, no patching, no exploitation, no network scanning, no uploading SBOMs, no certainty claims for heuristics, no DRM/license bypass.

---

## 3. Personas

- **Small manufacturer:** needs component inventory for product compliance evidence.
- **One-person IT:** needs to know what's installed without logging into each app.
- **OSS maintainer:** needs an SBOM for a project with no lockfile.
- **Security volunteer:** needs to understand a bespoke app before assessing risk.

---

## 4. Architecture

```
target tree / package DBs / image layers
        │
   [collectors/]  dpkg, rpm (text export or sqlite), apk, pip, npm, gem, cargo, go, container
        │
   [identifiers/] hash index lookup → Go build info → binary strings → manifest heuristics
        │
   [models.py]    Component(name, version, purl, confidence, method, evidence[])
        │
   ├──► [exporters/cyclonedx.py]
   ├──► [exporters/spdx.py]
   └──► diff + review views
```

Rules:
- Collectors produce raw observations only; they never decide identity.
- All identity decisions happen in `identifiers/`.
- Exporters only serialize; they never alter confidence or data.
- A central `read_guard` prevents writes to paths under the target root.

---

## 5. Component data contract

```json
{
  "name": "libexample",
  "version": "1.2.3",
  "purl": "pkg:generic/libexample@1.2.3",
  "confidence": 0.98,
  "method": "package_db | hash_index | inferred",
  "evidence": [
    {"type": "file", "path": "var/lib/dpkg/status", "line": 142},
    {"type": "hash", "algorithm": "sha256", "value": "..."}
  ],
  "needs_review": false,
  "license": "MIT",
  "notes": "Plain-language explanation of how this was identified"
}
```

### Confidence rules
| Method | Confidence range |
|---|---|
| Signed package DB entry | 1.0 |
| Unsigned package DB entry | 0.9 |
| Bundled hash index exact match | 0.95 |
| Hash index partial / version-only | 0.6–0.8 |
| Go build info from an ELF `.go.buildinfo` section | 0.8 |
| Binary string or manifest heuristic | 0.2–0.6 |
| Unknown but suspicious file | 0.1 + `needs_review: true` |

Go build info is written by the linker, not signed by a distributor, so it stays `inferred` and
below 1.0 even though its module list is machine-generated. Any component with confidence < 0.7
gets `needs_review: true` and a plain-language note.

---

## 6. Bundled index

- `index/index.json` — versioned, sorted, deterministic JSON mapping SHA-256 → component name/version/purl.
- `index/VERSION` and `index/LICENSES.md` record provenance and licensing.
- Index build tool reads only files explicitly given by the user, never the whole machine.
- No network in index build; users supply their own source files.
- Index size cap documented; large indexes use SQLite instead of JSON.

---

## 7. Resource limits

| Limit | Default |
|---|---|
| Max bytes per file read | 8 MiB |
| Max files per scan | 100,000 (hitting it marks the scan incomplete) |
| Max scan duration | 10 minutes (configurable with `--max-seconds`) |
| Max binary string scan per file | first 8 MiB only |
| Skip list | sockets, devices, FIFOs, symlinks outside root |

Skipped items are counted and reported, never silently ignored. Any scan that hits a limit is
marked incomplete in the exported SBOM and in the exit code.

---

## 8. CLI surface

| Command | Behaviour |
|---|---|
| `sbom-lite scan PATH --format cyclonedx\|spdx --out FILE` | Produce SBOM |
| `--max-seconds N` | Wall-clock budget; a timed-out scan is marked incomplete and exits `4` |
| `--diff PREVIOUS` | Show added/removed/changed components |
| `sbom-lite review FILE` | Plain-language list of low-confidence components |
| `sbom-lite index build --source DIR --out index.json` | Build a user-supplied index |
| `--allow-network` | Opt-in enrichment; never default |
| `--no-timestamps` | Byte-identical output for tests |

Exit codes: 0 success, 1 permission/read error, 2 invalid format, 3 unsafe path attempt,
4 scan incomplete because a time or file limit was reached.

---

## 9. Security requirements

- Read-only guard monkeypatches write-capable `os`/`pathlib` functions in tests; any write raises.
- No `subprocess` with shell; no `eval`; no pickle from untrusted input.
- Redact credentials from any captured strings before storing evidence.
- `bandit` clean; `pip-audit` in CI.
- Symlink resolution must stay within target root; outside → skip with warning.

---

## 10. Risks & mitigations

| Risk | Mitigation |
|---|---|
| Wrong identification creates false assurance | Confidence, method label, evidence pointer, review queue |
| Accidentally modifying target | Read-only guard in code and CI |
| Large/epic scans | Resource caps and skip list |
| Index licensing issues | `index/LICENSES.md`, synthetic index in repo |
| False "we have an SBOM" comfort | Docs state it is an inventory aid, not a certified SBOM |

---

## 11. Dependencies on other tools

None required. Optional: findings from other security tooling can be joined with SBOM components in a later milestone, only after both schemas are stable.
