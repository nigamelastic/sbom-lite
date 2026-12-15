# RFC 0001: M7 — Declared dependency relationships and licence evidence

- **Status:** draft
- **Author(s):** sbom-lite contributors
- **Created:** 2026-12-14
- **Task:** T-34+ (once accepted)

## Summary

M7 adds **declared dependency relationships** between confirmed system packages and improves
**licence evidence** from package metadata. The first scope is the package databases that already
produce exact inventories — dpkg, apk, and the sqlite rpmdb — with deterministic relationships in
CycloneDX 1.5 and SPDX 2.3, plus machine-readable Debian copyright parsing. Language-manifest
dependency graphs and optional/recommended edges are explicitly out of scope for this milestone.

## Motivation

The field pilots produce exact flat inventories (87/87 APK, 88/88 dpkg, 147/147 rpm) but no edges:
a consumer cannot tell which installed package depends on which other installed package. A flat
list answers "what is present?" but not "what would be affected if I remove or patch this?".
Package databases already contain the declared metadata, and sbom-lite already reads them safely.

Licences are also incomplete by design today: RPM headers provide a `LICENSE` tag, but Debian keeps
`/usr/share/doc/<pkg>/copyright` unparsed, so all Debian components report no licence. Consumers
should not have to treat "not parsed" as "no licence".

## Guide-level explanation

After M7, a scan of a package-database tree emits the same components plus a deterministic
relationship list and a CycloneDX `dependencies` graph / SPDX `relationships` list. Example
CycloneDX fragment:

```json
{
  "components": [
    {"type": "library", "bom-ref": "pkg:deb/synthetic-tools@1.0", "name": "synthetic-tools", "version": "1.0", "purl": "pkg:deb/synthetic-tools@1.0"},
    {"type": "library", "bom-ref": "pkg:deb/synthetic-core@2.0", "name": "synthetic-core", "version": "2.0", "purl": "pkg:deb/synthetic-core@2.0"}
  ],
  "dependencies": [
    {"ref": "pkg:deb/synthetic-tools@1.0", "dependsOn": ["pkg:deb/synthetic-core@2.0"]}
  ]
}
```

Relationships are only emitted when **both** sides are confirmed components in the same SBOM.
Unresolved names, virtual capabilities, conflicts, recommends, and alternatives with more than one
installed candidate are reported in the scan warnings (counts), not invented as edges. A Debian
component gains a `license` from a machine-readable copyright file only when one unambiguous
license expression can be extracted; free-text copyright files are left unlicensed.

## Reference-level explanation

### Data model

- Add `Relationship`: `source` (component purl), `target` (component purl), `type` (initial enum:
  `depends_on`), `method` (`package_db`), `confidence` (`0.9`, or `1.0` only when the caller
  declared the database signed), `evidence` (file path + line/record), and optional `notes`.
- Add `relationships: list[Relationship]` to the scan result and exporters; `Component` itself is
  unchanged. Duplicate edges are deduplicated and sorted by `(source, target, type)`.
- `Evidence.line` remains optional; sqlite rpmdb relationships use path-only evidence until a
  record identifier exists (separate decision).

### Collectors

- **dpkg:** parse `Depends` and `Pre-Depends` from installed stanzas. Strip version constraints,
  architecture qualifiers, and alternatives; emit an edge for a direct installed name, and for an
  alternative only when exactly one alternative is installed. Ignore `Conflicts`, `Breaks`,
  `Recommends`, and `Suggests` in M7.
- **apk:** parse `D:` from the installed database; strip version constraints; ignore `!` conflicts
  and virtual names (`so:`, `cmd:`, `pc:`). Resolve only installed names.
- **RPM sqlite:** use the `Requirename` table keys joined against installed `Name` keys and
  component identities; ignore `rpmlib(...)` and self-edges. The text-export format carries no
  dependency metadata, so text-export scans emit no RPM edges and add a warning.
- **Debian licences:** parse machine-readable `usr/share/doc/<pkg>/copyright` (Format 1.0),
  bounded to the existing 8 MiB read cap; extract the `License:` short name/expression from the
  header stanza. Omit expressions over 256 characters and free-text files. Evidence includes the
  copyright path and line.
- Language manifests (pip/npm/Cargo/go.mod) and container-layer relationship merging are future
  work; layer precedence for edges follows component precedence in a later task.

### Exporters, CLI, and diff

- **CycloneDX 1.5:** add deterministic `bom-ref` values (component purl) and a top-level
  `dependencies` array; validate against the vendored schema in CI.
- **SPDX 2.3:** add `relationships` (`SPDXRef-Package-N DEPENDS_ON SPDXRef-Package-M`) using the
  existing deterministic IDs; validate against the vendored schema. Update the document namespace
  seed to include relationships so documents change when the graph changes.
- **CLI:** no new flags or exit codes. `scan` output gains fields; `layers` and `diff` must handle
  relationships deterministically (at minimum they must not drop or crash on them). `review`
  remains component-focused.
- **Compatibility:** new fields are additive and schema-valid. Existing consumers that ignore
  `dependencies`/`relationships` continue to work. Output bytes change for the same tree, so this
  is a minor release, not a patch.

### Tests and field validation

- Synthetic fixtures for every relation rule, including alternatives, version constraints,
  virtual names, self-edges, unresolved names, duplicate edges, and malformed metadata.
- Determinism tests for both schemas and diff; published-schema validation in CI.
- Field checks against the Debian amd64/arm64 and Rocky 9 root filesystems: edge counts compared
  with an independent parser of the same package database; record coverage and unresolved counts
  in the pilot docs.
- No new runtime dependency; no network and no target execution.

## Drawbacks and alternatives

- **Declared edges are not resolved edges.** Package metadata describes requirements, not a solver's
  chosen solution. Alternatives, virtual capabilities, and version constraints make a simple graph
  approximate; the RFC chooses conservative edges and explicit warnings rather than guessing.
- **Schema output changes.** Adding `bom-ref`, `dependencies`, and `relationships` changes output
  bytes and may surprise strict consumers; schema validation and release notes mitigate this.
- **Debian copyright parsing is imperfect.** Machine-readable files are common but not universal;
  free-text files and ambiguous multi-license stanzas stay unlicensed.
- **Alternative considered:** ship only licence parsing, or only a flat `depends_on` list in custom
  properties. That would be smaller but less useful to standard SBOM consumers.
- **Doing nothing:** flat inventories remain the product; users must post-process package databases
  themselves.

## Security and privacy

- Reads existing package databases and bounded `debian/copyright` files; no new network access, no
  `rpm`/`dpkg`/`apk` execution, no writes.
- Relationship names are package identities; evidence paths are relative and pass through existing
  redaction rules. No new secret-bearing fields.
- Read-only guarantee and bounded reads/deadlines apply unchanged; malformed dependency text must
  never raise an unhandled exception.

## Unresolved questions

1. Should `optional_depends_on`/`recommends` be a later relationship type or never emitted?
2. For alternatives with multiple installed candidates, is "skip with warning" the right rule, or
   should every installed alternative get an edge with a note?
3. Should unresolved dependencies be a scan-status property (count) or a warning only?
4. Should Debian `License:` expressions be validated against an SPDX parser or stored as declared
   text (current proposal: declared text, 256-character cap)?
5. Does `diff` need to report relationship changes in M7, or only remain stable?
6. Is the M7 scope better split into a relationship milestone and a licence milestone?
