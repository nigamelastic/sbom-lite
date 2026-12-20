# RFC 0002: Bounded Java and .NET package metadata

- **Status:** draft
- **Author(s):** sbom-lite contributors
- **Created:** 2026-12-20
- **Task:** TBD (once accepted)

## Summary

Extend sbom-lite to identify Java and .NET packages from bounded metadata that is already present
in installed artifacts: Maven `pom.properties` and `MANIFEST.MF` inside JAR files, NuGet `.nuspec`
files, and .NET `.deps.json` manifests. The reader never extracts an archive to disk, never parses
assembly IL, and stays within the existing per-file and scan bounds. This adds new `maven` and
`nuget` component types and a bounded archive-member evidence pointer.

## Motivation

The Java/.NET field pilot (T-34) showed the current gap:

- Apache Commons Lang 3.14.0 produced only one generic filename lead at 0.5; its embedded
  `META-INF/maven/.../pom.properties` (`organization`/`artifact`/`version`) and manifest
  (`Implementation-Version`, `Bundle-License`) were ignored. Renaming the JAR without a version
  removed even that lead.
- Newtonsoft.Json 13.0.3's `.nuspec` (id, version, MIT licence, dependencies) and package tree
  produced zero components because no Java or .NET collector exists.

These are common small-organization and vendor applications, and their package metadata is
machine-written even when no source or build file is shipped.

## Guide-level explanation

A scan of an application directory containing JARs or .NET publish output now reports:

```json
{
  "name": "commons-lang3",
  "version": "3.14.0",
  "purl": "pkg:maven/org.apache.commons/commons-lang3@3.14.0",
  "confidence": 0.9,
  "method": "package_db",
  "evidence": [
    {"type": "file", "path": "app.jar", "member": "META-INF/maven/org.apache.commons/commons-lang3/pom.properties", "line": 3}
  ]
}
```

and for .NET:

```json
{"name": "Newtonsoft.Json", "version": "13.0.3", "purl": "pkg:nuget/Newtonsoft.Json@13.0.3"}
```

with either `lib/.../Newtonsoft.Json.deps.json` membership or the package's `.nuspec` as evidence.
New `maven` and `nuget` purl types are registered and documented. `review`, `diff`, and both
exporters keep working; only components are added, not dependency edges.

## Reference-level explanation

### Data model and evidence

- Add `maven` and `nuget` to `KNOWN_PURL_TYPES`. Build Maven purls as
  `pkg:maven/<groupId>/<artifactId>@<version>` and NuGet purls as
  `pkg:nuget/<id>@<version>`.
- Add optional `Evidence.member: str | None` (max 1024 characters) for a normalized relative path
  inside a ZIP/JAR: reject absolute paths, `..` segments, NUL, and backslashes. Exporters render it
  as `file:<archive>!/<member>` in the existing evidence property/comment text; no schema change is
  needed because evidence is a custom property string.
- Java and .NET metadata components use `method="package_db"` and confidence `0.9` (the same
  unsigned metadata model as pip/npm), `signed=False`, and `needs_review=False`. They never reach
  `1.0`.

### Java collector (`collectors/java.py`)

- Inspect regular `*.jar` files at or below the 8 MiB per-file cap. Opening a larger archive is out
  of scope; it remains skipped by existing resource rules. `.war`/`.ear` and nested JARs are out of
  scope for this RFC.
- Open with Python's `zipfile` in read-only mode; never call `extract*`. Inspect central-directory
  names and read only an allowlist:
  - `META-INF/maven/**/pom.properties` (Java properties `groupId`, `artifactId`, `version`), and
  - `META-INF/MANIFEST.MF` (main-section attributes, continuation lines joined per the JAR spec).
- Bounds per archive: at most 32 matching metadata entries, each uncompressed member ≤ 64 KiB,
  total metadata bytes ≤ 256 KiB, and reject a member whose declared uncompressed size exceeds
  100× its compressed size (decompression-bomb guard). Any `BadZipFile`, unsupported compression,
  encryption, or over-limit member is skipped with at most one warning for that archive.
- Emit a component when `pom.properties` supplies non-empty artifactId, version, and either
  groupId or a usable namespace. If no valid pom exists, fall back to a manifest with
  `Implementation-Title`/`Implementation-Version`, or `Bundle-SymbolicName`/`Bundle-Version`; strip
  OSGi attributes (`;singleton:=true`).
- A shaded JAR may contain multiple valid pom entries; emit unique identities up to the 32-entry
  cap. A component that duplicates the existing filename heuristic collapses in normal dedupe.
- If no valid metadata is found, keep existing behavior (the filename heuristic may still emit its
  low-confidence lead; do not invent a second generic component).

### .NET collector (`collectors/dotnet.py`)

- **`.deps.json`:** read bounded JSON from `*.deps.json` files (≤ 8 MiB). Read top-level
  `libraries` object keys formatted `Name/Version`; emit entries whose metadata declares
  `type == "package"` (skip local `project` entries). Ignore `targets`, `runtimes`, and graph edges
  in this RFC.
- **`.nuspec`:** read bounded XML from `*.nuspec` files (≤ 8 MiB). Reject `<!DOCTYPE`/`<!ENTITY`
  declarations before parsing with `xml.etree.ElementTree`; read `<metadata>/<id>`, `<version>`, and
  an expression `<license type="expression">` value. Omit licences longer than 256 characters or
  non-expression free text.
- Dedupe identical `(name, version)` identities from `.deps.json` and `.nuspec` (normal component
  dedupe). No assembly/ECMA-335 metadata, native AOT, or single-file bundles are parsed.

### Exporters, CLI, and compatibility

- No new CLI commands or flags; `scan` and `layers` inherit the collectors. CycloneDX 1.5 and SPDX
  2.3 output remain schema-valid (purls are already generic strings; evidence uses custom
  properties/comments). `diff` compares the resulting components as usual.
- New fields and purl types are additive, but output changes for trees containing JAR/NuGet
  metadata, so this is a minor release.

### Tests and field validation

- Synthetic fixtures: valid JAR with pom + manifest, manifest-only JAR, shaded JAR with duplicate
  poms, malformed ZIP, zip bomb guard, oversize member, encrypted/unsupported entry; valid
  `.deps.json` and `.nuspec`, project entry skipped, malformed JSON/XML, DTD rejection, oversize
  XML/JSON; all under the read-only guard with fuzzed archive bytes.
- Re-run the T-34 field artifacts and assert `pkg:maven/org.apache.commons/commons-lang3@3.14.0`
  and `pkg:nuget/Newtonsoft.Json@13.0.3`, deterministic output, and no archive extraction on disk.
- No new runtime dependency; stdlib `zipfile`, `email.parser`, `json`, `xml.etree.ElementTree`.

## Drawbacks and alternatives

- **Partial coverage.** JARs over 8 MiB, `.war`/`.ear`, nested archives, arbitrary Maven repository
  directories, NuGet `.nupkg` files, and assembly metadata remain uncovered. This is a first
  bounded step, not full language support.
- **Manifest-only JARs can misidentify.** `Implementation-Title` is sometimes a human product name;
  the fallback should be documented and may need to be a separate decision.
- **Evidence model change.** Adding `member` is cleaner than encoding `jar!/path` in `path`, but it
  touches the shared model and requires exporter/docs updates.
- **Alternative considered:** only parse the filename (current behavior). That remains for
  unreadable or non-versioned JARs but fails the T-34 evidence.
- **Doing nothing:** Java/.NET applications remain effectively invisible except for filename hints.

## Security and privacy

- No archive extraction, no temporary files, no writes, no subprocesses, no network. All reads are
  bounded by the 8 MiB file cap plus per-member/per-archive/entry-count limits above.
- ZIP, JSON, properties, and XML inputs are untrusted: enforce central-directory/member bounds,
  compression-ratio limits, DTD/entity rejection, JSON depth/type checks, and catch parser errors
  without crashing the scan.
- Evidence paths remain relative to the scan root; archive members are normalized and rejected if
  they contain traversal or control characters. Existing redaction applies to notes/evidence.
- Metadata is unsigned build/package metadata; components stay at 0.9 and never become 1.0 unless a
  future signed-manifest feature is explicitly accepted.

## Unresolved questions

1. Should manifest-only JARs emit a 0.8 `inferred` component instead of a 0.9 package-db one?
2. Should `.nupkg` files in a NuGet cache be opened as archives in the same RFC, or stay out of
   scope alongside `.war`/`.ear`?
3. Is `Evidence.member` the right model change, or should archive members be represented in the
   evidence custom property only?
4. Should archives larger than 8 MiB get a bounded tail/central-directory reader later (new ADR),
   or remain skipped?
5. Should `.deps.json` `project` entries be emitted as local application components?
6. Do we want Java/NuGet licence expressions in this milestone, or components only?
