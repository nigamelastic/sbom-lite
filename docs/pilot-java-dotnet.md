# Field pilot: Java JAR and .NET package

The README lists Java/JVM and .NET/C# as coverage gaps. This page measures what the current tool
actually does on one public JAR and one public NuGet package, so the gap is concrete rather than
assumed and the bounded-reader requirements for a future collector are written down.

> **Version note:** the scans used `v0.8.0`. No code change is proposed here; this is a field report
> for future M7 scope.

## Targets

### Java: Apache Commons Lang 3.14.0

| Item | Value |
|---|---|
| Artifact | `commons-lang3-3.14.0.jar` |
| Source URL | `https://repo1.maven.org/maven2/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.jar` |
| SHA-256 | `7b96bf3ee68949abb5bc465559ac270e0551596fa34523fddf890ec418dde13c` |
| Size | 657,952 bytes |
| Embedded metadata | `META-INF/maven/org.apache.commons/commons-lang3/pom.properties` → `groupId=org.apache.commons`, `artifactId=commons-lang3`, `version=3.14.0`; manifest `Implementation-Version: 3.14.0`, `Bundle-License: https://www.apache.org/licenses/LICENSE-2.0.txt` |

### .NET: Newtonsoft.Json 13.0.3

| Item | Value |
|---|---|
| Package | `newtonsoft.json.13.0.3.nupkg` |
| Source URL | `https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg` |
| SHA-256 | `872fc189e638ab1056555b03aaa38f68bcb54286e221aa646eb1129babf63c77` |
| Size | 2,441,966 bytes |
| Embedded metadata | `Newtonsoft.Json.nuspec` → `<id>Newtonsoft.Json</id>`, `<version>13.0.3</version>`, `<license type="expression">MIT</license>`, repository commit `0a2e291c0d9c0c7675d445703e51750363a549ef` |
| Package contents | `Newtonsoft.Json.dll` for `net20`, `net35`, `net40`, `net45`, `net6.0`, and `netstandard1.0`, XML docs, licence, readme, icon |

## Method

1. Download both artifacts, compute SHA-256, and inspect embedded metadata with `unzip -p` (a
   measurement step outside sbom-lite).
2. Put the JAR in its own directory under its real versioned release name and scan it:

   ```bash
   sbom-lite scan java-root --no-timestamps --out java-root.cdx.json
   ```

   Also scan a copy named `commons-lang3.jar` with no version in the filename.
3. Unpack the NuGet package into a directory representing installed package files, then scan the
   extracted tree:

   ```bash
   unzip -q newtonsoft.nupkg -d dotnet-root
   sbom-lite scan dotnet-root --no-timestamps --out dotnet-root.cdx.json
   ```

4. Repeat both scans and compare documents byte for byte.

## Results

| Metric | Java JAR (versioned filename) | Java JAR (unversioned filename) | .NET package tree |
|---|---:|---:|---:|
| Components | 1 | 0 | 0 |
| Reported identity | `commons-lang3 3.14.0` (`pkg:generic/...`, inferred 0.5) | — | — |
| Skipped paths | 0 | 0 | 0 |
| Truncated files | 0 | 0 | 0 |
| `sbom-lite:scan:complete` | `true` | `true` | `true` |
| Scan time (best of three) | 0.21 s | — | 0.47 s |
| SBOM size | 1.4 KiB | — | 594 bytes |
| Repeat scans byte-identical | yes | — | yes |

The Java lead comes only from the versioned archive filename pattern (`name-1.2.3.jar`), not from
reading the JAR. If the filename has no version, the scanner reports zero components even though
`pom.properties` and the manifest contain `3.14.0`.

The .NET tree produces no components and no false positives. The `.nuspec`, DLL files, and XML
documents are walked but not parsed, and the DLL printable strings do not happen to match the
heuristic patterns.

## Findings

1. **Java coverage is filename-only today.** A versioned JAR gives one generic inferred lead at
   0.5; its Maven `pom.properties`, manifest metadata, licence, and archive contents are ignored.
   Renaming the JAR removes even that lead.
2. **.NET coverage is effectively zero.** NuGet metadata (`id`, `version`, licence, dependencies)
   and assembly metadata are ignored; this package yields no components and no noise.
3. **Archive reading needs a bounded design.** A future Java/.NET collector would open ZIP
   containers without extracting to disk: read only the central directory and a tiny allowlist of
   metadata entries (`META-INF/maven/**/pom.properties`, `MANIFEST.MF`, `*.nuspec`), cap entry
   sizes and total bytes, reject path traversal, and record archive-member evidence. That is a new
   collector family and belongs behind an RFC, not in the current collectors.
4. **No dependency graph yet.** Even if metadata were parsed, Maven/NuGet dependency edges would
   need the same RFC-level design as the open relationship proposal (PR #71).

## Reproduce

```bash
curl -sL https://repo1.maven.org/maven2/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.jar \
  -o commons-lang3-3.14.0.jar
echo "7b96bf3ee68949abb5bc465559ac270e0551596fa34523fddf890ec418dde13c  commons-lang3-3.14.0.jar" \
  | sha256sum -c -
mkdir java-root && mv commons-lang3-3.14.0.jar java-root/
sbom-lite scan java-root --no-timestamps --out java-root.cdx.json

curl -sL https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg \
  -o newtonsoft.json.13.0.3.nupkg
echo "872fc189e638ab1056555b03aaa38f68bcb54286e221aa646eb1129babf63c77  newtonsoft.json.13.0.3.nupkg" \
  | sha256sum -c -
mkdir dotnet-root && unzip -q newtonsoft.json.13.0.3.nupkg -d dotnet-root
sbom-lite scan dotnet-root --no-timestamps --out dotnet-root.cdx.json
```

Nothing in either directory is modified.

## Limitations

- One JAR and one package. Other Java layouts (Maven repository trees, exploded WAR/EAR, Gradle
  caches) and .NET layouts (single-file publish, self-contained apps, native AOT) are not measured.
- The Java result demonstrates the filename heuristic; a differently named JAR with the same
  metadata would produce zero components.
- The .NET result is one package; printable-string matches in other assemblies could produce
  low-confidence generic leads.
- No archive is opened by sbom-lite for this report; the NuGet package was unpacked manually only
  to simulate an installed tree.
- A scan of public artifacts is not a security assessment, and no vulnerability claims are made.
