# Safety and limits

sbom-lite is read-only:

- No writes, deletes, renames, chmod, or chown on the target.
- No subprocesses, package-manager execution, or container tools. The RPM sqlite reader parses the
  database with Python's SQLite library; it never runs `rpm`.
- No network in the default path and no telemetry.
- 8 MiB per file, 100,000 files, and 10 minutes per scan; skips and timeouts are reported.
- Two targeted exceptions, each with its own bounds:
  - a Go ELF binary's `.go.buildinfo` section (at most 4 MiB, through bounded ELF headers), so
    application binaries above the cap can still contribute their module graph;
  - `rpmdb.sqlite`, opened with `mode=ro&immutable=1`, with at most 64 KiB of each package header
    and 10,000 packages per scan.
- `--max-seconds N` lowers the time budget; a timed-out or file-capped scan exits with code `4`.
  The SBOM records `sbom-lite:scan:complete=false` (CycloneDX) or an `INCOMPLETE` note (SPDX).
- `index build` has the same budget. On expiry it exits `4` and writes no index, so a partial index
  cannot be mistaken for a complete one.
- The output file must be outside the scan root.

The runtime guard blocks write APIs and process execution. Collector tests run under the guard,
and a dedicated CI job runs the guard suite. The SQLite C library is outside the Python wrappers,
so the RPM collector's tests also compare the database directory before and after to prove that no
WAL, SHM, journal, or mtime change is produced.

Confidence is honest: inferred results stay below 1.0, carry evidence and a note, and anything
below 0.7 is queued for review. The bundled index is synthetic.

Repository hygiene is part of the build: TruffleHog scans the checked-out tree and full git history
offline, the pytest secret guard scans every tracked file, and a package-build job inspects the
wheel and sdist before they can be published. External GitHub Actions are pinned to full commit
SHAs; the PyPI trusted-publishing action is pinned on `release/v1` and uses OIDC, not a stored
token. See
[Secret hygiene](https://github.com/nigamelastic/sbom-lite/blob/main/docs/secret-hygiene.md).

Berkeley DB (`Packages`) and NDB (`Packages.db`) rpmdb formats are detected and reported as skipped;
they are never decoded. No Java/JVM or .NET/C# collectors exist; versioned filenames or strings
may still become low-confidence heuristic leads only (see
[Field pilots](Field-Pilots)). Package licences are reported only when the
database carries them. RPM headers provide a `LICENSE` tag; expressions longer than the
256-character component field are omitted with a warning. Debian copyright files are not parsed.
A missing licence means "not found", not "no licence".

Read [docs/safety-review.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/safety-review.md)
and [docs/limitations.md](https://github.com/nigamelastic/sbom-lite/blob/main/docs/limitations.md).
See also [Field pilots](Field-Pilots). This is an inventory aid, not a certified SBOM.
