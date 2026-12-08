# ADR 0001: Enforce read-only operation with a runtime guard

- **Status:** Accepted
- **Date:** 2026-12-08

## Context

sbom-lite scans systems that cannot be reinstalled, snapshotted, or taken offline. A single
accidental write — a cache file, a log, a temporary file next to a package database — would break
the promise that makes the tool safe to run on a legacy install.

Review alone is not enough: a new collector can call `Path.write_text` by mistake, and a dependency
can create a cache. Tests only catch the paths they exercise.

## Decision

Install a runtime guard around a scan. `ReadOnlyGuard` temporarily replaces write-capable
`pathlib`, `os`, `io`, and `builtins` functions, plus `subprocess.Popen` and `os.system`, with
wrappers that raise `ReadOnlyViolation`.

- The output file is allowlisted.
- The scan root is always protected, even if it is also allowlisted.
- Collector tests run under the guard.
- A dedicated CI job runs the guard suite, so it cannot be skipped by a broader test selection.

## Consequences

Easier: a new collector fails loudly instead of silently modifying a target. The guarantee is
demonstrable to a reviewer.

Harder: in-process code that writes to the allowlisted output during a scan must be deliberate;
nested guards are refused; the guard is process-wide and not thread-safe.

Accepted: the guard is a safety net against bugs, not a sandbox against a malicious dependency. For
hard isolation, run sbom-lite as an unprivileged user with the target mounted read-only.
