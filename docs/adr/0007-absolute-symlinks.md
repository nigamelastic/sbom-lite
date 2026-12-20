# ADR 0007: Keep host containment for absolute symlinks

- **Status:** Proposed
- **Date:** 2026-12-15

## Context

The Debian and Rocky field pilots skip 37 paths each with the reason `symlink escapes scan root`.
Those paths are absolute symlinks that point inside the rootfs, such as
`/etc/alternatives/awk -> /usr/bin/mawk` and `/etc/localtime -> /usr/share/zoneinfo/Etc/UTC`.

`walk_files` resolves symlink targets against the host, so an absolute target is outside the scan
root and the link is skipped. The target file is still walked under its real path, so no package
or file is lost. Since T-22, symlink paths are not used for inference anyway: the target is already
walked and the link name would only duplicate it.

Re-rooting `/x` to `<root>/x` would make the container semantics more literal, but it requires a
custom resolver that handles `..`, nested symlinks, and loops without ever leaving the root. It
would also be wrong for scans of ordinary project directories, where an absolute link may point
at a host path. An opt-in mode would add a new CLI contract for a case where the current pilots
show no component loss.

## Decision

Keep the conservative host-containment rule. An absolute symlink that resolves outside the scan
root is skipped with an explicit reason; its target is walked under its real path, and the link
name is not used as evidence.

Do not re-root absolute symlinks implicitly. Any future rootfs-specific re-rooting needs a new
ADR or RFC, an explicit opt-in flag, a bounded resolver with loop and escape tests, and field
evidence showing a component or manifest is actually missed.

## Consequences

Easier: containment stays simple and safe for both rootfs and ordinary directory scans; the
read-only and escape guarantees do not depend on a symlink resolver.

Harder: field reports show 37 internal absolute links as skipped on Debian and Rocky, and a
manifest reachable only through an absolute symlink is not parsed via that link.

Accepted: the skip count distinguishes the conservative policy from a false claim of complete
coverage. This ADR can be superseded if a real rootfs use case needs opt-in re-rooting.
