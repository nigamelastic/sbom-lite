# Safety review

This document explains why sbom-lite is safe to run against a system you care about, what could
still go wrong, and how to check a change before trusting it. It is written for contributors and
for the person who has to approve running a scanner on a production host.

`AGENTS.md` is authoritative; this document explains the reasoning behind it.

---

## 1. What the tool is allowed to do

| Activity | Allowed? |
|---|---|
| Open files under the target root read-only | Yes |
| Stat, list directories, follow symlinks inside the root | Yes |
| Compute hashes and read bounded byte ranges | Yes |
| Write the SBOM to a user-specified output path | Yes, outside the target root |
| Create a cache, log, lock file, or temp file | No |
| Modify, delete, rename, chmod, or chown target files | No |
| Create symlinks or hard links | No |
| Install or remove packages | No |
| Execute `dpkg`, `rpm`, `apk`, `pip`, `npm`, `gem`, `cargo`, `go`, `docker` | No |
| Network access | No, unless the user passes `--allow-network` |
| Upload the SBOM | Never |

The output file is the only write. It must not be inside the target root: writing an SBOM into a
scanned directory changes the thing you are inventorying and can corrupt a later scan.

---

## 2. Defence in depth

Three independent layers enforce the read-only guarantee. A change must not weaken any of them.

### Layer 1 — Code shape

Collectors only call read helpers (`safe_read.read_text_bounded`, `Path.read_bytes` with a cap,
`os.scandir`). They never call a write API. Exporters receive already-collected models and only
serialise them to the output path.

### Layer 2 — Runtime guard (`sbom_lite.safety.read_guard`)

`ReadOnlyGuard` temporarily replaces write-capable functions with wrappers that raise
`ReadOnlyViolation`:

- `pathlib.Path`: `open`, `write_text`, `write_bytes`, `touch`, `mkdir`, `unlink`, `rmdir`,
  `rename`, `replace`, `chmod`, `symlink_to`, `hardlink_to`
- `os`: `open` (write flags), `mkdir`, `makedirs`, `remove`, `unlink`, `rmdir`, `removedirs`,
  `rename`, `replace`, `chmod`, `chown`, `lchown`, `truncate`, `utime`, `symlink`, `link`,
  including writes expressed relative to a `dir_fd` (resolved through `/proc/self/fd` on Linux,
  failing closed elsewhere)
- `shutil`: `copy`, `copy2`, `copyfile`, `copytree`, `copymode`, `copystat`, `move`, `rmtree`
- `tempfile`: `mkstemp`, `mkdtemp`, `TemporaryFile`, `TemporaryDirectory`, `NamedTemporaryFile`
  when the directory is not allowlisted, including the system default
- builtins/`io`: `open` with a write mode
- `subprocess.Popen`, `os.system`: always, so no collector can shell out

The guard is re-entrant-safe (it refuses to install twice in the same thread of control) and
always restores the original functions. Only paths explicitly allowlisted may be written, and a
`protected_roots` list always wins over the allowlist. The CLI uses exactly this: the output file
is allowlisted, the scan root is protected. Tests that must write fixtures while a guard is active
pass `tmp_path` through `allowed_writes`.

One read path bypasses the Python wrappers: the sqlite rpmdb is opened by the SQLite C library.
The collector therefore uses `mode=ro&immutable=1`, and its tests compare the database directory
before and after to prove that no WAL, SHM, journal, or mtime change is produced.

### Layer 3 — Tests

Every collector test runs under the `assert_read_only` fixture. Any write or subprocess attempt
fails the test even if the production path forgot to install the guard. A separate CI job runs
`pytest -m read_only`, so the guarantee cannot be silently skipped.

A deliberately write-attempting collector is part of the test suite: if the guard stops working,
that test fails.

### Repository hygiene

The source tree is scanned for leaked secrets on every CI run. TruffleHog runs offline over the
checked-out tree and the full git history, and `tests/test_secret_hygiene.py` provides an offline
guard for token formats and personal paths. The only history allowlist is the synthetic Postgres
URI used by the redaction tests. Scope, results, and the allowlist policy are in
[`secret-hygiene.md`](secret-hygiene.md).

External GitHub Actions are pinned to full commit SHAs with version comments; Dependabot keeps
the pins and Python dependencies current. Workflow files are linted in CI with actionlint 1.7.12, installed from a
checksum-pinned release. The release pipeline uses OIDC trusted publishing and
never stores a PyPI token.

---

## 3. Resource safety

| Limit | Default | Why |
|---|---|---|
| Bytes read per file | 8 MiB, enforced; one exception: at most 4 MiB of `.go.buildinfo` | A multi-gigabyte file must not exhaust memory |
| Files per scan | 100,000, enforced; hitting it marks the scan incomplete | Bounded walk time |
| Scan duration | 10 minutes, enforced by `--max-seconds` | Bounds total work on huge trees |
| Binary string scan | first 8 MiB, enforced | Deterministic and cheap |
| ELF metadata scan | section table ≤ 256 KiB, string table ≤ 64 KiB, build info ≤ 4 MiB | Covers large Go binaries without reading them |
| sqlite rpmdb | read-only + immutable, 64 KiB header prefix per package, 10,000 packages | Covers RPM 4.16+ without reading whole headers |
| Skip list | sockets, devices, FIFOs, symlinks escaping the root, enforced | Avoid blocking reads and escapes |

Truncated reads, skipped files, and budget expiry are counted and reported in the scan summary.
A skipped file is never treated as "not present": it appears in the report as skipped, with the
reason. A scan that hits the time budget or file limit writes the partial SBOM, records its
completeness in the document, prints a warning, and exits with code `4` so an automated caller
cannot mistake it for a complete result.

---

## 4. Data handling

- Credential-looking strings are passed through `sbom_lite.redact` before they reach a component,
  an evidence pointer, a log line, or an error message.
- Private keys, cloud access keys, GitHub/Slack tokens, JWTs, bearer tokens, and
  `password=…`-style assignments are replaced with fixed markers.
- File contents are never copied into the SBOM. Evidence stores a path, an offset or line, and a
  hash, not the bytes.
- No telemetry, no analytics, no update check.

Redaction is a safety net, not a guarantee that arbitrary secrets are recognised. Do not scan a
tree containing secrets unless you accept that a secret could appear in a filename, a package
name, or a version string that the tool reproduces verbatim.

---

## 5. Honest output

The safety risk of an SBOM tool is not only what it touches; it is what it claims.

- `confidence` is capped by method: package database 0.9 unsigned / 1.0 signed, hash index 0.95,
  partial hash 0.6–0.8, heuristic 0.2–0.6, unknown 0.1.
- Anything inferred has `method="inferred"`, confidence below 1.0, an evidence pointer, and a
  plain-language note explaining how it was guessed and how to verify it.
- `needs_review` is forced on below 0.7.
- `review` explains low-confidence items without jargon.
- Documentation never calls the output a certified SBOM. It is an inventory aid.

A signed package database entry is the only path to confidence 1.0. Signature verification is out
of scope, so `signed=True` is a caller assertion, not something sbom-lite proves. The default is
`False`, which caps package-database confidence at 0.9.

---

## 6. Known limits of the safety argument

These are honest gaps, not hidden ones.

- **Python-level guard, not a sandbox.** A malicious dependency or a determined contributor could
  call `os.open` through a cache captured before patching, or use a C extension. The guard
  protects against accidents and ordinary code, not against an adversary running in-process.
  Run the tool as an unprivileged user without write permission on the target for real assurance.
- **`os.chdir` is not blocked.** Collectors use absolute paths derived from the scan root and
  never chdir, but the guard does not prevent it.
- **Symlink races.** Paths are resolved before reading, but a symlink can change between check and
  open. Scanning a tree being modified concurrently is not supported and is reported as a warning.
- **Threshold-based detection is imperfect.** Resource caps mean a component whose only evidence
  sits past 8 MiB in a large file can be missed, unless it is Go build info in an ELF section.
  That is reported as a skip, not a pass.
- **No signature verification.** The tool does not prove that a package database is authentic.

If you need hard isolation, run sbom-lite in a container with the target mounted read-only and no
network, which is a supported deployment.

---

## 7. Reviewing a collector change

Use this checklist on every pull request that touches `collectors/` or `identifiers/`:

1. Does it read only through bounded helpers, and does it respect the 8 MiB cap?
2. Does it avoid subprocesses, `eval`, `exec`, `pickle`, and dynamic imports?
3. Does it resolve paths against the root and skip anything that escapes it?
4. Does it handle missing files as "not present" rather than raising?
5. Does the test run under `assert_read_only`?
6. Are all fixtures synthetic and free of real credentials or hostnames?
7. Does every inferred result carry `method="inferred"`, confidence below 1.0, and evidence?
8. Is output ordering explicit and deterministic?
9. Are new strings redacted before storage?
10. Are docs updated without certainty or certification language?

If any answer is "no", the pull request is not ready.

---

## 8. Reporting a safety problem

Follow `SECURITY.md`. Do not include real target data in a report; a synthetic reproduction is
enough.
