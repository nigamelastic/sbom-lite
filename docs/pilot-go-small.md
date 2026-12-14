# Field pilot: Go binary under the 8 MiB read cap

The Gitea and Miniflux pilots ([`pilot-field.md`](pilot-field.md)) exercise the ELF `.go.buildinfo`
section reader for binaries that exceed the 8 MiB cap. This page covers the other code path: a real
Go application binary **under** the cap, where the whole file is read and the inline build-info magic
is found without the ELF section-header reader.

> **Version note:** the scan used `v0.8.0`. No code change was needed for this pilot; it validates
> the existing small-file path.

## Target

| Item | Value |
|---|---|
| Project | [`junegunn/fzf`](https://github.com/junegunn/fzf) v0.76.0 |
| Release asset | `fzf-0.76.0-linux_amd64.tar.gz` |
| Asset SHA-256 | `7eb7b8db41cd3d996979cc816e79221613aa841ab895943b4156fca44177d4a5` |
| Asset size | 2,375,954 bytes |
| Binary | `fzf` |
| Binary SHA-256 | `830645a0ca3a0fe445f3dd2aa9661be1e68e7e213622ba24d41915c52716978b` |
| Binary size | 5,689,504 bytes (5.4 MiB) |
| Go toolchain | `go1.27.5` |
| Source revision | `96b2a98076a60bfd837fff21ffa57ca4c671c3ef` |
| Downloaded | 2026-12-14 |

The release asset digest from the GitHub API matches the SHA-256 of the downloaded tarball. The
binary is statically linked (`CGO_ENABLED=0`), built with `-trimpath=true`, and is not stripped of
its build info.

## Method

1. Download the release tarball, verify its SHA-256, extract it into a directory, and record the
   binary SHA-256 and `go version -m` output.
2. Scan the extracted directory offline with the published wheel:

   ```bash
   sbom-lite scan fzf-0.76.0 --no-timestamps --out fzf.cdx.json
   ```

3. Compare every `(path, version)` from `go version -m fzf-0.76.0/fzf` with the components carrying
   `pkg:golang/` purls, and check that each evidence offset points at `mod\t`, `dep\t`, or the
   `go1.27.5` version string inside the binary.
4. Repeat the scan and compare the documents byte for byte.

## Results

| Metric | Value |
|---|---:|
| Main module | `github.com/junegunn/fzf v0.76.0` |
| Go standard library | `1.27.5` |
| Module dependencies in `go version -m` | 7 |
| Reported `golang` components | 9 (main + stdlib + 7 dependencies) |
| Missing / extra / version mismatch | 0 / 0 / 0 |
| `sbom-lite:method` / confidence | `inferred` / `0.8` for all 9 |
| Review queue (`needs_review`) | 0 (0.8 is above the 0.7 threshold) |
| Skipped paths | 0 |
| Truncated files | 0 |
| `sbom-lite:scan:complete` | `true` |
| Scan time (best of three) | 0.28 s |
| SBOM size | 8.3 KiB |
| Repeat scans byte-identical | yes |

Every module identity matches `go version -m` exactly:

- `github.com/charlievieth/fastwalk v1.0.14`
- `github.com/junegunn/go-shellwords v0.0.0-20250127100254-2aa3b3277741`
- `github.com/mattn/go-isatty v0.0.24`
- `github.com/rivo/uniseg v0.4.7`
- `golang.org/x/sys v0.35.0`
- `golang.org/x/term v0.34.0`
- `golang.org/x/text v0.28.0`

Evidence offsets are absolute byte positions in the 5.4 MiB binary: for example `4972577` points at
`go1.27.5`, `4972632` at `mod\tgithub.com/junegunn/fzf`, and the dependency offsets point at their
`dep\t` lines. The main component is at `4972632`, not the `path\t` line, because the `mod` line
carries the version.

The review queue is empty because the Go build info is `0.8`, above the `0.7` review threshold.
That is intentional: these are strong, machine-written leads, but they remain `inferred` and below
`1.0`. They are not package-database facts.

## Findings

1. **The small-file path works on a real release binary.** The binary is below 8 MiB, so the whole
   file is read; `find_buildinfo` finds the aligned magic and parses inline strings. No ELF
   section-header read is involved, and no path is skipped.
2. **Exact parity with Go's own reader.** Main module, standard library, and all 7 dependencies
   match `go version -m`, including a pseudo-version and major-versioned module paths.
3. **Evidence points at the right bytes.** Offsets index the original file, so a reviewer can jump
   directly to the header line that produced each component.
4. **Build-info scan is cheap.** 0.28 s and 8.3 KiB for a 5.4 MiB binary; there is no performance
   reason to skip small Go executables.
5. **The two Go code paths agree.** Large binaries (Gitea, Miniflux) go through the bounded ELF
   section reader; this small binary goes through the whole-file magic search. Both report
   `golang` components at 0.8 with byte-offset evidence.

## Reproduce

```bash
curl -sL https://github.com/junegunn/fzf/releases/download/v0.76.0/fzf-0.76.0-linux_amd64.tar.gz \
  -o fzf-0.76.0-linux_amd64.tar.gz
echo "7eb7b8db41cd3d996979cc816e79221613aa841ab895943b4156fca44177d4a5  fzf-0.76.0-linux_amd64.tar.gz" \
  | sha256sum -c -
mkdir fzf-0.76.0 && tar -xzf fzf-0.76.0-linux_amd64.tar.gz -C fzf-0.76.0
sha256sum fzf-0.76.0/fzf
go version -m fzf-0.76.0/fzf
sbom-lite scan fzf-0.76.0 --no-timestamps --out fzf.cdx.json
```

Nothing in the extracted directory is modified.

## Limitations

- One release binary from one project. Other Go build modes (plugins, shared libraries, pre-1.18
  pointer layouts, binaries with section headers or magic removed) are not covered here.
- Build info is unsigned linker metadata. A 0.8 component can be forged by replacing the binary;
  the note on each component says so.
- The scan validates identity extraction, not that the release itself is trustworthy. The asset
  digest comes from the GitHub release API.
- No package database or OS tree is present, so this pilot says nothing about package inventory or
  the inferred filename layer.
- A scan of a public binary is not a security assessment, and no vulnerability claims are made.
