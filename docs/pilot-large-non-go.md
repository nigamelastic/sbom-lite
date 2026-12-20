# Field pilot: large non-Go binary

The Go pilots cover large binaries through `.go.buildinfo` ([`pilot-field.md`](pilot-field.md))
and small binaries through the whole-file path ([`pilot-go-small.md`](pilot-go-small.md)). This
page measures the remaining case: a real application binary above the 8 MiB cap that is **not**
Go, to confirm the current skip behaviour and keep the gap measured rather than assumed.

> **Version note:** the scan used `v0.8.0`. No code change is proposed here; this is a field report
> for M7 scope.

## Target

| Item | Value |
|---|---|
| Project | [`starship/starship`](https://github.com/starship/starship) v1.28.0 |
| Release asset | `starship-x86_64-unknown-linux-musl.tar.gz` |
| Asset SHA-256 | `fbb1a6b10f148b0cc7a174601430d0f29b80df2a115f2ab2cfc3b1c744df0e04` |
| Asset size | 4,966,172 bytes |
| Binary | `starship` |
| Binary SHA-256 | `45a1c2f13678244c592d39d8b0207230f1336333dabada278c33a31bbf2246de` |
| Binary size | 12,178,968 bytes (11.6 MiB) |
| Type | ELF 64-bit x86-64, static-pie, stripped, Rust (`rustc 1.100.1`) |
| Downloaded | 2026-12-15 |

The GitHub release API digest matches the downloaded archive SHA-256. The binary has a `.comment`
section and no `.note.package`, Go build-info magic, or other structured package metadata section.

## Method

1. Download the release archive, verify its SHA-256, extract the binary, and record its size,
   hash, ELF notes/sections, and `rustc` build string.
2. Scan the extracted directory offline:

   ```bash
   sbom-lite scan starship-test --no-timestamps --out starship.cdx.json
   ```

3. Inspect the SBOM properties and stderr for the skip report, then repeat the scan and compare
   byte for byte.

## Results

| Metric | Value |
|---|---:|
| Components | 0 |
| Skipped paths | 1 (`starship`, larger than the 8,388,608-byte read cap) |
| Truncated files | 0 |
| `sbom-lite:scan:complete` | `true` |
| Review queue | 0 |
| Scan time (best of three) | 0.20 s |
| SBOM size | 594 bytes |
| Repeat scans byte-identical | yes |

The scan reports `note: 1 path(s) were skipped` and records the file in the skipped list with the
read-cap reason. It does not run binary-string inference over the unread bytes and does not invent
a component for the binary or its Rust compiler.

## Findings

1. **The cap is honest and predictable.** The 11.6 MiB binary is skipped with no partial read,
   no false component, and a complete scan status; the skip count is visible in the SBOM.
2. **There is no obvious structured metadata to target.** The ELF has `.comment` (compiler string)
   and no package-note section or build-info marker. Unlike Go's `.go.buildinfo`, no bounded
   section would give the application's own identity and dependencies on this binary.
3. **Reading the `.comment` string would not produce a component.** `rustc 1.100.1` is a toolchain
   fact, not an application/package identity; emitting it would be noise or a misleading component.
4. **The gap is a scope choice, not a parser bug.** Covering large non-Go binaries needs a
   format-specific, bounded metadata source and a confidence/evidence rule; it belongs in M7 design,
   not in a blanket read-cap increase.

## Reproduce

```bash
curl -sL https://github.com/starship/starship/releases/download/v1.28.0/starship-x86_64-unknown-linux-musl.tar.gz \
  -o starship-x86_64-unknown-linux-musl.tar.gz
echo "fbb1a6b10f148b0cc7a174601430d0f29b80df2a115f2ab2cfc3b1c744df0e04  starship-x86_64-unknown-linux-musl.tar.gz" \
  | sha256sum -c -
mkdir starship-test && tar -xzf starship-x86_64-unknown-linux-musl.tar.gz -C starship-test
sbom-lite scan starship-test --no-timestamps --out starship.cdx.json
```

Nothing in the extracted directory is modified.

## Limitations

- One release binary from one Rust project. Other non-Go ecosystems (C/C++, Rust with custom
  metadata, JVM, Electron, static archives) are not measured here.
- No structured package metadata was found in this binary; that does not prove every large non-Go
  binary lacks one, but it shows the current default (skip) is the honest outcome when none exists.
- The scan is not a security assessment and makes no vulnerability claim.
