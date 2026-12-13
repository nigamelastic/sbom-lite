# Pilot: synthetic corpus

This page covers the generated regression corpus. A field pilot on two real container
images is in [`pilot-field.md`](pilot-field.md).

- Tool version: `0.7.0`
- Commit: `80e6396`
- Apps: 20
- Expected components: 220
- Predicted component identities: 220
- Scan time: 0.059 s (ceiling 30 s)

## Results

| Scope | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| Overall | 220 | 0 | 0 | 1.000 | 1.000 |
| Package DB (confirmed) | 140 | 0 | 0 | 1.000 | 1.000 |
| Inferred / hash | 80 | 0 | 0 | 1.000 | 1.000 |

## By package type

| Type | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| apk | 20 | 0 | 0 | 1.000 | 1.000 |
| cargo | 20 | 0 | 0 | 1.000 | 1.000 |
| deb | 40 | 0 | 0 | 1.000 | 1.000 |
| gem | 20 | 0 | 0 | 1.000 | 1.000 |
| generic | 60 | 0 | 0 | 1.000 | 1.000 |
| golang | 20 | 0 | 0 | 1.000 | 1.000 |
| npm | 20 | 0 | 0 | 1.000 | 1.000 |
| pypi | 20 | 0 | 0 | 1.000 | 1.000 |

## Method

Each app contains two dpkg packages, one apk package, one pip package, one npm
package, one gem, one Cargo package, one Go dependency, one versioned shared library,
one versioned archive, and one binary with an embedded library version string.
Ground truth is written by `tools/run_pilot.py`; the scan runs the real collectors
and identifiers with an empty hash index.

## Limitations

- The corpus is **synthetic**, not field data. It is generated to use formats the
  tool supports, so a perfect score measures regression, not real-world accuracy.
- It does not include stripped binaries, statically linked libraries, renamed
  vendors, or container layers. Those are measured separately or remain known gaps.
- The results are not a certification and must not be quoted as one.
- The scan-time ceiling is a regression guard, not a performance claim; shared CI
  runners are slower and noisier than a workstation.

## Reproduce

```bash
python tools/run_pilot.py
```
