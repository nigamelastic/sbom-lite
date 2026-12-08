# index/

The bundled component index is shipped **inside the package** at
`src/sbom_lite/data/index.json`, so it is present in wheels and editable installs alike. This
directory exists to point contributors at the right place and to explain the format.

- Data and provenance: `src/sbom_lite/data/index.json`, `VERSION`, `LICENSES.md`
- Loader and query API: `src/sbom_lite/indexer.py`
- Deterministic generator: `tools/generate_synthetic_index.py`

## Format

```json
{
  "schema_version": 1,
  "index_version": "1.0.0",
  "generated_by": "tools/generate_synthetic_index.py",
  "synthetic": true,
  "entries": [
    {
      "sha256": "<64 lowercase hex characters>",
      "name": "libsynthetic-alpha",
      "version": "0.1.0",
      "purl": "pkg:generic/libsynthetic-alpha@0.1.0",
      "license": "MIT"
    }
  ]
}
```

Rules:

- Entries are sorted by `sha256`; JSON keys are sorted; indentation is two spaces; the file ends
  with one newline. Same input gives byte-identical output.
- Two components may share a digest. `lookup()` returns the lexicographically first match and
  `lookup_all()` exposes the ambiguity; identity is never guessed silently.
- A `sha256` is not a secret, but an index built from private software is sensitive. Do not
  commit an index built from code you cannot redistribute.
- The bundled index is synthetic. It cannot identify anything real, and matching it proves only
  that the lookup code works.
