# Published SBOM schemas (test data)

These files are the **official** CycloneDX 1.5 and SPDX 2.3 JSON Schemas, vendored so the test
suite can validate exporter output without network access. They are not included in the wheel;
`pyproject.toml` only includes `src/sbom_lite` in the wheel. The source distribution carries the
tests, including these files, so an sdist can reproduce the validation offline.

| File | Source | Licence |
|---|---|---|
| `bom-1.5.schema.json` | [CycloneDX specification, tag `1.5`](https://github.com/CycloneDX/specification/tree/1.5/schema) | Apache-2.0 |
| `spdx.schema.json` | same directory (referenced by the BOM schema) | Apache-2.0 |
| `jsf-0.82.schema.json` | same directory (referenced by the BOM schema) | Apache-2.0 |
| `spdx-2.3.schema.json` | [SPDX specification, tag `v2.3`](https://github.com/spdx/spdx-spec/tree/v2.3/schemas) | CC-BY-3.0 |

`SOURCES.json` records the exact upstream URL, retrieval date, and SHA-256 of every file.
`tests/test_schema_validation.py` asserts those checksums, so an accidental edit fails CI.

## Refresh procedure

1. Fetch the replacements at a **tagged** upstream revision, never a moving branch:

   ```bash
   curl -fsSL -o bom-1.5.schema.json \
     https://raw.githubusercontent.com/CycloneDX/specification/1.5/schema/bom-1.5.schema.json
   curl -fsSL -o spdx.schema.json \
     https://raw.githubusercontent.com/CycloneDX/specification/1.5/schema/spdx.schema.json
   curl -fsSL -o jsf-0.82.schema.json \
     https://raw.githubusercontent.com/CycloneDX/specification/1.5/schema/jsf-0.82.schema.json
   curl -fsSL -o spdx-2.3.schema.json \
     https://raw.githubusercontent.com/spdx/spdx-spec/v2.3/schemas/spdx-schema.json
   ```

2. Recompute the digests and update `SOURCES.json`:

   ```bash
   sha256sum bom-1.5.schema.json spdx.schema.json jsf-0.82.schema.json spdx-2.3.schema.json
   ```

3. Run `pytest -q tests/test_schema_validation.py tests/test_exporters.py`.

4. If a new specification version is added, add a new file and a new validator; do not replace the
   version an exporter still emits. The exporter's `specVersion` / `spdxVersion` and the schema
   must move together in the same pull request.

## Why these are committed

- Tests stay offline and deterministic.
- Schema drift shows up as a failing test, not as a downstream consumer rejecting the SBOM.
- The vendored bytes are auditable against a tagged upstream release.
