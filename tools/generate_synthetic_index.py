#!/usr/bin/env python3
"""Regenerate the bundled synthetic component index.

The index is deliberately fake: names are `libsynthetic-*` and every digest is derived from a
fixed string, so no entry can match a real file. Run this after editing the component list:

    python tools/generate_synthetic_index.py

The output is deterministic: sorted entries, sorted JSON keys, two-space indent, trailing newline.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / "src" / "sbom_lite" / "data"
INDEX_VERSION = "1.0.0"

# (name, version, licence) — all fictitious.
COMPONENTS: tuple[tuple[str, str, str], ...] = (
    ("libsynthetic-alpha", "0.1.0", "MIT"),
    ("libsynthetic-beta", "1.2.3", "Apache-2.0"),
    ("libsynthetic-gamma", "2.0.0", "BSD-3-Clause"),
    ("libsynthetic-delta", "0.4.2", "ISC"),
    ("libsynthetic-epsilon", "3.1.4", "MPL-2.0"),
    ("libsynthetic-zeta", "1.0.0", "MIT"),
    ("libsynthetic-eta", "2.2.1", "Apache-2.0"),
    ("libsynthetic-theta", "0.9.9", "BSD-3-Clause"),
    ("libsynthetic-iota", "4.0.0", "ISC"),
    ("libsynthetic-kappa", "1.5.0", "MIT"),
    ("libsynthetic-lambda", "2.3.4", "Apache-2.0"),
    ("libsynthetic-mu", "0.2.0", "BSD-3-Clause"),
    ("libsynthetic-nu", "3.3.3", "ISC"),
    ("libsynthetic-xi", "1.1.1", "MIT"),
    ("libsynthetic-omicron", "5.0.0", "Apache-2.0"),
    ("libsynthetic-pi", "3.1.4", "BSD-3-Clause"),
    ("libsynthetic-rho", "0.7.2", "ISC"),
    ("libsynthetic-sigma", "2.6.0", "MIT"),
    ("libsynthetic-tau", "1.9.0", "Apache-2.0"),
    ("libsynthetic-upsilon", "0.0.1", "BSD-3-Clause"),
)


def synthetic_digest(name: str, version: str) -> str:
    """A stable, obviously fake digest for one component."""
    seed = f"sbom-lite synthetic:{name}:{version}".encode()
    return hashlib.sha256(seed).hexdigest()


def build_document() -> dict[str, object]:
    entries = [
        {
            "sha256": synthetic_digest(name, version),
            "name": name,
            "version": version,
            "purl": f"pkg:generic/{name}@{version}",
            "license": licence,
        }
        for name, version, licence in COMPONENTS
    ]
    entries.sort(key=lambda entry: entry["sha256"])  # type: ignore[index]
    return {
        "schema_version": 1,
        "index_version": INDEX_VERSION,
        "generated_by": "tools/generate_synthetic_index.py",
        "synthetic": True,
        "entries": entries,
    }


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    document = build_document()
    (DATA_DIR / "index.json").write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (DATA_DIR / "VERSION").write_text(f"{INDEX_VERSION}\n", encoding="utf-8")
    print(f"wrote {len(document['entries'])} entries to {DATA_DIR / 'index.json'}")  # type: ignore[arg-type]


if __name__ == "__main__":
    main()
