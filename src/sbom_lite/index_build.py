"""Build a local component index from a directory of versioned artifacts.

The builder accepts files whose names already carry an identity, such as
``libsynthetic-alpha.so.1.2.3`` or ``vendor-tool-2.0.0.jar``. It hashes the file and records the
identity in the bundled index format. It never guesses an identity from file contents, and it
never reads outside the supplied source root.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sbom_lite.identifiers import identity_from_filename
from sbom_lite.indexer import IndexDocument, IndexEntry
from sbom_lite.models import build_purl
from sbom_lite.safefs import MAX_FILE_BYTES, MAX_FILES_PER_SCAN, relative_posix, walk_files


class IndexBuildError(ValueError):
    """Raised when an index cannot be built from the supplied tree."""


@dataclass(slots=True)
class BuiltIndex:
    """A validated index document plus warnings about files that were skipped."""

    document: dict[str, Any]
    warnings: list[str]


def build_index(
    source: Path,
    *,
    index_version: str = "local",
    max_files: int = MAX_FILES_PER_SCAN,
) -> BuiltIndex:
    """Hash versioned files under *source* into an index document.

    Files without a recognisable ``name-version`` identity are ignored. Files larger than the
    8 MiB cap are skipped with a warning. The result is sorted by digest, name, and version, so
    the same tree produces byte-identical output.
    """
    root = source.resolve(strict=False)
    walk = walk_files(root, max_files=max_files)
    warnings = [f"skipped {item.path}: {item.reason}" for item in walk.skipped]
    entries: list[IndexEntry] = []
    seen: set[tuple[str, str, str, str]] = set()

    for path in walk.files:
        identity = identity_from_filename(path)
        if identity is None:
            continue
        name, version, package_type = identity
        shown = relative_posix(root, path)
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                warnings.append(f"skipped {shown}: larger than the {MAX_FILE_BYTES} byte cap")
                continue
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as exc:
            warnings.append(f"skipped {shown}: {exc.strerror or exc}")
            continue

        purl = build_purl(name, version, package_type)
        key = (digest, name, version, purl)
        if key in seen:
            continue
        seen.add(key)
        entries.append(
            IndexEntry(
                sha256=digest,
                name=name,
                version=version,
                purl=purl,
                license=None,
            )
        )

    entries.sort(key=lambda entry: (entry.sha256, entry.name, entry.version, entry.purl))
    if not entries:
        raise IndexBuildError(
            "no versioned files were found; rename artifacts to name-version.ext "
            "(for example libexample.so.1.2.3 or vendor-tool-2.0.0.jar)"
        )
    document = IndexDocument(
        index_version=index_version,
        generated_by="sbom-lite index build",
        synthetic=False,
        entries=entries,
    )
    return BuiltIndex(document=document.model_dump(mode="json"), warnings=warnings)
