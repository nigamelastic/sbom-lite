"""Build a local component index from a source tree.

Two modes are supported:

* **Filename mode** — the default. Files must already carry an identity in their name, such as
  ``libsynthetic-alpha.so.1.2.3`` or ``vendor-tool-2.0.0.jar``.
* **Manifest mode** — ``--manifest`` supplies an explicit identity for each file. This is the
  supported way to index files that have no versioned name.

The builder hashes files read-only, never reads outside the source root, and never guesses content.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sbom_lite.identifiers import identity_from_filename
from sbom_lite.indexer import IndexDocument, IndexEntry
from sbom_lite.models import build_purl
from sbom_lite.safefs import (
    MAX_FILE_BYTES,
    MAX_FILES_PER_SCAN,
    is_within,
    relative_posix,
    walk_files,
)


class IndexBuildError(ValueError):
    """Raised when an index cannot be built from the supplied inputs."""


class ManifestFile(BaseModel):
    """One explicit file-to-component mapping."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=4096)
    name: str = Field(min_length=1, max_length=512)
    version: str = Field(min_length=1, max_length=256)
    package_type: str = Field(default="generic", max_length=32)
    license: str | None = Field(default=None, max_length=256)


class ManifestDocument(BaseModel):
    """The JSON manifest accepted by ``index build --manifest``."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    files: list[ManifestFile] = Field(min_length=1)


@dataclass(slots=True)
class BuiltIndex:
    """A validated index document plus warnings about files that were skipped."""

    document: dict[str, Any]
    warnings: list[str]


def _hash_entry(
    root: Path,
    path: Path,
    *,
    name: str,
    version: str,
    package_type: str,
    license: str | None,
    warnings: list[str],
) -> IndexEntry | None:
    shown = relative_posix(root, path)
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            warnings.append(f"skipped {shown}: larger than the {MAX_FILE_BYTES} byte cap")
            return None
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        warnings.append(f"skipped {shown}: {exc.strerror or exc}")
        return None

    try:
        purl = build_purl(name, version, package_type)
    except ValueError as exc:
        raise IndexBuildError(f"invalid component identity for {shown}: {exc}") from exc
    return IndexEntry(
        sha256=digest,
        name=name,
        version=version,
        purl=purl,
        license=license,
    )


def _manifest_entries(
    root: Path,
    manifest: Path,
    warnings: list[str],
) -> list[IndexEntry]:
    try:
        payload = json.loads(manifest.read_text(encoding="utf-8"))
    except OSError as exc:
        raise IndexBuildError(f"could not read manifest {manifest}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise IndexBuildError(f"manifest is not valid JSON: {exc}") from exc

    try:
        document = ManifestDocument.model_validate(payload)
    except ValidationError as exc:
        raise IndexBuildError(f"manifest does not match the schema: {exc}") from exc

    entries: list[IndexEntry] = []
    seen: set[tuple[str, str, str, str]] = set()
    for item in document.files:
        relative = Path(item.path)
        if relative.is_absolute():
            raise IndexBuildError(f"manifest paths must be relative: {item.path}")
        candidate = (root / relative).resolve(strict=False)
        if not is_within(root, candidate):
            raise IndexBuildError(f"manifest path escapes the source root: {item.path}")
        if not candidate.is_file():
            raise IndexBuildError(f"manifest path is not a readable file: {item.path}")

        entry = _hash_entry(
            root,
            candidate,
            name=item.name,
            version=item.version,
            package_type=item.package_type,
            license=item.license,
            warnings=warnings,
        )
        if entry is None:
            continue
        key = (entry.sha256, entry.name, entry.version, entry.purl)
        if key in seen:
            continue
        seen.add(key)
        entries.append(entry)
    return entries


def build_index(
    source: Path,
    *,
    manifest: Path | None = None,
    index_version: str = "local",
    max_files: int = MAX_FILES_PER_SCAN,
) -> BuiltIndex:
    """Hash files under *source* into an index document.

    Without a manifest, only files with a recognisable ``name-version`` identity are included.
    With a manifest, every listed file is indexed with its explicit identity and unlisted files
    are ignored. Files larger than the 8 MiB cap are skipped with a warning.

    The result is sorted by digest, name, version, and purl, so the same inputs produce
    byte-identical output.
    """
    root = source.resolve(strict=False)
    entries: list[IndexEntry] = []
    seen: set[tuple[str, str, str, str]] = set()

    if manifest is not None:
        warnings: list[str] = []
        entries = _manifest_entries(root, manifest.resolve(strict=False), warnings)
    else:
        walk = walk_files(root, max_files=max_files)
        warnings = [f"skipped {item.path}: {item.reason}" for item in walk.skipped]
        for path in walk.files:
            identity = identity_from_filename(path)
            if identity is None:
                continue
            name, version, package_type = identity
            entry = _hash_entry(
                root,
                path,
                name=name,
                version=version,
                package_type=package_type,
                license=None,
                warnings=warnings,
            )
            if entry is None:
                continue
            key = (entry.sha256, entry.name, entry.version, entry.purl)
            if key in seen:
                continue
            seen.add(key)
            entries.append(entry)

    entries.sort(key=lambda entry: (entry.sha256, entry.name, entry.version, entry.purl))
    if not entries:
        raise IndexBuildError(
            "no components were indexed; supply a manifest with --manifest or rename "
            "artifacts to name-version.ext (for example libexample.so.1.2.3)"
        )
    document = IndexDocument(
        index_version=index_version,
        generated_by="sbom-lite index build",
        synthetic=False,
        entries=entries,
    )
    return BuiltIndex(document=document.model_dump(mode="json"), warnings=warnings)
