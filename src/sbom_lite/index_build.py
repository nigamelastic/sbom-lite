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
from collections.abc import Callable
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
    Deadline,
    is_within,
    relative_posix,
    walk_files,
)


class IndexBuildError(ValueError):
    """Raised when an index cannot be built from the supplied inputs."""


class IndexBuildTimeoutError(IndexBuildError):
    """Raised when the build deadline expires. No index is written."""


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


@dataclass(frozen=True, slots=True)
class IndexProgress:
    """Counters for one progress update during an index build.

    ``seen`` counts candidate files: manifest entries, or walked files whose name already carries
    an identity. Unversioned files in filename mode are ignored, not skipped.
    """

    seen: int
    hashed: int
    skipped: int


@dataclass(slots=True)
class BuiltIndex:
    """A validated index document plus warnings and counters."""

    document: dict[str, Any]
    warnings: list[str]
    seen: int = 0
    hashed: int = 0
    skipped: int = 0


def _timeout_reason(deadline: Deadline) -> str:
    return f"index build time budget of {deadline.seconds:g}s expired"


def _check_deadline(deadline: Deadline | None) -> None:
    if deadline is not None and deadline.expired():
        raise IndexBuildTimeoutError(_timeout_reason(deadline))


def _hash_entry(
    root: Path,
    path: Path,
    *,
    name: str,
    version: str,
    package_type: str,
    license: str | None,
    warnings: list[str],
    deadline: Deadline | None = None,
) -> IndexEntry | None:
    _check_deadline(deadline)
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


def _load_manifest(manifest: Path) -> ManifestDocument:
    try:
        payload = json.loads(manifest.read_text(encoding="utf-8"))
    except OSError as exc:
        raise IndexBuildError(f"could not read manifest {manifest}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise IndexBuildError(f"manifest is not valid JSON: {exc}") from exc

    try:
        return ManifestDocument.model_validate(payload)
    except ValidationError as exc:
        raise IndexBuildError(f"manifest does not match the schema: {exc}") from exc


def _manifest_path(root: Path, item: ManifestFile) -> Path:
    relative = Path(item.path)
    if relative.is_absolute():
        raise IndexBuildError(f"manifest paths must be relative: {item.path}")
    candidate = (root / relative).resolve(strict=False)
    if not is_within(root, candidate):
        raise IndexBuildError(f"manifest path escapes the source root: {item.path}")
    if not candidate.is_file():
        raise IndexBuildError(f"manifest path is not a readable file: {item.path}")
    return candidate


def build_index(
    source: Path,
    *,
    manifest: Path | None = None,
    index_version: str = "local",
    max_files: int = MAX_FILES_PER_SCAN,
    deadline: Deadline | None = None,
    progress: Callable[[IndexProgress], None] | None = None,
) -> BuiltIndex:
    """Hash files under *source* into an index document.

    Without a manifest, only files with a recognisable ``name-version`` identity are included.
    With a manifest, every listed file is indexed with its explicit identity and unlisted files
    are ignored. Files larger than the 8 MiB cap are skipped with a warning.

    ``deadline`` bounds the build. When it expires, :class:`IndexBuildTimeoutError` is raised and no
    document is returned, so a partial index is never written. ``progress`` receives counters for
    every 100th candidate and once at the end; unversioned files are ignored, not reported as
    skipped.

    The result is sorted by digest, name, version, and purl, so the same inputs produce
    byte-identical output.
    """
    root = source.resolve(strict=False)
    entries: list[IndexEntry] = []
    keys: set[tuple[str, str, str, str]] = set()
    warnings: list[str] = []
    seen = 0
    hashed = 0
    skipped = 0

    def report(*, force: bool = False) -> None:
        if progress is not None and (force or seen % 100 == 0):
            progress(IndexProgress(seen=seen, hashed=hashed, skipped=skipped))

    def add(entry: IndexEntry | None) -> None:
        nonlocal seen, hashed, skipped
        seen += 1
        if entry is None:
            skipped += 1
            report()
            return
        key = (entry.sha256, entry.name, entry.version, entry.purl)
        if key not in keys:
            keys.add(key)
            entries.append(entry)
            hashed += 1
        report()

    if manifest is not None:
        manifest_document = _load_manifest(manifest.resolve(strict=False))
        for item in manifest_document.files:
            _check_deadline(deadline)
            candidate = _manifest_path(root, item)
            entry = _hash_entry(
                root,
                candidate,
                name=item.name,
                version=item.version,
                package_type=item.package_type,
                license=item.license,
                warnings=warnings,
                deadline=deadline,
            )
            add(entry)
    else:
        walk = walk_files(root, max_files=max_files, deadline=deadline)
        warnings.extend(f"skipped {item.path}: {item.reason}" for item in walk.skipped)
        if walk.timed_out:
            raise IndexBuildTimeoutError(
                _timeout_reason(deadline) if deadline is not None else "index build timed out"
            )
        for path in walk.files:
            identity = identity_from_filename(path)
            if identity is None:
                continue
            _check_deadline(deadline)
            name, version, package_type = identity
            entry = _hash_entry(
                root,
                path,
                name=name,
                version=version,
                package_type=package_type,
                license=None,
                warnings=warnings,
                deadline=deadline,
            )
            add(entry)

    report(force=True)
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
    return BuiltIndex(
        document=document.model_dump(mode="json"),
        warnings=warnings,
        seen=seen,
        hashed=hashed,
        skipped=skipped,
    )
