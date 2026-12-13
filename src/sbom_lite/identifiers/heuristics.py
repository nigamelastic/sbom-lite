"""Identification from evidence: hash index matches and bounded heuristics.

Collectors confirm what a package database or manifest says. This module handles everything else:

* an exact SHA-256 match against the bundled index (``method="hash_index"``, 0.95);
* a shared-library or archive filename that carries a version (``inferred``, 0.5);
* a printable ``name-version`` string embedded in a binary (``inferred``, 0.4);
* the Go module graph embedded in a Go ELF binary (``inferred``, 0.8). For files above the 8 MiB
  read cap only the small ``.go.buildinfo`` section is read, never the whole binary.

Symlink paths are not inferred from: the target is walked under its real path, so using the link
too would report the same library twice with its SONAME as a second version. Binary strings whose
candidate name looks like an ELF symbol version or a protocol token are ignored; see
:func:`_plausible_binary_name`.

Nothing here claims certainty. Inferred results carry an evidence offset and a note explaining how
to verify them, and the component model keeps them below confidence 1.0.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from sbom_lite.collectors.base import CollectorResult, dedupe_components
from sbom_lite.identifiers.buildinfo import (
    buildinfo_components,
    find_buildinfo,
    read_elf_buildinfo,
)
from sbom_lite.indexer import ComponentIndex, IndexEntry, IndexFormatError, load_index
from sbom_lite.models import KNOWN_PURL_TYPES, Component, Evidence, Method
from sbom_lite.safefs import (
    MAX_FILE_BYTES,
    MAX_FILES_PER_SCAN,
    Deadline,
    SkippedFile,
    relative_posix,
    walk_files,
)

#: Stop adding heuristic components after this many. Hash matches are not capped.
MAX_INFERRED_COMPONENTS = 500

#: Stop after this many inferences from one file.
MAX_INFERENCES_PER_FILE = 8

#: Stop extracting printable strings after this many per file.
MAX_STRINGS_PER_FILE = 500

#: Directories whose contents are already covered by a package collector.
_MANAGED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        "dist-packages",
        "node_modules",
        "site-packages",
        "vendor",
    }
)

_ARCHIVE_NAME = re.compile(
    r"^(?P<name>[A-Za-z][A-Za-z0-9+_.-]{2,63})-(?P<version>\d+\.\d+(?:\.\d+)*)"
    r"\.(?P<ext>jar|tar\.gz|tgz|zip|gem|deb|rpm)$",
    re.IGNORECASE,
)

_SHARED_LIBRARY = re.compile(
    r"^lib(?P<name>[A-Za-z0-9+_.-]{2,63})\.so(?:\.(?P<version>\d+(?:\.\d+)*))?$"
)

_BINARY_LIBRARY = re.compile(rb"(?i)\b(lib[a-z0-9+_.-]{2,63})[-_ ]v?(\d+\.\d+(?:\.\d+){0,3})\b")

_BINARY_VERSIONED = re.compile(
    rb"\b([A-Z][A-Za-z0-9+_.-]{2,63})\s+(?:version\s+|v)(\d+\.\d+(?:\.\d+){0,3})\b"
)

_PRINTABLE_STRING = re.compile(rb"[\x20-\x7e]{6,}")

_EXTENSION_TYPES = {
    "jar": "generic",
    "tar.gz": "generic",
    "tgz": "generic",
    "zip": "generic",
    "gem": "gem",
    "deb": "deb",
    "rpm": "rpm",
}


def _package_type_from_purl(purl: str) -> str:
    candidate = purl.removeprefix("pkg:").split("/", 1)[0].lower()
    return candidate if candidate in KNOWN_PURL_TYPES else "generic"


def _clean_name(value: str, *, strip_library_prefix: bool = False) -> str | None:
    """Drop trailing library suffixes and separators; reject implausibly short names."""
    name = value.strip(" .-_")
    if strip_library_prefix and name.lower().startswith("lib") and len(name) > 3:
        name = name[3:]
    for suffix in (".so", ".dll", ".dylib"):
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
    name = name.strip(" .-_")
    return name if len(name) >= 3 else None


def _plausible_binary_name(name: str) -> bool:
    """Reject symbol-version and protocol-shaped strings that are not component names.

    ELF symbol versions such as ``LIBXML2_2.4.30`` and protocol banners such as ``TLS 1.3`` match
    the loose ``name version`` patterns but are not components. Requiring at least one lowercase
    letter and no underscore keeps mixed-case product names while dropping those shapes.
    """
    return not name.isupper() and "_" not in name


def identity_from_filename(path: Path) -> tuple[str, str, str] | None:
    """Return ``(name, version, package_type)`` from a versioned filename, if any.

    Recognised shapes are versioned archives (``name-1.2.3.jar``) and shared libraries
    (``libname.so.1.2.3``). The identity comes from the filename, so callers must label it as
    inferred unless the file was independently confirmed.
    """
    match = _ARCHIVE_NAME.match(path.name)
    if match is not None:
        return (
            match.group("name"),
            match.group("version"),
            _EXTENSION_TYPES.get(match.group("ext").lower(), "generic"),
        )

    match = _SHARED_LIBRARY.match(path.name)
    if match is not None and match.group("version"):
        name = _clean_name(match.group("name"))
        if name is not None:
            return name, match.group("version"), "generic"
    return None


def _infer_from_filename(root: Path, path: Path) -> Component | None:
    """Infer a component from a versioned archive or shared-library filename."""
    parts = path.relative_to(root).parts if root in path.parents else path.parts
    if _MANAGED_DIRS.intersection(parts):
        return None

    identity = identity_from_filename(path)
    if identity is None:
        return None
    name, version, package_type = identity

    is_archive = _ARCHIVE_NAME.match(path.name) is not None
    note = (
        "name and version come from an archive filename, not from inside the archive; "
        "verify by listing or extracting the archive"
        if is_archive
        else "name and version come from a shared-library filename; verify with the "
        "library package manager or the application's own version output"
    )
    return Component(
        name=name,
        version=version,
        package_type=package_type,
        confidence=0.5,
        method=Method.INFERRED,
        evidence=[Evidence(type="file", path=relative_posix(root, path))],
        notes=note,
    )


def _binary_components(root: Path, path: Path, data: bytes) -> list[Component]:
    """Extract conservative ``name-version`` pairs from printable strings in a binary."""
    components: list[Component] = []
    seen: set[tuple[str, str]] = set()
    shown = relative_posix(root, path)

    for string_match in _PRINTABLE_STRING.finditer(data):
        if len(components) >= MAX_INFERENCES_PER_FILE:
            break
        raw_string = string_match.group()
        for pattern in (_BINARY_LIBRARY, _BINARY_VERSIONED):
            for match in pattern.finditer(raw_string):
                suffix = raw_string[match.end() : match.end() + 6].lower()
                name = _clean_name(
                    match.group(1).decode("ascii", errors="replace"),
                    strip_library_prefix=suffix.startswith((b".so", b".dylib", b".dll")),
                )
                version = match.group(2).decode("ascii", errors="replace")
                if (
                    name is None
                    or not _plausible_binary_name(name)
                    or (name.casefold(), version) in seen
                ):
                    continue
                seen.add((name.casefold(), version))
                components.append(
                    Component(
                        name=name,
                        version=version,
                        confidence=0.4,
                        method=Method.INFERRED,
                        evidence=[
                            Evidence(
                                type="file",
                                path=shown,
                                offset=string_match.start() + match.start(),
                            )
                        ],
                        notes=(
                            "name and version appeared as a printable string in a binary; "
                            "verify with the application's own version output or the supplier"
                        ),
                    )
                )
                if len(components) >= MAX_INFERENCES_PER_FILE:
                    return components
    return components


def _hash_components(
    index: ComponentIndex,
    hits: dict[tuple[str, str, str], tuple[IndexEntry, str, list[Path]]],
    root: Path,
) -> list[Component]:
    components: list[Component] = []
    for entry, digest, paths in hits.values():
        ambiguous = len(index.lookup_all(digest)) > 1
        evidence: list[Evidence] = [Evidence(type="hash", algorithm="sha256", value=digest)]
        for path in paths[:3]:
            evidence.append(Evidence(type="file", path=relative_posix(root, path)))
        components.append(
            Component(
                name=entry.name,
                version=entry.version,
                package_type=_package_type_from_purl(entry.purl),
                confidence=0.85 if ambiguous else 0.95,
                method=Method.HASH_INDEX,
                evidence=evidence,
                license=entry.license,
                needs_review=ambiguous,
                notes=(
                    "the digest matches more than one index entry; identity is ambiguous"
                    if ambiguous
                    else None
                ),
            )
        )
    return components


def collect_identifiers(
    root: Path,
    *,
    index: ComponentIndex | None = None,
    max_files: int = MAX_FILES_PER_SCAN,
    max_inferred: int = MAX_INFERRED_COMPONENTS,
    deadline: Deadline | None = None,
) -> CollectorResult:
    """Identify components under *root* by hash match, then by bounded heuristics.

    Files larger than the 8 MiB read cap are skipped and reported. A missing or malformed index
    downgrades the scan to heuristics only, with a warning rather than a crash. When *deadline*
    expires, the scan stops, keeps what it found, and marks the result incomplete.
    """
    resolved = root.resolve(strict=False)
    walk = walk_files(resolved, max_files=max_files, deadline=deadline)
    result = CollectorResult(source="identifiers", skipped=list(walk.skipped))
    if walk.timed_out:
        if deadline is not None:
            result.mark_incomplete(deadline.reason)
        return result
    if walk.hit_file_limit:
        result.mark_incomplete(f"scan file limit of {max_files} reached")

    active_index = index
    if active_index is None:
        try:
            active_index = load_index()
        except (OSError, IndexFormatError) as exc:
            result.warnings.append(f"hash index unavailable, continuing without it: {exc}")

    hash_hits: dict[tuple[str, str, str], tuple[IndexEntry, str, list[Path]]] = {}
    inferred: list[Component] = []
    cap_warned = False

    def add_inferred(component: Component) -> None:
        nonlocal cap_warned
        if len(inferred) >= max_inferred:
            if not cap_warned:
                result.warnings.append(
                    f"inference cap of {max_inferred} components reached; "
                    f"remaining heuristic matches were not reported"
                )
                cap_warned = True
            return
        inferred.append(component)

    for path in walk.files:
        if deadline is not None and deadline.expired():
            result.mark_incomplete(deadline.reason)
            break
        if path.is_symlink():
            # The target is walked under its real path. Reading both would report the same
            # library twice, once with the symlink's SONAME as its version.
            continue
        shown = relative_posix(resolved, path)
        try:
            size = path.stat().st_size
        except OSError as exc:
            result.skipped.append(SkippedFile(shown, f"stat failed: {exc.strerror or exc}"))
            continue
        if size > MAX_FILE_BYTES:
            detected = read_elf_buildinfo(path)
            reason = f"larger than the {MAX_FILE_BYTES} byte read cap"
            if detected is not None:
                info, offset = detected
                for component in buildinfo_components(resolved, path, info, offset):
                    add_inferred(component)
                reason += "; Go build info was read from its ELF section"
            result.skipped.append(SkippedFile(shown, reason))
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            result.skipped.append(SkippedFile(shown, f"read failed: {exc.strerror or exc}"))
            continue
        if not data:
            continue

        magic = find_buildinfo(data)
        if magic is not None:
            parsed, magic_offset = magic
            for component in buildinfo_components(resolved, path, parsed, magic_offset):
                add_inferred(component)

        if active_index is not None:
            digest = hashlib.sha256(data).hexdigest()
            for entry in active_index.lookup_all(digest):
                key = (entry.name, entry.version, entry.purl)
                _, _, paths = hash_hits.setdefault(key, (entry, digest, []))
                if path not in paths and len(paths) < 3:
                    paths.append(path)

        filename_component = _infer_from_filename(resolved, path)
        if filename_component is not None:
            add_inferred(filename_component)

        if b"\x00" in data[:4096]:
            for component in _binary_components(resolved, path, data):
                add_inferred(component)

    result.components = dedupe_components(
        [
            *(_hash_components(active_index, hash_hits, resolved) if active_index else []),
            *inferred,
        ]
    )
    return result
