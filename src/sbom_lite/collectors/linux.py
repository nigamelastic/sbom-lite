"""Collectors for Linux package databases: dpkg, rpm, apk.

Every collector is read-only and file-format based. No package manager is executed, and no
binary database is decoded:

* dpkg: ``/var/lib/dpkg/status`` (deb822 format).
* rpm: ``/var/lib/rpm/Packages`` when it is a *text export* (one ``name-version-release`` per
  line), or ``/var/lib/rpm/rpmdb.sqlite`` from RPM 4.16+. The sqlite database is opened
  read-only and immutable; only a bounded prefix of each header is read. Berkeley DB and NDB
  databases are detected, reported, and skipped, never decoded.
* apk: ``/lib/apk/db/installed`` (single-letter field stanzas).

Licences are reported only when the database contains them. A missing licence means "not found",
never "no licence".
"""

from __future__ import annotations

import re
import sqlite3
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

from sbom_lite.collectors.base import (
    CollectorResult,
    dedupe_components,
    package_db_component,
)
from sbom_lite.safefs import Deadline, read_text_bounded, relative_posix, safe_path

_DPKG_STATUS = ("var", "lib", "dpkg", "status")
_RPM_EXPORT_CANDIDATES = (
    ("var", "lib", "rpm", "Packages"),
    ("usr", "lib", "sysimage", "rpm", "Packages"),
)
_RPM_SQLITE_CANDIDATES = (
    ("var", "lib", "rpm", "rpmdb.sqlite"),
    ("usr", "lib", "sysimage", "rpm", "rpmdb.sqlite"),
)
_RPM_NDB_CANDIDATES = (
    ("var", "lib", "rpm", "Packages.db"),
    ("usr", "lib", "sysimage", "rpm", "Packages.db"),
)
_APK_INSTALLED = ("lib", "apk", "db", "installed")

_RPM_LINE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._+-]*)-"
    r"(?P<version>[^-]+)-(?P<release>[^-]+?)"
    r"(?:\.(?P<arch>[A-Za-z0-9_]+))?$"
)

#: RPM header prefix read from each sqlite row. Required tags live near the start; the rest of the
#: blob (file lists) is irrelevant and is never read into Python.
_RPM_HEADER_BYTES = 64 * 1024
_RPM_HEADER_INDEX_LIMIT = 4096
_RPM_MAX_PACKAGES = 10_000

_RPM_TAG_STRING = 6
_RPM_TAG_NAME = 1000
_RPM_TAG_VERSION = 1001
_RPM_TAG_RELEASE = 1002
_RPM_TAG_LICENSE = 1014


def _iter_deb822(text: str) -> Iterator[tuple[int, dict[str, str]]]:
    """Yield ``(first_line, fields)`` for each deb822 stanza.

    Continuation lines (starting with a space or tab) are appended to the previous field.
    """
    fields: dict[str, str] = {}
    start_line = 0
    last_key: str | None = None

    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()
        if not line.strip():
            if fields:
                yield start_line, fields
            fields, last_key = {}, None
            continue
        if line[0] in " \t":
            if last_key is not None:
                fields[last_key] = f"{fields[last_key]}\n{line.strip()}"
            continue
        key, separator, value = line.partition(":")
        if not separator:
            continue
        key = key.strip()
        if not fields:
            start_line = number
        fields[key] = value.strip()
        last_key = key

    if fields:
        yield start_line, fields


def _field(fields: dict[str, str], name: str) -> str | None:
    """Case-insensitive field lookup for dpkg-style stanzas."""
    wanted = name.casefold()
    for key, value in fields.items():
        if key.casefold() == wanted:
            return value or None
    return None


def _is_binary(path: Path) -> bool:
    """Detect a NUL byte near the start of a file without reading much of it."""
    with path.open("rb") as handle:
        return b"\x00" in handle.read(4096)


def collect_dpkg(root: Path, *, signed: bool = False) -> CollectorResult:
    """Collect installed Debian packages from ``var/lib/dpkg/status``."""
    result = CollectorResult(source="dpkg")
    root = root.resolve(strict=False)
    path = safe_path(root, *_DPKG_STATUS)
    if path is None or not path.is_file():
        return result

    read = read_text_bounded(path)
    if read.truncated:
        result.truncated.append("var/lib/dpkg/status")
        result.warnings.append(
            "dpkg status exceeded the 8 MiB read limit; the package list is incomplete"
        )

    for line, fields in _iter_deb822(read.text):
        status = _field(fields, "Status")
        if status is not None and "installed" not in status:
            continue
        name = _field(fields, "Package")
        version = _field(fields, "Version")
        if not name or not version:
            result.warnings.append(f"dpkg stanza at line {line} has no package or version")
            continue
        result.components.append(
            package_db_component(
                name=name,
                version=version,
                package_type="deb",
                root=root,
                path=path,
                line=line,
                signed=signed,
                license=_field(fields, "License"),
            )
        )

    result.components = dedupe_components(result.components)
    return result


class _RpmHeader(NamedTuple):
    """The RPM header fields sbom-lite reports."""

    name: str
    version: str
    release: str
    license: str | None


def _clean_rpm_field(value: bytes, *, max_length: int = 512) -> str | None:
    """Decode one header string, rejecting empty or over-long values."""
    text = value.decode("utf-8", errors="replace").strip()
    if not text or len(text) > max_length:
        return None
    if any(character in text for character in "\x00\n\r\t"):
        return None
    return text


def _parse_rpm_header(blob: bytes) -> _RpmHeader | None:
    """Parse the fixed prefix of an RPM header blob from the sqlite rpmdb."""
    if len(blob) < 8:
        return None
    index_count, _data_length = struct.unpack(">II", blob[:8])
    if index_count == 0 or index_count > _RPM_HEADER_INDEX_LIMIT:
        return None
    data_start = 8 + index_count * 16
    if data_start > len(blob):
        return None

    tags: dict[int, tuple[int, int]] = {}
    for index in range(index_count):
        tag, kind, offset, _count = struct.unpack_from(">IIII", blob, 8 + index * 16)
        tags.setdefault(tag, (kind, offset))

    def string(tag: int) -> str | None:
        entry = tags.get(tag)
        if entry is None or entry[0] != _RPM_TAG_STRING:
            return None
        start = data_start + entry[1]
        if start >= len(blob):
            return None
        end = blob.find(b"\x00", start)
        if end < 0:
            return None
        max_length = 2048 if tag == _RPM_TAG_LICENSE else 512
        return _clean_rpm_field(blob[start:end], max_length=max_length)

    name = string(_RPM_TAG_NAME)
    version = string(_RPM_TAG_VERSION)
    release = string(_RPM_TAG_RELEASE)
    if name is None or version is None or release is None:
        return None
    return _RpmHeader(name, version, release, string(_RPM_TAG_LICENSE))


def _is_sqlite(path: Path) -> bool:
    """Check the SQLite file header without reading more than 16 bytes."""
    try:
        with path.open("rb") as handle:
            return handle.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def _collect_rpm_export(root: Path, path: Path, result: CollectorResult, *, signed: bool) -> None:
    """Parse a text export of ``rpm -qa`` at *path*."""
    read = read_text_bounded(path)
    shown = relative_posix(root, path)
    if read.truncated:
        result.truncated.append(shown)
        result.warnings.append(
            f"{shown} exceeded the 8 MiB read limit; the package list is incomplete"
        )

    for number, raw in enumerate(read.text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _RPM_LINE.match(line)
        if match is None:
            result.warnings.append(f"rpm line {number} is not a recognised package entry")
            continue
        result.components.append(
            package_db_component(
                name=match.group("name"),
                version=f"{match.group('version')}-{match.group('release')}",
                package_type="rpm",
                root=root,
                path=path,
                line=number,
                signed=signed,
            )
        )


def _collect_rpm_sqlite(
    root: Path,
    path: Path,
    result: CollectorResult,
    *,
    signed: bool,
    deadline: Deadline | None,
) -> bool:
    """Read *path* as an sqlite rpmdb and return whether it was readable."""
    shown = relative_posix(root, path)
    wal = path.with_name(path.name + "-wal")
    try:
        if wal.is_file() and wal.stat().st_size:
            result.warnings.append(
                f"{shown} has a non-empty -wal file; immutable mode may miss recent transactions"
            )
    except OSError:
        pass

    try:
        connection = sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)
    except (sqlite3.Error, ValueError) as exc:
        result.warnings.append(f"could not open {shown}: {exc}")
        return False

    try:
        cursor = connection.execute(
            "SELECT hnum, substr(blob, 1, ?) FROM Packages ORDER BY hnum LIMIT ?",
            (_RPM_HEADER_BYTES, _RPM_MAX_PACKAGES + 1),
        )
        seen = 0
        for hnum, blob in cursor:
            if seen >= _RPM_MAX_PACKAGES:
                result.truncated.append(shown)
                result.warnings.append(
                    f"{shown} has more than {_RPM_MAX_PACKAGES} packages; the list is incomplete"
                )
                break
            seen += 1
            if deadline is not None and deadline.expired():
                result.mark_incomplete(deadline.reason)
                return True
            if not isinstance(blob, bytes) or not blob:
                result.warnings.append(f"{shown} record {hnum} has no header data")
                continue
            header = _parse_rpm_header(blob)
            if header is None:
                result.warnings.append(
                    f"{shown} record {hnum} could not be parsed within the "
                    f"{_RPM_HEADER_BYTES}-byte header bound"
                )
                continue
            license_text = header.license
            if license_text is not None and len(license_text) > 256:
                result.warnings.append(
                    f"{shown} record {hnum} ({header.name}) has a license expression longer "
                    "than 256 characters; it was omitted"
                )
                license_text = None
            result.components.append(
                package_db_component(
                    name=header.name,
                    version=f"{header.version}-{header.release}",
                    package_type="rpm",
                    root=root,
                    path=path,
                    line=None,
                    signed=signed,
                    license=license_text,
                )
            )
        return True
    except sqlite3.Error as exc:
        result.warnings.append(f"could not read {shown}: {exc}")
        return False
    finally:
        connection.close()


def collect_rpm(
    root: Path,
    *,
    signed: bool = False,
    deadline: Deadline | None = None,
) -> CollectorResult:
    """Collect RPM packages from a text export or an sqlite rpmdb.

    Text exports (``rpm -qa`` output) at ``var/lib/rpm/Packages`` are still supported. RPM 4.16+
    stores its database in ``rpmdb.sqlite``; it is opened read-only and immutable, and only a
    bounded prefix of each package header is read. Berkeley DB and NDB databases are not decoded;
    they are reported as skipped with a request for a text export.
    """
    result = CollectorResult(source="rpm")
    root = root.resolve(strict=False)
    binary_exports: list[str] = []

    for parts in _RPM_EXPORT_CANDIDATES:
        path = safe_path(root, *parts)
        if path is None or not path.is_file():
            continue
        if _is_binary(path):
            binary_exports.append(relative_posix(root, path))
            continue
        _collect_rpm_export(root, path, result, signed=signed)

    sqlite_found = False
    for parts in _RPM_SQLITE_CANDIDATES:
        path = safe_path(root, *parts)
        if path is None or not path.is_file() or not _is_sqlite(path):
            continue
        sqlite_found = (
            _collect_rpm_sqlite(root, path, result, signed=signed, deadline=deadline)
            or sqlite_found
        )
        break

    ndb_exports = [
        relative_posix(root, path)
        for parts in _RPM_NDB_CANDIDATES
        if (path := safe_path(root, *parts)) is not None and path.is_file()
    ]

    if binary_exports and not sqlite_found:
        result.warnings.append(
            f"{', '.join(binary_exports)} is a binary rpm database and was skipped; "
            "supply a text export of 'rpm -qa' or an sqlite rpmdb"
        )
    if ndb_exports and not sqlite_found and not result.components:
        result.warnings.append(
            f"{', '.join(ndb_exports)} is an NDB rpm database and was skipped; "
            "supply a text export of 'rpm -qa' or an sqlite rpmdb"
        )

    result.components = dedupe_components(result.components)
    return result


def collect_apk(root: Path, *, signed: bool = False) -> CollectorResult:
    """Collect Alpine packages from ``lib/apk/db/installed``."""
    result = CollectorResult(source="apk")
    root = root.resolve(strict=False)
    path = safe_path(root, *_APK_INSTALLED)
    if path is None or not path.is_file():
        return result

    read = read_text_bounded(path)
    if read.truncated:
        result.truncated.append("lib/apk/db/installed")
        result.warnings.append(
            "apk installed database exceeded the 8 MiB read limit; the package list is incomplete"
        )

    fields: dict[str, str] = {}
    start_line = 0
    name_line = 0
    for number, raw in enumerate(read.text.splitlines(), start=1):
        line = raw.rstrip()
        if not line:
            _append_apk(result, fields, name_line or start_line, path, signed, root)
            fields, start_line, name_line = {}, 0, 0
            continue
        if len(line) < 2 or line[1] != ":":
            continue
        if not fields:
            start_line = number
        fields[line[0]] = line[2:]
        if line[0] == "P":
            name_line = number
    _append_apk(result, fields, name_line or start_line, path, signed, root)

    result.components = dedupe_components(result.components)
    return result


def _append_apk(
    result: CollectorResult,
    fields: dict[str, str],
    line: int,
    path: Path,
    signed: bool,
    root: Path,
) -> None:
    if not fields:
        return
    name = fields.get("P")
    version = fields.get("V")
    if not name or not version:
        result.warnings.append(f"apk stanza at line {line} has no package or version")
        return
    result.components.append(
        package_db_component(
            name=name,
            version=version,
            package_type="apk",
            root=root,
            path=path,
            line=line,
            signed=signed,
            license=fields.get("L"),
        )
    )


def collect_linux(
    root: Path,
    *,
    signed: bool = False,
    deadline: Deadline | None = None,
) -> CollectorResult:
    """Run every Linux package-database collector and merge the results deterministically."""
    merged = CollectorResult(source="linux")
    for collector in (collect_dpkg, collect_rpm, collect_apk):
        if deadline is not None and deadline.expired():
            merged.mark_incomplete(deadline.reason)
            break
        if collector is collect_rpm:
            merged.extend(collector(root, signed=signed, deadline=deadline))
        else:
            merged.extend(collector(root, signed=signed))
    merged.components = dedupe_components(merged.components)
    return merged
