"""Collectors for Linux package databases: dpkg, rpm, apk.

Every collector is read-only and file-format based. No package manager is executed, and no
binary database is decoded:

* dpkg: ``/var/lib/dpkg/status`` (deb822 format).
* rpm: ``/var/lib/rpm/Packages`` only when it is a *text export* (one ``name-version-release``
  per line). A binary rpmdb is detected, reported, and skipped — it is never parsed as text.
* apk: ``/lib/apk/db/installed`` (single-letter field stanzas).

Licences are reported only when the database contains them. A missing licence means "not found",
never "no licence".
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from sbom_lite.collectors.base import (
    CollectorResult,
    dedupe_components,
    package_db_component,
)
from sbom_lite.safefs import Deadline, read_text_bounded, safe_path

_DPKG_STATUS = ("var", "lib", "dpkg", "status")
_RPM_PACKAGES = ("var", "lib", "rpm", "Packages")
_APK_INSTALLED = ("lib", "apk", "db", "installed")

_RPM_LINE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._+-]*)-"
    r"(?P<version>[^-]+)-(?P<release>[^-]+?)"
    r"(?:\.(?P<arch>[A-Za-z0-9_]+))?$"
)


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


def collect_rpm(root: Path, *, signed: bool = False) -> CollectorResult:
    """Collect RPM packages from a text export at ``var/lib/rpm/Packages``.

    A binary rpmdb cannot be parsed safely without its own libraries, so it is reported as
    skipped instead of being misread as text.
    """
    result = CollectorResult(source="rpm")
    root = root.resolve(strict=False)
    path = safe_path(root, *_RPM_PACKAGES)
    if path is None or not path.is_file():
        return result

    if _is_binary(path):
        result.warnings.append(
            "var/lib/rpm/Packages is a binary rpm database and was skipped; "
            "supply a text export of 'rpm -qa' instead"
        )
        return result

    read = read_text_bounded(path)
    if read.truncated:
        result.truncated.append("var/lib/rpm/Packages")
        result.warnings.append(
            "rpm package export exceeded the 8 MiB read limit; the package list is incomplete"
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
        merged.extend(collector(root, signed=signed))
    merged.components = dedupe_components(merged.components)
    return merged
