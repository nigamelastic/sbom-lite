"""Read Go module build information from ELF binaries.

Go embeds a module graph in every binary it builds. The graph lives in a ``.go.buildinfo``
section, which is small even when the application binary is huge. Reading only that section lets
sbom-lite cover binaries above the 8 MiB per-file cap without weakening the read limit.

The format is documented by Go's ``debug/buildinfo`` package. Two layouts exist:

* Go 1.18 and later store the version and module strings inline after a 32-byte header;
* older binaries store pointers to those strings.

Only the inline layout is parsed. The metadata is written by the linker and is not signed, so the
resulting components are ``inferred`` at confidence 0.8, with a note explaining how to verify them.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from sbom_lite.models import Component, Evidence, Method
from sbom_lite.safefs import relative_posix

#: The 14-byte marker that starts a Go build-info blob.
BUILDINFO_MAGIC = b"\xff Go buildinf:"

#: Upper bound for the build-info section. Real sections are a few KiB; this keeps one malformed
#: header from turning a large-file scan into a large read.
MAX_BUILDINFO_BYTES = 4 * 1024 * 1024

#: Bounds for the ELF structures read before the section itself.
MAX_SECTION_HEADERS = 4096
MAX_SECTION_TABLE_BYTES = 256 * 1024
MAX_STRING_TABLE_BYTES = 64 * 1024

#: Stop after this many modules from one binary.
MAX_MODULES = 1000

#: Stop after this many module-info lines, so a malformed blob cannot cause a long loop.
MAX_MODINFO_LINES = 10_000

#: Upper bound for the module-info string inside the section.
MAX_MODINFO_BYTES = 4 * 1024 * 1024

#: The Go version string is short; anything longer is malformed.
MAX_GO_VERSION_BYTES = 64

#: Number of aligned magic candidates to try in a file that was read whole. Go itself searches
#: all of them, but a file full of magic bytes must not turn into a long parser loop.
MAX_BUILDINFO_CANDIDATES = 32

#: Confidence for linker-written, unsigned metadata. Below 1.0 by policy; high enough not to
#: flood the review queue with every dependency of a real application.
CONFIDENCE_BUILD_INFO = 0.8

_GO_VERSION = re.compile(r"^go(?P<version>\d+\.\d+(?:[A-Za-z0-9.+-]*))$")


@dataclass(frozen=True, slots=True)
class GoModule:
    """One module dependency recorded in the binary."""

    path: str
    version: str
    offset: int


@dataclass(frozen=True, slots=True)
class GoBuildInfo:
    """The parts of a Go build-info blob sbom-lite reports."""

    go_version: str | None
    go_offset: int
    main_path: str | None
    main_version: str | None
    main_offset: int
    modules: tuple[GoModule, ...]


def _decode_field(raw: bytes, *, max_length: int) -> str | None:
    """Decode one tab-separated field, rejecting empty or control-bearing values."""
    text = raw.decode("utf-8", errors="replace").strip()
    if not text or len(text) > max_length:
        return None
    if any(character in text for character in "\x00\n\r\t"):
        return None
    return text


def _decode_version(raw: bytes) -> str | None:
    version = _decode_field(raw, max_length=256)
    if version is None or version in {"(devel)", "(unknown)"}:
        return None
    return version


def _read_uvarint(data: bytes, position: int) -> tuple[int, int] | None:
    """Decode one unsigned varint, returning ``(value, next_position)``."""
    value = 0
    shift = 0
    for _ in range(10):
        if position >= len(data):
            return None
        byte = data[position]
        position += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, position
        shift += 7
    return None


def _read_string(data: bytes, position: int) -> tuple[bytes, int, int] | None:
    """Read a varint-prefixed string as ``(content, content_position, next_position)``."""
    prefix = _read_uvarint(data, position)
    if prefix is None:
        return None
    length, content_position = prefix
    end = content_position + length
    if length < 0 or length > len(data) or end > len(data):
        return None
    return data[content_position:end], content_position, end


def _parse_modules(
    payload: bytes, base_offset: int
) -> tuple[str | None, str | None, int, list[GoModule]]:
    """Parse the module string, returning main identity and dependency modules.

    Some Go versions prefix the module payload with a 16-byte build ID, so the parser starts at
    the first ``path<TAB>`` line rather than assuming the payload begins there.
    """
    marker = payload.find(b"path\t")
    if marker < 0:
        return None, None, base_offset, []

    payload = payload[marker:]
    base_offset += marker
    main_path: str | None = None
    main_version: str | None = None
    main_offset = base_offset
    modules: list[GoModule] = []
    position = 0
    payload_length = len(payload)

    for _ in range(MAX_MODINFO_LINES):
        if position >= payload_length:
            break
        line_end = payload.find(b"\n", position)
        if line_end < 0:
            line_end = payload_length
        raw_line = payload[position:line_end]
        offset = base_offset + position
        position = line_end + 1
        fields = raw_line.split(b"\t")
        if not fields:
            continue
        kind = fields[0]

        if kind == b"path" and len(fields) >= 2:
            path = _decode_field(fields[1], max_length=512)
            if path is not None:
                main_path = path
                main_offset = offset
        elif kind == b"mod" and len(fields) >= 3:
            path = _decode_field(fields[1], max_length=512)
            version = _decode_version(fields[2])
            if path is not None:
                main_path = path
                main_version = version
                main_offset = offset
        elif kind == b"dep" and len(fields) >= 3:
            if len(modules) >= MAX_MODULES:
                break
            path = _decode_field(fields[1], max_length=512)
            version = _decode_version(fields[2])
            if path is not None and version is not None:
                modules.append(GoModule(path=path, version=version, offset=offset))
        elif kind == b"=>" and len(fields) >= 2 and modules:
            path = _decode_field(fields[1], max_length=512)
            version = _decode_version(fields[2]) if len(fields) >= 3 else None
            if path is None:
                continue
            if version is None:
                # A local replacement has no version, so the original module version is not what
                # was built. Dropping it is more honest than reporting a version that is absent.
                modules.pop()
            else:
                modules[-1] = GoModule(path=path, version=version, offset=offset)

    return main_path, main_version, main_offset, modules


def parse_go_buildinfo(data: bytes, offset: int = 0) -> GoBuildInfo | None:
    """Parse a Go build-info blob at *offset*, or return ``None`` when unsupported.

    Offsets in the returned record are relative to *offset*, so callers can add the blob's file
    position to build evidence pointers.
    """
    if offset < 0 or len(data) - offset < 32:
        return None
    if data[offset : offset + 14] != BUILDINFO_MAGIC:
        return None
    if data[offset + 15] & 0x02 != 0x02:
        # Pre-1.18 pointer format. Resolving the pointers needs the executable's memory map.
        return None

    version = _read_string(data, offset + 32)
    if version is None:
        return None
    version_bytes, version_position, after_version = version
    if len(version_bytes) > MAX_GO_VERSION_BYTES:
        return None
    version_text = version_bytes.decode("ascii", errors="replace")
    version_match = _GO_VERSION.match(version_text)

    module = _read_string(data, after_version)
    if module is None:
        return None
    module_bytes, module_position, _ = module
    if len(module_bytes) > MAX_MODINFO_BYTES:
        return None

    main_path, main_version, main_offset, modules = _parse_modules(
        module_bytes, module_position - offset
    )
    if main_path is None:
        return None

    return GoBuildInfo(
        go_version=version_match.group("version") if version_match is not None else None,
        go_offset=version_position - offset,
        main_path=main_path,
        main_version=main_version,
        main_offset=main_offset,
        modules=tuple(modules),
    )


def find_buildinfo(data: bytes) -> tuple[GoBuildInfo, int] | None:
    """Find the first valid inline build-info blob in an already-read file image.

    Go requires the magic to be 16-byte aligned. An earlier aligned candidate can be invalid, so
    the search continues instead of giving up at the first hit.
    """
    position = data.find(BUILDINFO_MAGIC)
    for _ in range(MAX_BUILDINFO_CANDIDATES):
        if position < 0:
            return None
        if position % 16 == 0:
            info = parse_go_buildinfo(data, position)
            if info is not None:
                return info, position
        position = data.find(BUILDINFO_MAGIC, position + 1)
    return None


def _read_exact(handle: BinaryIO, offset: int, size: int, file_size: int) -> bytes | None:
    """Read exactly *size* bytes, refusing any range outside the file."""
    if offset < 0 or size < 0 or offset > file_size or size > file_size - offset:
        return None
    try:
        handle.seek(offset)
        data = handle.read(size)
    except OSError:
        return None
    return data if len(data) == size else None


def _section_fields(
    table: bytes, index: int, entry_size: int, endian: str, is_64: bool
) -> tuple[int, int, int]:
    """Return ``(name_offset, file_offset, size)`` for a section header."""
    base = index * entry_size
    name_offset = struct.unpack_from(f"{endian}I", table, base)[0]
    if is_64:
        file_offset = struct.unpack_from(f"{endian}Q", table, base + 24)[0]
        size = struct.unpack_from(f"{endian}Q", table, base + 32)[0]
    else:
        file_offset = struct.unpack_from(f"{endian}I", table, base + 16)[0]
        size = struct.unpack_from(f"{endian}I", table, base + 20)[0]
    return name_offset, file_offset, size


def _read_elf_buildinfo(handle: BinaryIO, file_size: int) -> tuple[GoBuildInfo, int] | None:
    """Locate and parse ``.go.buildinfo`` in an ELF file."""
    ident = _read_exact(handle, 0, 16, file_size)
    if ident is None or ident[:4] != b"\x7fELF":
        return None
    elf_class = ident[4]
    data_encoding = ident[5]
    if elf_class not in {1, 2} or data_encoding not in {1, 2}:
        return None

    is_64 = elf_class == 2
    endian = "<" if data_encoding == 1 else ">"
    header_size = 64 if is_64 else 52
    header = _read_exact(handle, 0, header_size, file_size)
    if header is None:
        return None

    if is_64:
        section_offset = struct.unpack_from(f"{endian}Q", header, 40)[0]
        entry_size = struct.unpack_from(f"{endian}H", header, 58)[0]
        section_count = struct.unpack_from(f"{endian}H", header, 60)[0]
        string_index = struct.unpack_from(f"{endian}H", header, 62)[0]
        minimum_entry_size = 64
    else:
        section_offset = struct.unpack_from(f"{endian}I", header, 32)[0]
        entry_size = struct.unpack_from(f"{endian}H", header, 46)[0]
        section_count = struct.unpack_from(f"{endian}H", header, 48)[0]
        string_index = struct.unpack_from(f"{endian}H", header, 50)[0]
        minimum_entry_size = 40

    if (
        entry_size < minimum_entry_size
        or section_count == 0
        or section_count > MAX_SECTION_HEADERS
        or string_index >= section_count
    ):
        return None

    table_size = section_count * entry_size
    if table_size > MAX_SECTION_TABLE_BYTES:
        return None
    table = _read_exact(handle, section_offset, table_size, file_size)
    if table is None:
        return None

    _, string_offset, string_size = _section_fields(table, string_index, entry_size, endian, is_64)
    if string_size == 0 or string_size > MAX_STRING_TABLE_BYTES:
        return None
    string_table = _read_exact(handle, string_offset, string_size, file_size)
    if string_table is None:
        return None

    for index in range(1, section_count):
        name_offset, buildinfo_offset, buildinfo_size = _section_fields(
            table, index, entry_size, endian, is_64
        )
        if name_offset >= len(string_table):
            continue
        name_end = string_table.find(b"\x00", name_offset)
        if name_end < 0 or string_table[name_offset:name_end] != b".go.buildinfo":
            continue
        if buildinfo_size == 0 or buildinfo_size > MAX_BUILDINFO_BYTES:
            return None
        blob = _read_exact(handle, buildinfo_offset, buildinfo_size, file_size)
        if blob is None:
            return None
        found = find_buildinfo(blob)
        if found is None:
            return None
        info, magic_position = found
        return info, buildinfo_offset + magic_position

    return None


def read_elf_buildinfo(path: Path) -> tuple[GoBuildInfo, int] | None:
    """Return the build info and its file offset from *path*, if it is a Go ELF binary."""
    try:
        file_size = path.stat().st_size
        with path.open("rb") as handle:
            return _read_elf_buildinfo(handle, file_size)
    except OSError:
        return None


def buildinfo_components(
    root: Path,
    path: Path,
    info: GoBuildInfo,
    file_offset: int,
) -> list[Component]:
    """Turn one build-info record into inferred components with offset evidence."""
    shown = relative_posix(root, path)

    def evidence(offset: int) -> list[Evidence]:
        return [Evidence(type="file", path=shown, offset=max(0, file_offset + offset))]

    components: list[Component] = []
    if info.main_path is not None:
        components.append(
            Component(
                name=info.main_path,
                version=info.main_version,
                package_type="golang",
                confidence=CONFIDENCE_BUILD_INFO,
                method=Method.INFERRED,
                evidence=evidence(info.main_offset),
                notes=(
                    "main module path and version come from the Go build info embedded in the "
                    "binary; it is unsigned metadata, verify the release provenance"
                ),
            )
        )

    if info.go_version is not None:
        components.append(
            Component(
                name="stdlib",
                version=info.go_version,
                package_type="golang",
                confidence=CONFIDENCE_BUILD_INFO,
                method=Method.INFERRED,
                evidence=evidence(info.go_offset),
                notes=(
                    "Go standard library version comes from the Go build info embedded in the "
                    "binary; it is unsigned metadata, verify the toolchain provenance"
                ),
            )
        )

    for module in info.modules:
        components.append(
            Component(
                name=module.path,
                version=module.version,
                package_type="golang",
                confidence=CONFIDENCE_BUILD_INFO,
                method=Method.INFERRED,
                evidence=evidence(module.offset),
                notes=(
                    "module path and version come from the Go build info embedded in the binary; "
                    "it is unsigned metadata, verify the module checksum or release provenance"
                ),
            )
        )
    return components
