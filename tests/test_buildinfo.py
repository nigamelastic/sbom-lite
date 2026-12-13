"""Tests for Go build-info extraction from small and large ELF binaries.

The fixtures build ELF files by hand. That keeps the tests offline and lets them cover the 32-bit,
big-endian, malformed, and above-the-read-cap cases that real Go toolchains rarely produce on one
machine.
"""

from __future__ import annotations

import struct
from pathlib import Path

from sbom_lite.identifiers.buildinfo import (
    BUILDINFO_MAGIC,
    MAX_BUILDINFO_BYTES,
    _read_elf_buildinfo,
    find_buildinfo,
    parse_go_buildinfo,
    read_elf_buildinfo,
)
from sbom_lite.identifiers.heuristics import collect_identifiers
from sbom_lite.indexer import ComponentIndex
from sbom_lite.models import Method
from sbom_lite.safefs import MAX_FILE_BYTES
from sbom_lite.safety.read_guard import ReadOnlyGuard

MODINFO = (
    b"path\texample.invalid/synthetic-app\n"
    b"mod\texample.invalid/synthetic-app\tv1.2.3\t\n"
    b"dep\texample.invalid/synthetic-lib\tv2.0.0\th1:synthetic\n"
    b"dep\texample.invalid/replaced\tv1.0.0\th1:old\n"
    b"=>\texample.invalid/replacement\tv1.1.0\th1:new\n"
    b"build\t-buildmode=exe\n"
)


def _uvarint(value: int) -> bytes:
    encoded = bytearray()
    while value >= 0x80:
        encoded.append((value & 0x7F) | 0x80)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def _buildinfo_blob(
    *,
    version: bytes = b"go1.22.3",
    modinfo: bytes = MODINFO,
    prefix: bytes = b"",
) -> bytes:
    header = bytearray(32)
    header[:14] = BUILDINFO_MAGIC
    header[14] = 8
    header[15] = 2
    return (
        bytes(header)
        + _uvarint(len(version))
        + version
        + _uvarint(len(prefix) + len(modinfo))
        + prefix
        + modinfo
    )


def _align16(value: int) -> int:
    return (value + 15) & ~15


def _section_header(
    name: int,
    section_type: int,
    offset: int,
    size: int,
    *,
    is_64: bool,
    endian: str,
) -> bytes:
    header = bytearray(64 if is_64 else 40)
    struct.pack_into(f"{endian}I", header, 0, name)
    struct.pack_into(f"{endian}I", header, 4, section_type)
    if is_64:
        struct.pack_into(f"{endian}Q", header, 24, offset)
        struct.pack_into(f"{endian}Q", header, 32, size)
        struct.pack_into(f"{endian}Q", header, 48, 16)
    else:
        struct.pack_into(f"{endian}I", header, 16, offset)
        struct.pack_into(f"{endian}I", header, 20, size)
        struct.pack_into(f"{endian}I", header, 32, 16)
    return bytes(header)


def _elf_with_buildinfo(
    blob: bytes,
    *,
    pad_to: int = 0,
    is_64: bool = True,
    endian: str = "<",
) -> bytes:
    """Build a minimal ELF file with a ``.go.buildinfo`` section."""
    header_size = 64 if is_64 else 52
    section_size = 64 if is_64 else 40
    string_table = b"\x00.shstrtab\x00.go.buildinfo\x00"
    string_offset = header_size
    buildinfo_offset = _align16(string_offset + len(string_table))
    section_offset = _align16(buildinfo_offset + len(blob))
    section_count = 3
    image = bytearray(max(section_offset + section_count * section_size, pad_to))

    image[:4] = b"\x7fELF"
    image[4] = 2 if is_64 else 1
    image[5] = 1 if endian == "<" else 2
    image[6] = 1  # EV_CURRENT
    struct.pack_into(
        f"{endian}Q" if is_64 else f"{endian}I", image, 40 if is_64 else 32, section_offset
    )
    struct.pack_into(f"{endian}H", image, 52 if is_64 else 40, header_size)
    struct.pack_into(f"{endian}H", image, 58 if is_64 else 46, section_size)
    struct.pack_into(f"{endian}H", image, 60 if is_64 else 48, section_count)
    struct.pack_into(f"{endian}H", image, 62 if is_64 else 50, 1)

    image[string_offset : string_offset + len(string_table)] = string_table
    image[buildinfo_offset : buildinfo_offset + len(blob)] = blob

    sections = (
        bytes(section_size)
        + _section_header(1, 3, string_offset, len(string_table), is_64=is_64, endian=endian)
        + _section_header(11, 1, buildinfo_offset, len(blob), is_64=is_64, endian=endian)
    )
    image[section_offset : section_offset + len(sections)] = sections
    return bytes(image)


class _RecordingFile:
    """A read-only file-like object that records every requested read size."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._position = 0
        self.reads: list[int] = []

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence != 0:
            raise ValueError("only absolute seeks are supported")
        self._position = offset
        return offset

    def read(self, size: int = -1) -> bytes:
        self.reads.append(size)
        if size < 0:
            size = len(self._data) - self._position
        start = self._position
        self._position = min(len(self._data), start + size)
        return self._data[start : self._position]


def _empty_index() -> ComponentIndex:
    return ComponentIndex.from_entries([], index_version="test-empty")


def test_small_elf_contributes_the_go_module_graph(tmp_path: Path) -> None:
    binary = _elf_with_buildinfo(_buildinfo_blob())
    root = tmp_path / "synthetic-root"
    root.mkdir()
    (root / "go-app").write_bytes(binary)

    with ReadOnlyGuard():
        result = collect_identifiers(root, index=_empty_index())

    components = {component.name: component for component in result.components}
    assert components["example.invalid/synthetic-app"].version == "v1.2.3"
    assert components["example.invalid/synthetic-app"].package_type == "golang"
    assert components["example.invalid/synthetic-app"].method is Method.INFERRED
    assert components["example.invalid/synthetic-app"].confidence == 0.8
    assert components["example.invalid/synthetic-app"].needs_review is False
    assert components["stdlib"].version == "1.22.3"
    assert components["example.invalid/synthetic-lib"].version == "v2.0.0"
    assert components["example.invalid/replacement"].version == "v1.1.0"
    assert "example.invalid/replaced" not in components
    assert components["example.invalid/synthetic-lib"].evidence[0].path == "go-app"
    app_offset = components["example.invalid/synthetic-app"].evidence[0].offset
    library_offset = components["example.invalid/synthetic-lib"].evidence[0].offset
    assert app_offset is not None and binary[app_offset : app_offset + 4] == b"mod\t"
    assert library_offset is not None and binary[library_offset : library_offset + 4] == b"dep\t"


def test_go_1_27_style_build_id_prefix_is_skipped() -> None:
    blob = _buildinfo_blob(prefix=b"0123456789abcdef")

    info = parse_go_buildinfo(blob)

    assert info is not None
    assert info.main_path == "example.invalid/synthetic-app"
    assert [module.path for module in info.modules] == [
        "example.invalid/synthetic-lib",
        "example.invalid/replacement",
    ]


def test_large_elf_reads_only_the_buildinfo_section(tmp_path: Path) -> None:
    blob = _buildinfo_blob()
    binary = _elf_with_buildinfo(blob, pad_to=MAX_FILE_BYTES + 1)
    root = tmp_path / "synthetic-root"
    root.mkdir()
    (root / "go-app").write_bytes(binary)

    with ReadOnlyGuard():
        result = collect_identifiers(root, index=_empty_index())

    components = {component.name: component for component in result.components}
    assert components["example.invalid/synthetic-app"].version == "v1.2.3"
    assert components["example.invalid/synthetic-lib"].version == "v2.0.0"
    assert components["stdlib"].version == "1.22.3"
    app_offset = components["example.invalid/synthetic-app"].evidence[0].offset
    assert app_offset is not None and binary[app_offset : app_offset + 4] == b"mod\t"
    assert any(
        "larger than" in skipped.reason and "Go build info" in skipped.reason
        for skipped in result.skipped
    )


def test_large_section_reads_stay_under_the_bounded_limits() -> None:
    binary = _elf_with_buildinfo(_buildinfo_blob(), pad_to=MAX_FILE_BYTES + 1)
    handle = _RecordingFile(binary)

    result = _read_elf_buildinfo(handle, len(binary))  # type: ignore[arg-type]

    assert result is not None
    assert max(handle.reads) <= MAX_BUILDINFO_BYTES
    assert sum(handle.reads) < len(binary)


def test_elf32_little_endian_is_supported(tmp_path: Path) -> None:
    binary = _elf_with_buildinfo(_buildinfo_blob(), is_64=False)
    path = tmp_path / "go-app-32"
    path.write_bytes(binary)

    result = read_elf_buildinfo(path)

    assert result is not None
    info, offset = result
    assert info.main_path == "example.invalid/synthetic-app"
    assert offset > 0


def test_big_endian_elf_is_supported(tmp_path: Path) -> None:
    binary = _elf_with_buildinfo(_buildinfo_blob(), endian=">")
    path = tmp_path / "go-app-be"
    path.write_bytes(binary)

    result = read_elf_buildinfo(path)

    assert result is not None
    info, _ = result
    assert info.main_path == "example.invalid/synthetic-app"
    assert info.main_version == "v1.2.3"


def test_invalid_aligned_candidate_falls_through() -> None:
    invalid = bytearray(32)
    invalid[:14] = BUILDINFO_MAGIC
    invalid[15] = 0  # pointer layout, not inline strings
    blob = _buildinfo_blob()

    data = bytes(invalid) + bytes(64 - 32) + blob

    found = find_buildinfo(data)

    assert found is not None
    info, offset = found
    assert offset == 64
    assert info.main_path == "example.invalid/synthetic-app"


def test_unaligned_candidate_is_skipped() -> None:
    blob = _buildinfo_blob()
    second_offset = _align16(8 + len(blob))
    data = bytes(8) + blob + bytes(second_offset - 8 - len(blob)) + blob

    found = find_buildinfo(data)

    assert found is not None
    _, offset = found
    assert offset == second_offset
    assert offset % 16 == 0


def test_local_replacement_without_version_is_dropped() -> None:
    modinfo = (
        b"path\texample.invalid/synthetic-app\n"
        b"mod\texample.invalid/synthetic-app\tv1.2.3\t\n"
        b"dep\texample.invalid/local-patch\tv1.0.0\th1:old\n"
        b"=>\t./local-patch\t\n"
        b"dep\texample.invalid/synthetic-lib\tv2.0.0\th1:synthetic\n"
    )

    info = parse_go_buildinfo(_buildinfo_blob(modinfo=modinfo))

    assert info is not None
    assert [module.path for module in info.modules] == ["example.invalid/synthetic-lib"]


def test_pre_1_18_pointer_layout_is_ignored() -> None:
    header = bytearray(32)
    header[:14] = BUILDINFO_MAGIC
    header[14] = 8
    header[15] = 0  # pointer layout, not inline strings

    assert parse_go_buildinfo(bytes(header)) is None


def test_malformed_buildinfo_returns_none() -> None:
    assert parse_go_buildinfo(b"") is None
    assert parse_go_buildinfo(BUILDINFO_MAGIC) is None
    assert parse_go_buildinfo(bytes(40)) is None
    assert parse_go_buildinfo(_buildinfo_blob(modinfo=b"no module lines")) is None
    assert parse_go_buildinfo(_buildinfo_blob(version=b"x" * 65)) is None
    truncated = _buildinfo_blob()[:40]
    assert parse_go_buildinfo(truncated) is None


def test_elf_without_buildinfo_is_ignored(tmp_path: Path) -> None:
    path = tmp_path / "plain"
    path.write_bytes(_elf_with_buildinfo(b"synthetic payload"))

    assert read_elf_buildinfo(path) is None


def test_non_elf_large_file_is_ignored(tmp_path: Path) -> None:
    path = tmp_path / "archive"
    path.write_bytes(b"\x00" + bytes(MAX_FILE_BYTES))

    assert read_elf_buildinfo(path) is None


def test_section_table_outside_the_file_is_ignored(tmp_path: Path) -> None:
    binary = bytearray(_elf_with_buildinfo(_buildinfo_blob()))
    struct.pack_into("<Q", binary, 40, len(binary) + 4096)
    path = tmp_path / "broken"
    path.write_bytes(binary)

    assert read_elf_buildinfo(path) is None


def test_oversized_section_table_is_ignored(tmp_path: Path) -> None:
    binary = bytearray(_elf_with_buildinfo(_buildinfo_blob()))
    struct.pack_into("<H", binary, 60, 4097)
    path = tmp_path / "broken"
    path.write_bytes(binary)

    assert read_elf_buildinfo(path) is None


def test_unsupported_elf_ident_is_ignored(tmp_path: Path) -> None:
    binary = bytearray(_elf_with_buildinfo(_buildinfo_blob()))
    binary[4] = 3  # neither ELFCLASS32 nor ELFCLASS64
    path = tmp_path / "broken"
    path.write_bytes(binary)

    assert read_elf_buildinfo(path) is None
