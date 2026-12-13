"""Tests for hash-index matching and bounded heuristics.

These are the tests that keep the honesty promise: no inferred result may reach confidence 1.0,
every guess needs evidence and a note, large files are skipped, and a fake secret embedded in a
binary never reaches the exported document.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from sbom_lite.exporters.cyclonedx import render_cyclonedx
from sbom_lite.identifiers.heuristics import collect_identifiers
from sbom_lite.indexer import ComponentIndex, IndexEntry
from sbom_lite.models import Component, Method
from sbom_lite.safefs import MAX_FILE_BYTES, Deadline
from sbom_lite.safety.read_guard import ReadOnlyGuard

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "identifiers"
SEED = b"sbom-lite synthetic:libsynthetic-alpha:0.1.0"


def by_name(components: list[Component]) -> dict[str, Component]:
    return {component.name: component for component in components}


def empty_index() -> ComponentIndex:
    return ComponentIndex.from_entries([], index_version="test-empty")


def test_hash_match_uses_index_and_hash_evidence(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_identifiers(FIXTURES)
    alpha = by_name(result.components)["libsynthetic-alpha"]
    digest = hashlib.sha256(SEED).hexdigest()

    assert alpha.version == "0.1.0"
    assert alpha.method is Method.HASH_INDEX
    assert alpha.confidence == 0.95
    assert alpha.license == "MIT"
    assert alpha.needs_review is False
    assert alpha.purl == "pkg:generic/libsynthetic-alpha@0.1.0"

    hash_evidence = [item for item in alpha.evidence if item.type == "hash"]
    assert hash_evidence[0].algorithm == "sha256"
    assert hash_evidence[0].value == digest
    assert any(item.type == "file" for item in alpha.evidence)


def test_shared_library_filename_is_inferred(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_identifiers(FIXTURES)
    library = by_name(result.components)["synthetic-alpha"]

    assert library.version == "0.1.0"
    assert library.method is Method.INFERRED
    assert library.confidence == 0.5
    assert library.needs_review is True
    assert library.notes is not None
    assert "shared-library filename" in library.notes
    assert library.evidence[0].path == "opt/lib/libsynthetic-alpha.so.0.1.0"


def test_archive_filename_is_inferred(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_identifiers(FIXTURES)
    archive = by_name(result.components)["synthetic-manifest"]

    assert archive.version == "3.2.1"
    assert archive.method is Method.INFERRED
    assert archive.confidence == 0.5
    assert archive.needs_review is True
    assert archive.notes is not None
    assert "archive filename" in archive.notes


def test_binary_string_inference_carries_offset(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_identifiers(FIXTURES)
    embedded = by_name(result.components)["synthetic-embedded"]
    offset = embedded.evidence[0].offset
    data = (FIXTURES / "opt" / "app" / "synthetic-binary.bin").read_bytes()

    assert embedded.version == "2.3.4"
    assert embedded.method is Method.INFERRED
    assert embedded.confidence == 0.4
    assert embedded.needs_review is True
    assert offset is not None
    assert data[offset:].startswith(b"libsynthetic-embedded")
    assert embedded.notes is not None
    assert "printable string" in embedded.notes


def test_fake_secret_never_reaches_output(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_identifiers(FIXTURES)
    rendered = render_cyclonedx(result.components)

    assert "hunter2" not in rendered
    assert "AKIAIOSFODNN7EXAMPLE" not in rendered  # trufflehog:ignore synthetic fixture
    assert "password=" not in rendered


def test_large_file_is_skipped_and_reported(tmp_path: Path) -> None:
    large = tmp_path / "large.bin"
    large.write_bytes(b"\x00" + b"a" * MAX_FILE_BYTES)

    result = collect_identifiers(tmp_path, index=empty_index())

    assert result.components == []
    assert any("larger than" in skipped.reason for skipped in result.skipped)


def test_missing_root_is_empty(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    result = collect_identifiers(tmp_path / "missing")

    assert result.components == []
    assert result.skipped == []


def test_ambiguous_hash_is_flagged(assert_read_only: ReadOnlyGuard) -> None:
    digest = hashlib.sha256(SEED).hexdigest()
    index = ComponentIndex.from_entries(
        [
            IndexEntry(
                sha256=digest,
                name="alpha-one",
                version="1.0.0",
                purl="pkg:generic/alpha-one@1.0.0",
            ),
            IndexEntry(
                sha256=digest,
                name="alpha-two",
                version="1.0.0",
                purl="pkg:generic/alpha-two@1.0.0",
            ),
        ],
        index_version="ambiguous",
    )

    result = collect_identifiers(FIXTURES, index=index)
    names = by_name(result.components)

    for name in ("alpha-one", "alpha-two"):
        component = names[name]
        assert component.confidence == 0.85
        assert component.needs_review is True
        assert component.notes is not None
        assert "ambiguous" in component.notes


def test_missing_index_degrades_to_heuristics(
    assert_read_only: ReadOnlyGuard, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail() -> ComponentIndex:
        raise OSError("index not readable")

    monkeypatch.setattr("sbom_lite.identifiers.heuristics.load_index", fail)

    result = collect_identifiers(FIXTURES)
    names = by_name(result.components)

    assert any("hash index unavailable" in warning for warning in result.warnings)
    assert "synthetic-manifest" in names
    assert "libsynthetic-alpha" not in names


def test_symlinks_are_not_inferred_twice(tmp_path: Path) -> None:
    library = tmp_path / "libsynthetic-alpha.so.0.1.0"
    library.write_bytes(b"\x00payload")
    (tmp_path / "libsynthetic-alpha.so.0").symlink_to(library.name)

    with ReadOnlyGuard():
        result = collect_identifiers(tmp_path, index=empty_index())

    assert [(component.name, component.version) for component in result.components] == [
        ("synthetic-alpha", "0.1.0")
    ]
    assert result.components[0].evidence[0].path == "libsynthetic-alpha.so.0.1.0"


def test_symbol_versions_and_protocol_strings_are_ignored(tmp_path: Path) -> None:
    binary = tmp_path / "app.bin"
    binary.write_bytes(
        b"\x00LIBXML2_2.4.30\x00"
        b"LIBPAM_EXTENSION_1.1.1\x00"
        b"TLS version 1.3\x00"
        b"GDBM version 1.26\x00"
        b"Bash version 5.3.9\x00"
        b"libsynthetic-embedded-2.3.4.so\x00"
    )

    with ReadOnlyGuard():
        result = collect_identifiers(tmp_path, index=empty_index())

    assert {component.name for component in result.components} == {"Bash", "synthetic-embedded"}


def test_filename_identities_keep_underscores(tmp_path: Path) -> None:
    (tmp_path / "libgdbm_compat.so.4.0.0").write_bytes(b"\x00")

    with ReadOnlyGuard():
        result = collect_identifiers(tmp_path, index=empty_index())

    assert [(component.name, component.version) for component in result.components] == [
        ("gdbm_compat", "4.0.0")
    ]


def test_output_is_deterministic(assert_read_only: ReadOnlyGuard) -> None:
    first = collect_identifiers(FIXTURES)
    second = collect_identifiers(FIXTURES)

    assert first.components == second.components
    assert first.components == sorted(first.components, key=lambda component: component.sort_key)


class _ExpiredClock:
    """A clock that jumps past a one-second budget immediately."""

    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        self.value += 10.0
        return self.value


def test_budget_expiry_marks_the_scan_incomplete(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_identifiers(FIXTURES, deadline=Deadline(1.0, clock=_ExpiredClock()))

    assert result.incomplete is True
    assert result.components == []
    assert any("time budget" in warning for warning in result.warnings)


def test_file_limit_marks_the_scan_incomplete(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_identifiers(FIXTURES, max_files=1)

    assert result.incomplete is True
    assert result.incomplete_reason is not None
    assert "file limit" in result.incomplete_reason
    assert any("file limit" in warning for warning in result.warnings)
