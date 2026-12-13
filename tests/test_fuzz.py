"""Property-based fuzz tests for parsers and container-layer precedence.

Hypothesis feeds arbitrary text and bytes into each parser. A parser must return a
``CollectorResult`` (warning and skipping malformed input) or raise a typed collector error; it must
never leak an unhandled exception or crash the scan.

Every example gets a fresh directory from ``tmp_path_factory`` so leftover files cannot make one
example influence the next.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from sbom_lite.collectors.base import CollectorResult
from sbom_lite.collectors.container import collect_container
from sbom_lite.collectors.languages import collect_languages
from sbom_lite.collectors.linux import _parse_rpm_header, collect_apk, collect_dpkg, collect_rpm
from sbom_lite.identifiers.buildinfo import (
    find_buildinfo,
    parse_go_buildinfo,
    read_elf_buildinfo,
)
from sbom_lite.safefs import MAX_FILE_BYTES

TEXT = st.text(max_size=4096)
BINARY = st.binary(max_size=4096)


def _fresh_case(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("case")


def _write(root: Path, relative: str, payload: str | bytes) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(payload, bytes):
        path.write_bytes(payload)
    else:
        path.write_text(payload, encoding="utf-8", errors="replace")


def _assert_clean_result(result: object) -> None:
    assert isinstance(result, CollectorResult)
    assert result.incomplete is False


@given(payload=TEXT)
def test_dpkg_parser_survives_arbitrary_text(
    tmp_path_factory: pytest.TempPathFactory, payload: str
) -> None:
    root = _fresh_case(tmp_path_factory)
    _write(root, "var/lib/dpkg/status", payload)

    _assert_clean_result(collect_dpkg(root))


@given(payload=TEXT)
def test_apk_parser_survives_arbitrary_text(
    tmp_path_factory: pytest.TempPathFactory, payload: str
) -> None:
    root = _fresh_case(tmp_path_factory)
    _write(root, "lib/apk/db/installed", payload)

    _assert_clean_result(collect_apk(root))


@given(payload=TEXT)
def test_rpm_parser_survives_arbitrary_text(
    tmp_path_factory: pytest.TempPathFactory, payload: str
) -> None:
    root = _fresh_case(tmp_path_factory)
    _write(root, "var/lib/rpm/Packages", payload)

    _assert_clean_result(collect_rpm(root))


@given(payload=BINARY)
def test_npm_parser_survives_arbitrary_bytes(
    tmp_path_factory: pytest.TempPathFactory, payload: bytes
) -> None:
    root = _fresh_case(tmp_path_factory)
    _write(root, "node_modules/synthetic/package.json", payload)

    _assert_clean_result(collect_languages(root))


@given(payload=TEXT)
def test_gemspec_parser_survives_arbitrary_text(
    tmp_path_factory: pytest.TempPathFactory, payload: str
) -> None:
    root = _fresh_case(tmp_path_factory)
    _write(root, "gems/specifications/synthetic.gemspec", payload)

    _assert_clean_result(collect_languages(root))


@given(payload=TEXT)
def test_cargo_parser_survives_arbitrary_text(
    tmp_path_factory: pytest.TempPathFactory, payload: str
) -> None:
    root = _fresh_case(tmp_path_factory)
    _write(root, "Cargo.lock", payload)

    _assert_clean_result(collect_languages(root))


@given(payload=TEXT)
def test_go_mod_parser_survives_arbitrary_text(
    tmp_path_factory: pytest.TempPathFactory, payload: str
) -> None:
    root = _fresh_case(tmp_path_factory)
    _write(root, "go.mod", payload)

    _assert_clean_result(collect_languages(root))


@given(payload=BINARY)
def test_go_buildinfo_parser_survives_arbitrary_bytes(payload: bytes) -> None:
    parse_go_buildinfo(payload)


@given(payload=BINARY)
def test_go_buildinfo_finder_survives_arbitrary_bytes(payload: bytes) -> None:
    find_buildinfo(payload)


@given(payload=BINARY)
def test_elf_buildinfo_reader_survives_arbitrary_bytes(
    tmp_path_factory: pytest.TempPathFactory, payload: bytes
) -> None:
    path = _fresh_case(tmp_path_factory) / "binary"
    path.write_bytes(payload)

    read_elf_buildinfo(path)


@given(payload=BINARY)
def test_rpm_header_parser_survives_arbitrary_bytes(payload: bytes) -> None:
    _parse_rpm_header(payload)


def _status(version: str) -> str:
    return f"Package: fuzz-package\nStatus: install ok installed\nVersion: {version}\n"


def test_dpkg_parser_reports_truncation_instead_of_reading_past_the_cap(
    tmp_path: Path,
) -> None:
    root = tmp_path / "target"
    _write(root, "var/lib/dpkg/status", _status("1.0.0") + "#" * MAX_FILE_BYTES)

    result = collect_dpkg(root)

    assert result.truncated == ["var/lib/dpkg/status"]
    assert any("8 MiB" in warning for warning in result.warnings)


@given(state=st.sampled_from(("absent", "present", "whiteout")))
def test_container_precedence_follows_the_top_layer(
    tmp_path_factory: pytest.TempPathFactory, state: str
) -> None:
    case = _fresh_case(tmp_path_factory)
    base = case / "base"
    top = case / "top"
    base.mkdir()
    top.mkdir()
    _write(base, "var/lib/dpkg/status", _status("1.0.0"))
    if state == "present":
        _write(top, "var/lib/dpkg/status", _status("2.0.0"))
    elif state == "whiteout":
        _write(top, "var/lib/dpkg/.wh.status", "")

    result = collect_container([base, top])
    versions = {component.name: component.version for component in result.components}

    expected = {"absent": "1.0.0", "present": "2.0.0", "whiteout": None}[state]
    assert versions.get("fuzz-package") == expected
