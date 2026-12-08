"""Tests for building a local component index from versioned artifacts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sbom_lite.cli import app
from sbom_lite.index_build import IndexBuildError, build_index
from sbom_lite.indexer import load_index
from sbom_lite.safefs import MAX_FILE_BYTES

runner = CliRunner()


def make_source(tmp_path: Path) -> Path:
    source = tmp_path / "artifacts"
    source.mkdir()
    (source / "libsynthetic-one.so.1.2.3").write_text("one", encoding="utf-8")
    (source / "synthetic-two-2.0.0.gem").write_text("two", encoding="utf-8")
    (source / "README.txt").write_text("not versioned; ignored", encoding="utf-8")
    return source


def test_build_index_hashes_versioned_files(tmp_path: Path) -> None:
    built = build_index(make_source(tmp_path), index_version="2026.12")
    document = built.document

    assert document["schema_version"] == 1
    assert document["index_version"] == "2026.12"
    assert document["synthetic"] is False
    assert len(document["entries"]) == 2

    entries = {entry["name"]: entry for entry in document["entries"]}
    assert entries["synthetic-one"]["version"] == "1.2.3"
    assert entries["synthetic-one"]["purl"] == "pkg:generic/synthetic-one@1.2.3"
    assert entries["synthetic-two"]["version"] == "2.0.0"
    assert entries["synthetic-two"]["purl"] == "pkg:gem/synthetic-two@2.0.0"
    assert built.warnings == []


def test_build_index_output_is_deterministic(tmp_path: Path) -> None:
    source = make_source(tmp_path)

    first = build_index(source)
    second = build_index(source)

    assert first.document == second.document


def test_build_index_skips_large_files(tmp_path: Path) -> None:
    source = make_source(tmp_path)
    (source / "libbig.so.9.9.9").write_bytes(b"\x00" + b"a" * MAX_FILE_BYTES)

    built = build_index(source)

    assert len(built.document["entries"]) == 2
    assert any("larger than" in warning for warning in built.warnings)


def test_build_index_rejects_a_tree_without_versioned_files(tmp_path: Path) -> None:
    source = tmp_path / "empty"
    source.mkdir()
    (source / "notes.txt").write_text("nothing to index", encoding="utf-8")

    with pytest.raises(IndexBuildError, match="no versioned files"):
        build_index(source)


def test_cli_index_build_writes_a_loadable_index(tmp_path: Path) -> None:
    source = make_source(tmp_path)
    output = tmp_path / "index.json"

    result = runner.invoke(
        app,
        ["index", "build", "--source", str(source), "--out", str(output)],
    )

    assert result.exit_code == 0, result.output
    index = load_index(output)
    assert len(index) == 2
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["generated_by"] == "sbom-lite index build"
    assert document["synthetic"] is False


def test_cli_index_build_is_byte_identical(tmp_path: Path) -> None:
    source = make_source(tmp_path)
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"

    for output in (first, second):
        result = runner.invoke(
            app,
            ["index", "build", "--source", str(source), "--out", str(output)],
        )
        assert result.exit_code == 0, result.output

    assert first.read_bytes() == second.read_bytes()


def test_cli_index_build_refuses_output_inside_source(tmp_path: Path) -> None:
    source = make_source(tmp_path)
    output = source / "index.json"

    result = runner.invoke(
        app,
        ["index", "build", "--source", str(source), "--out", str(output)],
    )

    assert result.exit_code == 3
    assert "refusing an unsafe write" in result.output
    assert not output.exists()


def test_cli_index_build_missing_source(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "index",
            "build",
            "--source",
            str(tmp_path / "missing"),
            "--out",
            str(tmp_path / "i.json"),
        ],
    )

    assert result.exit_code == 1
    assert "not a readable directory" in result.output


def test_cli_index_build_empty_source_is_usage_error(tmp_path: Path) -> None:
    source = tmp_path / "empty"
    source.mkdir()

    result = runner.invoke(
        app,
        ["index", "build", "--source", str(source), "--out", str(tmp_path / "i.json")],
    )

    assert result.exit_code == 2
    assert "no versioned files" in result.output
