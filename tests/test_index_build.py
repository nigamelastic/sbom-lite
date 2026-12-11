"""Tests for building a local component index from versioned artifacts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

import sbom_lite.cli as cli_module
from sbom_lite.cli import app
from sbom_lite.index_build import (
    IndexBuildError,
    IndexBuildTimeoutError,
    IndexProgress,
    build_index,
)
from sbom_lite.indexer import load_index
from sbom_lite.safefs import MAX_FILE_BYTES, Deadline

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

    with pytest.raises(IndexBuildError, match="no components were indexed"):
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
    assert "progress: 2 seen, 2 hashed, 0 skipped" in result.output
    assert "2 hashed, 0 skipped" in result.output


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
    assert "no components were indexed" in result.output


def write_manifest(path: Path, files: list[dict[str, str]]) -> Path:
    path.write_text(
        json.dumps({"schema_version": 1, "files": files}),
        encoding="utf-8",
    )
    return path


def test_manifest_index_uses_explicit_identity(tmp_path: Path) -> None:
    source = tmp_path / "source"
    (source / "vendor").mkdir(parents=True)
    payload = b"synthetic vendor blob with no versioned filename"
    (source / "vendor" / "blob.bin").write_bytes(payload)
    manifest = write_manifest(
        tmp_path / "manifest.json",
        [
            {
                "path": "vendor/blob.bin",
                "name": "vendor-lib",
                "version": "1.2.3",
                "package_type": "generic",
                "license": "MIT",
            }
        ],
    )

    built = build_index(source, manifest=manifest)

    assert len(built.document["entries"]) == 1
    entry = built.document["entries"][0]
    assert entry["name"] == "vendor-lib"
    assert entry["version"] == "1.2.3"
    assert entry["purl"] == "pkg:generic/vendor-lib@1.2.3"
    assert entry["license"] == "MIT"
    assert entry["sha256"] == hashlib.sha256(payload).hexdigest()
    assert built.warnings == []


def test_cli_manifest_build_is_loadable(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "artifact.bin").write_text("artifact", encoding="utf-8")
    manifest = write_manifest(
        tmp_path / "manifest.json",
        [{"path": "artifact.bin", "name": "synthetic-artifact", "version": "9.9.9"}],
    )
    output = tmp_path / "index.json"

    result = runner.invoke(
        app,
        [
            "index",
            "build",
            "--source",
            str(source),
            "--manifest",
            str(manifest),
            "--out",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    index = load_index(output)
    assert len(index) == 1
    assert index.lookup(index.entries[0].sha256).name == "synthetic-artifact"  # type: ignore[union-attr]


def test_manifest_rejects_absolute_and_escaping_paths(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    absolute = write_manifest(
        tmp_path / "absolute.json",
        [{"path": "/etc/passwd", "name": "passwd", "version": "1.0.0"}],
    )
    escaping = write_manifest(
        tmp_path / "escaping.json",
        [{"path": "../outside.bin", "name": "outside", "version": "1.0.0"}],
    )

    with pytest.raises(IndexBuildError, match="relative"):
        build_index(source, manifest=absolute)
    with pytest.raises(IndexBuildError, match="escapes the source root"):
        build_index(source, manifest=escaping)


def test_manifest_rejects_missing_files(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    manifest = write_manifest(
        tmp_path / "manifest.json",
        [{"path": "missing.bin", "name": "missing", "version": "1.0.0"}],
    )

    with pytest.raises(IndexBuildError, match="not a readable file"):
        build_index(source, manifest=manifest)


def test_manifest_rejects_invalid_schema(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps({"schema_version": 1, "files": [{"path": "x.bin", "name": "x"}]}),
        encoding="utf-8",
    )

    with pytest.raises(IndexBuildError, match="schema"):
        build_index(source, manifest=manifest)


class _ExpiredClock:
    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        self.value += 10.0
        return self.value


def test_build_index_stops_at_the_deadline(tmp_path: Path) -> None:
    source = make_source(tmp_path)

    with pytest.raises(IndexBuildTimeoutError, match="index build time budget of 1s expired"):
        build_index(source, deadline=Deadline(1.0, clock=_ExpiredClock()))


def test_manifest_build_stops_at_the_deadline(tmp_path: Path) -> None:
    source = make_source(tmp_path)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "files": [
                    {
                        "path": "libsynthetic-one.so.1.2.3",
                        "name": "synthetic-one",
                        "version": "1.2.3",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(IndexBuildTimeoutError, match="index build time budget"):
        build_index(
            source,
            manifest=manifest,
            deadline=Deadline(1.0, clock=_ExpiredClock()),
        )


def test_build_index_reports_progress_and_counts(tmp_path: Path) -> None:
    source = make_source(tmp_path)
    updates: list[IndexProgress] = []

    built = build_index(source, progress=updates.append)

    assert updates[-1] == IndexProgress(seen=2, hashed=2, skipped=0)
    assert (built.seen, built.hashed, built.skipped) == (2, 2, 0)


def test_build_index_counts_skipped_files(tmp_path: Path) -> None:
    source = make_source(tmp_path)
    (source / "libbig.so.9.9.9").write_bytes(b"\x00" + b"a" * MAX_FILE_BYTES)

    built = build_index(source)

    assert (built.seen, built.hashed, built.skipped) == (3, 2, 1)
    assert any("larger than" in warning for warning in built.warnings)


class _ExpiredDeadline:
    def __init__(self, seconds: float) -> None:
        self.seconds = float(seconds)
        self.reason = f"index build time budget of {self.seconds:g}s expired"

    def expired(self) -> bool:
        return True


def test_cli_index_build_exits_4_when_the_budget_expires(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = make_source(tmp_path)
    output = tmp_path / "index.json"
    monkeypatch.setattr(cli_module, "Deadline", _ExpiredDeadline)

    result = runner.invoke(
        app,
        [
            "index",
            "build",
            "--source",
            str(source),
            "--out",
            str(output),
            "--max-seconds",
            "5",
        ],
    )

    assert result.exit_code == 4, result.output
    assert "index build time budget of 5s expired" in result.output
    assert "no new index was written" in result.output
    assert not output.exists()
