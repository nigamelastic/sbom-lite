"""End-to-end determinism guards.

The same input tree must produce byte-identical output. Timestamps are the only permitted
difference, so every comparison here either disables them with ``--no-timestamps`` or removes the
one timestamp field before comparing.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sbom_lite.cli import app
from sbom_lite.pilot import generate_corpus

runner = CliRunner()

FIXTURES = Path(__file__).resolve().parent / "fixtures"
TARGET = FIXTURES / "linux" / "combined"
LAYER1 = FIXTURES / "container" / "layer1"
LAYER2 = FIXTURES / "container" / "layer2"


def _scan_twice(
    tmp_path: Path,
    target: Path,
    *extra: str,
    no_timestamps: bool = True,
) -> tuple[bytes, bytes]:
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    for output in (first, second):
        arguments = ["scan", str(target), "--out", str(output), *extra]
        if no_timestamps:
            arguments.append("--no-timestamps")
        result = runner.invoke(app, arguments)
        assert result.exit_code == 0, result.output
    return first.read_bytes(), second.read_bytes()


def _layers_twice(tmp_path: Path, *extra: str) -> tuple[bytes, bytes]:
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    for output in (first, second):
        result = runner.invoke(
            app,
            [
                "layers",
                str(LAYER1),
                str(LAYER2),
                "--out",
                str(output),
                "--no-timestamps",
                *extra,
            ],
        )
        assert result.exit_code == 0, result.output
    return first.read_bytes(), second.read_bytes()


@pytest.mark.parametrize("output_format", ["cyclonedx", "spdx"])
def test_scan_output_is_byte_identical(tmp_path: Path, output_format: str) -> None:
    first, second = _scan_twice(tmp_path, TARGET, "--format", output_format)

    assert first == second


@pytest.mark.parametrize("output_format", ["cyclonedx", "spdx"])
def test_layers_output_is_byte_identical(tmp_path: Path, output_format: str) -> None:
    first, second = _layers_twice(tmp_path, "--format", output_format)

    assert first == second


def test_pilot_corpus_scan_is_byte_identical(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    generate_corpus(corpus, app_count=20)

    first, second = _scan_twice(tmp_path, corpus)

    assert first == second
    # Package databases are only collected at the scan root, so each app contributes the eight
    # language, filename, and binary components found below it: 20 apps x 8.
    assert len(json.loads(first)["components"]) == 160


def test_timestamps_are_the_only_difference(tmp_path: Path) -> None:
    first, second = _scan_twice(tmp_path, TARGET, no_timestamps=False)

    def normalised(payload: bytes) -> dict[str, object]:
        document = json.loads(payload)
        document["metadata"].pop("timestamp", None)
        return document

    assert normalised(first) == normalised(second)
