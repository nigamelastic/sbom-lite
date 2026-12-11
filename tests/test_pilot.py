"""Tests for the synthetic pilot corpus and metrics."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from sbom_lite.pilot import (
    SCAN_CEILING_SECONDS,
    Counts,
    evaluate,
    generate_corpus,
    render_report,
    run_pilot,
    scan_app,
)


def tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        digest.update(path.relative_to(root).as_posix().encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def test_generator_is_deterministic(tmp_path: Path) -> None:
    first = generate_corpus(tmp_path / "first", app_count=3)
    second = generate_corpus(tmp_path / "second", app_count=3)

    assert tree_digest(tmp_path / "first") == tree_digest(tmp_path / "second")
    assert [(app.name, app.components) for app in first] == [
        (app.name, app.components) for app in second
    ]


def test_generated_app_has_every_supported_source(tmp_path: Path) -> None:
    apps = generate_corpus(tmp_path, app_count=2)

    assert len(apps) == 2
    assert len(apps[0].components) == 11
    assert (apps[0].root / "var/lib/dpkg/status").is_file()
    assert (apps[0].root / "go.mod").is_file()
    assert (apps[0].root / "opt/app/NOTICE.txt").is_file()


def test_pilot_reaches_the_ground_truth(tmp_path: Path) -> None:
    report = run_pilot(tmp_path, app_count=3)

    assert report.expected == 33
    assert report.predicted == 33
    assert report.overall.true_positives == 33
    assert report.overall.false_positives == 0
    assert report.overall.false_negatives == 0
    assert report.overall.precision == 1.0
    assert report.overall.recall == 1.0

    assert report.by_method["package_db"].true_positives == 21
    assert report.by_method["inferred"].true_positives == 12


def test_scan_app_finds_confirmed_and_inferred_components(tmp_path: Path) -> None:
    app = generate_corpus(tmp_path, app_count=1)[0]

    components = scan_app(app.root)
    methods = {component.method.value for component in components}

    assert len(components) == 11
    assert methods == {"package_db", "inferred"}


def test_empty_counts_report_not_applicable(tmp_path: Path) -> None:
    report = evaluate([])

    assert report.overall.precision is None
    assert report.overall.recall is None
    rendered = render_report(report, version="0.0.0", commit="test")
    assert "n/a" in rendered
    assert "0.0.0" in rendered
    assert "test" in rendered


def test_report_states_the_corpus_is_synthetic(tmp_path: Path) -> None:
    report = run_pilot(tmp_path, app_count=1)
    rendered = render_report(report, version="1.2.3", commit="abc1234")

    assert "synthetic" in rendered.lower()
    assert "not field data" in rendered
    assert "1.2.3" in rendered
    assert "abc1234" in rendered


def test_corpus_rejects_an_empty_app_count(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="at least 1"):
        generate_corpus(tmp_path, app_count=0)


def test_counts_precision_and_recall() -> None:
    counts = Counts(true_positives=8, false_positives=2, false_negatives=4)

    assert counts.precision == pytest.approx(0.8)
    assert counts.recall == pytest.approx(8 / 12)


def test_pilot_scan_time_is_under_the_ceiling(tmp_path: Path) -> None:
    report = run_pilot(tmp_path, app_count=20)

    assert 0.0 <= report.scan_seconds < SCAN_CEILING_SECONDS


def test_report_records_the_scan_time_and_ceiling(tmp_path: Path) -> None:
    report = run_pilot(tmp_path, app_count=1)
    rendered = render_report(report, version="1.2.3", commit="abc1234")

    assert "Scan time:" in rendered
    assert f"ceiling {SCAN_CEILING_SECONDS:g} s" in rendered
